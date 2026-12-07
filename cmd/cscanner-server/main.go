// Command cscanner-server runs the CScanner management server.
//
// Wiring only (DEVELOPMENT.md §2): flags, logging and process lifecycle live
// here; behaviour lives in internal/server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/enroll"
	"cscanner/internal/patch"
	"cscanner/internal/policy"
	"cscanner/internal/protocol"
	"cscanner/internal/server"
	"cscanner/internal/store"
	"cscanner/internal/tlsutil"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "cscanner-server:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr        = flag.String("addr", "127.0.0.1:8443", "listen address")
		dataDir     = flag.String("data-dir", "cscanner-data", "directory holding the persistent state document")
		catPath     = flag.String("catalogue", "", "path to the patch catalogue JSON (ARCHITECTURE.md §6.1); examples/catalogue.json shows the format and empty means devices report a catalogue_gap")
		policyPath  = flag.String("policy", "", "path to a policy document JSON (AGENT_SPEC.md §8); it is signed and served, and its revision must increase on every change")
		enrollFile  = flag.String("enroll-token-file", "", "path to a JSON file of single-use enrollment tokens; enables enrollment, mutual TLS and signed requests, and requires -admin-token-file")
		adminFile   = flag.String("admin-token-file", "", "path to a file holding the operator token that closes the console and authorises device revocation and job assignment")
		tlsCert     = flag.String("tls-cert", "", "server certificate in PEM; required with enrollment when not generated for loopback development")
		tlsKey      = flag.String("tls-key", "", "private key for -tls-cert in PEM")
		anyIface    = flag.Bool("allow-unauthenticated-nonloopback", false, "allow binding a non-loopback address with no agent authentication")
		backupPath  = flag.String("backup", "", "write a gzip-compressed archive of the data directory to this file and exit (DEPLOYMENT.md §6)")
		restorePath = flag.String("restore", "", "replace the data directory with the archive at this path and exit; the data directory must be empty or absent")
		showVersion = flag.Bool("version", false, "print version and exit")
		logLevel    = flag.String("log-level", "info", "log level: debug, info, warn, error")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("cscanner-server %s\n", buildinfo.String())
		return nil
	}

	log, err := newLogger(*logLevel)
	if err != nil {
		return err
	}

	dir, err := filepath.Abs(*dataDir)
	if err != nil {
		return fmt.Errorf("resolving -data-dir: %w", err)
	}

	// Backup and restore are maintenance commands: they act on the data
	// directory and exit. Restore refuses a populated directory rather than
	// writing underneath a running server, so an operator stops the service and
	// restores into an empty one (DEPLOYMENT.md §6, UPGRADE.md §2).
	switch {
	case *backupPath != "" && *restorePath != "":
		return errors.New("-backup and -restore cannot be combined")
	case *backupPath != "":
		if _, err := os.Stat(dir); err != nil {
			return fmt.Errorf("backing up %s: %w", dir, err)
		}
		data, err := store.Open(dir)
		if err != nil {
			return fmt.Errorf("opening store: %w", err)
		}
		snap, err := data.Backup(*backupPath)
		if err != nil {
			return fmt.Errorf("backing up %s: %w", dir, err)
		}
		log.Info("data directory backed up",
			"data_dir", dir,
			"archive", *backupPath,
			"files", snap.Files,
			"bytes", snap.Bytes,
			"schema_version", snap.StateVersion,
		)
		return nil
	case *restorePath != "":
		snap, err := store.Restore(*restorePath, dir)
		if err != nil {
			return fmt.Errorf("restoring %s: %w", *restorePath, err)
		}
		log.Info("data directory restored",
			"data_dir", dir,
			"archive", *restorePath,
			"files", snap.Files,
			"bytes", snap.Bytes,
			"schema_version", snap.StateVersion,
		)
		return nil
	}

	// The operator token authenticates the console and the device view, and
	// authorises revocation and job assignment. Enrollment always needs it,
	// because revocation must be possible, and a non-loopback bind needs both
	// it and enrollment: with only one of them either the fleet view or
	// ingestion stays open to any host that can reach the port
	// (ARCHITECTURE.md §4.4).
	var operatorToken string
	switch {
	case *enrollFile != "" && *adminFile == "":
		return errors.New("-enroll-token-file requires -admin-token-file: revocation must be possible")
	case *adminFile != "" && *enrollFile == "":
		return errors.New("-admin-token-file requires -enroll-token-file: authenticating the console while agents stay unauthenticated would leave ingestion open to any host that can reach it")
	case *adminFile != "":
		operatorToken, err = readSecretFile(*adminFile)
		if err != nil {
			return fmt.Errorf("reading operator token: %w", err)
		}
	}

	data, err := store.Open(dir)
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}

	catalogue := patch.Empty()
	if *catPath != "" {
		catalogue, err = patch.LoadFile(*catPath)
		if err != nil {
			return fmt.Errorf("loading catalogue %s: %w", *catPath, err)
		}
	}

	// The policy signing key is separate from the agent CA and from any update
	// key: it authenticates what policy says, not what code runs (AGENTS.md
	// §2.4). It is opened even when no policy file is given, so every enrollment
	// pins the same key a later publication will be signed with.
	signingKey, err := policy.OpenSigningKey(filepath.Join(dir, "policy"))
	if err != nil {
		return fmt.Errorf("opening the policy signing key: %w", err)
	}
	policyPublicKey, err := signingKey.PublicKeyPEM()
	if err != nil {
		return fmt.Errorf("encoding the policy public key: %w", err)
	}
	if *policyPath != "" {
		raw, err := os.ReadFile(*policyPath)
		if err != nil {
			return fmt.Errorf("reading policy %s: %w", *policyPath, err)
		}
		// The signature covers the canonical form, so the file's whitespace is
		// not part of the contract and a transport that re-encodes the document
		// cannot invalidate it.
		canonical, err := policy.Canonical(raw)
		if err != nil {
			return fmt.Errorf("loading policy %s: %w", *policyPath, err)
		}
		doc, err := policy.Parse(canonical)
		if err != nil {
			return fmt.Errorf("loading policy %s: %w", *policyPath, err)
		}
		signature, err := signingKey.Sign(canonical)
		if err != nil {
			return fmt.Errorf("signing policy %s: %w", *policyPath, err)
		}
		if err := data.PublishPolicy(store.PolicyDoc{
			Revision:      doc.Revision,
			SchemaVersion: doc.SchemaVersion,
			Document:      canonical,
			Signature:     signature,
		}, time.Now().UTC()); err != nil {
			return fmt.Errorf("publishing policy %s: %w", *policyPath, err)
		}
		log.Info("policy published", "revision", doc.Revision, "schema_version", doc.SchemaVersion)
	}

	cfg := server.Config{
		Addr:            *addr,
		Data:            data,
		Catalogue:       catalogue,
		Logger:          log,
		TLSCertFile:     *tlsCert,
		TLSKeyFile:      *tlsKey,
		PolicyPublicKey: policyPublicKey,
		OperatorToken:   operatorToken,
	}
	if *enrollFile != "" {
		enrollment, err := newEnrollment(dir, *enrollFile)
		if err != nil {
			return err
		}
		cfg.Enrollment = enrollment
	}

	// Enrollment makes the issued certificate mandatory on the wire, so the
	// listener needs TLS. For loopback development a self-signed certificate is
	// generated once and persisted; a real deployment passes its own, which
	// agents verify through the system trust store or -server-ca.
	if cfg.Enrollment != nil && cfg.TLSCertFile == "" {
		cfg.TLSCertFile, cfg.TLSKeyFile, err = tlsutil.EnsureSelfSigned(
			filepath.Join(dir, "tls"), []string{"127.0.0.1", "localhost"})
		if err != nil {
			return fmt.Errorf("preparing development TLS certificate: %w", err)
		}
		log.Warn("using a generated development TLS certificate; pass -tls-cert and -tls-key for a real deployment",
			"certificate", cfg.TLSCertFile)
	}

	// Without enrollment nothing authenticates an agent, and without an
	// operator token the fleet view is open, so binding beyond loopback needs
	// both. With enrollment, sync requires mutual TLS and a signed envelope.
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return fmt.Errorf("invalid -addr %q: %w", *addr, err)
	}
	if !isLoopback(host) && cfg.Enrollment == nil && !*anyIface {
		return fmt.Errorf("refusing to listen on non-loopback address %q: without enrollment there is no agent authentication and without an operator token the fleet view is open (configure -enroll-token-file and -admin-token-file, or pass -allow-unauthenticated-nonloopback to accept the exposure)", *addr)
	}

	srv, err := server.New(cfg)
	if err != nil {
		return err
	}
	log.Info("cscanner-server starting",
		"addr", *addr,
		"data_dir", dir,
		"version", buildinfo.Version,
		"protocols", protocol.Supported(),
		"catalogue_version", catalogue.Version,
		"catalogue_entries", len(catalogue.Entries),
		"catalogue_baselines", len(catalogue.Baselines),
		"enrollment", cfg.Enrollment != nil,
		"console_auth", cfg.OperatorToken != "",
		"tls", srv.TLS(),
	)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("shutdown requested")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// newEnrollment loads the enrollment token file and opens (or creates) the
// agent CA inside the data directory. The operator token is read separately
// because it also guards the console when enrollment is not enabled.
func newEnrollment(dataDir, tokenFile string) (*server.Enrollment, error) {
	tokens, err := enroll.LoadTokensFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("loading enrollment tokens %s: %w", tokenFile, err)
	}
	authority, err := enroll.OpenAuthority(filepath.Join(dataDir, "ca"))
	if err != nil {
		return nil, fmt.Errorf("opening agent CA: %w", err)
	}
	return &server.Enrollment{
		Tokens:    tokens,
		Authority: authority,
	}, nil
}

// readSecretFile returns a trimmed secret from a file, refusing one that is too
// short to be a real token.
func readSecretFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 16 {
		return "", fmt.Errorf("%s must hold a token of at least 16 characters", path)
	}
	return token, nil
}

// isLoopback reports whether a listen host is this machine only.
func isLoopback(host string) bool {
	if host == "" {
		return false // empty means every interface
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newLogger(level string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid log level %q: %w", level, err)
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})), nil
}
