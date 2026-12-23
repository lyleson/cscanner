// Command cscanner-server runs the CScanner management server.
//
// Wiring only (DEVELOPMENT.md §2): flags, logging and process lifecycle live
// here; behaviour lives in internal/server.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/buildinfo"
	"cscanner/internal/enroll"
	"cscanner/internal/patch"
	"cscanner/internal/policy"
	"cscanner/internal/protocol"
	"cscanner/internal/server"
	"cscanner/internal/store"
	"cscanner/internal/tlsutil"
	"cscanner/internal/vulnintel"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "cscanner-server:", err)
		os.Exit(1)
	}
}

func run() error {
	// The maintenance commands in DEPLOYMENT.md §2 are written as
	// `cscanner-server migrate --config …`, so a known subcommand name is
	// removed before the flags are parsed. No subcommand means serve.
	mode := "serve"
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "serve", "migrate", "bootstrap-admin", "catalogue":
			mode = args[0]
			args = args[1:]
		}
	}
	var (
		addr           = flag.String("addr", "127.0.0.1:8443", "listen address")
		configPath     = flag.String("config", "", "path to the server TOML configuration file; explicit flags override it and CSCANNER_* environment variables sit between file and flags")
		email          = flag.String("email", "", "account name for bootstrap-admin")
		dataDir        = flag.String("data-dir", "cscanner-data", "directory holding the persistent state document and the server's local files (CA, policy key, audit, TLS)")
		databaseURL    = flag.String("database-url", os.Getenv("CSCANNER_DATABASE_URL"), "PostgreSQL connection string; empty keeps the single-node JSON document in -data-dir")
		migrateOnly    = flag.Bool("migrate", false, "apply pending PostgreSQL schema migrations, print the schema version and exit (requires -database-url)")
		catPath        = flag.String("catalogue", "", "path to the patch catalogue JSON (ARCHITECTURE.md §6.1); examples/catalogue.json shows the format and empty means devices report a catalogue_gap")
		catOut         = flag.String("catalogue-out", "", "with the catalogue subcommand, write the normalized catalogue JSON here; empty only validates and prints the summary")
		policyPath     = flag.String("policy", "", "path to a policy document JSON (AGENT_SPEC.md §8); it is signed and served to every device without a group policy, and its revision must increase on every change")
		trustedProxies = flag.String("trusted-proxies", "", "comma-separated IP addresses or CIDR ranges of reverse proxies whose X-Forwarded-For chain is trusted for the operator per-source lockout and audit remote address; empty trusts none")
		enrollFile     = flag.String("enroll-token-file", "", "path to a JSON file of single-use enrollment tokens; enables enrollment, mutual TLS and signed requests, and requires -users-file")
		usersFile      = flag.String("users-file", "", "path to a JSON file of operator accounts; closes the console and authorises device revocation and job assignment, and requires -enroll-token-file")
		addOperator    = flag.String("add-operator", "", "add the operator account named here to -users-file, reading the password from stdin, and exit")
		role           = flag.String("role", "admin", "role for -add-operator: admin or viewer")
		tlsCert        = flag.String("tls-cert", "", "server certificate in PEM; required with enrollment when not generated for loopback development")
		tlsKey         = flag.String("tls-key", "", "private key for -tls-cert in PEM")
		anyIface       = flag.Bool("allow-unauthenticated-nonloopback", false, "allow binding a non-loopback address with no agent authentication")
		notifyURL      = flag.String("notify-url", "", "webhook URL that receives one JSON POST per failed rollout wave update and per silent device; empty disables notifications")
		notifyAfter    = flag.Duration("notify-silent-after", 24*time.Hour, "how long a device may go without a sync before -notify-url reports it silent")
		readyMin       = flag.Uint64("ready-min-free", 256<<20, "free bytes the data directory needs for /readyz to report ready")
		backupPath     = flag.String("backup", "", "write a gzip-compressed archive of the data directory to this file and exit (DEPLOYMENT.md §6)")
		restorePath    = flag.String("restore", "", "replace the data directory with the archive at this path and exit; the data directory must be empty or absent")
		showVersion    = flag.Bool("version", false, "print version and exit")
		logLevel       = flag.String("log-level", "info", "log level: debug, info, warn, error")
		vulnFeeds      = flag.String("vuln-feeds", "nvd,kev,epss", "comma-separated public vulnerability feeds to ingest: nvd, kev, epss, vendor; use none to disable ingestion")
		vulnNVDURL     = flag.String("vuln-nvd-url", vulnintel.DefaultNVDURL, "NVD CVE API 2.0 endpoint")
		vulnKEVURL     = flag.String("vuln-kev-url", vulnintel.DefaultKEVURL, "CISA KEV JSON feed endpoint")
		vulnEPSSURL    = flag.String("vuln-epss-url", vulnintel.DefaultEPSSURL, "FIRST EPSS CSV endpoint")
		vulnNVDKey     = flag.String("vuln-nvd-api-key", "", "optional NVD API key (defaults to CSCANNER_NVD_API_KEY); never logged")
		vulnEvery      = flag.Duration("vuln-sync-interval", 6*time.Hour, "how often vulnerability intelligence feeds refresh")
		vulnMaxAge     = flag.Duration("vuln-max-age", 24*time.Hour, "how old a successful feed update may be before assessments are treated as incomplete")
		vulnNoStart    = flag.Bool("vuln-no-startup-refresh", false, "do not refresh vulnerability feeds when the server starts")
	)
	var vendorFeeds stringList
	flag.Var(&vendorFeeds, "vuln-vendor-feed", "repeatable name=url vendor advisory feed (JSON advisories with fixed versions)")
	var policyGroups stringList
	flag.Var(&policyGroups, "policy-group", "repeatable group=path policy document served to devices in that group instead of -policy; revision must be newer than every published policy")
	if err := flag.CommandLine.Parse(args); err != nil {
		return err
	}

	if *showVersion {
		fmt.Printf("cscanner-server %s\n", buildinfo.String())
		return nil
	}

	log, err := newLogger(*logLevel)
	if err != nil {
		return err
	}

	if *configPath != "" {
		values, err := parseServerConfig(*configPath)
		if err != nil {
			return err
		}
		visited := map[string]bool{}
		flag.CommandLine.Visit(func(f *flag.Flag) { visited[f.Name] = true })
		if err := applyServerConfig(flag.CommandLine.Set, func(name string) bool { return visited[name] }, values); err != nil {
			return err
		}
	}
	if mode == "migrate" {
		*migrateOnly = true
	}
	if mode == "bootstrap-admin" {
		return bootstrapAdminAccount(*usersFile, *email)
	}
	if mode == "catalogue" {
		return runCatalogueImport(*catPath, *catOut, os.Stdout)
	}
	if *catOut != "" {
		return errors.New("-catalogue-out is only used with the catalogue subcommand")
	}

	dir, err := filepath.Abs(*dataDir)
	if err != nil {
		return fmt.Errorf("resolving -data-dir: %w", err)
	}

	// Adding an operator is a maintenance command like backup: it writes the
	// account file and exits. Nothing else runs, so no server is started and no
	// store is opened.
	if *addOperator != "" {
		return addOperatorAccount(*usersFile, *addOperator, accounts.Role(*role))
	}

	if *migrateOnly {
		if *databaseURL == "" {
			return errors.New("-migrate needs -database-url (or CSCANNER_DATABASE_URL): the JSON document store migrates itself on open")
		}
		pg, err := store.OpenPostgres(*databaseURL)
		if err != nil {
			return fmt.Errorf("migrating the PostgreSQL store: %w", err)
		}
		defer pg.Close()
		applied, err := pg.SchemaVersionIn()
		if err != nil {
			return fmt.Errorf("reading the database schema version: %w", err)
		}
		log.Info("database schema up to date", "schema_version", applied, "build_supports", pg.SchemaVersion())
		return nil
	}

	// Backup and restore are maintenance commands: they act on the data
	// directory and exit. Restore refuses a populated directory rather than
	// writing underneath a running server, so an operator stops the service and
	// restores into an empty one (DEPLOYMENT.md §6, UPGRADE.md §2).
	switch {
	case *backupPath != "" && *restorePath != "":
		return errors.New("-backup and -restore cannot be combined")
	case *databaseURL != "" && (*backupPath != "" || *restorePath != ""):
		return errors.New("-backup and -restore act on the local data directory only; with -database-url the fleet state is in PostgreSQL, so back it up with pg_dump and restore it with pg_restore or psql")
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

	// The operator accounts authenticate the console and the device view, and
	// authorise revocation and job assignment by role. Enrollment always needs them,
	// because revocation must be possible, and a non-loopback bind needs both
	// it and enrollment: with only one of them either the fleet view or
	// ingestion stays open to any host that can reach the port
	// (ARCHITECTURE.md §4.4).
	var operatorAccounts *accounts.Set
	switch {
	case *enrollFile != "" && *usersFile == "":
		return errors.New("-enroll-token-file requires -users-file: revocation must be possible")
	case *usersFile != "" && *enrollFile == "":
		return errors.New("-users-file requires -enroll-token-file: authenticating the console while agents stay unauthenticated would leave ingestion open to any host that can reach it")
	case *usersFile != "":
		operatorAccounts, err = accounts.LoadFile(*usersFile)
		if err != nil {
			return fmt.Errorf("reading operator accounts %s: %w", *usersFile, err)
		}
	}

	var data store.Backend
	storeKind := "json document"
	if *databaseURL != "" {
		pg, err := store.OpenPostgres(*databaseURL)
		if err != nil {
			return fmt.Errorf("opening PostgreSQL store: %w", err)
		}
		defer pg.Close()
		data = pg
		storeKind = "postgresql"
		log.Info("using the PostgreSQL store", "schema_version", pg.SchemaVersion())
	} else {
		st, err := store.Open(dir)
		if err != nil {
			return fmt.Errorf("opening store: %w", err)
		}
		data = st
	}

	// With a PostgreSQL store the audit trail lives in the database, so it
	// covers every server sharing the fleet and is backed up with pg_dump.
	// Without one it stays in the data directory and -backup archives it with
	// the state it describes. It is opened before anything can act on it.
	var auditLog audit.Trail
	if operatorAccounts != nil {
		if *databaseURL != "" {
			auditLog, err = audit.OpenPostgres(*databaseURL)
			if err != nil {
				return fmt.Errorf("opening the PostgreSQL audit trail: %w", err)
			}
		} else {
			auditLog, err = audit.Open(filepath.Join(dir, "audit"))
			if err != nil {
				return fmt.Errorf("opening the audit log: %w", err)
			}
		}
		defer auditLog.Close()
	}

	var intel *vulnintel.Store
	if *databaseURL != "" {
		intel, err = vulnintel.OpenPostgres(*databaseURL)
		if err != nil {
			return fmt.Errorf("opening PostgreSQL vulnerability intelligence: %w", err)
		}
	} else {
		intel, err = vulnintel.Open(filepath.Join(dir, "vuln-intel.json"))
		if err != nil {
			return fmt.Errorf("opening vulnerability intelligence: %w", err)
		}
	}
	defer intel.Close()
	feedConfigs, err := vulnerabilityFeedConfigs(*vulnFeeds, *vulnNVDURL, *vulnKEVURL, *vulnEPSSURL, vendorFeeds)
	if err != nil {
		return err
	}
	var intelFetcher *vulnintel.Fetcher
	if len(feedConfigs) > 0 {
		key := *vulnNVDKey
		if key == "" {
			key = os.Getenv("CSCANNER_NVD_API_KEY")
		}
		intelFetcher = &vulnintel.Fetcher{Store: intel, Configs: feedConfigs, NVDAPIKey: key}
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
		doc, err := signPolicyFile(signingKey, *policyPath)
		if err != nil {
			return err
		}
		if err := data.PublishPolicy(doc, time.Now().UTC()); err != nil {
			return fmt.Errorf("publishing policy %s: %w", *policyPath, err)
		}
		log.Info("policy published", "revision", doc.Revision, "schema_version", doc.SchemaVersion)
	}
	for i, spec := range policyGroups {
		group, path, ok := strings.Cut(spec, "=")
		group, path = strings.TrimSpace(group), strings.TrimSpace(path)
		if !ok || group == "" || path == "" {
			return fmt.Errorf("-policy-group[%d]: want group=path", i)
		}
		doc, err := signPolicyFile(signingKey, path)
		if err != nil {
			return err
		}
		if err := data.PublishGroupPolicy(doc, group, time.Now().UTC()); err != nil {
			return fmt.Errorf("publishing policy %s for group %s: %w", path, group, err)
		}
		log.Info("policy published", "revision", doc.Revision, "schema_version", doc.SchemaVersion, "group", group)
	}

	cfg := server.Config{
		Addr:              *addr,
		Data:              data,
		Catalogue:         catalogue,
		Logger:            log,
		TLSCertFile:       *tlsCert,
		TLSKeyFile:        *tlsKey,
		PolicyPublicKey:   policyPublicKey,
		Accounts:          operatorAccounts,
		Audit:             auditLog,
		ReadyMinFree:      *readyMin,
		NotifyURL:         *notifyURL,
		NotifySilentAfter: *notifyAfter,
		Intel:             intel,
		IntelFetcher:      intelFetcher,
		IntelInterval:     *vulnEvery,
		IntelMaxAge:       *vulnMaxAge,
		IntelSyncOnStart:  !*vulnNoStart,
		DiagBundleDir:     filepath.Join(dir, "diag-bundles"),
		TrustedProxies:    splitCSV(*trustedProxies),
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

	// Without enrollment nothing authenticates an agent, and without operator
	// accounts the fleet view is open, so binding beyond loopback needs both. With enrollment, sync requires mutual TLS and a signed envelope.
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return fmt.Errorf("invalid -addr %q: %w", *addr, err)
	}
	if !isLoopback(host) && cfg.Enrollment == nil && !*anyIface {
		return fmt.Errorf("refusing to listen on non-loopback address %q: without enrollment there is no agent authentication and without operator accounts the fleet view is open (configure -enroll-token-file and -users-file, or pass -allow-unauthenticated-nonloopback to accept the exposure)", *addr)
	}

	srv, err := server.New(cfg)
	if err != nil {
		return err
	}
	accountCount := 0
	if operatorAccounts != nil {
		accountCount = operatorAccounts.Len()
	}
	auditPath := ""
	if auditLog != nil {
		auditPath = auditLog.Path()
	}
	log.Info("cscanner-server starting",
		"addr", *addr,
		"data_dir", dir,
		"store", storeKind,
		"version", buildinfo.Version,
		"protocols", protocol.Supported(),
		"catalogue_version", catalogue.Version,
		"catalogue_entries", len(catalogue.Entries),
		"catalogue_baselines", len(catalogue.Baselines),
		"vuln_intel_path", intel.Path(),
		"vuln_feeds", len(feedConfigs),
		"enrollment", cfg.Enrollment != nil,
		"operator_accounts", accountCount,
		"audit_log", auditPath,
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

// signPolicyFile reads, validates and signs one policy document. The signature
// covers the canonical form, so the file's whitespace is not part of the
// contract and a transport that re-encodes the document cannot invalidate it.
func signPolicyFile(key *policy.SigningKey, path string) (store.PolicyDoc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return store.PolicyDoc{}, fmt.Errorf("reading policy %s: %w", path, err)
	}
	canonical, err := policy.Canonical(raw)
	if err != nil {
		return store.PolicyDoc{}, fmt.Errorf("loading policy %s: %w", path, err)
	}
	doc, err := policy.Parse(canonical)
	if err != nil {
		return store.PolicyDoc{}, fmt.Errorf("loading policy %s: %w", path, err)
	}
	signature, err := key.Sign(canonical)
	if err != nil {
		return store.PolicyDoc{}, fmt.Errorf("signing policy %s: %w", path, err)
	}
	return store.PolicyDoc{
		Revision:      doc.Revision,
		SchemaVersion: doc.SchemaVersion,
		Document:      canonical,
		Signature:     signature,
	}, nil
}

// stringList collects repeatable flag values.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

// splitCSV splits a comma-separated flag value and drops empty entries.
func splitCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// vulnerabilityFeedConfigs turns the operator flags into feed declarations.
// A vendor feed flag is name=url; names are unique so health stays readable.
func vulnerabilityFeedConfigs(list, nvdURL, kevURL, epssURL string, vendors stringList) ([]vulnintel.FeedConfig, error) {
	var out []vulnintel.FeedConfig
	seen := map[string]bool{}
	for _, raw := range strings.Split(list, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if name == "none" {
			if len(vendors) > 0 {
				return nil, errors.New("-vuln-vendor-feed cannot be combined with -vuln-feeds none")
			}
			return nil, nil
		}
		var cfg vulnintel.FeedConfig
		switch name {
		case "nvd":
			cfg = vulnintel.FeedConfig{Name: "nvd", Kind: vulnintel.KindNVD, URL: nvdURL}
		case "kev":
			cfg = vulnintel.FeedConfig{Name: "kev", Kind: vulnintel.KindKEV, URL: kevURL}
		case "epss":
			cfg = vulnintel.FeedConfig{Name: "epss", Kind: vulnintel.KindEPSS, URL: epssURL}
		case "vendor":
			continue // vendor feeds are declared one by one with -vuln-vendor-feed
		default:
			return nil, fmt.Errorf("unknown vulnerability feed %q (want nvd, kev, epss, vendor or none)", name)
		}
		if seen[cfg.Name] {
			continue
		}
		seen[cfg.Name] = true
		out = append(out, cfg)
	}
	for i, raw := range vendors {
		name, rawURL, ok := strings.Cut(strings.TrimSpace(raw), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		rawURL = strings.TrimSpace(rawURL)
		if !ok || name == "" || rawURL == "" {
			return nil, fmt.Errorf("-vuln-vendor-feed[%d]: want name=url", i)
		}
		if seen[name] {
			return nil, fmt.Errorf("-vuln-vendor-feed: duplicate feed name %q", name)
		}
		seen[name] = true
		out = append(out, vulnintel.FeedConfig{Name: name, Kind: vulnintel.KindVendor, URL: rawURL})
	}
	return out, nil
}

// newEnrollment loads the enrollment token file and opens (or creates) the
// agent CA inside the data directory. The operator accounts are loaded
// separately because they also guard the console when enrollment is not enabled.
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

// addOperatorAccount appends one operator account to the account file and
// rewrites it 0600. The password is read from stdin, never from a flag, so it
// does not appear in the process list or a shell history.
func addOperatorAccount(path, username string, role accounts.Role) error {
	if path == "" {
		return errors.New("-add-operator needs -users-file: that is the file the account is added to")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("-add-operator needs a user name")
	}
	fmt.Fprintln(os.Stderr, "reading the operator password from stdin (use `read -rs` so it is not echoed)")
	password, err := readPassword(os.Stdin)
	if err != nil {
		return err
	}
	hash, err := accounts.HashPassword(password)
	if err != nil {
		return err
	}
	set := accounts.New()
	loaded, err := accounts.LoadFile(path)
	switch {
	case err == nil:
		set = loaded
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, accounts.ErrNoAccounts):
		// The first account in a new or empty file.
	default:
		return fmt.Errorf("reading operator accounts %s: %w", path, err)
	}
	if err := set.Add(accounts.Account{Username: username, Role: role, PasswordHash: hash}); err != nil {
		return err
	}
	if err := accounts.SaveFile(path, set); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "added operator %s with the %s role; %s now holds %d accounts\n",
		username, role, path, set.Len())
	return nil
}

// readPassword reads one line from stdin. This program never echoes it, so the
// operator supplies it through `read -rs` or another secret-aware source.
func readPassword(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading the operator password: %w", err)
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		return "", errors.New("no operator password was read from stdin")
	}
	return password, nil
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
