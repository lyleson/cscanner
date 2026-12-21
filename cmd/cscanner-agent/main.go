// Command cscanner-agent runs the CScanner endpoint agent.
//
// Wiring only (DEVELOPMENT.md §2): flags, logging and process lifecycle live
// here; behaviour lives in internal/agent.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cscanner/internal/agent"
	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "cscanner-agent:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		serverURL     = flag.String("server", "", "management server base URL (https://host[:port])")
		channel       = flag.String("channel", "stable", "release channel: stable, beta or lts")
		interval      = flag.Duration("interval", agent.DefaultInterval, "normal sync interval")
		stateDir      = flag.String("state-dir", "", "directory for the persisted agent identity and local state (empty means an ephemeral identity)")
		enrollToken   = flag.String("enroll-token", "", "single-use enrollment token; used once, then replaced by the server-issued identity (requires -state-dir)")
		serverCA      = flag.String("server-ca", "", "optional PEM bundle used to verify the management server's TLS certificate, in addition to the system trust store")
		collect       = flag.Bool("collect", true, "collect inventory and patch state from this endpoint")
		patchScope    = flag.String("patch-scope", string(agent.PatchScopeSecurity), "Linux upgrade scope reported by the patch collector: security or all")
		retention     = flag.Duration("retention", 0, "age-based retention for queued non-finding data (default 90 days, negative disables it)")
		updateURL     = flag.String("update-url", "", "TUF update repository base URL; enables self-update checks (requires -state-dir)")
		tufRoot       = flag.String("tuf-root", "", "initial trusted TUF root metadata file, used until a verified rotation replaces it")
		updateKeep    = flag.Bool("update-install", false, "install a verified update instead of only staging it; the post-install health check still decides")
		service       = flag.String("service", "", "service that runs this agent (a systemd unit on Linux, an SCM service name on Windows); a successful update install restarts it so the new build takes over")
		restart       = flag.String("restart-service", "", "internal: stop and start the Windows service named here; it is the detached half of a -service restart")
		selftest      = flag.Bool("selftest", false, "check the local state and exit; this is the post-install health check")
		diag          = flag.Bool("diag", false, "print local diagnostics as JSON and exit (requires -state-dir)")
		supportBundle = flag.String("support-bundle", "", "write a redacted support bundle ZIP to this file and exit (requires -state-dir)")
		supportUpload = flag.Bool("support-bundle-upload", false, "explicitly upload a redacted support bundle to the management server through the running agent's local diagnostics IPC endpoint and exit")
		diagConnect   = flag.Bool("diag-connectivity", false, "with -diag or -support-bundle, also test connectivity to -server")
		diagSocket    = flag.String("diag-socket", "", "local diagnostics IPC endpoint (unix socket or named pipe); empty uses the platform default, 'none' disables it")
		diagIPC       = flag.Bool("diag-ipc", false, "with -diag or -support-bundle, query the running agent through its local diagnostics IPC endpoint")
		once          = flag.Bool("once", false, "perform a single sync attempt and exit")
		insecureTLS   = flag.Bool("insecure-dev-tls", false, "skip server certificate verification (development builds only)")
		showVersion   = flag.Bool("version", false, "print version and exit")
		logLevel      = flag.String("log-level", "info", "log level: debug, info, warn, error")
	)
	flag.Parse()

	if *restart != "" {
		// The detached half of a service restart: it has to work without the agent,
		// because the agent's own process is the service it stops and starts.
		return update.RestartService(context.Background(), *restart, *stateDir)
	}
	if *showVersion {
		fmt.Printf("cscanner-agent %s\n", buildinfo.String())
		return nil
	}
	if *selftest {
		return agent.SelfTest(*stateDir)
	}
	if *diag || *supportBundle != "" || *supportUpload {
		return runDiagnostics(*diag, *supportBundle, *supportUpload, *diagConnect, *diagIPC, *diagSocket, *logLevel, agent.Config{
			ServerURL:       *serverURL,
			Channel:         *channel,
			Interval:        *interval,
			InsecureDevTLS:  *insecureTLS,
			StateDir:        *stateDir,
			RootCAFile:      *serverCA,
			EnrollmentToken: "",
			Collect:         *collect,
			PatchScope:      agent.PatchScope(*patchScope),
			QueuePolicy:     agent.QueuePolicy{Retention: *retention},
			UpdateURL:       *updateURL,
			UpdateInstall:   *updateKeep,
			Service:         *service,
		})
	}
	if *serverURL == "" {
		return fmt.Errorf("--server is required")
	}
	if *interval <= 0 {
		return fmt.Errorf("--interval must be positive")
	}
	if *insecureTLS && buildinfo.IsRelease() {
		// Release builds must not be able to talk to an unverified server
		// (SECURITY.md §3.3); the flag is refused rather than silently ignored.
		return fmt.Errorf("--insecure-dev-tls is not permitted in release build %s", buildinfo.Version)
	}

	log, err := newLogger(*logLevel)
	if err != nil {
		return err
	}
	if *insecureTLS {
		log.Warn("insecure TLS enabled: server certificate is not verified", "build", buildinfo.Version)
	}

	if *stateDir == "" {
		if *enrollToken != "" {
			// The issued identity has to be persisted, or every restart would
			// spend another token and create another device.
			return fmt.Errorf("--enroll-token requires --state-dir")
		}
		log.Warn("no -state-dir set: this agent's identity is ephemeral and the server will see a new device on every restart")
	}

	newAgent := func() (*agent.Agent, error) {
		return agent.New(agent.Config{
			ServerURL:       *serverURL,
			Channel:         *channel,
			Interval:        *interval,
			InsecureDevTLS:  *insecureTLS,
			StateDir:        *stateDir,
			RootCAFile:      *serverCA,
			EnrollmentToken: *enrollToken,
			Collect:         *collect,
			PatchScope:      agent.PatchScope(*patchScope),
			QueuePolicy:     agent.QueuePolicy{Retention: *retention},
			UpdateURL:       *updateURL,
			TUFRootFile:     *tufRoot,
			UpdateInstall:   *updateKeep,
			Service:         *service,
			DiagSocket:      resolveDiagSocket(*diagSocket),
			Logger:          log,
		})
	}

	if *once {
		a, err := newAgent()
		if err != nil {
			return err
		}
		resp, err := a.SyncOnce(context.Background())
		if err != nil {
			return err
		}
		log.Info("sync completed", "accepted", len(resp.Accepted), "rejected", len(resp.Rejected))
		return nil
	}

	serve := func(runCtx context.Context) error {
		a, err := newAgent()
		if err != nil {
			return err
		}
		return a.Run(runCtx)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Under the Windows service control manager the SCM owns the lifetime and
	// signals a stop through the service handler; every other start (systemd, a
	// console, a container) runs in the foreground until SIGINT/SIGTERM. A
	// failure to reach the SCM is returned instead of quietly becoming a console
	// agent that the operator thinks is a service.
	if handled, err := agent.ServeAsService(*service, serve); handled || err != nil {
		return err
	}
	return serve(ctx)
}

// runDiagnostics serves -diag and -support-bundle. Both are operator-invoked
// commands over the local state directory; a support bundle is written only to
// the path the operator names and is never uploaded automatically
// (AGENT_SPEC.md §10).
// resolveDiagSocket applies the -diag-socket default and the "none" disable
// value. An explicit path is used as given.
func resolveDiagSocket(flagValue string) string {
	if flagValue == "" {
		return agent.DefaultDiagSocket
	}
	if strings.EqualFold(flagValue, "none") {
		return ""
	}
	return flagValue
}

// runDiagnostics serves -diag and -support-bundle. Both are operator-invoked
// commands over the local state directory, or over the running agent's local
// diagnostics IPC endpoint with -diag-ipc (AGENT_SPEC.md §10). A support bundle
// is written only to the path the operator names and is never uploaded
// automatically.
func runDiagnostics(print bool, bundle string, upload, connectivity, useIPC bool, socket, logLevel string, cfg agent.Config) error {
	if upload {
		if bundle != "" {
			return fmt.Errorf("-support-bundle-upload and -support-bundle cannot be combined")
		}
		useIPC = true
	}
	if cfg.StateDir == "" && !useIPC {
		return fmt.Errorf("-state-dir is required for diagnostics")
	}
	if connectivity && cfg.ServerURL == "" && !useIPC {
		return fmt.Errorf("-diag-connectivity requires -server")
	}
	if cfg.InsecureDevTLS && buildinfo.IsRelease() {
		return fmt.Errorf("--insecure-dev-tls is not permitted in release build %s", buildinfo.Version)
	}
	log, err := newLogger(logLevel)
	if err != nil {
		return err
	}
	cfg.Logger = log
	opts := agent.DiagOptions{Connectivity: connectivity}
	if useIPC {
		path := resolveDiagSocket(socket)
		if path == "" {
			return fmt.Errorf("no local diagnostics IPC endpoint is configured")
		}
		op := "diagnostics"
		if bundle != "" {
			op = "support_bundle"
		}
		if upload {
			op = "upload_bundle"
		}
		resp, err := agent.QueryIPC(context.Background(), path, agent.IPCRequest{
			Operation: op, Connectivity: connectivity,
		}, 2*time.Minute)
		if err != nil {
			return err
		}
		if !resp.OK {
			return fmt.Errorf("local diagnostics IPC refused the request (%s): %s", resp.Code, resp.Error)
		}
		if upload {
			out := struct {
				Manifest *agent.BundleManifest  `json:"manifest"`
				Upload   *v1.DiagBundleResponse `json:"upload"`
			}{Manifest: resp.BundleManifest, Upload: resp.Upload}
			raw, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		if bundle != "" {
			raw, err := base64.StdEncoding.DecodeString(resp.BundleBase64)
			if err != nil {
				return fmt.Errorf("decoding the support bundle from local diagnostics IPC: %w", err)
			}
			if err := os.MkdirAll(filepath.Dir(bundle), 0o700); err != nil {
				return fmt.Errorf("creating the bundle directory: %w", err)
			}
			if err := os.WriteFile(bundle, raw, 0o600); err != nil {
				return fmt.Errorf("writing the support bundle: %w", err)
			}
			manifest, err := json.MarshalIndent(resp.BundleManifest, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(manifest))
			return nil
		}
		raw, err := json.MarshalIndent(resp.Diagnostics, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	if bundle != "" {
		manifest, err := agent.WriteSupportBundle(context.Background(), cfg, bundle, opts)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	if !print {
		return fmt.Errorf("no diagnostic action selected")
	}
	d, err := agent.Diagnose(context.Background(), cfg, opts)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}

func newLogger(level string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid log level %q: %w", level, err)
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})), nil
}
