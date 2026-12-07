// Command cscanner-agent runs the CScanner endpoint agent.
//
// Wiring only (DEVELOPMENT.md §2): flags, logging and process lifecycle live
// here; behaviour lives in internal/agent.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"cscanner/internal/agent"
	"cscanner/internal/buildinfo"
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
		serverURL   = flag.String("server", "", "management server base URL (https://host[:port])")
		channel     = flag.String("channel", "stable", "release channel: stable, beta or lts")
		interval    = flag.Duration("interval", agent.DefaultInterval, "normal sync interval")
		stateDir    = flag.String("state-dir", "", "directory for the persisted agent identity and local state (empty means an ephemeral identity)")
		enrollToken = flag.String("enroll-token", "", "single-use enrollment token; used once, then replaced by the server-issued identity (requires -state-dir)")
		serverCA    = flag.String("server-ca", "", "optional PEM bundle used to verify the management server's TLS certificate, in addition to the system trust store")
		collect     = flag.Bool("collect", true, "collect inventory and patch state from this endpoint")
		patchScope  = flag.String("patch-scope", string(agent.PatchScopeSecurity), "Linux upgrade scope reported by the patch collector: security or all")
		retention   = flag.Duration("retention", 0, "age-based retention for queued non-finding data (default 90 days, negative disables it)")
		updateURL   = flag.String("update-url", "", "TUF update repository base URL; enables self-update checks (requires -state-dir)")
		tufRoot     = flag.String("tuf-root", "", "initial trusted TUF root metadata file, used until a verified rotation replaces it")
		updateKeep  = flag.Bool("update-install", false, "install a verified update instead of only staging it; the post-install health check still decides")
		service     = flag.String("service", "", "service that runs this agent (a systemd unit on Linux, an SCM service name on Windows); a successful install restarts it so the new build takes over (requires -update-url)")
		restart     = flag.String("restart-service", "", "internal: stop and start the Windows service named here; it is the detached half of a -service restart")
		selftest    = flag.Bool("selftest", false, "check the local state and exit; this is the post-install health check")
		once        = flag.Bool("once", false, "perform a single sync attempt and exit")
		insecureTLS = flag.Bool("insecure-dev-tls", false, "skip server certificate verification (development builds only)")
		showVersion = flag.Bool("version", false, "print version and exit")
		logLevel    = flag.String("log-level", "info", "log level: debug, info, warn, error")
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

func newLogger(level string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid log level %q: %w", level, err)
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})), nil
}
