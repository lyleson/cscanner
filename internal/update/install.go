package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Health-check and rollback codes (AGENT_SPEC.md §9, §12).
const (
	CodeHealthCheck = "health_check_failed"
	CodeRecovery    = "recovery_required"
)

// pendingInstall is the crash marker written before the live binary is
// replaced and removed only after a successful health check. A marker left on
// disk means the agent stopped mid-install, so the next start finishes or
// undoes it instead of trusting a binary nobody checked.
type pendingInstall struct {
	Version   string    `json:"version"`
	Previous  string    `json:"previous"`
	StartedAt time.Time `json:"started_at"`
}

// Installer replaces the running agent binary with a staged, verified target
// and keeps the previous version for rollback. It never removes identity or
// configuration: only the executable changes, and the state directory is not
// touched except for its update/ bookkeeping.
type Installer struct {
	// LivePath is the installed agent executable.
	LivePath string
	// StateDir is the agent state directory; the update bookkeeping lives in
	// its update/ subdirectory.
	StateDir string
	// HealthTimeout bounds the post-install self-test. Default five minutes.
	HealthTimeout time.Duration
	// HealthCheck overrides the default "run <binary> -selftest" check. It is
	// how tests exercise the failure path without executing a binary.
	HealthCheck func(ctx context.Context, binary string) error
	// Service is the service that runs this agent: a systemd unit on Linux, an SCM
	// service name on Windows. A successful install restarts it so the new build
	// takes over; empty means no restart is attempted and the install is verified
	// on the next start (AGENT_SPEC.md §9).
	Service string
	// RestartService overrides the platform restart, which is how tests
	// exercise the restart without a service manager.
	RestartService func(ctx context.Context, service string) error
	// Window overrides DefaultRestartWindow, the time a restarted build has to
	// complete a sync before it is rolled back.
	Window time.Duration
	Logger *slog.Logger
	Now    func() time.Time
}

func (i *Installer) log() *slog.Logger {
	if i.Logger == nil {
		return slog.Default()
	}
	return i.Logger
}

func (i *Installer) now() time.Time {
	if i.Now == nil {
		return time.Now().UTC()
	}
	return i.Now().UTC()
}

func (i *Installer) previousPath() string { return i.LivePath + ".previous" }

func (i *Installer) markerPath() string {
	return filepath.Join(i.StateDir, "update", "pending.json")
}

func (i *Installer) auditPath() string {
	return filepath.Join(i.StateDir, "update", "audit.log")
}

// Install replaces the live binary, runs the bounded health check, and rolls
// back to the retained version when the check fails. A rollback that cannot
// restore the previous binary returns recovery_required: the endpoint needs an
// operator or a fresh package, so pretending it is healthy would be worse.
func (i *Installer) Install(ctx context.Context, s *Staged) error {
	if i.LivePath == "" {
		return errors.New("installer: the live binary path is required")
	}
	if s == nil || s.Path == "" {
		return errors.New("installer: no staged update to install")
	}
	if _, err := os.Stat(s.Path); err != nil {
		return fmt.Errorf("installer: the staged target is gone: %w", err)
	}
	prev := i.previousPath()
	marker := i.markerPath()
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		return fmt.Errorf("installer: creating the update directory: %w", err)
	}
	// A retained version from a previous install is only dropped once the new
	// target is known to be staged and verified.
	if err := os.Remove(prev); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("installer: replacing the retained version: %w", err)
	}
	if err := i.writeMarker(pendingInstall{Version: s.Version, Previous: prev, StartedAt: i.now()}); err != nil {
		return err
	}
	if err := os.Rename(i.LivePath, prev); err != nil {
		i.clearMarker()
		return fmt.Errorf("installer: moving the running binary aside: %w", err)
	}
	if err := os.Rename(s.Path, i.LivePath); err != nil {
		// Put the old binary back before returning: the endpoint must keep a
		// working agent even when staging and installation are on one volume.
		if rerr := os.Rename(prev, i.LivePath); rerr != nil {
			return &Error{Code: CodeRecovery, Detail: fmt.Sprintf(
				"the staged binary could not be installed and the retained version could not be restored: %v", rerr), Err: err}
		}
		i.clearMarker()
		return fmt.Errorf("installer: installing the staged binary: %w", err)
	}
	i.clearMarker()

	if err := i.health(ctx, i.LivePath); err != nil {
		i.audit("rolled_back", map[string]any{"version": s.Version, "error": err.Error()})
		if rerr := os.Remove(i.LivePath); rerr != nil {
			return &Error{Code: CodeRecovery, Detail: fmt.Sprintf(
				"the new agent failed its health check and could not be removed: %v", rerr), Err: err}
		}
		if rerr := os.Rename(prev, i.LivePath); rerr != nil {
			return &Error{Code: CodeRecovery, Detail: fmt.Sprintf(
				"the new agent failed its health check and the retained version could not be restored: %v", rerr), Err: err}
		}
		return &Error{Code: CodeHealthCheck, Detail: "the new agent failed its self-test; the retained version is restored", Err: err}
	}
	i.audit("installed", map[string]any{"version": s.Version})
	// The restarted build has to prove it starts and syncs. Failing to record
	// that only loses the proof, so it is reported instead of failing an
	// install that is in place and passes its self-test.
	if err := i.beginRestart(s.Version); err != nil {
		i.log().Warn("recording the pending restart", "error", err)
	}
	return nil
}

// Recover completes or undoes an install interrupted by a crash or a restart.
// It is a no-op when no install was in progress, so a retained previous binary
// from a successful install is left alone.
func (i *Installer) Recover(ctx context.Context) error {
	if i.LivePath == "" || i.StateDir == "" {
		return nil
	}
	marker := i.markerPath()
	raw, err := os.ReadFile(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("installer: reading the pending install marker: %w", err)
	}
	var pending pendingInstall
	if err := json.Unmarshal(raw, &pending); err != nil {
		// The marker is unreadable, so what is live cannot be trusted. Refuse
		// to guess: an operator must reinstall from a verified package.
		return &Error{Code: CodeRecovery, Detail: "the pending install marker is unreadable; reinstall the agent from a verified package", Err: err}
	}
	prev := pending.Previous
	if prev == "" {
		prev = i.previousPath()
	}
	if _, err := os.Stat(i.LivePath); err != nil {
		if _, perr := os.Stat(prev); perr != nil {
			return &Error{Code: CodeRecovery, Detail: "an interrupted install left neither a live nor a retained binary"}
		}
		if rerr := os.Rename(prev, i.LivePath); rerr != nil {
			return &Error{Code: CodeRecovery, Detail: "restoring the retained binary: " + rerr.Error(), Err: rerr}
		}
		i.clearMarker()
		i.audit("restored_after_interrupted_install", map[string]any{"version": pending.Version})
		return nil
	}
	if err := i.health(ctx, i.LivePath); err != nil {
		i.audit("rolled_back_after_restart", map[string]any{"version": pending.Version, "error": err.Error()})
		if rerr := os.Remove(i.LivePath); rerr != nil {
			return &Error{Code: CodeRecovery, Detail: "removing the unhealthy binary: " + rerr.Error(), Err: rerr}
		}
		if rerr := os.Rename(prev, i.LivePath); rerr != nil {
			return &Error{Code: CodeRecovery, Detail: "restoring the retained binary: " + rerr.Error(), Err: rerr}
		}
		i.clearMarker()
		return fmt.Errorf("installer: the interrupted install failed its self-test and was rolled back: %w", err)
	}
	i.clearMarker()
	i.audit("completed_interrupted_install", map[string]any{"version": pending.Version})
	return nil
}

// health runs the installed binary's own self-test within the bounded window.
func (i *Installer) health(ctx context.Context, binary string) error {
	if i.HealthCheck != nil {
		return i.HealthCheck(ctx, binary)
	}
	timeout := i.HealthTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"-selftest"}
	if i.StateDir != "" {
		args = append(args, "-state-dir", i.StateDir)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := err.Error()
		if len(out) > 0 {
			detail += ": " + truncate(string(out), 512)
		}
		return fmt.Errorf("the installed agent failed -selftest within %s: %s", timeout, detail)
	}
	return nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func (i *Installer) writeMarker(p pendingInstall) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("installer: encoding the pending install marker: %w", err)
	}
	return writeFileAtomic(i.markerPath(), raw)
}

func (i *Installer) clearMarker() {
	if err := os.Remove(i.markerPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		i.log().Warn("removing the pending install marker", "error", err)
	}
}

// audit appends one JSON line to the local update audit log (AGENT_SPEC.md
// §9, §11). Auditing is best-effort: an unwritable log must not make a
// successfully installed agent look failed.
func (i *Installer) audit(event string, fields map[string]any) {
	if i.StateDir == "" {
		return
	}
	record := map[string]any{"at": i.now(), "event": event}
	for k, v := range fields {
		record[k] = v
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return
	}
	path := i.auditPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(raw, '\n'))
}
