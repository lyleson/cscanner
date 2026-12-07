package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultRestartWindow is how long a restarted build has to complete a sync
// before the install it came from is rolled back (AGENT_SPEC.md §9.2).
const DefaultRestartWindow = 5 * time.Minute

// restartRecord is an install that is on disk but has not proved itself yet: the
// restarted build clears it only after its first successful sync, so an install
// that starts but cannot talk to the server is still rolled back. StartedAt is
// written by the first restarted process and never refreshed afterwards, so a
// build that crash-loops uses up its window instead of earning a fresh one on
// every start.
type restartRecord struct {
	Version   string     `json:"version"`
	SHA256    string     `json:"sha256"`
	StartedAt *time.Time `json:"started_at,omitempty"`
}

// PendingRestart is an install awaiting its post-restart proof, as the running
// build sees it.
type PendingRestart struct {
	Version   string
	StartedAt time.Time
	Window    time.Duration
}

// Expired reports whether the restarted build has had its full window.
func (p *PendingRestart) Expired(now time.Time) bool {
	return !now.Before(p.StartedAt.Add(p.Window))
}

// FailedInstall names the build a post-restart rollback removed, so the caller
// can refuse to install those exact bytes again.
type FailedInstall struct {
	Version string
	SHA256  string
}

// serviceNamePattern is what may be passed to the service manager. A value that
// cannot be a unit name is refused rather than handed to an argument list.
var serviceNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]*$`)

func (i *Installer) restartPath() string {
	return filepath.Join(i.StateDir, "update", "restart.json")
}

func (i *Installer) restartWindow() time.Duration {
	if i.Window > 0 {
		return i.Window
	}
	return DefaultRestartWindow
}

// beginRestart records the build that has to prove itself after the restart. The
// hash is taken from the installed file, not from the staged entry: the restarted
// process compares it with the binary it is running, so the record must describe
// the bytes on disk.
func (i *Installer) beginRestart(version string) error {
	if i.LivePath == "" || i.StateDir == "" {
		return nil
	}
	sha, err := fileSHA256(i.LivePath)
	if err != nil {
		return fmt.Errorf("installer: hashing the installed binary: %w", err)
	}
	return i.writeRestart(restartRecord{Version: version, SHA256: sha})
}

// PendingRestart reports the install this process has to prove, and records the
// start the first time it is asked. It returns nil when no install is waiting,
// and clears a record whose binary is no longer the one on disk (an operator
// restored the retained version, or another install replaced it).
func (i *Installer) PendingRestart() (*PendingRestart, error) {
	if i.LivePath == "" || i.StateDir == "" {
		return nil, nil
	}
	rec, err := i.readRestart()
	if err != nil || rec == nil {
		return nil, err
	}
	live, err := fileSHA256(i.LivePath)
	if err != nil || live == "" || !strings.EqualFold(live, rec.SHA256) {
		i.audit("restart_superseded", map[string]any{
			"version": rec.Version,
			"detail":  "the installed binary is no longer the one that was recorded",
		})
		i.clearRestart()
		return nil, nil
	}
	if rec.StartedAt == nil {
		now := i.now()
		rec.StartedAt = &now
		if err := i.writeRestart(*rec); err != nil {
			return nil, err
		}
		i.audit("restarted", map[string]any{
			"version":  rec.Version,
			"window":   i.restartWindow().String(),
			"previous": i.previousPath(),
		})
	}
	return &PendingRestart{Version: rec.Version, StartedAt: *rec.StartedAt, Window: i.restartWindow()}, nil
}

// RestartVerified clears the record once the restarted build completed a sync:
// the install is now active, not merely on disk.
func (i *Installer) RestartVerified() error {
	rec, err := i.readRestart()
	if err != nil || rec == nil {
		return err
	}
	i.clearRestart()
	i.audit("restart_verified", map[string]any{"version": rec.Version})
	return nil
}

// RollbackRestart restores the retained version after a restarted build failed
// to prove itself. The live binary is renamed aside rather than removed: on
// Windows the failed build is the running image, which may be renamed but not
// deleted. Nothing else is cleared, so identity, enrollment and configuration
// survive; the caller restarts the service again into the restored version.
func (i *Installer) RollbackRestart() (*FailedInstall, error) {
	rec, err := i.readRestart()
	if err != nil || rec == nil {
		return nil, err
	}
	prev := i.previousPath()
	if _, err := os.Stat(prev); err != nil {
		return nil, &Error{Code: CodeRecovery, Detail: "the retained previous binary is missing; reinstall the agent from a verified package", Err: err}
	}
	failed := i.LivePath + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(i.LivePath, failed); err != nil {
		return nil, &Error{Code: CodeRecovery, Detail: "moving the failed binary aside: " + err.Error(), Err: err}
	}
	if err := os.Rename(prev, i.LivePath); err != nil {
		return nil, &Error{Code: CodeRecovery, Detail: "restoring the retained binary: " + err.Error(), Err: err}
	}
	i.clearRestart()
	i.audit("rolled_back_after_restart", map[string]any{"version": rec.Version})
	return &FailedInstall{Version: rec.Version, SHA256: rec.SHA256}, nil
}

// Restart restarts the service that runs this agent, so the installed build takes
// over instead of waiting for an operator. The caller must assume it does not
// return: a successful restart stops this process. It fails, without touching the
// install, when the endpoint has no service to restart.
func (i *Installer) Restart(ctx context.Context) error {
	name := i.Service
	if name == "" {
		return errors.New("no agent service is configured (-service), so the installed version runs after the next start")
	}
	if !serviceNamePattern.MatchString(name) {
		return fmt.Errorf("%q is not a valid service name", name)
	}
	if i.RestartService != nil {
		return i.RestartService(ctx, name)
	}
	return restartService(ctx, name, i.StateDir)
}

func (i *Installer) readRestart() (*restartRecord, error) {
	raw, err := os.ReadFile(i.restartPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("installer: reading the pending restart: %w", err)
	}
	var rec restartRecord
	err = json.Unmarshal(raw, &rec)
	if err == nil && (rec.Version == "" || rec.SHA256 == "") {
		err = errors.New("the record names no version and hash")
	}
	if err != nil {
		// An unreadable record describes an install nobody can verify. Dropping it
		// keeps the endpoint running the released version instead of rolling it
		// back on evidence that cannot be read.
		i.clearRestart()
		i.audit("restart_unreadable", map[string]any{"error": err.Error()})
		return nil, nil
	}
	return &rec, nil
}

func (i *Installer) writeRestart(rec restartRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("installer: encoding the pending restart: %w", err)
	}
	return writeFileAtomic(i.restartPath(), raw)
}

func (i *Installer) clearRestart() {
	if err := os.Remove(i.restartPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		i.log().Warn("removing the pending restart record", "error", err)
	}
}
