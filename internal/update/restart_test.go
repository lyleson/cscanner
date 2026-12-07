package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// installNew puts "new agent" in place over "old agent" and leaves the pending
// restart record an install writes.
func installNew(t *testing.T, dir string) *Installer {
	t.Helper()
	inst := installer(t, dir)
	writeExecutable(t, inst.LivePath, "old agent")
	staged := filepath.Join(dir, "staged")
	writeExecutable(t, staged, "new agent")
	if err := inst.Install(context.Background(), &Staged{Version: "0.2.0", Path: staged}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	return inst
}

func TestInstallRecordsAPendingRestart(t *testing.T) {
	inst := installNew(t, t.TempDir())

	pending, err := inst.PendingRestart()
	if err != nil {
		t.Fatalf("PendingRestart: %v", err)
	}
	if pending == nil {
		t.Fatal("Install left no restart to verify")
	}
	if pending.Version != "0.2.0" {
		t.Errorf("pending version = %q, want 0.2.0", pending.Version)
	}
	if pending.Expired(time.Now()) {
		t.Error("a restart that just started is already past its window")
	}
	// The record names the bytes on disk, not a version string: that is what the
	// restarted process compares itself against.
	rec, err := inst.readRestart()
	if err != nil || rec == nil {
		t.Fatalf("reading the restart record = %v, %v", rec, err)
	}
	if rec.SHA256 != sha256Hex([]byte("new agent")) {
		t.Errorf("recorded hash = %q, want the hash of the installed binary", rec.SHA256)
	}
	audit, err := os.ReadFile(inst.auditPath())
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	if !strings.Contains(string(audit), `"event":"restarted"`) {
		t.Errorf("audit log does not record the restart: %s", audit)
	}
}

func TestPendingRestartDoesNotRefreshTheStart(t *testing.T) {
	inst := installNew(t, t.TempDir())
	start := time.Now().Add(-time.Hour)
	inst.Now = func() time.Time { return start }

	first, err := inst.PendingRestart()
	if err != nil || first == nil {
		t.Fatalf("first PendingRestart = %v, %v", first, err)
	}
	// A crash loop restarts the process repeatedly; the window must run from the
	// first start, or the build would never use it up.
	inst.Now = func() time.Time { return start.Add(time.Hour) }
	second, err := inst.PendingRestart()
	if err != nil || second == nil {
		t.Fatalf("second PendingRestart = %v, %v", second, err)
	}
	if !second.StartedAt.Equal(first.StartedAt) {
		t.Errorf("start moved from %s to %s on a later start", first.StartedAt, second.StartedAt)
	}
	if !second.Expired(start.Add(time.Hour)) {
		t.Error("an hour-old restart has not used up a five minute window")
	}
}

func TestPendingRestartIgnoresAReplacedBinary(t *testing.T) {
	inst := installNew(t, t.TempDir())
	// An operator restored the retained version by hand, so the record describes
	// bytes that are no longer live.
	writeExecutable(t, inst.LivePath, "old agent")

	pending, err := inst.PendingRestart()
	if err != nil {
		t.Fatalf("PendingRestart: %v", err)
	}
	if pending != nil {
		t.Errorf("PendingRestart = %+v for a binary the record does not describe", pending)
	}
	if _, err := os.Stat(inst.restartPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a superseded restart record was kept: %v", err)
	}
	audit, err := os.ReadFile(inst.auditPath())
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	if !strings.Contains(string(audit), `"event":"restart_superseded"`) {
		t.Errorf("audit log does not record the superseded restart: %s", audit)
	}
}

func TestRestartVerifiedClearsTheRecord(t *testing.T) {
	inst := installNew(t, t.TempDir())
	if _, err := inst.PendingRestart(); err != nil {
		t.Fatalf("PendingRestart: %v", err)
	}
	if err := inst.RestartVerified(); err != nil {
		t.Fatalf("RestartVerified: %v", err)
	}
	if _, err := os.Stat(inst.restartPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the verified restart record survived: %v", err)
	}
	audit, err := os.ReadFile(inst.auditPath())
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	if !strings.Contains(string(audit), `"event":"restart_verified"`) {
		t.Errorf("audit log does not record the verified restart: %s", audit)
	}
}

func TestRollbackRestartRestoresTheRetainedVersion(t *testing.T) {
	inst := installNew(t, t.TempDir())
	if _, err := inst.PendingRestart(); err != nil {
		t.Fatalf("PendingRestart: %v", err)
	}

	failed, err := inst.RollbackRestart()
	if err != nil {
		t.Fatalf("RollbackRestart: %v", err)
	}
	if failed == nil || failed.Version != "0.2.0" || failed.SHA256 != sha256Hex([]byte("new agent")) {
		t.Errorf("failed install = %+v, want 0.2.0 and the hash that was rolled back", failed)
	}
	live, err := os.ReadFile(inst.LivePath)
	if err != nil {
		t.Fatalf("the live binary is missing after a rollback: %v", err)
	}
	if string(live) != "old agent" {
		t.Errorf("live binary = %q, want the restored old agent", live)
	}
	aside, err := os.ReadFile(inst.LivePath + ".failed")
	if err != nil {
		t.Fatalf("the failed binary was not kept aside: %v", err)
	}
	if string(aside) != "new agent" {
		t.Errorf("failed binary = %q, want the build that failed", aside)
	}
	if _, err := os.Stat(inst.restartPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the rolled back restart record survived: %v", err)
	}
	audit, err := os.ReadFile(inst.auditPath())
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	if !strings.Contains(string(audit), `"event":"rolled_back_after_restart"`) {
		t.Errorf("audit log does not record the rollback: %s", audit)
	}
}

func TestRollbackRestartWithoutRetainedBinaryNeedsRecovery(t *testing.T) {
	inst := installNew(t, t.TempDir())
	if err := os.Remove(inst.previousPath()); err != nil {
		t.Fatal(err)
	}
	_, err := inst.RollbackRestart()
	codeIs(t, err, CodeRecovery)
}

func TestRestartUsesTheConfiguredService(t *testing.T) {
	inst := installer(t, t.TempDir())
	var called string
	inst.RestartService = func(_ context.Context, service string) error {
		called = service
		return nil
	}
	if err := inst.Restart(context.Background()); err == nil {
		t.Error("Restart without a configured service succeeded")
	}
	inst.Service = "cscanner-agent"
	if err := inst.Restart(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if called != "cscanner-agent" {
		t.Errorf("restarted %q, want cscanner-agent", called)
	}
	// A name that is not a unit name is refused instead of reaching an argument
	// list.
	inst.Service = "--now"
	if err := inst.Restart(context.Background()); err == nil {
		t.Error("Restart accepted a service name that could be an option")
	}
}
