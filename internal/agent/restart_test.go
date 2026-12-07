package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

// restartedAgent is an agent that has just started into an installed build:
// "new agent" is live, "old agent" is retained, and the install wrote the restart
// record this process has to prove.
func restartedAgent(t *testing.T, window time.Duration) (*Agent, *update.Installer) {
	t.Helper()
	dir := t.TempDir()
	inst := &update.Installer{
		LivePath:    filepath.Join(dir, "cscanner-agent"),
		StateDir:    dir,
		Window:      window,
		HealthCheck: func(context.Context, string) error { return nil },
	}
	if err := os.WriteFile(inst.LivePath, []byte("old agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, "staged")
	if err := os.WriteFile(staged, []byte("new agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := inst.Install(context.Background(), &update.Staged{Version: "0.2.0", Path: staged}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	q, err := openQueue(dir, nil, QueuePolicy{})
	if err != nil {
		t.Fatalf("opening the queue: %v", err)
	}
	a := &Agent{
		cfg:       Config{StateDir: dir},
		log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		queue:     q,
		installer: inst,
	}
	return a, inst
}

func liveContents(t *testing.T, inst *update.Installer) string {
	t.Helper()
	raw, err := os.ReadFile(inst.LivePath)
	if err != nil {
		t.Fatalf("reading the live binary: %v", err)
	}
	return string(raw)
}

func TestResumeRestartKeepsABuildThatStartedInTime(t *testing.T) {
	a, inst := restartedAgent(t, 5*time.Minute)
	a.resumeRestart(context.Background())

	if a.pendingRestart == nil {
		t.Fatal("a restarted build that started in time was already rolled back")
	}
	if a.pendingRestart.Version != "0.2.0" {
		t.Errorf("pending version = %q, want 0.2.0", a.pendingRestart.Version)
	}
	if live := liveContents(t, inst); live != "new agent" {
		t.Errorf("live binary = %q, want the installed build", live)
	}
}

func TestResumeRestartRollsBackABuildPastItsWindow(t *testing.T) {
	a, inst := restartedAgent(t, 5*time.Minute)
	// The window ran out in an earlier process: this start would only repeat the
	// failure, so it is rolled back before the agent tries to sync.
	inst.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	a.resumeRestart(context.Background())

	if a.pendingRestart != nil {
		t.Error("a build past its window is still pending")
	}
	if live := liveContents(t, inst); live != "old agent" {
		t.Errorf("live binary = %q, want the restored retained version", live)
	}
}

func TestConfirmRestartReportsTheActiveVersion(t *testing.T) {
	a, inst := restartedAgent(t, 5*time.Minute)
	a.resumeRestart(context.Background())
	if a.pendingRestart == nil {
		t.Fatal("resumeRestart kept no pending restart")
	}
	a.confirmRestart()

	if a.pendingRestart != nil {
		t.Error("a confirmed restart is still pending")
	}
	if _, err := os.Stat(filepath.Join(inst.StateDir, "update", "restart.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the confirmed restart record survived: %v", err)
	}
	audit, err := os.ReadFile(filepath.Join(inst.StateDir, "update", "audit.log"))
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	if !strings.Contains(string(audit), `"event":"restart_verified"`) {
		t.Errorf("audit log does not record the verified restart: %s", audit)
	}
}

func TestCheckRestartHealthWaitsOutAnUnreachableServer(t *testing.T) {
	a, inst := restartedAgent(t, 5*time.Minute)
	a.resumeRestart(context.Background())

	offline := &url.Error{Op: "Post", URL: "https://cscanner.example/api/v1/sync", Err: errors.New("connection refused")}
	a.checkRestartHealth(context.Background(), offline)
	if a.pendingRestart == nil {
		t.Fatal("an unreachable server rolled the install back")
	}
	// A management-server outage must not turn into a fleet-wide rollback, so the
	// window running out does not blame the build either.
	a.pendingRestart.StartedAt = time.Now().Add(-time.Hour)
	a.checkRestartHealth(context.Background(), offline)
	if a.pendingRestart == nil {
		t.Fatal("an unreachable server rolled the install back once the window ran out")
	}
	if live := liveContents(t, inst); live != "new agent" {
		t.Errorf("live binary = %q after an unreachable server, want the installed build", live)
	}
}

func TestCheckRestartHealthRollsBackABuildThatNeverSynced(t *testing.T) {
	a, inst := restartedAgent(t, 5*time.Minute)
	a.resumeRestart(context.Background())
	// The server answered and the build still could not complete a sync before
	// its window ended.
	a.pendingRestart.StartedAt = time.Now().Add(-time.Hour)
	a.checkRestartHealth(context.Background(), errors.New("server returned 500"))

	if a.pendingRestart != nil {
		t.Error("a build that never completed a sync is still pending after its window")
	}
	if live := liveContents(t, inst); live != "old agent" {
		t.Errorf("live binary = %q, want the retained version", live)
	}
}

func TestCheckRestartHealthRollsBackABuildTheServerRefuses(t *testing.T) {
	a, inst := restartedAgent(t, 5*time.Minute)
	a.resumeRestart(context.Background())

	// A build the server refuses as incompatible is the new build's fault, whether
	// or not its window has run out.
	a.checkRestartHealth(context.Background(), &IncompatibleError{Body: v1.IncompatibleAgentError{Reason: "protocol"}})
	if a.pendingRestart != nil {
		t.Error("an incompatible build is still pending")
	}
	if live := liveContents(t, inst); live != "old agent" {
		t.Errorf("live binary = %q, want the retained version after an incompatible build", live)
	}
}
