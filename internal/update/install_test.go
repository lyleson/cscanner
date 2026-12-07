package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func installer(t *testing.T, dir string) *Installer {
	t.Helper()
	return &Installer{
		LivePath:    filepath.Join(dir, "cscanner-agent"),
		StateDir:    filepath.Join(dir, "state"),
		HealthCheck: func(context.Context, string) error { return nil },
	}
}

func TestInstallKeepsBinaryThatPassesHealthCheck(t *testing.T) {
	dir := t.TempDir()
	inst := installer(t, dir)
	writeExecutable(t, inst.LivePath, "old agent")
	staged := filepath.Join(dir, "staged")
	writeExecutable(t, staged, "new agent")

	if err := inst.Install(context.Background(), &Staged{Version: "0.2.0", Path: staged}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	live, err := os.ReadFile(inst.LivePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(live) != "new agent" {
		t.Errorf("live binary = %q, want the new agent", live)
	}
	prev, err := os.ReadFile(inst.previousPath())
	if err != nil {
		t.Fatalf("the retained previous version is missing: %v", err)
	}
	if string(prev) != "old agent" {
		t.Errorf("retained binary = %q, want the old agent", prev)
	}
	if _, err := os.Stat(inst.markerPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the pending install marker survived a successful install: %v", err)
	}
}

func TestInstallRollsBackWhenHealthCheckFails(t *testing.T) {
	dir := t.TempDir()
	inst := installer(t, dir)
	inst.HealthCheck = func(context.Context, string) error { return errors.New("selftest failed") }
	writeExecutable(t, inst.LivePath, "old agent")
	staged := filepath.Join(dir, "staged")
	writeExecutable(t, staged, "new agent")

	err := inst.Install(context.Background(), &Staged{Version: "0.2.0", Path: staged})
	codeIs(t, err, CodeHealthCheck)
	live, readErr := os.ReadFile(inst.LivePath)
	if readErr != nil {
		t.Fatalf("the live binary is missing after a rollback: %v", readErr)
	}
	if string(live) != "old agent" {
		t.Errorf("live binary = %q, want the restored old agent", live)
	}
	if _, err := os.Stat(inst.markerPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the pending install marker survived a rollback: %v", err)
	}
	audit, err := os.ReadFile(inst.auditPath())
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	if !strings.Contains(string(audit), `"event":"rolled_back"`) {
		t.Errorf("audit log does not record the rollback: %s", audit)
	}
}

func TestRecoverRestoresInterruptedInstall(t *testing.T) {
	dir := t.TempDir()
	inst := installer(t, dir)
	inst.HealthCheck = func(context.Context, string) error { return errors.New("selftest failed") }
	writeExecutable(t, inst.LivePath, "new broken agent")
	writeExecutable(t, inst.previousPath(), "old agent")
	if err := os.MkdirAll(filepath.Dir(inst.markerPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := inst.writeMarker(pendingInstall{Version: "0.2.0", Previous: inst.previousPath()}); err != nil {
		t.Fatal(err)
	}

	if err := inst.Recover(context.Background()); err == nil {
		t.Fatal("Recover kept a binary that failed its self-test")
	}
	live, err := os.ReadFile(inst.LivePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(live) != "old agent" {
		t.Errorf("live binary = %q, want the retained old agent", live)
	}
	if _, err := os.Stat(inst.markerPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the pending marker survived recovery: %v", err)
	}
}

func TestRecoverWithoutMarkerIsNoop(t *testing.T) {
	dir := t.TempDir()
	inst := installer(t, dir)
	inst.HealthCheck = func(context.Context, string) error { return errors.New("must not run") }
	writeExecutable(t, inst.LivePath, "installed agent")
	writeExecutable(t, inst.previousPath(), "retained agent")

	if err := inst.Recover(context.Background()); err != nil {
		t.Fatalf("Recover without an interrupted install: %v", err)
	}
	live, _ := os.ReadFile(inst.LivePath)
	if string(live) != "installed agent" {
		t.Errorf("Recover changed the live binary without a marker: %q", live)
	}
}

func TestInstallWithoutStagedTargetIsRefused(t *testing.T) {
	dir := t.TempDir()
	inst := installer(t, dir)
	writeExecutable(t, inst.LivePath, "old agent")
	if err := inst.Install(context.Background(), &Staged{Version: "0.2.0"}); err == nil {
		t.Fatal("Install accepted an update with no staged file")
	}
	live, _ := os.ReadFile(inst.LivePath)
	if string(live) != "old agent" {
		t.Errorf("a refused install changed the live binary: %q", live)
	}
}
