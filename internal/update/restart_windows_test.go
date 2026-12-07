//go:build windows

package update

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The helper runs after the process that asked for the restart is gone, so the
// service name is checked before anything touches the SCM.
func TestRestartServiceHelperRefusesAnInvalidName(t *testing.T) {
	for _, name := range []string{"", "--now", `cscanner\agent`} {
		if err := RestartService(context.Background(), name, ""); err == nil {
			t.Errorf("RestartService(%q) accepted an invalid service name", name)
		}
	}
}

// A failed restart is only observable to the helper, so the outcome is left in the
// update audit log for the operator.
func TestRestartServiceHelperAuditsAFailure(t *testing.T) {
	dir := t.TempDir()
	err := RestartService(context.Background(), "cscanner-agent-does-not-exist", dir)
	if err == nil {
		t.Fatal("restarting a service that does not exist succeeded")
	}
	raw, readErr := os.ReadFile(filepath.Join(dir, "update", "audit.log"))
	if readErr != nil {
		t.Fatalf("reading the update audit log: %v", readErr)
	}
	if !strings.Contains(string(raw), `"event":"restart_helper_failed"`) {
		t.Errorf("audit log does not record the failed restart helper: %s", raw)
	}
}
