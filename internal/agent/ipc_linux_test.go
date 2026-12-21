//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testIPCPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "agent.sock")
}

// allowTestIPCForTests lets the non-root test process exercise the endpoint's
// request handling. Production leaves the hook nil, and
// TestIPCRefusesNonRootCaller checks the real peer-UID rule without it.
func allowTestIPCForTests(t *testing.T) {
	t.Helper()
	old := ipcTestPeerAuthorize
	ipcTestPeerAuthorize = func() error { return nil }
	t.Cleanup(func() { ipcTestPeerAuthorize = old })
}

func TestIPCSocketIsRootOnly(t *testing.T) {
	dir := diagFixtureState(t)
	path := startTestIPC(t, Config{StateDir: dir, Channel: "stable", Collect: true})
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("socket mode = %o, want 600", got)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket file mode = %v, want a socket", info.Mode())
	}
}

func TestIPCRefusesNonRootCaller(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("this test checks the refusal of a non-root caller; the test process is root")
	}
	old := ipcTestPeerAuthorize
	ipcTestPeerAuthorize = nil
	t.Cleanup(func() { ipcTestPeerAuthorize = old })

	dir := diagFixtureState(t)
	path := testIPCPath(t)
	srv, err := startIPCServer(context.Background(), path, Config{StateDir: dir, Channel: "stable", Collect: true}, nil)
	if err != nil {
		t.Fatalf("startIPCServer: %v", err)
	}
	t.Cleanup(srv.Close)
	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "diagnostics"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC: %v", err)
	}
	if resp.OK || resp.Diagnostics != nil || resp.Code != "unauthorized" {
		t.Fatalf("non-root response = %+v, want an unauthorized refusal without diagnostics", resp)
	}
}
