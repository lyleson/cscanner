//go:build windows

package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func testIPCPath(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\cscanner-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

// allowTestIPCForTests keeps the production caller check when the test process
// runs as an elevated Administrator or LocalSystem (as the CI Windows runner
// does). On a non-admin development machine it adds the current user to the
// pipe DACL and authorizes the test caller, so the protocol and redaction paths
// can still be tested without weakening production defaults.
func allowTestIPCForTests(t *testing.T) {
	t.Helper()
	if processIsAdmin() {
		return
	}
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatalf("OpenCurrentProcessToken: %v", err)
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	oldSDDL := ipcTestPipeSDDL
	ipcTestPipeSDDL = fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", user.User.Sid.String())
	oldAuth := ipcTestPeerAuthorize
	ipcTestPeerAuthorize = func() error { return nil }
	t.Cleanup(func() {
		ipcTestPipeSDDL = oldSDDL
		ipcTestPeerAuthorize = oldAuth
	})
}

// TestWindowsIPCProductionPipeRequiresElevatedCaller runs only on an elevated
// Administrator or LocalSystem account. It uses no test seam: the production
// admin-only pipe DACL and the client token check decide the answer, and the
// pipe security descriptor is read back to confirm only SYSTEM and
// Administrators are allowed. CI's Windows runner is elevated; a normal
// developer shell skips this test.
func TestWindowsIPCProductionPipeRequiresElevatedCaller(t *testing.T) {
	if !processIsAdmin() {
		t.Skip("requires an elevated Administrator or LocalSystem account")
	}
	if ipcTestPipeSDDL != "" || ipcTestPeerAuthorize != nil {
		t.Fatal("a test-only IPC seam is active; this test must exercise production defaults")
	}
	dir := diagFixtureState(t)
	path := testIPCPath(t)
	srv, err := startIPCServer(context.Background(), path, Config{StateDir: dir, Channel: "stable", Collect: true}, nil)
	if err != nil {
		t.Fatalf("startIPCServer: %v", err)
	}
	t.Cleanup(srv.Close)

	// Open the pipe once and read its DACL back from Windows.
	namePtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(namePtr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("an elevated administrator could not open the diagnostics pipe: %v", err)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		windows.CloseHandle(h)
		t.Fatalf("reading the pipe DACL: %v", err)
	}
	sddl := sd.String()
	windows.CloseHandle(h)
	if !strings.Contains(sddl, ";;;SY)") || !strings.Contains(sddl, ";;;BA)") || strings.Count(sddl, "(A;") != 2 {
		t.Fatalf("pipe DACL = %q, want only LocalSystem and Administrators allow ACEs", sddl)
	}

	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "diagnostics"}, 5*time.Second)
	if err != nil {
		t.Fatalf("elevated QueryIPC: %v", err)
	}
	if !resp.OK || resp.Diagnostics == nil {
		t.Fatalf("elevated diagnostics response = %+v, want diagnostics", resp)
	}
}

func processIsAdmin() bool {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err == nil && user.User.Sid != nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return true
	}
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return false
	}
	for _, g := range groups.AllGroups() {
		if g.Sid == nil || g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		if g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return true
		}
	}
	return false
}
