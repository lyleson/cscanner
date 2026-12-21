//go:build windows

package agent

import (
	"fmt"
	"os"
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
