package agent

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "f" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func findByID(t *testing.T, findings []v1.Finding, id string) v1.Finding {
	t.Helper()
	for _, f := range findings {
		if f.Identifier == id {
			return f
		}
	}
	t.Fatalf("finding %s not reported (got %+v)", id, findings)
	return v1.Finding{}
}

func TestLinuxConfigAuditReportsOpenAndResolvedChecks(t *testing.T) {
	sshd := []byte(`# local config
PermitRootLogin yes
PasswordAuthentication no
PermitEmptyPasswords no
`)
	modes := map[string]os.FileMode{
		linuxSSHDConfig: 0o664,
		"/etc/shadow":   0o644,
		"/etc/passwd":   0o644,
	}
	a := &linuxConfigAuditor{
		readFile: func(path string) ([]byte, error) {
			if path == linuxSSHDConfig {
				return sshd, nil
			}
			return nil, os.ErrNotExist
		},
		stat: func(path string) (os.FileInfo, error) {
			mode, ok := modes[path]
			if !ok {
				return nil, os.ErrNotExist
			}
			return fakeFileInfo{mode: mode}, nil
		},
	}

	findings := a.Audit(context.Background())
	if len(findings) != 6 {
		t.Fatalf("findings = %d, want 6", len(findings))
	}
	seenIDs := make(map[string]bool, len(findings))
	for _, f := range findings {
		if f.Source != v1.SourceConfig {
			t.Errorf("source = %q, want config", f.Source)
		}
		if f.ItemID == "" || f.ObservedAt.IsZero() {
			t.Errorf("finding %s has an empty item id or timestamp", f.Identifier)
		}
		if seenIDs[f.ItemID] {
			t.Errorf("duplicate item id %s", f.ItemID)
		}
		seenIDs[f.ItemID] = true
	}

	if f := findByID(t, findings, "CFG:SSH_ROOT_LOGIN"); f.State != v1.FindingOpen || f.Severity != v1.SeverityHigh || f.Evidence["value"] != "yes" {
		t.Errorf("SSH_ROOT_LOGIN = %+v, want open high with value yes", f)
	}
	if f := findByID(t, findings, "CFG:SSH_PASSWORD_AUTH"); f.State != v1.FindingResolved || f.Severity != v1.SeverityMedium {
		t.Errorf("SSH_PASSWORD_AUTH = %+v, want resolved medium", f)
	}
	if f := findByID(t, findings, "CFG:SSH_EMPTY_PASSWORD"); f.State != v1.FindingResolved || f.Severity != v1.SeverityHigh {
		t.Errorf("SSH_EMPTY_PASSWORD = %+v, want resolved high", f)
	}
	if f := findByID(t, findings, "CFG:SHADOW_PERMISSIONS"); f.State != v1.FindingOpen || f.Severity != v1.SeverityHigh || f.Evidence["mode"] != "0644" {
		t.Errorf("SHADOW_PERMISSIONS = %+v, want open high with mode 0644", f)
	}
	if f := findByID(t, findings, "CFG:PASSWD_PERMISSIONS"); f.State != v1.FindingResolved {
		t.Errorf("PASSWD_PERMISSIONS = %+v, want resolved (0644 has no world-write bit)", f)
	}
	if f := findByID(t, findings, "CFG:SSHD_CONFIG_PERMISSIONS"); f.State != v1.FindingOpen || f.Evidence["mode"] != "0664" {
		t.Errorf("SSHD_CONFIG_PERMISSIONS = %+v, want open (0664 is group writable)", f)
	}
}

func TestLinuxConfigAuditSkipsUnreadableChecksAndResolvesAbsentSSHD(t *testing.T) {
	a := &linuxConfigAuditor{
		readFile: func(string) ([]byte, error) { return nil, errors.New("permission denied") },
		stat:     func(string) (os.FileInfo, error) { return nil, errors.New("permission denied") },
	}
	if got := a.Audit(context.Background()); len(got) != 0 {
		t.Fatalf("unreadable files produced %+v, want no findings", got)
	}

	absent := &linuxConfigAuditor{
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		stat:     func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
	}
	findings := absent.Audit(context.Background())
	if len(findings) != 3 {
		t.Fatalf("absent sshd findings = %d, want 3 resolved checks", len(findings))
	}
	for _, f := range findings {
		if f.State != v1.FindingResolved {
			t.Errorf("%s = %q, want resolved when sshd_config is absent", f.Identifier, f.State)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := a.Audit(ctx); got != nil {
		t.Errorf("cancelled audit returned %+v, want nil", got)
	}
}

func TestWindowsConfigAuditParsesTheScriptOutput(t *testing.T) {
	output := `{"firewall_checked":true,"firewall_disabled":["Domain","Private"],"smbv1_enabled":true,"guest_enabled":false,"defender_present":true,"defender_realtime":false,"uac_enabled":true}`
	a := &windowsConfigAuditor{run: func(context.Context, string) ([]byte, error) {
		return []byte(output), nil
	}}
	findings := a.Audit(context.Background())
	if len(findings) != 5 {
		t.Fatalf("findings = %d, want 5", len(findings))
	}
	if f := findByID(t, findings, "CFG:WIN_FIREWALL"); f.State != v1.FindingOpen || f.Evidence["disabled_profiles"] != "Domain,Private" {
		t.Errorf("WIN_FIREWALL = %+v, want open with both profiles", f)
	}
	if f := findByID(t, findings, "CFG:WIN_SMBV1"); f.State != v1.FindingOpen || f.Severity != v1.SeverityHigh {
		t.Errorf("WIN_SMBV1 = %+v, want open high", f)
	}
	if f := findByID(t, findings, "CFG:WIN_GUEST_ACCOUNT"); f.State != v1.FindingResolved {
		t.Errorf("WIN_GUEST_ACCOUNT = %+v, want resolved", f)
	}
	if f := findByID(t, findings, "CFG:WIN_DEFENDER_REALTIME"); f.State != v1.FindingOpen {
		t.Errorf("WIN_DEFENDER_REALTIME = %+v, want open", f)
	}
	if f := findByID(t, findings, "CFG:WIN_UAC"); f.State != v1.FindingResolved {
		t.Errorf("WIN_UAC = %+v, want resolved", f)
	}

	failed := &windowsConfigAuditor{run: func(context.Context, string) ([]byte, error) {
		return nil, errors.New("powershell unavailable")
	}}
	if got := failed.Audit(context.Background()); got != nil {
		t.Errorf("failed script produced %+v, want nil", got)
	}
}

type fakeConfigAuditor struct {
	findings []v1.Finding
	calls    int
}

func (f *fakeConfigAuditor) Audit(context.Context) []v1.Finding {
	f.calls++
	return f.findings
}

func TestConfigFindingsAreQueuedAndPolicyCanDisableThem(t *testing.T) {
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	collector := &fakeCollector{
		inventory: &v1.InventoryItem{ItemID: "inv-1", CollectedAt: at, ContentHash: "sha256:abc"},
	}
	auditor := &fakeConfigAuditor{findings: []v1.Finding{{
		ItemID: "cfg-1", Source: v1.SourceConfig, Identifier: "CFG:SSH_ROOT_LOGIN",
		Severity: v1.SeverityHigh, ObservedAt: at, State: v1.FindingOpen,
		Evidence: map[string]string{"directive": "PermitRootLogin", "value": "yes"},
	}}}
	a, err := New(Config{
		ServerURL:     "https://example.test",
		Logger:        quietLogger(),
		Collect:       true,
		Collector:     collector,
		ConfigAuditor: auditor,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	queued, err := a.queueCollection(context.Background())
	if err != nil {
		t.Fatalf("queueCollection: %v", err)
	}
	if queued != 2 || auditor.calls != 1 {
		t.Fatalf("queued = %d, auditor calls = %d, want 2 and 1", queued, auditor.calls)
	}
	batch := a.queue.batch(50)
	if len(batch.Findings) != 1 || batch.Findings[0].Identifier != "CFG:SSH_ROOT_LOGIN" || batch.Findings[0].Source != v1.SourceConfig {
		t.Fatalf("queued findings = %+v, want the configuration finding", batch.Findings)
	}

	a.configEnabled = false
	if _, err := a.queueCollection(context.Background()); err != nil {
		t.Fatalf("queueCollection with config disabled: %v", err)
	}
	if auditor.calls != 1 {
		t.Fatalf("auditor ran %d times, want it skipped when config is disabled", auditor.calls)
	}
}
