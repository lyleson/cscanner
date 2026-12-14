package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

func testRequest() *v1.SyncRequest {
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	return &v1.SyncRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID:     "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab",
			Version:  "1.2.0",
			Platform: "windows",
			Arch:     "amd64",
			Channel:  "stable",
		},
		SentAt: at,
		Queue:  v1.QueueState{Pressure: v1.PressureNormal},
		Inventory: []v1.InventoryItem{{
			ItemID:      "inv-1",
			CollectedAt: at,
			ContentHash: "sha256:abc",
			OS:          &v1.OSInfo{Name: "Windows 11 Pro", Release: "23H2", Build: "22631", Revision: "4460"},
			Software:    []v1.SoftwareItem{{Name: "7-Zip", Version: "23.01"}},
		}},
		Findings: []v1.Finding{{
			ItemID:     "f-1",
			Source:     v1.SourcePatch,
			Identifier: "KB5044277",
			Severity:   v1.SeverityCritical,
			ObservedAt: at,
			State:      v1.FindingOpen,
			Evidence:   map[string]string{"superseded_chain": "KB5044277"},
		}},
		Patch: []v1.PatchState{{
			ItemID:      "p-1",
			Kind:        v1.PatchKindKB,
			CollectedAt: at,
			OS:          &v1.OSInfo{Name: "Windows 11 Pro", Build: "22631"},
			Products:    []string{"Windows 11 Pro 23H2"},
			Installed:   []string{"KB5034439"},
			Missing:     []string{"KB5044277"},
			Complete:    true,
		}},
		Logs: []v1.LogEntry{{ItemID: "l-1", Level: "info", Module: "inventory", At: at, Message: "collected"}},
	}
}

func TestApplyStoresDeviceAndPersists(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Reopening must return exactly what was written.
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	devices := reopened.Devices()
	if len(devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(devices))
	}
	d := devices[0]
	if d.UUID != "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab" {
		t.Errorf("uuid = %q", d.UUID)
	}
	if !d.LastSeen.Equal(now) {
		t.Errorf("last_seen = %v, want %v", d.LastSeen, now)
	}
	if d.OS == nil || d.OS.Release != "23H2" || d.OS.Revision != "4460" {
		t.Errorf("os = %+v, want the release and revision preserved", d.OS)
	}
	if d.SoftwareCount != 1 {
		t.Errorf("software_count = %d, want 1", d.SoftwareCount)
	}
	if d.Patch == nil || d.Patch.Missing != 1 || !d.Patch.Complete {
		t.Errorf("patch = %+v, want complete with one missing", d.Patch)
	}
	if d.OpenFindings != 1 || len(d.Findings) != 1 {
		t.Errorf("findings = %+v, want one open", d.Findings)
	}

	// The document must not be world-readable. Windows does not model POSIX
	// permission bits (chmod only toggles the read-only attribute), so the
	// assertion is only meaningful on the Unix agents and servers.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "state.json"))
		if err != nil {
			t.Fatalf("stat state.json: %v", err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("state.json permissions = %o, want no group/other access", perm)
		}
	}
}

func TestApplyIsIdempotentOnItemID(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)

	for i := 0; i < 3; i++ {
		accepted, _, err := s.Apply(testRequest(), now, nil)
		if err != nil {
			t.Fatalf("Apply %d: %v", i, err)
		}
		if len(accepted) != 4 {
			t.Fatalf("accepted = %v, want 4 items", accepted)
		}
	}

	d := s.Devices()[0]
	if d.Syncs != 3 {
		t.Errorf("syncs = %d, want 3", d.Syncs)
	}
	if len(d.Findings) != 1 {
		t.Errorf("findings = %d, want 1 (replays must not duplicate)", len(d.Findings))
	}
}

func TestFindingUpsertUpdatesOneRecord(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	req := testRequest()
	req.Findings[0].ItemID = "f-2"
	req.Findings[0].Severity = v1.SeverityHigh
	req.Findings[0].State = v1.FindingResolved
	if _, _, err := s.Apply(req, now.Add(time.Hour), nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	d := s.Devices()[0]
	if len(d.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 for the same source+identifier", len(d.Findings))
	}
	f := d.Findings[0]
	if f.Severity != v1.SeverityHigh || f.State != v1.FindingResolved {
		t.Errorf("finding = %+v, want the update applied", f)
	}
	if d.OpenFindings != 0 {
		t.Errorf("open_findings = %d, want 0", d.OpenFindings)
	}
}

func TestPatchOutOfOrderIsIgnored(t *testing.T) {
	s := NewMemory()
	newer := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	current := testRequest()
	current.Patch[0].CollectedAt = newer
	if _, _, err := s.Apply(current, newer, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	old := testRequest()
	old.Patch[0].ItemID = "p-0"
	old.Patch[0].CollectedAt = newer.Add(-2 * time.Hour)
	old.Patch[0].Missing = []string{"KB0000000", "KB1111111", "KB2222222"}
	if _, _, err := s.Apply(old, newer.Add(time.Minute), nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	p := s.Devices()[0].Patch
	if p == nil {
		t.Fatal("patch is nil")
	}
	if p.Missing != 1 {
		t.Errorf("missing = %d, want the newer collection to survive", p.Missing)
	}
}

func TestIncompleteAssessmentIsVisibleNotClean(t *testing.T) {
	s := NewMemory()
	req := testRequest()
	req.Patch[0].Complete = false
	req.Patch[0].IncompleteReasons = []string{"wua_search_failed"}
	req.Patch[0].Missing = nil

	if _, _, err := s.Apply(req, time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC), nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	totals := s.Totals()
	if totals.IncompletePatches != 1 {
		t.Errorf("incomplete_assessments = %d, want 1", totals.IncompletePatches)
	}
	d := s.Devices()[0]
	if d.Patch == nil || d.Patch.Complete {
		t.Fatalf("patch = %+v, want an incomplete assessment", d.Patch)
	}
	if len(d.Patch.IncompleteReasons) != 1 || d.Patch.IncompleteReasons[0] != "wua_search_failed" {
		t.Errorf("reasons = %v, want the reported reason preserved", d.Patch.IncompleteReasons)
	}
}

func TestUnchangedInventoryKeepsSnapshot(t *testing.T) {
	s := NewMemory()
	first := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)
	if _, _, err := s.Apply(testRequest(), first, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	before := s.Devices()[0].InventoryAt
	if before == nil {
		t.Fatal("inventory_at is nil")
	}

	req := testRequest()
	for i := range req.Inventory {
		req.Inventory[i].ItemID = "inv-2"
	}
	if _, _, err := s.Apply(req, first.Add(time.Hour), nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	after := s.Devices()[0].InventoryAt
	if after == nil || !after.Equal(*before) {
		t.Errorf("inventory_at = %v, want unchanged %v for identical content", after, before)
	}
}

// finding is an assessment finding as the patch package emits it.
func finding(id string, at time.Time) v1.Finding {
	return v1.Finding{
		ItemID:     "patch/" + id,
		Source:     v1.SourcePatch,
		Identifier: id,
		Severity:   v1.SeverityHigh,
		ObservedAt: at,
		State:      v1.FindingOpen,
	}
}

// Assessment is derived and stored by the same write that ingests the batch: a
// reopened store already holds it, so there is no second write to lose. A
// complete assessment replaces the set, keeping first_seen per finding.
func TestApplyStoresAssessmentInTheSameWrite(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	first := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)
	observed := first
	assess := func(*v1.PatchState) ([]v1.Finding, bool) {
		return []v1.Finding{finding("KB:A", observed), finding("KB:B", observed)}, true
	}
	if _, _, err := s.Apply(testRequest(), first, assess); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := len(reopened.Devices()[0].Findings); got != 3 {
		t.Fatalf("findings after reopen = %d, want the agent finding plus two assessment findings in one write", got)
	}

	later := first.Add(24 * time.Hour)
	observed = later
	assessOne := func(*v1.PatchState) ([]v1.Finding, bool) {
		return []v1.Finding{finding("KB:A", later)}, true
	}
	if _, _, err := s.Apply(testRequest(), later, assessOne); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	d := s.Devices()[0]
	if len(d.Findings) != 2 {
		t.Fatalf("findings = %d, want the agent finding plus one assessment finding", len(d.Findings))
	}
	if d.OpenFindings != 2 {
		t.Errorf("open_findings = %d, want both counted", d.OpenFindings)
	}
	for _, f := range d.Findings {
		if f.Identifier != "KB:A" {
			continue
		}
		if !f.FirstSeen.Equal(first) {
			t.Errorf("first_seen = %v, want %v preserved across assessments", f.FirstSeen, first)
		}
		if !f.LastSeen.Equal(later) {
			t.Errorf("last_seen = %v, want %v", f.LastSeen, later)
		}
		return
	}
	t.Error("KB:A is missing after the second assessment")
}

// An incomplete assessment reports ok=false, and the store keeps the findings
// the last complete one produced (ARCHITECTURE.md §6.1.4).
func TestIncompleteAssessmentKeepsStoredFindings(t *testing.T) {
	s := NewMemory()
	first := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)
	assess := func(*v1.PatchState) ([]v1.Finding, bool) {
		return []v1.Finding{finding("KB:A", first)}, true
	}
	if _, _, err := s.Apply(testRequest(), first, assess); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	incomplete := func(*v1.PatchState) ([]v1.Finding, bool) { return nil, false }
	if _, _, err := s.Apply(testRequest(), first.Add(time.Hour), incomplete); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	for _, f := range s.Devices()[0].Findings {
		if f.Identifier == "KB:A" {
			return
		}
	}
	t.Error("KB:A was resolved by an incomplete assessment")
}

// Enrollment spends the token and records the identity in one write, so a
// single-use token stays single-use and a revoked identity stays revoked.
func TestEnrollDeviceSpendsTokenOnceAndRevokes(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	enroll := func(deviceID, tokenHash string) error {
		return s.EnrollDevice(Enrollment{
			DeviceID:  deviceID,
			TokenHash: tokenHash,
			Agent:     v1.AgentInfo{Platform: "windows", Arch: "amd64", Version: "1.2.0", Channel: "stable"},
			Identity: Identity{
				Fingerprint: "sha256:abc",
				Serial:      "1",
				IssuedAt:    now,
				ExpiresAt:   now.Add(365 * 24 * time.Hour),
			},
		}, now)
	}
	if err := enroll("device-1", "sha256:token"); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	if err := enroll("device-2", "sha256:token"); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("second enrollment with a spent token = %v, want ErrTokenUsed", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	identity, ok := reopened.Identity("device-1")
	if !ok {
		t.Fatal("the issued identity was not persisted")
	}
	if identity.Epoch != 1 || identity.Revoked() {
		t.Errorf("identity = %+v, want epoch 1 and not revoked", identity)
	}
	if _, ok := reopened.Identity("device-2"); ok {
		t.Error("a refused enrollment created a device")
	}
	if view := reopened.Devices()[0].Identity; view == nil || view.Revoked || view.RevokedAt != nil {
		t.Errorf("identity view = %+v, want an unrevoked identity with no revocation time", view)
	}

	at, err := reopened.Revoke("device-1", "replaced", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if at.IsZero() {
		t.Error("revocation time is zero")
	}

	identity, _ = reopened.Identity("device-1")
	if !identity.Revoked() || identity.RevokedReason != "replaced" {
		t.Errorf("identity = %+v, want it revoked with the reason kept", identity)
	}
	if view := reopened.Devices()[0].Identity; view == nil || !view.Revoked || view.RevokedAt == nil {
		t.Errorf("identity view = %+v, want the revocation exposed", view)
	}
	if _, err := reopened.Revoke("device-9", "", now); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("revoking an unknown device = %v, want ErrUnknownDevice", err)
	}
}

func TestOpenRejectsUnknownSchema(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"schema_version": 99, "devices": {}}`), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open accepted an unknown schema version")
	}
}

func TestFailedWriteRollsBack(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Make the directory unwritable so the atomic rename cannot succeed. On
	// Windows a directory's mode does not prevent writes, so skip there.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skipf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, _, err := s.Apply(testRequest(), time.Now().UTC(), nil); err == nil {
		t.Skip("the filesystem ignored the read-only directory; rollback not exercised")
	}
	if devices := s.Devices(); len(devices) != 0 {
		t.Errorf("devices after a failed write = %d, want 0 (state must roll back)", len(devices))
	}
}

// Endpoint storage pressure is reported on every sync and kept with the device,
// so an operator sees a full queue instead of only the agent's own log
// (AGENT_SPEC.md §7.2).
func TestQueuePressureIsStoredWithTheDevice(t *testing.T) {
	s := NewMemory()
	req := testRequest()
	oldest := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	req.Queue = v1.QueueState{Depth: 12, OldestAt: &oldest, Pressure: v1.PressureOverHard}

	if _, _, err := s.Apply(req, time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC), nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	q := s.Devices()[0].Queue
	if q == nil {
		t.Fatal("queue state was not stored with the device")
	}
	if q.Depth != 12 || q.Pressure != v1.PressureOverHard {
		t.Errorf("queue = %+v, want depth 12 and pressure %q", q, v1.PressureOverHard)
	}
	if q.OldestAt == nil || !q.OldestAt.Equal(oldest) {
		t.Errorf("queue.oldest_at = %v, want %v", q.OldestAt, oldest)
	}
}

func TestOpenRejectsTruncatedState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, stateFileName)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("empty state would reset enrollment and revocation history")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatal("Open replaced damaged state")
	}
}
