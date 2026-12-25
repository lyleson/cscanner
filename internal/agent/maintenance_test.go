package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

func activateWindowPolicy(t *testing.T, a *Agent, revision int64, window string) {
	t.Helper()
	doc := fmt.Sprintf(`{"schema_version":1,"revision":%d,"maintenance_window":%s}`, revision, window)
	raw := json.RawMessage(doc)
	if err := a.activatePolicy(&activePolicy{Revision: revision, SchemaVersion: 1, Document: raw, Signature: "sig", AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("activatePolicy: %v", err)
	}
}

func TestPolicyMaintenanceWindowGatesJobs(t *testing.T) {
	at := time.Now().UTC()
	collector := &fakeCollector{
		inventory: &v1.InventoryItem{ItemID: "inv", CollectedAt: at, ContentHash: "sha256:x"},
	}
	a, err := New(Config{
		ServerURL: "https://example.test",
		Collect:   true,
		Collector: collector,
		Logger:    quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	job := v1.Job{ID: "job-m", Kind: v1.JobKindCollect, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), Deadline: at.Add(2 * time.Hour)}

	// A policy window that has not opened yet keeps the job pending.
	activateWindowPolicy(t, a, 2, fmt.Sprintf(`{"not_before":%q,"not_after":%q}`, at.Add(time.Hour).Format(time.RFC3339), at.Add(2*time.Hour).Format(time.RFC3339)))
	if ran := a.runJobs(context.Background(), []v1.Job{job}); ran != 0 {
		t.Fatalf("a job ran before the policy window opened: %d", ran)
	}

	// An open policy window lets the job run.
	activateWindowPolicy(t, a, 3, fmt.Sprintf(`{"not_before":%q,"not_after":%q}`, at.Add(-time.Hour).Format(time.RFC3339), at.Add(time.Hour).Format(time.RFC3339)))
	if ran := a.runJobs(context.Background(), []v1.Job{job}); ran != 1 {
		t.Fatalf("a job did not run inside the policy window: %d", ran)
	}

	// A policy window that has closed keeps a later job pending.
	job2 := v1.Job{ID: "job-m2", Kind: v1.JobKindCollect, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), Deadline: at.Add(2 * time.Hour)}
	activateWindowPolicy(t, a, 4, fmt.Sprintf(`{"not_before":%q,"not_after":%q}`, at.Add(-2*time.Hour).Format(time.RFC3339), at.Add(-time.Hour).Format(time.RFC3339)))
	if ran := a.runJobs(context.Background(), []v1.Job{job2}); ran != 0 {
		t.Fatalf("a job ran after the policy window closed: %d", ran)
	}
}

func TestPolicyMaintenanceWindowGatesUpdates(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)

	a, logs := newTestAgent(t, "https://example.test", Config{})
	checks := 0
	a.checkApproved = func(_ context.Context, got *update.Approval) (*update.Staged, error) {
		checks++
		return nil, nil
	}

	// A policy window that has not opened blocks the update and is reported once.
	activateWindowPolicy(t, a, 2, fmt.Sprintf(`{"not_before":%q,"not_after":%q}`, future.Format(time.RFC3339), future.Add(time.Hour).Format(time.RFC3339)))
	a.checkForUpdate(context.Background(), nil)
	a.checkForUpdate(context.Background(), nil)
	if checks != 0 {
		t.Fatalf("update checks = %d, want 0 while the window is closed", checks)
	}
	if got := strings.Count(logs.String(), "update blocked (window)"); got != 1 {
		t.Fatalf("blocked reports = %d, want 1 (deduplicated)", got)
	}

	// The release's own not_before blocks it even with an open policy window.
	activateWindowPolicy(t, a, 3, `null`)
	dir := &v1.UpdateDirective{Channel: "stable", Release: "0.3.0", SHA256: testApprovalSHA, NotBefore: future}
	a.checkForUpdate(context.Background(), dir)
	if checks != 0 {
		t.Fatalf("update checks = %d, want 0 before the release not_before", checks)
	}

	// With an open window and a past not_before, the check runs.
	activateWindowPolicy(t, a, 4, `null`)
	dir.NotBefore = time.Now().UTC().Add(-time.Hour)
	a.checkForUpdate(context.Background(), dir)
	if checks != 1 {
		t.Fatalf("update checks = %d, want 1 once the window is open", checks)
	}
}

func TestPolicyMaintenanceWindowClears(t *testing.T) {
	at := time.Now().UTC()
	a, _ := newTestAgent(t, "https://example.test", Config{})
	activateWindowPolicy(t, a, 2, fmt.Sprintf(`{"not_before":%q,"not_after":%q}`, at.Add(time.Hour).Format(time.RFC3339), at.Add(2*time.Hour).Format(time.RFC3339)))
	if a.maintenanceWindowOpen(time.Now().UTC()) {
		t.Fatal("window should be closed before not_before")
	}
	// clear by activating a policy without the field
	raw := json.RawMessage(`{"schema_version":1,"revision":3}`)
	if err := a.activatePolicy(&activePolicy{Revision: 3, SchemaVersion: 1, Document: raw, Signature: "sig", AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("activatePolicy: %v", err)
	}
	if !a.maintenanceNotBefore.IsZero() || !a.maintenanceNotAfter.IsZero() {
		t.Fatalf("maintenance window not cleared: %v..%v", a.maintenanceNotBefore, a.maintenanceNotAfter)
	}
	if !a.maintenanceWindowOpen(time.Now().UTC()) {
		t.Fatal("window should be open after clearing")
	}
}
