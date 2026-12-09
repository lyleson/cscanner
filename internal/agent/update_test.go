package agent

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

// testApprovalSHA is a fixture digest. No package is downloaded here: the update
// check is replaced, so only the handoff from the sync response is under test.
const testApprovalSHA = "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"

// The approved release the server sends in the sync response has to reach the
// update check. The check is the only place the approval is applied, so a gate
// that is wired but never fed would refuse nothing and look exactly like a
// repository with nothing new.
func TestSyncOnceHandsTheApprovedReleaseToTheUpdateCheck(t *testing.T) {
	var approved *update.Approval
	checks := 0
	srv := newFakeServer(t, func(call int) (int, any) {
		if call == 1 {
			return http.StatusOK, v1.SyncResponse{
				Protocol: v1.Version,
				Update: &v1.UpdateDirective{
					Channel: "stable", Release: "0.3.0", SHA256: testApprovalSHA,
				},
			}
		}
		return http.StatusOK, v1.SyncResponse{Protocol: v1.Version}
	})

	a, logs := newTestAgent(t, srv.srv.URL, Config{})
	a.checkApproved = func(_ context.Context, got *update.Approval) (*update.Staged, error) {
		checks++
		approved = got
		return nil, &update.Error{Code: update.CodeNotApproved, Detail: "refused by the test"}
	}

	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if checks != 1 {
		t.Fatalf("update checks = %d, want 1", checks)
	}
	if approved == nil || approved.Version != "0.3.0" || approved.SHA256 != testApprovalSHA {
		t.Fatalf("the update check got %+v, want the release the server approved", approved)
	}
	// The refusal is reported, which proves the check ran with that approval
	// rather than being skipped.
	if !strings.Contains(logs.String(), update.CodeNotApproved) {
		t.Errorf("the refusal is not in the agent's log:\n%s", logs.String())
	}

	// A server that approves nothing must hand the check no approval: the
	// repository alone decides then, so the gate is off instead of on.
	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second SyncOnce: %v", err)
	}
	if checks != 2 {
		t.Fatalf("update checks after the second sync = %d, want 2", checks)
	}
	if approved != nil {
		t.Errorf("the update check got %+v, want no approval when the server sends none", approved)
	}
}
