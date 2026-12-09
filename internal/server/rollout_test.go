package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// postRollout plans a rollout and returns the recorded one.
func postRollout(t *testing.T, srv *httptest.Server, body string) v1.RolloutView {
	t.Helper()
	resp, payload := post(t, srv, v1.PathRollouts, body, adminAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("rollout status = %d, want 201: %s", resp.StatusCode, payload)
	}
	var out v1.RolloutResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding the rollout: %v; body: %s", err, payload)
	}
	return out.Rollout
}

// getRollout reads one rollout with its progress.
func getRollout(t *testing.T, srv *httptest.Server, id string) v1.RolloutView {
	t.Helper()
	resp, payload := getWith(t, srv, v1.PathRolloutPrefix+id, viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollout status = %d, want 200: %s", resp.StatusCode, payload)
	}
	var out v1.RolloutResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding the rollout: %v; body: %s", err, payload)
	}
	return out.Rollout
}

// A rollout offers the approved release to the devices whose wave has started,
// and withholds it from the rest; its progress and failure review are the fleet's
// own reports, per wave.
func TestRolloutGatesTheChannelByWaveAndReportsProgress(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)
	data := s.data
	now := time.Now().UTC()
	if _, err := data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA, State: store.ReleaseApproved,
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}

	roll := postRollout(t, srv, `{"channel":"stable","waves":[{"percent":50},{"percent":50,"starts_after_seconds":3600}]}`)
	if roll.Release != "0.3.0" || roll.SHA256 != testApprovalSHA || roll.State != "active" {
		t.Fatalf("rollout = %+v, want the channel's approved release, active", roll)
	}
	if len(roll.Waves) != 2 || roll.Waves[1].State != "pending" || roll.Waves[1].StartsAfterSeconds != 3600 {
		t.Fatalf("waves = %+v, want the second wave pending an hour out", roll.Waves)
	}
	if resp, payload := getWith(t, srv, v1.PathRollouts, viewerAuth()); resp.StatusCode != http.StatusOK ||
		!strings.Contains(string(payload), roll.ID) {
		t.Fatalf("list status = %d: %s", resp.StatusCode, payload)
	}

	var offered, withheld []string
	for i := 0; i < 10; i++ {
		uuid := "device-" + string(rune('a'+i))
		if out := syncAgent(t, srv, uuid, "stable", "0.2.0", nil); out.Update != nil {
			if out.Update.Release != "0.3.0" || out.Update.SHA256 != testApprovalSHA {
				t.Fatalf("%s got %+v, want the approved release", uuid, out.Update)
			}
			offered = append(offered, uuid)
		} else {
			withheld = append(withheld, uuid)
		}
	}
	if len(offered) == 0 || len(withheld) == 0 {
		t.Fatalf("offered %d devices, withheld from %d; want both waves populated", len(offered), len(withheld))
	}

	// One device in the first wave installs the release; another reports that
	// its update failed. Both are what the wave's progress shows.
	syncAgent(t, srv, offered[0], "stable", "0.3.0", nil)
	syncAgent(t, srv, offered[1], "stable", "0.2.0", []v1.LogEntry{{
		ItemID: "log-1", Level: "error", Module: "update", At: time.Now().UTC(),
		Message: "update check failed (update_verify_failed): the origin returned a tampered target",
	}})

	view := getRollout(t, srv, roll.ID)
	if len(view.Waves) != 2 {
		t.Fatalf("waves = %d, want 2", len(view.Waves))
	}
	first := view.Waves[0]
	if first.State != "active" || first.Devices != len(offered) || first.Completed != 1 {
		t.Errorf("wave one = %+v, want %d devices, 1 completed, active", first, len(offered))
	}
	if len(first.Failed) != 1 || first.Failed[0].DeviceID != offered[1] {
		t.Fatalf("failed = %+v, want the device that reported the failure", first.Failed)
	}
	if !strings.Contains(first.Failed[0].Message, "tampered target") {
		t.Errorf("failure = %q, want the endpoint's own report", first.Failed[0].Message)
	}
	if second := view.Waves[1]; second.State != "pending" || second.Devices != len(withheld) {
		t.Errorf("wave two = %+v, want %d devices and a window that has not opened", second, len(withheld))
	}
}

// A rollout is an administrative decision: a viewer may read plans and progress,
// only an admin plans one or halts it, the change is audited before it applies,
// and it needs an approved release to narrow.
func TestRolloutDecisionsAreAdminOnlyAndAudited(t *testing.T) {
	srv, path := newOperatorServer(t)

	// A channel with nothing approved has no pointer to narrow.
	if resp, _ := post(t, srv, v1.PathRollouts, `{"channel":"stable","waves":[{"percent":100}]}`, adminAuth()); resp.StatusCode != http.StatusConflict {
		t.Fatalf("plan for an unapproved channel status = %d, want 409", resp.StatusCode)
	}
	approve := `{"channel":"stable","release":"0.3.0","sha256":"` + testApprovalSHA + `"}`
	if resp, body := post(t, srv, v1.PathReleases, approve, adminAuth()); resp.StatusCode != http.StatusCreated {
		t.Fatalf("approving: %d %s", resp.StatusCode, body)
	}

	plan := `{"channel":"stable","waves":[{"percent":10},{"percent":90,"starts_after_seconds":600}]}`
	if resp, _ := post(t, srv, v1.PathRollouts, plan, viewerAuth()); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer plan status = %d, want 403", resp.StatusCode)
	}
	roll := postRollout(t, srv, plan)
	if roll.CreatedBy == "" {
		t.Error("the rollout does not name the account that planned it")
	}
	// A malformed plan and a second live plan are both refused.
	if resp, _ := post(t, srv, v1.PathRollouts, `{"channel":"stable","waves":[]}`, adminAuth()); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("plan without waves status = %d, want 400", resp.StatusCode)
	}
	if resp, _ := post(t, srv, v1.PathRollouts, plan, adminAuth()); resp.StatusCode != http.StatusConflict {
		t.Errorf("second plan status = %d, want 409", resp.StatusCode)
	}

	// Halting withholds the release from the whole channel, and cancelling ends
	// the plan.
	halt := `{"state":"halted","reason":"endpoints failed their health check"}`
	resp, body := post(t, srv, v1.PathRolloutPrefix+roll.ID, halt, adminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("halt status = %d, want 200: %s", resp.StatusCode, body)
	}
	var out v1.RolloutResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decoding the halt: %v", err)
	}
	if out.Rollout.State != "halted" {
		t.Errorf("state = %q, want halted", out.Rollout.State)
	}
	if resp, _ := post(t, srv, v1.PathRolloutPrefix+roll.ID, `{"state":"cancelled"}`, adminAuth()); resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel status = %d, want 200", resp.StatusCode)
	}
	if resp, _ := post(t, srv, v1.PathRolloutPrefix+roll.ID, `{"state":"active"}`, adminAuth()); resp.StatusCode != http.StatusConflict {
		t.Errorf("resuming a cancelled rollout status = %d, want 409", resp.StatusCode)
	}
	if resp, _ := post(t, srv, v1.PathRolloutPrefix+"no-such-rollout", `{"state":"halted"}`, adminAuth()); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown rollout status = %d, want 404", resp.StatusCode)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the audit trail: %v", err)
	}
	trail := string(raw)
	for _, want := range []string{
		`"action":"rollout.start"`,
		`"action":"rollout.halt"`,
		`"action":"rollout.cancel"`,
		`"target":"` + roll.ID + `"`,
		`"outcome":"refused"`,
	} {
		if !strings.Contains(trail, want) {
			t.Errorf("the audit trail does not contain %s:\n%s", want, trail)
		}
	}
}
