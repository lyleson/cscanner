package server

import (
	"encoding/json"
	"fmt"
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

	// The wave assignment hashes the device id with the rollout id, and the
	// rollout id is random, so a fixed device count can land almost all devices
	// in one wave. Add devices until the first wave has two (one to install and
	// one to report a failure) and the second wave has at least one.
	var offered, withheld []string
	for i := 0; len(offered) < 2 || len(withheld) == 0; i++ {
		if i >= 200 {
			t.Fatalf("offered %d devices, withheld from %d; want both waves populated", len(offered), len(withheld))
		}
		uuid := fmt.Sprintf("device-%03d", i)
		if out := syncAgent(t, srv, uuid, "stable", "0.2.0", nil); out.Update != nil {
			if out.Update.Release != "0.3.0" || out.Update.SHA256 != testApprovalSHA {
				t.Fatalf("%s got %+v, want the approved release", uuid, out.Update)
			}
			offered = append(offered, uuid)
		} else {
			withheld = append(withheld, uuid)
		}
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

// A wave can name a device and a group, and a wave that promotes on health waits
// until the wave before it reports the release.
func TestRolloutTargetsAGroupAndPromotesOnHealth(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)
	now := time.Now().UTC()
	if _, err := s.data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA, State: store.ReleaseApproved,
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}
	for _, uuid := range []string{"device-canary", "device-ring"} {
		syncAgent(t, srv, uuid, "stable", "0.2.0", nil)
	}
	group := `{"device_id":"device-ring","group":"ring-1"}`
	if resp, payload := post(t, srv, v1.PathDeviceGroup, group, adminAuth()); resp.StatusCode != http.StatusOK {
		t.Fatalf("group status = %d, want 200: %s", resp.StatusCode, payload)
	}

	roll := postRollout(t, srv, `{"channel":"stable","waves":[`+
		`{"percent":0,"device_ids":["device-canary"]},`+
		`{"percent":0,"groups":["ring-1"],"promote_on_health":true,"starts_after_seconds":1}]}`)
	if len(roll.Waves) != 2 {
		t.Fatalf("waves = %d, want 2", len(roll.Waves))
	}
	if strings.Join(roll.Waves[0].DeviceIDs, ",") != "device-canary" || roll.Waves[0].Percent != 0 {
		t.Fatalf("wave one = %+v, want the canary named and no share", roll.Waves[0])
	}
	if strings.Join(roll.Waves[1].Groups, ",") != "ring-1" || !roll.Waves[1].PromoteOnHealth {
		t.Fatalf("wave two = %+v, want the ring named and promoted on health", roll.Waves[1])
	}

	// The named device installs with its wave; the group waits for the clock
	// and then for the canary's health.
	if out := syncAgent(t, srv, "device-canary", "stable", "0.2.0", nil); out.Update == nil {
		t.Fatal("the wave that names the device did not offer it the release")
	}
	if out := syncAgent(t, srv, "device-ring", "stable", "0.2.0", nil); out.Update != nil {
		t.Fatalf("the ring got %+v before its wave started", out.Update)
	}

	time.Sleep(1100 * time.Millisecond)
	view := getRollout(t, srv, roll.ID)
	if view.Waves[1].State != "blocked" {
		t.Fatalf("wave two state = %q, want blocked until the canary reports", view.Waves[1].State)
	}
	if out := syncAgent(t, srv, "device-ring", "stable", "0.2.0", nil); out.Update != nil {
		t.Fatalf("the ring got %+v while its wave was blocked", out.Update)
	}

	// The canary reports the release, which promotes the ring.
	syncAgent(t, srv, "device-canary", "stable", "0.3.0", nil)
	view = getRollout(t, srv, roll.ID)
	if view.Waves[1].State != "active" {
		t.Fatalf("wave two state = %q, want active once the canary was healthy", view.Waves[1].State)
	}
	if out := syncAgent(t, srv, "device-ring", "stable", "0.2.0", nil); out.Update == nil || out.Update.Release != "0.3.0" {
		t.Fatalf("the promoted wave did not offer the release: %+v", out.Update)
	}
}

// A wave's maintenance window has an end the API shows and enforces: a plan
// whose window has already closed offers the release to nobody.
func TestRolloutWaveWindowClosesAndStopsOfferingTheRelease(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)
	now := time.Now().UTC()
	if _, err := s.data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA, State: store.ReleaseApproved,
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}
	if resp, _ := post(t, srv, v1.PathRollouts,
		`{"channel":"beta","waves":[{"percent":100,"window_seconds":-1}]}`, adminAuth()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative window status = %d, want 400", resp.StatusCode)
	}

	// The plan's window opened when the plan started, two hours ago, so it has
	// already closed by the time the fleet asks.
	startsAt := now.Add(-2 * time.Hour).Format(time.RFC3339)
	roll := postRollout(t, srv, `{"channel":"stable","starts_at":"`+startsAt+
		`","waves":[{"percent":100,"window_seconds":3600}]}`)
	if roll.Waves[0].WindowSeconds != 3600 || roll.Waves[0].WindowClosesAt == nil {
		t.Fatalf("wave = %+v, want a one-hour window and the time it closes", roll.Waves[0])
	}
	if !roll.Waves[0].WindowClosesAt.Equal(roll.StartsAt.Add(time.Hour)) {
		t.Errorf("window closes at %s, want %s", roll.Waves[0].WindowClosesAt, roll.StartsAt.Add(time.Hour))
	}

	if out := syncAgent(t, srv, "device-a", "stable", "0.2.0", nil); out.Update != nil {
		t.Fatalf("the device got %+v after the wave's window closed", out.Update)
	}
	if view := getRollout(t, srv, roll.ID); view.Waves[0].State != "closed" {
		t.Errorf("wave state = %q, want closed", view.Waves[0].State)
	}
}

// The console renders the release decisions and the rollouts beside the fleet,
// from the same progress the API reports, so an operator can review an approval
// and a wave's window without a script.
func TestConsoleShowsReleasesAndRollouts(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)

	// With nothing decided and nothing planned, both sections explain themselves.
	resp, page := getWith(t, srv, "/", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d, want 200", resp.StatusCode)
	}
	for _, want := range []string{"No release decisions yet", "No rollouts have been planned"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("empty console does not contain %q", want)
		}
	}

	now := time.Now().UTC()
	if _, err := s.data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.4.0", SHA256: testApprovalSHA,
		State: store.ReleaseApproved, DecidedBy: "admin", Reason: "pilot group",
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}

	// The plan's window opened two hours ago and closed an hour later, so the page
	// must show the wave as closed rather than as still offering the release.
	startsAt := now.Add(-2 * time.Hour).Format(time.RFC3339)
	roll := postRollout(t, srv, `{"channel":"stable","starts_at":"`+startsAt+
		`","waves":[{"percent":100,"window_seconds":3600}]}`)

	resp, page = getWith(t, srv, "/", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d, want 200", resp.StatusCode)
	}
	html := string(page)
	closes := roll.Waves[0].WindowClosesAt.UTC().Format("2006-01-02 15:04 MST")
	for _, want := range []string{
		"<h2>Releases</h2>", "<h2>Rollouts</h2>",
		"0.4.0", testApprovalSHA, "pilot group", "admin",
		roll.ID, "closed", "closes " + closes,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("console does not show %q", want)
		}
	}
	if strings.Contains(html, "<form") || strings.Contains(html, "<script") {
		t.Error("the console gained a form or a script; it is read-only")
	}

	// The page reuses the API's view, so the two surfaces report one wave state.
	_, api := getWith(t, srv, "/api/v1/admin/rollouts", viewerAuth())
	if !strings.Contains(string(api), `"state":"closed"`) {
		t.Errorf("the rollouts API does not report the closed wave: %s", api)
	}
}

// A device group is an administrative decision: a viewer cannot set one, and the
// change is audited before it applies.
func TestDeviceGroupIsAdminOnlyAndAudited(t *testing.T) {
	srv, _, path := newOperatorServerWith(t)
	syncAgent(t, srv, "device-a", "stable", "0.2.0", nil)

	group := `{"device_id":"device-a","group":"ring-1"}`
	if resp, _ := post(t, srv, v1.PathDeviceGroup, group, viewerAuth()); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer group status = %d, want 403", resp.StatusCode)
	}
	if resp, payload := post(t, srv, v1.PathDeviceGroup, group, adminAuth()); resp.StatusCode != http.StatusOK {
		t.Fatalf("group status = %d, want 200: %s", resp.StatusCode, payload)
	}
	if resp, _ := post(t, srv, v1.PathDeviceGroup, `{"device_id":"nope","group":"ring-1"}`, adminAuth()); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown device status = %d, want 404", resp.StatusCode)
	}
	if resp, _ := post(t, srv, v1.PathDeviceGroup, `{"device_id":"device-a","group":"not a group"}`, adminAuth()); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid group status = %d, want 400", resp.StatusCode)
	}
	if resp, payload := post(t, srv, v1.PathDeviceGroup, `{"device_id":"device-a","group":""}`, adminAuth()); resp.StatusCode != http.StatusOK || !strings.Contains(string(payload), `"group":""`) {
		t.Errorf("clearing the group = %d: %s", resp.StatusCode, payload)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the audit trail: %v", err)
	}
	trail := string(raw)
	for _, want := range []string{`"action":"device.group"`, `"target":"device-a"`} {
		if !strings.Contains(trail, want) {
			t.Errorf("the audit trail does not contain %s:\n%s", want, trail)
		}
	}
}
