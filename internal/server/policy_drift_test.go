package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cscanner/internal/policy"
	"cscanner/internal/protocol/v1"
)

// syncReportingPolicy performs one sync in which the agent reports the policy
// revision it holds, which is what the drift view compares with the offered one.
func syncReportingPolicy(t *testing.T, srv *httptest.Server, uuid, channel string, revision int64) {
	t.Helper()
	body, err := json.Marshal(v1.SyncRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID: uuid, Version: "0.4.0", Platform: "linux", Arch: "amd64",
			PolicyRevision: revision, Channel: channel,
		},
		SentAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("encoding the sync request: %v", err)
	}
	resp, err := http.Post(srv.URL+v1.PathSync, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(resp.Body)
		t.Fatalf("sync status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
}

type driftDevice struct {
	UUID           string `json:"uuid"`
	PolicyRevision int64  `json:"policy_revision"`
	PolicyOffered  *int64 `json:"policy_offered_revision"`
	PolicyState    string `json:"policy_state"`
}

func fetchDriftDevices(t *testing.T, srv *httptest.Server) (map[string]driftDevice, string) {
	t.Helper()
	resp, err := http.Get(srv.URL + v1.PathDevices)
	if err != nil {
		t.Fatalf("GET devices: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading devices: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET devices status = %d, want 200; body: %s", resp.StatusCode, raw)
	}
	var body struct {
		Devices []driftDevice `json:"devices"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decoding devices: %v", err)
	}
	out := make(map[string]driftDevice, len(body.Devices))
	for _, d := range body.Devices {
		out[d.UUID] = d
	}
	return out, string(raw)
}

func fetchConsole(t *testing.T, srv *httptest.Server, path string) string {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
	}
	return string(page)
}

// The device view compares the revision each device reports with the revision
// the server offers it: a device in a group with a group policy is compared
// with that policy, every other device with the fleet-wide policy. The console
// shows the state, and the filter narrows to the drifted devices.
func TestDeviceViewShowsPolicyDrift(t *testing.T) {
	srv, data := newTestServerWithStore(t)
	key, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSigningKey: %v", err)
	}
	publishTestPolicy(t, data, key, testPolicyJSON)                     // fleet revision 4
	publishTestGroupPolicy(t, data, key, testGroupPolicyJSON, "ring-a") // group revision 5

	syncReportingPolicy(t, srv, "dev-behind", "stable", 4)
	syncReportingPolicy(t, srv, "dev-current", "stable", 5)
	syncReportingPolicy(t, srv, "dev-ungrouped", "stable", 0)
	syncReportingPolicy(t, srv, "dev-left", "stable", 5)
	for id, group := range map[string]string{"dev-behind": "ring-a", "dev-current": "ring-a"} {
		if _, err := data.SetDeviceGroup(id, group); err != nil {
			t.Fatalf("SetDeviceGroup(%s): %v", id, err)
		}
	}

	devices, _ := fetchDriftDevices(t, srv)
	for _, tc := range []struct {
		uuid     string
		state    string
		reported int64
		offered  int64
	}{
		// In ring-a, offering group revision 5: one older, one equal.
		{"dev-behind", policyStateBehind, 4, 5},
		{"dev-current", policyStateCurrent, 5, 5},
		// No group: offered the fleet revision 4, and reports nothing yet.
		{"dev-ungrouped", policyStateBehind, 0, 4},
		// Holds a newer revision than the fleet policy it is offered.
		{"dev-left", policyStateAhead, 5, 4},
	} {
		d, ok := devices[tc.uuid]
		if !ok {
			t.Fatalf("device %s missing from the device view", tc.uuid)
		}
		if d.PolicyState != tc.state {
			t.Errorf("%s policy_state = %q, want %q", tc.uuid, d.PolicyState, tc.state)
		}
		if d.PolicyRevision != tc.reported {
			t.Errorf("%s reported policy_revision = %d, want %d", tc.uuid, d.PolicyRevision, tc.reported)
		}
		if d.PolicyOffered == nil || *d.PolicyOffered != tc.offered {
			t.Errorf("%s policy_offered_revision = %v, want %d", tc.uuid, d.PolicyOffered, tc.offered)
		}
	}

	page := fetchConsole(t, srv, "/")
	for _, want := range []string{
		`<th>Policy</th>`,
		`class="badge warn">behind</span>`,
		`reported 4 &middot; offered 5`,
		`reported 5 &middot; offered 4`,
		"Policy drift",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("console does not show %q", want)
		}
	}
	if strings.Contains(page, `<span class="badge">current</span>`) == false {
		t.Error("console does not mark a matching device as current")
	}

	filtered := fetchConsole(t, srv, "/?fleet=policy")
	if !strings.Contains(filtered, "Showing 3 of 4 devices") {
		t.Error("the policy drift filter did not narrow to the three drifted devices")
	}
	for _, want := range []string{"dev-behind", "dev-ungrouped", "dev-left"} {
		if !strings.Contains(filtered, want) {
			t.Errorf("policy drift filter does not show %s", want)
		}
	}
	if strings.Contains(filtered, "dev-current") {
		t.Error("policy drift filter shows dev-current, which is not drifted")
	}
}

// Without a published policy there is nothing to compare, so the state is
// "none" and no offered revision is reported rather than a made-up zero.
func TestPolicyDriftWithoutPublishedPolicy(t *testing.T) {
	srv, _ := newTestServerWithStore(t)
	syncReportingPolicy(t, srv, "dev-none", "stable", 0)

	devices, raw := fetchDriftDevices(t, srv)
	d := devices["dev-none"]
	if d.PolicyState != policyStateNone {
		t.Errorf("policy_state = %q, want %q", d.PolicyState, policyStateNone)
	}
	if d.PolicyOffered != nil {
		t.Errorf("policy_offered_revision = %d, want it absent without a published policy", *d.PolicyOffered)
	}
	if strings.Contains(raw, `"policy_offered_revision"`) {
		t.Error("the device view carries policy_offered_revision without a published policy")
	}
	if page := fetchConsole(t, srv, "/"); !strings.Contains(page, "no policy") {
		t.Error("the console does not say that no policy is published")
	}
}
