package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"cscanner/internal/audit"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// A group-scoped account sees only its own devices: the device view and the
// console are filtered and their totals cover only those devices, while a
// fleet-wide view that can name other devices is refused and recorded.
func TestGroupScopedAccountsSeeOnlyTheirDevices(t *testing.T) {
	srv, s, path := newOperatorServerWith(t)
	syncAgent(t, srv, "device-ring-a", "stable", "0.2.0", nil)
	syncAgent(t, srv, "device-ring-b", "stable", "0.2.0", nil)
	for id, group := range map[string]string{"device-ring-a": "ring-a", "device-ring-b": "ring-b"} {
		if _, err := s.data.SetDeviceGroup(id, group); err != nil {
			t.Fatalf("SetDeviceGroup(%s): %v", id, err)
		}
	}

	// A scoped viewer reads its own device and nothing else.
	resp, payload := getWith(t, srv, "/api/v1/devices", scopedViewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped viewer devices status = %d; body: %s", resp.StatusCode, payload)
	}
	var view struct {
		Totals  struct{ Devices int } `json:"totals"`
		Devices []struct {
			UUID  string `json:"uuid"`
			Group string `json:"group"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(payload, &view); err != nil {
		t.Fatalf("decoding devices: %v", err)
	}
	if view.Totals.Devices != 1 || len(view.Devices) != 1 || view.Devices[0].UUID != "device-ring-a" {
		t.Fatalf("scoped devices = %+v, want only device-ring-a and totals over it", view)
	}
	if view.Devices[0].Group != "ring-a" {
		t.Errorf("device group = %q, want ring-a", view.Devices[0].Group)
	}

	// An unrestricted viewer still sees the whole fleet.
	resp, payload = getWith(t, srv, "/api/v1/devices", viewerAuth())
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(payload), "device-ring-b") {
		t.Fatalf("unscoped devices status = %d; body: %s", resp.StatusCode, payload)
	}

	// The console is filtered too and hides the fleet-wide sections.
	resp, page := getWith(t, srv, "/", scopedViewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped console status = %d; body: %s", resp.StatusCode, page)
	}
	if !strings.Contains(string(page), "device-ring-a") || strings.Contains(string(page), "device-ring-b") {
		t.Errorf("the scoped console does not show only its own device")
	}
	if !strings.Contains(string(page), "This account is scoped to its device groups or listed devices") {
		t.Errorf("the scoped console does not say the view is scoped")
	}
	if !strings.Contains(string(page), "group <span") {
		t.Errorf("the console does not show the device group")
	}
	for _, hidden := range []string{`id="releases"`, `id="rollouts"`, `id="audit"`} {
		if strings.Contains(string(page), hidden) {
			t.Errorf("the scoped console still renders the fleet-wide section %s", hidden)
		}
	}

	// Fleet-wide reads that can name devices outside the groups are refused.
	for _, p := range []string{
		v1.PathReleases, v1.PathRollouts, v1.PathRolloutPrefix + "any-id",
		v1.PathAudit, v1.PathVulnIntel,
	} {
		resp, body := getWith(t, srv, p, scopedViewerAuth())
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("scoped viewer %s status = %d, want 403; body: %s", p, resp.StatusCode, body)
			continue
		}
		assertErrorCode(t, body, protocol.CodeForbidden)
	}
	records := readTrail(t, path)
	refused, ok := findRecord(records, testScopedViewerUser, audit.ActionAccessRefused, audit.OutcomeRefused)
	if !ok {
		t.Fatalf("no access.refused record for %s: %+v", testScopedViewerUser, records)
	}
	if refused.Role != "viewer" || refused.Target == "" {
		t.Errorf("access.refused record = %+v, want the viewer role and the refused path", refused)
	}

	// The unrestricted viewer can still read those views.
	for _, p := range []string{v1.PathReleases, v1.PathRollouts, v1.PathAudit, v1.PathVulnIntel} {
		if resp, body := getWith(t, srv, p, viewerAuth()); resp.StatusCode != http.StatusOK {
			t.Errorf("viewer %s status = %d, want 200; body: %s", p, resp.StatusCode, body)
		}
	}
}

// A group-scoped admin may act on its own devices only. A device outside its
// groups, a move into another group, and every fleet-wide decision are refused
// with 403 and recorded; the same action inside its groups succeeds.
func TestGroupScopedAdminIsLimitedToItsGroups(t *testing.T) {
	srv, s, path := newOperatorServerWith(t)
	syncAgent(t, srv, "device-ring-a", "stable", "0.2.0", nil)
	syncAgent(t, srv, "device-ring-b", "stable", "0.2.0", nil)
	for id, group := range map[string]string{"device-ring-a": "ring-a", "device-ring-b": "ring-b"} {
		if _, err := s.data.SetDeviceGroup(id, group); err != nil {
			t.Fatalf("SetDeviceGroup(%s): %v", id, err)
		}
	}

	// Acting on another group's device is refused.
	resp, payload := post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"device-ring-b","group":"ring-b"}`, scopedAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("scoped admin other-group status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeForbidden)

	// Moving its own device out of its scope is refused.
	resp, payload = post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"device-ring-a","group":"ring-b"}`, scopedAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("scoped admin move-out status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeForbidden)
	resp, payload = post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"device-ring-a","group":""}`, scopedAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("scoped admin ungroup status = %d, want 403; body: %s", resp.StatusCode, payload)
	}

	// Acting within its own group succeeds.
	resp, payload = post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"device-ring-a","group":"ring-a"}`, scopedAdminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped admin own-group status = %d, want 200; body: %s", resp.StatusCode, payload)
	}

	// Fleet-wide decisions are refused for a scoped account.
	fleet := []struct {
		path string
		body string
	}{
		{v1.PathReleases, `{"channel":"stable","release":"0.3.0","sha256":"` + testApprovalSHA + `"}`},
		{v1.PathRollouts, `{"channel":"stable","waves":[{"percent":100}]}`},
		{v1.PathVulnIntelRefresh, `{}`},
	}
	for _, tc := range fleet {
		resp, payload = post(t, srv, tc.path, tc.body, scopedAdminAuth())
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("scoped admin %s status = %d, want 403; body: %s", tc.path, resp.StatusCode, payload)
			continue
		}
		assertErrorCode(t, payload, protocol.CodeForbidden)
	}
	// The unscoped admin can still approve the release.
	if resp, payload := post(t, srv, v1.PathReleases,
		`{"channel":"stable","release":"0.3.0","sha256":"`+testApprovalSHA+`"}`, adminAuth()); resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin release status = %d, want 201; body: %s", resp.StatusCode, payload)
	}

	records := readTrail(t, path)
	for _, want := range []struct {
		action string
		target string
		detail string
	}{
		{audit.ActionDeviceGroup, "device-ring-b", "outside the account's scope"},
		{audit.ActionDeviceGroup, "device-ring-a", "new group is outside"},
		{audit.ActionReleaseApprove, "stable/0.3.0", "fleet-wide action"},
		{audit.ActionRolloutStart, "stable", "fleet-wide action"},
		{audit.ActionVulnIntelRefresh, "all feeds", "fleet-wide action"},
	} {
		found := false
		for _, rec := range records {
			if rec.Actor == testScopedAdminUser && rec.Action == want.action &&
				rec.Outcome == audit.OutcomeRefused &&
				(want.target == "" || rec.Target == want.target) &&
				strings.Contains(rec.Detail, want.detail) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no refused %s record for %s with detail %q: %+v",
				want.action, testScopedAdminUser, want.detail, records)
		}
	}
}

// A device-scoped account sees and acts on only the listed devices: its device
// view and console are filtered, acting on another device or on the fleet is
// refused with 403 and recorded, and the action on its own device succeeds.
func TestDeviceScopedAccountsSeeOnlyTheirDevices(t *testing.T) {
	srv, _, path := newOperatorServerWith(t)
	syncAgent(t, srv, "device-dev-a", "stable", "0.2.0", nil)
	syncAgent(t, srv, "device-dev-b", "stable", "0.2.0", nil)

	// The device-scoped viewer reads only its listed device.
	resp, payload := getWith(t, srv, "/api/v1/devices", deviceViewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device viewer devices status = %d; body: %s", resp.StatusCode, payload)
	}
	var view struct {
		Totals  struct{ Devices int } `json:"totals"`
		Devices []struct {
			UUID string `json:"uuid"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(payload, &view); err != nil {
		t.Fatalf("decoding devices: %v", err)
	}
	if view.Totals.Devices != 1 || len(view.Devices) != 1 || view.Devices[0].UUID != "device-dev-a" {
		t.Fatalf("device viewer devices = %+v, want only device-dev-a and totals over it", view)
	}

	resp, page := getWith(t, srv, "/", deviceViewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device viewer console status = %d; body: %s", resp.StatusCode, page)
	}
	if !strings.Contains(string(page), "device-dev-a") || strings.Contains(string(page), "device-dev-b") {
		t.Error("the device viewer console does not show only its listed device")
	}
	if !strings.Contains(string(page), "listed devices") {
		t.Error("the scoped console does not say the view is scoped")
	}

	// Fleet-wide reads that can name other devices are refused and recorded.
	for _, p := range []string{v1.PathAudit, v1.PathReleases} {
		resp, body := getWith(t, srv, p, deviceViewerAuth())
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("device viewer %s status = %d, want 403; body: %s", p, resp.StatusCode, body)
			continue
		}
		assertErrorCode(t, body, protocol.CodeForbidden)
	}

	// The device-scoped admin may change its own device but not another one or
	// a fleet-wide decision; refusals are recorded under the attempted action.
	resp, payload = post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"device-dev-b","group":"ring-b"}`, deviceAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("device admin other-device status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeForbidden)
	resp, payload = post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"device-dev-a","group":"ring-a"}`, deviceAdminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device admin own-device status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	resp, payload = post(t, srv, v1.PathReleases,
		`{"channel":"stable","release":"0.3.0","sha256":"`+testApprovalSHA+`"}`, deviceAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("device admin release status = %d, want 403; body: %s", resp.StatusCode, payload)
	}

	records := readTrail(t, path)
	if _, ok := findRecord(records, testDeviceViewerUser, audit.ActionAccessRefused, audit.OutcomeRefused); !ok {
		t.Errorf("no access.refused record for %s: %+v", testDeviceViewerUser, records)
	}
	if _, ok := findRecord(records, testDeviceAdminUser, audit.ActionDeviceGroup, audit.OutcomeRefused); !ok {
		t.Errorf("no refused device.group record for %s: %+v", testDeviceAdminUser, records)
	}
	if _, ok := findRecord(records, testDeviceAdminUser, audit.ActionReleaseApprove, audit.OutcomeRefused); !ok {
		t.Errorf("no refused release.approve record for %s: %+v", testDeviceAdminUser, records)
	}
}

// A group-scoped admin can revoke a device only when it is in one of its groups:
// an ungrouped device is outside its scope, and the refusal is recorded.
func TestGroupScopedAdminRevokesOnlyItsDevices(t *testing.T) {
	srv, _, _, _, path := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)

	revoke := `{"device_id":"` + device.ID + `","reason":"retired"}`
	resp, payload := post(t, srv, v1.PathRevoke, revoke, scopedAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("scoped admin ungrouped revoke status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeForbidden)

	if resp, payload := post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"`+device.ID+`","group":"ring-a"}`, adminAuth()); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin group status = %d; body: %s", resp.StatusCode, payload)
	}
	resp, payload = post(t, srv, v1.PathRevoke, revoke, scopedAdminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped admin own-group revoke status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	if _, ok := findRecord(readTrail(t, path), testScopedAdminUser, audit.ActionDeviceRevoke, audit.OutcomeAllowed); !ok {
		t.Error("no allowed device.revoke record for the scoped admin")
	}
}
