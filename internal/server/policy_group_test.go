package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"cscanner/internal/policy"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

const testGroupPolicyJSON = `{"schema_version":1,"revision":5,"sync_interval_seconds":300,"retention_hours":24,"modules":{"inventory":true,"patch":true}}`

func publishTestGroupPolicy(t *testing.T, data *store.Store, key *policy.SigningKey, raw, group string) {
	t.Helper()
	canonical, err := policy.Canonical([]byte(raw))
	if err != nil {
		t.Fatalf("policy.Canonical: %v", err)
	}
	doc, err := policy.Parse(canonical)
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	signature, err := key.Sign(canonical)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := data.PublishGroupPolicy(store.PolicyDoc{
		Revision:      doc.Revision,
		SchemaVersion: doc.SchemaVersion,
		Document:      canonical,
		Signature:     signature,
	}, group, time.Now().UTC()); err != nil {
		t.Fatalf("PublishGroupPolicy(%s): %v", group, err)
	}
}

// A device in a group with its own policy is offered that revision and can
// fetch it; a device in another group, or in no group, keeps the fleet-wide
// policy. Moving a device into the group changes its assignment on the next
// sync without any agent-side configuration.
func TestGroupPolicyIsAssignedByTheDevicesGroup(t *testing.T) {
	srv, data := newTestServerWithStore(t)
	key, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSigningKey: %v", err)
	}
	publishTestPolicy(t, data, key, testPolicyJSON)
	publishTestGroupPolicy(t, data, key, testGroupPolicyJSON, "ring-a")

	syncAgent(t, srv, "device-ring-a", "stable", "0.2.0", nil)
	syncAgent(t, srv, "device-ring-b", "stable", "0.2.0", nil)
	syncAgent(t, srv, "device-ungrouped", "stable", "0.2.0", nil)
	for id, group := range map[string]string{"device-ring-a": "ring-a", "device-ring-b": "ring-b"} {
		if _, err := data.SetDeviceGroup(id, group); err != nil {
			t.Fatalf("SetDeviceGroup(%s): %v", id, err)
		}
	}

	refOf := func(uuid string) *v1.PolicyRef {
		t.Helper()
		out := syncAgent(t, srv, uuid, "stable", "0.2.0", nil)
		if out.Policy == nil {
			t.Fatalf("sync response for %s carries no policy reference", uuid)
		}
		return out.Policy
	}
	if ref := refOf("device-ring-a"); ref.Revision != 5 || ref.SchemaVersion != 1 {
		t.Errorf("ring-a policy ref = %+v, want revision 5", ref)
	}
	if ref := refOf("device-ring-b"); ref.Revision != 4 {
		t.Errorf("ring-b policy ref = %+v, want the fleet revision 4", ref)
	}
	if ref := refOf("device-ungrouped"); ref.Revision != 4 {
		t.Errorf("ungrouped policy ref = %+v, want the fleet revision 4", ref)
	}

	// Both current revisions are fetchable byte for byte with their signatures.
	fetch := func(revision string) (v1.PolicyResponse, int) {
		t.Helper()
		resp, err := http.Get(srv.URL + v1.PathPolicyPrefix + revision)
		if err != nil {
			t.Fatalf("GET policy %s: %v", revision, err)
		}
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("reading policy %s: %v", revision, err)
		}
		var out v1.PolicyResponse
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(payload, &out); err != nil {
				t.Fatalf("decoding policy %s: %v", revision, err)
			}
		}
		return out, resp.StatusCode
	}
	groupResp, status := fetch("5")
	if status != http.StatusOK {
		t.Fatalf("GET group policy status = %d, want 200", status)
	}
	if string(groupResp.Document) != testGroupPolicyJSON {
		t.Errorf("group policy document = %s, want the published bytes unchanged", groupResp.Document)
	}
	fleetResp, status := fetch("4")
	if status != http.StatusOK {
		t.Fatalf("GET fleet policy status = %d, want 200", status)
	}
	if string(fleetResp.Document) != testPolicyJSON {
		t.Errorf("fleet policy document = %s, want the published bytes unchanged", fleetResp.Document)
	}
	if _, status := fetch("3"); status != http.StatusNotFound {
		t.Errorf("status for an unpublished revision = %d, want 404", status)
	}

	// The read-only console lists the fleet-wide policy and each group policy.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET console: %v", err)
	}
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("reading console: %v", err)
	}
	for _, want := range []string{`<h2>Policy</h2>`, `Fleet-wide`, `ring-a`, `>5<`, `>4<`} {
		if !strings.Contains(string(page), want) {
			t.Errorf("console does not show %q in the policy section", want)
		}
	}

	// Moving the device out of the group returns it to the fleet policy.
	if _, err := data.SetDeviceGroup("device-ring-a", ""); err != nil {
		t.Fatalf("clearing group: %v", err)
	}
	if ref := refOf("device-ring-a"); ref.Revision != 4 {
		t.Errorf("policy ref after leaving the group = %+v, want the fleet revision 4", ref)
	}
}
