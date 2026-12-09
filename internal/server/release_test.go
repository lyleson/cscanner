package server

import (
	"bytes"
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

// testApprovalSHA is a fixture digest: it approves a package this test never
// ships, because the approval is a pointer and nothing here verifies it.
const testApprovalSHA = "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"

// syncDevice performs one empty sync for a device on channel and returns the
// response, so a test can read what the server told that agent.
func syncDevice(t *testing.T, srv *httptest.Server, uuid, channel string) v1.SyncResponse {
	t.Helper()
	return syncAgent(t, srv, uuid, channel, "0.2.0", nil)
}

// syncAgent performs one sync as a device that reports version and logs, so a
// test can describe what a device says about its update.
func syncAgent(t *testing.T, srv *httptest.Server, uuid, channel, version string, logs []v1.LogEntry) v1.SyncResponse {
	t.Helper()
	body, err := json.Marshal(v1.SyncRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID: uuid, Version: version, Platform: "windows", Arch: "amd64", Channel: channel,
		},
		SentAt: time.Now().UTC(),
		Logs:   logs,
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
		t.Fatalf("sync status = %d, want 200", resp.StatusCode)
	}
	var out v1.SyncResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decoding the sync response: %v", err)
	}
	return out
}

// The channel pointer travels in the sync response, follows the device's
// channel, and is withdrawn by a rejection or held back by its window.
func TestSyncCarriesTheApprovedRelease(t *testing.T) {
	srv, data := newTestServerWithStore(t)
	now := time.Now().UTC()
	decide := func(r store.Release) {
		t.Helper()
		if _, err := data.DecideRelease(r, now); err != nil {
			t.Fatalf("DecideRelease: %v", err)
		}
	}

	// A server that has approved nothing sends no pointer, so the repository
	// alone decides, which is the behaviour a release-approval-less deployment
	// keeps.
	if out := syncDevice(t, srv, "dev-1", "stable"); out.Update != nil {
		t.Fatalf("a server with no approval sent %+v", out.Update)
	}

	decide(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA,
		State: store.ReleaseApproved,
	})
	out := syncDevice(t, srv, "dev-1", "stable")
	if out.Update == nil {
		t.Fatal("the approved release was not delivered")
	}
	if out.Update.Release != "0.3.0" || out.Update.Channel != "stable" ||
		out.Update.SHA256 != testApprovalSHA {
		t.Errorf("directive = %+v, want the approved release and its hash", out.Update)
	}

	// An agent that reports no channel belongs to the default one, so an
	// unconfigured fleet is gated instead of silently exempt.
	if out := syncDevice(t, srv, "dev-2", ""); out.Update == nil || out.Update.Release != "0.3.0" {
		t.Errorf("an agent with no channel got %+v, want the default channel's approval", out.Update)
	}
	// Another channel is unaffected.
	if out := syncDevice(t, srv, "dev-3", "beta"); out.Update != nil {
		t.Errorf("another channel was given %+v", out.Update)
	}

	// A rejection withdraws the pointer.
	decide(store.Release{Channel: "stable", Version: "0.3.0", State: store.ReleaseRejected, Reason: "withdrawn"})
	if out := syncDevice(t, srv, "dev-1", "stable"); out.Update != nil {
		t.Errorf("a rejected release was still delivered: %+v", out.Update)
	}

	// An approval scheduled into a maintenance window is not offered before it.
	decide(store.Release{
		Channel: "stable", Version: "0.4.0", SHA256: testApprovalSHA,
		State: store.ReleaseApproved, NotBefore: now.Add(time.Hour),
	})
	if out := syncDevice(t, srv, "dev-1", "stable"); out.Update != nil {
		t.Errorf("a release was delivered before its window: %+v", out.Update)
	}
}

// Deciding a release is an administrative action: a viewer may read the list,
// only an admin may change it, and the change is in the audit trail before it
// takes effect.
func TestReleaseDecisionIsAdminOnlyAndAudited(t *testing.T) {
	srv, path := newOperatorServer(t)
	approve := `{"channel":"stable","release":"0.3.0","sha256":"` + testApprovalSHA + `"}`

	resp, body := getWith(t, srv, v1.PathReleases, viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer list status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"releases":[]`) {
		t.Errorf("list = %s, want no decisions yet", body)
	}

	if resp, _ := post(t, srv, v1.PathReleases, approve, viewerAuth()); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer approval status = %d, want 403", resp.StatusCode)
	}

	resp, body = post(t, srv, v1.PathReleases, approve, adminAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin approval status = %d, want 201: %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), testApprovalSHA) || !strings.Contains(string(body), `"state":"approved"`) {
		t.Errorf("response = %s, want the recorded approval", body)
	}

	resp, body = getWith(t, srv, v1.PathReleases, viewerAuth())
	if !strings.Contains(string(body), `"release":"0.3.0"`) {
		t.Errorf("list after the approval = %s, want the release", body)
	}

	// An approval that names no hash is refused: a version alone would approve
	// whatever the origin publishes under that string.
	if resp, _ := post(t, srv, v1.PathReleases, `{"channel":"stable","release":"0.4.0"}`, adminAuth()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("approval without a hash status = %d, want 400", resp.StatusCode)
	}
	// An unknown state is refused too, rather than guessed at.
	if resp, _ := post(t, srv, v1.PathReleases, `{"channel":"stable","release":"0.4.0","sha256":"`+testApprovalSHA+`","state":"maybe"}`, adminAuth()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown state status = %d, want 400", resp.StatusCode)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the audit trail: %v", err)
	}
	trail := string(raw)
	if !strings.Contains(trail, `"action":"release.approve"`) {
		t.Errorf("the approval is not in the audit trail: %s", trail)
	}
	if !strings.Contains(trail, `"target":"stable/0.3.0"`) {
		t.Errorf("the approval record does not name the release: %s", trail)
	}
	if !strings.Contains(trail, `"outcome":"refused"`) {
		t.Errorf("the viewer's refusal is not in the audit trail: %s", trail)
	}
}
