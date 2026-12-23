package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// In the local development mode the update channel endpoint reads the approved
// pointer for the requested channel (stable by default) and nothing else.
func TestUpdateChannelServesTheApprovedPointer(t *testing.T) {
	srv, data := newTestServerWithStore(t)
	now := time.Now().UTC()

	decode := func(path string) v1.UpdateChannelResponse {
		t.Helper()
		resp, payload := getWith(t, srv, path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200; body: %s", path, resp.StatusCode, payload)
		}
		var out v1.UpdateChannelResponse
		if err := json.Unmarshal(payload, &out); err != nil {
			t.Fatalf("decoding %s: %v; body: %s", path, err, payload)
		}
		return out
	}

	if got := decode(v1.PathUpdateChannel); got.Channel != "stable" || got.Update != nil {
		t.Fatalf("before any approval = %+v, want channel stable and no update", got)
	}

	if _, err := data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA, State: store.ReleaseApproved,
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}
	got := decode(v1.PathUpdateChannel)
	if got.Update == nil || got.Update.Channel != "stable" || got.Update.Release != "0.3.0" || got.Update.SHA256 != testApprovalSHA {
		t.Fatalf("after approval = %+v, want the approved stable release", got)
	}

	// Another channel has its own pointer.
	other := decode(v1.PathUpdateChannel + "?channel=canary")
	if other.Channel != "canary" || other.Update != nil {
		t.Fatalf("canary = %+v, want no update on the canary channel", other)
	}
}

// With enrollment the endpoint requires the enrolled client certificate and
// refuses a revoked identity; the channel comes from the device record, not a
// query parameter.
func TestUpdateChannelRequiresTheEnrolledIdentity(t *testing.T) {
	srv, data, _, _, _ := newEnrolledServerWith(t)
	now := time.Now().UTC()
	if _, err := data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA, State: store.ReleaseApproved,
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}

	// No client certificate: refused before any fleet state is served.
	resp, err := srv.Client().Get(srv.URL + v1.PathUpdateChannel)
	if err != nil {
		t.Fatalf("GET update channel without a certificate: %v", err)
	}
	payload, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-certificate status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeClientCertificateRequired)

	device := enrollDevice(t, srv)
	client := clientFor(t, srv, device.Cert)
	get := func() (*http.Response, []byte) {
		t.Helper()
		resp, err := client.Get(srv.URL + v1.PathUpdateChannel + "?channel=canary")
		if err != nil {
			t.Fatalf("GET update channel: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	resp, payload = get()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enrolled status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	var out v1.UpdateChannelResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding response: %v; body: %s", err, payload)
	}
	// The query asks for canary; the server answers for the device's channel.
	if out.Channel != "stable" || out.Update == nil || out.Update.Release != "0.3.0" {
		t.Fatalf("enrolled answer = %+v, want the stable pointer for the device's channel", out)
	}

	// Revoking the identity refuses the read with the same code as a sync.
	if _, err := data.Revoke(device.ID, "retired", now); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	resp, payload = get()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceRevoked)
}
