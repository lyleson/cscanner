package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

func heartbeatBody(t *testing.T, req v1.HeartbeatRequest) string {
	t.Helper()
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("encoding heartbeat: %v", err)
	}
	return string(raw)
}

// In the local development mode a heartbeat for a device that has never synced
// is refused instead of creating one, and a heartbeat for a synced device
// updates last-seen and the reported queue without counting a sync.
func TestHeartbeatLocalModeUpdatesLivenessOnly(t *testing.T) {
	srv, data := newTestServerWithStore(t)

	unknown := heartbeatBody(t, v1.HeartbeatRequest{
		Protocol: v1.Version,
		Agent:    v1.AgentInfo{UUID: "never-synced", Version: "1.2.0", Platform: "windows", Arch: "amd64", Channel: "stable"},
		SentAt:   time.Now().UTC(),
	})
	resp, payload := post(t, srv, v1.PathHeartbeat, unknown, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown device status = %d, want 404; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeUnknownDevice)

	const id = "device-heartbeat"
	syncAgent(t, srv, id, "stable", "0.2.0", nil)
	var before int
	var beforeSeen time.Time
	for _, d := range data.Devices() {
		if d.UUID == id {
			before = d.Syncs
			beforeSeen = d.LastSeen
		}
	}
	time.Sleep(5 * time.Millisecond)

	body := heartbeatBody(t, v1.HeartbeatRequest{
		Protocol: v1.Version,
		Agent:    v1.AgentInfo{UUID: id, Version: "0.3.0", Platform: "windows", Arch: "amd64", PolicyRevision: 7, Channel: "beta"},
		SentAt:   time.Now().UTC(),
		Queue:    v1.QueueState{Depth: 4, Pressure: v1.PressureSoft},
	})
	resp, payload = post(t, srv, v1.PathHeartbeat, body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	var out v1.HeartbeatResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding heartbeat response: %v; body: %s", err, payload)
	}
	if out.Protocol != protocol.Current || out.ServerTime.IsZero() {
		t.Errorf("heartbeat response = %+v, want protocol and server_time", out)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatalf("decoding heartbeat fields: %v", err)
	}
	for _, key := range []string{"policy", "jobs", "update"} {
		if _, ok := fields[key]; ok {
			t.Errorf("heartbeat response carries the sync-only field %q", key)
		}
	}

	for _, d := range data.Devices() {
		if d.UUID != id {
			continue
		}
		if d.Syncs != before {
			t.Errorf("syncs = %d, want unchanged %d: a heartbeat is not a sync", d.Syncs, before)
		}
		if !d.LastSeen.After(beforeSeen) {
			t.Errorf("last_seen = %v, want after %v", d.LastSeen, beforeSeen)
		}
		if d.AgentVersion != "0.3.0" || d.Channel != "beta" || d.PolicyRevision != 7 {
			t.Errorf("agent fields = %s/%s/%d, want the heartbeat's values", d.AgentVersion, d.Channel, d.PolicyRevision)
		}
		if d.Queue == nil || d.Queue.Depth != 4 || d.Queue.Pressure != v1.PressureSoft {
			t.Errorf("queue = %+v, want depth 4 soft pressure", d.Queue)
		}
		return
	}
	t.Fatalf("device %s is missing from the store", id)
}

// heartbeatHeaders signs body for d over the heartbeat path.
func heartbeatHeaders(t *testing.T, d *testDevice, body string) map[string]string {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generating nonce: %v", err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := hex.EncodeToString(raw[:])
	sig := ed25519.Sign(d.Key, v1.EnvelopeInput(http.MethodPost, v1.PathHeartbeat, stamp, nonce, []byte(body)))
	return map[string]string{
		v1.HeaderDevice:    d.ID,
		v1.HeaderTimestamp: stamp,
		v1.HeaderNonce:     nonce,
		v1.HeaderSignature: base64.StdEncoding.EncodeToString(sig),
	}
}

// With enrollment a heartbeat requires the enrolled client certificate and a
// signed envelope over its own path, and a revoked identity is refused like a
// sync.
func TestHeartbeatRequiresTheEnrolledIdentity(t *testing.T) {
	srv, data, _, _, _ := newEnrolledServerWith(t)

	// No client certificate: refused before the body is looked at.
	body := heartbeatBody(t, v1.HeartbeatRequest{
		Protocol: v1.Version,
		Agent:    v1.AgentInfo{UUID: "any-device", Version: "1.2.0", Platform: "windows", Arch: "amd64", Channel: "stable"},
	})
	resp, err := srv.Client().Post(srv.URL+v1.PathHeartbeat, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST heartbeat without a certificate: %v", err)
	}
	payload, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-certificate status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeClientCertificateRequired)

	device := enrollDevice(t, srv)
	client := clientFor(t, srv, device.Cert)
	body = heartbeatBody(t, v1.HeartbeatRequest{
		Protocol: v1.Version,
		Agent:    v1.AgentInfo{UUID: device.ID, Version: "1.2.0", Platform: "windows", Arch: "amd64", Channel: "stable"},
		SentAt:   time.Now().UTC(),
		Queue:    v1.QueueState{Depth: 2, Pressure: v1.PressureNormal},
	})

	// An envelope signed for the sync path does not authorise a heartbeat.
	wrongPath := signEnvelope(device, body, time.Now().UTC().Format(time.RFC3339Nano), "0123456789abcdef")
	resp, payload = postWith(t, client, srv.URL+v1.PathHeartbeat, body, wrongPath)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sync-path signature status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeSignatureInvalid)

	// The enrolled device may heartbeat before its first sync, because
	// enrollment already recorded the device.
	resp, payload = postWith(t, client, srv.URL+v1.PathHeartbeat, body, heartbeatHeaders(t, device, body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enrolled heartbeat status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	found := false
	for _, d := range data.Devices() {
		if d.UUID == device.ID {
			found = true
			if d.LastSeen.IsZero() {
				t.Error("last_seen was not recorded by the heartbeat")
			}
			if d.Queue == nil || d.Queue.Depth != 2 {
				t.Errorf("queue = %+v, want depth 2", d.Queue)
			}
		}
	}
	if !found {
		t.Fatal("the enrolled device is missing from the store")
	}

	// Revoking the identity refuses the heartbeat with the sync code.
	if _, err := data.Revoke(device.ID, "retired", time.Now().UTC()); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	resp, payload = postWith(t, client, srv.URL+v1.PathHeartbeat, body, heartbeatHeaders(t, device, body))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceRevoked)
}
