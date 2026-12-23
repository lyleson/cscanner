package server

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

func decodeApprovalError(t *testing.T, payload []byte) string {
	t.Helper()
	var e v1.ErrorResponse
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatalf("decoding error response: %v; body: %s", err, payload)
	}
	return e.Error
}

// A token with require_approval enrolls the device but refuses sync and renewal
// until an admin approves it; a viewer cannot approve, and the decision is
// audited. Rejecting a pending device is a revocation, after which approval is
// refused.
func TestEnrollmentApprovalQueue(t *testing.T) {
	tokens := `{"tokens": [{"token": "approval-token-0123456789ab", "label": "review", "require_approval": true, "expires_at": "2028-01-01T00:00:00Z"}, {"token": "approval-token-0123456789cd", "label": "review-2", "require_approval": true, "expires_at": "2028-01-01T00:00:00Z"}]}`
	srv, data, _, _, auditPath := newEnrolledServerWithTokens(t, tokens)

	enroll := func(token string) *testDevice {
		body, key := enrollBody(t, token)
		resp, payload := post(t, srv, v1.PathEnroll, body, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("enroll status = %d, want 201; body: %s", resp.StatusCode, payload)
		}
		var out v1.EnrollResponse
		if err := json.Unmarshal(payload, &out); err != nil {
			t.Fatalf("decoding enrollment response: %v", err)
		}
		pair, err := tls.X509KeyPair([]byte(out.Certificate), keyPEM(t, key))
		if err != nil {
			t.Fatalf("pairing the issued certificate with its key: %v", err)
		}
		return &testDevice{ID: out.DeviceID, Key: key, Cert: pair, PolicyKey: out.PolicyKey}
	}
	device := enroll("approval-token-0123456789ab")
	ident, ok := data.Identity(device.ID)
	if !ok || !ident.PendingApproval {
		t.Fatalf("identity after enrollment = %+v, want pending approval", ident)
	}

	// The console marks the device as pending approval.
	consoleReq, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range viewerAuth() {
		consoleReq.Header.Set(k, v)
	}
	consoleResp, err := srv.Client().Do(consoleReq)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	consoleBody, _ := io.ReadAll(consoleResp.Body)
	consoleResp.Body.Close()
	if consoleResp.StatusCode != http.StatusOK || !strings.Contains(string(consoleBody), "pending approval") {
		t.Errorf("console does not show the pending approval badge: status %d", consoleResp.StatusCode)
	}

	// Sync and renewal are refused while pending.
	resp, payload := syncAs(t, srv, device, syncBodyFor(device.ID))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("pending sync status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	if code := decodeApprovalError(t, payload); code != protocol.CodeDevicePendingApproval {
		t.Errorf("pending sync code = %q, want %q", code, protocol.CodeDevicePendingApproval)
	}
	renewBodyText, _ := renewBody(t, device.ID)
	resp, payload = renewAs(t, srv, device, renewBodyText)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("pending renewal status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	if code := decodeApprovalError(t, payload); code != protocol.CodeDevicePendingApproval {
		t.Errorf("pending renewal code = %q, want %q", code, protocol.CodeDevicePendingApproval)
	}

	approveBody := `{"device_id": "` + device.ID + `"}`
	resp, payload = post(t, srv, v1.PathDeviceApprove, approveBody, viewerAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer approve status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	if code := decodeApprovalError(t, payload); code != protocol.CodeForbidden {
		t.Errorf("viewer approve code = %q, want %q", code, protocol.CodeForbidden)
	}
	if ident, _ := data.Identity(device.ID); !ident.PendingApproval {
		t.Fatal("a viewer approval changed the device state")
	}

	resp, payload = post(t, srv, v1.PathDeviceApprove, approveBody, adminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin approve status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	var approved v1.DeviceApproveResponse
	if err := json.Unmarshal(payload, &approved); err != nil {
		t.Fatalf("decoding approve response: %v", err)
	}
	if approved.DeviceID != device.ID || approved.ApprovedAt.IsZero() {
		t.Errorf("approve response = %+v, want the device id and approval time", approved)
	}
	ident, _ = data.Identity(device.ID)
	if ident.PendingApproval || ident.ApprovedAt == nil || !ident.ApprovedAt.Equal(approved.ApprovedAt) {
		t.Errorf("identity after approval = %+v, want approved at %v", ident, approved.ApprovedAt)
	}
	if raw, err := os.ReadFile(auditPath); err != nil {
		t.Fatalf("reading audit trail: %v", err)
	} else if !strings.Contains(string(raw), `"action":"`+`device.approve"`) {
		t.Errorf("audit trail does not record device.approve: %s", raw)
	}

	// The approved device may now sync.
	resp, payload = syncAs(t, srv, device, syncBodyFor(device.ID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approved sync status = %d, want 200; body: %s", resp.StatusCode, payload)
	}

	if resp, payload = post(t, srv, v1.PathDeviceApprove, `{"device_id": "missing-device"}`, adminAuth()); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown approve status = %d, want 404; body: %s", resp.StatusCode, payload)
	} else if code := decodeApprovalError(t, payload); code != protocol.CodeUnknownDevice {
		t.Errorf("unknown approve code = %q, want %q", code, protocol.CodeUnknownDevice)
	}

	// Rejecting a pending device through revocation leaves approval refused.
	rejected := enroll("approval-token-0123456789cd")
	if resp, payload = post(t, srv, v1.PathRevoke, `{"device_id": "`+rejected.ID+`", "reason": "rejected"}`, adminAuth()); resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke pending status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	resp, payload = post(t, srv, v1.PathDeviceApprove, `{"device_id": "`+rejected.ID+`"}`, adminAuth())
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("approve revoked status = %d, want 409; body: %s", resp.StatusCode, payload)
	}
	if code := decodeApprovalError(t, payload); code != protocol.CodeDeviceRevoked {
		t.Errorf("approve revoked code = %q, want %q", code, protocol.CodeDeviceRevoked)
	}
}
