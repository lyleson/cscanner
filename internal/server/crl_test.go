package server

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// The CRL names revoked certificate serials and their times, is signed by the
// agent CA, leaves active certificates out, and needs no operator account.
func TestCRLListsOnlyRevokedCertificates(t *testing.T) {
	srv, data, authority, _, _ := newEnrolledServerWithTokens(t, `{"tokens": [
		{"token": "`+testEnrollToken+`", "label": "one", "expires_at": "2028-01-01T00:00:00Z"},
		{"token": "second-enrollment-token-0123456789", "label": "two", "expires_at": "2028-01-01T00:00:00Z"}
	]}`)
	revokedDevice := enrollDevice(t, srv)

	body, _ := enrollBody(t, "second-enrollment-token-0123456789")
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("second enroll status = %d, want 201; body: %s", resp.StatusCode, payload)
	}
	var second v1.EnrollResponse
	if err := json.Unmarshal(payload, &second); err != nil {
		t.Fatalf("decoding second enrollment: %v", err)
	}

	revokeResp, revokeBody := post(t, srv, v1.PathRevoke,
		`{"device_id":"`+revokedDevice.ID+`","reason":"lost"}`, adminAuth())
	if revokeResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body: %s", revokeResp.StatusCode, revokeBody)
	}

	crlResp, err := srv.Client().Get(srv.URL + v1.PathCRL)
	if err != nil {
		t.Fatalf("GET %s: %v", v1.PathCRL, err)
	}
	defer crlResp.Body.Close()
	if crlResp.StatusCode != http.StatusOK {
		t.Fatalf("CRL status = %d, want 200", crlResp.StatusCode)
	}
	if got := crlResp.Header.Get("Content-Type"); got != "application/pkix-crl" {
		t.Errorf("Content-Type = %q, want application/pkix-crl", got)
	}
	der, err := io.ReadAll(crlResp.Body)
	if err != nil {
		t.Fatalf("reading the CRL: %v", err)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	block, _ := pem.Decode(authority.CACertificatePEM())
	if block == nil {
		t.Fatal("the agent CA certificate does not parse")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parsing the CA certificate: %v", err)
	}
	if err := list.CheckSignatureFrom(caCert); err != nil {
		t.Errorf("the CRL signature does not verify against the agent CA: %v", err)
	}

	revokedIdentity, ok := data.Identity(revokedDevice.ID)
	if !ok {
		t.Fatal("the revoked device has no stored identity")
	}
	activeIdentity, ok := data.Identity(second.DeviceID)
	if !ok {
		t.Fatal("the active device has no stored identity")
	}
	wantSerial, _ := new(big.Int).SetString(revokedIdentity.Serial, 16)
	activeSerial, _ := new(big.Int).SetString(activeIdentity.Serial, 16)
	if len(list.RevokedCertificateEntries) != 1 {
		t.Fatalf("CRL has %d entries, want only the revoked device", len(list.RevokedCertificateEntries))
	}
	if got := list.RevokedCertificateEntries[0].SerialNumber; got.Cmp(wantSerial) != 0 {
		t.Errorf("revoked serial = %s, want %s", got.Text(16), wantSerial.Text(16))
	}
	if got := list.RevokedCertificateEntries[0].SerialNumber; got.Cmp(activeSerial) == 0 {
		t.Error("the CRL names the active device's certificate")
	}
	var storedRevokedAt time.Time
	for _, d := range data.Devices() {
		if d.UUID == revokedDevice.ID && d.Identity != nil && d.Identity.RevokedAt != nil {
			storedRevokedAt = *d.Identity.RevokedAt
		}
	}
	// X.509 times have second precision, so compare at that resolution.
	if !list.RevokedCertificateEntries[0].RevocationTime.Equal(storedRevokedAt.Truncate(time.Second)) {
		t.Errorf("CRL revocation time = %v, want %v", list.RevokedCertificateEntries[0].RevocationTime, storedRevokedAt.Truncate(time.Second))
	}
}

func TestCRLRequiresEnrollment(t *testing.T) {
	srv, _, _ := newOperatorServerWith(t)
	resp, body := getWith(t, srv, v1.PathCRL, nil)
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("CRL without enrollment status = %d, want 501; body: %s", resp.StatusCode, body)
	}
	assertErrorCode(t, body, protocol.CodeNotImplemented)
}
