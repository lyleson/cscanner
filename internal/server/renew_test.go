package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// renewBody builds a renewal request for deviceID with a fresh CSR and returns
// the key that must keep the renewed certificate usable.
func renewBody(t *testing.T, deviceID string) (string, ed25519.PrivateKey) {
	t.Helper()
	csr, key := newCSR(t)
	body, err := json.Marshal(v1.IdentityRenewRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID:     deviceID,
			Version:  "1.2.0",
			Platform: "windows",
			Arch:     "amd64",
			Channel:  "stable",
		},
		CSR: csr,
	})
	if err != nil {
		t.Fatalf("encoding renewal request: %v", err)
	}
	return string(body), key
}

// renewAs submits body with d's current certificate and a signed envelope for
// the renewal endpoint.
func renewAs(t *testing.T, srv *httptest.Server, d *testDevice, body string) (*http.Response, []byte) {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generating nonce: %v", err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := hex.EncodeToString(raw[:])
	sig := ed25519.Sign(d.Key, v1.EnvelopeInput(http.MethodPost, v1.PathIdentityRenew, stamp, nonce, []byte(body)))
	headers := map[string]string{
		v1.HeaderDevice:    d.ID,
		v1.HeaderTimestamp: stamp,
		v1.HeaderNonce:     nonce,
		v1.HeaderSignature: base64.StdEncoding.EncodeToString(sig),
	}
	return postWith(t, clientFor(t, srv, d.Cert), srv.URL+v1.PathIdentityRenew, body, headers)
}

func TestIdentityRenewIssuesNewCertificateForSameDevice(t *testing.T) {
	srv, data, authority, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	before, ok := data.Identity(device.ID)
	if !ok {
		t.Fatal("enrollment was not recorded")
	}

	body, newKey := renewBody(t, device.ID)
	resp, payload := renewAs(t, srv, device, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	var out v1.IdentityRenewResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding renewal response: %v", err)
	}
	if out.DeviceID != device.ID {
		t.Errorf("renewed device id = %q, want %q", out.DeviceID, device.ID)
	}
	if out.Certificate == "" || out.ExpiresAt.IsZero() {
		t.Fatalf("renewal response = %+v, want a certificate and expiry", out)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CACertificatePEM()) {
		t.Fatal("the CA certificate does not parse")
	}
	pair, err := tls.X509KeyPair([]byte(out.Certificate), keyPEM(t, newKey))
	if err != nil {
		t.Fatalf("pairing the renewed certificate with its key: %v", err)
	}
	parsed, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parsing the renewed certificate: %v", err)
	}
	if parsed.Subject.CommonName != device.ID {
		t.Errorf("renewed certificate CN = %q, want %q", parsed.Subject.CommonName, device.ID)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("the renewed certificate does not verify as a client certificate: %v", err)
	}

	after, ok := data.Identity(device.ID)
	if !ok {
		t.Fatal("the renewed identity was not recorded")
	}
	sum := sha256.Sum256(parsed.Raw)
	if after.Fingerprint != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("stored fingerprint = %q, want the renewed certificate's", after.Fingerprint)
	}
	if after.Fingerprint == before.Fingerprint || after.Serial == before.Serial {
		t.Error("renewal did not replace the certificate fingerprint and serial")
	}
	if after.PublicKey == before.PublicKey {
		t.Error("renewal did not record the new request-signing key")
	}
	if after.Epoch != before.Epoch {
		t.Errorf("renewal changed the enrollment epoch from %d to %d", before.Epoch, after.Epoch)
	}
	if after.Revoked() {
		t.Error("renewal marked the identity revoked")
	}

	// The old certificate is still signed by the CA, but its key no longer
	// verifies the envelope because the renewed key replaced it on record.
	resp, payload = syncAs(t, srv, device, syncBodyFor(device.ID))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sync with the old key status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeSignatureInvalid)

	// The renewed key and certificate work for sync.
	renewed := &testDevice{ID: device.ID, Key: newKey, Cert: pair}
	resp, payload = syncAs(t, srv, renewed, syncBodyFor(device.ID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sync with the renewed identity status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
}

func TestIdentityRenewRequiresClientCertificate(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	body, _ := renewBody(t, device.ID)

	resp, payload := post(t, srv, v1.PathIdentityRenew, body, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeClientCertificateRequired)
}

func TestIdentityRenewRefusedForRevokedDevice(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	resp, payload := post(t, srv, v1.PathRevoke,
		`{"device_id":"`+device.ID+`","reason":"lost"}`, adminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body: %s", resp.StatusCode, payload)
	}

	body, _ := renewBody(t, device.ID)
	resp, payload = renewAs(t, srv, device, body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("renew status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceRevoked)
}

func TestIdentityRenewRejectsStaleCertificateAfterRenewal(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	first, _ := renewBody(t, device.ID)
	if resp, payload := renewAs(t, srv, device, first); resp.StatusCode != http.StatusOK {
		t.Fatalf("first renew status = %d, want 200; body: %s", resp.StatusCode, payload)
	}

	second, _ := renewBody(t, device.ID)
	resp, payload := renewAs(t, srv, device, second)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("renew with the replaced key status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeSignatureInvalid)
}

func TestIdentityRenewRejectsMismatchedDeviceAndBadCSR(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	otherBody, _ := renewBody(t, "another-device")
	resp, payload := renewAs(t, srv, device, otherBody)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched renewal status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceMismatch)

	bad, err := json.Marshal(v1.IdentityRenewRequest{
		Protocol: v1.Version,
		Agent:    v1.AgentInfo{UUID: device.ID, Version: "1.2.0", Platform: "windows", Arch: "amd64"},
		CSR:      "bm90IGEgY3Ny",
	})
	if err != nil {
		t.Fatalf("encoding renewal request: %v", err)
	}
	resp, payload = renewAs(t, srv, device, string(bad))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad CSR renewal status = %d, want 400; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeCSRInvalid)
}

// The renewal endpoint is not available without enrollment, like revocation.
func TestIdentityRenewNotImplementedWithoutEnrollment(t *testing.T) {
	srv, _ := newTestServerWithStore(t)
	resp, payload := post(t, srv, v1.PathIdentityRenew, `{"protocol":1}`, nil)
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501; body: %s", resp.StatusCode, payload)
	}
	if !strings.Contains(string(payload), protocol.CodeNotImplemented) {
		t.Errorf("body = %s, want %s", payload, protocol.CodeNotImplemented)
	}
}
