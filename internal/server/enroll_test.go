package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/enroll"
	"cscanner/internal/policy"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
	"cscanner/internal/tlsutil"
)

const testEnrollToken = "test-enrollment-token-0123456789"

// testDevice is the agent side of an enrollment: the key it keeps, the device
// id the server chose and the certificate that pairs them.
type testDevice struct {
	ID        string
	Key       ed25519.PrivateKey
	Cert      tls.Certificate
	PolicyKey string
}

// newEnrolledServer starts a TLS server with enrollment enabled against a
// temporary CA, so both the server and the client certificates are real.
func newEnrolledServer(t *testing.T) (*httptest.Server, *store.Store, *enroll.Authority, *policy.SigningKey) {
	t.Helper()
	srv, data, authority, key, _ := newEnrolledServerWith(t)
	return srv, data, authority, key
}

// newEnrolledServerWith is newEnrolledServer plus the path of the audit trail the
// operator requests in the test were recorded in.
func newEnrolledServerWith(t *testing.T) (*httptest.Server, *store.Store, *enroll.Authority, *policy.SigningKey, string) {
	t.Helper()
	return newEnrolledServerWithTokens(t, `{"tokens": [{"token": "`+testEnrollToken+`", "label": "test", "expires_at": "2028-01-01T00:00:00Z"}]}`)
}

// newEnrolledServerWithTokens is newEnrolledServerWith with a caller-supplied
// enrollment token file, for tests that need extra token fields.
func newEnrolledServerWithTokens(t *testing.T, tokensJSON string) (*httptest.Server, *store.Store, *enroll.Authority, *policy.SigningKey, string) {
	t.Helper()
	tokens, err := enroll.LoadTokens(strings.NewReader(tokensJSON))
	if err != nil {
		t.Fatalf("loading tokens: %v", err)
	}
	authority, err := enroll.OpenAuthority(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("opening CA: %v", err)
	}
	certFile, keyFile, err := tlsutil.EnsureSelfSigned(t.TempDir(), []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("generating server TLS material: %v", err)
	}
	signingKey, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatalf("opening the policy signing key: %v", err)
	}
	policyPublicKey, err := signingKey.PublicKeyPEM()
	if err != nil {
		t.Fatalf("encoding the policy public key: %v", err)
	}
	auditLog, auditPath := testAuditLog(t)
	data := store.NewMemory()
	s, err := New(Config{
		Data:            data,
		Addr:            "127.0.0.1:0",
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		PolicyPublicKey: policyPublicKey,
		Accounts:        sharedTestAccounts(),
		Audit:           auditLog,
		Enrollment: &Enrollment{
			Tokens:    tokens,
			Authority: authority,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(authority.CACertificatePEM()) {
		t.Fatal("the agent CA does not parse")
	}
	// httptest supplies the server certificate; the client CA and the optional
	// client authentication mirror what New configures for a real listener.
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, data, authority, signingKey, auditPath
}

// keyPEM encodes the agent's private key as the credential file holds it.
func keyPEM(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("encoding key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// newCSR builds a real certificate request, as an agent would, and returns the
// key that must keep the certificate usable.
func newCSR(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{Organization: []string{"CScanner"}},
	}, priv)
	if err != nil {
		t.Fatalf("creating CSR: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), priv
}

func enrollBody(t *testing.T, token string) (string, ed25519.PrivateKey) {
	t.Helper()
	csr, key := newCSR(t)
	body, err := json.Marshal(v1.EnrollRequest{
		Protocol: v1.Version,
		Token:    token,
		Agent: v1.AgentInfo{
			UUID:     "agent-local-proposal",
			Version:  "1.2.0",
			Platform: "windows",
			Arch:     "amd64",
			Channel:  "stable",
		},
		CSR: csr,
	})
	if err != nil {
		t.Fatalf("encoding enrollment request: %v", err)
	}
	return string(body), key
}

// syncBodyFor is a minimal sync request from an arbitrary device id.
func syncBodyFor(uuid string) string {
	return `{
		"protocol": 1,
		"agent": {"uuid": "` + uuid + `", "version": "1.2.0", "platform": "windows",
		          "arch": "amd64", "policy_revision": 0, "channel": "stable"},
		"sent_at": "2026-11-24T09:14:03Z",
		"queue": {"depth": 0, "pressure": "normal"}
	}`
}

func postWith(t *testing.T, client *http.Client, url, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading response: %v", err)
	}
	return resp, payload
}

func post(t *testing.T, srv *httptest.Server, path, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	return postWith(t, srv.Client(), srv.URL+path, body, headers)
}

// clientFor returns a client that trusts the test server and presents d's
// enrolled certificate.
func clientFor(t *testing.T, srv *httptest.Server, cert tls.Certificate) *http.Client {
	t.Helper()
	transport, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("the test server client does not use an http.Transport")
	}
	tr := transport.Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	return &http.Client{Transport: tr}
}

// enrollDevice enrolls a device and returns the agent side of its identity.
func enrollDevice(t *testing.T, srv *httptest.Server) *testDevice {
	t.Helper()
	body, key := enrollBody(t, testEnrollToken)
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

// envelopeHeaders signs body as d, with a fresh nonce and the current time.
func envelopeHeaders(t *testing.T, d *testDevice, body string) map[string]string {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generating nonce: %v", err)
	}
	return signEnvelope(d, body, time.Now().UTC().Format(time.RFC3339Nano), hex.EncodeToString(raw[:]))
}

func signEnvelope(d *testDevice, body, stamp, nonce string) map[string]string {
	sig := ed25519.Sign(d.Key, v1.EnvelopeInput(http.MethodPost, v1.PathSync, stamp, nonce, []byte(body)))
	return map[string]string{
		v1.HeaderDevice:    d.ID,
		v1.HeaderTimestamp: stamp,
		v1.HeaderNonce:     nonce,
		v1.HeaderSignature: base64.StdEncoding.EncodeToString(sig),
	}
}

// syncAs submits body with d's certificate and envelope.
func syncAs(t *testing.T, srv *httptest.Server, d *testDevice, body string) (*http.Response, []byte) {
	t.Helper()
	return postWith(t, clientFor(t, srv, d.Cert), srv.URL+v1.PathSync, body, envelopeHeaders(t, d, body))
}

// The server chooses the device id and signs a client certificate for the
// agent's key; the agent's proposed id is ignored.
func TestEnrollIssuesServerSideIdentity(t *testing.T) {
	srv, data, authority, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	if device.ID == "" || device.ID == "agent-local-proposal" {
		t.Fatalf("device_id = %q, want an id the server issued", device.ID)
	}
	cert := device.Cert.Leaf
	if cert == nil {
		parsed, err := x509.ParseCertificate(device.Cert.Certificate[0])
		if err != nil {
			t.Fatalf("parsing certificate: %v", err)
		}
		cert = parsed
	}
	if cert.Subject.CommonName != device.ID {
		t.Errorf("certificate CN = %q, want the server-issued device id", cert.Subject.CommonName)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CACertificatePEM()) {
		t.Fatal("the CA certificate does not parse")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("the issued certificate does not verify as a client certificate: %v", err)
	}

	identity, ok := data.Identity(device.ID)
	if !ok {
		t.Fatal("the enrollment was not recorded")
	}
	sum := sha256.Sum256(cert.Raw)
	if identity.Fingerprint != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("stored fingerprint = %q, want the issued certificate's", identity.Fingerprint)
	}
	if identity.PublicKey == "" {
		t.Error("the enrollment did not record the key that signs request envelopes")
	}
	if identity.Epoch != 1 {
		t.Errorf("identity epoch = %d, want 1", identity.Epoch)
	}

	// The enrolled device may sync over mutual TLS with a signed envelope.
	resp, payload := syncAs(t, srv, device, syncBodyFor(device.ID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enrolled sync status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
}

// A token that names a group enrolls its device into that group, so a rollout
// wave can target the group from the first sync without an operator moving the
// device by hand.
func TestGroupScopedEnrollmentTokenSetsDeviceGroup(t *testing.T) {
	tokens := `{"tokens": [{"token": "group-token-0123456789abcd", "label": "site-a", "group": "ring-1", "expires_at": "2028-01-01T00:00:00Z"}]}`
	srv, _, _, _, _ := newEnrolledServerWithTokens(t, tokens)
	body, _ := enrollBody(t, "group-token-0123456789abcd")
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d, want 201; body: %s", resp.StatusCode, payload)
	}
	approve := `{"channel":"stable","release":"0.3.0","sha256":"` + testApprovalSHA + `"}`
	if resp, payload := post(t, srv, v1.PathReleases, approve, adminAuth()); resp.StatusCode != http.StatusCreated {
		t.Fatalf("approving release: %d %s", resp.StatusCode, payload)
	}
	roll := postRollout(t, srv, `{"channel":"stable","waves":[{"percent":0,"groups":["ring-1"]}]}`)
	req, err := http.NewRequest(http.MethodGet, srv.URL+v1.PathRolloutPrefix+roll.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range viewerAuth() {
		req.Header.Set(k, v)
	}
	viewResp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET rollout: %v", err)
	}
	defer viewResp.Body.Close()
	var out v1.RolloutResponse
	if err := json.NewDecoder(viewResp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if viewResp.StatusCode != http.StatusOK {
		t.Fatalf("rollout status = %d, want 200", viewResp.StatusCode)
	}
	if len(out.Rollout.Waves) != 1 || out.Rollout.Waves[0].Devices != 1 {
		t.Fatalf("waves = %+v, want the enrolled device in group ring-1", out.Rollout.Waves)
	}
}

func TestEnrollRejectsUsedToken(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	enrollDevice(t, srv)

	body, _ := enrollBody(t, testEnrollToken)
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeEnrollTokenInvalid)
}

func TestEnrollRejectsUnknownToken(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)

	body, _ := enrollBody(t, "not-a-real-token-000000")
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeEnrollTokenInvalid)
}

func TestEnrollRejectsUnusableCSR(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)

	body := `{"protocol":1,"token":"` + testEnrollToken + `","agent":{"uuid":"u","version":"1.2.0","platform":"linux","arch":"amd64"},"csr":"bm90IGEgY3Ny"}`
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeCSRInvalid)
}

// A sync with no client certificate is refused before its body is considered:
// enrollment makes the issued certificate the only way in.
func TestSyncRequiresClientCertificate(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)

	body := syncBodyFor("0f5f2c1e-5b6a-4d7e-8f00-1234567890ab")
	resp, payload := post(t, srv, v1.PathSync, body, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeClientCertificateRequired)
}

// A certificate the CA signed for a device the server never enrolled is a valid
// credential for no identity.
func TestSyncRejectsUnenrolledCertificate(t *testing.T) {
	srv, _, authority, _ := newEnrolledServer(t)
	csr, key := newCSR(t)
	issued, err := authority.Issue("ghost-device", csr, time.Now().UTC())
	if err != nil {
		t.Fatalf("issuing a certificate for an unenrolled device: %v", err)
	}
	pair, err := tls.X509KeyPair(issued.CertificatePEM, keyPEM(t, key))
	if err != nil {
		t.Fatalf("pairing certificate: %v", err)
	}
	ghost := &testDevice{ID: "ghost-device", Key: key, Cert: pair}

	resp, payload := syncAs(t, srv, ghost, syncBodyFor(ghost.ID))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceNotEnrolled)
}

func TestSyncRejectsDeviceMismatch(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	// The certificate identifies one device; the body claims another.
	body := syncBodyFor("0f5f2c1e-5b6a-4d7e-8f00-1234567890ab")
	resp, payload := postWith(t, clientFor(t, srv, device.Cert), srv.URL+v1.PathSync, body, envelopeHeaders(t, device, body))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceMismatch)
}

func TestSyncRejectsBadSignature(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	body := syncBodyFor(device.ID)

	headers := envelopeHeaders(t, device, body)
	// Sign a different body: the signature no longer covers what is sent.
	other := signEnvelope(device, body+" ", headers[v1.HeaderTimestamp], headers[v1.HeaderNonce])
	resp, payload := postWith(t, clientFor(t, srv, device.Cert), srv.URL+v1.PathSync, body, other)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeSignatureInvalid)
}

func TestSyncRejectsStaleEnvelope(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	body := syncBodyFor(device.ID)

	stale := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	headers := signEnvelope(device, body, stale, "0123456789abcdef")
	resp, payload := postWith(t, clientFor(t, srv, device.Cert), srv.URL+v1.PathSync, body, headers)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeSignatureInvalid)
}

func TestSyncRejectsReplayedNonce(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	body := syncBodyFor(device.ID)
	headers := envelopeHeaders(t, device, body)
	client := clientFor(t, srv, device.Cert)

	if resp, payload := postWith(t, client, srv.URL+v1.PathSync, body, headers); resp.StatusCode != http.StatusOK {
		t.Fatalf("first sync status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	resp, payload := postWith(t, client, srv.URL+v1.PathSync, body, headers)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed sync status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeReplayDetected)
}

func TestRevokedDeviceCannotSync(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	resp, payload := post(t, srv, v1.PathRevoke,
		`{"device_id":"`+device.ID+`","reason":"lost"}`,
		adminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	var revoked v1.RevokeResponse
	if err := json.Unmarshal(payload, &revoked); err != nil {
		t.Fatalf("decoding revoke response: %v", err)
	}
	if revoked.DeviceID != device.ID || revoked.RevokedAt.IsZero() {
		t.Errorf("revoke response = %+v, want the device and a timestamp", revoked)
	}

	// The certificate is still valid, but the identity behind it is not.
	resp, payload = syncAs(t, srv, device, syncBodyFor(device.ID))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked sync status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceRevoked)
}

func TestRevokeRequiresOperatorCredentials(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	body := `{"device_id":"` + device.ID + `"}`

	for name, headers := range map[string]map[string]string{
		"no credentials": nil,
		"wrong password": {"Authorization": basicAuth(testAdminUser, "wrong-operator-password")},
		"unknown user":   {"Authorization": basicAuth("nobody", testAdminPassword)},
		"agent identity": {"Authorization": device.ID},
		"bearer is gone": {"Authorization": "Bearer " + testAdminPassword},
	} {
		resp, payload := post(t, srv, v1.PathRevoke, body, headers)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401; body: %s", name, resp.StatusCode, payload)
		}
		assertErrorCode(t, payload, protocol.CodeUnauthorized)
	}
}

func TestRevokeUnknownDevice(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)

	resp, payload := post(t, srv, v1.PathRevoke, `{"device_id":"nope"}`, adminAuth())
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeUnknownDevice)
}

// Without enrollment configured the server stays in its documented local mode:
// devices are trusted by network position, which is why a non-loopback bind is
// refused by cmd/cscanner-server.
func TestEnrollmentDisabledKeepsLocalMode(t *testing.T) {
	srv, _ := newTestServerWithStore(t)

	if resp, payload := post(t, srv, v1.PathSync, syncBody(v1.Version), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("sync status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	body, _ := enrollBody(t, testEnrollToken)
	if resp, _ := post(t, srv, v1.PathEnroll, body, nil); resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("enroll status = %d, want 501 when enrollment is not configured", resp.StatusCode)
	}
	if resp, _ := post(t, srv, v1.PathRevoke, `{"device_id":"x"}`, nil); resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("revoke status = %d, want 501 when enrollment is not configured", resp.StatusCode)
	}
}

func assertErrorCode(t *testing.T, payload []byte, want string) {
	t.Helper()
	var e v1.ErrorResponse
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatalf("decoding error body: %v; body: %s", err, payload)
	}
	if e.Error != want {
		t.Errorf("error = %q, want %q; body: %s", e.Error, want, payload)
	}
	if e.Protocol != protocol.Current {
		t.Errorf("protocol = %d, want %d", e.Protocol, protocol.Current)
	}
}

// Enrollment without a way to revoke is refused at configuration time, and
// enrollment without TLS is refused because the certificate would never be
// presented on the wire.
func TestEnrollmentConfigRequiresRevocationAndTLS(t *testing.T) {
	authority, err := enroll.OpenAuthority(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("opening CA: %v", err)
	}
	tokens, err := enroll.LoadTokens(strings.NewReader(`{"tokens": [{"token": "` + testEnrollToken + `"}]}`))
	if err != nil {
		t.Fatalf("loading tokens: %v", err)
	}
	auditLog, _ := testAuditLog(t)
	if _, err := New(Config{Enrollment: &Enrollment{Tokens: tokens, Authority: authority}}); err == nil {
		t.Fatal("New accepted enrollment with no operator accounts")
	}
	if _, err := New(Config{Accounts: sharedTestAccounts(), Audit: auditLog, Enrollment: &Enrollment{Tokens: tokens}}); err == nil {
		t.Fatal("New accepted enrollment with no certificate authority")
	}

	certFile, keyFile, err := tlsutil.EnsureSelfSigned(t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("generating TLS material: %v", err)
	}
	if _, err := New(Config{
		Accounts:   sharedTestAccounts(),
		Audit:      auditLog,
		Enrollment: &Enrollment{Tokens: tokens, Authority: authority},
	}); err == nil {
		t.Fatal("New accepted enrollment with no TLS certificate")
	}
	if _, err := New(Config{
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
		Accounts:    sharedTestAccounts(),
		Audit:       auditLog,
		Enrollment: &Enrollment{
			Tokens: tokens, Authority: authority,
		},
	}); err != nil {
		t.Fatalf("New rejected a valid enrollment configuration: %v", err)
	}
}
