package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// writeCredentialExpiring stores a credential for device with the given expiry.
func writeCredentialExpiring(t *testing.T, dir, device string, expires time.Time) *credential {
	t.Helper()
	keyPEM, _, err := newKeyAndCSR()
	if err != nil {
		t.Fatalf("newKeyAndCSR: %v", err)
	}
	cred := &credential{
		DeviceID:       device,
		CertificatePEM: "-----BEGIN CERTIFICATE-----\nOLDCERT\n-----END CERTIFICATE-----",
		PrivateKeyPEM:  string(keyPEM),
		CAPEM:          "OLDDATA",
		PolicyKeyPEM:   "POLICYKEY",
		ExpiresAt:      expires,
	}
	if err := saveCredential(dir, cred); err != nil {
		t.Fatalf("saveCredential: %v", err)
	}
	return cred
}

// verifyEnvelope checks the signed envelope headers on req against body, path
// and the expected device key.
func verifyEnvelope(t *testing.T, req *http.Request, body []byte, path, device string, pub ed25519.PublicKey) bool {
	t.Helper()
	if got := req.Header.Get(v1.HeaderDevice); got != device {
		t.Errorf("envelope device = %q, want %q", got, device)
		return false
	}
	stamp := req.Header.Get(v1.HeaderTimestamp)
	nonce := req.Header.Get(v1.HeaderNonce)
	sig, err := base64.StdEncoding.DecodeString(req.Header.Get(v1.HeaderSignature))
	if err != nil {
		t.Errorf("decoding envelope signature: %v", err)
		return false
	}
	if stamp == "" || nonce == "" {
		t.Error("envelope is missing the timestamp or nonce")
		return false
	}
	if !ed25519.Verify(pub, v1.EnvelopeInput(req.Method, path, stamp, nonce, body), sig) {
		t.Errorf("envelope signature does not verify for %s", path)
		return false
	}
	return true
}

func publicKeyOf(t *testing.T, keyPEM string) ed25519.PublicKey {
	t.Helper()
	c := &credential{PrivateKeyPEM: keyPEM}
	priv, err := c.privateKey()
	if err != nil {
		t.Fatalf("privateKey: %v", err)
	}
	return priv.Public().(ed25519.PublicKey)
}

func csrPublicKey(t *testing.T, csrPEM string) ed25519.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("the renewal request carries no PEM CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parsing CSR: %v", err)
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatal("the renewal CSR key is not Ed25519")
	}
	return pub
}

func TestRenewIdentityBeforeExpiryReplacesCredential(t *testing.T) {
	dir := t.TempDir()
	old := writeCredentialExpiring(t, dir, "renew-device-1", time.Now().UTC().Add(time.Hour))
	oldPriv, err := old.privateKey()
	if err != nil {
		t.Fatalf("old private key: %v", err)
	}
	oldPub := oldPriv.Public().(ed25519.PublicKey)

	var (
		mu             sync.Mutex
		renews         int
		syncs          int
		renewedPub     ed25519.PublicKey
		syncVerified   bool
		newExpiry      = time.Now().UTC().Add(365 * 24 * time.Hour)
		renewedCertPEM = "-----BEGIN CERTIFICATE-----\nNEWCERT\n-----END CERTIFICATE-----"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case v1.PathIdentityRenew:
			mu.Lock()
			renews++
			mu.Unlock()
			if !verifyEnvelope(t, r, body, v1.PathIdentityRenew, old.DeviceID, oldPub) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var req v1.IdentityRenewRequest
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("decoding renewal request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			renewedPub = csrPublicKey(t, req.CSR)
			_ = json.NewEncoder(w).Encode(v1.IdentityRenewResponse{
				Protocol:    v1.Version,
				ServerTime:  time.Now().UTC(),
				DeviceID:    old.DeviceID,
				Certificate: renewedCertPEM,
				CA:          "NEWDATA",
				ExpiresAt:   newExpiry,
			})
		case v1.PathSync:
			mu.Lock()
			syncs++
			mu.Unlock()
			var req v1.SyncRequest
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("decoding sync request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if renewedPub != nil {
				syncVerified = verifyEnvelope(t, r, body, v1.PathSync, old.DeviceID, renewedPub)
			}
			_ = json.NewEncoder(w).Encode(v1.SyncResponse{Protocol: v1.Version, ServerTime: time.Now().UTC()})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	a, _ := newTestAgent(t, srv.URL, Config{StateDir: dir})
	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if renews != 1 {
		t.Errorf("renewals = %d, want 1", renews)
	}
	if syncs != 1 {
		t.Errorf("syncs = %d, want 1", syncs)
	}
	if !syncVerified {
		t.Error("the sync after renewal was not signed with the renewed key")
	}
	if a.uuid != old.DeviceID || a.revoked {
		t.Errorf("identity after renewal = uuid %q revoked %v, want %q and not revoked", a.uuid, a.revoked, old.DeviceID)
	}
	stored, err := loadCredential(dir)
	if err != nil {
		t.Fatalf("loadCredential: %v", err)
	}
	if stored.CertificatePEM != renewedCertPEM || stored.CAPEM != "NEWDATA" {
		t.Errorf("stored credential certificate/CA were not replaced: %+v", stored)
	}
	if !stored.ExpiresAt.Equal(newExpiry) {
		t.Errorf("stored expiry = %v, want %v", stored.ExpiresAt, newExpiry)
	}
	if stored.PolicyKeyPEM != "POLICYKEY" {
		t.Error("renewal lost the pinned policy key")
	}
	if !ed25519.PublicKey(publicKeyOf(t, stored.PrivateKeyPEM)).Equal(renewedPub) {
		t.Error("the stored private key is not the key from the renewal CSR")
	}
}

func TestRenewIdentitySkippedWhenCertificateNotNearExpiry(t *testing.T) {
	dir := t.TempDir()
	cred := writeCredentialExpiring(t, dir, "renew-device-2", time.Now().UTC().Add(90*24*time.Hour))
	credPriv, _ := cred.privateKey()
	pub := credPriv.Public().(ed25519.PublicKey)

	var renews, syncs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case v1.PathIdentityRenew:
			renews++
			w.WriteHeader(http.StatusInternalServerError)
		case v1.PathSync:
			syncs++
			verifyEnvelope(t, r, body, v1.PathSync, cred.DeviceID, pub)
			_ = json.NewEncoder(w).Encode(v1.SyncResponse{Protocol: v1.Version, ServerTime: time.Now().UTC()})
		}
	}))
	t.Cleanup(srv.Close)

	a, _ := newTestAgent(t, srv.URL, Config{StateDir: dir})
	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if renews != 0 || syncs != 1 {
		t.Errorf("renews = %d, syncs = %d, want 0 and 1", renews, syncs)
	}
}

func TestRenewIdentityRefusedWhenRevokedPersistsState(t *testing.T) {
	dir := t.TempDir()
	writeCredentialExpiring(t, dir, "renew-device-3", time.Now().UTC().Add(time.Hour))

	var mu sync.Mutex
	renews, syncs := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case v1.PathIdentityRenew:
			mu.Lock()
			renews++
			mu.Unlock()
			_ = body
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(v1.ErrorResponse{
				Protocol: v1.Version,
				Error:    protocol.CodeDeviceRevoked,
				Message:  "identity revoked",
			})
		case v1.PathSync:
			mu.Lock()
			syncs++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(v1.SyncResponse{Protocol: v1.Version, ServerTime: time.Now().UTC()})
		}
	}))
	t.Cleanup(srv.Close)

	a, _ := newTestAgent(t, srv.URL, Config{StateDir: dir})
	_, err := a.SyncOnce(context.Background())
	var identity *IdentityError
	if !errors.As(err, &identity) {
		t.Fatalf("error = %v (%T), want *IdentityError", err, err)
	}
	if identity.Code != protocol.CodeDeviceRevoked {
		t.Errorf("code = %q, want %q", identity.Code, protocol.CodeDeviceRevoked)
	}
	if !a.revoked {
		t.Error("the agent did not record that its identity was revoked")
	}
	if !revokedMarkerPresent(dir) {
		t.Error("the revoked state was not persisted")
	}
	if syncs != 0 {
		t.Errorf("syncs after a refused renewal = %d, want 0", syncs)
	}

	// A restarted agent keeps the revoked state and does not contact the server.
	restarted, _ := newTestAgent(t, srv.URL, Config{StateDir: dir})
	if !restarted.revoked {
		t.Fatal("the restarted agent forgot the revoked state")
	}
	_, err = restarted.SyncOnce(context.Background())
	if !errors.As(err, &identity) || identity.Code != protocol.CodeDeviceRevoked {
		t.Fatalf("restarted sync error = %v, want device_revoked", err)
	}
	if renews != 1 {
		t.Errorf("renewals after restart = %d, want 1", renews)
	}

	d, err := Diagnose(context.Background(), Config{StateDir: dir, Channel: "stable"}, DiagOptions{})
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if !d.Identity.Revoked {
		t.Error("diagnostics do not report the revoked identity")
	}
}

func TestRenewIdentityRejectsChangedDeviceID(t *testing.T) {
	dir := t.TempDir()
	cred := writeCredentialExpiring(t, dir, "renew-device-4", time.Now().UTC().Add(time.Hour))
	original, err := loadCredential(dir)
	if err != nil {
		t.Fatalf("loadCredential: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case v1.PathIdentityRenew:
			_ = json.NewEncoder(w).Encode(v1.IdentityRenewResponse{
				Protocol:    v1.Version,
				ServerTime:  time.Now().UTC(),
				DeviceID:    "another-device",
				Certificate: "CERT",
				ExpiresAt:   time.Now().UTC().Add(365 * 24 * time.Hour),
			})
		case v1.PathSync:
			t.Error("sync was sent after a rejected renewal")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)

	a, _ := newTestAgent(t, srv.URL, Config{StateDir: dir})
	if _, err := a.SyncOnce(context.Background()); err == nil {
		t.Fatal("SyncOnce accepted a renewal for another device id")
	}
	stored, err := loadCredential(dir)
	if err != nil {
		t.Fatalf("loadCredential: %v", err)
	}
	if stored.DeviceID != cred.DeviceID || stored.CertificatePEM != original.CertificatePEM || !stored.ExpiresAt.Equal(original.ExpiresAt) {
		t.Error("a refused renewal changed the stored credential")
	}
}
