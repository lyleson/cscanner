package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// newCSR returns a certificate request signed by a fresh key, as an agent sends
// it: the private half never leaves the caller.
func newCSR(t *testing.T) string {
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
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestAuthorityIssuesClientCertificate(t *testing.T) {
	authority, err := OpenAuthority(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("OpenAuthority: %v", err)
	}
	now := time.Now().UTC()
	issued, err := authority.Issue("device-1", newCSR(t), now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	block, _ := pem.Decode(issued.CertificatePEM)
	if block == nil {
		t.Fatal("issued certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parsing issued certificate: %v", err)
	}
	if cert.Subject.CommonName != "device-1" {
		t.Errorf("common name = %q, want the server-issued device id", cert.Subject.CommonName)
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
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Error("the agent certificate is also valid for server authentication")
	}
	if issued.ExpiresAt.Before(now.Add(300 * 24 * time.Hour)) {
		t.Errorf("expires_at = %v, want a useful lifetime", issued.ExpiresAt)
	}
}

// The CA must survive a restart, or every server restart would invalidate every
// agent's identity.
func TestAuthorityIsPersisted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	first, err := OpenAuthority(dir)
	if err != nil {
		t.Fatalf("OpenAuthority: %v", err)
	}
	second, err := OpenAuthority(dir)
	if err != nil {
		t.Fatalf("reopening the CA: %v", err)
	}
	if string(first.CACertificatePEM()) != string(second.CACertificatePEM()) {
		t.Error("reopening the CA produced a different certificate")
	}
	issued, err := second.Issue("device-1", newCSR(t), time.Now().UTC())
	if err != nil {
		t.Fatalf("Issue from the reopened CA: %v", err)
	}
	block, _ := pem.Decode(issued.CertificatePEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parsing issued certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(first.CACertificatePEM())
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("a certificate from the reopened CA does not verify against the original CA: %v", err)
	}
}

func TestIssueRejectsUnusableRequest(t *testing.T) {
	authority, err := OpenAuthority(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("OpenAuthority: %v", err)
	}
	for _, csr := range []string{
		"",
		"not a certificate request",
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})),
	} {
		if _, err := authority.Issue("device-1", csr, time.Now().UTC()); !errors.Is(err, ErrCSRInvalid) {
			t.Errorf("Issue(%q) = %v, want ErrCSRInvalid", csr, err)
		}
	}
}

func TestTokenSetFindsAndExpires(t *testing.T) {
	set, err := LoadTokens(strings.NewReader(`{"tokens": [
		{"token": "token-aaaaaaaaaaaaaaaa", "label": "a", "group": "ring-1", "expires_at": "2026-12-01T00:00:00Z"},
		{"token": "token-bbbbbbbbbbbbbbbb", "label": "b", "expires_at": "2026-01-01T00:00:00Z"}
	]}`))
	if err != nil {
		t.Fatalf("LoadTokens: %v", err)
	}
	if tok, err := set.Find("token-aaaaaaaaaaaaaaaa", testNow); err != nil || tok.Label != "a" || tok.Group != "ring-1" {
		t.Errorf("Find(valid) = %+v, %v; want token a scoped to ring-1", tok, err)
	}
	if _, err := set.Find("token-bbbbbbbbbbbbbbbb", testNow); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Find(expired) = %v, want ErrTokenExpired", err)
	}
	if _, err := set.Find("token-cccccccccccccccc", testNow); !errors.Is(err, ErrTokenUnknown) {
		t.Errorf("Find(unknown) = %v, want ErrTokenUnknown", err)
	}
	if _, err := set.Find("", testNow); !errors.Is(err, ErrTokenUnknown) {
		t.Errorf("Find(empty) = %v, want ErrTokenUnknown", err)
	}
}

func TestLoadTokensRejectsBadFiles(t *testing.T) {
	for _, doc := range []string{
		`{}`,
		`{"tokens": [{"token": "short"}]}`,
		`{"tokens": [{"token": "token-aaaaaaaaaaaaaaaa"}, {"token": "token-aaaaaaaaaaaaaaaa"}]}`,
		`{"tokens": [{"token": "token-aaaaaaaaaaaaaaaa", "ttl": 5}]}`,
		`{"tokens": [{"token": "token-aaaaaaaaaaaaaaaa", "group": "not a group"}]}`,
		`{"tokens": [{"token": "token-aaaaaaaaaaaaaaaa", "group": "group/slash"}]}`,
	} {
		if _, err := LoadTokens(strings.NewReader(doc)); err == nil {
			t.Errorf("LoadTokens accepted %s", doc)
		}
	}
}

// The store keeps only the hash, so two tokens hash differently and the same
// token hashes identically.
func TestHashIsStableAndNotTheToken(t *testing.T) {
	a := Hash("token-aaaaaaaaaaaaaaaa")
	if a != Hash("token-aaaaaaaaaaaaaaaa ") {
		t.Error("trivial whitespace changed the token hash")
	}
	if a == Hash("token-bbbbbbbbbbbbbbbb") {
		t.Error("different tokens hash the same")
	}
	if strings.Contains(a, "token") {
		t.Error("the hash contains the token")
	}
}

func TestDeviceIDIsVersion4(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		id, err := DeviceID()
		if err != nil {
			t.Fatalf("DeviceID: %v", err)
		}
		if len(id) != 36 || id[14] != '4' {
			t.Fatalf("DeviceID = %q, want a version 4 UUID", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("DeviceID repeated %q", id)
		}
		seen[id] = struct{}{}
	}
}
