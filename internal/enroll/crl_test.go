package enroll

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestAuthoritySignsCertificateRevocationList(t *testing.T) {
	authority, err := OpenAuthority(t.TempDir())
	if err != nil {
		t.Fatalf("OpenAuthority: %v", err)
	}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	revokedAt := now.Add(-time.Hour)
	der, err := authority.CRL([]RevokedCertificate{{Serial: "0a1b", RevokedAt: revokedAt}}, now)
	if err != nil {
		t.Fatalf("CRL: %v", err)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	if err := list.CheckSignatureFrom(authority.cert); err != nil {
		t.Errorf("the CRL signature does not verify against the agent CA: %v", err)
	}
	if len(list.RevokedCertificateEntries) != 1 {
		t.Fatalf("CRL has %d entries, want 1", len(list.RevokedCertificateEntries))
	}
	entry := list.RevokedCertificateEntries[0]
	if entry.SerialNumber.Cmp(big.NewInt(0x0a1b)) != 0 {
		t.Errorf("revoked serial = %s, want 0a1b", entry.SerialNumber.Text(16))
	}
	if !entry.RevocationTime.Equal(revokedAt) {
		t.Errorf("revocation time = %v, want %v", entry.RevocationTime, revokedAt)
	}
	if !list.ThisUpdate.Equal(now) || !list.NextUpdate.After(now) {
		t.Errorf("CRL validity = %v .. %v, want %v .. after", list.ThisUpdate, list.NextUpdate, now)
	}

	empty, err := authority.CRL(nil, now)
	if err != nil {
		t.Fatalf("CRL with no revocations: %v", err)
	}
	emptyList, err := x509.ParseRevocationList(empty)
	if err != nil {
		t.Fatalf("ParseRevocationList(empty): %v", err)
	}
	if len(emptyList.RevokedCertificateEntries) != 0 {
		t.Errorf("empty CRL has %d entries, want 0", len(emptyList.RevokedCertificateEntries))
	}

	if _, err := authority.CRL([]RevokedCertificate{{Serial: "not-hex"}}, now); err == nil {
		t.Error("CRL accepted an invalid certificate serial")
	}
}
