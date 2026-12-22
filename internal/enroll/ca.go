package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// CertificateLifetime is how long an issued agent certificate is valid. It
	// is short enough that a revoked device loses access at a bounded horizon
	// even if revocation is missed, and long enough not to churn on every
	// deployment cycle.
	CertificateLifetime = 365 * 24 * time.Hour

	caLifetime = 10 * 365 * 24 * time.Hour

	caCertFile = "agent-ca.crt"
	caKeyFile  = "agent-ca.key"
)

// Authority is the server's agent certificate authority. It signs only client
// certificates for enrolled devices: it issues no server certificates and no
// code-signing authority, so compromising the management server still cannot
// make an agent trust a malicious update (ARCHITECTURE.md §8).
type Authority struct {
	cert    *x509.Certificate
	certPEM []byte
	key     ed25519.PrivateKey
}

// OpenAuthority loads the CA from dir, creating it on first use. The key is
// created 0600 in a 0700 directory; it must be protected like any other server
// secret (SECURITY.md §4).
func OpenAuthority(dir string) (*Authority, error) {
	if dir == "" {
		return nil, errors.New("enrollment CA directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating CA directory: %w", err)
	}
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		return parseAuthority(certPEM, keyPEM)
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return createAuthority(certPath, keyPath)
	}
	return nil, fmt.Errorf("CA material in %s is incomplete (certificate: %v, key: %v); restore both files or remove both to create a new CA",
		dir, certErr, keyErr)
}

// CACertificatePEM returns the CA certificate an agent stores to validate the
// server later.
func (a *Authority) CACertificatePEM() []byte {
	out := make([]byte, len(a.certPEM))
	copy(out, a.certPEM)
	return out
}

// Issued is one certificate the authority signed for a device.
//
// PublicKeyPEM is the key from the certificate request. The server keeps it so
// it can verify the signed request envelope on every later sync without the
// private half ever leaving the endpoint.
type Issued struct {
	CertificatePEM []byte
	PublicKeyPEM   []byte
	Fingerprint    string
	Serial         string
	ExpiresAt      time.Time
}

// Issue signs the device's certificate request. The certificate binds the
// server-issued device id as its subject and is usable only for TLS client
// authentication; the device keeps its private key, which never reaches the
// server.
func (a *Authority) Issue(deviceID string, csrPEM string, now time.Time) (*Issued, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("%w: expected a PEM PKCS#10 certificate request", ErrCSRInvalid)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCSRInvalid, err)
	}
	// A request whose signature does not verify is not a proof of possession,
	// so it is useless as an identity claim.
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCSRInvalid, err)
	}
	if deviceID == "" {
		return nil, errors.New("device id is required")
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: public key: %v", ErrCSRInvalid, err)
	}

	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: deviceID, Organization: []string{"CScanner"}},
		NotBefore:             now.Add(-time.Minute).UTC(),
		NotAfter:              now.Add(CertificateLifetime).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, csr.PublicKey, a.key)
	if err != nil {
		return nil, fmt.Errorf("signing agent certificate: %w", err)
	}
	sum := sha256.Sum256(der)
	return &Issued{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PublicKeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKeyDER}),
		Fingerprint:    "sha256:" + hex.EncodeToString(sum[:]),
		Serial:         serial.Text(16),
		ExpiresAt:      template.NotAfter,
	}, nil
}

const crlLifetime = 7 * 24 * time.Hour

// RevokedCertificate is one revoked device certificate named in a CRL.
type RevokedCertificate struct {
	Serial    string
	RevokedAt time.Time
}

// CRL signs an X.509 certificate revocation list (DER) for the revoked device
// certificates. The CRL is signed by the Agent CA and carries no device ids,
// only serials and revocation times. An invalid serial is an error rather than
// silently omitted, so a revocation cannot disappear from the list.
func (a *Authority) CRL(revoked []RevokedCertificate, now time.Time) ([]byte, error) {
	now = now.UTC()
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		serial, ok := new(big.Int).SetString(strings.TrimSpace(r.Serial), 16)
		if !ok || serial.Sign() <= 0 {
			return nil, fmt.Errorf("revoked certificate serial %q is not a positive hexadecimal number", r.Serial)
		}
		at := r.RevokedAt.UTC()
		if at.IsZero() {
			at = now
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: at})
	}
	template := &x509.RevocationList{
		Number:                    big.NewInt(now.UnixNano()),
		ThisUpdate:                now,
		NextUpdate:                now.Add(crlLifetime),
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, a.cert, a.key)
	if err != nil {
		return nil, fmt.Errorf("signing the certificate revocation list: %w", err)
	}
	return der, nil
}

func createAuthority(certPath, keyPath string) (*Authority, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating agent CA key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "CScanner Agent CA", Organization: []string{"CScanner"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("creating agent CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing the new agent CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("encoding agent CA key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certPath, certPEM); err != nil {
		return nil, err
	}
	return &Authority{cert: cert, certPEM: certPEM, key: priv}, nil
}

func parseAuthority(certPEM, keyPEM []byte) (*Authority, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, errors.New("agent CA certificate file does not contain a certificate")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing agent CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("agent CA certificate is not a CA")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("agent CA key file does not contain a key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing agent CA key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("agent CA key is not an Ed25519 key")
	}
	return &Authority{cert: cert, certPEM: certPEM, key: key}, nil
}

// writeFileAtomic replaces a file so a crash cannot leave a half-written key or
// certificate that would make the CA unusable.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("creating temporary file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}

func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generating certificate serial: %w", err)
	}
	return serial, nil
}
