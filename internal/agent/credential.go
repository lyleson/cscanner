package agent

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// credentialFileName is the server-issued identity inside the state directory.
const credentialFileName = "credential.json"

// revokedMarkerName records that the server reported this device identity as
// revoked. It is persisted so a restarted agent keeps the revoked state and
// does not retry as if nothing happened (AGENT_SPEC.md §4.2, §4.3).
const revokedMarkerName = "revoked"

// credential is the identity the server issued at enrollment.
//
// The certificate is bound to a device id the server chose, and the private key
// never leaves the endpoint: it proves this device holds the identity and signs
// each request envelope (AGENT_SPEC.md §4.1, §5). The CA bundle is kept with
// the credential for a later renewal or re-enrollment; the server's own TLS
// certificate is verified against the system trust store plus -server-ca.
type credential struct {
	DeviceID       string `json:"device_id"`
	CertificatePEM string `json:"certificate"`
	PrivateKeyPEM  string `json:"private_key"`
	CAPEM          string `json:"ca"`
	// PolicyKeyPEM is the policy signing key pinned at enrollment. Policy is
	// refused, not trusted, when it is absent (AGENT_SPEC.md §8).
	PolicyKeyPEM string `json:"policy_key,omitempty"`
	// ExpiresAt is the certificate's expiry, informational until the agent
	// checks it against the server's time during renewal.
	ExpiresAt time.Time `json:"expires_at"`
}

// tlsCertificate is the certificate/key pair the agent presents on every
// request after enrollment. The private key never leaves the endpoint.
func (c *credential) tlsCertificate() (tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(c.CertificatePEM), []byte(c.PrivateKeyPEM))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("loading the enrolled certificate: %w", err)
	}
	return pair, nil
}

// privateKey returns the Ed25519 key the certificate was issued for, which
// signs request envelopes.
func (c *credential) privateKey() (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(c.PrivateKeyPEM))
	if block == nil {
		return nil, errors.New("the stored private key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing the stored private key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the stored private key is not Ed25519")
	}
	return key, nil
}

// revokedMarkerPresent reports whether the server ended this identity earlier.
func revokedMarkerPresent(stateDir string) bool {
	if stateDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(stateDir, revokedMarkerName))
	return err == nil
}

// markRevoked persists the revoked state atomically at 0600. It is not an
// identity proof, only the agent's record that an operator ended the identity.
func markRevoked(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("creating state directory: %w", err)
	}
	tmp, err := os.CreateTemp(stateDir, "revoked-*")
	if err != nil {
		return fmt.Errorf("creating revoked marker: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing revoked marker: %w", err)
	}
	if _, err := fmt.Fprintf(tmp, "%s\n", time.Now().UTC().Format(time.RFC3339)); err != nil {
		tmp.Close()
		return fmt.Errorf("writing revoked marker: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing revoked marker: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing revoked marker: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(stateDir, revokedMarkerName)); err != nil {
		return fmt.Errorf("recording revoked marker: %w", err)
	}
	return nil
}

// loadCredential returns the stored credential, or nil when the agent has not
// enrolled. A state directory is required to hold one.
func loadCredential(stateDir string) (*credential, error) {
	if stateDir == "" {
		return nil, nil
	}
	path := filepath.Join(stateDir, credentialFileName)
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var c credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", path, err)
	}
	if c.DeviceID == "" || c.CertificatePEM == "" || c.PrivateKeyPEM == "" {
		// A half-usable identity would silently change the device id on the
		// next enrollment, so it is an error, not something to paper over.
		return nil, fmt.Errorf("%s is incomplete; remove it and enroll again", path)
	}
	return &c, nil
}

// saveCredential stores the credential atomically, readable only by the agent's
// own account (SECURITY.md §3.4).
func saveCredential(stateDir string, c *credential) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding credential: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("creating state directory: %w", err)
	}
	tmp, err := os.CreateTemp(stateDir, "credential-*")
	if err != nil {
		return fmt.Errorf("creating credential file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing credential file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing credential: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing credential: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing credential file: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(stateDir, credentialFileName)); err != nil {
		return fmt.Errorf("replacing credential file: %w", err)
	}
	return nil
}
