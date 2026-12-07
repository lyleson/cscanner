package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// signingKeyFileName is the server's policy signing key inside its data
// directory. It is separate from the agent CA and from any update/TUF key: a
// policy signature cannot make an agent install anything (AGENTS.md §2.4).
const signingKeyFileName = "policy-signing-key.pem"

// SigningKey is the management server's policy signing key.
type SigningKey struct {
	private ed25519.PrivateKey
}

// OpenSigningKey loads the policy signing key from dir, creating one on first
// use with owner-only permissions. An unreadable or malformed key is an error,
// never a reason to mint a replacement: a new key would invalidate every pinned
// agent.
func OpenSigningKey(dir string) (*SigningKey, error) {
	if dir == "" {
		return nil, errors.New("policy signing key directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the policy key directory: %w", err)
	}
	path := filepath.Join(dir, signingKeyFileName)
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return createSigningKey(path)
	case err != nil:
		return nil, fmt.Errorf("reading the policy signing key: %w", err)
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s does not contain a PEM block", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing the policy signing key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an Ed25519 private key", path)
	}
	return &SigningKey{private: key}, nil
}

// createSigningKey writes a fresh key atomically at 0600.
func createSigningKey(path string) (*SigningKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating the policy signing key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("encoding the policy signing key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	tmp, err := os.CreateTemp(filepath.Dir(path), "policy-key-*")
	if err != nil {
		return nil, fmt.Errorf("creating the policy key file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("securing the policy key file: %w", err)
	}
	if _, err := tmp.Write(block); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("writing the policy key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("syncing the policy key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("closing the policy key: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, fmt.Errorf("installing the policy key: %w", err)
	}
	return &SigningKey{private: priv}, nil
}

// PublicKeyPEM is the pinned public half a server sends at enrollment.
func (k *SigningKey) PublicKeyPEM() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(k.private.Public())
	if err != nil {
		return "", fmt.Errorf("encoding the policy public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// Sign signs the canonical form of a policy document with this key.
func (k *SigningKey) Sign(raw []byte) (string, error) {
	return Sign(k.private, raw)
}

// ParsePublicKeyPEM parses the pinned policy public key an agent stores.
func ParsePublicKeyPEM(text string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("the pinned policy key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing the pinned policy key: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the pinned policy key is not Ed25519")
	}
	return key, nil
}
