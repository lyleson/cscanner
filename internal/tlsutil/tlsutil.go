// Package tlsutil creates local TLS material for development.
//
// It is not a certificate authority and must not be used to secure a
// deployment: the certificate it writes is self-signed, valid for a year and
// only for the hosts it was asked for. A real deployment passes its own
// certificate and key (-tls-cert / -tls-key) so agents can verify the server
// with the CA they already trust (SECURITY.md §3.3).
package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	certFile = "server.crt"
	keyFile  = "server.key"
	lifetime = 365 * 24 * time.Hour
)

// EnsureSelfSigned returns the paths of a self-signed server certificate and
// key, creating them in dir on first use so a restarted server keeps the same
// identity. It fails rather than inventing a certificate for an empty host
// list, because a certificate for no name verifies against nothing.
func EnsureSelfSigned(dir string, hosts []string) (certPath, keyPath string, err error) {
	if dir == "" {
		return "", "", errors.New("TLS directory is required")
	}
	certPath = filepath.Join(dir, certFile)
	keyPath = filepath.Join(dir, keyFile)
	if _, certErr := os.Stat(certPath); certErr == nil {
		if _, keyErr := os.Stat(keyPath); keyErr == nil {
			return certPath, keyPath, nil
		}
		return "", "", fmt.Errorf("TLS material in %s is incomplete: restore both %s and %s, or remove both to regenerate", dir, certFile, keyFile)
	}
	if len(hosts) == 0 {
		return "", "", errors.New("a self-signed certificate needs at least one host name")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("creating TLS directory: %w", err)
	}

	// ECDSA P-256 rather than Ed25519: every TLS stack in common use (including
	// Windows Schannel and older OpenSSL, which curl may use) can verify it, so
	// a development server is reachable with ordinary tools.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generating TLS key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", fmt.Errorf("generating certificate serial: %w", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hosts[0], Organization: []string{"CScanner"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		return "", "", fmt.Errorf("creating TLS certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("encoding TLS key: %w", err)
	}
	if err := writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return "", "", err
	}
	if err := writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// writeAtomic replaces a file so a crash never leaves half a key or
// certificate, and keeps the key readable only by the server account.
func writeAtomic(path string, data []byte) error {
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
