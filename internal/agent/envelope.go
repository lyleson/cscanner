package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"cscanner/internal/protocol/v1"
)

// signRequest adds the envelope that binds this request's body to the device's
// enrolled key (AGENT_SPEC.md §5). A fresh nonce and timestamp make the
// signature single-use: the server refuses a captured request.
func (a *Agent) signRequest(req *http.Request, body []byte) error {
	return signRequestWith(a.credential, req, body)
}

// signRequestWith adds the signed envelope of AGENT_SPEC.md §5 using the given
// enrolled credential. It is shared by sync and the operator-requested support
// bundle upload.
func signRequestWith(cred *credential, req *http.Request, body []byte) error {
	if cred == nil {
		return errors.New("no enrolled credential to sign with")
	}
	key, err := cred.privateKey()
	if err != nil {
		return err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("generating request nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw[:])
	stamp := time.Now().UTC().Format(time.RFC3339Nano)

	req.Header.Set(v1.HeaderDevice, cred.DeviceID)
	req.Header.Set(v1.HeaderTimestamp, stamp)
	req.Header.Set(v1.HeaderNonce, nonce)
	req.Header.Set(v1.HeaderSignature, base64.StdEncoding.EncodeToString(
		ed25519.Sign(key, v1.EnvelopeInput(req.Method, req.URL.Path, stamp, nonce, body)),
	))
	return nil
}

// loadRootCAs returns the pool used to verify the management server. A nil pool
// means the system trust store; a configured bundle is added to it rather than
// replacing it, so a deployment can trust an internal CA without losing public
// roots for anything else it may reach.
func loadRootCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading server CA bundle: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("server CA bundle %s contains no PEM certificate", path)
	}
	return pool, nil
}
