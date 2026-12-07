package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"testing"

	"cscanner/internal/protocol/v1"
)

// signRequest must produce exactly what the server's verifyEnvelope recomputes:
// the device id, a timestamp, a fresh nonce and a signature over the body.
func TestSignRequestProducesVerifiableEnvelope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("encoding key: %v", err)
	}
	a := &Agent{credential: &credential{
		DeviceID:      "device-1",
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}}

	body := []byte(`{"protocol":1}`)
	req, err := http.NewRequest(http.MethodPost, "https://cscanner.example.test"+v1.PathSync, nil)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	if err := a.signRequest(req, body); err != nil {
		t.Fatalf("signRequest: %v", err)
	}

	if got := req.Header.Get(v1.HeaderDevice); got != "device-1" {
		t.Errorf("device header = %q, want the credential's device id", got)
	}
	stamp := req.Header.Get(v1.HeaderTimestamp)
	nonce := req.Header.Get(v1.HeaderNonce)
	if stamp == "" || nonce == "" {
		t.Fatal("the envelope is missing its timestamp or nonce")
	}

	raw, err := base64.StdEncoding.DecodeString(req.Header.Get(v1.HeaderSignature))
	if err != nil {
		t.Fatalf("signature is not base64: %v", err)
	}
	input := v1.EnvelopeInput(http.MethodPost, v1.PathSync, stamp, nonce, body)
	if !ed25519.Verify(pub, input, raw) {
		t.Error("the signature does not verify over the request envelope input")
	}

	// A second request must not reuse the nonce, or it would be a replay.
	again, err := http.NewRequest(http.MethodPost, "https://cscanner.example.test"+v1.PathSync, nil)
	if err != nil {
		t.Fatalf("building second request: %v", err)
	}
	if err := a.signRequest(again, body); err != nil {
		t.Fatalf("signRequest: %v", err)
	}
	if again.Header.Get(v1.HeaderNonce) == nonce {
		t.Error("two requests reused the same nonce")
	}
}
