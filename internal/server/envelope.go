package server

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

const (
	// envelopeWindow bounds how far a request's timestamp may be from the
	// server's clock. It is long enough for ordinary clock drift and retries,
	// and short enough that a captured request is useless soon after.
	envelopeWindow = 5 * time.Minute

	// maxReplayNonces bounds the replay cache. Nonces only enter it after a
	// signature verifies, so only a device holding a valid key can fill it.
	maxReplayNonces = 10000
)

// replayCache remembers accepted envelope nonces for the freshness window, so a
// captured sync cannot be submitted twice. It is in memory only: a restart
// forgets nonces, which costs one accepted replay window, not correctness,
// because a replayed batch is still idempotent on item_id.
type replayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newReplayCache() *replayCache {
	return &replayCache{seen: make(map[string]time.Time)}
}

// accept records nonce if it has not been seen inside the window. Expired
// entries are dropped first so steady-state memory stays bounded by the number
// of syncs per window rather than by uptime.
func (c *replayCache) accept(nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, at := range c.seen {
		if now.Sub(at) > 2*envelopeWindow {
			delete(c.seen, k)
		}
	}
	if _, seen := c.seen[nonce]; seen {
		return false
	}
	if len(c.seen) >= maxReplayNonces {
		return false
	}
	c.seen[nonce] = now
	return true
}

// verifyEnvelope checks a request's signature against the key the server issued
// to this device at enrollment (AGENT_SPEC.md §5). It is only reached after the
// certificate has been verified and bound to the device.
func (s *Server) verifyEnvelope(r *http.Request, identity store.Identity, body []byte) (code, message string) {
	stamp := r.Header.Get(v1.HeaderTimestamp)
	nonce := r.Header.Get(v1.HeaderNonce)
	signature := r.Header.Get(v1.HeaderSignature)
	if stamp == "" || nonce == "" || signature == "" {
		return protocol.CodeSignatureInvalid,
			"the request is not signed: every sync carries a timestamp, a nonce and a signature from the enrolled key"
	}
	if len(nonce) < 8 || len(nonce) > 128 {
		return protocol.CodeSignatureInvalid, "the request nonce is not usable"
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return protocol.CodeSignatureInvalid, "the request timestamp is not RFC 3339"
	}
	now := time.Now().UTC()
	if at.Before(now.Add(-envelopeWindow)) || at.After(now.Add(envelopeWindow)) {
		return protocol.CodeSignatureInvalid,
			fmt.Sprintf("the request timestamp is outside the %s window; correct the agent's clock", envelopeWindow)
	}
	key, err := parsePublicKey(identity.PublicKey)
	if err != nil {
		s.log.Error("stored device public key is unusable", "error", err)
		return protocol.CodeSignatureInvalid,
			"this device's identity has no usable public key; enroll it again"
	}
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return protocol.CodeSignatureInvalid, "the request signature is not a base64 Ed25519 signature"
	}
	if !ed25519.Verify(key, v1.EnvelopeInput(r.Method, r.URL.Path, stamp, nonce, body), raw) {
		return protocol.CodeSignatureInvalid, "the request signature does not match the body and headers"
	}
	if !s.replay.accept(nonce, now) {
		return protocol.CodeReplayDetected, "this request was already accepted; a replay of a captured batch is refused"
	}
	return "", ""
}

// parsePublicKey decodes the PKIX public key stored at enrollment.
func parsePublicKey(pemText string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("stored public key is not a PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing stored public key: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("stored public key is not Ed25519")
	}
	return key, nil
}
