package v1

import (
	"crypto/sha256"
	"encoding/hex"
)

// Request envelope headers (AGENT_SPEC.md §5). Every mutating agent request
// carries them once the agent has an enrolled identity: the device id, the send
// time, a fresh nonce and the agent key's signature over EnvelopeInput.
//
// The headers live in the protocol package because they are part of the wire
// contract, not an implementation detail of either side.
const (
	HeaderDevice    = "X-CScanner-Device"
	HeaderTimestamp = "X-CScanner-Timestamp"
	HeaderNonce     = "X-CScanner-Nonce"
	HeaderSignature = "X-CScanner-Signature"
)

// EnvelopeInput is the exact byte string an agent signs and a server verifies.
//
// It binds the method, path, time, nonce and the SHA-256 of the body, so a
// captured request cannot be replayed against another endpoint or with another
// body, and the timestamp lets the server reject stale captures. Nothing here
// depends on JSON formatting, so re-encoding a body never changes what is
// signed: the bytes on the wire are hashed as sent.
func EnvelopeInput(method, path, timestamp, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	out := make([]byte, 0, len(method)+len(path)+len(timestamp)+len(nonce)+len(sum)*2+4)
	out = append(out, method...)
	out = append(out, '\n')
	out = append(out, path...)
	out = append(out, '\n')
	out = append(out, timestamp...)
	out = append(out, '\n')
	out = append(out, nonce...)
	out = append(out, '\n')
	out = append(out, hex.EncodeToString(sum[:])...)
	return out
}
