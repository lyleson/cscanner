// Package enroll implements agent enrollment (AGENT_SPEC.md §4): one-time
// enrollment tokens, the server's agent certificate authority, and the device
// identity the server issues to an agent.
//
// The trust direction matters. The server decides which device id exists and
// signs the certificate that carries it; the agent supplies only a public key
// it can prove it holds, because it signs the certificate request. Nothing here
// grants an agent authority over another device, and nothing here lets an agent
// authorize itself: without a token, enrollment fails.
package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Errors returned by token and certificate-request checks. They are wrapped
// with the reason so the server can log it without revealing it to the caller.
var (
	ErrTokenUnknown = errors.New("enrollment token is unknown")
	ErrTokenExpired = errors.New("enrollment token has expired")
	ErrCSRInvalid   = errors.New("certificate request is not usable")
)

// minTokenLength is the shortest accepted token. Tokens are 128-bit secrets at
// least; a short one is a configuration mistake, not a weaker token to allow.
const minTokenLength = 16

// Token is one single-use enrollment token. Server state keeps only its hash.
// A token may name a group: the device it enrolls starts in that group, which a
// rollout wave can target by name, and the agent cannot choose it. A token may
// also require operator approval: the enrolled device is recorded but cannot
// sync or renew until an admin approves it (THREAT_MODEL.md TB6).
type Token struct {
	Token           string    `json:"token"`
	Label           string    `json:"label,omitempty"`
	Group           string    `json:"group,omitempty"`
	RequireApproval bool      `json:"require_approval,omitempty"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// TokenSet is the operator's enrollment token file:
//
//	{"tokens": [{"token": "…", "label": "site-a", "expires_at": "2026-12-31T00:00:00Z", "group": "ring-1", "require_approval": true}]}
//
// The optional group scopes the token: the enrolled device starts in it. With
// require_approval the device is held for an admin to approve before its first
// sync. It is a secret file, so it is loaded from disk rather than served by
// the API.
type TokenSet struct {
	Tokens []Token `json:"tokens"`
}

// LoadTokens decodes and validates a token file. Unknown fields are rejected so
// a typo cannot silently produce a token file that authorizes nothing.
func LoadTokens(r io.Reader) (*TokenSet, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var set TokenSet
	if err := dec.Decode(&set); err != nil {
		return nil, fmt.Errorf("decoding enrollment tokens: %w", err)
	}
	seen := make(map[string]struct{}, len(set.Tokens))
	for i := range set.Tokens {
		tok := &set.Tokens[i]
		tok.Token = strings.TrimSpace(tok.Token)
		tok.Group = strings.TrimSpace(tok.Group)
		if len(tok.Token) < minTokenLength {
			return nil, fmt.Errorf("tokens[%d]: token is shorter than %d characters", i, minTokenLength)
		}
		if tok.Group != "" && !validGroup(tok.Group) {
			return nil, fmt.Errorf("tokens[%d]: group %q is not valid; use letters, digits, '-', '_' and '.' (at most 64 characters)", i, tok.Group)
		}
		if _, dup := seen[tok.Token]; dup {
			return nil, fmt.Errorf("tokens[%d]: duplicate token", i)
		}
		seen[tok.Token] = struct{}{}
	}
	if len(set.Tokens) == 0 {
		return nil, errors.New("the enrollment token file contains no tokens")
	}
	return &set, nil
}

// LoadTokensFile loads a token file from disk.
func LoadTokensFile(path string) (*TokenSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return LoadTokens(f)
}

// Find returns the token matching raw. The comparison is constant-time so a
// caller cannot learn a token prefix from response timing.
func (t *TokenSet) Find(raw string, now time.Time) (*Token, error) {
	if t == nil {
		return nil, ErrTokenUnknown
	}
	want := []byte(strings.TrimSpace(raw))
	for i := range t.Tokens {
		if subtle.ConstantTimeCompare([]byte(t.Tokens[i].Token), want) != 1 {
			continue
		}
		if !t.Tokens[i].ExpiresAt.IsZero() && now.After(t.Tokens[i].ExpiresAt) {
			return nil, ErrTokenExpired
		}
		return &t.Tokens[i], nil
	}
	return nil, ErrTokenUnknown
}

// validGroup accepts the same group names the server accepts for a device
// group: a short identifier with no spaces or path separators.
func validGroup(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// Hash is what the server stores for a spent token, so the token itself is
// never persisted in server state.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DeviceID returns a new version 4 UUID for a device the server is enrolling.
func DeviceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	), nil
}
