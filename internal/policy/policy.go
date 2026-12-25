// Package policy implements the CScanner policy document schema and its
// detached Ed25519 signature (AGENT_SPEC.md §8).
//
// A policy can tune the sync interval, the update channel, local retention and
// module enablement. The schema deliberately has no field naming a command,
// path, URL or code: a policy cannot make an agent execute arbitrary code or
// load unsigned code, even if the management server is compromised.
package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// SchemaVersion is the policy document schema this build understands. It is one
// of the independent version axes in COMPATIBILITY.md §1.
const SchemaVersion = 1

// Bounds for the tunable fields. A policy outside them is rejected rather than
// clamped: an agent applying a value its operator did not write would hide the
// mistake.
const (
	MinSyncIntervalSeconds = 60
	MaxSyncIntervalSeconds = 86400
	MaxRetentionHours      = 8760 // one year
)

// Modules is the module enablement section. A nil pointer leaves the current
// value unchanged, so a policy can disable one module without asserting the
// other.
type Modules struct {
	Inventory *bool `json:"inventory,omitempty"`
	Patch     *bool `json:"patch,omitempty"`
	Config    *bool `json:"config,omitempty"`
}

// MaintenanceWindow is the interval during which the agent may perform
// disruptive work: running an assigned job and checking for or installing an
// update. Both bounds are RFC 3339 UTC timestamps and the window must satisfy
// not_before <= not_after. A nil pointer means no maintenance window is set,
// so disruptive work is not restricted by it.
type MaintenanceWindow struct {
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// Document is a policy revision. Zero means "unset" for the optional tunables;
// Revision and SchemaVersion are always required.
type Document struct {
	SchemaVersion       int        `json:"schema_version"`
	Revision            int64      `json:"revision"`
	IssuedAt            *time.Time `json:"issued_at,omitempty"`
	SyncIntervalSeconds int        `json:"sync_interval_seconds,omitempty"`
	UpdateChannel       string     `json:"update_channel,omitempty"`
	// RetentionHours is the local non-finding retention; -1 disables it.
	RetentionHours    int                `json:"retention_hours,omitempty"`
	Modules           *Modules           `json:"modules,omitempty"`
	MaintenanceWindow *MaintenanceWindow `json:"maintenance_window,omitempty"`
}

// Parse decodes and validates a policy document. Unknown fields are refused, so
// a document written for a newer schema cannot be read as if its extra settings
// had been applied.
func Parse(raw []byte) (Document, error) {
	var doc Document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return Document{}, fmt.Errorf("policy document: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Document{}, errors.New("policy document must contain exactly one JSON object")
	}

	if doc.SchemaVersion != SchemaVersion {
		return Document{}, fmt.Errorf("policy schema_version %d is not supported (this agent supports %d)",
			doc.SchemaVersion, SchemaVersion)
	}
	if doc.Revision < 1 {
		return Document{}, fmt.Errorf("policy revision %d is not valid: it must be at least 1", doc.Revision)
	}
	if doc.SyncIntervalSeconds != 0 &&
		(doc.SyncIntervalSeconds < MinSyncIntervalSeconds || doc.SyncIntervalSeconds > MaxSyncIntervalSeconds) {
		return Document{}, fmt.Errorf("policy sync_interval_seconds %d is outside %d..%d",
			doc.SyncIntervalSeconds, MinSyncIntervalSeconds, MaxSyncIntervalSeconds)
	}
	switch doc.UpdateChannel {
	case "", "stable", "beta", "lts":
	default:
		return Document{}, fmt.Errorf("policy update_channel %q is not a known channel", doc.UpdateChannel)
	}
	if doc.RetentionHours != 0 && doc.RetentionHours != -1 &&
		(doc.RetentionHours < 1 || doc.RetentionHours > MaxRetentionHours) {
		return Document{}, fmt.Errorf("policy retention_hours %d is outside 1..%d (or -1 to disable)",
			doc.RetentionHours, MaxRetentionHours)
	}
	if w := doc.MaintenanceWindow; w != nil {
		if w.NotBefore.IsZero() {
			return Document{}, errors.New("policy maintenance_window requires not_before")
		}
		if w.NotAfter.IsZero() {
			return Document{}, errors.New("policy maintenance_window requires not_after")
		}
		if w.NotAfter.Before(w.NotBefore) {
			return Document{}, errors.New("policy maintenance_window must satisfy not_before <= not_after")
		}
	}
	return doc, nil
}

// Canonical returns the compact form of a policy document. Signatures cover this
// form, not the file's whitespace, so a JSON encoder that re-indents or escapes
// the bytes it transports cannot invalidate a valid document.
func Canonical(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, fmt.Errorf("policy document is not valid JSON: %w", err)
	}
	return buf.Bytes(), nil
}

// Sign returns the base64 Ed25519 signature over the canonical document.
func Sign(key ed25519.PrivateKey, raw []byte) (string, error) {
	canonical, err := Canonical(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, canonical)), nil
}

// Verify checks a detached signature against a pinned public key. Every failure
// is an error: there is no "unverified but probably fine" outcome.
func Verify(key ed25519.PublicKey, raw []byte, signature string) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("the pinned policy key is not an Ed25519 public key")
	}
	canonical, err := Canonical(raw)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return fmt.Errorf("policy signature is not base64: %w", err)
	}
	if !ed25519.Verify(key, canonical, sig) {
		return errors.New("policy signature does not verify against the pinned key")
	}
	return nil
}
