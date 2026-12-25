package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseMaintenanceWindow(t *testing.T) {
	doc, err := Parse([]byte(`{"schema_version":1,"revision":1,"maintenance_window":{"not_before":"2026-11-23T22:00:00Z","not_after":"2026-11-24T02:00:00Z"}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.MaintenanceWindow == nil || !doc.MaintenanceWindow.NotBefore.Equal(time.Date(2026, 11, 23, 22, 0, 0, 0, time.UTC)) {
		t.Errorf("not_before = %v, want 2026-11-23T22:00:00Z", doc.MaintenanceWindow)
	}
	if doc.MaintenanceWindow == nil || !doc.MaintenanceWindow.NotAfter.Equal(time.Date(2026, 11, 24, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("not_after = %v, want 2026-11-24T02:00:00Z", doc.MaintenanceWindow)
	}
}

func TestParseAcceptsADocumentedPolicy(t *testing.T) {
	doc, err := Parse([]byte(`{
		"schema_version": 1,
		"revision": 7,
		"sync_interval_seconds": 900,
		"update_channel": "beta",
		"retention_hours": 24,
		"modules": {"inventory": true, "patch": false, "config": false}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.Revision != 7 || doc.SyncIntervalSeconds != 900 || doc.UpdateChannel != "beta" {
		t.Errorf("doc = %+v, want the written values", doc)
	}
	if doc.RetentionHours != 24 {
		t.Errorf("retention_hours = %d, want 24", doc.RetentionHours)
	}
	if doc.Modules == nil || doc.Modules.Patch == nil || *doc.Modules.Patch {
		t.Errorf("modules = %+v, want patch disabled and the explicit value kept", doc.Modules)
	}
	if doc.Modules == nil || doc.Modules.Config == nil || *doc.Modules.Config {
		t.Errorf("modules = %+v, want config disabled and the explicit value kept", doc.Modules)
	}
}

func TestParseRejectsInvalidPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"unknown schema", `{"schema_version": 2, "revision": 1}`, "schema_version"},
		{"missing schema", `{"revision": 1}`, "schema_version"},
		{"zero revision", `{"schema_version": 1, "revision": 0}`, "revision"},
		{"unknown field", `{"schema_version": 1, "revision": 1, "exec": "rm -rf /"}`, "exec"},
		{"short interval", `{"schema_version": 1, "revision": 1, "sync_interval_seconds": 5}`, "sync_interval_seconds"},
		{"long interval", `{"schema_version": 1, "revision": 1, "sync_interval_seconds": 100000}`, "sync_interval_seconds"},
		{"unknown channel", `{"schema_version": 1, "revision": 1, "update_channel": "nightly"}`, "update_channel"},
		{"bad retention", `{"schema_version": 1, "revision": 1, "retention_hours": -5}`, "retention_hours"},
		{"unknown module field", `{"schema_version": 1, "revision": 1, "modules": {"shell": true}}`, "shell"},
		{"window missing not_before", `{"schema_version": 1, "revision": 1, "maintenance_window": {"not_after": "2026-11-24T02:00:00Z"}}`, "not_before"},
		{"window missing not_after", `{"schema_version": 1, "revision": 1, "maintenance_window": {"not_before": "2026-11-23T22:00:00Z"}}`, "not_after"},
		{"window inverted", `{"schema_version": 1, "revision": 1, "maintenance_window": {"not_before": "2026-11-24T02:00:00Z", "not_after": "2026-11-23T22:00:00Z"}}`, "not_before <= not_after"},
		{"window unknown field", `{"schema_version": 1, "revision": 1, "maintenance_window": {"not_before": "2026-11-23T22:00:00Z", "not_after": "2026-11-24T02:00:00Z", "cron": "*"}}`, "cron"},
		{"two objects", `{"schema_version": 1, "revision": 1} {}`, "exactly one JSON object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.body))
			if err == nil {
				t.Fatalf("Parse accepted %s", tc.body)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestSignatureBindsTheExactDocument(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema_version":1,"revision":3}`)
	sig, err := Sign(priv, raw)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(pub, raw, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The signature covers the canonical form, so re-indenting the document in
	// transit must not invalidate it.
	spaced := []byte("{\n  \"schema_version\": 1,\n  \"revision\": 3\n}\n")
	if err := Verify(pub, spaced, sig); err != nil {
		t.Errorf("a re-indented but equivalent document did not verify: %v", err)
	}

	tampered := []byte(`{"schema_version":1,"revision":4}`)
	if err := Verify(pub, tampered, sig); err == nil {
		t.Error("a modified document verified against the original signature")
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(otherPub, raw, sig); err == nil {
		t.Error("a document verified against another key")
	}
	if err := Verify(pub, raw, "not base64!"); err == nil {
		t.Error("a malformed signature verified")
	}
}

func TestSigningKeyPersistsAndPins(t *testing.T) {
	dir := t.TempDir()
	first, err := OpenSigningKey(dir)
	if err != nil {
		t.Fatalf("OpenSigningKey: %v", err)
	}
	pemText, err := first.PublicKeyPEM()
	if err != nil {
		t.Fatalf("PublicKeyPEM: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, signingKeyFileName))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		// Windows exposes ACLs, not POSIX permission bits, so the mode it
		// reports is not the protection the file has.
		t.Errorf("key mode = %v, want 0600", info.Mode().Perm())
	}

	second, err := OpenSigningKey(dir)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	pemAgain, err := second.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if pemText != pemAgain {
		t.Error("the signing key changed across restarts, which would invalidate every pinned agent")
	}

	pub, err := ParsePublicKeyPEM(pemText)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	raw := []byte(`{"schema_version":1,"revision":9}`)
	sig, err := second.Sign(raw)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(pub, raw, sig); err != nil {
		t.Errorf("a signature from the persisted key did not verify: %v", err)
	}
}

func TestParsePublicKeyRejectsWrongMaterial(t *testing.T) {
	if _, err := ParsePublicKeyPEM("not pem"); err == nil {
		t.Error("accepted a non-PEM key")
	}
}
