package agent

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

func diagFixtureState(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := saveCredential(dir, &credential{
		DeviceID:       "device-diag-1",
		CertificatePEM: "-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----",
		PrivateKeyPEM:  "-----BEGIN PRIVATE KEY-----\nPRIVATEKEYMATERIALMARKER\n-----END PRIVATE KEY-----",
		CAPEM:          "-----BEGIN CERTIFICATE-----\nCADATA\n-----END CERTIFICATE-----",
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("saveCredential: %v", err)
	}
	if err := saveActivePolicy(dir, &activePolicy{
		Revision: 4, SchemaVersion: 1,
		Document:  json.RawMessage(`{"revision":4}`),
		Signature: "signature",
		AppliedAt: time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("saveActivePolicy: %v", err)
	}
	oldest := time.Now().UTC().Add(-2 * time.Hour)
	doc := queueDoc{
		SchemaVersion: queueSchemaVersion,
		Sequence:      2,
		Items: []queuedItem{
			{ItemID: "inv-1", Seq: 1, Stream: streamInventory, ProducedAt: oldest, Payload: json.RawMessage(`{"item_id":"inv-1"}`)},
			{ItemID: "log-1", Seq: 2, Stream: streamLog, ProducedAt: time.Now().UTC().Add(-time.Minute), Payload: json.RawMessage(`{"item_id":"log-1"}`)},
		},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, queueFileName), raw, 0o600); err != nil {
		t.Fatalf("writing queue: %v", err)
	}
	recordLastSync(dir, LastSyncDiag{
		At: time.Now().UTC().Add(-time.Minute), OK: true, Accepted: 3, Rejected: 1, QueueDepth: 2,
	})
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0o700); err != nil {
		t.Fatalf("mkdir update: %v", err)
	}
	st := update.State{
		RootVersion: 2, TimestampVersion: 5, SnapshotVersion: 4, TargetsVersion: 3,
		Staged:           &update.Staged{Version: "0.4.0", SHA256: "stagedhash"},
		InstalledVersion: "0.3.0",
	}
	stRaw, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, "update", "state.json"), stRaw, 0o600); err != nil {
		t.Fatalf("writing update state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "update", "root.json"), []byte(`{"signed":{"version":2}}`), 0o600); err != nil {
		t.Fatalf("writing root: %v", err)
	}
	return dir
}

func TestDiagnoseReportsLocalStateWithoutSecrets(t *testing.T) {
	dir := diagFixtureState(t)
	now := time.Now().UTC()
	d, err := Diagnose(context.Background(), Config{
		StateDir: dir, Channel: "stable", Collect: true,
		PatchScope: PatchScopeSecurity, UpdateURL: "https://updates.example.invalid",
		EnrollmentToken: "ENROLL_TOKEN_SECRET_999",
	}, DiagOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if d.LocalHealth.Status != "ok" {
		t.Errorf("health = %q with issues %v, want ok", d.LocalHealth.Status, d.LocalHealth.Issues)
	}
	if !d.Identity.Enrolled || d.Identity.DeviceID != "device-diag-1" {
		t.Errorf("identity = %+v, want enrolled device-diag-1", d.Identity)
	}
	if d.Queue.Depth != 2 || d.Queue.OldestAt == nil || d.Queue.OldestAgeSeconds < 7100 {
		t.Errorf("queue = %+v, want depth 2 with an old item", d.Queue)
	}
	if d.LastSync == nil || !d.LastSync.OK || d.LastSync.Accepted != 3 || d.LastSync.Rejected != 1 {
		t.Errorf("last sync = %+v, want the recorded success", d.LastSync)
	}
	if !d.TUF.StatePresent || d.TUF.TimestampVersion != 5 || d.TUF.RootVersion != 2 || d.TUF.StagedVersion != "0.4.0" || d.TUF.InstalledVersion != "0.3.0" {
		t.Errorf("tuf = %+v, want the stored metadata state", d.TUF)
	}
	if !strings.Contains(d.Installed.Running, "dev") || d.Installed.StagedVersion != "0.4.0" {
		t.Errorf("installed = %+v, want the running build and staged version", d.Installed)
	}
	if len(d.Modules) != 6 {
		t.Errorf("modules = %d, want 6", len(d.Modules))
	}
	raw, _ := json.Marshal(d)
	for _, secret := range []string{"PRIVATEKEYMATERIALMARKER", "CERTDATA", "CADATA", "ENROLL_TOKEN_SECRET_999"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("diagnostics leaked %q", secret)
		}
	}
}

func TestDiagnoseFlagsUnreadableAndMissingState(t *testing.T) {
	if _, err := Diagnose(context.Background(), Config{StateDir: ""}, DiagOptions{}); err == nil {
		t.Fatal("Diagnose accepted an empty state directory")
	}
	if _, err := Diagnose(context.Background(), Config{StateDir: filepath.Join(t.TempDir(), "missing")}, DiagOptions{}); err == nil {
		t.Fatal("Diagnose accepted a missing state directory")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, queueFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := Diagnose(context.Background(), Config{StateDir: dir, Collect: true}, DiagOptions{})
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if d.LocalHealth.Status != "failed" {
		t.Errorf("health = %q, want failed for an unreadable queue", d.LocalHealth.Status)
	}
	found := false
	for _, issue := range d.LocalHealth.Issues {
		if strings.Contains(issue, "queue") {
			found = true
		}
	}
	if !found {
		t.Errorf("issues = %v, want the queue named", d.LocalHealth.Issues)
	}
}

func TestDiagnoseConnectivity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("path = %q, want /healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := diagFixtureState(t)
	d, err := Diagnose(context.Background(), Config{
		StateDir: dir, ServerURL: srv.URL, InsecureDevTLS: true, Collect: true,
	}, DiagOptions{Connectivity: true})
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if d.Connectivity == nil || !d.Connectivity.Reachable || d.Connectivity.HTTPStatus != 200 {
		t.Fatalf("connectivity = %+v, want a reachable server", d.Connectivity)
	}

	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	d, err = Diagnose(context.Background(), Config{
		StateDir: dir, ServerURL: closedURL, InsecureDevTLS: true, Collect: true,
	}, DiagOptions{Connectivity: true})
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if d.Connectivity == nil || d.Connectivity.Reachable || d.Connectivity.Code != protocol.CodeServerUnreachable {
		t.Fatalf("connectivity = %+v, want unreachable", d.Connectivity)
	}
	if d.LocalHealth.Status != "degraded" {
		t.Errorf("health = %q, want degraded after a failed connectivity test", d.LocalHealth.Status)
	}
}

func TestSupportBundleManifestAndRedaction(t *testing.T) {
	dir := diagFixtureState(t)
	audit := "{\"event\":\"enroll\",\"token\":\"SUPER_SECRET_TOKEN_123\"}\n" +
		"Authorization: Bearer abcdefSECRET\n" +
		"-----BEGIN PRIVATE KEY-----\nLEAKEDPEMBODY\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(filepath.Join(dir, "update", "audit.log"), []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "support.zip")
	manifest, err := WriteSupportBundle(context.Background(), Config{
		StateDir: dir, Channel: "stable", Collect: true,
		EnrollmentToken: "ENROLL_TOKEN_SECRET_999",
	}, dest, DiagOptions{})
	if err != nil {
		t.Fatalf("WriteSupportBundle: %v", err)
	}

	zr, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatalf("open bundle: %v", err)
	}
	defer zr.Close()
	if len(zr.File) < 4 {
		t.Fatalf("bundle has %d members, want manifest + diagnostics + config + audit log", len(zr.File))
	}
	if zr.File[0].Name != "manifest.json" {
		t.Fatalf("first member = %q, want manifest.json", zr.File[0].Name)
	}
	contents := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		contents[f.Name] = string(raw)
	}
	var got BundleManifest
	if err := json.Unmarshal([]byte(contents["manifest.json"]), &got); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if len(got.Entries) != 3 {
		t.Fatalf("manifest entries = %d, want 3", len(got.Entries))
	}
	for _, e := range got.Entries {
		body, ok := contents[e.Name]
		if !ok {
			t.Errorf("manifest lists %q, which is missing from the bundle", e.Name)
			continue
		}
		sum := sha256.Sum256([]byte(body))
		if e.SHA256 != hex.EncodeToString(sum[:]) || e.Bytes != int64(len(body)) {
			t.Errorf("manifest entry %s has wrong hash or size", e.Name)
		}
		if !e.Redacted {
			t.Errorf("manifest entry %s is not marked redacted", e.Name)
		}
	}
	if manifest.Entries[0].Name != "diagnostics.json" {
		t.Errorf("first manifest entry = %q, want diagnostics.json", manifest.Entries[0].Name)
	}
	if !strings.Contains(contents["diagnostics.json"], `"local_health"`) || !strings.Contains(contents["diagnostics.json"], `"modules"`) {
		t.Errorf("diagnostics.json is missing the diagnostic sections")
	}
	if !strings.Contains(contents["config.json"], `"channel"`) || !strings.Contains(contents["config.json"], `"state_dir"`) ||
		strings.Contains(contents["config.json"], "enrollment_token") || strings.Contains(contents["config.json"], "ENROLL_TOKEN_SECRET_999") {
		t.Errorf("config.json = %s, want the redacted summary only", contents["config.json"])
	}
	for name, body := range contents {
		for _, secret := range []string{
			"PRIVATEKEYMATERIALMARKER", "CERTDATA", "CADATA", "ENROLL_TOKEN_SECRET_999",
			"SUPER_SECRET_TOKEN_123", "abcdefSECRET", "LEAKEDPEMBODY", "BEGIN PRIVATE KEY",
		} {
			if strings.Contains(body, secret) {
				t.Errorf("%s leaked %q", name, secret)
			}
		}
	}
}

func TestSyncOnceRecordsLastSyncDetail(t *testing.T) {
	dir := t.TempDir()
	srv := newFakeServer(t, func(int) (int, any) {
		return http.StatusOK, v1.SyncResponse{Protocol: v1.Version}
	})
	a, _ := newTestAgent(t, srv.srv.URL, Config{StateDir: dir})
	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	last, err := readLastSync(dir)
	if err != nil || last == nil {
		t.Fatalf("readLastSync = %+v, %v", last, err)
	}
	if !last.OK || last.Error != "" {
		t.Errorf("last sync = %+v, want a success", last)
	}

	failing := newStaticServer(t, http.StatusInternalServerError, `{"error":"internal_error","message":"boom token=LEAKME"}`)
	a2, _ := newTestAgent(t, failing.URL, Config{StateDir: dir})
	if _, err := a2.SyncOnce(context.Background()); err == nil {
		t.Fatal("SyncOnce succeeded against a failing server")
	}
	last, err = readLastSync(dir)
	if err != nil || last == nil {
		t.Fatalf("readLastSync = %+v, %v", last, err)
	}
	if last.OK || last.Error == "" {
		t.Errorf("last sync = %+v, want a recorded failure with its error", last)
	}
	if strings.Contains(last.Error, "LEAKME") {
		t.Errorf("last sync error was not redacted: %q", last.Error)
	}
}
