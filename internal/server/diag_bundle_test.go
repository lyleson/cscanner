package server

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

type bundleFile struct {
	name    string
	content []byte
	mode    os.FileMode
}

type bundleEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	Redacted    bool   `json:"redacted"`
}

type bundleManifest struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   time.Time     `json:"generated_at"`
	AgentVersion  string        `json:"agent_version"`
	UploadNotice  string        `json:"upload_notice,omitempty"`
	Entries       []bundleEntry `json:"entries"`
}

// buildBundle assembles a bundle in the documented order: manifest.json first,
// then the members with their sizes and hashes.
func buildBundle(t *testing.T, files []bundleFile, mutate func(*bundleManifest)) []byte {
	t.Helper()
	m := bundleManifest{
		SchemaVersion: 1,
		GeneratedAt:   time.Now().UTC(),
		AgentVersion:  "0.2.0-alpha.1",
		UploadNotice:  "redacted",
	}
	for _, f := range files {
		sum := sha256.Sum256(f.content)
		m.Entries = append(m.Entries, bundleEntry{
			Name: f.name, Description: "test member", Bytes: int64(len(f.content)),
			SHA256: hex.EncodeToString(sum[:]), Redacted: true,
		})
	}
	if mutate != nil {
		mutate(&m)
	}
	mraw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encoding manifest: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, content []byte, mode os.FileMode) {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now().UTC()}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("creating zip member %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("writing zip member %s: %v", name, err)
		}
	}
	write("manifest.json", mraw, 0o600)
	for _, f := range files {
		mode := f.mode
		if mode == 0 {
			mode = 0o600
		}
		write(f.name, f.content, mode)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("closing bundle zip: %v", err)
	}
	return buf.Bytes()
}

func defaultBundleFiles() []bundleFile {
	return []bundleFile{
		{name: "diagnostics.json", content: []byte(`{"local_health":{"status":"ok"}}`)},
		{name: "config.json", content: []byte(`{"channel":"stable"}`)},
	}
}

func diagRequestJSON(t *testing.T, deviceID string, bundle []byte) string {
	t.Helper()
	req := v1.DiagBundleRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID: deviceID, Version: "0.2.0-alpha.1", Platform: "linux", Arch: "amd64", Channel: "stable",
		},
		BundleBase64: base64.StdEncoding.EncodeToString(bundle),
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("encoding bundle request: %v", err)
	}
	return string(raw)
}

// bundleHeaders signs body for the bundle upload path with device d's key.
func bundleHeaders(t *testing.T, d *testDevice, body string) map[string]string {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generating nonce: %v", err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := hex.EncodeToString(raw[:])
	sig := ed25519.Sign(d.Key, v1.EnvelopeInput(http.MethodPost, v1.PathDiagBundle, stamp, nonce, []byte(body)))
	return map[string]string{
		v1.HeaderDevice:    d.ID,
		v1.HeaderTimestamp: stamp,
		v1.HeaderNonce:     nonce,
		v1.HeaderSignature: base64.StdEncoding.EncodeToString(sig),
	}
}

func postBundleAs(t *testing.T, srv *httptest.Server, d *testDevice, body string) (*http.Response, []byte) {
	t.Helper()
	return postWith(t, clientFor(t, srv, d.Cert), srv.URL+v1.PathDiagBundle, body, bundleHeaders(t, d, body))
}

// localBundleServer is a server without enrollment, used to test validation and
// storage without the TLS enrollment fixture.
func localBundleServer(t *testing.T, dir string) *httptest.Server {
	t.Helper()
	s, err := New(Config{
		Data:          store.NewMemory(),
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DiagBundleDir: dir,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func TestDiagBundleUploadStoresAuthenticatedBundle(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	raw := buildBundle(t, defaultBundleFiles(), nil)
	sum := sha256.Sum256(raw)

	body := diagRequestJSON(t, device.ID, raw)
	resp, payload := postBundleAs(t, srv, device, body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status = %d, want 201; body: %s", resp.StatusCode, payload)
	}
	var out v1.DiagBundleResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if !out.Stored || out.ID == "" || out.Entries != 2 {
		t.Errorf("response = %+v, want a stored bundle with 2 entries", out)
	}
	if out.SHA256 != hex.EncodeToString(sum[:]) || out.Bytes != int64(len(raw)) {
		t.Errorf("response hash/bytes = %s/%d, want %s/%d", out.SHA256, out.Bytes, hex.EncodeToString(sum[:]), len(raw))
	}
	if !strings.HasPrefix(out.ID, device.ID+"-") || !strings.HasSuffix(out.ID, ".zip") {
		t.Errorf("bundle id = %q, want the device id and .zip suffix", out.ID)
	}
}

func TestDiagBundleUploadRequiresAgentAuthentication(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	raw := buildBundle(t, defaultBundleFiles(), nil)
	body := diagRequestJSON(t, device.ID, raw)

	// No client certificate and no envelope at all.
	resp, payload := post(t, srv, v1.PathDiagBundle, body, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeClientCertificateRequired)

	// Correct certificate but an envelope naming another device.
	headers := bundleHeaders(t, device, body)
	headers[v1.HeaderDevice] = "another-device"
	resp, payload = postWith(t, clientFor(t, srv, device.Cert), srv.URL+v1.PathDiagBundle, body, headers)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("device mismatch status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeDeviceMismatch)

	// Correct certificate but a signature over a different body.
	headers = bundleHeaders(t, device, body+" ")
	resp, payload = postWith(t, clientFor(t, srv, device.Cert), srv.URL+v1.PathDiagBundle, body, headers)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeSignatureInvalid)
}

func TestDiagBundleUploadStoresOnDiskAt0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "diag-bundles")
	srv := localBundleServer(t, dir)
	raw := buildBundle(t, defaultBundleFiles(), nil)
	body := diagRequestJSON(t, "device-local-1", raw)

	resp, payload := post(t, srv, v1.PathDiagBundle, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status = %d, want 201; body: %s", resp.StatusCode, payload)
	}
	var out v1.DiagBundleResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, out.ID))
	if err != nil {
		t.Fatalf("stored bundle: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("stored bundle mode = %o, want 600", info.Mode().Perm())
	}
	stored, err := os.ReadFile(filepath.Join(dir, out.ID))
	if err != nil {
		t.Fatalf("reading stored bundle: %v", err)
	}
	if !bytes.Equal(stored, raw) {
		t.Error("stored bundle bytes differ from the uploaded bundle")
	}
}

func TestDiagBundleUploadRejectsInvalidBundles(t *testing.T) {
	srv := localBundleServer(t, t.TempDir())
	good := defaultBundleFiles()

	cases := []struct {
		name string
		raw  []byte
		body string
	}{
		{
			name: "not a zip",
			raw:  []byte("this is not a zip archive"),
		},
		{
			name: "manifest hash mismatch",
			raw: buildBundle(t, good, func(m *bundleManifest) {
				m.Entries[0].SHA256 = strings.Repeat("0", 64)
			}),
		},
		{
			name: "entry not marked redacted",
			raw: buildBundle(t, good, func(m *bundleManifest) {
				m.Entries[0].Redacted = false
			}),
		},
		{
			name: "unsafe member name",
			raw:  buildBundle(t, []bundleFile{{name: "../escape.txt", content: []byte("x")}}, nil),
		},
		{
			name: "member missing from manifest",
			raw: buildBundle(t, good, func(m *bundleManifest) {
				m.Entries = m.Entries[:1]
			}),
		},
		{
			name: "unsupported schema",
			raw: buildBundle(t, good, func(m *bundleManifest) {
				m.SchemaVersion = 2
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := diagRequestJSON(t, "device-local-1", tc.raw)
			resp, payload := post(t, srv, v1.PathDiagBundle, body, nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body: %s", resp.StatusCode, payload)
			}
			assertErrorCode(t, payload, protocol.CodeSchemaInvalid)
		})
	}

	// A body that is not even a request is refused too.
	resp, payload := post(t, srv, v1.PathDiagBundle, `{"protocol":1}`, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty request status = %d, want 400; body: %s", resp.StatusCode, payload)
	}
	resp, payload = post(t, srv, v1.PathDiagBundle, `{"protocol":1,"agent":{"uuid":"d"},"bundle_base64":"!!!"}`, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad base64 status = %d, want 400; body: %s", resp.StatusCode, payload)
	}
	resp, payload = post(t, srv, v1.PathDiagBundle, fmt.Sprintf(`{"protocol":2,"agent":{"uuid":"d"},"bundle_base64":%q}`,
		base64.StdEncoding.EncodeToString(buildBundle(t, good, nil))), nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unsupported protocol status = %d, want 409; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeIncompatibleAgent)
}
