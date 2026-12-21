package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// saveSigningCredential replaces the fixture credential with a real Ed25519 key
// so the upload path can produce and verify a signed envelope. The certificate
// bytes are a clearly fake fixture and are never parsed: the upload test uses
// plain HTTP, so no TLS handshake asks for the certificate.
func saveSigningCredential(t *testing.T, dir string) ed25519.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating signing key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("encoding signing key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err := saveCredential(dir, &credential{
		DeviceID:       "device-diag-1",
		CertificatePEM: "-----BEGIN CERTIFICATE-----\nTESTFIXTURE\n-----END CERTIFICATE-----",
		PrivateKeyPEM:  keyPEM,
		CAPEM:          "-----BEGIN CERTIFICATE-----\nTESTFIXTURE\n-----END CERTIFICATE-----",
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("saveCredential: %v", err)
	}
	return pub
}

// uploadFakeServer verifies the upload request and answers 201. It records the
// number of uploads it accepted.
func uploadFakeServer(t *testing.T, pub ed25519.PublicKey) (*httptest.Server, *int32) {
	t.Helper()
	var uploads int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != v1.PathDiagBundle {
			t.Errorf("unexpected request %s %s, want POST %s", r.Method, r.URL.Path, v1.PathDiagBundle)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading upload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get(v1.HeaderDevice) != "device-diag-1" {
			t.Errorf("envelope device = %q, want device-diag-1", r.Header.Get(v1.HeaderDevice))
		}
		sig, err := base64.StdEncoding.DecodeString(r.Header.Get(v1.HeaderSignature))
		if err != nil || !ed25519.Verify(pub, v1.EnvelopeInput(http.MethodPost, v1.PathDiagBundle,
			r.Header.Get(v1.HeaderTimestamp), r.Header.Get(v1.HeaderNonce), body), sig) {
			t.Errorf("upload envelope signature did not verify")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req v1.DiagBundleRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("decoding upload request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Protocol != v1.Version || req.Agent.UUID != "device-diag-1" {
			t.Errorf("upload request = protocol %d device %q", req.Protocol, req.Agent.UUID)
		}
		bundle, err := base64.StdEncoding.DecodeString(req.BundleBase64)
		if err != nil {
			t.Errorf("decoding bundle base64: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		zr, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
		if err != nil {
			t.Errorf("bundle is not a zip: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(zr.File) == 0 || zr.File[0].Name != "manifest.json" {
			t.Errorf("bundle does not start with manifest.json")
		}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Errorf("open bundle member %s: %v", f.Name, err)
				continue
			}
			raw, _ := io.ReadAll(rc)
			rc.Close()
			for _, secret := range []string{"PRIVATEKEYMATERIALMARKER", "TESTFIXTURE", "UPLOAD_SECRET"} {
				if strings.Contains(string(raw), secret) {
					t.Errorf("uploaded bundle member %s leaked %q", f.Name, secret)
				}
			}
		}
		sum := sha256.Sum256(bundle)
		atomic.AddInt32(&uploads, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(v1.DiagBundleResponse{
			Protocol: v1.Version, Stored: true, ID: "device-diag-1-bundle.zip",
			SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(bundle)), Entries: len(zr.File) - 1,
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &uploads
}

func TestUploadSupportBundleUsesSignedEnvelope(t *testing.T) {
	dir := diagFixtureState(t)
	pub := saveSigningCredential(t, dir)
	srv, uploads := uploadFakeServer(t, pub)

	manifest, out, err := UploadSupportBundle(context.Background(), Config{
		StateDir: dir, ServerURL: srv.URL, InsecureDevTLS: true, Channel: "stable", Collect: true,
	}, DiagOptions{})
	if err != nil {
		t.Fatalf("UploadSupportBundle: %v", err)
	}
	if manifest == nil || len(manifest.Entries) == 0 {
		t.Fatalf("manifest = %+v, want entries", manifest)
	}
	if out == nil || !out.Stored || out.ID != "device-diag-1-bundle.zip" || out.Entries != len(manifest.Entries) {
		t.Errorf("upload response = %+v, want stored with matching entry count", out)
	}
	if got := atomic.LoadInt32(uploads); got != 1 {
		t.Errorf("uploads = %d, want 1", got)
	}
}

func TestIPCOperationsUploadOnlyWhenExplicitlyRequested(t *testing.T) {
	dir := diagFixtureState(t)
	pub := saveSigningCredential(t, dir)
	srv, uploads := uploadFakeServer(t, pub)
	if err := writePrivateFile(dir+"/update/audit.log", []byte("token=UPLOAD_SECRET\n")); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		StateDir: dir, ServerURL: srv.URL, InsecureDevTLS: true, Channel: "stable", Collect: true,
	}
	path := startTestIPC(t, cfg)

	for _, op := range []string{"ping", "diagnostics", "support_bundle"} {
		resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: op}, 5*time.Second)
		if err != nil || !resp.OK {
			t.Fatalf("operation %q: resp=%+v err=%v", op, resp, err)
		}
		if got := atomic.LoadInt32(uploads); got != 0 {
			t.Fatalf("operation %q uploaded a bundle without an explicit upload request", op)
		}
	}

	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "upload_bundle"}, 5*time.Second)
	if err != nil {
		t.Fatalf("upload_bundle: %v", err)
	}
	if !resp.OK || resp.Upload == nil || !resp.Upload.Stored || resp.BundleManifest == nil {
		t.Fatalf("upload response = %+v, want stored upload and manifest", resp)
	}
	if got := atomic.LoadInt32(uploads); got != 1 {
		t.Errorf("uploads after explicit upload = %d, want 1", got)
	}
}

func TestIPCRefusedCallerCannotUploadBundle(t *testing.T) {
	dir := diagFixtureState(t)
	pub := saveSigningCredential(t, dir)
	srv, uploads := uploadFakeServer(t, pub)
	allowTestIPCForTests(t)
	oldAuth := ipcTestPeerAuthorize
	ipcTestPeerAuthorize = func() error { return errTestRefusal }
	t.Cleanup(func() { ipcTestPeerAuthorize = oldAuth })
	path := testIPCPath(t)
	ipcSrv, err := startIPCServer(context.Background(), path, Config{
		StateDir: dir, ServerURL: srv.URL, InsecureDevTLS: true, Channel: "stable", Collect: true,
	}, nil)
	if err != nil {
		t.Fatalf("startIPCServer: %v", err)
	}
	t.Cleanup(ipcSrv.Close)

	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "upload_bundle"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC: %v", err)
	}
	if resp.OK || resp.Code != "unauthorized" {
		t.Fatalf("refused upload response = %+v, want unauthorized", resp)
	}
	if got := atomic.LoadInt32(uploads); got != 0 {
		t.Errorf("refused caller uploaded %d bundles, want 0", got)
	}
}

var errTestRefusal = &testRefusalError{}

type testRefusalError struct{}

func (*testRefusalError) Error() string { return "test refusal" }
