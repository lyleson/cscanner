package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// startTestIPC starts the local diagnostics endpoint on a private test path and
// stops it when the test ends. The test helper allowTestIPCForTests authorizes
// the test caller on platforms where the test process is not root (Linux CI).
func startTestIPC(t *testing.T, cfg Config) string {
	t.Helper()
	allowTestIPCForTests(t)
	path := testIPCPath(t)
	srv, err := startIPCServer(context.Background(), path, cfg, nil)
	if err != nil {
		t.Fatalf("startIPCServer: %v", err)
	}
	t.Cleanup(srv.Close)
	return path
}

func TestIPCDiagnosticsRoundTrip(t *testing.T) {
	dir := diagFixtureState(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("path = %q, want /healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := Config{
		StateDir: dir, ServerURL: srv.URL, InsecureDevTLS: true,
		Channel: "stable", Collect: true, PatchScope: PatchScopeSecurity,
	}
	path := startTestIPC(t, cfg)

	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "diagnostics"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC diagnostics: %v", err)
	}
	if !resp.OK || resp.Diagnostics == nil {
		t.Fatalf("response = %+v, want diagnostics", resp)
	}
	if resp.Diagnostics.Queue.Depth != 2 || resp.Diagnostics.TUF.TimestampVersion != 5 {
		t.Errorf("diagnostics = %+v, want fixture state", resp.Diagnostics)
	}
	raw, _ := json.Marshal(resp)
	for _, secret := range []string{"PRIVATEKEYMATERIALMARKER", "CERTDATA", "CADATA"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("IPC diagnostics leaked %q", secret)
		}
	}

	connResp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "diagnostics", Connectivity: true}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC diagnostics with connectivity: %v", err)
	}
	if !connResp.OK || connResp.Diagnostics == nil || connResp.Diagnostics.Connectivity == nil || !connResp.Diagnostics.Connectivity.Reachable {
		t.Fatalf("connectivity response = %+v, want a reachable server", connResp.Diagnostics)
	}

	ping, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "ping"}, 5*time.Second)
	if err != nil || !ping.OK || ping.Version == "" {
		t.Fatalf("ping = %+v, %v", ping, err)
	}
}

func TestIPCSupportBundleIsRedactedAndManifestFirst(t *testing.T) {
	dir := diagFixtureState(t)
	audit := "{\"event\":\"enroll\",\"token\":\"IPC_SECRET_TOKEN_123\"}\n" +
		"-----BEGIN PRIVATE KEY-----\nIPC_LEAKED_PEM\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(filepath.Join(dir, "update", "audit.log"), []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{StateDir: dir, Channel: "stable", Collect: true, EnrollmentToken: "IPC_ENROLL_SECRET"}
	path := startTestIPC(t, cfg)

	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "support_bundle"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC support_bundle: %v", err)
	}
	if !resp.OK || resp.BundleManifest == nil || resp.BundleBase64 == "" {
		t.Fatalf("response = %+v, want a bundle", resp)
	}
	bundle, err := base64.StdEncoding.DecodeString(resp.BundleBase64)
	if err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatalf("open bundle zip: %v", err)
	}
	if len(zr.File) == 0 || zr.File[0].Name != "manifest.json" {
		t.Fatalf("first bundle member is not manifest.json")
	}
	if len(resp.BundleManifest.Entries) != 3 {
		t.Errorf("manifest entries = %d, want 3", len(resp.BundleManifest.Entries))
	}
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
		for _, secret := range []string{
			"PRIVATEKEYMATERIALMARKER", "IPC_SECRET_TOKEN_123", "IPC_LEAKED_PEM",
			"BEGIN PRIVATE KEY", "IPC_ENROLL_SECRET",
		} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s leaked %q", f.Name, secret)
			}
		}
	}
}

func TestIPCRefusesUnknownOperationAndBadJSON(t *testing.T) {
	dir := diagFixtureState(t)
	path := startTestIPC(t, Config{StateDir: dir, Channel: "stable", Collect: true})

	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "not-a-real-operation"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC unknown operation: %v", err)
	}
	if resp.OK || resp.Code == "" {
		t.Fatalf("response = %+v, want a structured refusal", resp)
	}

	conn, err := dialIPC(path, 5*time.Second)
	if err != nil {
		t.Fatalf("dialIPC: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("{this is not json\n")); err != nil {
		t.Fatalf("writing malformed request: %v", err)
	}
	line, err := readIPCLine(conn, ipcMaxResponseBytes)
	if err != nil {
		t.Fatalf("reading malformed-request response: %v", err)
	}
	var bad IPCResponse
	if err := json.Unmarshal(line, &bad); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if bad.OK || bad.Error == "" {
		t.Errorf("malformed request response = %+v, want a refusal", bad)
	}
}

func TestIPCRefusesUnauthorizedCaller(t *testing.T) {
	dir := diagFixtureState(t)
	allowTestIPCForTests(t)
	oldAuth := ipcTestPeerAuthorize
	ipcTestPeerAuthorize = func() error { return errors.New("test refusal") }
	t.Cleanup(func() { ipcTestPeerAuthorize = oldAuth })
	path := testIPCPath(t)
	srv, err := startIPCServer(context.Background(), path, Config{StateDir: dir, Channel: "stable", Collect: true}, nil)
	if err != nil {
		t.Fatalf("startIPCServer: %v", err)
	}
	t.Cleanup(srv.Close)
	resp, err := QueryIPC(context.Background(), path, IPCRequest{Operation: "diagnostics"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryIPC: %v", err)
	}
	if resp.OK || resp.Diagnostics != nil || resp.Code != "unauthorized" {
		t.Fatalf("refused response = %+v, want unauthorized without diagnostics", resp)
	}
}

func TestAgentRunServesLocalDiagnosticsIPC(t *testing.T) {
	dir := diagFixtureState(t)
	allowTestIPCForTests(t)
	sock := testIPCPath(t)
	srv := newFakeServer(t, func(int) (int, any) {
		return http.StatusOK, v1.SyncResponse{Protocol: v1.Version}
	})
	a, _ := newTestAgent(t, srv.srv.URL, Config{
		StateDir: dir, DiagSocket: sock, Collect: true, Interval: time.Hour,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	var resp *IPCResponse
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = QueryIPC(context.Background(), sock, IPCRequest{Operation: "diagnostics"}, 2*time.Second)
		if err == nil && resp.OK {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || resp == nil || !resp.OK {
		cancel()
		t.Fatalf("running agent did not answer diagnostics IPC: resp=%+v err=%v", resp, err)
	}
	if resp.Diagnostics == nil || resp.Diagnostics.Queue.Depth != 2 {
		t.Errorf("diagnostics = %+v, want the fixture queue", resp.Diagnostics)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("agent did not stop after cancel")
	}
}

func TestReadIPCLineEnforcesLimit(t *testing.T) {
	line, err := readIPCLine(strings.NewReader("{\"operation\":\"ping\"}\n"), ipcMaxRequestBytes)
	if err != nil || string(line) != "{\"operation\":\"ping\"}" {
		t.Fatalf("readIPCLine = %q, %v", line, err)
	}
	_, err = readIPCLine(strings.NewReader(strings.Repeat("x", ipcMaxRequestBytes+10)+"\n"), ipcMaxRequestBytes)
	if !errors.Is(err, errIPCMessageTooLarge) {
		t.Fatalf("oversized read error = %v, want errIPCMessageTooLarge", err)
	}
}
