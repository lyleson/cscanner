package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// issueServer answers enrollment and sync, recording both. It issues a fixed
// device id so a test can assert the agent adopted it.
type issueServer struct {
	t        *testing.T
	srv      *httptest.Server
	deviceID string

	mu      sync.Mutex
	enrolls int
	syncs   []v1.SyncRequest
}

func newIssueServer(t *testing.T) *issueServer {
	t.Helper()
	f := &issueServer{t: t, deviceID: "7d3f1c22-9a4b-4c55-9e10-abcdef012345"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *issueServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case v1.PathEnroll:
		var req v1.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			f.t.Errorf("decoding enrollment request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Token != "token-0123456789abcdef" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(v1.ErrorResponse{
				Protocol: v1.Version,
				Error:    protocol.CodeEnrollTokenInvalid,
				Message:  "unknown token",
			})
			return
		}
		if req.CSR == "" {
			f.t.Error("enrollment request carries no certificate request")
		}
		f.mu.Lock()
		f.enrolls++
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(v1.EnrollResponse{
			Protocol:    v1.Version,
			ServerTime:  time.Now().UTC(),
			DeviceID:    f.deviceID,
			Certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
			CA:          "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
			ExpiresAt:   time.Now().UTC().Add(365 * 24 * time.Hour),
		})
	case v1.PathSync:
		var req v1.SyncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			f.t.Errorf("decoding sync request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.syncs = append(f.syncs, req)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(v1.SyncResponse{Protocol: v1.Version, ServerTime: time.Now().UTC()})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *issueServer) counts() (enrolls int, syncs []v1.SyncRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enrolls, append([]v1.SyncRequest(nil), f.syncs...)
}

func TestAgentEnrollsOnceAndKeepsServerIdentity(t *testing.T) {
	f := newIssueServer(t)
	stateDir := t.TempDir()

	a, _ := newTestAgent(t, f.srv.URL, Config{
		StateDir:        stateDir,
		EnrollmentToken: "token-0123456789abcdef",
	})
	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	enrolls, syncs := f.counts()
	if enrolls != 1 {
		t.Fatalf("enrollments = %d, want 1", enrolls)
	}
	if len(syncs) != 1 {
		t.Fatalf("syncs = %d, want 1", len(syncs))
	}
	if syncs[0].Agent.UUID != f.deviceID {
		t.Errorf("sync agent.uuid = %q, want the server-issued %q", syncs[0].Agent.UUID, f.deviceID)
	}
	if a.uuid != f.deviceID {
		t.Errorf("agent uuid = %q, want the server-issued identity", a.uuid)
	}

	path := filepath.Join(stateDir, credentialFileName)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the credential was not persisted: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat credential: %v", err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("credential permissions = %o, want no group/other access", perm)
		}
	}

	// A restart over the same state directory reuses the identity instead of
	// spending another token and appearing as a new device.
	b, _ := newTestAgent(t, f.srv.URL, Config{
		StateDir:        stateDir,
		EnrollmentToken: "token-0123456789abcdef",
	})
	if b.uuid != f.deviceID {
		t.Fatalf("restarted agent uuid = %q, want %q", b.uuid, f.deviceID)
	}
	if _, err := b.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce after restart: %v", err)
	}
	if enrolls, _ := f.counts(); enrolls != 1 {
		t.Errorf("enrollments after restart = %d, want 1", enrolls)
	}
}

func TestEnrollmentRequiresStateDir(t *testing.T) {
	a, _ := newTestAgent(t, "http://127.0.0.1:1", Config{EnrollmentToken: "token-0123456789abcdef"})
	if err := a.ensureEnrolled(context.Background()); err == nil {
		t.Error("enrollment without a state directory succeeded, want a refusal")
	}
}

// A revoked identity must not be replaced by enrolling again with the token the
// agent still has configured (AGENT_SPEC.md §4.2).
func TestRevokedIdentityIsNotReplaced(t *testing.T) {
	a, _ := newTestAgent(t, "http://127.0.0.1:1", Config{
		StateDir:        t.TempDir(),
		EnrollmentToken: "token-0123456789abcdef",
	})
	a.revoked = true

	err := a.ensureEnrolled(context.Background())
	var identity *IdentityError
	if !errors.As(err, &identity) {
		t.Fatalf("error = %v (%T), want *IdentityError", err, err)
	}
	if identity.Code != protocol.CodeDeviceRevoked {
		t.Errorf("code = %q, want %q", identity.Code, protocol.CodeDeviceRevoked)
	}
}

func TestSyncOnceReportsRevokedIdentity(t *testing.T) {
	srv := newStaticServer(t, http.StatusForbidden, jsonBody(t, v1.ErrorResponse{
		Protocol: v1.Version,
		Error:    protocol.CodeDeviceRevoked,
		Message:  "identity revoked",
	}))

	a, _ := newTestAgent(t, srv.URL, Config{})
	_, err := a.SyncOnce(context.Background())

	var identity *IdentityError
	if !errors.As(err, &identity) {
		t.Fatalf("error = %v (%T), want *IdentityError", err, err)
	}
	if !a.revoked {
		t.Error("the agent did not record that its identity was revoked")
	}
}
