package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// staticCollector returns the same snapshot on every collection. Repeated item
// ids make it behave like an endpoint whose state has not changed.
type staticCollector struct {
	inventory *v1.InventoryItem
	patch     *v1.PatchState
}

func (c staticCollector) Collect(context.Context) (*v1.InventoryItem, *v1.PatchState) {
	return c.inventory, c.patch
}

// writeTestCredential stores a usable enrolled identity in dir, so the agent
// reaches the sync request instead of trying to enroll.
func writeTestCredential(t *testing.T, dir string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-device"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("encoding key: %v", err)
	}
	err = saveCredential(dir, &credential{
		DeviceID:       "test-device",
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		CAPEM:          "test-only",
		ExpiresAt:      time.Now().Add(90 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("saving credential: %v", err)
	}
}

// newTLSAgent builds an agent that talks to srv, verifying its certificate
// against caFile when one is given and against the system roots otherwise.
func newTLSAgent(t *testing.T, srv *httptest.Server, stateDir, caFile string) *Agent {
	t.Helper()
	a, err := New(Config{
		ServerURL:  srv.URL,
		StateDir:   stateDir,
		RootCAFile: caFile,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

// The agent must not talk to a server it cannot verify: without -server-ca the
// self-signed test certificate is rejected, and adding the CA bundle makes the
// same request succeed (AGENT_SPEC.md §5, SECURITY.md §3.3).
func TestAgentVerifiesServerCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v1.SyncResponse{
			Protocol:   v1.Version,
			ServerTime: time.Now().UTC(),
		})
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	writeTestCredential(t, dir)
	caFile := filepath.Join(dir, "server-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("writing server CA: %v", err)
	}

	untrusted := newTLSAgent(t, srv, dir, "")
	if _, err := untrusted.SyncOnce(context.Background()); err == nil {
		t.Fatal("sync succeeded without trusting the server certificate")
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("sync error = %q, want a certificate verification failure", err)
	}

	trusted := newTLSAgent(t, srv, dir, caFile)
	if _, err := trusted.SyncOnce(context.Background()); err != nil {
		t.Fatalf("sync with -server-ca: %v", err)
	}
}

// A failed sync must not lose results: the items stay queued and the next
// attempt sends the same ids, and they are removed only once accepted.
func TestSyncOnceRetriesQueuedItemsUntilAccepted(t *testing.T) {
	var f *fakeServer
	f = newFakeServer(t, func(call int) (int, any) {
		if call == 1 {
			return http.StatusServiceUnavailable, v1.ErrorResponse{
				Protocol: v1.Version,
				Error:    "unavailable",
				Message:  "maintenance",
			}
		}
		// Accept exactly what this request carried, like the server's
		// idempotent ingestion does.
		calls := f.calls()
		req := calls[len(calls)-1]
		accepted := make([]string, 0, len(req.Inventory)+len(req.Patch))
		for _, item := range req.Inventory {
			accepted = append(accepted, item.ItemID)
		}
		for _, item := range req.Patch {
			accepted = append(accepted, item.ItemID)
		}
		return http.StatusOK, v1.SyncResponse{
			Protocol:   v1.Version,
			ServerTime: time.Now().UTC(),
			Accepted:   accepted,
		}
	})

	now := time.Now().UTC()
	collector := staticCollector{
		inventory: &v1.InventoryItem{ItemID: "inv-1", CollectedAt: now, ContentHash: "hash-1"},
		patch:     &v1.PatchState{ItemID: "pat-1", CollectedAt: now, Complete: true},
	}
	a, _ := newTestAgent(t, f.srv.URL, Config{
		StateDir:      t.TempDir(),
		Collect:       true,
		Collector:     collector,
		ConfigAuditor: noopConfigAuditor{},
	})

	if _, err := a.SyncOnce(context.Background()); err == nil {
		t.Fatal("first sync succeeded, want the maintenance failure")
	}
	if got := a.queue.depth(); got != 2 {
		t.Fatalf("queue depth after the failed sync = %d, want 2", got)
	}

	if _, err := a.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if got := a.queue.depth(); got != 0 {
		t.Errorf("queue depth after acceptance = %d, want 0", got)
	}

	calls := f.calls()
	if len(calls) != 2 {
		t.Fatalf("sync requests = %d, want 2", len(calls))
	}
	first := calls[0].Inventory[0].ItemID + "," + calls[0].Patch[0].ItemID
	second := calls[1].Inventory[0].ItemID + "," + calls[1].Patch[0].ItemID
	if first != second {
		t.Errorf("retry ids = %q, want the same ids as the first attempt %q", second, first)
	}
	if calls[0].Queue.Depth != 2 {
		t.Errorf("reported queue depth = %d, want 2", calls[0].Queue.Depth)
	}
}
