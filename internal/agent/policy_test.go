package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"cscanner/internal/policy"
	"cscanner/internal/protocol/v1"
)

// newPolicyTestAgent builds an agent whose policy key is already pinned, as it
// would be after enrollment, and whose server serves whatever policyBytes
// returns.
func newPolicyTestAgent(t *testing.T, pinnedKeyPEM string, serve func(revision int64) ([]byte, string)) *Agent {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+v1.PathPolicyPrefix+"{revision}", func(w http.ResponseWriter, r *http.Request) {
		revision, _ := strconv.ParseInt(r.PathValue("revision"), 10, 64)
		document, signature := serve(revision)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v1.PolicyResponse{
			Protocol:      v1.Version,
			Revision:      revision,
			SchemaVersion: 1,
			Document:      document,
			Signature:     signature,
		})
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	a, err := New(Config{
		ServerURL:      srv.URL,
		InsecureDevTLS: true,
		StateDir:       t.TempDir(),
		Logger:         quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	keyPEM, _, err := newKeyAndCSR()
	if err != nil {
		t.Fatalf("generating a signing key: %v", err)
	}
	a.credential = &credential{
		DeviceID:      "device-1",
		PrivateKeyPEM: string(keyPEM),
		PolicyKeyPEM:  pinnedKeyPEM,
	}
	return a
}

func TestPolicyIsVerifiedAndApplied(t *testing.T) {
	key, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSigningKey: %v", err)
	}
	pinned, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema_version":1,"revision":2,"sync_interval_seconds":120,"update_channel":"beta","retention_hours":24,"modules":{"inventory":true,"patch":false,"config":false}}`)
	signature, err := key.Sign(raw)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	a := newPolicyTestAgent(t, pinned, func(int64) ([]byte, string) { return raw, signature })

	a.applyPolicyRef(context.Background(), &v1.PolicyRef{Revision: 2, SchemaVersion: 1, Signature: signature})

	if a.policyRevision != 2 || a.policySchema != 1 {
		t.Fatalf("policy revision = %d schema = %d, want 2/1", a.policyRevision, a.policySchema)
	}
	if a.cfg.Interval != 2*time.Minute {
		t.Errorf("sync interval = %v, want the policy value", a.cfg.Interval)
	}
	if a.cfg.Channel != "beta" {
		t.Errorf("channel = %q, want the policy value", a.cfg.Channel)
	}
	if a.patchEnabled {
		t.Error("patch module is still enabled after the policy disabled it")
	}
	if a.configEnabled {
		t.Error("config module is still enabled after the policy disabled it")
	}
	if !a.inventoryEnabled {
		t.Error("inventory module was disabled without a policy setting")
	}
	if a.queue.policy.Retention != 24*time.Hour {
		t.Errorf("queue retention = %v, want the policy value", a.queue.policy.Retention)
	}

	stored, err := loadActivePolicy(a.cfg.StateDir)
	if err != nil {
		t.Fatalf("loadActivePolicy: %v", err)
	}
	if stored == nil || stored.Revision != 2 || string(stored.Document) != string(raw) {
		t.Errorf("stored policy = %+v, want revision 2 with the signed bytes unchanged", stored)
	}
	if stored != nil {
		pinnedKey, err := policy.ParsePublicKeyPEM(pinned)
		if err != nil {
			t.Fatal(err)
		}
		if err := policy.Verify(pinnedKey, stored.Document, stored.Signature); err != nil {
			t.Errorf("the persisted policy no longer verifies: %v", err)
		}
	}
}

func TestPolicyWithABadSignatureIsRefusedAndReported(t *testing.T) {
	key, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema_version":1,"revision":2,"sync_interval_seconds":120}`)
	// Signed over different bytes: a modified document must never verify.
	signature, err := key.Sign([]byte(`{"schema_version":1,"revision":2}`))
	if err != nil {
		t.Fatal(err)
	}
	a := newPolicyTestAgent(t, pinned, func(int64) ([]byte, string) { return raw, signature })

	a.applyPolicyRef(context.Background(), &v1.PolicyRef{Revision: 2, SchemaVersion: 1, Signature: signature})

	if a.policyRevision != 0 {
		t.Errorf("policy revision = %d, want the previous revision 0 to stay active", a.policyRevision)
	}
	if a.cfg.Interval != DefaultInterval {
		t.Errorf("sync interval = %v, want it unchanged", a.cfg.Interval)
	}
	if len(a.queue.items) != 1 {
		t.Fatalf("queued items = %d, want the rejection report", len(a.queue.items))
	}
	if a.queue.items[0].Stream != streamLog || !strings.Contains(string(a.queue.items[0].Payload), "policy rejected") {
		t.Errorf("queued item = %s, want a policy rejection log", a.queue.items[0].Payload)
	}
}

func TestPolicyDowngradeIsRefused(t *testing.T) {
	key, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema_version":1,"revision":4,"sync_interval_seconds":120}`)
	a := newPolicyTestAgent(t, pinned, func(int64) ([]byte, string) {
		t.Error("a downgrade must be refused without fetching it")
		return nil, ""
	})
	a.policyRevision = 5
	signature, err := key.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}

	a.applyPolicyRef(context.Background(), &v1.PolicyRef{Revision: 4, SchemaVersion: 1, Signature: signature})

	if a.policyRevision != 5 {
		t.Errorf("policy revision = %d, want 5 to stay active", a.policyRevision)
	}
	if len(a.queue.items) != 1 || !strings.Contains(string(a.queue.items[0].Payload), "downgrade") {
		t.Errorf("queued items = %d, want a downgrade rejection report", len(a.queue.items))
	}
}

func TestPolicyWithoutAPinnedKeyIsRefused(t *testing.T) {
	a := newPolicyTestAgent(t, "", func(int64) ([]byte, string) {
		t.Error("policy must not be fetched without a pinned key")
		return nil, ""
	})
	a.applyPolicyRef(context.Background(), &v1.PolicyRef{Revision: 1, SchemaVersion: 1, Signature: "sig"})
	if a.policyRevision != 0 {
		t.Errorf("policy revision = %d, want none applied", a.policyRevision)
	}
	if len(a.queue.items) != 1 {
		t.Errorf("queued items = %d, want the refusal reported", len(a.queue.items))
	}
}

func TestJobsRunOnceAndQueueAResult(t *testing.T) {
	at := time.Now().UTC()
	collector := &fakeCollector{
		inventory: &v1.InventoryItem{ItemID: "inv-job", CollectedAt: at, ContentHash: "sha256:job"},
		patch:     &v1.PatchState{ItemID: "pat-job", CollectedAt: at, Kind: v1.PatchKindKB, Complete: true},
	}
	a, err := New(Config{
		ServerURL: "https://example.test",
		Collect:   true,
		Collector: collector,
		Logger:    quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	due := []v1.Job{{
		ID: "job-1", Kind: v1.JobKindCollect,
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Hour), Deadline: at.Add(2 * time.Hour),
	}}
	if ran := a.runJobs(context.Background(), due); ran != 1 {
		t.Fatalf("first run executed %d jobs, want 1", ran)
	}
	batch := a.queue.batch(10)
	if len(batch.JobResults) != 1 {
		t.Fatalf("queued job results = %d, want 1", len(batch.JobResults))
	}
	if got := batch.JobResults[0]; got.JobID != "job-1" || got.State != v1.JobSucceeded || got.ItemID == "" {
		t.Errorf("job result = %+v, want a succeeded result for job-1 with an item id", got)
	}
	if len(batch.Inventory) != 1 || len(batch.Patch) != 1 {
		t.Errorf("queued inventory = %d patch = %d, want the job's collection", len(batch.Inventory), len(batch.Patch))
	}

	// The result is still unsent: re-dispatching the job must not run it again.
	if ran := a.runJobs(context.Background(), due); ran != 0 {
		t.Errorf("second run executed %d jobs, want 0 while the result is queued", ran)
	}

	future := []v1.Job{{
		ID: "job-2", Kind: v1.JobKindCollect,
		NotBefore: at.Add(time.Hour), NotAfter: at.Add(2 * time.Hour), Deadline: at.Add(3 * time.Hour),
	}}
	if ran := a.runJobs(context.Background(), future); ran != 0 {
		t.Errorf("a job ran before its window opened: %d", ran)
	}
	if ran := a.runJobs(context.Background(), []v1.Job{{ID: "job-3", Kind: "install"}}); ran != 0 {
		t.Errorf("a job kind this agent does not implement executed: %d", ran)
	}
}
