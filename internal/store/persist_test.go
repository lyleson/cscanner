package store

import (
	"path/filepath"
	"testing"
	"time"

	"cscanner/internal/policy"
)

// A policy revision and an assigned job are the two pieces of server state an
// operator cannot reconstruct from agent reports, so reopening the data
// directory must keep both. The signature is checked after the round trip, not
// merely compared, because a re-encoded document would look identical and fail
// verification on the fleet.
func TestPolicyAndJobSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)

	key, err := policy.OpenSigningKey(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatalf("OpenSigningKey: %v", err)
	}
	pubText, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatalf("PublicKeyPEM: %v", err)
	}
	pub, err := policy.ParsePublicKeyPEM(pubText)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	document, err := policy.Canonical([]byte(
		`{"schema_version":1,"revision":7,"sync_interval_seconds":600,"update_channel":"beta"}`))
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	signature, err := key.Sign(document)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	dataDir := filepath.Join(dir, "data")
	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	uuid := testRequest().Agent.UUID
	if _, _, err := s.Apply(testRequest(), at, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := s.PublishPolicy(PolicyDoc{
		Revision: 7, SchemaVersion: 1, Document: document, Signature: signature,
	}, at); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	if _, err := s.CreateJob(Job{
		ID: "job-restart", DeviceID: uuid, Kind: "collect", Profile: "restart",
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Hour),
		Deadline: at.Add(time.Hour), CreatedAt: at,
	}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}

	reopened, err := Open(dataDir)
	if err != nil {
		t.Fatalf("reopening the store: %v", err)
	}
	stored, ok := reopened.Policy()
	if !ok {
		t.Fatal("the published policy did not survive a restart")
	}
	if stored.Revision != 7 || stored.SchemaVersion != 1 {
		t.Errorf("policy = revision %d schema %d, want revision 7 schema 1", stored.Revision, stored.SchemaVersion)
	}
	canonical, err := policy.Canonical(stored.Document)
	if err != nil {
		t.Fatalf("the stored document is not JSON: %v", err)
	}
	if err := policy.Verify(pub, canonical, stored.Signature); err != nil {
		t.Fatalf("the stored policy signature does not verify after a restart: %v", err)
	}
	doc, err := policy.Parse(canonical)
	if err != nil {
		t.Fatalf("the stored policy document does not parse after a restart: %v", err)
	}
	if doc.Revision != 7 || doc.SyncIntervalSeconds != 600 || doc.UpdateChannel != "beta" {
		t.Errorf("stored document = %+v, want revision 7, 600s, beta", doc)
	}

	due := reopened.DueJobs(uuid, at)
	if len(due) != 1 || due[0].ID != "job-restart" || due[0].Kind != "collect" {
		t.Errorf("jobs after a restart = %+v, want job-restart", due)
	}
	if got := reopened.DueJobs("another-device", at); len(got) != 0 {
		t.Errorf("another device saw the restarted job: %+v", got)
	}
}
