package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

func TestPolicyRevisionMustIncrease(t *testing.T) {
	s := NewMemory()
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	document := json.RawMessage(`{"schema_version":1,"revision":3}`)

	first := PolicyDoc{Revision: 3, SchemaVersion: 1, Document: document, Signature: "sig"}
	if err := s.PublishPolicy(first, at); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	if err := s.PublishPolicy(first, at.Add(time.Minute)); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("republishing the same revision = %v, want ErrPolicyRollback", err)
	}
	lower := first
	lower.Revision = 2
	if err := s.PublishPolicy(lower, at.Add(time.Minute)); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("publishing revision 2 over 3 = %v, want ErrPolicyRollback", err)
	}

	higher := PolicyDoc{Revision: 4, SchemaVersion: 1, Document: json.RawMessage(`{"schema_version":1,"revision":4}`), Signature: "sig-4"}
	if err := s.PublishPolicy(higher, at.Add(time.Hour)); err != nil {
		t.Fatalf("publishing a newer revision: %v", err)
	}
	got, ok := s.Policy()
	if !ok || got.Revision != 4 || got.Signature != "sig-4" {
		t.Errorf("policy = %+v, want revision 4", got)
	}
	if err := s.PublishPolicy(PolicyDoc{Revision: 5, SchemaVersion: 1}, at); err == nil {
		t.Error("a policy without a signed document was published")
	}
}

func TestJobsAreDispatchedOnlyInsideTheirWindow(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	uuid := testRequest().Agent.UUID
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if _, err := s.CreateJob(Job{
		ID: "job-1", DeviceID: uuid, Kind: "collect",
		NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour),
		Deadline: now.Add(3 * time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}

	if got := s.DueJobs(uuid, now); len(got) != 0 {
		t.Errorf("dispatched %d jobs before the window opened", len(got))
	}
	if got := s.DueJobs(uuid, now.Add(90*time.Minute)); len(got) != 1 || got[0].ID != "job-1" {
		t.Errorf("due jobs inside the window = %+v, want job-1", got)
	}
	if got := s.DueJobs(uuid, now.Add(4*time.Hour)); len(got) != 0 {
		t.Errorf("dispatched %d jobs after the deadline", len(got))
	}
	if got := s.DueJobs("another-device", now.Add(90*time.Minute)); len(got) != 0 {
		t.Errorf("another device saw this device's work: %+v", got)
	}

	if _, err := s.CreateJob(Job{ID: "job-2", DeviceID: "missing", Kind: "collect", CreatedAt: now}); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("job for an unknown device = %v, want ErrUnknownDevice", err)
	}
}

func TestJobResultsCloseOnlyAssignedWork(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	uuid := testRequest().Agent.UUID
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := s.CreateJob(Job{
		ID: "job-1", DeviceID: uuid, Kind: "collect",
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		Deadline: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}

	req := testRequest()
	req.Inventory, req.Findings, req.Patch, req.Logs = nil, nil, nil, nil
	req.JobResults = []v1.JobResult{{
		ItemID: "res-1", JobID: "job-1", State: v1.JobSucceeded,
		StartedAt: now, FinishedAt: now.Add(time.Minute),
	}}
	accepted, rejected, err := s.Apply(req, now, nil)
	if err != nil {
		t.Fatalf("Apply result: %v", err)
	}
	if len(accepted) != 1 || len(rejected) != 0 {
		t.Fatalf("accepted = %v rejected = %v, want the result accepted", accepted, rejected)
	}

	views := s.Devices()
	if len(views) != 1 || len(views[0].Jobs) != 1 {
		t.Fatalf("device views = %+v, want one job", views)
	}
	if views[0].Jobs[0].State != JobSucceeded {
		t.Errorf("job state = %q, want %q", views[0].Jobs[0].State, JobSucceeded)
	}

	duplicate := *req
	duplicate.JobResults = []v1.JobResult{{
		ItemID: "res-2", JobID: "job-1", State: v1.JobFailed,
		StartedAt: now, FinishedAt: now,
	}}
	_, rejected, err = s.Apply(&duplicate, now, nil)
	if err != nil {
		t.Fatalf("Apply duplicate result: %v", err)
	}
	if len(rejected) != 1 || rejected[0].Code != protocol.CodeJobAlreadyCompleted {
		t.Errorf("rejected = %+v, want job_already_completed", rejected)
	}

	unknown := *req
	unknown.JobResults = []v1.JobResult{{
		ItemID: "res-3", JobID: "job-404", State: v1.JobSucceeded,
		StartedAt: now, FinishedAt: now,
	}}
	_, rejected, err = s.Apply(&unknown, now, nil)
	if err != nil {
		t.Fatalf("Apply unknown result: %v", err)
	}
	if len(rejected) != 1 || rejected[0].Code != protocol.CodeUnknownJob {
		t.Errorf("rejected = %+v, want unknown_job", rejected)
	}
}
