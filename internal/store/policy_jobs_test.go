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

// A pending job whose window closes without a result becomes expired when the
// sweep runs, and a late result closes the job as expired instead of
// completing it.
func TestJobExpiresWhenItsWindowCloses(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	uuid := testRequest().Agent.UUID
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := s.CreateJob(Job{
		ID: "job-expiring", DeviceID: uuid, Kind: "collect",
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		Deadline: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	if n, err := s.ExpireJobs(now.Add(30 * time.Minute)); err != nil || n != 0 {
		t.Fatalf("ExpireJobs inside the window = %d, %v; want 0, nil", n, err)
	}
	if got := s.DueJobs(uuid, now.Add(30*time.Minute)); len(got) != 1 || got[0].ID != "job-expiring" {
		t.Errorf("due jobs inside the window = %+v, want job-expiring", got)
	}
	n, err := s.ExpireJobs(now.Add(2 * time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("ExpireJobs after the window = %d, %v; want 1, nil", n, err)
	}
	if n, err := s.ExpireJobs(now.Add(2 * time.Hour)); err != nil || n != 0 {
		t.Errorf("second ExpireJobs = %d, %v; want 0, nil", n, err)
	}
	views := s.Devices()
	if len(views) != 1 || len(views[0].Jobs) != 1 || views[0].Jobs[0].State != JobExpired {
		t.Fatalf("device jobs = %+v, want one expired job", views)
	}
	if views[0].Jobs[0].CompletedAt == nil {
		t.Error("an expired job has no closed time")
	}

	if _, err := s.CreateJob(Job{
		ID: "job-late", DeviceID: uuid, Kind: "collect",
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		Deadline: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob late: %v", err)
	}
	req := testRequest()
	req.Inventory, req.Findings, req.Patch, req.Logs = nil, nil, nil, nil
	req.JobResults = []v1.JobResult{{
		ItemID: "res-late", JobID: "job-late", State: v1.JobSucceeded,
		StartedAt: now, FinishedAt: now,
	}}
	_, rejected, err := s.Apply(req, now.Add(2*time.Hour), nil)
	if err != nil {
		t.Fatalf("Apply late result: %v", err)
	}
	if len(rejected) != 1 || rejected[0].Code != protocol.CodeJobAlreadyCompleted {
		t.Errorf("rejected = %+v, want job_already_completed", rejected)
	}
	var sawLate bool
	for _, d := range s.Devices() {
		for _, j := range d.Jobs {
			if j.ID == "job-late" {
				sawLate = true
				if j.State != JobExpired {
					t.Errorf("late-result job state = %q, want %q", j.State, JobExpired)
				}
			}
		}
	}
	if !sawLate {
		t.Error("the late-result job is missing from the fleet view")
	}
}

// Cancellation closes pending work only: completed, expired and already
// cancelled jobs are refused and nothing cancelled is dispatched again.
func TestJobCancellationClosesOnlyPendingWork(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	uuid := testRequest().Agent.UUID
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := s.CreateJob(Job{
		ID: "job-cancel", DeviceID: uuid, Kind: "collect",
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		Deadline: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	job, err := s.CancelJob("job-cancel", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("CancelJob: %v", err)
	}
	if job.State != JobCancelled || job.CompletedAt == nil {
		t.Errorf("cancelled job = %+v, want cancelled with a closed time", job)
	}
	if got := s.DueJobs(uuid, now.Add(2*time.Minute)); len(got) != 0 {
		t.Errorf("a cancelled job was dispatched: %+v", got)
	}
	if _, err := s.CancelJob("job-cancel", now.Add(2*time.Minute)); !errors.Is(err, ErrJobClosed) {
		t.Errorf("cancelling a cancelled job = %v, want ErrJobClosed", err)
	}
	if _, err := s.CancelJob("job-404", now); !errors.Is(err, ErrUnknownJob) {
		t.Errorf("cancelling an unknown job = %v, want ErrUnknownJob", err)
	}
	if _, err := s.CreateJob(Job{
		ID: "job-past", DeviceID: uuid, Kind: "collect",
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour),
		Deadline: now.Add(-time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob past window: %v", err)
	}
	if _, err := s.CancelJob("job-past", now); !errors.Is(err, ErrJobClosed) {
		t.Errorf("cancelling a job past its window = %v, want ErrJobClosed", err)
	}
	views := s.Devices()
	if len(views) != 1 || len(views[0].Jobs) != 2 {
		t.Fatalf("device views = %+v, want two jobs", views)
	}
	for _, j := range views[0].Jobs {
		switch j.ID {
		case "job-cancel":
			if j.State != JobCancelled {
				t.Errorf("job-cancel state = %q, want cancelled", j.State)
			}
		case "job-past":
			if j.State != JobPending {
				t.Errorf("job-past state = %q, want pending until the sweep", j.State)
			}
		}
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
