package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"cscanner/internal/policy"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

const testPolicyJSON = `{"schema_version":1,"revision":4,"sync_interval_seconds":600,"update_channel":"beta","retention_hours":24,"modules":{"inventory":true,"patch":true}}`

func publishTestPolicy(t *testing.T, data *store.Store, key *policy.SigningKey, raw string) {
	t.Helper()
	canonical, err := policy.Canonical([]byte(raw))
	if err != nil {
		t.Fatalf("policy.Canonical: %v", err)
	}
	doc, err := policy.Parse(canonical)
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	signature, err := key.Sign(canonical)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := data.PublishPolicy(store.PolicyDoc{
		Revision:      doc.Revision,
		SchemaVersion: doc.SchemaVersion,
		Document:      canonical,
		Signature:     signature,
	}, time.Now().UTC()); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
}

// The sync response names the revision and the fetch returns the exact bytes
// that were signed, so an agent can verify the document it applies.
func TestPolicyIsServedByteForByteWithItsSignature(t *testing.T) {
	srv, data := newTestServerWithStore(t)
	key, err := policy.OpenSigningKey(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSigningKey: %v", err)
	}
	publishTestPolicy(t, data, key, testPolicyJSON)

	resp, body := postSync(t, srv, syncBody(v1.Version))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sync status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	var out v1.SyncResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decoding sync response: %v", err)
	}
	if out.Policy == nil {
		t.Fatal("the sync response carries no policy reference")
	}
	if out.Policy.Revision != 4 || out.Policy.SchemaVersion != 1 {
		t.Errorf("policy ref = %+v, want revision 4 schema 1", out.Policy)
	}
	if want, err := key.Sign([]byte(testPolicyJSON)); err != nil {
		t.Fatalf("Sign: %v", err)
	} else if out.Policy.Signature != want {
		t.Errorf("policy ref signature = %q, want the signature of the published bytes", out.Policy.Signature)
	}

	fetch, err := http.Get(srv.URL + v1.PathPolicyPrefix + "4")
	if err != nil {
		t.Fatalf("GET policy: %v", err)
	}
	defer fetch.Body.Close()
	payload, err := io.ReadAll(fetch.Body)
	if err != nil {
		t.Fatalf("reading policy: %v", err)
	}
	if fetch.StatusCode != http.StatusOK {
		t.Fatalf("policy status = %d, want 200; body: %s", fetch.StatusCode, payload)
	}
	var pr v1.PolicyResponse
	if err := json.Unmarshal(payload, &pr); err != nil {
		t.Fatalf("decoding policy response: %v", err)
	}
	if string(pr.Document) != testPolicyJSON {
		t.Errorf("document = %s, want the published bytes unchanged", pr.Document)
	}
	pemText, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := policy.ParsePublicKeyPEM(pemText)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(pinned, pr.Document, pr.Signature); err != nil {
		t.Errorf("the served document does not verify against the pinned key: %v", err)
	}

	old, err := http.Get(srv.URL + v1.PathPolicyPrefix + "3")
	if err != nil {
		t.Fatalf("GET old policy: %v", err)
	}
	defer old.Body.Close()
	if old.StatusCode != http.StatusNotFound {
		t.Errorf("status for an unpublished revision = %d, want 404", old.StatusCode)
	}
}

// Enrollment is the only moment the policy key is handed out: a later server
// cannot substitute a key it invented.
func TestEnrollmentPinsThePolicyKey(t *testing.T) {
	srv, _, _, key := newEnrolledServer(t)
	body, _ := enrollBody(t, testEnrollToken)
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d; body: %s", resp.StatusCode, payload)
	}
	var out v1.EnrollResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatal(err)
	}
	want, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if out.PolicyKey != want {
		t.Errorf("policy_key = %q, want the server's policy public key", out.PolicyKey)
	}
}

// Work is assigned by an operator, offered only inside its window, and closed by
// a result from the device it belongs to.
func TestJobIsAssignedDispatchedAndCompleted(t *testing.T) {
	srv, data, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)

	assign := `{"device_id":"` + device.ID + `","kind":"collect","profile":"adhoc"}`
	resp, payload := post(t, srv, v1.PathJobs, assign, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated assignment status = %d, want 401; body: %s", resp.StatusCode, payload)
	}

	resp, payload = post(t, srv, v1.PathJobs, assign, adminAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("assignment status = %d, want 201; body: %s", resp.StatusCode, payload)
	}
	var assigned v1.JobAssignResponse
	if err := json.Unmarshal(payload, &assigned); err != nil {
		t.Fatal(err)
	}
	if assigned.Job.ID == "" || assigned.Job.Kind != v1.JobKindCollect {
		t.Fatalf("assigned job = %+v, want a collect job with a server-chosen id", assigned.Job)
	}

	_, payload = syncAs(t, srv, device, syncBodyFor(device.ID))
	var dispatched v1.SyncResponse
	if err := json.Unmarshal(payload, &dispatched); err != nil {
		t.Fatal(err)
	}
	if len(dispatched.Jobs) != 1 || dispatched.Jobs[0].ID != assigned.Job.ID {
		t.Fatalf("dispatched jobs = %+v, want the assigned job", dispatched.Jobs)
	}

	at := time.Now().UTC()
	result := v1.SyncRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID: device.ID, Version: "1.2.0", Platform: "windows", Arch: "amd64", Channel: "stable",
		},
		SentAt: at,
		Queue:  v1.QueueState{Pressure: v1.PressureNormal},
		JobResults: []v1.JobResult{{
			ItemID: "res-1", JobID: assigned.Job.ID, State: v1.JobSucceeded,
			StartedAt: at, FinishedAt: at.Add(time.Minute),
		}},
	}
	body, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	resp, payload = syncAs(t, srv, device, string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("result sync status = %d; body: %s", resp.StatusCode, payload)
	}
	var completed v1.SyncResponse
	if err := json.Unmarshal(payload, &completed); err != nil {
		t.Fatal(err)
	}
	if len(completed.Accepted) != 1 || len(completed.Rejected) != 0 {
		t.Errorf("accepted = %v rejected = %v, want the result accepted", completed.Accepted, completed.Rejected)
	}
	if len(completed.Jobs) != 0 {
		t.Errorf("a completed job was dispatched again: %+v", completed.Jobs)
	}

	var found bool
	for _, d := range data.Devices() {
		if d.UUID != device.ID {
			continue
		}
		found = true
		if len(d.Jobs) != 1 || d.Jobs[0].State != store.JobSucceeded {
			t.Errorf("device jobs = %+v, want one succeeded job", d.Jobs)
		}
		if d.Jobs[0].ResultCode != "" {
			t.Errorf("result code = %q, want none for a success", d.Jobs[0].ResultCode)
		}
	}
	if !found {
		t.Error("the device is missing from the fleet view")
	}
}

func TestJobCanBeCancelledAndExpiresAfterItsWindow(t *testing.T) {
	srv, data, _, _ := newEnrolledServer(t)
	device := enrollDevice(t, srv)
	assign := `{"device_id":"` + device.ID + `","kind":"collect"}`
	resp, payload := post(t, srv, v1.PathJobs, assign, adminAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("assignment status = %d; body: %s", resp.StatusCode, payload)
	}
	var assigned v1.JobAssignResponse
	if err := json.Unmarshal(payload, &assigned); err != nil {
		t.Fatal(err)
	}
	cancelPath := v1.PathJobPrefix + assigned.Job.ID + "/cancel"
	if resp, _ := post(t, srv, cancelPath, `{"reason":"stale"}`, viewerAuth()); resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer cancel status = %d, want 403", resp.StatusCode)
	}
	resp, payload = post(t, srv, cancelPath, `{"reason":"stale"}`, adminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin cancel status = %d, want 200; body: %s", resp.StatusCode, payload)
	}
	var cancelled v1.JobCancelResponse
	if err := json.Unmarshal(payload, &cancelled); err != nil {
		t.Fatal(err)
	}
	if cancelled.JobID != assigned.Job.ID || cancelled.State != string(store.JobCancelled) || cancelled.ClosedAt.IsZero() {
		t.Errorf("cancel response = %+v, want the cancelled job", cancelled)
	}
	_, payload = syncAs(t, srv, device, syncBodyFor(device.ID))
	var dispatched v1.SyncResponse
	if err := json.Unmarshal(payload, &dispatched); err != nil {
		t.Fatal(err)
	}
	if len(dispatched.Jobs) != 0 {
		t.Errorf("a cancelled job was dispatched: %+v", dispatched.Jobs)
	}
	if resp, _ := post(t, srv, cancelPath, `{}`, adminAuth()); resp.StatusCode != http.StatusConflict {
		t.Errorf("second cancel status = %d, want 409", resp.StatusCode)
	}
	if resp, _ := post(t, srv, v1.PathJobPrefix+"job-404/cancel", `{}`, adminAuth()); resp.StatusCode != http.StatusNotFound {
		t.Errorf("cancel of an unknown job status = %d, want 404", resp.StatusCode)
	}

	resp, payload = post(t, srv, v1.PathJobs, assign, adminAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("second assignment status = %d; body: %s", resp.StatusCode, payload)
	}
	var second v1.JobAssignResponse
	if err := json.Unmarshal(payload, &second); err != nil {
		t.Fatal(err)
	}
	if n, err := data.ExpireJobs(time.Now().UTC().Add(2 * time.Hour)); err != nil || n != 1 {
		t.Fatalf("ExpireJobs = %d, %v; want 1, nil", n, err)
	}
	_, payload = syncAs(t, srv, device, syncBodyFor(device.ID))
	if err := json.Unmarshal(payload, &dispatched); err != nil {
		t.Fatal(err)
	}
	if len(dispatched.Jobs) != 0 {
		t.Errorf("an expired job was dispatched: %+v", dispatched.Jobs)
	}
	found := false
	for _, d := range data.Devices() {
		if d.UUID != device.ID {
			continue
		}
		for _, j := range d.Jobs {
			if j.ID == second.Job.ID && j.State == store.JobExpired {
				found = true
			}
		}
	}
	if !found {
		t.Error("the swept job is not shown as expired")
	}
}

func TestJobAssignmentRejectsUnsupportedKindAndUnknownDevice(t *testing.T) {
	srv, _, _, _ := newEnrolledServer(t)
	headers := adminAuth()

	resp, payload := post(t, srv, v1.PathJobs, `{"device_id":"some-device","kind":"install"}`, headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unsupported kind status = %d, want 400; body: %s", resp.StatusCode, payload)
	}

	resp, payload = post(t, srv, v1.PathJobs, `{"device_id":"some-device"}`, headers)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown device status = %d, want 404; body: %s", resp.StatusCode, payload)
	}
}
