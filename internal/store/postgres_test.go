package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// PostgreSQL tests run only when CSCANNER_TEST_DATABASE_URL names a database
// the test may create schemas in. Each test works in its own schema, so the
// tests can run in parallel and cannot see each other's rows. The CI workflow's
// `postgres` job sets this variable against a disposable service container.
func openTestPostgres(t *testing.T) *Postgres {
	t.Helper()
	base := os.Getenv("CSCANNER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("set CSCANNER_TEST_DATABASE_URL to run the PostgreSQL store tests")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("opening admin connection: %v", err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Fatalf("connecting to the test database: %v", err)
	}
	schema := fmt.Sprintf("cscanner_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		admin.Close()
		t.Fatalf("creating test schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		admin.Close()
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parsing CSCANNER_TEST_DATABASE_URL as a URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	pg, err := OpenPostgres(u.String())
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

func testEnrollment(deviceID, token string, at time.Time) Enrollment {
	return Enrollment{
		DeviceID:  deviceID,
		TokenHash: token,
		Agent: v1.AgentInfo{
			UUID: deviceID, Version: "0.2.0-alpha.1", Platform: "linux", Arch: "amd64", Channel: "stable",
		},
		Identity: Identity{
			Fingerprint: "fp-" + deviceID,
			Serial:      "serial-" + deviceID,
			PublicKey:   "pub-" + deviceID,
			IssuedAt:    at,
			ExpiresAt:   at.Add(365 * 24 * time.Hour),
		},
	}
}

// A PostgreSQL store keeps the same state across connections: enrollment,
// sync, jobs, policy, releases, rollouts, vulnerability findings and
// revocation all survive a reopen, and a token stays single-use.
func TestPostgresStorePersistsAcrossReopen(t *testing.T) {
	base := os.Getenv("CSCANNER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("set CSCANNER_TEST_DATABASE_URL to run the PostgreSQL store tests")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("opening admin connection: %v", err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Fatalf("connecting to the test database: %v", err)
	}
	schema := fmt.Sprintf("cscanner_reopen_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		admin.Close()
		t.Fatalf("creating test schema: %v", err)
	}
	defer func() {
		_, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		admin.Close()
	}()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parsing CSCANNER_TEST_DATABASE_URL as a URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	dsn := u.String()

	s, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	if s.Dir() != "" {
		t.Errorf("Dir() = %q, want empty for a PostgreSQL store", s.Dir())
	}
	if err := s.Writable(); err != nil {
		t.Errorf("Writable: %v", err)
	}
	if got, err := s.SchemaVersionIn(); err != nil || got != databaseSchemaVersion() {
		t.Errorf("SchemaVersionIn = %d, %v; want %d", got, err, databaseSchemaVersion())
	}

	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab"
	if err := s.EnrollDevice(testEnrollment(uuid, "token-hash-1", now), now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	if err := s.EnrollDevice(testEnrollment("other-device", "token-hash-1", now), now); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("reused enrollment token error = %v, want ErrTokenUsed", err)
	}
	ident, ok := s.Identity(uuid)
	if !ok || ident.Epoch != 1 || ident.Serial != "serial-"+uuid {
		t.Fatalf("Identity = %+v, ok %v", ident, ok)
	}

	req := testRequest()
	req.Agent.UUID = uuid
	req.Agent.Version = "0.2.0-alpha.1"
	accepted, rejected, err := s.Apply(req, now.Add(time.Minute), nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(accepted) != 4 || len(rejected) != 0 {
		t.Fatalf("Apply accepted=%v rejected=%v, want 4 accepted", accepted, rejected)
	}
	if _, _, err := s.Apply(req, now.Add(2*time.Minute), nil); err != nil {
		t.Fatalf("replayed Apply: %v", err)
	}
	if got := s.Devices(); len(got) != 1 || got[0].Syncs != 2 || got[0].OpenFindings != 1 {
		t.Fatalf("Devices after replay = %+v", got)
	}
	d := s.Devices()[0]
	if d.Platform != "windows" || d.AgentVersion != "0.2.0-alpha.1" || d.Patch == nil || d.Patch.Missing != 1 {
		t.Errorf("device summary = %+v", d)
	}
	if totals := s.Totals(); totals.Devices != 1 || totals.OpenFindings != 1 || totals.MissingPatches != 1 {
		t.Errorf("Totals = %+v", totals)
	}

	if _, err := s.CreateJob(Job{ID: "job-1", DeviceID: uuid, Kind: "collect", CreatedAt: now}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	if _, err := s.CreateJob(Job{ID: "job-2", DeviceID: "missing", Kind: "collect"}); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("CreateJob for unknown device error = %v, want ErrUnknownDevice", err)
	}
	if due := s.DueJobs(uuid, now); len(due) != 1 || due[0].ID != "job-1" {
		t.Fatalf("DueJobs = %+v, want job-1", due)
	}
	resultReq := &v1.SyncRequest{
		Protocol: v1.Version,
		Agent:    req.Agent,
		SentAt:   now,
		Queue:    v1.QueueState{Pressure: v1.PressureNormal},
		JobResults: []v1.JobResult{{
			ItemID: "jr-1", JobID: "job-1", State: v1.JobSucceeded, StartedAt: now, FinishedAt: now.Add(time.Second),
		}},
	}
	if accepted, rejected, err := s.Apply(resultReq, now.Add(3*time.Minute), nil); err != nil || len(accepted) != 1 || len(rejected) != 0 {
		t.Fatalf("Apply job result accepted=%v rejected=%v err=%v", accepted, rejected, err)
	}
	if due := s.DueJobs(uuid, now.Add(3*time.Minute)); len(due) != 0 {
		t.Errorf("DueJobs after result = %+v, want none", due)
	}
	if jobs := s.Devices()[0].Jobs; len(jobs) != 1 || jobs[0].State != JobSucceeded || jobs[0].ResultText != "" {
		t.Errorf("job view = %+v, want succeeded", jobs)
	}

	policyDoc := `{"schema_version":1,"revision":3,"sync_interval_seconds":600}`
	if err := s.PublishPolicy(PolicyDoc{Revision: 3, SchemaVersion: 1, Document: []byte(policyDoc), Signature: "sig-3"}, now); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	if err := s.PublishPolicy(PolicyDoc{Revision: 3, SchemaVersion: 1, Document: []byte(policyDoc), Signature: "sig-3"}, now); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("same policy revision error = %v, want ErrPolicyRollback", err)
	}
	if p, ok := s.Policy(); !ok || p.Revision != 3 || string(p.Document) != policyDoc || p.Signature != "sig-3" {
		t.Errorf("Policy = %+v, ok %v", p, ok)
	}

	if _, err := s.DecideRelease(Release{Channel: "stable", Version: "0.3.0", SHA256: testReleaseSHA, State: ReleaseApproved, DecidedBy: "alice"}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}
	if rel, ok := s.ApprovedRelease("stable", uuid, now); !ok || rel.Version != "0.3.0" || rel.SHA256 != testReleaseSHA {
		t.Fatalf("ApprovedRelease = %+v, ok %v", rel, ok)
	}
	if _, ok := s.ApprovedRelease("beta", uuid, now); ok {
		t.Error("a channel with no decision offered a release")
	}
	if _, err := s.SetDeviceGroup(uuid, "canary"); err != nil {
		t.Fatalf("SetDeviceGroup: %v", err)
	}
	roll, err := s.CreateRollout(Rollout{ID: "roll-1", Channel: "stable", Waves: []Wave{{Percent: 100}}}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	if roll.Version != "0.3.0" || roll.SHA256 != testReleaseSHA {
		t.Errorf("rollout = %+v, want the channel's approved release", roll)
	}
	if _, ok := s.ApprovedRelease("stable", uuid, now); !ok {
		t.Error("a device in the started wave was not offered the release")
	}
	if _, err := s.SetRolloutState("roll-1", RolloutHalted); err != nil {
		t.Fatalf("halting rollout: %v", err)
	}
	if _, ok := s.ApprovedRelease("stable", uuid, now); ok {
		t.Error("a halted rollout still offered the release")
	}
	if status := s.Progress(roll, now); len(status.Waves) != 1 || status.Waves[0].Devices != 1 {
		t.Errorf("Progress = %+v, want one wave with one device", status)
	}
	if got := s.Rollouts(); len(got) != 1 || got[0].State != RolloutHalted {
		t.Errorf("Rollouts = %+v", got)
	}

	if err := s.ApplyVulnAssessment(uuid, vulnInput(true, now, "CVE-2026-0001", "CVE-2026-0002"), now); err != nil {
		t.Fatalf("ApplyVulnAssessment: %v", err)
	}
	if f, err := s.TriageVulnFinding(uuid, "CVE-2026-0001", "exception", "alice", "accepted risk", now.Add(time.Minute)); err != nil || f.State != v1.FindingException {
		t.Fatalf("TriageVulnFinding = %+v, %v", f, err)
	}
	if _, err := s.TriageVulnFinding(uuid, "CVE-9999-0001", "reopen", "alice", "", now); !errors.Is(err, ErrUnknownFinding) {
		t.Errorf("triage unknown finding error = %v, want ErrUnknownFinding", err)
	}
	revokedAt, err := s.Revoke(uuid, "lost", now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	again, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("reopen OpenPostgres: %v", err)
	}
	defer again.Close()
	if got, err := again.SchemaVersionIn(); err != nil || got != databaseSchemaVersion() {
		t.Errorf("schema version after reopen = %d, %v; want %d", got, err, databaseSchemaVersion())
	}
	devices := again.Devices()
	if len(devices) != 1 {
		t.Fatalf("devices after reopen = %d, want 1", len(devices))
	}
	d = devices[0]
	if d.Syncs != 3 || d.AgentVersion != "0.2.0-alpha.1" {
		t.Errorf("device after reopen = %+v", d)
	}
	if d.Identity == nil || !d.Identity.Revoked || !d.Identity.RevokedAt.Equal(revokedAt) {
		t.Errorf("identity after reopen = %+v, want revoked at %v", d.Identity, revokedAt)
	}
	if f := findVuln(d, "CVE-2026-0001"); f.State != v1.FindingException || f.AcknowledgedBy != "alice" {
		t.Errorf("vuln finding after reopen = %+v", f)
	}
	if p, ok := again.Policy(); !ok || p.Revision != 3 || string(p.Document) != policyDoc {
		t.Errorf("policy after reopen = %+v, ok %v", p, ok)
	}
	if rel := again.Releases(); len(rel) != 1 || rel[0].Version != "0.3.0" {
		t.Errorf("releases after reopen = %+v", rel)
	}
	if jobs := again.Devices()[0].Jobs; len(jobs) != 1 || jobs[0].State != JobSucceeded {
		t.Errorf("jobs after reopen = %+v", jobs)
	}
	if due := again.DueJobs(uuid, now.Add(4*time.Minute)); len(due) != 0 {
		t.Errorf("due jobs after reopen = %+v", due)
	}
}

// Two servers racing to spend one enrollment token: exactly one device wins.
func TestPostgresEnrollmentTokenIsSingleUseUnderConcurrency(t *testing.T) {
	s := openTestPostgres(t)
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	const workers = 6
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = s.EnrollDevice(testEnrollment(fmt.Sprintf("device-%d", i), "shared-token", now), now)
		}(i)
	}
	wg.Wait()
	okCount := 0
	for _, err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrTokenUsed):
		default:
			t.Errorf("unexpected enroll error: %v", err)
		}
	}
	if okCount != 1 {
		t.Errorf("%d enrollments succeeded with one token, want 1", okCount)
	}
}

// Per-group policy revisions persist, override the fleet policy only for their
// group, and share the revision space with it.
func TestPostgresGroupPolicies(t *testing.T) {
	s := openTestPostgres(t)
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	fleet := `{"schema_version":1,"revision":3}`
	group := `{"schema_version":1,"revision":4}`
	if err := s.PublishPolicy(PolicyDoc{Revision: 3, SchemaVersion: 1, Document: []byte(fleet), Signature: "sig-3"}, now); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	if err := s.PublishGroupPolicy(PolicyDoc{Revision: 4, SchemaVersion: 1, Document: []byte(group), Signature: "sig-ring"}, "ring-a", now); err != nil {
		t.Fatalf("PublishGroupPolicy: %v", err)
	}
	if err := s.PublishGroupPolicy(PolicyDoc{Revision: 4, SchemaVersion: 1, Document: []byte(group), Signature: "sig-dup"}, "ring-b", now); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("group revision 4 over 4 = %v, want ErrPolicyRollback", err)
	}
	if err := s.PublishPolicy(PolicyDoc{Revision: 4, SchemaVersion: 1, Document: []byte(fleet), Signature: "sig-4"}, now); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("fleet revision 4 over group 4 = %v, want ErrPolicyRollback", err)
	}
	if err := s.PublishGroupPolicy(PolicyDoc{Revision: 5, SchemaVersion: 1, Document: []byte(group), Signature: "sig-bad"}, "not a group", now); !errors.Is(err, ErrInvalidGroup) {
		t.Errorf("invalid group = %v, want ErrInvalidGroup", err)
	}
	if p, ok := s.PolicyFor("ring-a"); !ok || p.Revision != 4 || p.Signature != "sig-ring" || string(p.Document) != group {
		t.Errorf("PolicyFor(ring-a) = %+v, ok %v; want revision 4", p, ok)
	}
	if p, ok := s.PolicyFor("ring-b"); !ok || p.Revision != 3 || p.Signature != "sig-3" {
		t.Errorf("PolicyFor(ring-b) = %+v, ok %v; want fleet revision 3", p, ok)
	}
	if p, ok := s.PolicyFor(""); !ok || p.Revision != 3 {
		t.Errorf("PolicyFor(\"\") = %+v, ok %v; want fleet revision 3", p, ok)
	}
	if p, ok := s.PolicyByRevision(4); !ok || p.Signature != "sig-ring" {
		t.Errorf("PolicyByRevision(4) = %+v, ok %v; want the group revision", p, ok)
	}
	if p, ok := s.PolicyByRevision(3); !ok || p.Signature != "sig-3" {
		t.Errorf("PolicyByRevision(3) = %+v, ok %v; want the fleet revision", p, ok)
	}
	if _, ok := s.PolicyByRevision(2); ok {
		t.Error("PolicyByRevision(2) returned an unpublished revision")
	}
}

// A database written by a newer build is refused instead of half-understood,
// the same rule the JSON document's schema_version follows.
func TestPostgresRefusesANewerSchema(t *testing.T) {
	base := os.Getenv("CSCANNER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("set CSCANNER_TEST_DATABASE_URL to run the PostgreSQL store tests")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("opening admin connection: %v", err)
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		t.Fatalf("connecting to the test database: %v", err)
	}
	schema := fmt.Sprintf("cscanner_newer_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatalf("creating test schema: %v", err)
	}
	defer func() { _, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`) }()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parsing CSCANNER_TEST_DATABASE_URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	s, err := OpenPostgres(u.String())
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO schema_migrations (version, name) VALUES ($1, 'future')`, databaseSchemaVersion()+1); err != nil {
		s.Close()
		t.Fatalf("recording a future migration: %v", err)
	}
	s.Close()
	if _, err := OpenPostgres(u.String()); err == nil || !strings.Contains(err.Error(), "newer than this build supports") {
		t.Errorf("opening a newer schema error = %v, want a refusal naming the newer schema", err)
	}
}

// The migration list is the schema's history: every step must be present once,
// in order, so a database can move from any recorded version to the newest.
func TestDatabaseMigrationsAreOrderedAndComplete(t *testing.T) {
	if len(databaseMigrations) == 0 {
		t.Fatal("no database migrations are defined")
	}
	for i, m := range databaseMigrations {
		if m.version != i+1 {
			t.Errorf("migration %d has version %d, want %d", i, m.version, i+1)
		}
		if strings.TrimSpace(m.name) == "" {
			t.Errorf("migration %d has no name", m.version)
		}
		if strings.TrimSpace(m.sql) == "" {
			t.Errorf("migration %d has no SQL", m.version)
		}
	}
	if got := databaseSchemaVersion(); got != len(databaseMigrations) {
		t.Errorf("databaseSchemaVersion = %d, want %d", got, len(databaseMigrations))
	}
}
