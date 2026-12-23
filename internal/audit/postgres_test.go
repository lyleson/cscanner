package audit

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"
)

// openTestPostgresAudit opens the PostgreSQL audit trail in its own schema, so
// the test can run in parallel and cannot see another test's rows. It skips
// without CSCANNER_TEST_DATABASE_URL, like the store contract tests. It returns
// the trail and the schema-qualified DSN so the test can reopen the same schema.
func openTestPostgresAudit(t *testing.T) (*Postgres, string) {
	t.Helper()
	base := os.Getenv("CSCANNER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("set CSCANNER_TEST_DATABASE_URL to run the PostgreSQL audit tests")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("opening admin connection: %v", err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Fatalf("connecting to the test database: %v", err)
	}
	schema := fmt.Sprintf("cscanner_audit_test_%d", time.Now().UnixNano())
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
	dsn := u.String()
	pg, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg, dsn
}

// A PostgreSQL trail survives a reopen, keeps newest-first order, applies the
// same filters as the file trail, and refuses UPDATE and DELETE at the table.
func TestPostgresAuditTrailAppendsReadsAndIsAppendOnly(t *testing.T) {
	trail, dsn := openTestPostgresAudit(t)
	base := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	events := []Event{
		{Time: base, Actor: "alice", Role: "admin", Action: ActionReleaseApprove, Target: "stable", Outcome: OutcomeAllowed, Remote: "203.0.113.5"},
		{Time: base.Add(time.Minute), Actor: "vic", Role: "viewer", Action: ActionDeviceRevoke, Target: "d-1", Outcome: OutcomeRefused},
		{Time: base.Add(2 * time.Minute), Actor: "alice", Role: "admin", Action: ActionJobAssign, Target: "j-1", Outcome: OutcomeAllowed},
	}
	for _, ev := range events {
		if err := trail.Append(ev); err != nil {
			t.Fatalf("Append(%s): %v", ev.Action, err)
		}
	}

	all, err := trail.Read(Query{})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(all.Events) != len(events) {
		t.Fatalf("Read returned %d records, want %d: %+v", len(all.Events), len(events), all.Events)
	}
	if all.Events[0].Action != ActionJobAssign || all.Events[1].Action != ActionDeviceRevoke || all.Events[2].Action != ActionReleaseApprove {
		t.Errorf("Read order = %s, %s, %s; want newest first", all.Events[0].Action, all.Events[1].Action, all.Events[2].Action)
	}
	if all.Damaged != 0 || all.Truncated {
		t.Errorf("database read reported damaged=%d truncated=%v", all.Damaged, all.Truncated)
	}

	filtered, err := trail.Read(Query{Actor: "ALICE", Action: ActionJobAssign, Outcome: OutcomeAllowed})
	if err != nil {
		t.Fatalf("Read filtered: %v", err)
	}
	if len(filtered.Events) != 1 || filtered.Events[0].Target != "j-1" {
		t.Errorf("filtered read = %+v, want the job.assign record", filtered.Events)
	}
	limited, err := trail.Read(Query{Limit: 1})
	if err != nil {
		t.Fatalf("Read limit: %v", err)
	}
	if len(limited.Events) != 1 || limited.Events[0].Action != ActionJobAssign {
		t.Errorf("limited read = %+v, want only the newest record", limited.Events)
	}
	since, err := trail.Read(Query{Since: base.Add(time.Minute)})
	if err != nil {
		t.Fatalf("Read since: %v", err)
	}
	if len(since.Events) != 2 {
		t.Errorf("since read returned %d records, want 2", len(since.Events))
	}
	if oldest, ok := trail.Span(); !ok || !oldest.Equal(base) {
		t.Errorf("Span = %v, %v; want %v, true", oldest, ok, base)
	}

	// Reopening the trail in the same schema must see the same records and
	// must not drop and recreate the append-only trigger.
	var triggerOIDBefore int64
	if err := trail.db.QueryRow(`SELECT oid FROM pg_trigger WHERE tgname = 'audit_records_append_only'`).Scan(&triggerOIDBefore); err != nil {
		t.Fatalf("reading append-only trigger oid: %v", err)
	}
	second, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("reopening trail: %v", err)
	}
	defer second.Close()
	again, err := second.Read(Query{})
	if err != nil {
		t.Fatalf("Read after reopen: %v", err)
	}
	if len(again.Events) != len(events) {
		t.Errorf("trail after reopen has %d records, want %d", len(again.Events), len(events))
	}
	var triggerOIDAfter int64
	if err := second.db.QueryRow(`SELECT oid FROM pg_trigger WHERE tgname = 'audit_records_append_only'`).Scan(&triggerOIDAfter); err != nil {
		t.Fatalf("reading append-only trigger oid after reopen: %v", err)
	}
	if triggerOIDAfter != triggerOIDBefore {
		t.Errorf("append-only trigger oid changed from %d to %d across reopen; it was dropped and recreated", triggerOIDBefore, triggerOIDAfter)
	}

	if _, err := trail.db.Exec(`UPDATE audit_records SET actor = 'mallory'`); err == nil {
		t.Error("UPDATE on audit_records succeeded; the trail is not append-only in the database")
	}
	if _, err := trail.db.Exec(`DELETE FROM audit_records`); err == nil {
		t.Error("DELETE on audit_records succeeded; the trail is not append-only in the database")
	}
}
