package vulnintel

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"
)

// openTestPostgresVulnIntel opens the intelligence store in its own schema, so
// the test can run in parallel and cannot see another test's rows. It skips
// without CSCANNER_TEST_DATABASE_URL, like the store contract tests.
func openTestPostgresVulnIntel(t *testing.T) (*Store, string) {
	t.Helper()
	base := os.Getenv("CSCANNER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("set CSCANNER_TEST_DATABASE_URL to run the PostgreSQL intelligence tests")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("opening admin connection: %v", err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Fatalf("connecting to the test database: %v", err)
	}
	schema := fmt.Sprintf("cscanner_vulnintel_test_%d", time.Now().UnixNano())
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
	store, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store, dsn
}

// A PostgreSQL intelligence store persists configured feeds and merged
// advisories across a reopen, and a second store sees the same data.
func TestPostgresVulnIntelPersistsFeedsAndAdvisories(t *testing.T) {
	store, dsn := openTestPostgresVulnIntel(t)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	feed := FeedConfig{Name: "ubuntu", Kind: KindVendor, URL: "https://example.invalid/advisories.json"}
	if err := store.Configure([]FeedConfig{feed}, now); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	status := FeedStatus{
		Name: "ubuntu", Kind: KindVendor, URL: feed.URL,
		LastAttempt: now, LastSuccess: now, Items: 1,
	}
	if err := store.ApplyFeed(status, func(db *database) {
		_, _ = db.MergeAdvisories([]Advisory{{
			ID: "USN-1", Vendor: "ubuntu", Package: "openssl",
			FixedVersion: "3.0.2-0ubuntu1.10", CVEs: []string{"CVE-2024-0001"},
		}})
	}); err != nil {
		t.Fatalf("ApplyFeed: %v", err)
	}

	snap := store.Snapshot()
	if len(snap.Advisories) != 1 || snap.Advisories["ubuntu:USN-1"].FixedVersion != "3.0.2-0ubuntu1.10" {
		t.Fatalf("snapshot advisories = %+v, want ubuntu:USN-1", snap.Advisories)
	}
	if _, ok := snap.Feeds["ubuntu"]; !ok {
		t.Fatalf("snapshot feeds = %+v, want ubuntu", snap.Feeds)
	}
	if got := store.Path(); got != "postgresql (vuln_intel)" {
		t.Errorf("Path = %q, want the PostgreSQL table name", got)
	}

	second, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("reopening store: %v", err)
	}
	defer second.Close()
	again := second.Snapshot()
	if len(again.Advisories) != 1 || again.Advisories["ubuntu:USN-1"].Package != "openssl" {
		t.Errorf("reopened store advisories = %+v, want ubuntu:USN-1", again.Advisories)
	}
	if _, ok := again.Feeds["ubuntu"]; !ok {
		t.Errorf("reopened store feeds = %+v, want ubuntu", again.Feeds)
	}
	if health := second.Health(now.Add(time.Minute), 24*time.Hour); !health.Available {
		t.Errorf("health after reopen = %+v, want available", health)
	}

	// A failed read must report the error and mark cached data stale instead of
	// silently serving the cached copy as current.
	if err := second.Close(); err != nil {
		t.Fatalf("closing reopen store: %v", err)
	}
	failed := second.Snapshot()
	if failed.ReadError == "" {
		t.Errorf("Snapshot after close has no ReadError: %+v", failed)
	}
	stale := second.Health(now.Add(time.Minute), 24*time.Hour)
	if stale.Available || stale.Status != HealthStale || len(stale.Reasons) == 0 {
		t.Errorf("Health after close = %+v, want unavailable stale with a reason", stale)
	}
}
