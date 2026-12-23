package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// databaseMigrations is the ordered list of PostgreSQL schema changes. Apply
// appends entries; never edit or remove one that has shipped, because a
// database that already recorded that version would not run the edited SQL.
// Each entry moves a database from version-1 to version.
type databaseMigration struct {
	version int
	name    string
	sql     string
}

var databaseMigrations = []databaseMigration{
	{
		version: 1,
		name:    "initial shared store schema",
		sql: `
CREATE TABLE devices (
  uuid text PRIMARY KEY,
  channel text NOT NULL DEFAULT '',
  channel_name text NOT NULL DEFAULT 'stable',
  group_name text NOT NULL DEFAULT '',
  agent_version text NOT NULL DEFAULT '',
  agent_platform text NOT NULL DEFAULT '',
  agent_arch text NOT NULL DEFAULT '',
  protocol_version integer NOT NULL DEFAULT 0,
  last_seen timestamptz,
  data jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_channel_name_idx ON devices (channel_name);
CREATE INDEX devices_group_name_idx ON devices (group_name);

CREATE TABLE enrollment_tokens (
  token_hash text PRIMARY KEY,
  device_id text NOT NULL,
  used_at timestamptz NOT NULL
);

CREATE TABLE policy (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  revision bigint NOT NULL,
  schema_version integer NOT NULL,
  document bytea NOT NULL,
  signature text NOT NULL,
  published_at timestamptz NOT NULL
);

CREATE TABLE jobs (
  id text PRIMARY KEY,
  device_id text NOT NULL,
  state text NOT NULL,
  created_at timestamptz NOT NULL,
  data jsonb NOT NULL
);
CREATE INDEX jobs_device_state_idx ON jobs (device_id, state);

CREATE TABLE releases (
  channel text PRIMARY KEY,
  data jsonb NOT NULL
);

CREATE TABLE rollouts (
  id text PRIMARY KEY,
  channel text NOT NULL,
  state text NOT NULL,
  created_at timestamptz NOT NULL,
  data jsonb NOT NULL
);
CREATE INDEX rollouts_channel_state_idx ON rollouts (channel, state);
`,
	},
	{
		version: 2,
		name:    "append-only audit trail",
		sql: `
CREATE TABLE audit_records (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  time timestamptz NOT NULL,
  actor text NOT NULL DEFAULT '',
  role text NOT NULL DEFAULT '',
  action text NOT NULL,
  target text NOT NULL DEFAULT '',
  outcome text NOT NULL,
  detail text NOT NULL DEFAULT '',
  remote text NOT NULL DEFAULT '',
  request_id text NOT NULL DEFAULT '',
  data jsonb NOT NULL
);
CREATE INDEX audit_records_time_idx ON audit_records (time DESC, id DESC);
CREATE OR REPLACE FUNCTION audit_records_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_records is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER audit_records_append_only BEFORE UPDATE OR DELETE ON audit_records
FOR EACH ROW EXECUTE FUNCTION audit_records_append_only();
`,
	},
	{
		version: 3,
		name:    "shared vulnerability intelligence",
		sql: `
CREATE TABLE vuln_intel (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  schema_version integer NOT NULL,
  updated_at timestamptz NOT NULL,
  data jsonb NOT NULL
);
`,
	},
	{
		version: 4,
		name:    "per-group policy revisions",
		sql: `
CREATE TABLE group_policies (
  group_name text PRIMARY KEY,
  revision bigint NOT NULL,
  schema_version integer NOT NULL,
  document bytea NOT NULL,
  signature text NOT NULL,
  published_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX group_policies_revision_idx ON group_policies (revision);
`,
	},
}

// databaseSchemaVersion is the newest migration this build knows.
func databaseSchemaVersion() int {
	if len(databaseMigrations) == 0 {
		return 0
	}
	return databaseMigrations[len(databaseMigrations)-1].version
}

// migrationLockID serializes schema migrations across server instances that
// start at the same time. It is an arbitrary constant shared by every build.
const migrationLockID int64 = 0x435343414E // "CSCAN"

// migrate brings the database to the newest schema version. It runs under an
// advisory transaction lock, so two servers starting together cannot apply the
// same migration twice, and each migration commits with its ledger row so a
// crash leaves either the old version or the new one. A database newer than
// this build is refused rather than half-understood, the same rule the JSON
// document's schema_version follows.
func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting migration transaction: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockID); err != nil {
		return fmt.Errorf("taking the migration lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version integer PRIMARY KEY,
  name text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
)`); err != nil {
		return fmt.Errorf("creating the migration ledger: %w", err)
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("reading the database schema version: %w", err)
	}
	latest := databaseSchemaVersion()
	if current > latest {
		return fmt.Errorf("database schema version %d is newer than this build supports (%d); upgrade the server binary or restore a backup", current, latest)
	}
	for _, m := range databaseMigrations {
		if m.version <= current {
			continue
		}
		if m.version != current+1 {
			return fmt.Errorf("migration %d follows version %d without an entry for every step in between", m.version, current)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("applying database migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.version, m.name); err != nil {
			return fmt.Errorf("recording database migration %d: %w", m.version, err)
		}
		current = m.version
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing database migrations: %w", err)
	}
	return nil
}

// errNoRows converts sql.ErrNoRows to a not-found result without hiding other
// database errors.
func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
