package audit

// The PostgreSQL audit trail.
//
// With -database-url the fleet state lives in PostgreSQL and several server
// processes share it, so the audit trail moves there too: a trial shared by
// several servers cannot be a file on one host. Every Append is one INSERT in
// its own transaction (the statement commits before Append returns), and a
// trigger refuses UPDATE and DELETE on the table, so the trail is append-only
// at the database as well as in this package. Reads are ordered by time and id,
// newest first, with the same filters and limits as the file trail.
//
// The table is also created by the store's second schema migration, so
// `cscanner-server migrate` prepares it; OpenPostgres applies the same
// idempotent statements under the store's migration lock so the trail package
// works on its own too. The trigger is created only when it is missing, so a
// restart never drops and recreates it.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver for database/sql
)

// postgresAuditLockID is the store's migration lock (store.migrations), so the
// trail schema and the fleet schema cannot be created at the same moment by two
// servers starting together.
const postgresAuditLockID int64 = 0x435343414E

const postgresAuditSchema = `
CREATE TABLE IF NOT EXISTS audit_records (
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
CREATE INDEX IF NOT EXISTS audit_records_time_idx ON audit_records (time DESC, id DESC);
CREATE OR REPLACE FUNCTION audit_records_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_records is append-only';
END;
$$ LANGUAGE plpgsql;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'audit_records_append_only'
      AND tgrelid = 'audit_records'::regclass
      AND NOT tgisinternal
  ) THEN
    CREATE TRIGGER audit_records_append_only BEFORE UPDATE OR DELETE ON audit_records
    FOR EACH ROW EXECUTE FUNCTION audit_records_append_only();
  END IF;
END
$$;
`

// Postgres is the shared PostgreSQL audit trail.
type Postgres struct {
	db *sql.DB
}

var _ Trail = (*Postgres)(nil)

// OpenPostgres opens the audit trail in PostgreSQL and ensures its schema.
func OpenPostgres(databaseURL string) (*Postgres, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("a PostgreSQL connection string is required")
	}
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("preparing PostgreSQL audit connection: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to PostgreSQL for the audit trail: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("starting the audit schema transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, postgresAuditLockID); err != nil {
		db.Close()
		return nil, fmt.Errorf("taking the audit schema lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, postgresAuditSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("preparing the audit schema: %w", err)
	}
	if err := tx.Commit(); err != nil {
		db.Close()
		return nil, fmt.Errorf("committing the audit schema: %w", err)
	}
	return &Postgres{db: db}, nil
}

// Path names the trail in status and log lines.
func (p *Postgres) Path() string { return "postgresql (audit_records)" }

// Append inserts one record. The INSERT commits before it returns, so a record
// that could not be stored is an error the caller must not ignore.
func (p *Postgres) Append(ev Event) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	ev.Time = ev.Time.UTC()
	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encoding the audit record: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = p.db.ExecContext(ctx, `
INSERT INTO audit_records (time, actor, role, action, target, outcome, detail, remote, request_id, data)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`,
		ev.Time, ev.Actor, ev.Role, ev.Action, ev.Target, ev.Outcome, ev.Detail, ev.Remote, ev.RequestID, string(line))
	if err != nil {
		return fmt.Errorf("writing the audit record: %w", err)
	}
	return nil
}

// Read returns the newest records that match q, newest first, with the same
// filters and limit as the file trail. A database trail has no torn lines, so
// Damaged is always zero; Truncated is false because the limit bounds the query
// rather than an interrupted scan.
func (p *Postgres) Read(q Query) (Result, error) {
	var since any
	if !q.Since.IsZero() {
		since = q.Since.UTC()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := p.db.QueryContext(ctx, `
SELECT data::text FROM audit_records
WHERE ($1::timestamptz IS NULL OR time >= $1)
  AND ($2 = '' OR lower(actor) = lower($2))
  AND ($3 = '' OR lower(action) = lower($3))
  AND ($4 = '' OR lower(outcome) = lower($4))
ORDER BY time DESC, id DESC
LIMIT $5`, since, q.Actor, q.Action, q.Outcome, q.limit())
	if err != nil {
		return Result{}, fmt.Errorf("reading the audit trail: %w", err)
	}
	defer rows.Close()
	out := Result{Events: make([]Event, 0, q.limit())}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return Result{}, fmt.Errorf("reading the audit trail: %w", err)
		}
		var ev Event
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			return Result{}, fmt.Errorf("decoding the audit record: %w", err)
		}
		out.Events = append(out.Events, ev)
	}
	if err := rows.Err(); err != nil {
		return Result{}, fmt.Errorf("reading the audit trail: %w", err)
	}
	return out, nil
}

// Span reports the oldest record the trail holds, or false when it is empty.
func (p *Postgres) Span() (time.Time, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var at time.Time
	err := p.db.QueryRowContext(ctx, `SELECT time FROM audit_records ORDER BY time ASC, id ASC LIMIT 1`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return time.Time{}, false
	}
	return at.UTC(), !at.IsZero()
}

// Close releases the database connection pool.
func (p *Postgres) Close() error { return p.db.Close() }
