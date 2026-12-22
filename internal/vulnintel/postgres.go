package vulnintel

// The PostgreSQL vulnerability intelligence store.
//
// With -database-url the fleet state lives in PostgreSQL, so the intelligence
// database moves there too: it is one row (`vuln_intel`, singleton) whose
// `data` column holds the same JSON document the file store writes. Mutations
// run in one transaction under an advisory lock: reload the row, merge into it,
// write it back, commit, so two servers refreshing feeds cannot lose each
// other's records. Read-only calls reload the row so every server sees the
// latest committed intelligence. The table is also created by store migration
// 3; OpenPostgres applies the same idempotent statements under the store's
// migration lock so the package works alone too.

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

// vulnIntelLockID is the store's migration lock (store.migrations), so the
// intelligence table and the fleet schema cannot be created at the same moment
// by two servers starting together.
const vulnIntelLockID int64 = 0x435343414E

const postgresVulnIntelSchema = `
CREATE TABLE IF NOT EXISTS vuln_intel (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  schema_version integer NOT NULL,
  updated_at timestamptz NOT NULL,
  data jsonb NOT NULL
);
`

// OpenPostgres opens the intelligence database in PostgreSQL and ensures its
// schema. Existing rows are loaded before it returns.
func OpenPostgres(databaseURL string) (*Store, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("a PostgreSQL connection string is required")
	}
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("preparing PostgreSQL intelligence connection: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to PostgreSQL for vulnerability intelligence: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("starting the intelligence schema transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, vulnIntelLockID); err != nil {
		db.Close()
		return nil, fmt.Errorf("taking the intelligence schema lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, postgresVulnIntelSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("preparing the intelligence schema: %w", err)
	}
	if err := tx.Commit(); err != nil {
		db.Close()
		return nil, fmt.Errorf("committing the intelligence schema: %w", err)
	}
	s := &Store{now: time.Now, db: newDatabase(), pg: db}
	if err := s.loadPostgresLocked(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the PostgreSQL connection pool; it is a no-op for the file and
// in-memory stores.
func (s *Store) Close() error {
	if s.pg != nil {
		return s.pg.Close()
	}
	return nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// loadVulnDatabase reads the singleton row from q. No row means a new empty
// database.
func loadVulnDatabase(ctx context.Context, q rowQuerier) (database, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT data::text FROM vuln_intel WHERE singleton`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return newDatabase(), nil
	}
	if err != nil {
		return database{}, fmt.Errorf("reading vulnerability intelligence: %w", err)
	}
	var loaded database
	if err := json.Unmarshal([]byte(raw), &loaded); err != nil {
		return database{}, fmt.Errorf("decoding vulnerability intelligence: %w", err)
	}
	if loaded.SchemaVersion == 0 {
		loaded.SchemaVersion = SchemaVersion
	}
	if loaded.SchemaVersion != SchemaVersion {
		return database{}, fmt.Errorf("vulnerability intelligence in PostgreSQL has schema version %d, this build supports %d", loaded.SchemaVersion, SchemaVersion)
	}
	loaded.ensure()
	return loaded, nil
}

// loadPostgresLocked refreshes the in-memory copy from PostgreSQL. The caller
// holds s.mu.
func (s *Store) loadPostgresLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	loaded, err := loadVulnDatabase(ctx, s.pg)
	if err != nil {
		return err
	}
	s.db = loaded
	return nil
}

// withPostgresMutation runs mutate against the latest committed row under an
// advisory lock and writes the result back in one transaction. The caller holds
// s.mu.
func (s *Store) withPostgresMutation(mutate func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := s.pg.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting vulnerability intelligence transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, vulnIntelLockID); err != nil {
		return fmt.Errorf("locking vulnerability intelligence: %w", err)
	}
	loaded, err := loadVulnDatabase(ctx, tx)
	if err != nil {
		return err
	}
	s.db = loaded
	if err := mutate(); err != nil {
		return err
	}
	raw, err := json.Marshal(s.db)
	if err != nil {
		return fmt.Errorf("encoding vulnerability intelligence: %w", err)
	}
	updated := s.db.UpdatedAt.UTC()
	if updated.IsZero() {
		updated = s.now().UTC()
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO vuln_intel (singleton, schema_version, updated_at, data)
VALUES (true, $1, $2, $3::jsonb)
ON CONFLICT (singleton) DO UPDATE SET
  schema_version = EXCLUDED.schema_version,
  updated_at = EXCLUDED.updated_at,
  data = EXCLUDED.data`,
		s.db.SchemaVersion, updated, string(raw)); err != nil {
		return fmt.Errorf("writing vulnerability intelligence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing vulnerability intelligence: %w", err)
	}
	return nil
}
