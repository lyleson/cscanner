package store

// PostgreSQL-backed implementation of Backend.
//
// Devices, enrollment tokens, policy, jobs, releases and rollouts are rows in
// their own tables so several server processes can share one database and one
// transaction covers each decision. Agent-reported payloads (inventory, patch
// state, findings, logs, seen-item ledger) stay JSONB inside the device row:
// they are written and read as a unit with the device, never queried field by
// field. The Indexed columns (channel, group, agent version, last seen) are
// copied out of the JSONB on every write so fleet and rollout queries do not
// scan every device document.
//
// The JSON document store remains the default for a single-node deployment and
// its behaviour is unchanged. Both implementations call the same helpers for
// sync merging, device summaries, vulnerability lifecycle and rollout gating,
// so the two backends cannot apply different rules.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver for database/sql

	"cscanner/internal/protocol/v1"
)

// Postgres is a shared management store in PostgreSQL. It implements Backend.
type Postgres struct {
	db *sql.DB
	// now exists so callers can replace the clock in tests, as the JSON store
	// does for its file naming. Request timestamps are passed in explicitly.
	now func() time.Time
}

var _ Backend = (*Postgres)(nil)

// OpenPostgres opens a PostgreSQL store, verifies the connection and applies
// any pending schema migrations. The connection string is a standard
// PostgreSQL URL or DSN, for example
// postgres://cscanner@localhost:5432/cscanner?sslmode=require.
func OpenPostgres(databaseURL string) (*Postgres, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("a PostgreSQL connection string is required")
	}
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("preparing PostgreSQL connection: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return &Postgres{db: db, now: time.Now}, nil
}

// Close releases the database connection pool.
func (p *Postgres) Close() error { return p.db.Close() }

// SchemaVersion reports the database schema version this build uses.
func (p *Postgres) SchemaVersion() int { return databaseSchemaVersion() }

// SchemaVersionIn reports the newest migration recorded in the database.
func (p *Postgres) SchemaVersionIn() (int, error) {
	var current int
	err := p.db.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current)
	return current, err
}

// Dir is empty: this store keeps its state in PostgreSQL, not in a local data
// directory. Readiness uses Writable instead.
func (p *Postgres) Dir() string { return "" }

// StoreKind names the store for the readiness answer.
func (p *Postgres) StoreKind() string { return "PostgreSQL store" }

// Writable proves the database accepts a statement and is not read-only.
func (p *Postgres) Writable() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var one int
	if err := p.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		return err
	}
	var readOnly string
	if err := p.db.QueryRowContext(ctx, `SHOW transaction_read_only`).Scan(&readOnly); err != nil {
		return err
	}
	if strings.EqualFold(readOnly, "on") {
		return errors.New("the database refuses writes (transaction_read_only is on)")
	}
	return nil
}

func (p *Postgres) inTx(fn func(context.Context, *sql.Tx) error) error {
	ctx := context.Background()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// storeDevice writes one device row, keeping the indexed columns in step with
// the JSONB document that is the source of truth for its nested fields.
func storeDevice(ctx context.Context, tx *sql.Tx, d *Device) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("encoding device %s: %w", d.UUID, err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO devices (uuid, channel, channel_name, group_name, agent_version, agent_platform, agent_arch, protocol_version, last_seen, data, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11)
ON CONFLICT (uuid) DO UPDATE SET
  channel = EXCLUDED.channel,
  channel_name = EXCLUDED.channel_name,
  group_name = EXCLUDED.group_name,
  agent_version = EXCLUDED.agent_version,
  agent_platform = EXCLUDED.agent_platform,
  agent_arch = EXCLUDED.agent_arch,
  protocol_version = EXCLUDED.protocol_version,
  last_seen = EXCLUDED.last_seen,
  data = EXCLUDED.data,
  updated_at = EXCLUDED.updated_at`,
		d.UUID, d.Channel, deviceChannel(d), d.Group, d.AgentVersion, d.Platform, d.Arch,
		d.ProtocolVersion, d.LastSeen.UTC(), string(raw), time.Now().UTC())
	if err != nil {
		return fmt.Errorf("writing device %s: %w", d.UUID, err)
	}
	return nil
}

// loadDevice reads one device document. found is false when no row exists.
func loadDevice(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, uuid string) (*Device, bool, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT data::text FROM devices WHERE uuid = $1`, uuid).Scan(&raw)
	if isNoRows(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading device %s: %w", uuid, err)
	}
	var d Device
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil, false, fmt.Errorf("decoding device %s: %w", uuid, err)
	}
	if d.UUID == "" {
		d.UUID = uuid
	}
	return &d, true, nil
}

// lockDevice reads one device row with FOR UPDATE, creating nothing. The row
// lock serializes concurrent changes to the same device.
func lockDevice(ctx context.Context, tx *sql.Tx, uuid string) (*Device, bool, error) {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT data::text FROM devices WHERE uuid = $1 FOR UPDATE`, uuid).Scan(&raw)
	if isNoRows(err) {
		return &Device{UUID: uuid}, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("locking device %s: %w", uuid, err)
	}
	var d Device
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil, false, fmt.Errorf("decoding device %s: %w", uuid, err)
	}
	if d.UUID == "" {
		d.UUID = uuid
	}
	return &d, true, nil
}

// allDevices loads every device document, in no particular order.
func allDevices(ctx context.Context, tx *sql.Tx) ([]*Device, error) {
	rows, err := tx.QueryContext(ctx, `SELECT data::text FROM devices`)
	if err != nil {
		return nil, fmt.Errorf("reading devices: %w", err)
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("reading device row: %w", err)
		}
		var d Device
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			return nil, fmt.Errorf("decoding device row: %w", err)
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// channelDevices loads the devices that belong to one channel.
func channelDevices(ctx context.Context, tx *sql.Tx, channel string) ([]*Device, error) {
	rows, err := tx.QueryContext(ctx, `SELECT data::text FROM devices WHERE channel_name = $1`, channel)
	if err != nil {
		return nil, fmt.Errorf("reading devices on channel %s: %w", channel, err)
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("reading device row: %w", err)
		}
		var d Device
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			return nil, fmt.Errorf("decoding device row: %w", err)
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// EnrollDevice spends the token and records the identity in one transaction, so
// the same token cannot enroll two devices even under a concurrent race.
func (p *Postgres) EnrollDevice(e Enrollment, at time.Time) error {
	if e.Group != "" && !validName(e.Group) {
		return fmt.Errorf("%w: %q", ErrInvalidGroup, e.Group)
	}
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
INSERT INTO enrollment_tokens (token_hash, device_id, used_at)
VALUES ($1, $2, $3)
ON CONFLICT (token_hash) DO NOTHING`, e.TokenHash, e.DeviceID, at.UTC())
		if err != nil {
			return fmt.Errorf("spending enrollment token: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			var use TokenUse
			if err := tx.QueryRowContext(ctx, `SELECT device_id, used_at FROM enrollment_tokens WHERE token_hash = $1`, e.TokenHash).
				Scan(&use.DeviceID, &use.UsedAt); err != nil {
				return fmt.Errorf("reading the used enrollment token: %w", err)
			}
			return fmt.Errorf("%w (already used by device %s at %s)",
				ErrTokenUsed, use.DeviceID, use.UsedAt.UTC().Format(time.RFC3339))
		}

		dev, _, err := lockDevice(ctx, tx, e.DeviceID)
		if err != nil {
			return err
		}
		dev.Platform = e.Agent.Platform
		dev.Arch = e.Agent.Arch
		dev.AgentVersion = e.Agent.Version
		dev.Channel = e.Agent.Channel
		if e.Group != "" {
			dev.Group = e.Group
		}
		identity := e.Identity
		identity.Epoch = 1
		if dev.Identity != nil {
			identity.Epoch = dev.Identity.Epoch + 1
		}
		identity.PendingApproval = e.RequireApproval
		identity.ApprovedAt = nil
		dev.Identity = &identity
		return storeDevice(ctx, tx, dev)
	})
}

// Identity returns the identity the server issued to a device.
func (p *Postgres) Identity(deviceID string) (Identity, bool) {
	var out Identity
	var found bool
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := loadDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok || dev.Identity == nil {
			return nil
		}
		out = *dev.Identity
		found = true
		return nil
	})
	return out, found
}

// RenewIdentity replaces the certificate material of an unrevoked identity in
// one transaction, keeping the device id and enrollment epoch.
func (p *Postgres) RenewIdentity(deviceID string, identity Identity, at time.Time) error {
	if identity.Fingerprint == "" || identity.Serial == "" || identity.PublicKey == "" {
		return fmt.Errorf("a renewed identity needs a fingerprint, serial and public key")
	}
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok || dev.Identity == nil {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
		}
		if dev.Identity.Revoked() {
			return fmt.Errorf("%w: %s", ErrDeviceRevoked, deviceID)
		}
		next := identity
		next.Epoch = dev.Identity.Epoch
		next.RevokedAt = nil
		next.RevokedReason = ""
		if next.IssuedAt.IsZero() {
			next.IssuedAt = at.UTC()
		}
		dev.Identity = &next
		return storeDevice(ctx, tx, dev)
	})
}

// ApproveDevice admits a device whose enrollment token required approval.
func (p *Postgres) ApproveDevice(deviceID string, at time.Time) error {
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok || dev.Identity == nil {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
		}
		if dev.Identity.Revoked() {
			return fmt.Errorf("%w: %s", ErrDeviceRevoked, deviceID)
		}
		if !dev.Identity.PendingApproval {
			return nil
		}
		stamp := at.UTC()
		dev.Identity.PendingApproval = false
		dev.Identity.ApprovedAt = &stamp
		return storeDevice(ctx, tx, dev)
	})
}

// Revoke ends a device's identity.
func (p *Postgres) Revoke(deviceID, reason string, at time.Time) (time.Time, error) {
	var stamp time.Time
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok || dev.Identity == nil {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
		}
		if dev.Identity.RevokedAt != nil {
			stamp = *dev.Identity.RevokedAt
			return nil
		}
		stamp = at.UTC()
		dev.Identity.RevokedAt = &stamp
		dev.Identity.RevokedReason = reason
		return storeDevice(ctx, tx, dev)
	})
	return stamp, err
}

// SetDeviceGroup records the group a device belongs to.
func (p *Postgres) SetDeviceGroup(deviceID, group string) (string, error) {
	if group != "" && !validName(group) {
		return "", fmt.Errorf("%w: %q", ErrInvalidGroup, group)
	}
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
		}
		dev.Group = group
		return storeDevice(ctx, tx, dev)
	})
	if err != nil {
		return "", err
	}
	return group, nil
}

// Apply merges one validated sync batch and commits the device row together
// with any job it completes in one transaction.
func (p *Postgres) Apply(req *v1.SyncRequest, received time.Time, assess Assessor) ([]string, []v1.RejectedItem, error) {
	var accepted []string
	var rejected []v1.RejectedItem
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, _, err := lockDevice(ctx, tx, req.Agent.UUID)
		if err != nil {
			return err
		}
		var jobErr error
		accepted, rejected, err = applyBatch(dev, req, received, assess,
			func(id string) (*Job, error) {
				var raw string
				err := tx.QueryRowContext(ctx, `SELECT data::text FROM jobs WHERE id = $1 FOR UPDATE`, id).Scan(&raw)
				if isNoRows(err) {
					return nil, nil
				}
				if err != nil {
					return nil, fmt.Errorf("locking job %s: %w", id, err)
				}
				var job Job
				if err := json.Unmarshal([]byte(raw), &job); err != nil {
					return nil, fmt.Errorf("decoding job %s: %w", id, err)
				}
				return &job, nil
			},
			func(job *Job) {
				// The write happens in putJob below; a closure cannot return an
				// error here, so record the failure on the transaction.
				if err := storeJob(ctx, tx, job); err != nil && jobErr == nil {
					jobErr = err
				}
			},
		)
		if err != nil {
			return err
		}
		if jobErr != nil {
			return jobErr
		}
		return storeDevice(ctx, tx, dev)
	})
	if err != nil {
		return nil, nil, err
	}
	return accepted, rejected, nil
}

// Heartbeat records a lightweight liveness report for an existing device.
func (p *Postgres) Heartbeat(req *v1.HeartbeatRequest, received time.Time) error {
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, req.Agent.UUID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, req.Agent.UUID)
		}
		applyHeartbeat(dev, req, received)
		return storeDevice(ctx, tx, dev)
	})
}

func storeJob(ctx context.Context, tx *sql.Tx, job *Job) error {
	raw, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("encoding job %s: %w", job.ID, err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE jobs SET state = $2, data = $3::jsonb WHERE id = $1`, job.ID, job.State, string(raw))
	if err != nil {
		return fmt.Errorf("writing job %s: %w", job.ID, err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("job %s disappeared while it was being completed", job.ID)
	}
	return nil
}

// Devices returns every device, newest sync first.
func (p *Postgres) Devices() []DeviceSummary {
	var out []DeviceSummary
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		devices, err := allDevices(ctx, tx)
		if err != nil {
			return err
		}
		jobs, err := allJobs(ctx, tx)
		if err != nil {
			return err
		}
		byDevice := make(map[string][]*Job, len(devices))
		for _, job := range jobs {
			byDevice[job.DeviceID] = append(byDevice[job.DeviceID], job)
		}
		out = make([]DeviceSummary, 0, len(devices))
		for _, d := range devices {
			out = append(out, summarizeDevice(d, byDevice[d.UUID]))
		}
		return nil
	})
	if err != nil {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].UUID < out[j].UUID
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func allJobs(ctx context.Context, tx *sql.Tx) ([]*Job, error) {
	rows, err := tx.QueryContext(ctx, `SELECT data::text FROM jobs`)
	if err != nil {
		return nil, fmt.Errorf("reading jobs: %w", err)
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var job Job
		if err := json.Unmarshal([]byte(raw), &job); err != nil {
			return nil, fmt.Errorf("decoding job row: %w", err)
		}
		out = append(out, &job)
	}
	return out, rows.Err()
}

// Totals computes the fleet-wide counts.
func (p *Postgres) Totals() Totals {
	var out Totals
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		devices, err := allDevices(ctx, tx)
		if err != nil {
			return err
		}
		out = computeTotals(devices)
		return nil
	})
	return out
}

// ApplyVulnAssessment records one device's vulnerability assessment.
func (p *Postgres) ApplyVulnAssessment(deviceID string, in VulnAssessmentInput, at time.Time) error {
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
		}
		applyVulnAssessmentToDevice(dev, in, at)
		return storeDevice(ctx, tx, dev)
	})
}

// TriageVulnFinding changes the lifecycle state of one detected CVE.
func (p *Postgres) TriageVulnFinding(deviceID, identifier, action, actor, note string, at time.Time) (Finding, error) {
	var out Finding
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		dev, ok, err := lockDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
		}
		f, _, _, err := triageOnDevice(dev, identifier, action, actor, note, at)
		if err != nil {
			return err
		}
		out = f
		return storeDevice(ctx, tx, dev)
	})
	return out, err
}

// policyLockID serializes policy publication across server instances.
const policyLockID int64 = 0x706F6C696379 // "policy"

// Policy returns the current published policy revision.
func (p *Postgres) Policy() (PolicyDoc, bool) {
	var out PolicyDoc
	var found bool
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT revision, schema_version, document, signature, published_at FROM policy WHERE singleton`).
			Scan(&out.Revision, &out.SchemaVersion, &raw, &out.Signature, &out.PublishedAt)
		if isNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Document = append(json.RawMessage(nil), raw...)
		found = true
		return nil
	})
	if !found {
		return PolicyDoc{}, false
	}
	return out, true
}

// maxPolicyRevisionTx reads the highest policy revision published in any
// stream under the publication lock.
func maxPolicyRevisionTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var max int64
	err := tx.QueryRowContext(ctx, `
SELECT GREATEST(
  COALESCE((SELECT MAX(revision) FROM policy), 0),
  COALESCE((SELECT MAX(revision) FROM group_policies), 0)
)`).Scan(&max)
	if err != nil {
		return 0, fmt.Errorf("reading the published policy revisions: %w", err)
	}
	return max, nil
}

// PublishPolicy records a new current policy revision and refuses a rollback.
func (p *Postgres) PublishPolicy(doc PolicyDoc, at time.Time) error {
	if err := validatePolicy(doc); err != nil {
		return err
	}
	doc.PublishedAt = at.UTC()
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, policyLockID); err != nil {
			return fmt.Errorf("locking policy publication: %w", err)
		}
		current, err := maxPolicyRevisionTx(ctx, tx)
		if err != nil {
			return err
		}
		if doc.Revision <= current {
			return fmt.Errorf("%w: revision %d is not newer than the published %d",
				ErrPolicyRollback, doc.Revision, current)
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO policy (singleton, revision, schema_version, document, signature, published_at)
VALUES (true, $1, $2, $3, $4, $5)
ON CONFLICT (singleton) DO UPDATE SET
  revision = EXCLUDED.revision,
  schema_version = EXCLUDED.schema_version,
  document = EXCLUDED.document,
  signature = EXCLUDED.signature,
  published_at = EXCLUDED.published_at`,
			doc.Revision, doc.SchemaVersion, []byte(doc.Document), doc.Signature, doc.PublishedAt)
		if err != nil {
			return fmt.Errorf("writing the published policy: %w", err)
		}
		return nil
	})
}

// PublishGroupPolicy records a new policy revision for one device group and
// refuses a rollback against any published policy.
func (p *Postgres) PublishGroupPolicy(doc PolicyDoc, group string, at time.Time) error {
	if !validName(group) {
		return fmt.Errorf("%w: %q", ErrInvalidGroup, group)
	}
	if err := validatePolicy(doc); err != nil {
		return err
	}
	doc.PublishedAt = at.UTC()
	return p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, policyLockID); err != nil {
			return fmt.Errorf("locking policy publication: %w", err)
		}
		current, err := maxPolicyRevisionTx(ctx, tx)
		if err != nil {
			return err
		}
		if doc.Revision <= current {
			return fmt.Errorf("%w: revision %d is not newer than the published %d",
				ErrPolicyRollback, doc.Revision, current)
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO group_policies (group_name, revision, schema_version, document, signature, published_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (group_name) DO UPDATE SET
  revision = EXCLUDED.revision,
  schema_version = EXCLUDED.schema_version,
  document = EXCLUDED.document,
  signature = EXCLUDED.signature,
  published_at = EXCLUDED.published_at`,
			group, doc.Revision, doc.SchemaVersion, []byte(doc.Document), doc.Signature, doc.PublishedAt)
		if err != nil {
			return fmt.Errorf("writing the published policy: %w", err)
		}
		return nil
	})
}

// policyRow reads one policy row into a PolicyDoc.
func policyRow(scan func(dest ...any) error) (PolicyDoc, error) {
	var out PolicyDoc
	var raw []byte
	if err := scan(&out.Revision, &out.SchemaVersion, &raw, &out.Signature, &out.PublishedAt); err != nil {
		return PolicyDoc{}, err
	}
	out.Document = append(json.RawMessage(nil), raw...)
	return out, nil
}

// PolicyFor returns the policy assigned to a device in the given group: the
// group's own policy when published, otherwise the fleet-wide policy.
func (p *Postgres) PolicyFor(group string) (PolicyDoc, bool) {
	var out PolicyDoc
	var found bool
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		var err error
		if group != "" {
			out, err = policyRow(func(dest ...any) error {
				return tx.QueryRowContext(ctx, `SELECT revision, schema_version, document, signature, published_at FROM group_policies WHERE group_name = $1`, group).
					Scan(dest...)
			})
			if err == nil {
				found = true
				return nil
			}
			if !isNoRows(err) {
				return err
			}
		}
		out, err = policyRow(func(dest ...any) error {
			return tx.QueryRowContext(ctx, `SELECT revision, schema_version, document, signature, published_at FROM policy WHERE singleton`).
				Scan(dest...)
		})
		if isNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if !found {
		return PolicyDoc{}, false
	}
	return out, true
}

// PolicyAssignments lists the fleet-wide policy first, then every group policy
// ordered by group name.
func (p *Postgres) PolicyAssignments() []PolicyAssignment {
	out := []PolicyAssignment{}
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		var fleet PolicyAssignment
		err := tx.QueryRowContext(ctx, `SELECT revision, schema_version, published_at FROM policy WHERE singleton`).
			Scan(&fleet.Revision, &fleet.SchemaVersion, &fleet.PublishedAt)
		switch {
		case isNoRows(err):
		case err != nil:
			return err
		default:
			out = append(out, fleet)
		}
		rows, err := tx.QueryContext(ctx, `SELECT group_name, revision, schema_version, published_at FROM group_policies ORDER BY group_name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a PolicyAssignment
			if err := rows.Scan(&a.Group, &a.Revision, &a.SchemaVersion, &a.PublishedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out
}

// PolicyByRevision returns the published policy with this revision, fleet-wide
// or for a group.
func (p *Postgres) PolicyByRevision(revision int64) (PolicyDoc, bool) {
	var out PolicyDoc
	var found bool
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = policyRow(func(dest ...any) error {
			return tx.QueryRowContext(ctx, `SELECT revision, schema_version, document, signature, published_at FROM policy WHERE singleton AND revision = $1`, revision).
				Scan(dest...)
		})
		if err == nil {
			found = true
			return nil
		}
		if !isNoRows(err) {
			return err
		}
		out, err = policyRow(func(dest ...any) error {
			return tx.QueryRowContext(ctx, `SELECT revision, schema_version, document, signature, published_at FROM group_policies WHERE revision = $1`, revision).
				Scan(dest...)
		})
		if isNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if !found {
		return PolicyDoc{}, false
	}
	return out, true
}

// CreateJob records work for an enrolled device.
func (p *Postgres) CreateJob(j Job) (Job, error) {
	if j.ID == "" || j.DeviceID == "" || j.Kind == "" {
		return Job{}, errors.New("a job needs an id, a device and a kind")
	}
	if j.State == "" {
		j.State = JobPending
	}
	stored := j
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE uuid = $1)`, j.DeviceID).Scan(&exists); err != nil {
			return fmt.Errorf("checking device %s: %w", j.DeviceID, err)
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrUnknownDevice, j.DeviceID)
		}
		raw, err := json.Marshal(stored)
		if err != nil {
			return fmt.Errorf("encoding job %s: %w", j.ID, err)
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO jobs (id, device_id, state, created_at, data)
VALUES ($1, $2, $3, $4, $5::jsonb)
ON CONFLICT (id) DO NOTHING`, stored.ID, stored.DeviceID, string(stored.State), stored.CreatedAt.UTC(), string(raw))
		if err != nil {
			return fmt.Errorf("writing job %s: %w", j.ID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("job %s already exists", j.ID)
		}
		return nil
	})
	if err != nil {
		return Job{}, err
	}
	return stored, nil
}

// ExpireJobs closes pending work whose window has passed without a result.
func (p *Postgres) ExpireJobs(now time.Time) (int, error) {
	changed := 0
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT data::text FROM jobs WHERE state = $1 FOR UPDATE`, string(JobPending))
		if err != nil {
			return fmt.Errorf("reading pending jobs: %w", err)
		}
		var jobs []*Job
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				return err
			}
			var job Job
			if err := json.Unmarshal([]byte(raw), &job); err != nil {
				rows.Close()
				return fmt.Errorf("decoding job row: %w", err)
			}
			jobs = append(jobs, &job)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, job := range jobs {
			if !jobExpiredAt(job, now) {
				continue
			}
			at := now
			job.State = JobExpired
			job.CompletedAt = &at
			if err := storeJob(ctx, tx, job); err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// CancelJob ends a pending job at an operator's request.
func (p *Postgres) CancelJob(id string, now time.Time) (Job, error) {
	var out Job
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		var raw string
		err := tx.QueryRowContext(ctx, `SELECT data::text FROM jobs WHERE id = $1 FOR UPDATE`, id).Scan(&raw)
		if isNoRows(err) {
			return fmt.Errorf("%w: %s", ErrUnknownJob, id)
		}
		if err != nil {
			return fmt.Errorf("locking job %s: %w", id, err)
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			return fmt.Errorf("decoding job %s: %w", id, err)
		}
		if out.State != JobPending {
			return fmt.Errorf("%w: job %s is already %s", ErrJobClosed, id, out.State)
		}
		if jobExpiredAt(&out, now) {
			return fmt.Errorf("%w: job %s has expired", ErrJobClosed, id)
		}
		at := now
		out.State = JobCancelled
		out.CompletedAt = &at
		return storeJob(ctx, tx, &out)
	})
	if err != nil {
		return Job{}, err
	}
	return out, nil
}

// DueJobs returns the work a device may execute now.
func (p *Postgres) DueJobs(deviceID string, now time.Time) []v1.Job {
	out := make([]v1.Job, 0)
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT data::text FROM jobs WHERE device_id = $1 AND state = $2`, deviceID, string(JobPending))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var job Job
			if err := json.Unmarshal([]byte(raw), &job); err != nil {
				return err
			}
			if job.DeviceID != deviceID || job.State != JobPending {
				continue
			}
			if now.Before(job.NotBefore) {
				continue
			}
			if !job.NotAfter.IsZero() && now.After(job.NotAfter) {
				continue
			}
			if !job.Deadline.IsZero() && now.After(job.Deadline) {
				continue
			}
			out = append(out, v1.Job{
				ID:        job.ID,
				Kind:      job.Kind,
				Profile:   job.Profile,
				NotBefore: job.NotBefore,
				NotAfter:  job.NotAfter,
				Deadline:  job.Deadline,
			})
		}
		return rows.Err()
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].NotBefore.Equal(out[j].NotBefore) {
			return out[i].ID < out[j].ID
		}
		return out[i].NotBefore.Before(out[j].NotBefore)
	})
	return out
}

func releaseFromRow(raw string) (Release, error) {
	var r Release
	err := json.Unmarshal([]byte(raw), &r)
	return r, err
}

func loadRelease(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, channel string) (Release, bool, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT data::text FROM releases WHERE channel = $1`, channel).Scan(&raw)
	if isNoRows(err) {
		return Release{}, false, nil
	}
	if err != nil {
		return Release{}, false, fmt.Errorf("reading release for channel %s: %w", channel, err)
	}
	r, err := releaseFromRow(raw)
	if err != nil {
		return Release{}, false, fmt.Errorf("decoding release for channel %s: %w", channel, err)
	}
	return r, true, nil
}

// DecideRelease records an operator's decision as the channel's pointer.
func (p *Postgres) DecideRelease(r Release, at time.Time) (Release, error) {
	r.SHA256 = strings.ToLower(strings.TrimSpace(r.SHA256))
	if err := r.Validate(); err != nil {
		return Release{}, err
	}
	r.DecidedAt = at.UTC()
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		raw, err := json.Marshal(r)
		if err != nil {
			return fmt.Errorf("encoding release: %w", err)
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO releases (channel, data) VALUES ($1, $2::jsonb)
ON CONFLICT (channel) DO UPDATE SET data = EXCLUDED.data`, r.Channel, string(raw))
		if err != nil {
			return fmt.Errorf("writing release for channel %s: %w", r.Channel, err)
		}
		return nil
	})
	if err != nil {
		return Release{}, err
	}
	return r, nil
}

// ApprovedRelease returns the release a channel offers a device now.
func (p *Postgres) ApprovedRelease(channel, deviceID string, now time.Time) (Release, bool) {
	var out Release
	var allowed bool
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		r, ok, err := loadRelease(ctx, tx, channel)
		if err != nil || !ok || r.State != ReleaseApproved {
			return err
		}
		if !r.NotBefore.IsZero() && now.Before(r.NotBefore) {
			return nil
		}
		rolls, err := channelRollouts(ctx, tx, channel)
		if err != nil {
			return err
		}
		roll, live := liveRolloutIn(rolls, channel, r)
		if live {
			group := ""
			if dev, found, err := loadDevice(ctx, tx, deviceID); err != nil {
				return err
			} else if found {
				group = dev.Group
			}
			devices, err := channelDevices(ctx, tx, channel)
			if err != nil {
				return err
			}
			status := computeProgress(roll, devices, r, true, now)
			if !allowsInstallWithProgress(roll, status, deviceID, group) {
				return nil
			}
		}
		out = r
		allowed = true
		return nil
	})
	return out, allowed
}

// Releases returns every recorded decision, ordered by channel.
func (p *Postgres) Releases() []Release {
	out := make([]Release, 0)
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT data::text FROM releases ORDER BY channel`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			r, err := releaseFromRow(raw)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out
}

// rolloutLockID serializes rollout creation per channel.
func rolloutLockID(channel string) string { return "rollout:" + channel }

func channelRollouts(ctx context.Context, tx *sql.Tx, channel string) ([]Rollout, error) {
	rows, err := tx.QueryContext(ctx, `SELECT data::text FROM rollouts WHERE channel = $1`, channel)
	if err != nil {
		return nil, fmt.Errorf("reading rollouts: %w", err)
	}
	defer rows.Close()
	var out []Rollout
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var r Rollout
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return nil, fmt.Errorf("decoding rollout row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateRollout records a staged plan for the channel's approved release.
func (p *Postgres) CreateRollout(r Rollout, at time.Time) (Rollout, error) {
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, rolloutLockID(r.Channel)); err != nil {
			return fmt.Errorf("locking rollouts for channel %s: %w", r.Channel, err)
		}
		pointer, ok, err := loadRelease(ctx, tx, r.Channel)
		if err != nil {
			return err
		}
		if !ok || pointer.State != ReleaseApproved {
			return fmt.Errorf("%w: %s", ErrNoApprovedRelease, r.Channel)
		}
		r.Version, r.SHA256 = pointer.Version, pointer.SHA256
		r.State = RolloutActive
		if r.StartsAt.IsZero() {
			r.StartsAt = at
		}
		r.StartsAt = r.StartsAt.UTC()
		r.CreatedAt = at.UTC()
		if err := r.Validate(); err != nil {
			return err
		}
		devices, err := allDevices(ctx, tx)
		if err != nil {
			return err
		}
		if err := validateTargetsAgainst(r, devices); err != nil {
			return err
		}
		existing, err := channelRollouts(ctx, tx, r.Channel)
		if err != nil {
			return err
		}
		for _, plan := range existing {
			if plan.State != RolloutCancelled {
				return fmt.Errorf("%w: %s on %s", ErrRolloutInProgress, plan.ID, r.Channel)
			}
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return fmt.Errorf("encoding rollout %s: %w", r.ID, err)
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO rollouts (id, channel, state, created_at, data)
VALUES ($1, $2, $3, $4, $5::jsonb)
ON CONFLICT (id) DO NOTHING`, r.ID, r.Channel, string(r.State), r.CreatedAt, string(raw))
		if err != nil {
			return fmt.Errorf("writing rollout %s: %w", r.ID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("rollout %s already exists", r.ID)
		}
		return nil
	})
	if err != nil {
		return Rollout{}, err
	}
	return r, nil
}

// lockRollout reads one rollout row with FOR UPDATE.
func lockRollout(ctx context.Context, tx *sql.Tx, id string) (Rollout, bool, error) {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT data::text FROM rollouts WHERE id = $1 FOR UPDATE`, id).Scan(&raw)
	if isNoRows(err) {
		return Rollout{}, false, nil
	}
	if err != nil {
		return Rollout{}, false, fmt.Errorf("locking rollout %s: %w", id, err)
	}
	var r Rollout
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return Rollout{}, false, fmt.Errorf("decoding rollout %s: %w", id, err)
	}
	return r, true, nil
}

// SetRolloutState applies an operator's halt, resume or cancel.
func (p *Postgres) SetRolloutState(id string, state RolloutState) (Rollout, error) {
	var out Rollout
	err := p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		r, ok, err := lockRollout(ctx, tx, id)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownRollout, id)
		}
		switch state {
		case RolloutActive, RolloutHalted, RolloutCancelled:
		default:
			return fmt.Errorf("rollout state %q is not active, halted or cancelled", state)
		}
		if r.State == RolloutCancelled {
			return fmt.Errorf("%w: %s", ErrRolloutFinished, id)
		}
		if r.State == state {
			out = r
			return nil
		}
		r.State = state
		raw, err := json.Marshal(r)
		if err != nil {
			return fmt.Errorf("encoding rollout %s: %w", id, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rollouts SET state = $2, data = $3::jsonb WHERE id = $1`, id, string(state), string(raw)); err != nil {
			return fmt.Errorf("writing rollout %s: %w", id, err)
		}
		out = r
		return nil
	})
	if err != nil {
		return Rollout{}, err
	}
	return out, nil
}

// Rollout returns one recorded rollout.
func (p *Postgres) Rollout(id string) (Rollout, bool) {
	var out Rollout
	var found bool
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		r, ok, err := lockRolloutRead(ctx, tx, id)
		if err != nil || !ok {
			return err
		}
		out, found = r, true
		return nil
	})
	return out, found
}

func lockRolloutRead(ctx context.Context, tx *sql.Tx, id string) (Rollout, bool, error) {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT data::text FROM rollouts WHERE id = $1`, id).Scan(&raw)
	if isNoRows(err) {
		return Rollout{}, false, nil
	}
	if err != nil {
		return Rollout{}, false, fmt.Errorf("reading rollout %s: %w", id, err)
	}
	var r Rollout
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return Rollout{}, false, fmt.Errorf("decoding rollout %s: %w", id, err)
	}
	return r, true, nil
}

// Rollouts returns every rollout, newest first.
func (p *Postgres) Rollouts() []Rollout {
	out := make([]Rollout, 0)
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT data::text FROM rollouts`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var r Rollout
			if err := json.Unmarshal([]byte(raw), &r); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// Progress counts a rollout's waves against the stored fleet.
func (p *Postgres) Progress(r Rollout, now time.Time) RolloutStatus {
	var out RolloutStatus
	_ = p.inTx(func(ctx context.Context, tx *sql.Tx) error {
		pointer, has := Release{}, false
		if rel, ok, err := loadRelease(ctx, tx, r.Channel); err != nil {
			return err
		} else if ok {
			pointer, has = rel, true
		}
		devices, err := channelDevices(ctx, tx, r.Channel)
		if err != nil {
			return err
		}
		out = computeProgress(r, devices, pointer, has, now)
		return nil
	})
	return out
}
