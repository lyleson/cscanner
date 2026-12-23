// Package store implements the management server's persistent data store.
//
// The first implementation is a single JSON document on disk, written
// atomically. It is deliberately small: one process, one file, no dependencies,
// so a self-hosted deployment is a binary plus a data directory. The exported
// surface (Apply, EnrollDevice, Identity, Revoke, Devices, Totals, DecideRelease,
// CreateRollout) is the boundary a future database-backed implementation must
// keep, and the on-disk format carries a schema version so it can be migrated
// rather than guessed at.
//
// What it stores is exactly what agents report: devices, the latest inventory
// snapshot, the latest patch state and current findings. Catalogue semantics
// (supersedence, expected builds, severity) stay server-side and are applied on
// read (ARCHITECTURE.md §6.1), so nothing here reinterprets agent data.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// schemaVersion is the on-disk state format. Bump it when the document shape
// changes and add a migration; never change the meaning of an existing field.
//
// Version 2 added the release approvals (`releases`), version 3 the rollouts
// (`rollouts`) and version 4 the device group each device belongs to and the
// wave targets that name devices and groups, version 5 the vulnerability
// assessment and lifecycle-managed vulnerability findings, and version 6 the
// per-group policy revisions (`group_policies`). An older document has none of
// the added fields, so it is read as-is, migrated in memory and written back in
// the current shape on the next change; no existing field is reinterpreted.
const schemaVersion = 6

// minStateVersion is the oldest format this build can read. A document newer
// than schemaVersion is refused rather than half-understood, because a server
// that ignored a field it does not know would silently drop it on the next
// write.
const minStateVersion = 1

// supportedStateVersion reports whether this build can read a document written
// with the given schema version.
func supportedStateVersion(v int) bool { return v >= minStateVersion && v <= schemaVersion }

// maxSeenItems bounds the per-device idempotency ledger. A device that reports
// more distinct item ids than this between restarts loses the oldest entries,
// which only means a very late replay is applied twice instead of deduplicated.
const maxSeenItems = 5000

// maxJobResults and maxLogs bound the per-device history kept on disk.
const (
	maxJobResults = 100
	maxLogs       = 200
)

// stateFileName is the document's name inside the data directory. Backup and
// restore locate it by this name, so it is defined once.
const stateFileName = "state.json"

// Store is the server's persistent state.
type Store struct {
	dir string
	now func() time.Time

	mu    sync.Mutex
	state state
}

type state struct {
	SchemaVersion int                `json:"schema_version"`
	Devices       map[string]*Device `json:"devices"`
	// EnrollmentTokens is the ledger of consumed enrollment tokens keyed by
	// their hash, so a single-use token stays single-use across restarts.
	EnrollmentTokens map[string]TokenUse `json:"enrollment_tokens,omitempty"`
	// Policy is the current published policy revision, served to every device
	// that is in no group or in a group without its own policy, and never
	// mutated in place (AGENT_SPEC.md §8).
	Policy *PolicyDoc `json:"policy,omitempty"`
	// GroupPolicies are published policy revisions for one device group each,
	// keyed by group name. A device in a group with an entry here is served that
	// revision instead of Policy. Revisions are unique across Policy and
	// GroupPolicies, so the policy fetch route can serve a revision by number.
	GroupPolicies map[string]*PolicyDoc `json:"group_policies,omitempty"`
	// Jobs is the work assigned to devices, keyed by job id.
	Jobs map[string]*Job `json:"jobs,omitempty"`
	// Releases is the release pointer an operator approved for each channel,
	// keyed by channel (AGENT_SPEC.md §9). It is a pointer, not trust: an agent
	// still verifies the package through TUF and refuses anything that is not
	// exactly the approved release.
	Releases map[string]Release `json:"releases,omitempty"`
	// Rollouts are the staged plans that narrow a channel's pointer, keyed by
	// rollout id (AGENT_SPEC.md §9).
	Rollouts map[string]Rollout `json:"rollouts,omitempty"`
}

// TokenUse records which device an enrollment token was spent on.
type TokenUse struct {
	DeviceID string    `json:"device_id"`
	UsedAt   time.Time `json:"used_at"`
}

// Identity is the device identity the server issued at enrollment. It is the
// server's record, not the agent's claim: the certificate it describes is bound
// to a device id the server chose (AGENT_SPEC.md §4.2).
type Identity struct {
	Fingerprint string `json:"fingerprint"`
	Serial      string `json:"serial"`
	// PublicKey is the PEM PKIX key from the enrollment certificate request.
	// It verifies the signed request envelope; the private half never reaches
	// the server.
	PublicKey     string     `json:"public_key,omitempty"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Epoch         int        `json:"epoch"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
	// PendingApproval is true when the enrollment token required operator
	// approval and no admin has approved the device yet. The identity is
	// recorded but sync and renewal are refused.
	PendingApproval bool       `json:"pending_approval,omitempty"`
	ApprovedAt      *time.Time `json:"approved_at,omitempty"`
}

// Revoked reports whether an operator has ended this identity.
func (i Identity) Revoked() bool { return i.RevokedAt != nil }

// Device is one enrolled-by-use endpoint record.
type Device struct {
	UUID         string `json:"uuid"`
	Platform     string `json:"platform"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
	Channel      string `json:"channel"`
	// Group is the group an operator put the device in, which a rollout wave
	// can target by name instead of a share of the channel (AGENT_SPEC.md §9).
	// It is the server's record, not the agent's claim.
	Group           string `json:"group,omitempty"`
	ProtocolVersion int    `json:"protocol_version"`
	// PolicyRevision is the revision the agent last reported holding, so the
	// server can show policy drift instead of assuming a push succeeded.
	PolicyRevision int64     `json:"policy_revision"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	Syncs          int       `json:"syncs"`

	// Queue is the agent's last reported local queue state. Storage pressure on
	// an endpoint is operator-visible, not only a line in the agent's log
	// (AGENT_SPEC.md §7.2).
	Queue *v1.QueueState `json:"queue,omitempty"`

	Inventory *v1.InventoryItem `json:"inventory,omitempty"`
	Patch     *v1.PatchState    `json:"patch,omitempty"`
	Findings  []Finding         `json:"findings,omitempty"`
	// Assessment holds the server-derived patch findings. They live apart from
	// the agent's Findings because they are replaced as a set by each complete
	// assessment, whereas agent findings are upserted (ARCHITECTURE.md §6.1.4).
	Assessment []Finding `json:"assessment,omitempty"`
	// VulnFindings holds server-derived CVE findings detected from inventory
	// and patch state against vulnerability intelligence. Unlike patch
	// findings, resolved entries stay on record with lifecycle timestamps until
	// retention removes them, and an incomplete assessment never resolves them.
	VulnFindings []Finding       `json:"vuln_findings,omitempty"`
	Vuln         *VulnAssessment `json:"vulnerability_assessment,omitempty"`
	JobResult    []v1.JobResult  `json:"job_results,omitempty"`
	Logs         []v1.LogEntry   `json:"logs,omitempty"`

	// Identity is absent until the device enrolls.
	Identity *Identity `json:"identity,omitempty"`

	// Seen is the idempotency ledger: item ids already applied, with the time
	// they were applied.
	Seen map[string]time.Time `json:"seen,omitempty"`
}

// Finding is a stored finding. The key is source+identifier, so repeated
// syncs update one record instead of appending duplicates.
type Finding struct {
	Source     v1.Source         `json:"source"`
	Identifier string            `json:"identifier"`
	Severity   v1.Severity       `json:"severity"`
	State      v1.FindingState   `json:"state"`
	FirstSeen  time.Time         `json:"first_seen"`
	LastSeen   time.Time         `json:"last_seen"`
	Evidence   map[string]string `json:"evidence,omitempty"`

	// Enrichment carried from vulnerability intelligence.
	Summary        string  `json:"summary,omitempty"`
	CVSSScore      float64 `json:"cvss_score,omitempty"`
	CVSSVector     string  `json:"cvss_vector,omitempty"`
	EPSSScore      float64 `json:"epss_score,omitempty"`
	EPSSPercentile float64 `json:"epss_percentile,omitempty"`
	KEV            bool    `json:"kev,omitempty"`
	KEVAdded       string  `json:"kev_added,omitempty"`
	KEVDueDate     string  `json:"kev_due_date,omitempty"`

	// Lifecycle and triage state. State is open, resolved or exception;
	// Acknowledged records an operator acknowledgement of an open finding.
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
	Acknowledged   bool       `json:"acknowledged,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`
	Note           string     `json:"note,omitempty"`
	Reopens        int        `json:"reopens,omitempty"`
}

// Open opens (and creates if needed) the store in dir.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("store directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating store directory: %w", err)
	}
	s := &Store{
		dir: dir,
		now: time.Now,
		state: state{
			SchemaVersion:    schemaVersion,
			Devices:          map[string]*Device{},
			EnrollmentTokens: map[string]TokenUse{},
			Jobs:             map[string]*Job{},
			Releases:         map[string]Release{},
			Rollouts:         map[string]Rollout{},
		},
	}
	path := s.path()
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s is empty; restore a verified backup before starting", path)
	}
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", path, err)
	}
	if !supportedStateVersion(s.state.SchemaVersion) {
		return nil, fmt.Errorf("%s has schema version %d, this build supports %d to %d",
			path, s.state.SchemaVersion, minStateVersion, schemaVersion)
	}
	// A document written by an older build is migrated in memory and written
	// back in this version's shape by the next change.
	if s.state.SchemaVersion < schemaVersion {
		s.state.SchemaVersion = schemaVersion
	}
	if s.state.Devices == nil {
		s.state.Devices = map[string]*Device{}
	}
	if s.state.EnrollmentTokens == nil {
		s.state.EnrollmentTokens = map[string]TokenUse{}
	}
	if s.state.Jobs == nil {
		s.state.Jobs = map[string]*Job{}
	}
	if s.state.Releases == nil {
		s.state.Releases = map[string]Release{}
	}
	if s.state.Rollouts == nil {
		s.state.Rollouts = map[string]Rollout{}
	}
	return s, nil
}

func (s *Store) path() string { return filepath.Join(s.dir, stateFileName) }

// NewMemory returns a store with no disk backing. It is used by tests and by
// callers that explicitly do not want persistence.
func NewMemory() *Store {
	return &Store{
		now: time.Now,
		state: state{
			SchemaVersion:    schemaVersion,
			Devices:          map[string]*Device{},
			EnrollmentTokens: map[string]TokenUse{},
			Jobs:             map[string]*Job{},
			Releases:         map[string]Release{},
			Rollouts:         map[string]Rollout{},
		},
	}
}

// PolicyDoc is the published policy revision: the exact document bytes the
// server signed and serves, so an agent can verify them without a JSON round
// trip. Revision must increase, which is the downgrade protection AGENT_SPEC.md
// §8 requires.
type PolicyDoc struct {
	Revision      int64           `json:"revision"`
	SchemaVersion int             `json:"schema_version"`
	Document      json.RawMessage `json:"document"`
	Signature     string          `json:"signature"`
	PublishedAt   time.Time       `json:"published_at"`
}

// PolicyAssignment is one published policy stream for read-only display: the
// fleet-wide policy (empty Group) or one device group's policy.
type PolicyAssignment struct {
	Group         string    `json:"group,omitempty"`
	Revision      int64     `json:"revision"`
	SchemaVersion int       `json:"schema_version"`
	PublishedAt   time.Time `json:"published_at"`
}

// ErrPolicyRollback is returned when a policy revision is not newer than the
// one already published. A rollback is refused on the server as well as on the
// agent: accepting it would let a restored data directory downgrade policy.
var ErrPolicyRollback = errors.New("policy revision must increase")

// ReleaseState is an operator's decision about one release on one channel.
type ReleaseState string

// ReleaseState values. An approval makes the release the channel's pointer; a
// rejection records the refusal, so the channel offers no install even when the
// origin publishes that version.
const (
	ReleaseApproved ReleaseState = "approved"
	ReleaseRejected ReleaseState = "rejected"
)

// Release is one operator decision about one release on one channel.
//
// An approval names the exact artifact by hash as well as by version, so
// approving "1.6.0" cannot be satisfied by a different package that happens to
// carry the same version string, and the management server can only restrict
// what TUF already verified — it never authorises a package on its own
// (ARCHITECTURE.md §9).
type Release struct {
	Channel   string       `json:"channel"`
	Version   string       `json:"version"`
	SHA256    string       `json:"sha256,omitempty"`
	State     ReleaseState `json:"state"`
	NotBefore time.Time    `json:"not_before"`
	DecidedAt time.Time    `json:"decided_at"`
	DecidedBy string       `json:"decided_by,omitempty"`
	Reason    string       `json:"reason,omitempty"`
}

// Validate reports whether a decision can be recorded. An approval has to name
// a hash: a version alone would approve whatever the origin publishes under that
// string.
func (r Release) Validate() error {
	if !validName(r.Channel) {
		return fmt.Errorf("channel %q is not a valid channel name", r.Channel)
	}
	if !validName(r.Version) {
		return fmt.Errorf("release %q is not a valid version string", r.Version)
	}
	switch r.State {
	case ReleaseApproved:
		if !validSHA256(r.SHA256) {
			return fmt.Errorf("an approved release needs the package's SHA-256, got %q", r.SHA256)
		}
	case ReleaseRejected:
	default:
		return fmt.Errorf("release state %q is not approved or rejected", r.State)
	}
	return nil
}

// validName accepts the short identifiers a channel or a version is made of, so
// a decision cannot carry a path, a space or an arbitrarily long string into the
// state document.
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// validSHA256 reports whether s is a 64-digit hex digest.
func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// DecideRelease records an operator's decision as the channel's pointer and
// persists it before the caller reports success. It is the only way a release
// becomes installable, and a decision replaces the channel's previous one.
func (s *Store) DecideRelease(r Release, at time.Time) (Release, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r.SHA256 = strings.ToLower(strings.TrimSpace(r.SHA256))
	if err := r.Validate(); err != nil {
		return Release{}, err
	}
	if s.state.Releases == nil {
		s.state.Releases = map[string]Release{}
	}
	r.DecidedAt = at.UTC()
	previous, had := s.state.Releases[r.Channel]
	s.state.Releases[r.Channel] = r
	if s.dir == "" {
		return r, nil
	}
	if err := s.persist(); err != nil {
		if had {
			s.state.Releases[r.Channel] = previous
		} else {
			delete(s.state.Releases, r.Channel)
		}
		return Release{}, err
	}
	return r, nil
}

// ApprovedRelease returns the release an operator approved for a channel, once
// its not_before has arrived and the device's turn in a rollout has come. Before
// that the channel offers nothing, so an approval scheduled into a maintenance
// window and a release that is still rolling out cannot install early.
func (s *Store) ApprovedRelease(channel, deviceID string, now time.Time) (Release, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.state.Releases[channel]
	if !ok || r.State != ReleaseApproved {
		return Release{}, false
	}
	if !r.NotBefore.IsZero() && now.Before(r.NotBefore) {
		return Release{}, false
	}
	// A live rollout narrows the pointer to the devices whose wave has started.
	// A plan for another release is stale: the pointer has moved on, so it gates
	// nothing rather than installing an older version.
	if roll, ok := s.liveRollout(channel, r); ok {
		group := ""
		if d, ok := s.state.Devices[deviceID]; ok {
			group = d.Group
		}
		if !s.allowsInstall(roll, deviceID, group, now) {
			return Release{}, false
		}
	}
	return r, true
}

// liveRollout returns the rollout for a channel when it targets the release the
// channel currently offers. A halted plan is still live: a halt is how an
// operator withholds the release from the whole channel.
func (s *Store) liveRollout(channel string, rel Release) (Rollout, bool) {
	rollouts := make([]Rollout, 0, len(s.state.Rollouts))
	for _, roll := range s.state.Rollouts {
		rollouts = append(rollouts, roll)
	}
	return liveRolloutIn(rollouts, channel, rel)
}

// liveRolloutIn is liveRollout over rollouts the caller loaded, shared by both
// store implementations.
func liveRolloutIn(rollouts []Rollout, channel string, rel Release) (Rollout, bool) {
	for _, roll := range rollouts {
		if roll.Channel != channel || roll.State == RolloutCancelled {
			continue
		}
		if roll.Version != rel.Version || !strings.EqualFold(roll.SHA256, rel.SHA256) {
			continue
		}
		return roll, true
	}
	return Rollout{}, false
}

// Releases returns every recorded decision, ordered by channel.
func (s *Store) Releases() []Release {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Release, 0, len(s.state.Releases))
	for _, r := range s.state.Releases {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Channel < out[j].Channel })
	return out
}

// validatePolicy checks that a policy revision can be published.
func validatePolicy(p PolicyDoc) error {
	if p.Revision < 1 {
		return fmt.Errorf("policy revision %d is not valid", p.Revision)
	}
	if len(p.Document) == 0 || p.Signature == "" {
		return errors.New("a published policy needs its signed document and signature")
	}
	return nil
}

// clonePolicy copies a policy revision so a caller cannot mutate stored bytes.
func clonePolicy(p *PolicyDoc) PolicyDoc {
	out := *p
	out.Document = append(json.RawMessage(nil), p.Document...)
	return out
}

// maxPolicyRevisionLocked is the highest revision published in any stream. The
// revision space is shared by the fleet-wide policy and every group policy, so
// a revision number identifies exactly one policy document on fetch.
func (s *Store) maxPolicyRevisionLocked() int64 {
	var max int64
	if s.state.Policy != nil {
		max = s.state.Policy.Revision
	}
	for _, p := range s.state.GroupPolicies {
		if p != nil && p.Revision > max {
			max = p.Revision
		}
	}
	return max
}

// PublishPolicy records a new fleet-wide policy revision. It is the only way a
// policy becomes served, and it refuses to replace one with the same or a lower
// revision than any published policy.
func (s *Store) PublishPolicy(p PolicyDoc, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validatePolicy(p); err != nil {
		return err
	}
	if max := s.maxPolicyRevisionLocked(); p.Revision <= max {
		return fmt.Errorf("%w: revision %d is not newer than the published %d",
			ErrPolicyRollback, p.Revision, max)
	}

	p.PublishedAt = at.UTC()
	previous := s.state.Policy
	s.state.Policy = &p
	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		s.state.Policy = previous
		return err
	}
	return nil
}

// PublishGroupPolicy records a new policy revision for one device group. A
// device in that group is served this revision instead of the fleet-wide one;
// devices in other groups keep theirs. The revision must be newer than every
// published policy, and the group must be a valid group name.
func (s *Store) PublishGroupPolicy(p PolicyDoc, group string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !validName(group) {
		return fmt.Errorf("%w: %q", ErrInvalidGroup, group)
	}
	if err := validatePolicy(p); err != nil {
		return err
	}
	if max := s.maxPolicyRevisionLocked(); p.Revision <= max {
		return fmt.Errorf("%w: revision %d is not newer than the published %d",
			ErrPolicyRollback, p.Revision, max)
	}

	p.PublishedAt = at.UTC()
	if s.state.GroupPolicies == nil {
		s.state.GroupPolicies = map[string]*PolicyDoc{}
	}
	previous, had := s.state.GroupPolicies[group]
	stored := p
	s.state.GroupPolicies[group] = &stored
	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		if had {
			s.state.GroupPolicies[group] = previous
		} else {
			delete(s.state.GroupPolicies, group)
		}
		return err
	}
	return nil
}

// Policy returns the current fleet-wide policy revision.
func (s *Store) Policy() (PolicyDoc, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Policy == nil {
		return PolicyDoc{}, false
	}
	return clonePolicy(s.state.Policy), true
}

// PolicyFor returns the policy revision assigned to a device in the given group:
// the group's own policy when one is published, otherwise the fleet-wide policy.
func (s *Store) PolicyFor(group string) (PolicyDoc, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if group != "" {
		if p, ok := s.state.GroupPolicies[group]; ok && p != nil {
			return clonePolicy(p), true
		}
	}
	if s.state.Policy == nil {
		return PolicyDoc{}, false
	}
	return clonePolicy(s.state.Policy), true
}

// PolicyAssignments lists the fleet-wide policy first, then every group policy
// ordered by group name, for the console's read-only policy view.
func (s *Store) PolicyAssignments() []PolicyAssignment {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PolicyAssignment, 0, 1+len(s.state.GroupPolicies))
	if s.state.Policy != nil {
		out = append(out, PolicyAssignment{
			Revision:      s.state.Policy.Revision,
			SchemaVersion: s.state.Policy.SchemaVersion,
			PublishedAt:   s.state.Policy.PublishedAt,
		})
	}
	groups := make([]string, 0, len(s.state.GroupPolicies))
	for g, p := range s.state.GroupPolicies {
		if p != nil {
			groups = append(groups, g)
		}
	}
	sort.Strings(groups)
	for _, g := range groups {
		p := s.state.GroupPolicies[g]
		out = append(out, PolicyAssignment{
			Group:         g,
			Revision:      p.Revision,
			SchemaVersion: p.SchemaVersion,
			PublishedAt:   p.PublishedAt,
		})
	}
	return out
}

// PolicyByRevision returns the published policy with this revision, fleet-wide
// or for a group. Revisions are unique across streams, so at most one matches.
func (s *Store) PolicyByRevision(revision int64) (PolicyDoc, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Policy != nil && s.state.Policy.Revision == revision {
		return clonePolicy(s.state.Policy), true
	}
	for _, p := range s.state.GroupPolicies {
		if p != nil && p.Revision == revision {
			return clonePolicy(p), true
		}
	}
	return PolicyDoc{}, false
}

// JobState is the lifecycle state of an assigned job.
type JobState string

// JobState values. A result moves a job to its terminal state; there is no
// partial state, so an operator never reads a half-applied outcome.
const (
	JobPending   JobState = "pending"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
	JobCancelled JobState = "cancelled"
	// JobExpired is a pending job whose window closed without a result. It is
	// terminal like a result and is never dispatched again.
	JobExpired JobState = "expired"
)

// Job errors the API maps to a status of its own. A cancellation or result
// for work that is no longer pending is ErrJobClosed; work the server never
// assigned is ErrUnknownJob.
var (
	ErrUnknownJob = errors.New("unknown job")
	ErrJobClosed  = errors.New("job is no longer pending")
)

// jobExpiredAt reports whether a pending job's window has closed by now. A job
// stops being dispatchable at not_after (or at its deadline when no not_after
// was set), so that is when automatic expiry closes it.
func jobExpiredAt(j *Job, now time.Time) bool {
	closed := j.NotAfter
	if closed.IsZero() || (!j.Deadline.IsZero() && j.Deadline.Before(closed)) {
		closed = j.Deadline
	}
	return !closed.IsZero() && now.After(closed)
}

// Job is one unit of work assigned to a device.
type Job struct {
	ID          string        `json:"id"`
	DeviceID    string        `json:"device_id"`
	Kind        string        `json:"kind"`
	Profile     string        `json:"profile,omitempty"`
	NotBefore   time.Time     `json:"not_before"`
	NotAfter    time.Time     `json:"not_after"`
	Deadline    time.Time     `json:"deadline"`
	State       JobState      `json:"state"`
	CreatedAt   time.Time     `json:"created_at"`
	CompletedAt *time.Time    `json:"completed_at,omitempty"`
	Result      *v1.JobResult `json:"result,omitempty"`
}

// CreateJob records work for an enrolled device. Unknown devices are refused:
// a job that no agent can ever see would only look like a stuck queue.
func (s *Store) CreateJob(j Job) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if j.ID == "" || j.DeviceID == "" || j.Kind == "" {
		return Job{}, errors.New("a job needs an id, a device and a kind")
	}
	if _, ok := s.state.Devices[j.DeviceID]; !ok {
		return Job{}, fmt.Errorf("%w: %s", ErrUnknownDevice, j.DeviceID)
	}
	if _, dup := s.state.Jobs[j.ID]; dup {
		return Job{}, fmt.Errorf("job %s already exists", j.ID)
	}
	if j.State == "" {
		j.State = JobPending
	}
	stored := j
	s.state.Jobs[j.ID] = &stored
	if s.dir == "" {
		return stored, nil
	}
	if err := s.persist(); err != nil {
		delete(s.state.Jobs, j.ID)
		return Job{}, err
	}
	return stored, nil
}

// ExpireJobs closes pending work whose window has passed without a result. It
// returns how many jobs changed state; a repeated sweep writes nothing.
func (s *Store) ExpireJobs(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	type closedJob struct {
		id       string
		previous Job
	}
	var changed []closedJob
	for id, job := range s.state.Jobs {
		if job.State != JobPending || !jobExpiredAt(job, now) {
			continue
		}
		previous := *job
		at := now
		job.State = JobExpired
		job.CompletedAt = &at
		changed = append(changed, closedJob{id, previous})
	}
	if len(changed) == 0 || s.dir == "" {
		return len(changed), nil
	}
	if err := s.persist(); err != nil {
		for _, c := range changed {
			restored := c.previous
			s.state.Jobs[c.id] = &restored
		}
		return 0, err
	}
	return len(changed), nil
}

// CancelJob ends a pending job at an operator's request and returns it. Work
// that already has a result, has expired or was cancelled is refused, and a
// cancellation is persisted in the same write.
func (s *Store) CancelJob(id string, now time.Time) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	job, ok := s.state.Jobs[id]
	if !ok {
		return Job{}, fmt.Errorf("%w: %s", ErrUnknownJob, id)
	}
	if job.State != JobPending {
		return Job{}, fmt.Errorf("%w: job %s is already %s", ErrJobClosed, id, job.State)
	}
	if jobExpiredAt(job, now) {
		return Job{}, fmt.Errorf("%w: job %s has expired", ErrJobClosed, id)
	}
	previous := *job
	at := now
	job.State = JobCancelled
	job.CompletedAt = &at
	if s.dir != "" {
		if err := s.persist(); err != nil {
			restored := previous
			s.state.Jobs[id] = &restored
			return Job{}, err
		}
	}
	return *job, nil
}

// DueJobs returns the work a device may execute now: pending, inside its
// window and before its deadline. It only reads, so a sync still costs the one
// durable write its batch needs.
func (s *Store) DueJobs(deviceID string, now time.Time) []v1.Job {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]v1.Job, 0, len(s.state.Jobs))
	for _, job := range s.state.Jobs {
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
	sort.Slice(out, func(i, j int) bool {
		if out[i].NotBefore.Equal(out[j].NotBefore) {
			return out[i].ID < out[j].ID
		}
		return out[i].NotBefore.Before(out[j].NotBefore)
	})
	return out
}

// Assessor derives a device's server-side patch findings from its merged patch
// state. It reports false when no complete assessment could be made, which
// leaves the previous findings in place (ARCHITECTURE.md §6.1.4).
type Assessor func(*v1.PatchState) ([]v1.Finding, bool)

// Apply merges one validated sync batch into the store and returns the item ids
// it accepted and the ones it rejected with a reason. It is idempotent on
// item_id: replaying a batch is accepted again but changes nothing. A job result
// is accepted only for a job this store assigned to this device, so a result
// cannot close another device's work or invent an outcome.
//
// A batch is applied as a unit: either every item is merged, the device's
// assessment is recomputed and the document is persisted, or the store is left
// untouched and the error is returned. Assessment happens inside that single
// write, so one sync costs one durable write and a device's findings can never
// be persisted without the patch state they were derived from.
func (s *Store) Apply(req *v1.SyncRequest, received time.Time, assess Assessor) ([]string, []v1.RejectedItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Snapshot only the device this batch touches: a sync changes nothing else,
	// so a failed write restores one record instead of the whole fleet.
	uuid := req.Agent.UUID
	var previous *Device
	if s.dir != "" {
		if existing := s.state.Devices[uuid]; existing != nil {
			var err error
			if previous, err = cloneDevice(existing); err != nil {
				return nil, nil, err
			}
		}
	}
	previousJobs := map[string]*Job{}

	dev := s.device(uuid)
	accepted, rejected, err := applyBatch(dev, req, received, assess,
		func(id string) (*Job, error) {
			job, ok := s.state.Jobs[id]
			if !ok {
				return nil, nil
			}
			copied := *job
			return &copied, nil
		},
		func(job *Job) {
			if _, saved := previousJobs[job.ID]; !saved {
				previousJobs[job.ID] = s.state.Jobs[job.ID]
			}
			stored := *job
			s.state.Jobs[job.ID] = &stored
		},
	)
	if err != nil {
		if s.dir != "" {
			if previous != nil {
				s.state.Devices[uuid] = previous
			} else {
				delete(s.state.Devices, uuid)
			}
		}
		return nil, nil, err
	}

	if s.dir == "" {
		return accepted, rejected, nil
	}
	if err := s.persist(); err != nil {
		if previous != nil {
			s.state.Devices[uuid] = previous
		} else {
			delete(s.state.Devices, uuid)
		}
		for id, old := range previousJobs {
			if old == nil {
				delete(s.state.Jobs, id)
			} else {
				s.state.Jobs[id] = old
			}
		}
		return nil, nil, err
	}
	return accepted, rejected, nil
}

// Heartbeat records a lightweight liveness report for a device that already
// exists. It updates the last-seen time, reported agent fields and queue state
// but counts no sync and applies no items; an unknown device is refused rather
// than created from a heartbeat alone.
func (s *Store) Heartbeat(req *v1.HeartbeatRequest, received time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	uuid := req.Agent.UUID
	dev, ok := s.state.Devices[uuid]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownDevice, uuid)
	}
	var previous *Device
	if s.dir != "" {
		var err error
		if previous, err = cloneDevice(dev); err != nil {
			return err
		}
	}
	applyHeartbeat(dev, req, received)
	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		if previous != nil {
			s.state.Devices[uuid] = previous
		}
		return err
	}
	return nil
}

// applyHeartbeat merges one heartbeat into dev. Both store implementations use
// it so the JSON document and PostgreSQL record the same fields.
func applyHeartbeat(dev *Device, req *v1.HeartbeatRequest, received time.Time) {
	dev.Platform = req.Agent.Platform
	dev.Arch = req.Agent.Arch
	dev.AgentVersion = req.Agent.Version
	dev.Channel = req.Agent.Channel
	dev.ProtocolVersion = req.Protocol
	dev.PolicyRevision = req.Agent.PolicyRevision
	if req.Queue.Pressure != "" || req.Queue.Depth > 0 {
		queue := req.Queue
		dev.Queue = &queue
	}
	if dev.FirstSeen.IsZero() {
		dev.FirstSeen = received
	}
	dev.LastSeen = received
}

// applyBatch merges one validated sync batch into dev. getJob reads the job a
// result names and putJob records a completed job; both store implementations
// use this function so their rules cannot drift apart.
func applyBatch(dev *Device, req *v1.SyncRequest, received time.Time, assess Assessor, getJob func(id string) (*Job, error), putJob func(*Job)) ([]string, []v1.RejectedItem, error) {
	uuid := req.Agent.UUID
	dev.Platform = req.Agent.Platform
	dev.Arch = req.Agent.Arch
	dev.AgentVersion = req.Agent.Version
	dev.Channel = req.Agent.Channel
	dev.ProtocolVersion = req.Protocol
	dev.PolicyRevision = req.Agent.PolicyRevision
	if req.Queue.Pressure != "" || req.Queue.Depth > 0 {
		queue := req.Queue
		dev.Queue = &queue
	}
	if dev.FirstSeen.IsZero() {
		dev.FirstSeen = received
	}
	dev.LastSeen = received
	dev.Syncs++
	if dev.Seen == nil {
		dev.Seen = map[string]time.Time{}
	}

	accepted := make([]string, 0, req.TotalItems())
	rejected := make([]v1.RejectedItem, 0)
	apply := func(id string, fn func()) {
		if _, dup := dev.Seen[id]; dup {
			accepted = append(accepted, id)
			return
		}
		fn()
		dev.Seen[id] = received
		accepted = append(accepted, id)
	}

	for i := range req.Inventory {
		item := req.Inventory[i]
		apply(item.ItemID, func() {
			// Content-addressed: an unchanged snapshot keeps its position and
			// collection time instead of being rewritten every cycle.
			if dev.Inventory != nil && dev.Inventory.ContentHash == item.ContentHash {
				return
			}
			copied := item
			dev.Inventory = &copied
		})
	}

	for i := range req.Findings {
		f := req.Findings[i]
		apply(f.ItemID, func() {
			dev.upsertFinding(f, received)
		})
	}

	for i := range req.Patch {
		p := req.Patch[i]
		apply(p.ItemID, func() {
			// A later collection always supersedes an earlier one; an
			// out-of-order older item never overwrites newer state.
			if dev.Patch != nil && p.CollectedAt.Before(dev.Patch.CollectedAt) {
				return
			}
			copied := p
			dev.Patch = &copied
		})
	}

	for i := range req.JobResults {
		res := req.JobResults[i]
		if _, dup := dev.Seen[res.ItemID]; dup {
			accepted = append(accepted, res.ItemID)
			continue
		}
		job, err := getJob(res.JobID)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case job == nil || job.DeviceID != uuid:
			rejected = append(rejected, v1.RejectedItem{
				ItemID: res.ItemID, Code: protocol.CodeUnknownJob,
				Message: "no job with that id is assigned to this device",
			})
			continue
		case job.State != JobPending:
			rejected = append(rejected, v1.RejectedItem{
				ItemID: res.ItemID, Code: protocol.CodeJobAlreadyCompleted,
				Message: fmt.Sprintf("job %s is already %s", job.ID, job.State),
			})
			continue
		case jobExpiredAt(job, received):
			// The window closed before the result arrived, so the job is
			// expired rather than completed. Record that in the same write.
			at := received
			job.State = JobExpired
			job.CompletedAt = &at
			putJob(job)
			rejected = append(rejected, v1.RejectedItem{
				ItemID: res.ItemID, Code: protocol.CodeJobAlreadyCompleted,
				Message: fmt.Sprintf("job %s is already expired", job.ID),
			})
			continue
		}
		completed := received
		stored := res
		job.State = JobState(res.State)
		job.CompletedAt = &completed
		job.Result = &stored
		dev.JobResult = append(dev.JobResult, res)
		if len(dev.JobResult) > maxJobResults {
			dev.JobResult = dev.JobResult[len(dev.JobResult)-maxJobResults:]
		}
		dev.Seen[res.ItemID] = received
		accepted = append(accepted, res.ItemID)
		putJob(job)
	}

	for i := range req.Logs {
		l := req.Logs[i]
		apply(l.ItemID, func() {
			dev.Logs = append(dev.Logs, l)
			if len(dev.Logs) > maxLogs {
				dev.Logs = dev.Logs[len(dev.Logs)-maxLogs:]
			}
		})
	}

	dev.pruneSeen(received)

	if assess != nil && dev.Patch != nil {
		if findings, ok := assess(dev.Patch); ok {
			dev.replaceAssessment(findings)
		}
	}
	return accepted, rejected, nil
}

// cloneDevice deep-copies one device record so a failed write can put the
// previous version back.
func cloneDevice(d *Device) (*Device, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("snapshotting device: %w", err)
	}
	var out Device
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("restoring device snapshot: %w", err)
	}
	return &out, nil
}

// persist writes the document atomically: a complete temporary file is renamed
// over the real one, so a crash leaves either the old state or the new state.
func (s *Store) persist() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding state: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, "state-*.json")
	if err != nil {
		return fmt.Errorf("creating temporary state file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing temporary state file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing state file: %w", err)
	}
	if err := os.Rename(tmpName, s.path()); err != nil {
		return fmt.Errorf("replacing state file: %w", err)
	}
	return nil
}

// replaceAssessment swaps the device's server-side patch findings. Findings
// that are no longer reported are gone, because a complete assessment that does
// not name them says they no longer apply. first_seen is carried over so age and
// triage state survive a catalogue refresh (ARCHITECTURE.md §6.1.5).
//
// The caller only runs this for a complete assessment: an incomplete one must
// leave the previous findings in place (§6.1.4).
func (d *Device) replaceAssessment(findings []v1.Finding) {
	previous := make(map[string]Finding, len(d.Assessment))
	for _, f := range d.Assessment {
		previous[f.key()] = f
	}
	next := make([]Finding, 0, len(findings))
	for _, f := range findings {
		stored := Finding{
			Source:     f.Source,
			Identifier: f.Identifier,
			Severity:   f.Severity,
			State:      f.State,
			FirstSeen:  f.ObservedAt,
			LastSeen:   f.ObservedAt,
			Evidence:   f.Evidence,
		}
		if old, ok := previous[stored.key()]; ok && !old.FirstSeen.IsZero() {
			stored.FirstSeen = old.FirstSeen
		}
		next = append(next, stored)
	}
	d.Assessment = next
}

// key is the deduplication key for a stored finding.
func (f Finding) key() string { return string(f.Source) + "\x00" + f.Identifier }

// ErrTokenUsed is returned when an enrollment token has already enrolled a
// device. Tokens are single-use (AGENT_SPEC.md §4.2).
var ErrTokenUsed = errors.New("enrollment token has already been used")

// ErrUnknownDevice is returned when an operation names a device that never
// enrolled.
var ErrUnknownDevice = errors.New("device is not enrolled")

// ErrDeviceRevoked is returned when a certificate renewal is attempted for an
// identity an operator ended. Renewal never reverses a revocation.
var ErrDeviceRevoked = errors.New("device identity is revoked")

// Enrollment is one accepted enrollment: the identity the server issued, the
// token that authorised it and the agent that presented it.
type Enrollment struct {
	DeviceID  string
	TokenHash string
	Agent     v1.AgentInfo
	Identity  Identity
	// Group is the optional group the enrollment token scopes: the enrolled
	// device starts in it, which a rollout wave can then target by name.
	Group string
	// RequireApproval holds the enrolled device until an admin approves it.
	RequireApproval bool
}

// EnrollDevice records a newly issued identity and spends the enrollment token
// in one durable write, so a token cannot enroll two devices even if the
// process dies between the two facts.
func (s *Store) EnrollDevice(e Enrollment, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state.EnrollmentTokens == nil {
		s.state.EnrollmentTokens = map[string]TokenUse{}
	}
	if use, used := s.state.EnrollmentTokens[e.TokenHash]; used {
		return fmt.Errorf("%w (already used by device %s at %s)",
			ErrTokenUsed, use.DeviceID, use.UsedAt.Format(time.RFC3339))
	}
	if e.Group != "" && !validName(e.Group) {
		return fmt.Errorf("%w: %q", ErrInvalidGroup, e.Group)
	}

	var previous *Device
	if s.dir != "" {
		if existing := s.state.Devices[e.DeviceID]; existing != nil {
			var err error
			if previous, err = cloneDevice(existing); err != nil {
				return err
			}
		}
	}

	dev := s.device(e.DeviceID)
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
	s.state.EnrollmentTokens[e.TokenHash] = TokenUse{DeviceID: e.DeviceID, UsedAt: at}

	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		if previous != nil {
			s.state.Devices[e.DeviceID] = previous
		} else {
			delete(s.state.Devices, e.DeviceID)
		}
		delete(s.state.EnrollmentTokens, e.TokenHash)
		return err
	}
	return nil
}

// Identity returns the identity the server issued to a device.
func (s *Store) Identity(deviceID string) (Identity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.state.Devices[deviceID]
	if !ok || dev.Identity == nil {
		return Identity{}, false
	}
	return *dev.Identity, true
}

// RenewIdentity replaces the certificate material of an existing identity
// without changing the device id or the enrollment epoch. A revoked identity
// cannot be renewed: revocation is an operator decision, not something a
// renewal undoes.
func (s *Store) RenewIdentity(deviceID string, identity Identity, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.state.Devices[deviceID]
	if !ok || dev.Identity == nil {
		return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
	}
	if dev.Identity.Revoked() {
		return fmt.Errorf("%w: %s", ErrDeviceRevoked, deviceID)
	}
	if identity.Fingerprint == "" || identity.Serial == "" || identity.PublicKey == "" {
		return errors.New("a renewed identity needs a fingerprint, serial and public key")
	}
	previous := *dev.Identity
	next := identity
	next.Epoch = dev.Identity.Epoch
	next.RevokedAt = nil
	next.RevokedReason = ""
	if next.IssuedAt.IsZero() {
		next.IssuedAt = at.UTC()
	}
	dev.Identity = &next
	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		dev.Identity = &previous
		return err
	}
	return nil
}

// SetDeviceGroup records the group a device belongs to, which a rollout wave can
// target by name. An empty group removes it. The group is server-side metadata:
// an agent cannot choose it, so a device cannot move itself into a wave.
func (s *Store) SetDeviceGroup(deviceID, group string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if group != "" && !validName(group) {
		return "", fmt.Errorf("%w: %q", ErrInvalidGroup, group)
	}
	dev, ok := s.state.Devices[deviceID]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
	}
	previous := dev.Group
	dev.Group = group
	if s.dir == "" {
		return group, nil
	}
	if err := s.persist(); err != nil {
		dev.Group = previous
		return "", err
	}
	return group, nil
}

// ApproveDevice admits a device whose enrollment token required approval.
// Approving an already approved device is a no-op; a revoked identity cannot be
// approved.
func (s *Store) ApproveDevice(deviceID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.state.Devices[deviceID]
	if !ok || dev.Identity == nil {
		return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
	}
	if dev.Identity.Revoked() {
		return fmt.Errorf("%w: %s", ErrDeviceRevoked, deviceID)
	}
	if !dev.Identity.PendingApproval {
		return nil
	}
	previousPending := dev.Identity.PendingApproval
	previousAt := dev.Identity.ApprovedAt
	stamp := at.UTC()
	dev.Identity.PendingApproval = false
	dev.Identity.ApprovedAt = &stamp
	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		dev.Identity.PendingApproval = previousPending
		dev.Identity.ApprovedAt = previousAt
		return err
	}
	return nil
}

// Revoke ends a device's identity. The certificate stays on record, so the
// revocation is visible and auditable instead of the device simply vanishing.
func (s *Store) Revoke(deviceID, reason string, at time.Time) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.state.Devices[deviceID]
	if !ok || dev.Identity == nil {
		return time.Time{}, fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
	}
	if dev.Identity.RevokedAt != nil {
		return *dev.Identity.RevokedAt, nil
	}

	stamp := at.UTC()
	dev.Identity.RevokedAt = &stamp
	dev.Identity.RevokedReason = reason
	if s.dir == "" {
		return stamp, nil
	}
	if err := s.persist(); err != nil {
		dev.Identity.RevokedAt = nil
		dev.Identity.RevokedReason = ""
		return time.Time{}, err
	}
	return stamp, nil
}

func (s *Store) device(uuid string) *Device {
	dev, ok := s.state.Devices[uuid]
	if !ok {
		dev = &Device{UUID: uuid}
		s.state.Devices[uuid] = dev
	}
	return dev
}

func (d *Device) upsertFinding(f v1.Finding, at time.Time) {
	for i := range d.Findings {
		existing := &d.Findings[i]
		if existing.Source != f.Source || existing.Identifier != f.Identifier {
			continue
		}
		existing.Severity = f.Severity
		existing.State = f.State
		existing.LastSeen = f.ObservedAt
		if existing.FirstSeen.IsZero() {
			existing.FirstSeen = f.ObservedAt
		}
		if len(f.Evidence) > 0 {
			existing.Evidence = f.Evidence
		}
		return
	}
	d.Findings = append(d.Findings, Finding{
		Source:     f.Source,
		Identifier: f.Identifier,
		Severity:   f.Severity,
		State:      f.State,
		FirstSeen:  f.ObservedAt,
		LastSeen:   f.ObservedAt,
		Evidence:   f.Evidence,
	})
}

// openFindings counts findings the platform reports as unresolved, from both
// the agent's own findings and the server's patch assessment.
func (d *Device) openFindings() int {
	n := 0
	for _, f := range d.Findings {
		if f.State == v1.FindingOpen {
			n++
		}
	}
	for _, f := range d.Assessment {
		if f.State == v1.FindingOpen {
			n++
		}
	}
	for _, f := range d.VulnFindings {
		if f.State == v1.FindingOpen {
			n++
		}
	}
	return n
}

// pruneSeen keeps the idempotency ledger bounded, dropping the oldest entries
// first. The ledger is an optimisation; losing an entry cannot corrupt state.
func (d *Device) pruneSeen(now time.Time) {
	if len(d.Seen) <= maxSeenItems {
		return
	}
	ids := make([]string, 0, len(d.Seen))
	for id := range d.Seen {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return d.Seen[ids[i]].Before(d.Seen[ids[j]]) })
	for _, id := range ids[:len(ids)-maxSeenItems] {
		delete(d.Seen, id)
	}
}

// DeviceSummary is the read model used by the API and the console.
type DeviceSummary struct {
	UUID            string          `json:"uuid"`
	Group           string          `json:"group,omitempty"`
	Platform        string          `json:"platform"`
	Arch            string          `json:"arch"`
	AgentVersion    string          `json:"agent_version"`
	Channel         string          `json:"channel"`
	ProtocolVersion int             `json:"protocol_version"`
	PolicyRevision  int64           `json:"policy_revision"`
	Jobs            []JobView       `json:"jobs,omitempty"`
	FirstSeen       time.Time       `json:"first_seen"`
	LastSeen        time.Time       `json:"last_seen"`
	Syncs           int             `json:"syncs"`
	OS              *v1.OSInfo      `json:"os,omitempty"`
	SoftwareCount   int             `json:"software_count"`
	InventoryAt     *time.Time      `json:"inventory_at,omitempty"`
	Patch           *PatchSummary   `json:"patch,omitempty"`
	Queue           *v1.QueueState  `json:"queue,omitempty"`
	Findings        []Finding       `json:"findings,omitempty"`
	OpenFindings    int             `json:"open_findings"`
	Identity        *IdentityView   `json:"identity,omitempty"`
	Vuln            *VulnAssessment `json:"vulnerability_assessment,omitempty"`

	// Inventory is the raw snapshot for server-side vulnerability correlation;
	// it is never serialised into the API.
	Inventory *v1.InventoryItem `json:"-"`

	// Reported is the raw patch item, for the server's own assessment. It is
	// never serialised: the API exposes the verdict, not the raw report.
	Reported *v1.PatchState `json:"-"`
}

// IdentityView is the enrollment state reduced to what an operator needs first.
type IdentityView struct {
	Serial          string     `json:"serial"`
	IssuedAt        time.Time  `json:"issued_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	Epoch           int        `json:"epoch"`
	Revoked         bool       `json:"revoked"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	RevokedReason   string     `json:"revoked_reason,omitempty"`
	PendingApproval bool       `json:"pending_approval,omitempty"`
	ApprovedAt      *time.Time `json:"approved_at,omitempty"`
}

// JobView is an assigned job reduced to its lifecycle for the fleet view.
type JobView struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Profile     string            `json:"profile,omitempty"`
	State       JobState          `json:"state"`
	NotBefore   time.Time         `json:"not_before"`
	NotAfter    time.Time         `json:"not_after"`
	Deadline    time.Time         `json:"deadline"`
	CreatedAt   time.Time         `json:"created_at"`
	CompletedAt *time.Time        `json:"completed_at,omitempty"`
	ResultState v1.JobResultState `json:"result_state,omitempty"`
	ResultCode  string            `json:"result_code,omitempty"`
	ResultText  string            `json:"result_message,omitempty"`
}

// PatchSummary is the patch state reduced to what an operator needs first.
type PatchSummary struct {
	Kind               v1.PatchKind `json:"kind"`
	CollectedAt        time.Time    `json:"collected_at"`
	Installed          int          `json:"installed"`
	InstalledTruncated bool         `json:"installed_truncated"`
	Missing            int          `json:"missing"`
	PendingReboot      bool         `json:"pending_reboot"`
	Complete           bool         `json:"complete"`
	IncompleteReasons  []string     `json:"incomplete_reasons,omitempty"`
}

// Devices returns every device, newest sync first.
func (s *Store) Devices() []DeviceSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	jobs := make(map[string][]*Job, len(s.state.Devices))
	for _, job := range s.state.Jobs {
		jobs[job.DeviceID] = append(jobs[job.DeviceID], job)
	}
	out := make([]DeviceSummary, 0, len(s.state.Devices))
	for _, d := range s.state.Devices {
		out = append(out, summarizeDevice(d, jobs[d.UUID]))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].UUID < out[j].UUID
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

// summarizeDevice builds the read model for one device from its record and its
// jobs. Both store implementations use it, so their API answers are the same.
func summarizeDevice(d *Device, jobs []*Job) DeviceSummary {
	findings := make([]Finding, 0, len(d.Findings)+len(d.Assessment)+len(d.VulnFindings))
	findings = append(findings, d.Findings...)
	findings = append(findings, d.Assessment...)
	findings = append(findings, d.VulnFindings...)
	sum := DeviceSummary{
		UUID:            d.UUID,
		Group:           d.Group,
		Platform:        d.Platform,
		Arch:            d.Arch,
		AgentVersion:    d.AgentVersion,
		Channel:         d.Channel,
		ProtocolVersion: d.ProtocolVersion,
		PolicyRevision:  d.PolicyRevision,
		FirstSeen:       d.FirstSeen,
		LastSeen:        d.LastSeen,
		Syncs:           d.Syncs,
		Findings:        findings,
		OpenFindings:    d.openFindings(),
	}
	if inv := d.Inventory; inv != nil {
		sum.OS = inv.OS
		sum.SoftwareCount = len(inv.Software)
		at := inv.CollectedAt
		sum.InventoryAt = &at
		copyInv := *inv
		copyInv.Software = append([]v1.SoftwareItem(nil), inv.Software...)
		sum.Inventory = &copyInv
	}
	if d.Vuln != nil {
		v := *d.Vuln
		v.Reasons = append([]string(nil), d.Vuln.Reasons...)
		sum.Vuln = &v
	}
	if d.Queue != nil {
		queue := *d.Queue
		sum.Queue = &queue
	}
	for _, job := range jobs {
		if job.DeviceID != d.UUID {
			continue
		}
		view := JobView{
			ID: job.ID, Kind: job.Kind, Profile: job.Profile, State: job.State,
			NotBefore: job.NotBefore, NotAfter: job.NotAfter, Deadline: job.Deadline,
			CreatedAt: job.CreatedAt, CompletedAt: job.CompletedAt,
		}
		if job.Result != nil {
			view.ResultState = job.Result.State
			view.ResultCode = job.Result.Code
			view.ResultText = job.Result.Message
		}
		sum.Jobs = append(sum.Jobs, view)
	}
	sort.Slice(sum.Jobs, func(i, j int) bool {
		if sum.Jobs[i].CreatedAt.Equal(sum.Jobs[j].CreatedAt) {
			return sum.Jobs[i].ID < sum.Jobs[j].ID
		}
		return sum.Jobs[i].CreatedAt.Before(sum.Jobs[j].CreatedAt)
	})
	if ident := d.Identity; ident != nil {
		view := &IdentityView{
			Serial:          ident.Serial,
			IssuedAt:        ident.IssuedAt,
			ExpiresAt:       ident.ExpiresAt,
			Epoch:           ident.Epoch,
			Revoked:         ident.Revoked(),
			RevokedReason:   ident.RevokedReason,
			PendingApproval: ident.PendingApproval,
			ApprovedAt:      ident.ApprovedAt,
		}
		view.RevokedAt = ident.RevokedAt
		sum.Identity = view
	}
	if p := d.Patch; p != nil {
		reported := *p
		sum.Reported = &reported
		sum.Patch = &PatchSummary{
			Kind:               p.Kind,
			CollectedAt:        p.CollectedAt,
			Installed:          len(p.Installed),
			InstalledTruncated: p.InstalledTruncated,
			Missing:            len(p.Missing),
			PendingReboot:      p.PendingReboot,
			Complete:           p.Complete,
			IncompleteReasons:  p.IncompleteReasons,
		}
	}
	return sum
}

// Totals is the fleet-wide summary shown in the console header.
type Totals struct {
	Devices           int `json:"devices"`
	OpenFindings      int `json:"open_findings"`
	MissingPatches    int `json:"missing_patches"`
	IncompletePatches int `json:"incomplete_assessments"`
	PendingReboot     int `json:"pending_reboot"`
}

// Totals computes the fleet-wide counts. It reads the device records directly
// rather than building and sorting every summary.
func (s *Store) Totals() Totals {
	s.mu.Lock()
	defer s.mu.Unlock()

	devices := make([]*Device, 0, len(s.state.Devices))
	for _, d := range s.state.Devices {
		devices = append(devices, d)
	}
	return computeTotals(devices)
}

// computeTotals counts fleet-wide totals over the given device records.
func computeTotals(devices []*Device) Totals {
	var out Totals
	for _, d := range devices {
		out.Devices++
		out.OpenFindings += d.openFindings()
		if p := d.Patch; p != nil {
			out.MissingPatches += len(p.Missing)
			if !p.Complete {
				out.IncompletePatches++
			}
			if p.PendingReboot {
				out.PendingReboot++
			}
		}
	}
	return out
}
