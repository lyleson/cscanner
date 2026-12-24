// Package v1 defines the CScanner agent protocol version 1 wire types.
//
// It is the single source of truth for the JSON contract described in
// AGENT_SPEC.md §6: the server and the agents both marshal and unmarshal these
// types, so a change here changes the contract for every supported agent.
// Breaking changes require a new subpackage (v2) and a new URL prefix.
//
// Every endpoint in the §6 surface has its request and response types here,
// added with its handler so the wire contract never drifts from running code.
package v1

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"cscanner/internal/audit"
)

// Version is the protocol version this package implements.
const Version = 1

// PathSync is the sync endpoint.
const PathSync = "/api/v1/sync"

// PathEnroll is the enrollment endpoint (AGENT_SPEC.md §4.2, §6.5).
const PathEnroll = "/api/v1/enroll"

// PathDevices is the operator read model of the fleet (AGENT_SPEC.md §6.2,
// ARCHITECTURE.md §4.4). The console renders the same view.
const PathDevices = "/api/v1/devices"

// PathIdentityRenew is the certificate renewal endpoint for an already
// enrolled agent (AGENT_SPEC.md §4.3). It requires the current certificate over
// mutual TLS and a signed envelope, never an enrollment token.
const PathIdentityRenew = "/api/v1/identity/renew"

// PathRevoke is the operator endpoint that revokes a device identity. It takes
// an operator account, never an agent certificate.
const PathRevoke = "/api/v1/admin/revoke"

// PathCRL is the Agent CA's certificate revocation list (AGENT_SPEC.md §4.3).
// It answers GET with DER X.509 signed by the Agent CA, listing revoked device
// certificate serials and their revocation times.
const PathCRL = "/api/v1/pki/crl"

// PathPolicyPrefix prefixes the policy fetch endpoint: GET /api/v1/policy/{revision}.
const PathPolicyPrefix = "/api/v1/policy/"

// PathJobs is the operator endpoint that assigns work to a device.
// PathJobPrefix prefixes one job: POST /api/v1/admin/jobs/{id}/cancel cancels
// it while it is still pending.
const (
	PathJobs      = "/api/v1/admin/jobs"
	PathJobPrefix = "/api/v1/admin/jobs/"
)

// PathUpdateChannel is the agent endpoint that returns the approved release
// pointer for the calling device's channel (AGENT_SPEC.md §6, §9). It is a read
// of the same pointer the sync response carries.
const PathUpdateChannel = "/api/v1/update/channel"

// UpdateChannelResponse is the body of GET /api/v1/update/channel. Channel is
// the channel the pointer was read for; Update is absent when the channel has
// no approved release, when its not_before has not arrived, or when a rollout
// withholds the release from this device.
type UpdateChannelResponse struct {
	Protocol   int              `json:"protocol"`
	ServerTime time.Time        `json:"server_time"`
	Channel    string           `json:"channel"`
	Update     *UpdateDirective `json:"update,omitempty"`
}

// PathDiagBundle is the optional, operator-requested support bundle upload
// endpoint (AGENT_SPEC.md §6, §10).
const PathDiagBundle = "/api/v1/diag/bundle"

// MaxItemsPerSync is the default number of item-bearing records an agent may
// submit in one sync batch (AGENT_SPEC.md §5, response limits §6.2).
const MaxItemsPerSync = 500

// MaxBatchBytes is the default request body ceiling for a sync batch.
const MaxBatchBytes = 8 << 20

// Severity is the finding severity vocabulary.
type Severity string

// Severity values.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	}
	return false
}

// Source is the finding source module.
type Source string

// Source values.
const (
	SourceVuln   Source = "vuln"
	SourcePatch  Source = "patch"
	SourceConfig Source = "config"
)

// Valid reports whether s is a known source.
func (s Source) Valid() bool {
	switch s {
	case SourceVuln, SourcePatch, SourceConfig:
		return true
	}
	return false
}

// FindingState is the triage state of a finding on the endpoint.
type FindingState string

// FindingState values.
const (
	FindingOpen      FindingState = "open"
	FindingResolved  FindingState = "resolved"
	FindingException FindingState = "exception"
)

// Valid reports whether s is a known finding state.
func (s FindingState) Valid() bool {
	switch s {
	case FindingOpen, FindingResolved, FindingException:
		return true
	}
	return false
}

// JobResultState is the terminal state of a job execution.
type JobResultState string

// JobResultState values.
const (
	JobSucceeded JobResultState = "succeeded"
	JobFailed    JobResultState = "failed"
	JobCancelled JobResultState = "cancelled"
)

// Valid reports whether s is a known job result state.
func (s JobResultState) Valid() bool {
	switch s {
	case JobSucceeded, JobFailed, JobCancelled:
		return true
	}
	return false
}

// Pressure describes local queue pressure (AGENT_SPEC.md §7.2).
type Pressure string

// Pressure values.
const (
	PressureNormal   Pressure = "normal"
	PressureSoft     Pressure = "soft"
	PressureOverHard Pressure = "pressure"
)

// AgentInfo identifies the agent build making a request.
type AgentInfo struct {
	UUID           string `json:"uuid"`
	Version        string `json:"version"`
	Platform       string `json:"platform"`
	Arch           string `json:"arch"`
	PolicyRevision int64  `json:"policy_revision"`
	Channel        string `json:"channel"`
}

// QueueState reports local queue depth and pressure so the server can see
// offline backlogs (AGENT_SPEC.md §7.2).
type QueueState struct {
	Depth    int        `json:"depth"`
	OldestAt *time.Time `json:"oldest_at,omitempty"`
	Pressure Pressure   `json:"pressure"`
}

// OSInfo describes the operating system of the endpoint.
//
// Release and Revision are optional and were added within protocol 1
// (COMPATIBILITY.md §4.1): a server that does not know them ignores them, and
// their absence means the value is unknown rather than empty.
type OSInfo struct {
	Name     string `json:"name"`
	Release  string `json:"release,omitempty"`
	Build    string `json:"build"`
	Revision string `json:"revision,omitempty"`
}

// PatchKind is the identifier namespace of the identifiers in a PatchState.
type PatchKind string

// PatchKind values. An omitted kind means PatchKindKB (AGENT_SPEC.md §6.4).
const (
	PatchKindKB      PatchKind = "kb"
	PatchKindPackage PatchKind = "package"
)

// Valid reports whether k is a known patch kind.
func (k PatchKind) Valid() bool {
	switch k {
	case PatchKindKB, PatchKindPackage:
		return true
	}
	return false
}

// SoftwareItem is one installed software entry in an inventory snapshot.
type SoftwareItem struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

// InventoryItem is one content-addressed inventory snapshot.
type InventoryItem struct {
	ItemID      string         `json:"item_id"`
	CollectedAt time.Time      `json:"collected_at"`
	ContentHash string         `json:"content_hash"`
	OS          *OSInfo        `json:"os,omitempty"`
	Software    []SoftwareItem `json:"software,omitempty"`
}

// Finding is one vulnerability, patch or configuration finding.
type Finding struct {
	ItemID     string            `json:"item_id"`
	Source     Source            `json:"source"`
	Identifier string            `json:"identifier"`
	Severity   Severity          `json:"severity"`
	ObservedAt time.Time         `json:"observed_at"`
	State      FindingState      `json:"state"`
	Evidence   map[string]string `json:"evidence,omitempty"`
}

// PatchState records missing and installed patch information for one device.
//
// The fields below the four original ones are optional and were added within
// protocol 1 (COMPATIBILITY.md §4.1); older agents omit them and their absence
// means "unknown", never "none". Complete defaults to false when omitted, so an
// old agent's state is treated as an unverified assessment rather than a clean
// one. The agent reports its update stack's verdict; supersedence and severity
// are applied server-side (ARCHITECTURE.md §6.1).
type PatchState struct {
	ItemID             string    `json:"item_id"`
	Kind               PatchKind `json:"kind,omitempty"`
	CollectedAt        time.Time `json:"collected_at"`
	OS                 *OSInfo   `json:"os,omitempty"`
	Products           []string  `json:"products,omitempty"`
	Installed          []string  `json:"installed,omitempty"`
	InstalledTruncated bool      `json:"installed_truncated,omitempty"`
	Missing            []string  `json:"missing,omitempty"`
	PendingReboot      bool      `json:"pending_reboot"`
	Complete           bool      `json:"complete,omitempty"`
	IncompleteReasons  []string  `json:"incomplete_reasons,omitempty"`
}

// JobResult reports the outcome of a server-assigned job.
type JobResult struct {
	ItemID     string         `json:"item_id"`
	JobID      string         `json:"job_id"`
	State      JobResultState `json:"state"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	Code       string         `json:"code,omitempty"`
	Message    string         `json:"message,omitempty"`
}

// LogEntry is a local log record forwarded to the server.
type LogEntry struct {
	ItemID  string    `json:"item_id"`
	Level   string    `json:"level"`
	Module  string    `json:"module"`
	At      time.Time `json:"at"`
	Message string    `json:"message"`
}

// UpdateState reports the agent's update subsystem state.
type UpdateState struct {
	Installed     string     `json:"installed"`
	LastAttempt   *time.Time `json:"last_attempt,omitempty"`
	LastResult    string     `json:"last_result,omitempty"`
	RollbackCount int        `json:"rollback_count"`
}

// EnrollRequest is the body of POST /api/v1/enroll (AGENT_SPEC.md §6.5).
//
// The agent proposes its local uuid for diagnostics only: the server issues the
// device id and returns it, so an agent can never choose the identity other
// devices and findings are attributed to. CSR is a PEM PKCS#10 request; the
// private key never leaves the endpoint.
type EnrollRequest struct {
	Protocol int       `json:"protocol"`
	Token    string    `json:"token"`
	Agent    AgentInfo `json:"agent"`
	CSR      string    `json:"csr"`
}

// EnrollResponse is the body returned by POST /api/v1/enroll.
type EnrollResponse struct {
	Protocol    int        `json:"protocol"`
	ServerTime  time.Time  `json:"server_time"`
	DeviceID    string     `json:"device_id"`
	Certificate string     `json:"certificate"`
	CA          string     `json:"ca"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Sync        SyncLimits `json:"sync"`
	// PolicyKey is the PEM public half of the server's policy signing key, which
	// the agent pins and uses to verify every policy revision (AGENT_SPEC.md
	// §8). It is additive within protocol 1: a server that does not sign policy
	// omits it, and the agent then refuses to apply policy at all rather than
	// trusting an unverifiable document.
	PolicyKey string `json:"policy_key,omitempty"`
}

// IdentityRenewRequest is the body of POST /api/v1/identity/renew. It is sent
// over the enrolled identity: mutual TLS with the current certificate and a
// signed envelope over the exact body. The server keeps the device id and
// issues a certificate for the new CSR key; the private key stays on the agent.
type IdentityRenewRequest struct {
	Protocol int       `json:"protocol"`
	Agent    AgentInfo `json:"agent"`
	CSR      string    `json:"csr"`
}

// Validate checks the structural fields the server needs before issuing.
func (r IdentityRenewRequest) Validate() error {
	if strings.TrimSpace(r.Agent.UUID) == "" {
		return errors.New("agent.uuid is required")
	}
	if strings.TrimSpace(r.CSR) == "" {
		return errors.New("csr is required")
	}
	return nil
}

// IdentityRenewResponse is the renewed certificate for the same device id.
type IdentityRenewResponse struct {
	Protocol    int        `json:"protocol"`
	ServerTime  time.Time  `json:"server_time"`
	DeviceID    string     `json:"device_id"`
	Certificate string     `json:"certificate"`
	CA          string     `json:"ca,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Sync        SyncLimits `json:"sync"`
}

// RevokeRequest is the body of POST /api/v1/admin/revoke.
type RevokeRequest struct {
	DeviceID string `json:"device_id"`
	Reason   string `json:"reason,omitempty"`
}

// RevokeResponse confirms a revocation.
type RevokeResponse struct {
	Protocol  int       `json:"protocol"`
	DeviceID  string    `json:"device_id"`
	RevokedAt time.Time `json:"revoked_at"`
}

// SyncRequest is the body of POST /api/v1/sync (AGENT_SPEC.md §6.1).
type SyncRequest struct {
	Protocol    int             `json:"protocol"`
	Agent       AgentInfo       `json:"agent"`
	SentAt      time.Time       `json:"sent_at"`
	Queue       QueueState      `json:"queue"`
	Inventory   []InventoryItem `json:"inventory,omitempty"`
	Findings    []Finding       `json:"findings,omitempty"`
	Patch       []PatchState    `json:"patch,omitempty"`
	JobResults  []JobResult     `json:"job_results,omitempty"`
	Logs        []LogEntry      `json:"logs,omitempty"`
	UpdateState *UpdateState    `json:"update_state,omitempty"`
}

// RejectedItem explains why the server refused a queued item. The agent keeps
// rejected items and retries with backoff (AGENT_SPEC.md §7.1).
type RejectedItem struct {
	ItemID  string `json:"item_id"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PolicyRef points at a policy revision the agent should fetch.
type PolicyRef struct {
	Revision      int64  `json:"revision"`
	SchemaVersion int    `json:"schema_version"`
	Signature     string `json:"signature"`
}

// JobKindCollect makes the agent collect inventory and patch state now. It is
// the only job kind this build assigns; a job kind an agent does not implement
// is never guessed at.
const JobKindCollect = "collect"

// Job is server-assigned work with an optional execution window.
type Job struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Profile   string    `json:"profile,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Deadline  time.Time `json:"deadline"`
}

// PolicyResponse is the body of GET /api/v1/policy/{revision} (AGENT_SPEC.md
// §8). Signature is the base64 Ed25519 signature over the canonical (compact)
// form of Document, made with the key whose public half the agent pinned at
// enrollment; the receiver verifies that form, so a JSON encoder that re-indents
// the document cannot invalidate the signature.
type PolicyResponse struct {
	Protocol      int             `json:"protocol"`
	Revision      int64           `json:"revision"`
	SchemaVersion int             `json:"schema_version"`
	Document      json.RawMessage `json:"document"`
	Signature     string          `json:"signature"`
}

// JobAssignRequest is the body of POST /api/v1/admin/jobs. It takes an operator
// token: assigning work is an administrative action. Omitted window fields take
// server defaults (not_before now, not_after one hour later, deadline at
// not_after).
type JobAssignRequest struct {
	DeviceID  string     `json:"device_id"`
	Kind      string     `json:"kind"`
	Profile   string     `json:"profile,omitempty"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	Deadline  *time.Time `json:"deadline,omitempty"`
}

// JobAssignResponse confirms one assigned job.
type JobAssignResponse struct {
	Protocol int `json:"protocol"`
	Job      Job `json:"job"`
}

// JobCancelRequest is the body of POST /api/v1/admin/jobs/{id}/cancel. An
// admin cancels a pending job before its window closes; the reason is recorded
// in the audit trail.
type JobCancelRequest struct {
	Reason string `json:"reason,omitempty"`
}

// JobCancelResponse confirms one cancelled job.
type JobCancelResponse struct {
	Protocol int       `json:"protocol"`
	JobID    string    `json:"job_id"`
	State    string    `json:"state"`
	ClosedAt time.Time `json:"closed_at"`
}

// PathReleases is the operator endpoint for release approvals (AGENT_SPEC.md
// §9). Reading it takes a viewer, deciding takes an admin.
const PathReleases = "/api/v1/admin/releases"

// PathRollouts is the operator endpoint for staged rollouts, and
// PathRolloutPrefix prefixes one rollout: GET or POST
// /api/v1/admin/rollouts/{id}. Reading takes a viewer, planning and changing
// state take an admin.
const (
	PathRollouts      = "/api/v1/admin/rollouts"
	PathRolloutPrefix = "/api/v1/admin/rollouts/"
)

// PathAudit is the operator endpoint that serves the append-only audit trail
// read-only. It is a read, so a viewer may use it; it appends nothing.
const PathAudit = "/api/v1/admin/audit"

// Vulnerability intelligence endpoints. Reading health takes a viewer; forcing
// a refresh and triaging a finding take an admin. They are server-side operator
// APIs and are never part of the agent protocol.
const (
	PathVulnIntel        = "/api/v1/admin/vuln-intel"
	PathVulnIntelRefresh = "/api/v1/admin/vuln-intel/refresh"
	PathFindings         = "/api/v1/admin/findings"
	// PathFindingsExport serves the merged per-device findings read-only, as
	// JSON (default) or CSV with ?format=csv. It is additive within protocol 1.
	PathFindingsExport = "/api/v1/admin/findings/export"
)

// FindingExport is one finding in the read-only export, flattened with the
// device it belongs to so a row names its endpoint without a join. The
// fields are additive within protocol 1.
type FindingExport struct {
	DeviceID     string            `json:"device_id"`
	Group        string            `json:"group,omitempty"`
	Platform     string            `json:"platform,omitempty"`
	OS           string            `json:"os,omitempty"`
	Source       Source            `json:"source"`
	Identifier   string            `json:"identifier"`
	Severity     Severity          `json:"severity"`
	State        FindingState      `json:"state"`
	FirstSeen    time.Time         `json:"first_seen"`
	LastSeen     time.Time         `json:"last_seen"`
	ResolvedAt   *time.Time        `json:"resolved_at,omitempty"`
	Acknowledged bool              `json:"acknowledged,omitempty"`
	Note         string            `json:"note,omitempty"`
	Reopens      int               `json:"reopens,omitempty"`
	CVSSScore    float64           `json:"cvss_score,omitempty"`
	KEV          bool              `json:"kev,omitempty"`
	Summary      string            `json:"summary,omitempty"`
	Evidence     map[string]string `json:"evidence,omitempty"`
}

// FindingsExportView is the body of GET /api/v1/admin/findings/export. The
// rows are sorted by device id, source and identifier so a diff of two
// exports is meaningful. CSV carries the same rows in the same order.
type FindingsExportView struct {
	Protocol   int             `json:"protocol"`
	ExportedAt time.Time       `json:"exported_at"`
	Findings   []FindingExport `json:"findings"`
}

// AuditRetentionView states the trail's retention rule and how far back the file
// reaches, so a reader of the answer does not have to guess either.
type AuditRetentionView struct {
	Policy string     `json:"policy"`
	Oldest *time.Time `json:"oldest,omitempty"`
}

// AuditView is the body of GET /api/v1/admin/audit. Records are newest first,
// exactly as they were written, so a page, a script and the CLI cannot disagree
// about what happened. Damaged counts lines that did not parse and Truncated
// reports a scan that stopped at its size bound; both are reported, never hidden.
type AuditView struct {
	Protocol  int                `json:"protocol"`
	Retention AuditRetentionView `json:"retention"`
	Records   []audit.Event      `json:"records"`
	Damaged   int                `json:"damaged"`
	Truncated bool               `json:"truncated"`
}

// PathDeviceGroup is the operator endpoint that puts a device in a group, which
// a rollout wave can target by name. It takes an admin account, never an agent
// certificate: a device cannot move itself into a wave.
const PathDeviceGroup = "/api/v1/admin/device-group"

// DeviceGroupRequest is the body of POST /api/v1/admin/device-group. An empty
// group removes the device from its group.
type DeviceGroupRequest struct {
	DeviceID string `json:"device_id"`
	Group    string `json:"group"`
}

// DeviceGroupResponse confirms the group a device is now in.
type DeviceGroupResponse struct {
	Protocol int    `json:"protocol"`
	DeviceID string `json:"device_id"`
	Group    string `json:"group"`
}

// PathDeviceApprove is the operator endpoint that approves an enrollment whose
// token required approval, so the device may sync. It takes an admin account,
// never an agent certificate.
const PathDeviceApprove = "/api/v1/admin/device-approve"

// DeviceApproveRequest is the body of POST /api/v1/admin/device-approve.
type DeviceApproveRequest struct {
	DeviceID string `json:"device_id"`
}

// DeviceApproveResponse confirms that a device is approved to sync.
type DeviceApproveResponse struct {
	Protocol   int       `json:"protocol"`
	DeviceID   string    `json:"device_id"`
	ApprovedAt time.Time `json:"approved_at"`
}

// UpdateDirective is the release an operator approved for the agent's channel.
// It is a pointer, not a trust decision: the agent still requires a verified TUF
// target and refuses anything that is not exactly this release at this hash
// (ARCHITECTURE.md §9). SHA256 was added within protocol 1 as an optional field,
// so an older server sends a directive as before. A directive without a hash
// matches nothing rather than approving whatever the origin publishes.
type UpdateDirective struct {
	Channel         string    `json:"channel"`
	Release         string    `json:"release"`
	SHA256          string    `json:"sha256,omitempty"`
	MetadataVersion int64     `json:"metadata_version"`
	NotBefore       time.Time `json:"not_before"`
}

// ReleaseDecisionRequest is the body of POST /api/v1/admin/releases: one
// operator decision about one release on one channel. State defaults to
// approved; an approval must name the package's SHA-256.
type ReleaseDecisionRequest struct {
	Channel   string     `json:"channel"`
	Release   string     `json:"release"`
	SHA256    string     `json:"sha256,omitempty"`
	State     string     `json:"state,omitempty"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// ReleaseView is one recorded decision as the API shows it.
type ReleaseView struct {
	Channel   string     `json:"channel"`
	Release   string     `json:"release"`
	SHA256    string     `json:"sha256,omitempty"`
	State     string     `json:"state"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	DecidedAt time.Time  `json:"decided_at"`
	DecidedBy string     `json:"decided_by,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// ReleaseDecisionResponse confirms one recorded decision.
type ReleaseDecisionResponse struct {
	Protocol int         `json:"protocol"`
	Release  ReleaseView `json:"release"`
}

// ReleaseListResponse is the body of GET /api/v1/admin/releases.
type ReleaseListResponse struct {
	Protocol int           `json:"protocol"`
	Releases []ReleaseView `json:"releases"`
}

// RolloutRequest is the body of POST /api/v1/admin/rollouts. It names the
// channel whose approved release is being rolled out; the version and hash come
// from that approval, so a rollout cannot offer a release that was not approved.
type RolloutRequest struct {
	Channel  string        `json:"channel"`
	Waves    []RolloutWave `json:"waves"`
	StartsAt *time.Time    `json:"starts_at,omitempty"`
}

// RolloutWave is one stage of a planned rollout. A wave covers its devices by id
// (DeviceIDs), by the group they are in (Groups), or by a share of the channel
// (Percent); an explicit selection decides first, so the three are disjoint.
// Percent may be 0 when the wave names devices or groups. PromoteOnHealth holds
// the wave at its window until the wave before it is complete with no failure.
// StartsAfterSeconds delays the wave from the rollout's start; waves are listed
// in order and start in order. WindowSeconds is how long the wave keeps offering
// the release after it opens; 0 leaves the window open until the plan is halted,
// cancelled or superseded, and a window must close before the next wave starts.
type RolloutWave struct {
	Percent            int      `json:"percent"`
	DeviceIDs          []string `json:"device_ids,omitempty"`
	Groups             []string `json:"groups,omitempty"`
	PromoteOnHealth    bool     `json:"promote_on_health,omitempty"`
	StartsAfterSeconds int      `json:"starts_after_seconds"`
	WindowSeconds      int      `json:"window_seconds"`
}

// RolloutStateRequest is the body of POST /api/v1/admin/rollouts/{id}: halt,
// resume or cancel one rollout. Reason is recorded in the audit trail.
type RolloutStateRequest struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// RolloutFailure is one device that reported a failed update during a wave.
type RolloutFailure struct {
	DeviceID string    `json:"device_id"`
	At       time.Time `json:"at"`
	Message  string    `json:"message"`
}

// RolloutWaveView is one wave's selection, schedule and progress. State is
// pending before its window opens, blocked while it waits for the wave before it
// to become healthy, active while devices still report another version, complete
// once all of them report the release, and closed once its maintenance window
// has shut and it no longer offers the release.
type RolloutWaveView struct {
	Percent            int              `json:"percent"`
	DeviceIDs          []string         `json:"device_ids,omitempty"`
	Groups             []string         `json:"groups,omitempty"`
	PromoteOnHealth    bool             `json:"promote_on_health,omitempty"`
	StartsAfterSeconds int              `json:"starts_after_seconds"`
	WindowSeconds      int              `json:"window_seconds"`
	StartsAt           time.Time        `json:"starts_at"`
	WindowClosesAt     *time.Time       `json:"window_closes_at,omitempty"`
	State              string           `json:"state"`
	Devices            int              `json:"devices"`
	Completed          int              `json:"completed"`
	Failed             []RolloutFailure `json:"failed,omitempty"`
}

// RolloutView is one rollout as the API shows it.
type RolloutView struct {
	ID        string    `json:"id"`
	Channel   string    `json:"channel"`
	Release   string    `json:"release"`
	SHA256    string    `json:"sha256"`
	State     string    `json:"state"`
	StartsAt  time.Time `json:"starts_at"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	// Superseded reports that the channel's pointer no longer offers this
	// release, so the plan is gating nothing.
	Superseded bool              `json:"superseded,omitempty"`
	Waves      []RolloutWaveView `json:"waves"`
}

// RolloutResponse is the body of one rollout and of the record it creates.
type RolloutResponse struct {
	Protocol int         `json:"protocol"`
	Rollout  RolloutView `json:"rollout"`
}

// RolloutListResponse is the body of GET /api/v1/admin/rollouts.
type RolloutListResponse struct {
	Protocol int           `json:"protocol"`
	Rollouts []RolloutView `json:"rollouts"`
}

// PathHeartbeat is the lightweight liveness endpoint (AGENT_SPEC.md §6). It
// reports liveness, health and queue depth without a batch, and is signed like
// sync when enrollment is enabled.
const PathHeartbeat = "/api/v1/heartbeat"

// HeartbeatRequest is the body of POST /api/v1/heartbeat. It carries the same
// AgentInfo and QueueState as a sync but no items; the server updates the
// device's last-seen time and reported queue without applying a batch.
type HeartbeatRequest struct {
	Protocol int        `json:"protocol"`
	Agent    AgentInfo  `json:"agent"`
	SentAt   time.Time  `json:"sent_at"`
	Queue    QueueState `json:"queue"`
}

// Validate checks the structural fields the server needs before recording.
func (r HeartbeatRequest) Validate() error {
	if strings.TrimSpace(r.Agent.UUID) == "" {
		return errors.New("agent.uuid is required")
	}
	return nil
}

// HeartbeatResponse is the body returned by POST /api/v1/heartbeat. It is
// deliberately small: no policy, jobs or update pointer are carried, because
// those arrive with the sync response.
type HeartbeatResponse struct {
	Protocol   int        `json:"protocol"`
	ServerTime time.Time  `json:"server_time"`
	Sync       SyncLimits `json:"sync"`
}

// SyncLimits tells the agent how to pace the next sync.
type SyncLimits struct {
	NextAfterSeconds int `json:"next_after_seconds"`
	MaxBatchItems    int `json:"max_batch_items"`
}

// Notice is a non-fatal server message, for example a deprecation warning.
type Notice struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// SyncResponse is the body returned by POST /api/v1/sync (AGENT_SPEC.md §6.2).
type SyncResponse struct {
	Protocol   int              `json:"protocol"`
	ServerTime time.Time        `json:"server_time"`
	Accepted   []string         `json:"accepted"`
	Rejected   []RejectedItem   `json:"rejected,omitempty"`
	Policy     *PolicyRef       `json:"policy,omitempty"`
	Jobs       []Job            `json:"jobs,omitempty"`
	Update     *UpdateDirective `json:"update,omitempty"`
	Sync       SyncLimits       `json:"sync"`
	Notices    []Notice         `json:"notices,omitempty"`
}

// DiagBundleRequest is the body of POST /api/v1/diag/bundle. It is an agent
// request: with enrollment enabled it arrives over mutual TLS with the issued
// certificate and a signed envelope, exactly like a sync. BundleBase64 is the
// redacted support bundle ZIP whose first member is manifest.json. The server
// never receives private keys, credentials or tokens because the agent redacts
// the bundle before it is sent.
type DiagBundleRequest struct {
	Protocol     int       `json:"protocol"`
	Agent        AgentInfo `json:"agent"`
	BundleBase64 string    `json:"bundle_base64"`
}

// Validate checks the structural fields the server needs before decoding.
func (r DiagBundleRequest) Validate() error {
	if strings.TrimSpace(r.Agent.UUID) == "" {
		return errors.New("agent.uuid is required")
	}
	if r.BundleBase64 == "" {
		return errors.New("bundle_base64 is required")
	}
	return nil
}

// DiagBundleResponse confirms a stored support bundle. ID is the server-side
// name; the file lives in the server's diag-bundles directory.
type DiagBundleResponse struct {
	Protocol int    `json:"protocol"`
	Stored   bool   `json:"stored"`
	ID       string `json:"id"`
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	Entries  int    `json:"entries"`
}

// ErrorResponse is the generic error body for protocol v1.
type ErrorResponse struct {
	Protocol int    `json:"protocol"`
	Error    string `json:"error"`
	Message  string `json:"message,omitempty"`
}

// IncompatibleAgentError is returned with HTTP 409 when the agent's protocol
// version is outside the server's support window (AGENT_SPEC.md §6.3). The
// server must never silently accept or ignore an unknown agent.
type IncompatibleAgentError struct {
	Protocol      int    `json:"protocol"`
	Error         string `json:"error"`
	Reason        string `json:"reason"`
	AgentProtocol int    `json:"agent_protocol"`
	Supported     []int  `json:"supported"`
	Action        string `json:"action"`
}
