// Package audit writes the server's append-only audit trail.
//
// A record is a decision, not a page view: refused credentials and every
// administrative action are recorded, a successful read of the fleet is not. The
// console is several requests and a browser re-sends its credentials on each one,
// so a record per read would grow the file and flush it without saying anything
// the action records do not.
//
// Every record is one JSON object on its own line, appended to a single file
// opened with O_APPEND and flushed to disk before Append returns. Nothing in this
// package rewrites, truncates or deletes a record: the file only grows, which is
// what lets an operator answer who did what and when (SECURITY.md §3.4). The file
// lives in the data directory, so -backup archives it with the rest of the server
// state.
//
// Append-only is a property of how the file is written, not of the filesystem: an
// attacker with write access to the data directory could still edit it. Keeping
// the trail out of reach is the host's job (DEPLOYMENT.md §5).
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Actions recorded today.
const (
	// ActionAuthRefused is a request that presented credentials the server
	// refused, or could not check at all. The attempted user name is recorded;
	// the password never is.
	ActionAuthRefused = "auth.refused"
	// ActionAuthLocked is the moment an account or a peer address reached the
	// sign-in failure limit and was locked out. Attempts refused while that
	// cooldown holds are logged, not recorded: one record marks the decision, and
	// a flood of probes cannot fill the trail.
	ActionAuthLocked = "auth.locked"
	// ActionDeviceRevoke is a device identity being revoked.
	ActionDeviceRevoke = "device.revoke"
	// ActionDeviceApprove admits a device whose enrollment token required
	// operator approval, so it may sync (THREAT_MODEL.md TB6).
	ActionDeviceApprove = "device.approve"
	// ActionJobAssign is work being assigned to a device.
	ActionJobAssign = "job.assign"
	// ActionJobCancel ends a pending job before its window closes.
	ActionJobCancel = "job.cancel"
	// ActionDeviceGroup puts a device in a group, which a rollout wave targets
	// instead of a share of the channel (AGENT_SPEC.md §9).
	ActionDeviceGroup = "device.group"
	// ActionReleaseApprove is one release becoming a channel's install pointer.
	// The approval names the package hash, so the record says exactly which
	// artifact the fleet may install (AGENT_SPEC.md §9).
	ActionReleaseApprove = "release.approve"
	// ActionReleaseReject is the same decision refusing a release, which leaves
	// the channel with no install pointer.
	ActionReleaseReject = "release.reject"
	// ActionRolloutStart is a staged rollout being planned for a channel's
	// approved release (AGENT_SPEC.md §9).
	ActionRolloutStart = "rollout.start"
	// ActionRolloutHalt stops a rollout from reaching more devices.
	ActionRolloutHalt = "rollout.halt"
	// ActionRolloutResume continues a halted rollout on its schedule.
	ActionRolloutResume = "rollout.resume"
	// ActionRolloutCancel ends a rollout, which returns the channel to its
	// pointer for every device.
	ActionRolloutCancel = "rollout.cancel"
	// ActionVulnIntelRefresh forces an operator-triggered refresh of the
	// vulnerability intelligence feeds.
	ActionVulnIntelRefresh = "vuln_intel.refresh"
	// ActionFindingTriage acknowledges, accepts or reopens a vulnerability finding.
	ActionFindingTriage = "finding.triage"
	// ActionAccessRefused is a group-scoped operator account refused a
	// fleet-wide view or action outside its groups (SECURITY.md §3.4).
	ActionAccessRefused = "access.refused"
)

// Outcomes. Allowed means the server authorised the action and carried it out;
// a later failure is a second record with OutcomeFailed and the reason.
const (
	OutcomeAllowed = "allowed"
	OutcomeRefused = "refused"
	OutcomeFailed  = "failed"
	fileName       = "audit.jsonl"
)

// Event is one audit record. Actor is the operator account, empty when the
// request never authenticated as one.
type Event struct {
	Time      time.Time `json:"time"`
	Actor     string    `json:"actor,omitempty"`
	Role      string    `json:"role,omitempty"`
	Action    string    `json:"action"`
	Target    string    `json:"target,omitempty"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
	Remote    string    `json:"remote,omitempty"`
	RequestID string    `json:"request_id,omitempty"`
}

// Trail is the append-only audit store the server writes and reads. Log is the
// local JSON-lines file; Postgres is the shared database trail used when the
// server runs with -database-url.
type Trail interface {
	Append(Event) error
	Read(Query) (Result, error)
	Span() (time.Time, bool)
	Path() string
	Close() error
}

// Log is an open audit trail. It is safe for concurrent use: each record is one
// write under a mutex, so records never interleave.
type Log struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// Open creates the directory if needed and opens (or extends) the trail inside
// it. The file is 0600 inside a 0700 directory.
func Open(dir string) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the audit directory: %w", err)
	}
	path := filepath.Join(dir, fileName)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	return &Log{file: f, path: path}, nil
}

// Path is where the trail is written.
func (l *Log) Path() string { return l.path }

// Append writes one record and flushes it. A record that cannot be written is an
// error the caller must not ignore: an action the trail cannot account for is an
// action the server should not have taken.
func (l *Log) Append(ev Event) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encoding the audit record: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("writing %s: %w", l.path, err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("flushing %s: %w", l.path, err)
	}
	return nil
}

// Close closes the trail.
func (l *Log) Close() error { return l.file.Close() }
