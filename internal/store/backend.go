package store

import (
	"time"

	"cscanner/internal/protocol/v1"
)

// Backend is the live server's storage contract. Implementations must be safe
// for concurrent handlers. Enrollment consumes a token and records the device
// atomically. Apply must commit accepted items before acknowledging them and
// tolerate retries. Offline backup and restore stay outside request handling.
type Backend interface {
	// Dir is empty only for the in-memory store. Readiness probes durable stores.
	Dir() string
	Writable() error

	EnrollDevice(e Enrollment, at time.Time) error
	Identity(deviceID string) (Identity, bool)
	RenewIdentity(deviceID string, identity Identity, at time.Time) error
	Revoke(deviceID, reason string, at time.Time) (time.Time, error)
	ApproveDevice(deviceID string, at time.Time) error
	SetDeviceGroup(deviceID, group string) (string, error)
	Apply(req *v1.SyncRequest, received time.Time, assess Assessor) ([]string, []v1.RejectedItem, error)
	// Heartbeat records liveness and the reported queue for a device that has
	// already synced. It returns ErrUnknownDevice for an unknown device rather
	// than creating one from a heartbeat alone.
	Heartbeat(req *v1.HeartbeatRequest, received time.Time) error
	Devices() []DeviceSummary
	Totals() Totals
	ApplyVulnAssessment(deviceID string, in VulnAssessmentInput, at time.Time) error
	TriageVulnFinding(deviceID, identifier, action, actor, note string, at time.Time) (Finding, error)
	Policy() (PolicyDoc, bool)
	PolicyFor(group string) (PolicyDoc, bool)
	PolicyAssignments() []PolicyAssignment
	PolicyByRevision(revision int64) (PolicyDoc, bool)
	PublishPolicy(p PolicyDoc, at time.Time) error
	PublishGroupPolicy(p PolicyDoc, group string, at time.Time) error
	CreateJob(j Job) (Job, error)
	CancelJob(id string, now time.Time) (Job, error)
	ExpireJobs(now time.Time) (int, error)
	DueJobs(deviceID string, now time.Time) []v1.Job
	DecideRelease(r Release, at time.Time) (Release, error)
	ApprovedRelease(channel, deviceID string, now time.Time) (Release, bool)
	Releases() []Release
	CreateRollout(r Rollout, at time.Time) (Rollout, error)
	SetRolloutState(id string, state RolloutState) (Rollout, error)
	Rollout(id string) (Rollout, bool)
	Rollouts() []Rollout
	Progress(r Rollout, now time.Time) RolloutStatus
}

var _ Backend = (*Store)(nil)
