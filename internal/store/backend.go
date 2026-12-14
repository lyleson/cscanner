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
	Identity(deviceID string) (Identity, bool)
	SetDeviceGroup(deviceID, group string) (string, error)
	Devices() []DeviceSummary
	Revoke(deviceID, reason string, at time.Time) (time.Time, error)
	EnrollDevice(e Enrollment, at time.Time) error
	Totals() Totals
	CreateRollout(r Rollout, at time.Time) (Rollout, error)
	CreateJob(j Job) (Job, error)
	DueJobs(deviceID string, now time.Time) []v1.Job
	Apply(req *v1.SyncRequest, received time.Time, assess Assessor) ([]string, []v1.RejectedItem, error)
	DecideRelease(r Release, at time.Time) (Release, error)
	ApprovedRelease(channel, deviceID string, now time.Time) (Release, bool)
	Releases() []Release
	SetRolloutState(id string, state RolloutState) (Rollout, error)
	Rollout(id string) (Rollout, bool)
	Rollouts() []Rollout
	Progress(r Rollout, now time.Time) RolloutStatus

}

var _ Backend = (*Store)(nil)
