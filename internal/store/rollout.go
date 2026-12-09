package store

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// DefaultChannel is the channel an agent that reports none belongs to, so an
// approval or a rollout gates a fleet with no policy-set channel instead of
// silently never applying to it.
const DefaultChannel = "stable"

// maxWaves bounds one rollout. A longer list is no longer a staged rollout an
// operator can read at a glance.
const maxWaves = 10

// RolloutState is the operator-controlled state of a rollout.
type RolloutState string

// RolloutState values.
const (
	// RolloutActive lets each wave start on its schedule.
	RolloutActive RolloutState = "active"
	// RolloutHalted withholds the release from every device, including the ones
	// whose wave has already started, and keeps the plan for a resume.
	RolloutHalted RolloutState = "halted"
	// RolloutCancelled ends the rollout. The channel's pointer then applies to
	// the whole channel again: a cancelled rollout gates nothing.
	RolloutCancelled RolloutState = "cancelled"
)

// Rollout errors the API maps to a status of its own rather than to a failure.
var (
	// ErrUnknownRollout is a decision about a rollout that does not exist.
	ErrUnknownRollout = errors.New("unknown rollout")
	// ErrNoApprovedRelease is a rollout planned for a channel with nothing
	// approved: there is no pointer for it to narrow.
	ErrNoApprovedRelease = errors.New("the channel has no approved release")
	// ErrRolloutInProgress is a second rollout for a channel that already has
	// one: two plans would gate the same devices against each other.
	ErrRolloutInProgress = errors.New("the channel already has a rollout in progress")
	// ErrRolloutFinished is a decision about a cancelled rollout, which is
	// final: a new plan is the way to roll the release out again.
	ErrRolloutFinished = errors.New("the rollout is cancelled")
)

// Wave is one stage of a rollout.
type Wave struct {
	// Percent is the share of the channel this wave covers, 1-100. Waves are
	// disjoint: a device belongs to the wave whose cumulative share contains its
	// bucket, so no device is counted or gated twice.
	Percent int `json:"percent"`
	// StartsAfter delays this wave from the rollout's StartsAt. A later wave
	// must start after the one before it.
	StartsAfter time.Duration `json:"starts_after"`
}

// Rollout is a staged plan for the release a channel already offers
// (AGENT_SPEC.md §9).
//
// It can only narrow the pointer: it names no release of its own and takes the
// channel's approved version and hash, so a rollout can withhold an update from
// the devices whose turn has not come but cannot offer anything an operator did
// not approve and the offline keys did not sign.
type Rollout struct {
	ID      string `json:"id"`
	Channel string `json:"channel"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	// StartsAt is when the first wave's window opens; every wave is offset from
	// it, so a plan never depends on when the request arrived.
	StartsAt  time.Time    `json:"starts_at"`
	Waves     []Wave       `json:"waves"`
	State     RolloutState `json:"state"`
	CreatedAt time.Time    `json:"created_at"`
	CreatedBy string       `json:"created_by,omitempty"`
}

// Validate reports whether a rollout plan can be recorded.
func (r Rollout) Validate() error {
	if r.ID == "" {
		return errors.New("a rollout needs an id")
	}
	if err := r.ValidatePlan(); err != nil {
		return err
	}
	if !validName(r.Version) {
		return fmt.Errorf("release %q is not a valid version string", r.Version)
	}
	if !validSHA256(r.SHA256) {
		return fmt.Errorf("rollout %s needs the release's SHA-256", r.ID)
	}
	switch r.State {
	case RolloutActive, RolloutHalted, RolloutCancelled:
	default:
		return fmt.Errorf("rollout state %q is not active, halted or cancelled", r.State)
	}
	return nil
}

// ValidatePlan reports whether the channel and waves can be carried out. It is
// what a request is checked against before the channel's release is read, so a
// malformed plan is refused without naming a release it does not have yet.
func (r Rollout) ValidatePlan() error {
	if !validName(r.Channel) {
		return fmt.Errorf("channel %q is not a valid channel name", r.Channel)
	}
	if len(r.Waves) == 0 {
		return errors.New("a rollout needs at least one wave")
	}
	if len(r.Waves) > maxWaves {
		return fmt.Errorf("a rollout has at most %d waves, got %d", maxWaves, len(r.Waves))
	}
	total := 0
	for i, w := range r.Waves {
		if w.Percent < 1 || w.Percent > 100 {
			return fmt.Errorf("wave %d covers %d%%, which is not between 1 and 100", i+1, w.Percent)
		}
		if w.StartsAfter < 0 {
			return fmt.Errorf("wave %d starts %s before the rollout", i+1, -w.StartsAfter)
		}
		if i > 0 && w.StartsAfter <= r.Waves[i-1].StartsAfter {
			return fmt.Errorf("wave %d must start after wave %d", i+1, i)
		}
		total += w.Percent
	}
	if total > 100 {
		return fmt.Errorf("the waves cover %d%% of the channel, which is more than all of it", total)
	}
	return nil
}

// rolloutBucket maps a device to a 0-99 bucket for one rollout. The rollout id
// is part of the input so two plans place a device in different positions, and
// the device cannot influence which wave it lands in.
func rolloutBucket(rolloutID, deviceID string) int {
	sum := sha256.Sum256([]byte(rolloutID + "\x00" + deviceID))
	return int(binary.BigEndian.Uint32(sum[:4]) % 100)
}

// waveIndex reports the wave a device belongs to, or -1 when the waves do not
// cover it (they total less than 100%).
func (r Rollout) waveIndex(deviceID string) int {
	bucket := rolloutBucket(r.ID, deviceID)
	ceiling := 0
	for i, w := range r.Waves {
		ceiling += w.Percent
		if bucket < ceiling {
			return i
		}
	}
	return -1
}

// MayInstall reports whether the rollout lets a device install its release now.
// A device outside every wave is untouched, so the pointer applies to it as it
// would without the plan.
func (r Rollout) MayInstall(deviceID string, now time.Time) bool {
	switch r.State {
	case RolloutCancelled:
		return true
	case RolloutHalted:
		return false
	}
	i := r.waveIndex(deviceID)
	if i < 0 {
		return true
	}
	return !now.Before(r.Waves[i].start(r.StartsAt))
}

// start is when a wave's window opens.
func (w Wave) start(startsAt time.Time) time.Time { return startsAt.Add(w.StartsAfter) }

// DeviceFailure is one device's reported update failure, kept with the device so
// failure review shows what the endpoint said instead of an invented outcome.
type DeviceFailure struct {
	DeviceID string    `json:"device_id"`
	At       time.Time `json:"at"`
	Message  string    `json:"message"`
}

// WaveProgress is one wave counted from what the devices reported.
type WaveProgress struct {
	Index       int
	Percent     int
	StartsAfter time.Duration
	StartsAt    time.Time
	Started     bool
	Complete    bool
	// Devices is the number of devices on the channel that belong to this wave,
	// Completed the number of those reporting the release, and Failed the ones
	// still on another version that reported an update error since it started.
	Devices   int
	Completed int
	Failed    []DeviceFailure
}

// RolloutStatus is a rollout seen against the fleet.
type RolloutStatus struct {
	// Superseded reports that the channel's pointer has moved on, so the plan
	// gates nothing: it must never install a release that is no longer approved.
	Superseded bool
	Waves      []WaveProgress
}

// CreateRollout records a staged plan for the channel's approved release. A
// channel with no approval has nothing to roll out, and a channel that already
// has an active plan is refused: two plans would gate the same devices against
// each other.
func (s *Store) CreateRollout(r Rollout, at time.Time) (Rollout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pointer, ok := s.state.Releases[r.Channel]
	if !ok || pointer.State != ReleaseApproved {
		return Rollout{}, fmt.Errorf("%w: %s", ErrNoApprovedRelease, r.Channel)
	}
	// The release comes from the pointer, never from the request, so a rollout
	// cannot name a version that was not approved for this channel.
	r.Version, r.SHA256 = pointer.Version, pointer.SHA256
	r.State = RolloutActive
	if r.StartsAt.IsZero() {
		r.StartsAt = at
	}
	r.StartsAt = r.StartsAt.UTC()
	r.CreatedAt = at.UTC()
	if err := r.Validate(); err != nil {
		return Rollout{}, err
	}
	for _, existing := range s.state.Rollouts {
		if existing.Channel == r.Channel && existing.State != RolloutCancelled {
			return Rollout{}, fmt.Errorf("%w: %s on %s", ErrRolloutInProgress, existing.ID, r.Channel)
		}
	}
	if s.state.Rollouts == nil {
		s.state.Rollouts = map[string]Rollout{}
	}
	if _, dup := s.state.Rollouts[r.ID]; dup {
		return Rollout{}, fmt.Errorf("rollout %s already exists", r.ID)
	}
	s.state.Rollouts[r.ID] = r
	if s.dir == "" {
		return r, nil
	}
	if err := s.persist(); err != nil {
		delete(s.state.Rollouts, r.ID)
		return Rollout{}, err
	}
	return r, nil
}

// SetRolloutState applies an operator's halt, resume or cancel. A cancelled
// rollout is final: a new plan is the way to roll the release out again.
func (s *Store) SetRolloutState(id string, state RolloutState) (Rollout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.state.Rollouts[id]
	if !ok {
		return Rollout{}, fmt.Errorf("%w: %s", ErrUnknownRollout, id)
	}
	switch state {
	case RolloutActive, RolloutHalted, RolloutCancelled:
	default:
		return Rollout{}, fmt.Errorf("rollout state %q is not active, halted or cancelled", state)
	}
	if r.State == RolloutCancelled {
		return Rollout{}, fmt.Errorf("%w: %s", ErrRolloutFinished, id)
	}
	if r.State == state {
		return r, nil
	}
	previous := r
	r.State = state
	s.state.Rollouts[id] = r
	if s.dir == "" {
		return r, nil
	}
	if err := s.persist(); err != nil {
		s.state.Rollouts[id] = previous
		return Rollout{}, err
	}
	return r, nil
}

// Rollout returns one recorded rollout.
func (s *Store) Rollout(id string) (Rollout, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.Rollouts[id]
	return r, ok
}

// Rollouts returns every rollout, newest first.
func (s *Store) Rollouts() []Rollout {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Rollout, 0, len(s.state.Rollouts))
	for _, r := range s.state.Rollouts {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// Progress counts a rollout's waves against the device records, so progress and
// failure review are what the fleet reported rather than what the server
// assumes.
func (s *Store) Progress(r Rollout, now time.Time) RolloutStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := RolloutStatus{Waves: make([]WaveProgress, len(r.Waves))}
	pointer, ok := s.state.Releases[r.Channel]
	out.Superseded = !ok || pointer.State != ReleaseApproved ||
		pointer.Version != r.Version || !strings.EqualFold(pointer.SHA256, r.SHA256)
	for i, w := range r.Waves {
		out.Waves[i] = WaveProgress{
			Index:       i,
			Percent:     w.Percent,
			StartsAfter: w.StartsAfter,
			StartsAt:    w.start(r.StartsAt),
			Started:     !now.Before(w.start(r.StartsAt)),
		}
	}

	for _, d := range s.state.Devices {
		channel := d.Channel
		if channel == "" {
			channel = DefaultChannel
		}
		if channel != r.Channel {
			continue
		}
		i := r.waveIndex(d.UUID)
		if i < 0 {
			continue
		}
		wave := &out.Waves[i]
		wave.Devices++
		if d.AgentVersion == r.Version {
			wave.Completed++
			continue
		}
		if failure, ok := updateFailure(d, wave.StartsAt); ok {
			wave.Failed = append(wave.Failed, DeviceFailure{
				DeviceID: d.UUID, At: failure.At, Message: failure.Message,
			})
		}
	}
	for i := range out.Waves {
		w := &out.Waves[i]
		w.Complete = w.Started && w.Completed == w.Devices
		sort.Slice(w.Failed, func(a, b int) bool { return w.Failed[a].DeviceID < w.Failed[b].DeviceID })
	}
	return out
}

// updateFailure is the latest update-module error a device logged at or after
// since: the endpoint's own report that its update did not succeed.
func updateFailure(d *Device, since time.Time) (v1.LogEntry, bool) {
	var out v1.LogEntry
	found := false
	for _, l := range d.Logs {
		if l.Module != "update" || l.Level != "error" || l.At.Before(since) {
			continue
		}
		if !found || l.At.After(out.At) {
			out, found = l, true
		}
	}
	return out, found
}
