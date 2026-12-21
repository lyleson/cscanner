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

// deviceChannel is the channel a device belongs to: the one it reports, or the
// default when it reports none.
func deviceChannel(d *Device) string {
	if d.Channel == "" {
		return DefaultChannel
	}
	return d.Channel
}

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
	// ErrRolloutTarget is a plan that names a group the channel has no device
	// in, so the wave would silently reach nobody.
	ErrRolloutTarget = errors.New("the rollout names a target the channel does not have")
	// ErrInvalidGroup is a group name no wave could name, refused where the
	// group is set rather than where it is used.
	ErrInvalidGroup = errors.New("the group name is not valid")
)

// Wave is one stage of a rollout.
//
// A wave names the devices it covers in one of three ways, and a device belongs
// to the first wave that names it: by device id, by the group the device is in,
// or by the share of the channel whose bucket contains it. The three are
// disjoint in that order, so no device is counted or gated twice and a wave that
// names an explicit selection is not also decided by a hash.
type Wave struct {
	// Percent is the share of the channel this wave covers, 1-100. It may be 0
	// when the wave names devices or groups, which are selected explicitly.
	Percent int `json:"percent"`
	// Devices are the device ids this wave covers, whatever their group or
	// bucket. A device id appears in at most one wave of a plan.
	Devices []string `json:"devices,omitempty"`
	// Groups are the device groups this wave covers. A group appears in at most
	// one wave of a plan, so one device cannot be gated by two waves.
	Groups []string `json:"groups,omitempty"`
	// PromoteOnHealth holds this wave at its window until the wave before it has
	// completed a device with no failure, so a bad first wave stops the plan
	// instead of the next wave inheriting it (AGENTS.md §2.5). A wave before it
	// that reached no device proves nothing and does not promote it.
	PromoteOnHealth bool `json:"promote_on_health,omitempty"`
	// StartsAfter delays this wave from the rollout's StartsAt. A later wave
	// must start after the one before it.
	StartsAfter time.Duration `json:"starts_after"`
	// Window is how long, from the wave's start, it keeps offering the release
	// after it opens: a maintenance window with an end. Zero leaves the window
	// open until the plan is halted, cancelled or superseded. A wave held by
	// its health gate spends that time before it opens, so the window is
	// measured from the wave's scheduled start and does not move.
	Window time.Duration `json:"window,omitempty"`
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
	devices := map[string]int{}
	groups := map[string]int{}
	for i, w := range r.Waves {
		if w.Percent < 0 || w.Percent > 100 {
			return fmt.Errorf("wave %d covers %d%%, which is not between 0 and 100", i+1, w.Percent)
		}
		if w.Percent == 0 && len(w.Devices) == 0 && len(w.Groups) == 0 {
			return fmt.Errorf("wave %d names no devices, groups or share of the channel", i+1)
		}
		if w.StartsAfter < 0 {
			return fmt.Errorf("wave %d starts %s before the rollout", i+1, -w.StartsAfter)
		}
		if i > 0 && w.StartsAfter <= r.Waves[i-1].StartsAfter {
			return fmt.Errorf("wave %d must start after wave %d", i+1, i)
		}
		if w.Window < 0 {
			return fmt.Errorf("wave %d has a window of %s, which is not a length of time", i+1, -w.Window)
		}
		// Two waves must not offer the release at the same time: an overlapping
		// window would let a later wave follow a canary that has not finished.
		if w.Window > 0 && i+1 < len(r.Waves) && w.StartsAfter+w.Window > r.Waves[i+1].StartsAfter {
			return fmt.Errorf("wave %d's window closes after wave %d starts", i+1, i+2)
		}
		if i == 0 && w.PromoteOnHealth {
			return errors.New("wave 1 promotes on health but has no wave before it to wait for")
		}
		for _, id := range w.Devices {
			if !validName(id) {
				return fmt.Errorf("wave %d names %q, which is not a valid device id", i+1, id)
			}
			if seen, dup := devices[id]; dup {
				if seen == i {
					continue
				}
				return fmt.Errorf("device %s is in wave %d and wave %d", id, seen+1, i+1)
			}
			devices[id] = i
		}
		for _, g := range w.Groups {
			if !validName(g) {
				return fmt.Errorf("wave %d names %q, which is not a valid group name", i+1, g)
			}
			if seen, dup := groups[g]; dup {
				if seen == i {
					continue
				}
				return fmt.Errorf("group %s is in wave %d and wave %d", g, seen+1, i+1)
			}
			groups[g] = i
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

// targets reports whether this wave names the device itself or a group it
// belongs to. An explicit selection decides the wave before any share of the
// channel does.
func (w Wave) targets(deviceID, group string) bool {
	for _, id := range w.Devices {
		if id == deviceID {
			return true
		}
	}
	if group == "" {
		return false
	}
	for _, g := range w.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// waveIndex reports the wave a device belongs to, or -1 when no wave covers it:
// the first wave that names the device or its group, then the wave whose
// cumulative share contains the device's bucket. The device cannot influence
// which wave the share places it in, and an explicit selection cannot be
// overridden by it.
func (r Rollout) waveIndex(deviceID, group string) int {
	for i, w := range r.Waves {
		if w.targets(deviceID, group) {
			return i
		}
	}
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

// start is when a wave's window opens.
func (w Wave) start(startsAt time.Time) time.Time { return startsAt.Add(w.StartsAfter) }

// closes is when a wave's window shuts, or the zero time when it has no end.
func (w Wave) closes(startsAt time.Time) time.Time {
	if w.Window <= 0 {
		return time.Time{}
	}
	return w.start(startsAt).Add(w.Window)
}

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
	// PromoteOnHealth reports that the wave waits for the one before it, which
	// is why a wave whose window has opened can still be Blocked.
	PromoteOnHealth bool
	// Window is the length of the maintenance window, and WindowClosesAt when it
	// ends. Both are zero for a wave with no end.
	Window         time.Duration
	WindowClosesAt time.Time
	// WindowOpen reports that the clock has reached StartsAt, and WindowClosed
	// that it has also reached WindowClosesAt: the wave no longer offers the
	// release.
	WindowOpen   bool
	WindowClosed bool
	// Blocked reports a wave that may wait for the wave before it to become
	// healthy, and is held because that wave reached no device, is not complete
	// or reported a failure. Its devices are still withheld.
	Blocked bool
	// Started reports that the wave's window is open, its promotion gate, if any,
	// is met and its window has not closed: the devices in it may install the
	// release.
	Started  bool
	Complete bool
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
	// The targets are checked against the fleet here, so a plan that names a
	// device or a group the channel does not have is refused now instead of
	// becoming a wave that silently reaches nobody.
	if err := s.validateTargets(r); err != nil {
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
	return s.progressLocked(r, now)
}

// progressLocked is Progress under the store's lock, so that gating a device and
// showing an operator the same wave cannot disagree. Waves are counted in order
// because a wave that promotes on health is decided by the wave before it.
func (s *Store) progressLocked(r Rollout, now time.Time) RolloutStatus {
	pointer, ok := s.state.Releases[r.Channel]
	devices := make([]*Device, 0, len(s.state.Devices))
	for _, d := range s.state.Devices {
		devices = append(devices, d)
	}
	return computeProgress(r, devices, pointer, ok, now)
}

// computeProgress counts a rollout's waves against the given devices and the
// channel's release pointer. Both store implementations use it, so the JSON
// document and PostgreSQL cannot disagree about a wave's state.
func computeProgress(r Rollout, devices []*Device, pointer Release, hasPointer bool, now time.Time) RolloutStatus {
	out := RolloutStatus{Waves: make([]WaveProgress, len(r.Waves))}
	out.Superseded = !hasPointer || pointer.State != ReleaseApproved ||
		pointer.Version != r.Version || !strings.EqualFold(pointer.SHA256, r.SHA256)
	for i, w := range r.Waves {
		closes := w.closes(r.StartsAt)
		out.Waves[i] = WaveProgress{
			Index:           i,
			Percent:         w.Percent,
			StartsAfter:     w.StartsAfter,
			StartsAt:        w.start(r.StartsAt),
			PromoteOnHealth: w.PromoteOnHealth,
			Window:          w.Window,
			WindowClosesAt:  closes,
			WindowOpen:      !now.Before(w.start(r.StartsAt)),
			WindowClosed:    !closes.IsZero() && !now.Before(closes),
		}
	}

	buckets := make([][]*Device, len(r.Waves))
	for _, d := range devices {
		if deviceChannel(d) != r.Channel {
			continue
		}
		if i := r.waveIndex(d.UUID, d.Group); i >= 0 {
			buckets[i] = append(buckets[i], d)
		}
	}

	// gateMet carries the previous wave's own gate, so a wave that never opened
	// cannot promote the one after it by reporting devices that already run the
	// release.
	gateMet := true
	for i := range out.Waves {
		w := &out.Waves[i]
		nextGate := true
		if i > 0 && w.PromoteOnHealth {
			previous := out.Waves[i-1]
			// A wave that reached no device reports nothing about the release,
			// so it is not evidence that the next wave may follow: a group that
			// emptied must not pass as a canary. Only a wave that held a device,
			// completed it and reported no failure is healthy. The counts do not
			// depend on the clock, so a wave that finished inside its window is
			// still healthy once that window has closed.
			nextGate = gateMet && previous.WindowOpen && previous.Devices > 0 &&
				previous.Completed == previous.Devices && len(previous.Failed) == 0
		}
		w.Blocked = w.WindowOpen && !w.WindowClosed && !nextGate
		w.Started = w.WindowOpen && nextGate && !w.WindowClosed
		gateMet = nextGate
		for _, d := range buckets[i] {
			w.Devices++
			if d.AgentVersion == r.Version {
				w.Completed++
				continue
			}
			if failure, ok := updateFailure(d, w.StartsAt); ok {
				w.Failed = append(w.Failed, DeviceFailure{
					DeviceID: d.UUID, At: failure.At, Message: failure.Message,
				})
			}
		}
		w.Complete = w.Started && w.Completed == w.Devices
		sort.Slice(w.Failed, func(a, b int) bool { return w.Failed[a].DeviceID < w.Failed[b].DeviceID })
	}
	return out
}

// validateTargets refuses a plan that names a device or a group the channel does
// not have. A plan is made against a fleet an operator can see, so a name that
// matches nothing there is a mistake the store answers with an error.
func (s *Store) validateTargets(r Rollout) error {
	devices := make([]*Device, 0, len(s.state.Devices))
	for _, d := range s.state.Devices {
		devices = append(devices, d)
	}
	return validateTargetsAgainst(r, devices)
}

// validateTargetsAgainst is validateTargets over a fleet the caller loaded.
func validateTargetsAgainst(r Rollout, devices []*Device) error {
	byID := make(map[string]*Device, len(devices))
	groupOnChannel := map[string]bool{}
	for _, d := range devices {
		byID[d.UUID] = d
		if d.Group != "" {
			key := d.Group + "\x00" + deviceChannel(d)
			groupOnChannel[key] = true
		}
	}
	for i, w := range r.Waves {
		for _, id := range w.Devices {
			d, ok := byID[id]
			if !ok {
				return fmt.Errorf("%w: %s", ErrUnknownDevice, id)
			}
			if deviceChannel(d) != r.Channel {
				return fmt.Errorf("%w: device %s is on channel %s", ErrRolloutTarget, id, deviceChannel(d))
			}
		}
		for _, g := range w.Groups {
			if !groupOnChannel[g+"\x00"+r.Channel] {
				return fmt.Errorf("%w: wave %d names group %s, which no device on %s is in",
					ErrRolloutTarget, i+1, g, r.Channel)
			}
		}
	}
	return nil
}

// allowsInstall reports whether a live rollout lets one device install now. It
// reads the same progress the API shows, so a wave held back by the one before
// it withholds the release here as well. A device outside every wave is
// untouched, so the pointer applies to it as it would without the plan.
func (s *Store) allowsInstall(r Rollout, deviceID, group string, now time.Time) bool {
	return allowsInstallWithProgress(r, s.progressLocked(r, now), deviceID, group)
}

// allowsInstallWithProgress is allowsInstall over progress the caller computed.
func allowsInstallWithProgress(r Rollout, progress RolloutStatus, deviceID, group string) bool {
	switch r.State {
	case RolloutCancelled:
		return true
	case RolloutHalted:
		return false
	}
	i := r.waveIndex(deviceID, group)
	if i < 0 {
		return true
	}
	return i < len(progress.Waves) && progress.Waves[i].Started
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
