package store

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// approvedFor approves version on a channel, which is what a rollout narrows.
func approvedFor(t *testing.T, s *Store, channel, version string, at time.Time) {
	t.Helper()
	if _, err := s.DecideRelease(Release{
		Channel: channel, Version: version, SHA256: testReleaseSHA, State: ReleaseApproved,
	}, at); err != nil {
		t.Fatalf("approving %s on %s: %v", version, channel, err)
	}
}

// deviceInWave returns a device id that the rollout places in wave want, and
// that no wave names explicitly.
func deviceInWave(t *testing.T, r Rollout, want int) string {
	t.Helper()
	for i := 0; i < 20000; i++ {
		id := "device-" + strconv.Itoa(i)
		if r.waveIndex(id, "") == want {
			return id
		}
	}
	t.Fatalf("no device id fell into wave %d", want+1)
	return ""
}

// A rollout is the channel pointer, narrowed: the first wave installs when its
// window opens, later waves wait for theirs, a halt withholds the release from
// everyone, and a cancel returns the channel to the plain pointer.
func TestRolloutWavesWithholdTheReleaseUntilEachOneStarts(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)

	roll, err := s.CreateRollout(Rollout{
		ID:      "r-1",
		Channel: "stable",
		Waves: []Wave{
			{Percent: 10},
			{Percent: 90, StartsAfter: time.Hour},
		},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	// The plan takes the approved release, not one of its own.
	if roll.Version != "0.3.0" || roll.SHA256 != testReleaseSHA || roll.State != RolloutActive {
		t.Fatalf("rollout = %+v, want the channel's approved release", roll)
	}

	early := deviceInWave(t, roll, 0)
	late := deviceInWave(t, roll, 1)
	if _, ok := s.ApprovedRelease("stable", early, now); !ok {
		t.Error("a device in the first wave was not offered the release when its wave started")
	}
	if _, ok := s.ApprovedRelease("stable", late, now); ok {
		t.Error("a device in the second wave was offered the release before it started")
	}
	if _, ok := s.ApprovedRelease("stable", late, now.Add(time.Hour)); !ok {
		t.Error("a device in the second wave was not offered the release when its wave started")
	}

	// A halt withholds the release even from a device whose wave has started,
	// and a resume puts the plan back on its schedule.
	if _, err := s.SetRolloutState("r-1", RolloutHalted); err != nil {
		t.Fatalf("halting: %v", err)
	}
	if _, ok := s.ApprovedRelease("stable", early, now.Add(2*time.Hour)); ok {
		t.Error("a halted rollout still offered the release")
	}
	if _, err := s.SetRolloutState("r-1", RolloutActive); err != nil {
		t.Fatalf("resuming: %v", err)
	}
	if _, ok := s.ApprovedRelease("stable", early, now.Add(2*time.Hour)); !ok {
		t.Error("a resumed rollout did not offer the release again")
	}

	// A cancel ends the plan: the channel pointer applies to every device.
	if _, err := s.SetRolloutState("r-1", RolloutCancelled); err != nil {
		t.Fatalf("cancelling: %v", err)
	}
	if _, ok := s.ApprovedRelease("stable", late, now); !ok {
		t.Error("a cancelled rollout still gated the channel")
	}
	if _, err := s.SetRolloutState("r-1", RolloutActive); err == nil {
		t.Error("a cancelled rollout was resumed")
	}
}

// A new approval moves the channel pointer on, so a plan for the previous
// release stops gating anything instead of installing an older version.
func TestRolloutStopsGatingWhenTheChannelApprovalMovesOn(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable",
		Waves: []Wave{{Percent: 10}, {Percent: 90, StartsAfter: time.Hour}},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	late := deviceInWave(t, roll, 1)

	approvedFor(t, s, "stable", "0.4.0", now)
	rel, ok := s.ApprovedRelease("stable", late, now)
	if !ok || rel.Version != "0.4.0" {
		t.Fatalf("release = %+v, ok %v; want the newly approved 0.4.0", rel, ok)
	}
	if status := s.Progress(roll, now); !status.Superseded {
		t.Error("the plan for 0.3.0 does not report that it was superseded")
	}
}

// A plan that cannot be carried out is refused before it is stored, and a
// channel gets one live plan at a time.
func TestRolloutIsValidated(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)

	if _, err := s.CreateRollout(Rollout{ID: "r-0", Channel: "stable", Waves: []Wave{{Percent: 100}}}, now); err == nil {
		t.Error("a rollout for a channel with no approval was accepted")
	}
	approvedFor(t, s, "stable", "0.3.0", now)

	cases := []struct {
		name string
		roll Rollout
	}{
		{"no waves", Rollout{ID: "r-1", Channel: "stable"}},
		{"a wave of nothing", Rollout{ID: "r-1", Channel: "stable", Waves: []Wave{{Percent: 0}}}},
		{"more than the channel", Rollout{ID: "r-1", Channel: "stable",
			Waves: []Wave{{Percent: 60}, {Percent: 60, StartsAfter: time.Hour}}}},
		{"a wave that starts with the one before it", Rollout{ID: "r-1", Channel: "stable",
			Waves: []Wave{{Percent: 50}, {Percent: 50}}}},
		{"a wave that starts backwards", Rollout{ID: "r-1", Channel: "stable",
			Waves: []Wave{{Percent: 50, StartsAfter: time.Hour}, {Percent: 50}}}},
		{"no channel", Rollout{ID: "r-1", Waves: []Wave{{Percent: 100}}}},
		{"too many waves", Rollout{ID: "r-1", Channel: "stable", Waves: elevenWaves()}},
		{"a negative window", Rollout{ID: "r-1", Channel: "stable",
			Waves: []Wave{{Percent: 50, Window: -time.Minute}}}},
		{"a window that closes after the next wave starts", Rollout{ID: "r-1", Channel: "stable",
			Waves: []Wave{{Percent: 50, Window: time.Hour}, {Percent: 50, StartsAfter: time.Minute}}}},
	}
	for _, tc := range cases {
		if _, err := s.CreateRollout(tc.roll, now); err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}
	if got := len(s.Rollouts()); got != 0 {
		t.Fatalf("%d rollouts were recorded for refused plans", got)
	}

	if _, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable", Waves: []Wave{{Percent: 100}},
	}, now); err != nil {
		t.Fatalf("a valid plan was refused: %v", err)
	}
	if _, err := s.CreateRollout(Rollout{
		ID: "r-2", Channel: "stable", Waves: []Wave{{Percent: 100}},
	}, now); err == nil {
		t.Error("a second live rollout on the same channel was accepted")
	}
}

func elevenWaves() []Wave {
	out := make([]Wave, 0, 11)
	for i := 0; i < 11; i++ {
		out = append(out, Wave{Percent: 1, StartsAfter: time.Duration(i) * time.Hour})
	}
	return out
}

// Progress is counted from what devices reported: a wave is complete only when
// every device in it reports the release, and a device that reported a failed
// update since the wave opened is listed for review.
func TestRolloutProgressCountsWhatTheFleetReported(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable", Waves: []Wave{{Percent: 100}},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}

	syncAs(t, s, "dev-done", "stable", "0.3.0", nil, now)
	// The endpoint says why it is still on the old build, which is the failure
	// review entry, so it is a log the fleet sent rather than a server guess.
	syncAs(t, s, "dev-failed", "stable", "0.2.0", []v1.LogEntry{{
		ItemID: "log-1", Level: "error", Module: "update", At: now,
		Message: "update check failed (release_not_approved): wrong release",
	}}, now)
	syncAs(t, s, "dev-waiting", "stable", "0.2.0", nil, now)
	// Another channel is not part of this rollout.
	syncAs(t, s, "dev-beta", "beta", "0.2.0", nil, now)

	// A failure logged before the wave opened does not count: it is not about
	// this release.
	if got := s.Progress(roll, now); len(got.Waves) != 1 {
		t.Fatalf("waves = %d, want 1", len(got.Waves))
	}

	status := s.Progress(roll, now)
	wave := status.Waves[0]
	if wave.Devices != 3 || wave.Completed != 1 {
		t.Errorf("wave = %d devices, %d completed; want 3 and 1", wave.Devices, wave.Completed)
	}
	if wave.Complete || !wave.Started {
		t.Errorf("wave started %v, complete %v; want started and not complete", wave.Started, wave.Complete)
	}
	if len(wave.Failed) != 1 || wave.Failed[0].DeviceID != "dev-failed" {
		t.Fatalf("failed = %+v, want dev-failed", wave.Failed)
	}
	if !strings.Contains(wave.Failed[0].Message, "release_not_approved") {
		t.Errorf("failure message = %q, want the endpoint's own report", wave.Failed[0].Message)
	}

	// The two devices still on the old build finish, so the wave completes.
	syncAs(t, s, "dev-failed", "stable", "0.3.0", nil, now.Add(time.Minute))
	syncAs(t, s, "dev-waiting", "stable", "0.3.0", nil, now.Add(time.Minute))
	wave = s.Progress(roll, now.Add(time.Minute)).Waves[0]
	if !wave.Complete || wave.Completed != 3 {
		t.Errorf("wave = %d of %d complete, complete %v; want all three", wave.Completed, wave.Devices, wave.Complete)
	}
	if len(wave.Failed) != 0 {
		t.Errorf("failed = %+v, want none once the device reports the release", wave.Failed)
	}
}

// A wave that has not opened yet is not complete, even with no devices in it,
// and a failed device in a later wave is not counted against an earlier one.
func TestRolloutProgressKeepsWavesApart(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable",
		Waves: []Wave{{Percent: 10}, {Percent: 90, StartsAfter: time.Hour}},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	late := deviceInWave(t, roll, 1)
	syncAs(t, s, late, "stable", "0.2.0", nil, now)

	status := s.Progress(roll, now)
	if len(status.Waves[1].Failed) != 0 {
		t.Errorf("a wave that has not started already lists failures: %+v", status.Waves[1].Failed)
	}
	if status.Waves[1].Devices != 1 || status.Waves[1].Started {
		t.Errorf("wave two = %+v, want one device and a window that has not opened", status.Waves[1])
	}
	if status.Waves[1].Complete {
		t.Error("a wave that has not started is reported complete")
	}
	if status.Waves[0].Complete != (status.Waves[0].Devices == 0) {
		t.Errorf("wave one = %+v, want it complete only when it holds no devices", status.Waves[0])
	}

	// The device reports the failed update once its own wave has opened.
	syncAs(t, s, late, "stable", "0.2.0", []v1.LogEntry{{
		ItemID: "log-1", Level: "error", Module: "update", At: now.Add(2 * time.Hour),
		Message: "update install failed",
	}}, now.Add(2*time.Hour))
	status = s.Progress(roll, now.Add(2*time.Hour))
	if len(status.Waves[1].Failed) != 1 || status.Waves[1].Failed[0].DeviceID != late {
		t.Errorf("failed = %+v, want the device once its wave opened", status.Waves[1].Failed)
	}
}

// A wave can name devices and groups instead of a share of the channel: the
// names decide first, so an explicit selection is not also placed by a bucket.
func TestRolloutTargetsDevicesAndGroupsExplicitly(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)

	syncAs(t, s, "dev-canary", "stable", "0.2.0", nil, now)
	syncAs(t, s, "dev-ring", "stable", "0.2.0", nil, now)
	for i := 0; i < 40; i++ {
		syncAs(t, s, "dev-fleet-"+strconv.Itoa(i), "stable", "0.2.0", nil, now)
	}
	if got, err := s.SetDeviceGroup("dev-ring", "ring-1"); err != nil || got != "ring-1" {
		t.Fatalf("SetDeviceGroup = %q, %v; want ring-1", got, err)
	}

	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable",
		Waves: []Wave{
			{Devices: []string{"dev-canary"}},
			{Groups: []string{"ring-1"}, StartsAfter: time.Minute},
			{Percent: 100, StartsAfter: 2 * time.Minute},
		},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	if strings.Join(roll.Waves[0].Devices, ",") != "dev-canary" || roll.Waves[0].Percent != 0 {
		t.Fatalf("wave one = %+v, want the canary named and no share", roll.Waves[0])
	}
	if strings.Join(roll.Waves[1].Groups, ",") != "ring-1" {
		t.Fatalf("wave two = %+v, want the ring named", roll.Waves[1])
	}

	// The named device installs with its wave, the group with its own, and the
	// rest of the channel with the share.
	fleet := deviceInWave(t, roll, 2)
	if _, ok := s.ApprovedRelease("stable", "dev-canary", now); !ok {
		t.Error("the wave that names the device did not offer it the release")
	}
	if _, ok := s.ApprovedRelease("stable", "dev-ring", now); ok {
		t.Error("a device in a group was offered the release before that wave started")
	}
	if _, ok := s.ApprovedRelease("stable", fleet, now.Add(time.Minute)); ok {
		t.Error("a device in the share was offered the release before that wave started")
	}
	if _, ok := s.ApprovedRelease("stable", "dev-ring", now.Add(time.Minute)); !ok {
		t.Error("the wave that names the group did not offer its devices the release")
	}
	if _, ok := s.ApprovedRelease("stable", fleet, now.Add(2*time.Minute)); !ok {
		t.Error("the share did not offer the release once its window opened")
	}

	// Progress counts the named device in its own wave, not in the share.
	status := s.Progress(roll, now)
	if status.Waves[0].Devices != 1 || status.Waves[1].Devices != 1 {
		t.Errorf("waves = %d and %d devices, want one each", status.Waves[0].Devices, status.Waves[1].Devices)
	}
}

// A wave that promotes on health waits at its window until the wave before it is
// complete and reported no failures, so a bad first wave stops the plan.
func TestRolloutWaitsForTheWaveBeforeItToBeHealthy(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	syncAs(t, s, "dev-first", "stable", "0.2.0", nil, now)
	syncAs(t, s, "dev-second", "stable", "0.2.0", nil, now)

	plan := func(id string) Rollout {
		return Rollout{
			ID: id, Channel: "stable",
			Waves: []Wave{
				{Devices: []string{"dev-first"}},
				{Devices: []string{"dev-second"}, PromoteOnHealth: true, StartsAfter: time.Minute},
			},
		}
	}
	roll, err := s.CreateRollout(plan("r-1"), now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	opened := now.Add(time.Minute)
	if _, ok := s.ApprovedRelease("stable", "dev-first", now); !ok {
		t.Error("the first wave was withheld while its window was open")
	}

	// The second wave's window is open but the first wave has not finished, so
	// it is blocked and its devices are withheld.
	if _, ok := s.ApprovedRelease("stable", "dev-second", opened); ok {
		t.Error("a wave was offered the release before the wave before it was healthy")
	}
	wave := s.Progress(roll, opened).Waves[1]
	if !wave.WindowOpen || !wave.Blocked || wave.Started {
		t.Fatalf("wave two = %+v, want its window open, blocked and not started", wave)
	}
	if s.Progress(roll, now).Waves[1].Blocked {
		t.Error("a wave whose window has not opened is reported blocked, not pending")
	}

	// The first wave reports the release, which promotes the second one.
	syncAs(t, s, "dev-first", "stable", "0.3.0", nil, opened)
	if _, ok := s.ApprovedRelease("stable", "dev-second", opened); !ok {
		t.Error("the second wave was not promoted when the first one completed")
	}
	if wave := s.Progress(roll, opened).Waves[1]; !wave.Started || wave.Blocked {
		t.Errorf("wave two = %+v, want it promoted", wave)
	}

	// A first wave that reports a failure holds the second one instead.
	if _, err := s.SetRolloutState("r-1", RolloutCancelled); err != nil {
		t.Fatalf("cancelling: %v", err)
	}
	syncAs(t, s, "dev-first", "stable", "0.2.0", []v1.LogEntry{{
		ItemID: "log-1", Level: "error", Module: "update", At: now.Add(time.Second),
		Message: "update install failed",
	}}, now.Add(time.Second))
	failed, err := s.CreateRollout(plan("r-2"), now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	status := s.Progress(failed, opened)
	if !status.Waves[1].Blocked {
		t.Error("a wave was promoted over a failure in the wave before it")
	}
	if len(status.Waves[0].Failed) != 1 {
		t.Errorf("wave one failures = %+v, want the device's own report", status.Waves[0].Failed)
	}
	if _, ok := s.ApprovedRelease("stable", "dev-second", opened); ok {
		t.Error("a failed first wave still offered the release to the second one")
	}
}

// A wave that reached nobody proves nothing about the release, so it does not
// promote the wave after it: a group that emptied after the plan was made must
// not pass as a canary that succeeded.
func TestRolloutDoesNotPromoteOverAWaveThatReachedNobody(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	syncAs(t, s, "dev-ring", "stable", "0.2.0", nil, now)
	syncAs(t, s, "dev-next", "stable", "0.2.0", nil, now)
	if _, err := s.SetDeviceGroup("dev-ring", "ring-1"); err != nil {
		t.Fatalf("SetDeviceGroup: %v", err)
	}
	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable",
		Waves: []Wave{
			{Groups: []string{"ring-1"}},
			{Devices: []string{"dev-next"}, PromoteOnHealth: true, StartsAfter: time.Minute},
		},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	// The ring empties before its wave opens.
	if _, err := s.SetDeviceGroup("dev-ring", ""); err != nil {
		t.Fatalf("clearing the group: %v", err)
	}

	opened := now.Add(time.Minute)
	status := s.Progress(roll, opened)
	if status.Waves[0].Devices != 0 || !status.Waves[0].Complete {
		t.Fatalf("wave one = %+v, want it complete over no device", status.Waves[0])
	}
	if !status.Waves[1].Blocked || status.Waves[1].Started {
		t.Errorf("wave two = %+v, want it held back by a wave that reached nobody", status.Waves[1])
	}
	if _, ok := s.ApprovedRelease("stable", "dev-next", opened); ok {
		t.Error("a wave that reached nobody still offered the release to the next one")
	}
}

// A wave's maintenance window has an end: once it closes, the wave stops
// offering the release and its progress says so. A wave with no window has no
// end.
func TestRolloutWaveStopsOfferingTheReleaseWhenItsWindowCloses(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable",
		Waves: []Wave{{Percent: 100, Window: 30 * time.Minute}},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	id := deviceInWave(t, roll, 0)
	syncAs(t, s, id, "stable", "0.2.0", nil, now)

	if _, ok := s.ApprovedRelease("stable", id, now); !ok {
		t.Error("the wave did not offer the release while its window was open")
	}
	if _, ok := s.ApprovedRelease("stable", id, now.Add(29*time.Minute)); !ok {
		t.Error("the wave stopped offering the release before its window closed")
	}
	if _, ok := s.ApprovedRelease("stable", id, now.Add(31*time.Minute)); ok {
		t.Error("the wave still offered the release after its window closed")
	}
	wave := s.Progress(roll, now.Add(31*time.Minute)).Waves[0]
	if !wave.WindowClosed || wave.Started {
		t.Errorf("wave = %+v, want its window closed and the wave no longer started", wave)
	}
	if want := now.Add(30 * time.Minute); !wave.WindowClosesAt.Equal(want) {
		t.Errorf("window closes at %s, want %s", wave.WindowClosesAt, want)
	}

	// A wave with no window keeps offering the release, which is what a schema 4
	// plan read after this change does.
	if _, err := s.SetRolloutState("r-1", RolloutCancelled); err != nil {
		t.Fatalf("cancelling: %v", err)
	}
	open, err := s.CreateRollout(Rollout{
		ID: "r-2", Channel: "stable", Waves: []Wave{{Percent: 100}},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	late := s.Progress(open, now.Add(90*24*time.Hour)).Waves[0]
	if late.WindowClosed || !late.WindowClosesAt.IsZero() {
		t.Errorf("wave = %+v, want a window with no end", late)
	}
}

// A wave that finished inside its window is still healthy once that window has
// closed, so the wave after it is promoted rather than held forever.
func TestRolloutPromotesAfterTheWaveBeforeClosedItsWindow(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	syncAs(t, s, "dev-first", "stable", "0.2.0", nil, now)
	syncAs(t, s, "dev-second", "stable", "0.2.0", nil, now)
	roll, err := s.CreateRollout(Rollout{
		ID: "r-1", Channel: "stable",
		Waves: []Wave{
			{Devices: []string{"dev-first"}, Window: time.Minute},
			{Devices: []string{"dev-second"}, PromoteOnHealth: true, StartsAfter: time.Hour},
		},
	}, now)
	if err != nil {
		t.Fatalf("CreateRollout: %v", err)
	}
	// The first wave's device installs inside the window, which then closes.
	syncAs(t, s, "dev-first", "stable", "0.3.0", nil, now.Add(time.Second))

	opened := now.Add(time.Hour)
	status := s.Progress(roll, opened)
	if !status.Waves[0].WindowClosed || status.Waves[1].Blocked {
		t.Fatalf("waves = %+v, want a closed first window and a promoted second wave", status.Waves)
	}
	if _, ok := s.ApprovedRelease("stable", "dev-second", opened); !ok {
		t.Error("a wave was not promoted over a wave that finished inside its window")
	}
}

// A plan that names a device or a group the channel does not have is refused at
// plan time, so a typo cannot become a wave that reaches nobody.
func TestRolloutRefusesTargetsTheChannelDoesNotHave(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	approvedFor(t, s, "stable", "0.3.0", now)
	approvedFor(t, s, "beta", "0.3.0", now)
	syncAs(t, s, "dev-stable", "stable", "0.2.0", nil, now)
	syncAs(t, s, "dev-beta", "beta", "0.2.0", nil, now)
	if _, err := s.SetDeviceGroup("dev-stable", "ring-1"); err != nil {
		t.Fatalf("SetDeviceGroup: %v", err)
	}
	if _, err := s.SetDeviceGroup("dev-stable", "not a group"); !errors.Is(err, ErrInvalidGroup) {
		t.Errorf("group name \"not a group\" = %v, want ErrInvalidGroup", err)
	}
	if _, err := s.SetDeviceGroup("dev-ghost", "ring-1"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("grouping an unknown device = %v, want ErrUnknownDevice", err)
	}

	cases := []struct {
		name  string
		waves []Wave
	}{
		{"a device that never synced", []Wave{{Devices: []string{"dev-ghost"}}}},
		{"a device on another channel", []Wave{{Devices: []string{"dev-beta"}}}},
		{"a group no device is in", []Wave{{Groups: []string{"ring-9"}}}},
		{"a device in two waves", []Wave{{Devices: []string{"dev-stable"}}, {
			Devices: []string{"dev-stable"}, StartsAfter: time.Minute}}},
		{"a group in two waves", []Wave{{Groups: []string{"ring-1"}}, {
			Groups: []string{"ring-1"}, StartsAfter: time.Minute}}},
		{"promotion on the first wave", []Wave{{Devices: []string{"dev-stable"}, PromoteOnHealth: true}}},
		{"a wave that names nothing", []Wave{{Percent: 0}}},
	}
	for i, tc := range cases {
		if _, err := s.CreateRollout(Rollout{
			ID: "r-" + strconv.Itoa(i), Channel: "stable", Waves: tc.waves,
		}, now); err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}
	if got := len(s.Rollouts()); got != 0 {
		t.Fatalf("%d rollouts were recorded for refused plans", got)
	}

	// Clearing the group takes the device out of the name, so a plan that
	// targets it is refused again.
	if _, err := s.SetDeviceGroup("dev-stable", ""); err != nil {
		t.Fatalf("clearing the group: %v", err)
	}
	if _, err := s.CreateRollout(Rollout{
		ID: "r-ok", Channel: "stable", Waves: []Wave{{Groups: []string{"ring-1"}}},
	}, now); !errors.Is(err, ErrRolloutTarget) {
		t.Errorf("a plan for a cleared group = %v, want ErrRolloutTarget", err)
	}
}

// syncAs records one sync for a device that reports channel at version, so a
// progress test describes what the fleet said rather than writing records by
// hand.
func syncAs(t *testing.T, s *Store, uuid, channel, version string, logs []v1.LogEntry, at time.Time) {
	t.Helper()
	req := &v1.SyncRequest{
		Protocol: 1,
		Agent: v1.AgentInfo{
			UUID: uuid, Version: version, Platform: "windows", Arch: "amd64", Channel: channel,
		},
		SentAt: at,
		Logs:   logs,
	}
	if _, _, err := s.Apply(req, at, nil); err != nil {
		t.Fatalf("syncing %s: %v", uuid, err)
	}
}
