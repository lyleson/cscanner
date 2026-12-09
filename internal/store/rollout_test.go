package store

import (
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

// deviceInWave returns a device id that the rollout places in wave want.
func deviceInWave(t *testing.T, r Rollout, want int) string {
	t.Helper()
	for i := 0; i < 20000; i++ {
		id := "device-" + strconv.Itoa(i)
		if r.waveIndex(id) == want {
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
