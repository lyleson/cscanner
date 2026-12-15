//go:build linux

package update

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// e2eUnitDir is the runtime unit directory. systemd loads a unit written here
// after a daemon-reload, and /run is volatile, so even a killed harness cannot
// leave a unit behind beyond the next boot.
const e2eUnitDir = "/run/systemd/system"

// TestLinuxServiceEndToEnd drives the real systemd path: it installs a throwaway
// unit, starts and stops it, installs a new build and lets the agent restart its
// own unit, kills that build and watches systemd retry it into the agent's
// window-expiry rollback, lets a restarted build fail its self-test and roll
// itself back, leaves a build that cannot run at all in a failed unit and
// recovers from it, and finally lets one prove itself against a local sync server
// and update repository. Every unit state it observes is printed.
//
// Unlike the Windows harness there is no detached helper: restart_linux.go runs
// systemctl in the agent's own process, and systemd queues the restart job in
// the manager before the stop ends that process. The rollback phase is what
// proves the ordering, because the restored build only runs if the queued start
// survived the agent's death.
//
// It requires root on a systemd host and is skipped unless CSCANNER_E2E=1; run it
// with scripts/linux-service-e2e.sh, which checks both first.
func TestLinuxServiceEndToEnd(t *testing.T) {
	if os.Getenv(e2eEnv) != "1" {
		t.Skipf("set %s=1 as root on a systemd host (or run scripts/linux-service-e2e.sh) to exercise a real unit", e2eEnv)
	}
	if os.Geteuid() != 0 {
		t.Fatalf("installing a unit in %s and starting it requires root; run scripts/linux-service-e2e.sh", e2eUnitDir)
	}
	if err := e2eSystemdReady(); err != nil {
		t.Fatal(err)
	}

	root := e2eRepoRoot(t)
	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("creating the agent state directory: %v", err)
	}
	// Two builds: the installed 1.0.0 the unit runs, and the 2.0.0 target that
	// the install puts in its place.
	liveExe := filepath.Join(work, "installed", "cscanner-agent")
	nextExe := filepath.Join(work, "staged", "cscanner-agent")
	e2eBuildAgent(t, root, liveExe, "1.0.0")
	e2eBuildAgent(t, root, nextExe, "2.0.0")

	unit := fmt.Sprintf("cscanner-e2e-%d.service", os.Getpid())
	unitPath := filepath.Join(e2eUnitDir, unit)
	if _, err := os.Stat(unitPath); err == nil {
		// A previous run with the same pid was killed. The name is ours, so the
		// leftover is replaced rather than reused.
		_, _ = e2eSystemctl("stop", unit)
		if err := os.Remove(unitPath); err != nil {
			t.Fatalf("removing the leftover unit %s: %v", unitPath, err)
		}
		if out, err := e2eSystemctl("daemon-reload"); err != nil {
			t.Fatalf("reloading systemd after removing the leftover unit: %v: %s", err, out)
		}
		t.Logf("removed leftover unit %s", unit)
	}

	execStart := []string{
		liveExe,
		"-server", e2eUnreachable,
		"-state-dir", stateDir,
		"-service", unit,
		"-update-url", e2eUnreachable + "/updates",
		"-interval", "10s",
		"-collect=false",
	}
	// The cleanup is registered before the unit is written and loaded: a
	// daemon-reload that fails leaves the file behind even though the test stops
	// there, and cleanup is the only thing that runs afterwards.
	t.Cleanup(func() {
		// Stop before removing the unit and the directory it runs from. systemctl
		// stop waits for the stop job, so the process is gone afterwards and
		// nothing here needs a sleep.
		if out, err := e2eSystemctl("stop", unit); err != nil {
			t.Logf("stopping unit %s: %v: %s", unit, err, out)
		}
		_, _ = e2eSystemctl("reset-failed", unit)
		removed := false
		if err := os.Remove(unitPath); err == nil {
			removed = true
		} else if !os.IsNotExist(err) {
			t.Logf("removing unit %s: %v", unitPath, err)
		}
		if out, err := e2eSystemctl("daemon-reload"); err != nil {
			t.Logf("reloading systemd after removing %s: %v: %s", unit, err, out)
			return
		}
		if out, err := e2eSystemctl("show", "--property=LoadState", "--value", unit); err == nil {
			if state := strings.TrimSpace(out); state != "not-found" {
				t.Logf("warning: %s still loads as %q after removal", unit, state)
			}
		}
		if removed {
			t.Logf("removed unit %s", unit)
		}
	})
	policy := e2eShippedUnitPolicy(t)
	t.Logf("the packaged unit retries with Restart=%s, RestartSec=%s, StartLimitIntervalSec=%s",
		policy.Restart, policy.RestartSec, policy.StartLimitInterval)
	e2eWriteUnit(t, unitPath, execStart, policy, false)
	if out, err := e2eSystemctl("daemon-reload"); err != nil {
		t.Fatalf("loading unit %s: %v: %s", unit, err, out)
	}
	t.Logf("installed unit %s", unit)

	probe := &e2eUnitProbe{t: t, unit: unit, stateDir: stateDir}

	t.Log("=== phase 1: start, stop, start ===")
	e2eStartUnit(t, unit)
	e2eWait(t, probe, 60*time.Second, "the unit did not start the installed build", e2eRunningOn(probe, liveExe, nil))
	if got := e2eAgentVersion(t, liveExe); got != "1.0.0" {
		t.Fatalf("the image the unit starts from is %q, want the 1.0.0 build", got)
	}
	e2eStopUnit(t, unit)
	e2eWait(t, probe, 60*time.Second, "the unit did not stop", e2eInactive)
	e2eStartUnit(t, unit)
	e2eWait(t, probe, 60*time.Second, "the unit did not start again", e2eRunningOn(probe, liveExe, nil))

	t.Log("=== phase 2: install 2.0.0 and restart through systemctl ===")
	pidBefore := e2eUnitMainPID(t, unit)
	sum, size := e2eDigest(t, nextExe)
	installer := &Installer{LivePath: liveExe, StateDir: stateDir, Service: unit}
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/linux-amd64", Version: "2.0.0", SHA256: sum, Length: size,
		Path: nextExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the staged build: %v", err)
	}
	t.Logf("installed 2.0.0 over %s; the unit still runs the image it started", liveExe)
	restartsBefore := e2eAudit(stateDir)["restarted"]
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("restarting unit %s with systemctl: %v", unit, err)
	}
	// systemctl restart returns once the new process is started; the restarted
	// build records its start and audits it on the first sync. The origin is
	// unreachable, which is a transport failure and therefore not the build's
	// fault, so this restart is the one that is kept.
	e2eWait(t, probe, 2*time.Minute, "the restarted unit did not record and audit its start", e2eRunningOn(probe, liveExe, func() bool {
		return e2eAudit(stateDir)["restarted"] > restartsBefore
	}))
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the restarted unit runs %q, want 2.0.0", got)
	}
	if pid := e2eUnitMainPID(t, unit); pid == pidBefore {
		t.Fatalf("the unit still runs main PID %d, so the process was not replaced", pid)
	}
	if _, err := os.Stat(liveExe + ".previous"); err != nil {
		t.Fatalf("the retained previous build is missing: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "update", "restart.json"))
	if err != nil {
		t.Fatalf("reading the pending restart record: %v", err)
	}
	var rec restartRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decoding the pending restart record: %v", err)
	}
	if rec.Version != "2.0.0" || !strings.EqualFold(rec.SHA256, sum) {
		t.Fatalf("restart record = %s/%s, want 2.0.0/%s", rec.Version, rec.SHA256, sum)
	}
	if rec.StartedAt == nil {
		t.Fatal("the restarted build did not record its first start")
	}

	// Restart=on-failure is what keeps a crashed build from being left down, and
	// it retries the same image: the first process records the start, no later
	// start refreshes it, and the first start that finds the window gone restores
	// the retained build before it tries to sync. Nothing in this phase asks for a
	// start, so the supervisor is the only actor that can produce the rollback.
	t.Log("=== phase 3: systemd retries a crashed build into the agent's window-expiry rollback ===")
	crashExe := filepath.Join(work, "crash", "cscanner-agent")
	e2eBuildAgent(t, root, crashExe, "2.5.0")
	crashSum, crashSize := e2eDigest(t, crashExe)
	restartsBefore = e2eAudit(stateDir)["restarted"]
	rollbacksBefore := e2eAudit(stateDir)["rolled_back_after_restart"]
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/linux-amd64", Version: "2.5.0", SHA256: crashSum, Length: crashSize,
		Path: crashExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that will crash: %v", err)
	}
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("restarting unit %s into the build that will crash: %v", unit, err)
	}
	e2eWait(t, probe, 2*time.Minute, "the build that will crash did not record its start", e2eRunningOn(probe, liveExe, func() bool {
		return e2eAudit(stateDir)["restarted"] > restartsBefore
	}))
	// Crash-looping through the whole five-minute window is what would use it up in
	// production; the recorded start is moved back instead so the phase takes a
	// second. The kill, systemd's retry and the rollback are all real.
	e2eAgeRestart(t, stateDir, time.Hour)
	if out, err := e2eSystemctl("kill", "-s", "KILL", unit); err != nil {
		t.Fatalf("killing the process of unit %s: %v: %s", unit, err, out)
	}
	e2eWait(t, probe, 2*time.Minute, "systemd did not retry the crashed build into a rollback", e2eRunningOn(probe, liveExe, func() bool {
		return e2eAudit(stateDir)["rolled_back_after_restart"] > rollbacksBefore
	}))
	if !probe.saw("activating/auto-restart") {
		t.Fatalf("the unit never waited in auto-restart, so the supervisor did not retry the crashed build: states %s",
			strings.Join(probe.seen, " -> "))
	}
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the unit runs %q after the crash, want the retained 2.0.0", got)
	}
	e2eAssertAuditLine(t, stateDir, "rolled_back_after_restart", "2.5.0")
	// The retried process found the start timestamp already recorded, so it did not
	// earn a fresh window: one start for 2.5.0 and none for the retries.
	if n := e2eAudit(stateDir)["restarted"] - restartsBefore; n != 1 {
		t.Fatalf("the crashed build recorded %d starts, want only its first: a retry must not restart the clock", n)
	}

	// A build that fails its own self-test at install time never gets this far
	// (the install restores the retained binary at once). The post-restart
	// rollback is a build that passes at install time and cannot pass once it is
	// the running service, so phase 4 installs a healthy 3.0.0 and damages the
	// stored policy: the agent tolerates that (it warns and runs without a
	// policy) while its self-test refuses it. The damage is left in place; the
	// restored build ignores it the same way, and phase 6 removes it before
	// installing a build that must pass its own self-test.
	t.Log("=== phase 4: the restarted build fails its self-test and is rolled back ===")
	failExe := filepath.Join(work, "failed", "cscanner-agent")
	e2eBuildAgent(t, root, failExe, "3.0.0")
	failSum, failSize := e2eDigest(t, failExe)
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/linux-amd64", Version: "3.0.0", SHA256: failSum, Length: failSize,
		Path: failExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that fails its post-restart self-test: %v", err)
	}
	if got := e2eAgentVersion(t, liveExe); got != "3.0.0" {
		t.Fatalf("the live image after the second install is %q, want 3.0.0", got)
	}
	policyPath := filepath.Join(stateDir, "policy.json")
	if err := os.WriteFile(policyPath, []byte("{not a verified policy"), 0o600); err != nil {
		t.Fatalf("damaging the stored policy: %v", err)
	}
	restartsBefore = e2eAudit(stateDir)["restarted"]
	rollbacksBefore = e2eAudit(stateDir)["rolled_back_after_restart"]
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("starting the build that fails its post-restart self-test: %v", err)
	}
	// The failing build audits its start, refuses itself and asks systemd for the
	// restart while it is the running image. The phase passes only once the unit
	// is running the restored binary's inode: a queued start that died with the
	// agent's control group would leave the failed process in place.
	e2eWait(t, probe, 2*time.Minute, "the failing build was not rolled back and restarted", e2eRunningOn(probe, liveExe, func() bool {
		events := e2eAudit(stateDir)
		return events["restarted"] > restartsBefore && events["rolled_back_after_restart"] > rollbacksBefore
	}))

	// The failed bytes are aside, the retained build is live and running, and
	// the rollback is in the audit log naming the build it blamed.
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the live image after the rollback is %q, want the retained 2.0.0", got)
	}
	if got := e2eAgentVersion(t, liveExe+".failed"); got != "3.0.0" {
		t.Fatalf("the binary moved aside by the rollback is %q, want 3.0.0", got)
	}
	if _, err := os.Stat(liveExe + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("the retained image was not consumed by the rollback: %v", err)
	}
	e2eAssertAuditLine(t, stateDir, "rolled_back_after_restart", "3.0.0")
	if _, err := os.Stat(filepath.Join(stateDir, "update", "restart.json")); !os.IsNotExist(err) {
		t.Fatalf("the rolled-back build's restart record survived: %v", err)
	}

	// The refused bytes are persisted, which is what stops the next update check
	// from installing, rolling back and installing the same build forever.
	st := e2eUpdateState(stateDir)
	if st.FailedVersion != "3.0.0" || !strings.EqualFold(st.FailedSHA256, failSum) {
		t.Fatalf("refused build = %q/%q, want 3.0.0/%s", st.FailedVersion, st.FailedSHA256, failSum)
	}
	// Nothing offered the refused build again in this harness, so a reinstall
	// would come from the endpoint itself: settle, then check it did not happen.
	time.Sleep(time.Second)
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the refused build was installed again: the live image is %q", got)
	}
	if active, sub, err := e2eUnitState(unit); err != nil || active != "active" || sub != "running" {
		t.Fatalf("the restored unit is not running after the rollback: %s/%s, %v", active, sub, err)
	}

	// The other failure is the untidy one: the installed build passes the
	// install-time self-test and then cannot run at all, so the unit never comes
	// back. No part of the endpoint can roll that back - the only code that could
	// is the build that will not start - so what has to hold is that systemd
	// retried it, gave up, and left the retained binary for the documented operator
	// recovery. This phase then performs that recovery.
	t.Log("=== phase 5: the installed build cannot run at all ===")
	// An exiting build is retried by Restart=on-failure; the start limit is what
	// ends those retries instead of letting them run forever, and a unit that used
	// it up is failed, which is the state the operator finds. The limit is set for
	// this phase only: a normal phase starts the unit many times inside the window
	// it counts.
	e2eWriteUnit(t, unitPath, execStart, policy, true)
	if out, err := e2eSystemctl("daemon-reload"); err != nil {
		t.Fatalf("reloading the unit with its start limit: %v: %s", err, out)
	}
	// Earlier phases also started the unit. Count only this phase's attempts.
	if out, err := e2eSystemctl("reset-failed", unit); err != nil {
		t.Fatalf("resetting the start counter: %v: %s", err, out)
	}
	deadExe := filepath.Join(work, "dead", "cscanner-agent")
	e2eBuildDeadAgent(t, deadExe)
	deadSum, deadSize := e2eDigest(t, deadExe)
	startsBefore := e2eAudit(stateDir)["restarted"]
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/linux-amd64", Version: "3.5.0", SHA256: deadSum, Length: deadSize,
		Path: deadExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that cannot run: %v", err)
	}
	t.Log("installed 3.5.0: it answered -selftest, so the install is accepted; only a start runs it")
	if err := installer.Restart(context.Background()); err != nil {
		// systemctl reports the start job's failure when it is judged before this
		// returns; either way the unit state below is the evidence.
		t.Logf("systemctl restart reported: %v", err)
	}
	e2eWait(t, probe, 2*time.Minute, "the unit did not fail after the build that cannot run", func(active, _ string) bool {
		return active == "failed"
	})
	if !probe.saw("activating/auto-restart") {
		t.Fatalf("systemd did not retry the build that cannot run: states %s", strings.Join(probe.seen, " -> "))
	}
	if n := e2eAudit(stateDir)["restarted"] - startsBefore; n != 0 {
		t.Fatalf("the build that cannot run recorded %d starts", n)
	}
	if _, err := os.Stat(liveExe + ".previous"); err != nil {
		t.Fatalf("the retained binary the recovery needs is missing: %v", err)
	}
	// The record still naming the dead build is what proves the install was never
	// taken as verified: verifying clears it, so a verified restart could not
	// leave one behind.
	raw, err = os.ReadFile(filepath.Join(stateDir, "update", "restart.json"))
	if err != nil {
		t.Fatalf("the install of the build that cannot run was dropped instead of kept for recovery: %v", err)
	}
	rec = restartRecord{}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decoding the pending restart record: %v", err)
	}
	if rec.Version != "3.5.0" || !strings.EqualFold(rec.SHA256, deadSum) {
		t.Fatalf("restart record = %s/%s, want 3.5.0/%s", rec.Version, rec.SHA256, deadSum)
	}
	result := e2eUnitProperty(t, unit, "Result")
	if result == "" || result == "success" {
		t.Fatalf("the failed unit reports Result=%q, want the build's failure (exit-code or start-limit-hit)", result)
	}
	t.Logf("unit failed: Result=%s, ExecMainStatus=%s", result, e2eUnitProperty(t, unit, "ExecMainStatus"))

	// The documented recovery: the operator puts the retained binary back. The
	// unit has to be reset as well, because systemd refuses to start one that has
	// used up its start limit. The stale record is left in place on purpose: the
	// restored build has to drop it as superseded instead of reporting itself
	// verified against a hash it does not have.
	if err := os.Rename(liveExe+".previous", liveExe); err != nil {
		t.Fatalf("restoring the retained binary: %v", err)
	}
	if out, err := e2eSystemctl("reset-failed", unit); err != nil {
		t.Fatalf("resetting the failed unit %s: %v: %s", unit, err, out)
	}
	e2eStartUnit(t, unit)
	e2eWait(t, probe, 60*time.Second, "the restored unit did not drop the stale restart record", e2eRunningOn(probe, liveExe, func() bool {
		return e2eAudit(stateDir)["restart_superseded"] > 0
	}))
	if _, err := os.Stat(filepath.Join(stateDir, "update", "restart.json")); !os.IsNotExist(err) {
		t.Fatalf("the superseded restart record survived: %v", err)
	}
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the recovered unit runs %q, want the retained 2.0.0", got)
	}

	// Phases 1-5 point the unit at an unreachable server, where a restart can
	// never complete a sync. This phase gives a restarted build a server and an
	// update origin it can reach, which is the other outcome of a restart: the
	// record is cleared instead of the build being rolled back.
	t.Log("=== phase 6: the restarted build completes a sync and clears its restart record ===")
	// Phase 4 damaged the stored policy on purpose. The restored build ignores
	// it, but the build installed here has to pass its own -selftest at install
	// time, so the damage goes before that.
	if err := os.Remove(policyPath); err != nil {
		t.Fatalf("removing the damaged policy: %v", err)
	}
	verifiedExe := filepath.Join(work, "verified", "cscanner-agent")
	e2eBuildAgent(t, root, verifiedExe, "4.0.0")
	syncURL, caFile, updateOrigin, rootFile, updateRepo := e2eLocalOrigins(t, work, verifiedExe, "4.0.0")
	// The unit was installed against the unreachable origin. Rewrite its command
	// line so the build that starts next can reach both loopback origins; the
	// change takes effect on the restart the install performs.
	execStart = []string{
		liveExe,
		"-server", syncURL,
		"-server-ca", caFile,
		"-state-dir", stateDir,
		"-service", unit,
		"-update-url", updateOrigin,
		"-tuf-root", rootFile,
		"-interval", "10s",
		"-collect=false",
	}
	e2eWriteUnit(t, unitPath, execStart, policy, false)
	if out, err := e2eSystemctl("daemon-reload"); err != nil {
		t.Fatalf("reloading the unit before the verified restart: %v: %s", err, out)
	}
	t.Logf("unit now syncs with %s and updates from %s", syncURL, updateOrigin)

	verifiedSum, verifiedSize := e2eDigest(t, verifiedExe)
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/linux-amd64", Version: "4.0.0", SHA256: verifiedSum, Length: verifiedSize,
		Path: verifiedExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that must prove itself: %v", err)
	}
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("restarting unit %s into the verified build: %v", unit, err)
	}
	// restart_verified is audited before the update check runs, so the check is
	// waited for too: its state is what proves the repository was fetched. The
	// last read is kept for the assertions below.
	var upd State
	e2eWait(t, probe, 2*time.Minute, "the restarted build did not complete a sync and verify its update origin", e2eRunningOn(probe, liveExe, func() bool {
		upd = e2eUpdateState(stateDir)
		return e2eAudit(stateDir)["restart_verified"] > 0 && upd.TargetsVersion > 0
	}))
	if got := e2eAgentVersion(t, liveExe); got != "4.0.0" {
		t.Fatalf("the verified unit runs %q, want 4.0.0", got)
	}
	e2eAssertAuditLine(t, stateDir, "restart_verified", "4.0.0")
	// The repository publishes the bytes that are already installed, so a check
	// that proves itself must not fetch them: a download here would mean the
	// agent installed the target again rather than verifying what it runs.
	if n := updateRepo.downloads.Load(); n != 0 {
		t.Fatalf("the verified restart downloaded the target %d times; the agent installed instead of proving the running build", n)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "update", "restart.json")); !os.IsNotExist(err) {
		t.Fatalf("the verified build's restart record survived: %v", err)
	}
	// The update client writes its state only after verifying the repository, so
	// the role versions are the evidence that the signed metadata was fetched and
	// trusted; the installed record is the target this build proved itself on.
	if upd.RootVersion < 1 || upd.TimestampVersion < 1 || upd.SnapshotVersion < 1 || upd.TargetsVersion < 1 {
		t.Fatalf("the update repository was not verified: %+v", upd)
	}
	if upd.InstalledVersion != "4.0.0" || !strings.EqualFold(upd.InstalledSHA256, verifiedSum) {
		t.Fatalf("update state records installed %q/%q, want 4.0.0/%s",
			upd.InstalledVersion, upd.InstalledSHA256, verifiedSum)
	}

	if raw, err := os.ReadFile(filepath.Join(stateDir, "update", "audit.log")); err == nil {
		t.Logf("audit log:\n%s", strings.TrimSpace(string(raw)))
	}
}

// e2eUnitProbe prints each unit state it observes. systemctl's job queue means a
// stop requested during a start is applied in order rather than refused, so the
// printed sequence is the manager's ordering, not the agent's.
type e2eUnitProbe struct {
	t        *testing.T
	unit     string
	stateDir string
	last     string
	seen     []string
}

func (p *e2eUnitProbe) observe(active, sub string) {
	label := active
	if sub != "" && sub != active {
		label = active + "/" + sub
	}
	if label == p.last {
		return
	}
	p.last = label
	p.seen = append(p.seen, label)
	p.t.Logf("unit %s -> %s", p.unit, label)
}

// saw reports whether the probe observed the given state label. The supervisor's
// own retry is only visible as the auto-restart state, so a phase that depends on
// it checks that it was seen rather than inferring it from the outcome.
func (p *e2eUnitProbe) saw(label string) bool {
	for _, s := range p.seen {
		if s == label {
			return true
		}
	}
	return false
}

// e2eWait polls the unit until want reports true, printing every state it
// observes so a failure names the sequence the manager produced.
func e2eWait(t *testing.T, p *e2eUnitProbe, timeout time.Duration, what string, want func(active, sub string) bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		active, sub, err := e2eUnitState(p.unit)
		if err != nil {
			t.Fatal(err)
		}
		p.observe(active, sub)
		if want(active, sub) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s within %s: unit states %s, audit events %v",
				what, timeout, strings.Join(p.seen, " -> "), e2eKeys(e2eAudit(p.stateDir)))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// e2eRunningOn is the condition the phases wait for: the unit runs the given
// image and proof, when given, holds. The image check is the same inode
// comparison the rollback depends on, so a unit still running the replaced
// binary never passes.
func e2eRunningOn(p *e2eUnitProbe, image string, proof func() bool) func(active, sub string) bool {
	return func(active, sub string) bool {
		return active == "active" && sub == "running" && e2eUnitRuns(p.unit, image) &&
			(proof == nil || proof())
	}
}

// e2eInactive is the condition a stop is waited for.
func e2eInactive(active, _ string) bool { return active == "inactive" }

// e2eUnitRuns reports whether the unit's main process is the given file. The
// installed path is replaced by an install and consumed by a rollback, so the
// inode is what proves which build the manager is running.
func e2eUnitRuns(unit, image string) bool {
	out, err := e2eSystemctl("show", "--property=MainPID", "--value", unit)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || pid <= 0 {
		return false
	}
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	want, err := os.Stat(image)
	if err != nil {
		return false
	}
	return os.SameFile(running, want)
}

func e2eUnitMainPID(t *testing.T, unit string) int {
	t.Helper()
	out, err := e2eSystemctl("show", "--property=MainPID", "--value", unit)
	if err != nil {
		t.Fatalf("reading the main process of unit %s: %v: %s", unit, err, out)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || pid <= 0 {
		t.Fatalf("unit %s has no main process: %q", unit, out)
	}
	return pid
}

// e2eUnitProperty reads one property of the unit, such as Result or
// ExecMainStatus, which is how a failed start is described without parsing
// status output.
func e2eUnitProperty(t *testing.T, unit, name string) string {
	t.Helper()
	out, err := e2eSystemctl("show", "--property="+name, "--value", unit)
	if err != nil {
		t.Fatalf("reading %s of unit %s: %v: %s", name, unit, err, out)
	}
	return strings.TrimSpace(out)
}

// e2eUnitState reads the manager's view of the unit in one call; a stopped or
// never-loaded unit reports inactive/dead rather than an error.
func e2eUnitState(unit string) (active, sub string, err error) {
	out, err := e2eSystemctl("show", "--property=ActiveState,SubState", unit)
	if err != nil {
		return "", "", fmt.Errorf("querying unit %s: %v: %s", unit, err, out)
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ActiveState="):
			active = strings.TrimPrefix(line, "ActiveState=")
		case strings.HasPrefix(line, "SubState="):
			sub = strings.TrimPrefix(line, "SubState=")
		}
	}
	if active == "" {
		return "", "", fmt.Errorf("unit %s reported no ActiveState: %s", unit, out)
	}
	return active, sub, nil
}

func e2eStartUnit(t *testing.T, unit string) {
	t.Helper()
	if out, err := e2eSystemctl("start", unit); err != nil {
		t.Fatalf("starting unit %s: %v: %s", unit, err, out)
	}
}

func e2eStopUnit(t *testing.T, unit string) {
	t.Helper()
	if out, err := e2eSystemctl("stop", unit); err != nil {
		t.Fatalf("stopping unit %s: %v: %s", unit, err, out)
	}
}

// e2eSystemctl runs one manager operation. The timeout is longer than the
// unit's TimeoutStopSec so a stop the agent does not answer is reported by
// systemd rather than by a killed client.
func e2eSystemctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	return strings.TrimSpace(string(raw)), err
}

func e2eSystemdReady() error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl is not installed, so there is no systemd unit to exercise: %w", err)
	}
	out, err := e2eSystemctl("show", "--property=Version", "--value")
	if err != nil || strings.TrimSpace(out) == "" {
		return fmt.Errorf("systemd is not running as init on this host (containers usually are not): %v: %s", err, out)
	}
	if fi, err := os.Stat(e2eUnitDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not available (%v); run this as root on a systemd host", e2eUnitDir, err)
	}
	return nil
}

// e2eWriteUnit writes a minimal Type=simple unit that carries the packaged
// supervisor policy, so the retry the harness watches is the retry an operator
// gets. startLimit bounds those retries - systemd gives up after StartLimitBurst
// starts in StartLimitIntervalSec and the unit is failed - and is off otherwise,
// because a normal phase starts the unit many times inside the window it counts.
// TimeoutStopSec bounds a stop the agent does not answer.
func e2eWriteUnit(t *testing.T, path string, execStart []string, policy e2eUnitPolicy, startLimit bool) {
	t.Helper()
	var b strings.Builder
	b.WriteString("# Generated by TestLinuxServiceEndToEnd; removed when the harness finishes.\n")
	b.WriteString("[Unit]\nDescription=CScanner agent E2E (throwaway)\nAfter=network.target\n")
	if startLimit {
		// The fourth start must fall inside the same window even with five-second retries.
		b.WriteString("StartLimitIntervalSec=60\nStartLimitBurst=3\n")
	} else {
		b.WriteString("StartLimitIntervalSec=0\n")
	}
	b.WriteString("\n[Service]\nType=simple\nExecStart=")
	for i, arg := range execStart {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(e2eUnitArg(t, arg))
	}
	fmt.Fprintf(&b, "\nRestart=%s\nRestartSec=%g\nTimeoutStopSec=30\n", policy.Restart, policy.RestartSec.Seconds())
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("writing unit %s: %v", path, err)
	}
}

// e2eUnitArg quotes one ExecStart argument. A lone % would be read as a
// specifier, so a path containing one is refused instead of being rewritten.
func e2eUnitArg(t *testing.T, arg string) string {
	t.Helper()
	if strings.ContainsAny(arg, "%\n\r") {
		t.Fatalf("cannot put %q in a systemd ExecStart line: %% is a specifier", arg)
	}
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(arg) + `"`
}
