//go:build windows

package update

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// SCM states (SERVICE_*_*).
const (
	e2eStopped      = 1
	e2eStartPending = 2
	e2eStopPending  = 3
	e2eRunning      = 4
)

// TestMain doubles as the detached restart helper. Installer.Restart spawns a
// copy of os.Executable() with -restart-service, and in this harness that copy is
// the test binary, so the helper flags have to be handled before the testing
// package parses its own.
func TestMain(m *testing.M) {
	if name, stateDir, ok := e2eHelperInvocation(os.Args[1:]); ok {
		if err := RestartService(context.Background(), name, stateDir); err != nil {
			fmt.Fprintln(os.Stderr, "windows service e2e restart helper:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func e2eHelperInvocation(args []string) (name, stateDir string, ok bool) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-restart-service":
			if i+1 < len(args) {
				name = args[i+1]
				i++
			}
		case "-state-dir":
			if i+1 < len(args) {
				stateDir = args[i+1]
				i++
			}
		}
	}
	return name, stateDir, name != ""
}

// TestWindowsServiceEndToEnd drives the real service path: it registers a
// throwaway SCM service, starts and stops it, installs a new build and lets the
// detached restart helper replace the running agent, repeatedly requests a stop
// while the service is still starting, rolls a build back, leaves a build that
// cannot run at all and recovers from it, kills one and lets the SCM's recovery
// actions retry it into the agent's own window-expiry rollback, and finally lets
// one prove itself against a local sync server and update repository. Every SCM
// state it observes is printed, which is the only history a real SCM gives for
// the stop-during-startup ordering.
//
// It requires an elevated shell and is skipped unless CSCANNER_E2E=1; run it with
// scripts/windows-service-e2e.ps1, which checks elevation first.
func TestWindowsServiceEndToEnd(t *testing.T) {
	if os.Getenv(e2eEnv) != "1" {
		t.Skipf("set %s=1 from an elevated shell (or run scripts/windows-service-e2e.ps1) to exercise a real SCM service", e2eEnv)
	}
	if !e2eElevated() {
		t.Fatal("creating and deleting an SCM service requires an elevated shell; run scripts/windows-service-e2e.ps1 from PowerShell as Administrator")
	}

	root := e2eRepoRoot(t)
	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("creating the agent state directory: %v", err)
	}
	// Two builds: the installed 1.0.0 the service runs, and the 2.0.0 target that
	// the install puts in its place.
	liveExe := filepath.Join(work, "installed", "cscanner-agent.exe")
	nextExe := filepath.Join(work, "staged", "cscanner-agent.exe")
	e2eBuildAgent(t, root, liveExe, "1.0.0")
	e2eBuildAgent(t, root, nextExe, "2.0.0")

	name := fmt.Sprintf("cscanner-e2e-%d", os.Getpid())
	if _, code := e2eSc("query", name); code == 0 {
		_, _ = e2eSc("delete", name)
		time.Sleep(time.Second)
	}

	binPath := fmt.Sprintf(`"%s" -server %s -state-dir "%s" -service %s -update-url %s/updates -interval 10s -collect=false`,
		liveExe, e2eUnreachable, stateDir, name, e2eUnreachable)
	out, code := e2eSc("create", name, "binPath=", binPath, "start=", "demand", "type=", "own",
		"DisplayName=", "CScanner agent E2E")
	if code != 0 {
		t.Fatalf("creating service %s failed (%d): %s", name, code, out)
	}
	t.Logf("created service %s", name)
	t.Cleanup(func() {
		_, _ = e2eSc("stop", name)
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if state, err := e2eQueryState(name); err != nil || state == e2eStopped {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		// The service process is gone once the SCM reports stopped; give the
		// loader a moment so the temp directory can be removed.
		time.Sleep(300 * time.Millisecond)
		if out, code := e2eSc("delete", name); code != 0 {
			t.Logf("deleting service %s failed: %s", name, out)
			return
		}
		t.Logf("deleted service %s", name)
	})

	probe := &e2eProbe{t: t, name: name}

	t.Log("=== phase 1: start, stop, start ===")
	e2eStart(t, name)
	e2eWaitState(t, probe, e2eRunning, 60*time.Second)
	if got := e2eAgentVersion(t, liveExe); got != "1.0.0" {
		t.Fatalf("the image the service starts from is %q, want the 1.0.0 build", got)
	}
	e2eStop(t, name)
	e2eWaitState(t, probe, e2eStopped, 60*time.Second)
	e2eStart(t, name)
	e2eWaitState(t, probe, e2eRunning, 60*time.Second)

	t.Log("=== phase 2: install 2.0.0 and restart through the detached helper ===")
	sum, size := e2eDigest(t, nextExe)
	installer := &Installer{LivePath: liveExe, StateDir: stateDir, Service: name}
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/windows-amd64", Version: "2.0.0", SHA256: sum, Length: size,
		Path: nextExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the staged build: %v", err)
	}
	t.Logf("installed 2.0.0 over %s; the running service still executes the retained image", liveExe)
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("starting the detached restart helper: %v", err)
	}
	// The helper is a process this test does not own. Wait for the service to come
	// back on the new build and for both halves of the restart to be audited.
	deadline := time.Now().Add(2 * time.Minute)
	sawNonRunning := false
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		if state != e2eRunning {
			sawNonRunning = true
		}
		probe.observe(state)
		events := e2eAudit(stateDir)
		if state == e2eRunning && events["service_restarted"] > 0 && events["restarted"] > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("service %s did not restart into 2.0.0 within 2m: states %s, audit events %v",
				name, strings.Join(probe.seen, " -> "), e2eKeys(events))
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !sawNonRunning {
		t.Log("note: the stop completed between samples; the audit log still proves the helper stopped and started the service")
	}
	// The audit asserted above is what proves a process started after the
	// install; this asserts the bytes it starts from are the staged build.
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the restarted service runs %q, want 2.0.0", got)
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

	t.Log("=== phase 3: stop requests while the service is still START_PENDING ===")
	startPendingStops := 0
	for i := 0; i < 10; i++ {
		// The first iteration stops what phase 2 left running; later iterations
		// already end stopped, where a stop would only make the SCM answer 1062.
		if state, err := e2eQueryState(name); err != nil || state != e2eStopped {
			e2eStop(t, name)
			e2eWaitState(t, probe, e2eStopped, 30*time.Second)
		}
		probe.reset()

		// StartServiceW returns only once the service has connected, which is the
		// end of the start window, so it runs here in a goroutine while the stop
		// below is issued as soon as the SCM reports the start.
		started := make(chan error, 1)
		go func() { started <- e2eStartService(name) }()
		at := e2eWaitStarted(t, name)
		probe.observe(at)
		outcome := e2eStopDuringStart(t, name)
		if at == e2eStartPending {
			startPendingStops++
		}

		select {
		case err := <-started:
			if err != nil {
				// A stop that lands before the service connects is expected to make
				// the start call itself fail; phase 4 proves the service still starts.
				t.Logf("StartService while stopping: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("StartService did not return after the stop")
		}
		e2eWaitState(t, probe, e2eStopped, 30*time.Second)
		t.Logf("stop %2d: issued while the SCM reported %-12s stop %s; observed %s",
			i+1, e2eStateName(at), outcome, strings.Join(probe.seen, " -> "))
	}
	if startPendingStops == 0 {
		t.Fatal("no stop was issued while the SCM reported START_PENDING")
	}

	// A stop during startup must leave a service that still starts: if the
	// reported order had wedged the SCM, this would time out.
	t.Log("=== phase 4: the service still starts after the stop races ===")
	e2eStart(t, name)
	e2eWaitState(t, probe, e2eRunning, 60*time.Second)

	// The rollback has to happen from inside the restarted service: that is the
	// only place the failed build is the running image, which Windows lets rename
	// but not delete. A build that refuses its own self-test at install time would
	// never get that far (the install would restore it at once), so the harness
	// installs a healthy build and damages the stored policy: the agent tolerates
	// that (it warns and runs without a policy) while its self-test refuses it,
	// which is the branch a build that cannot pass its own self-test takes once it
	// is running. Nothing rewrites the policy behind this test's back (the update
	// origin is unreachable, and only a verified policy is ever saved), and the
	// damage is left in place: the restored build ignores it the same way, and the
	// state directory is discarded with the test.
	t.Log("=== phase 5: the restarted build fails its self-test and is rolled back ===")
	failExe := filepath.Join(work, "failed", "cscanner-agent.exe")
	e2eBuildAgent(t, root, failExe, "3.0.0")
	failSum, failSize := e2eDigest(t, failExe)
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/windows-amd64", Version: "3.0.0", SHA256: failSum, Length: failSize,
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
	// Two helpers restart the service in this phase: the one that starts the
	// failing build and the rollback's own one. Requiring both records after the
	// rollback is what proves the running process was replaced, because the
	// failing build is `RUNNING` for a moment before its self-test fails.
	restartsBefore := e2eAudit(stateDir)["service_restarted"]
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("starting the detached restart helper for the failing build: %v", err)
	}
	deadline = time.Now().Add(2 * time.Minute)
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		probe.observe(state)
		events := e2eAudit(stateDir)
		if state == e2eRunning && events["rolled_back_after_restart"] > 0 && events["service_restarted"] >= restartsBefore+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the failing build was not rolled back within 2m: states %s, audit events %v",
				strings.Join(probe.seen, " -> "), e2eKeys(events))
		}
		time.Sleep(25 * time.Millisecond)
	}

	// The failed bytes are aside, the retained build is live and running, and the
	// rollback is in the audit log naming the build it blamed.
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
	rawState, err := os.ReadFile(filepath.Join(stateDir, "update", "state.json"))
	if err != nil {
		t.Fatalf("reading the update state: %v", err)
	}
	var st State
	if err := json.Unmarshal(rawState, &st); err != nil {
		t.Fatalf("decoding the update state: %v", err)
	}
	if st.FailedVersion != "3.0.0" || !strings.EqualFold(st.FailedSHA256, failSum) {
		t.Fatalf("refused build = %q/%q, want 3.0.0/%s", st.FailedVersion, st.FailedSHA256, failSum)
	}
	// Nothing offered the refused build again in this harness, so a reinstall
	// would come from the endpoint itself: settle, then check it did not happen.
	time.Sleep(time.Second)
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the refused build was installed again: the live image is %q", got)
	}
	if state, err := e2eQueryState(name); err != nil || state != e2eRunning {
		t.Fatalf("the restored service is not running after the rollback: state %d, %v", state, err)
	}

	// Phase 5 is the tidy failure: the build starts and refuses itself. This is
	// the untidy one - the installed build passes the install-time self-test and
	// then does not run at all, so the service never comes back. No part of the
	// endpoint can roll that back, because the only code that could is the build
	// that will not start; what has to hold is that the failure is recorded, no
	// install is reported verified, and the retained binary is still there for the
	// documented operator recovery. This phase then performs that recovery.
	// Restarting the dead build is the service manager's job (phase 7 registers the
	// recovery actions that do it): no supervisor can make bytes that do not run
	// run, so what it buys here is a bounded retry and a stopped service, not a
	// recovered one.
	t.Log("=== phase 6: the installed build cannot run at all ===")
	deadExe := filepath.Join(work, "dead", "cscanner-agent.exe")
	e2eBuildDeadAgent(t, deadExe)
	deadSum, deadSize := e2eDigest(t, deadExe)
	startsBefore := e2eAudit(stateDir)["restarted"]
	helperStartsBefore := e2eAudit(stateDir)["service_restarted"]
	helperFailsBefore := e2eAudit(stateDir)["restart_helper_failed"]
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/windows-amd64", Version: "3.5.0", SHA256: deadSum, Length: deadSize,
		Path: deadExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that cannot run: %v", err)
	}
	t.Log("installed 3.5.0: it answered -selftest, so the install is accepted; only a service start runs it")
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("starting the detached restart helper for the build that cannot run: %v", err)
	}
	// The helper owns the outcome, because the stop ends this test's only view of
	// the service; one of its two audit records is the sign that it finished. The
	// SCM either refuses the start or accepts it and the process leaves at once -
	// both leave the service stopped, and neither may leave a claim that the
	// install was verified.
	deadline = time.Now().Add(2 * time.Minute)
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		probe.observe(state)
		events := e2eAudit(stateDir)
		if state == e2eStopped && (events["service_restarted"] > helperStartsBefore || events["restart_helper_failed"] > helperFailsBefore) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the restart into the build that cannot run was not reported within 2m: states %s, audit events %v",
				strings.Join(probe.seen, " -> "), e2eKeys(e2eAudit(stateDir)))
		}
		time.Sleep(25 * time.Millisecond)
	}
	events := e2eAudit(stateDir)
	t.Logf("helper outcome: service_restarted +%d, restart_helper_failed +%d",
		events["service_restarted"]-helperStartsBefore, events["restart_helper_failed"]-helperFailsBefore)
	if events["restarted"] != startsBefore {
		t.Fatalf("the build that cannot run recorded a start (%d new restarted records)", events["restarted"]-startsBefore)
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
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decoding the pending restart record: %v", err)
	}
	if rec.Version != "3.5.0" || !strings.EqualFold(rec.SHA256, deadSum) {
		t.Fatalf("restart record = %s/%s, want 3.5.0/%s", rec.Version, rec.SHA256, deadSum)
	}

	// The documented recovery for a build that cannot start is an operator putting
	// the retained binary back. The stale record is left in place on purpose: the
	// restored build has to drop it as superseded instead of reporting itself
	// verified against a hash it does not have.
	if err := os.Rename(liveExe+".previous", liveExe); err != nil {
		t.Fatalf("restoring the retained binary: %v", err)
	}
	e2eStart(t, name)
	e2eWaitState(t, probe, e2eRunning, 60*time.Second)
	deadline = time.Now().Add(time.Minute)
	for e2eAudit(stateDir)["restart_superseded"] == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the restored build did not drop the stale restart record: audit events %v", e2eKeys(e2eAudit(stateDir)))
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "update", "restart.json")); !os.IsNotExist(err) {
		t.Fatalf("the superseded restart record survived: %v", err)
	}
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the recovered service runs %q, want the retained 2.0.0", got)
	}

	// A build that fails to start needs an operator; a build that starts and then
	// dies needs the service manager, because nothing in the endpoint can run. The
	// SCM's recovery actions are that supervisor, and they retry the same image: a
	// crash loop uses up the start timestamp its first process wrote, so one of the
	// retries finds the window gone and rolls the install back. They are registered
	// here rather than at creation so phase 6 observes the dead build's failure
	// exactly once - with the actions in place the SCM would restart the very build
	// the operator is about to replace.
	t.Log("=== phase 7: the SCM retries a crashed build into the agent's window-expiry rollback ===")
	policy := e2eShippedPolicyFromInstaller(t)
	t.Logf("the MSI ships %s every %s, reset %s: the last retry fires %s after the crash",
		strings.Join(policy.Actions, "/"), policy.Delay, policy.Reset,
		time.Duration(len(policy.Actions))*policy.Delay)
	actions := make([]e2eScAction, len(policy.Actions))
	for i := range policy.Actions {
		actions[i] = e2eScAction{Type: scActionRestart, Delay: uint32(policy.Delay / time.Millisecond)}
	}
	e2eSetFailureActions(t, name, actions, uint32(policy.Reset/time.Second))
	// The recovery action is the only actor in the rest of this phase, so the policy
	// is read back: the SCM kept exactly the actions, delay and reset period the
	// installer declares, not whatever the harness passed.
	stored, resetPeriod := e2eFailureActionsOf(t, name)
	if len(stored) != len(actions) {
		t.Fatalf("the SCM kept %d recovery actions, want the %d the MSI installs", len(stored), len(actions))
	}
	for i, got := range stored {
		if got.Type != scActionRestart || time.Duration(got.Delay)*time.Millisecond != policy.Delay {
			t.Fatalf("recovery action %d is type %d after %dms, want restart after %dms",
				i+1, got.Type, got.Delay, policy.Delay/time.Millisecond)
		}
	}
	if time.Duration(resetPeriod)*time.Second != policy.Reset {
		t.Fatalf("the SCM reset period is %ds, want the MSI's %s", resetPeriod, policy.Reset)
	}
	// The build installed here has to pass its own -selftest, which the policy
	// phase 5 damaged refuses; this phase is about the restart window. The damage
	// goes here rather than in phase 8 because the install below needs it gone.
	if err := os.Remove(policyPath); err != nil {
		t.Fatalf("removing the damaged policy: %v", err)
	}
	crashExe := filepath.Join(work, "crash", "cscanner-agent.exe")
	e2eBuildAgent(t, root, crashExe, "5.0.0")
	crashSum, crashSize := e2eDigest(t, crashExe)
	startsBefore = e2eAudit(stateDir)["restarted"]
	rollbacksBefore := e2eAudit(stateDir)["rolled_back_after_restart"]
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/windows-amd64", Version: "5.0.0", SHA256: crashSum, Length: crashSize,
		Path: crashExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that will crash: %v", err)
	}
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("starting the detached restart helper for the build that will crash: %v", err)
	}
	// The restarted build records its start and cannot sync (both origins are
	// unreachable), so the record stays pending and only its window can end it.
	deadline = time.Now().Add(2 * time.Minute)
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		probe.observe(state)
		if state == e2eRunning && e2eAudit(stateDir)["restarted"] > startsBefore {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the build that will crash did not record its start within 2m: states %s, audit events %v",
				strings.Join(probe.seen, " -> "), e2eKeys(e2eAudit(stateDir)))
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Crash-looping through the whole five-minute window is what would end it in
	// production; the recorded start is moved back instead so the phase takes a
	// second. The kill, the SCM's retry and the rollback are all real.
	e2eAgeRestart(t, stateDir, time.Hour)
	if out, err := exec.Command("taskkill", "/F", "/FI", "SERVICES eq "+name).CombinedOutput(); err != nil {
		t.Fatalf("killing the process of service %s: %v: %s", name, err, out)
	}
	// Nothing in this test asks for a start: the recovery action is the only thing
	// that can bring the service back, and the process it brings back is the one
	// that finds its window used up and restores the retained build. The wait is the
	// installed delay, so a policy that retries too late to reach the window fails
	// here rather than passing on a shortened timer.
	retryBudget := policy.Delay + 2*time.Minute
	deadline = time.Now().Add(retryBudget)
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		probe.observe(state)
		if state == e2eRunning && e2eAudit(stateDir)["rolled_back_after_restart"] > rollbacksBefore {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the SCM did not retry the crashed build into a rollback within %s: states %s, audit events %v",
				retryBudget, strings.Join(probe.seen, " -> "), e2eKeys(e2eAudit(stateDir)))
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := e2eAgentVersion(t, liveExe); got != "2.0.0" {
		t.Fatalf("the service runs %q after the crash, want the retained 2.0.0", got)
	}
	e2eAssertAuditLine(t, stateDir, "rolled_back_after_restart", "5.0.0")
	// The retried process found the start timestamp already recorded, so it did not
	// earn a fresh window: one start for 5.0.0 and none for the retries.
	if n := e2eAudit(stateDir)["restarted"] - startsBefore; n != 1 {
		t.Fatalf("the crashed build recorded %d starts, want only its first: a retry must not restart the clock", n)
	}
	if _, err := os.Stat(liveExe + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("the retained image was not consumed by the rollback: %v", err)
	}

	// Phases 1-7 point the service at an unreachable server, where a restart can
	// never complete a sync. This phase gives a restarted build a server and an
	// update origin it can reach, which is the other outcome of a restart: the
	// record is cleared instead of the build being rolled back.
	t.Log("=== phase 8: the restarted build completes a sync and clears its restart record ===")
	verifiedExe := filepath.Join(work, "verified", "cscanner-agent.exe")
	e2eBuildAgent(t, root, verifiedExe, "4.0.0")
	syncURL, caFile, updateOrigin, rootFile, updateRepo := e2eLocalOrigins(t, work, verifiedExe, "4.0.0")
	// The service was created against the unreachable origin; point it at the
	// loopback ones so the build that starts next can reach both.
	binPath = fmt.Sprintf(`"%s" -server %s -server-ca "%s" -state-dir "%s" -service %s -update-url %s -tuf-root "%s" -interval 10s -collect=false`,
		liveExe, syncURL, caFile, stateDir, name, updateOrigin, rootFile)
	if out, code := e2eSc("config", name, "binPath=", binPath); code != 0 {
		t.Fatalf("pointing service %s at the local origins failed (%d): %s", name, code, out)
	}
	t.Logf("service now syncs with %s and updates from %s", syncURL, updateOrigin)

	verifiedSum, verifiedSize := e2eDigest(t, verifiedExe)
	if err := installer.Install(context.Background(), &Staged{
		Name: "agent/windows-amd64", Version: "4.0.0", SHA256: verifiedSum, Length: verifiedSize,
		Path: verifiedExe, StagedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("installing the build that must prove itself: %v", err)
	}
	if err := installer.Restart(context.Background()); err != nil {
		t.Fatalf("starting the detached restart helper for the verified build: %v", err)
	}
	deadline = time.Now().Add(2 * time.Minute)
	// restart_verified is audited before the update check runs, so the check is
	// waited for too: its state is what proves the repository was fetched. The
	// last read is kept for the assertions below.
	var upd State
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		probe.observe(state)
		upd = e2eUpdateState(stateDir)
		if state == e2eRunning && e2eAudit(stateDir)["restart_verified"] > 0 && upd.TargetsVersion > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the restarted build did not complete a sync and verify its update origin within 2m: states %s, audit events %v",
				strings.Join(probe.seen, " -> "), e2eKeys(e2eAudit(stateDir)))
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := e2eAgentVersion(t, liveExe); got != "4.0.0" {
		t.Fatalf("the verified service runs %q, want 4.0.0", got)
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

// e2eProbe prints each SCM state it observes. Polling cannot see a report the SCM
// refused, so the printed sequence is what the SCM exposed, not what the agent
// tried to send.
type e2eProbe struct {
	t    *testing.T
	name string
	last uint32
	seen []string
}

func (p *e2eProbe) observe(state uint32) {
	if state == p.last {
		return
	}
	p.last = state
	label := e2eStateName(state)
	p.seen = append(p.seen, label)
	p.t.Logf("SCM %s -> %s", p.name, label)
}

func (p *e2eProbe) reset() {
	p.last = 0
	p.seen = nil
}

func e2eWaitState(t *testing.T, p *e2eProbe, want uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		state, err := e2eQueryState(p.name)
		if err != nil {
			t.Fatalf("querying service %s: %v", p.name, err)
		}
		p.observe(state)
		if state == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("service %s did not reach %s within %s; observed %s",
				p.name, e2eStateName(want), timeout, strings.Join(p.seen, " -> "))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func e2eStart(t *testing.T, name string) {
	t.Helper()
	out, code := e2eSc("start", name)
	if code != 0 && code != 1056 { // 1056: already running
		t.Fatalf("starting service %s failed (%d): %s", name, code, out)
	}
	t.Logf("sc start %s: %s", name, e2eFirstLine(out))
}

// e2eStartService asks the SCM to start the service. StartServiceW returns only
// once the service has connected to the SCM, which is the end of START_PENDING,
// so phase 3 runs it in a goroutine and stops the service while it is pending.
func e2eStartService(name string) error {
	h, code := e2eServiceHandle(name, serviceStartAccess)
	if h == 0 {
		return fmt.Errorf("opening service %q to start it: Win32 error %d", name, code)
	}
	defer e2eCloseServiceHandle.Call(h)
	if ok, _, callErr := e2eStartServiceProc.Call(h, 0, 0); ok == 0 {
		return fmt.Errorf("starting service %s: %v", name, callErr)
	}
	return nil
}

// e2eWaitStarted returns the first state the SCM reports after a start request.
// The poll is tight because START_PENDING lasts only until the service connects.
func e2eWaitStarted(t *testing.T, name string) uint32 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		state, err := e2eQueryState(name)
		if err != nil {
			t.Fatalf("querying service %s: %v", name, err)
		}
		if state != e2eStopped {
			return state
		}
		if time.Now().After(deadline) {
			t.Fatalf("service %s did not leave STOPPED within 10s of the start request", name)
		}
		time.Sleep(time.Millisecond)
	}
}

// e2eStopOnce asks the SCM to stop the service through ControlService. An sc.exe
// process takes milliseconds to start, longer than the whole start window, so a
// control sent that way could never land inside it.
func e2eStopOnce(name string) (bool, int) {
	h, code := e2eServiceHandle(name, 0x0020) // SERVICE_STOP
	if h == 0 {
		return false, code
	}
	defer e2eCloseServiceHandle.Call(h)
	var st e2eServiceStatus
	ok, _, callErr := e2eControlService.Call(h, 1, uintptr(unsafe.Pointer(&st))) // SERVICE_CONTROL_STOP
	runtime.KeepAlive(&st)
	if ok == 0 {
		return false, e2eErrno(callErr)
	}
	return true, 0
}

func e2eErrno(err error) int {
	if errno, ok := err.(syscall.Errno); ok {
		return int(errno)
	}
	return -1
}

// e2eServiceHandle opens the throwaway service with the access a call needs and
// returns the handle, or the Win32 status that refused it.
func e2eServiceHandle(name string, access uintptr) (uintptr, int) {
	scm, _, callErr := e2eOpenSCManager.Call(0, 0, 0x0001) // SC_MANAGER_CONNECT
	if scm == 0 {
		return 0, e2eErrno(callErr)
	}
	defer e2eCloseServiceHandle.Call(scm)
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, -1
	}
	h, _, callErr := e2eOpenService.Call(scm, uintptr(unsafe.Pointer(namePtr)), access)
	runtime.KeepAlive(namePtr)
	if h == 0 {
		return 0, e2eErrno(callErr)
	}
	return h, 0
}

// Recovery-action and service-configuration constants (SC_ACTION_RESTART,
// SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_*_CONFIG).
const (
	scActionRestart = 1

	serviceQueryConfig          = 0x0001
	serviceChangeConfig         = 0x0002
	serviceStartAccess          = 0x0010
	serviceConfigFailureActions = 2
)

// e2eScAction is SC_ACTION. Delay is in milliseconds.
type e2eScAction struct {
	Type  uint32
	Delay uint32
}

// e2eFailureActions is SERVICE_FAILURE_ACTIONSW. The two string pointers live in
// the same buffer as the actions and are unused here.
type e2eFailureActions struct {
	ResetPeriod uint32
	RebootMsg   *uint16
	Command     *uint16
	ActionCount uint32
	Actions     *e2eScAction
}

// e2eSetFailureActions registers recovery actions through the SCM API, which is what
// the MSI's util:ServiceConfig does.
func e2eSetFailureActions(t *testing.T, name string, actions []e2eScAction, resetSeconds uint32) {
	t.Helper()
	// ChangeServiceConfig2 requires SERVICE_START when an action is SC_ACTION_RESTART.
	h, code := e2eServiceHandle(name, serviceChangeConfig|serviceStartAccess)
	if h == 0 {
		t.Fatalf("opening service %s to register its recovery actions: Win32 error %d", name, code)
	}
	defer e2eCloseServiceHandle.Call(h)
	fa := e2eFailureActions{ResetPeriod: resetSeconds, ActionCount: uint32(len(actions))}
	if len(actions) > 0 {
		fa.Actions = &actions[0]
	}
	ok, _, callErr := e2eChangeServiceConfig2.Call(h, serviceConfigFailureActions, uintptr(unsafe.Pointer(&fa)))
	runtime.KeepAlive(actions)
	runtime.KeepAlive(&fa)
	if ok == 0 {
		t.Fatalf("registering the recovery actions of service %s: %v", name, callErr)
	}
}

// e2eFailureActionsOf reads the recovery actions the SCM holds for a service.
func e2eFailureActionsOf(t *testing.T, name string) ([]e2eScAction, uint32) {
	t.Helper()
	h, code := e2eServiceHandle(name, serviceQueryConfig)
	if h == 0 {
		t.Fatalf("opening service %s to read its recovery actions: Win32 error %d", name, code)
	}
	defer e2eCloseServiceHandle.Call(h)
	var needed uint32
	// The first call is expected to fail with ERROR_INSUFFICIENT_BUFFER and report
	// the size the buffer has to have; the status is kept for the case where it
	// fails for another reason, which no size would explain.
	_, _, sizeErr := e2eQueryServiceConfig2.Call(h, serviceConfigFailureActions, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		t.Fatalf("the SCM reported no failure-actions buffer for service %s: %v", name, sizeErr)
	}
	if needed < uint32(unsafe.Sizeof(e2eFailureActions{})) {
		t.Fatalf("the SCM asked for a %d-byte failure-actions buffer, shorter than the %d-byte structure",
			needed, unsafe.Sizeof(e2eFailureActions{}))
	}
	buf := make([]byte, needed)
	ok, _, callErr := e2eQueryServiceConfig2.Call(h, serviceConfigFailureActions,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)))
	runtime.KeepAlive(buf)
	if ok == 0 {
		t.Fatalf("reading the recovery actions of service %s: %v", name, callErr)
	}
	fa := (*e2eFailureActions)(unsafe.Pointer(&buf[0]))
	actions := make([]e2eScAction, 0, fa.ActionCount)
	if fa.ActionCount > 0 {
		// The count and the array pointer come from the SCM, so the array is
		// bounded by the buffer it was read into before any of it is copied out.
		base := uintptr(unsafe.Pointer(&buf[0]))
		from := uintptr(unsafe.Pointer(fa.Actions))
		to := from + uintptr(fa.ActionCount)*unsafe.Sizeof(e2eScAction{})
		if from < base || to < from || to > base+uintptr(len(buf)) {
			t.Fatalf("the SCM reported %d recovery actions outside the %d-byte buffer it asked for",
				fa.ActionCount, len(buf))
		}
		actions = append(actions, unsafe.Slice(fa.Actions, fa.ActionCount)...)
	}
	return actions, fa.ResetPeriod
}

func e2eStop(t *testing.T, name string) {
	t.Helper()
	out, code := e2eSc("stop", name)
	if code != 0 && code != 1062 { // 1062: not active, already stopped
		t.Fatalf("stopping service %s failed (%d): %s", name, code, out)
	}
	t.Logf("sc stop %s: %s", name, e2eFirstLine(out))
}

// e2eStopDuringStart issues a stop into the start window and returns what the SCM
// did with it. A stop refused while the service is still starting (1052 before it
// advertises its controls, 1061, 1053) is retried, which is what an operator's
// script has to do; 1062 means the start has not reached the service yet.
func e2eStopDuringStart(t *testing.T, name string) string {
	t.Helper()
	refused := false
	for attempt := 0; attempt < 2000; attempt++ {
		ok, code := e2eStopOnce(name)
		if ok {
			if refused {
				return "accepted on a retry"
			}
			return "accepted"
		}
		switch code {
		case 1052, 1061, 1053, 1062: // invalid control yet / cannot accept yet / no answer / not active yet
			refused = true
			time.Sleep(time.Millisecond)
		default:
			t.Fatalf("stopping service %s failed (%d)", name, code)
		}
	}
	t.Fatalf("the SCM refused every stop request for %s while it was starting", name)
	return ""
}

// e2eSc runs sc.exe and returns its output and the Win32 status it reported.
func e2eSc(args ...string) (string, int) {
	cmd := exec.Command("sc.exe", args...)
	raw, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(raw))
	if err == nil {
		return text, 0
	}
	return text, e2eScCode(text, cmd.ProcessState.ExitCode())
}

// e2eScCode is the SCM status sc.exe reported. It prints the Win32 error number
// in its message and recent versions also exit with it; reading the message keeps
// the harness independent of that and of the message's language.
func e2eScCode(output string, exit int) int {
	for _, known := range []int{1053, 1056, 1060, 1061, 1062, 1063, 1072, 1073, 1075} {
		if strings.Contains(output, strconv.Itoa(known)) {
			return known
		}
	}
	if exit == 0 {
		return 1
	}
	return exit
}

// e2eQueryState asks the SCM for the service's current state through the API
// instead of parsing sc output, so the harness works on a localised Windows.
func e2eQueryState(name string) (uint32, error) {
	h, code := e2eServiceHandle(name, 0x0004) // SERVICE_QUERY_STATUS
	if h == 0 {
		return 0, fmt.Errorf("opening service %q: Win32 error %d", name, code)
	}
	defer e2eCloseServiceHandle.Call(h)
	var st e2eServiceStatus
	ok, _, callErr := e2eQueryServiceStatus.Call(h, uintptr(unsafe.Pointer(&st)))
	runtime.KeepAlive(&st)
	if ok == 0 {
		return 0, fmt.Errorf("querying service %q: %v", name, callErr)
	}
	return st.CurrentState, nil
}

type e2eServiceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

var (
	e2eAdvapi32           = syscall.NewLazyDLL("advapi32.dll")
	e2eOpenSCManager      = e2eAdvapi32.NewProc("OpenSCManagerW")
	e2eOpenService        = e2eAdvapi32.NewProc("OpenServiceW")
	e2eQueryServiceStatus = e2eAdvapi32.NewProc("QueryServiceStatus")
	e2eStartServiceProc   = e2eAdvapi32.NewProc("StartServiceW")
	e2eControlService     = e2eAdvapi32.NewProc("ControlService")
	// The recovery actions the MSI installs are read back through the same API
	// util:ServiceConfig uses; sc.exe would only let the harness write them.
	e2eChangeServiceConfig2 = e2eAdvapi32.NewProc("ChangeServiceConfig2W")
	e2eQueryServiceConfig2  = e2eAdvapi32.NewProc("QueryServiceConfig2W")
	e2eCloseServiceHandle   = e2eAdvapi32.NewProc("CloseServiceHandle")
)

func e2eStateName(state uint32) string {
	switch state {
	case e2eStopped:
		return "STOPPED"
	case e2eStartPending:
		return "START_PENDING"
	case e2eStopPending:
		return "STOP_PENDING"
	case e2eRunning:
		return "RUNNING"
	case 5:
		return "CONTINUE_PENDING"
	case 6:
		return "PAUSE_PENDING"
	case 7:
		return "PAUSED"
	}
	return fmt.Sprintf("STATE_%d", state)
}

// e2eElevated reports whether the harness can create services, which is the
// privilege it actually needs and the one an elevated shell has. Asking the SCM
// for SC_MANAGER_CREATE_SERVICE fails with access denied for an unelevated
// administrator token and needs no extra API, unlike `net session`, which also
// fails when the Server service is not running.
func e2eElevated() bool {
	scm, _, _ := e2eOpenSCManager.Call(0, 0, 0x0002) // SC_MANAGER_CREATE_SERVICE
	if scm == 0 {
		return false
	}
	e2eCloseServiceHandle.Call(scm)
	return true
}

func e2eFirstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
