package update

// The supervisor policy each agent package installs is parsed from the artifact
// itself, so a change to the MSI or to the unit fails a test instead of drifting
// away from the rollback it exists for (DEVELOPMENT.md section 4).
//
// Both artifacts are plain files, so nothing here is build-tagged: `go test ./...`
// checks the Windows installer source on Linux and the Linux unit on Windows, which
// the platform service harnesses could not. They call the same parser functions,
// with e2e_windows_test.go and e2e_linux_test.go telling only their own story, so
// the end-to-end phases register and wait out exactly what the packages ship.
//
// e2eRepoRoot lives here as well: it is the one helper both the tagged harnesses
// and these tests need.

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func e2eRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locating the harness source to find the repository root")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// e2eShippedPolicy is the supervisor policy packaging/windows/cscanner-agent.wxs
// installs. The harness takes it from the installer instead of restating it, so a
// change to the MSI changes what is registered and how long the phase waits.
type e2eShippedPolicy struct {
	ServiceName string
	Start       string
	Actions     []string
	Delay       time.Duration
	Reset       time.Duration
}

// e2eShippedPolicyFromInstaller parses the MSI source and refuses a policy that
// cannot produce the rollback the recovery phase depends on. Only the attributes of
// the single ServiceInstall and of a util:ServiceConfig nested inside it are read, so
// a second service added later cannot contribute its own actions to this policy.
func e2eShippedPolicyFromInstaller(t *testing.T) e2eShippedPolicy {
	t.Helper()
	path := filepath.Join(e2eRepoRoot(t), "packaging", "windows", "cscanner-agent.wxs")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the installer the MSI is built from: %v", err)
	}
	var p e2eShippedPolicy
	var first, second, third string
	var delaySeconds, resetDays int
	var haveInstall, haveConfig bool
	// depth counts the elements currently open; installDepth is the depth of the
	// ServiceInstall while it is open and -1 outside it.
	depth, installDepth := 0, -1
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		start, isStart := tok.(xml.StartElement)
		if !isStart {
			if _, isEnd := tok.(xml.EndElement); isEnd {
				if depth == installDepth {
					installDepth = -1
				}
				depth--
			}
			continue
		}
		depth++
		switch start.Name.Local {
		case "ServiceInstall":
			if installDepth != -1 {
				t.Fatalf("%s declares more than one ServiceInstall; this check reads the recovery policy of the single agent service", path)
			}
			haveInstall, installDepth = true, depth
			for _, attr := range start.Attr {
				switch attr.Name.Local {
				case "Name":
					p.ServiceName = attr.Value
				case "Start":
					p.Start = attr.Value
				}
			}
		case "ServiceConfig":
			if installDepth == -1 {
				t.Fatalf("%s declares a ServiceConfig outside the ServiceInstall, so those recovery actions would never be applied to the installed service", path)
			}
			haveConfig = true
			for _, attr := range start.Attr {
				switch attr.Name.Local {
				case "FirstFailureActionType":
					first = attr.Value
				case "SecondFailureActionType":
					second = attr.Value
				case "ThirdFailureActionType":
					third = attr.Value
				case "RestartServiceDelayInSeconds":
					n, err := strconv.Atoi(attr.Value)
					if err != nil {
						t.Fatalf("%s sets RestartServiceDelayInSeconds=%q, which is not a whole number of seconds", path, attr.Value)
					}
					delaySeconds = n
				case "ResetPeriodInDays":
					n, err := strconv.Atoi(attr.Value)
					if err != nil {
						t.Fatalf("%s sets ResetPeriodInDays=%q, which is not a whole number of days", path, attr.Value)
					}
					resetDays = n
				}
			}
		}
	}
	if !haveInstall || !haveConfig {
		t.Fatalf("%s no longer declares a ServiceInstall with a util:ServiceConfig, so the MSI would install a service with no recovery actions", path)
	}
	if p.ServiceName != "cscanner-agent" {
		t.Fatalf("the installer registers service %q; the agent's -service flag and DEPLOYMENT.md expect cscanner-agent", p.ServiceName)
	}
	if p.Start != "auto" {
		t.Fatalf("the installer sets the service to start %q, want auto: an endpoint that does not come back after a reboot stops reporting", p.Start)
	}
	p.Actions = []string{first, second, third}
	for i, action := range p.Actions {
		if action != "restart" {
			t.Fatalf("recovery action %d is %q, want restart: the SCM has to start the same image again, or the retry that rolls a crashed install back never runs", i+1, action)
		}
	}
	if delaySeconds <= 0 || resetDays <= 0 {
		t.Fatalf("the installer's recovery policy is %ds apart with a %d-day reset, which does not parse", delaySeconds, resetDays)
	}
	p.Delay = time.Duration(delaySeconds) * time.Second
	p.Reset = time.Duration(resetDays) * 24 * time.Hour
	// The invariant that keeps the shipped policy meaningful: the agent rolls a bad
	// install back when a retried process finds its restart window used up, so the
	// last retry has to fire after that window, not before it.
	if last := time.Duration(len(p.Actions)) * p.Delay; last <= DefaultRestartWindow {
		t.Fatalf("the installer's last recovery action fires %s after the crash, inside the agent's %s restart window, so no retry would see the window expire and roll the install back",
			last, DefaultRestartWindow)
	}
	return p
}

// TestShippedWindowsRecoveryPolicy checks the policy the MSI installs without
// creating a service, so an ordinary `go test ./...` validates it on any host, not
// only on Windows. The end-to-end harness registers exactly the values this parses,
// so a drift between the installer and the harness fails here first.
func TestShippedWindowsRecoveryPolicy(t *testing.T) {
	policy := e2eShippedPolicyFromInstaller(t)
	t.Logf("MSI: service %s starts %s; recovery %s every %s, reset %s; last retry %s after the crash",
		policy.ServiceName, policy.Start, strings.Join(policy.Actions, "/"),
		policy.Delay, policy.Reset, time.Duration(len(policy.Actions))*policy.Delay)
}

// e2eUnitPolicy is the supervisor policy the agent package installs. The harness
// reads it from packaging/linux/cscanner-agent.service instead of restating it, so
// a change to the package is a change to what the harness exercises: the retry delay
// below is the packaged one, and a policy that cannot produce a rollback fails here
// instead of passing quietly.
type e2eUnitPolicy struct {
	Restart            string
	RestartSec         time.Duration
	StartLimitInterval string
	ExecStart          string
}

// e2eShippedUnitPolicy reads and checks the unit the .deb and .rpm install.
func e2eShippedUnitPolicy(t *testing.T) e2eUnitPolicy {
	t.Helper()
	path := filepath.Join(e2eRepoRoot(t), "packaging", "linux", "cscanner-agent.service")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the unit the package installs: %v", err)
	}
	var p e2eUnitPolicy
	section := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case section == "Service" && key == "Restart":
			p.Restart = value
		case section == "Service" && key == "RestartSec":
			p.RestartSec = e2eSystemdDuration(t, value)
		case section == "Unit" && key == "StartLimitIntervalSec":
			p.StartLimitInterval = value
		case section == "Service" && key == "ExecStart":
			p.ExecStart = value
		}
	}
	if p.Restart != "on-failure" {
		t.Fatalf("the packaged unit sets Restart=%q, so a build that dies is not started again and cannot be rolled back by a retry", p.Restart)
	}
	if p.StartLimitInterval != "0" {
		t.Fatalf("the packaged unit sets StartLimitIntervalSec=%q: a start limit ends the retries before the agent's %s restart window expires, so the retry that rolls a crashed install back never runs",
			p.StartLimitInterval, DefaultRestartWindow)
	}
	if p.RestartSec <= 0 {
		t.Fatalf("the packaged unit sets RestartSec=%q, which is not a positive duration", p.RestartSec)
	}
	if p.RestartSec > 30*time.Second {
		t.Fatalf("the packaged unit retries after %s; this harness has to watch a retry land, so a delay above 30s is unbounded here", p.RestartSec)
	}
	for _, want := range []string{"/usr/libexec/cscanner/cscanner-agent", "-service cscanner-agent", "-state-dir /var/lib/cscanner-agent"} {
		if !strings.Contains(p.ExecStart, want) {
			t.Fatalf("the packaged unit's ExecStart is %q, which is missing %q", p.ExecStart, want)
		}
	}
	return p
}

// TestShippedLinuxUnitPolicy checks the supervisor policy the .deb and .rpm install
// without touching systemd, so an ordinary `go test ./...` validates it on any host,
// not only on Linux. The end-to-end harness writes a unit with exactly these values.
func TestShippedLinuxUnitPolicy(t *testing.T) {
	policy := e2eShippedUnitPolicy(t)
	t.Logf("unit: Restart=%s RestartSec=%s StartLimitIntervalSec=%s",
		policy.Restart, policy.RestartSec, policy.StartLimitInterval)
	t.Logf("ExecStart=%s", policy.ExecStart)
}

// e2eSystemdDuration parses the duration forms the packaged unit may use, so the
// harness does not silently read "1min" as one second.
func e2eSystemdDuration(t *testing.T, value string) time.Duration {
	t.Helper()
	fields := strings.Fields(value)
	if len(fields) == 0 {
		t.Fatalf("empty systemd duration")
	}
	var total time.Duration
	for _, field := range fields {
		i := 0
		for i < len(field) && (field[i] >= '0' && field[i] <= '9' || field[i] == '.') {
			i++
		}
		if i == 0 {
			t.Fatalf("systemd duration %q does not start with a number", value)
		}
		n, err := strconv.ParseFloat(field[:i], 64)
		if err != nil {
			t.Fatalf("systemd duration %q: %v", value, err)
		}
		var scale time.Duration
		switch unit := field[i:]; unit {
		case "", "s", "sec", "second", "seconds":
			scale = time.Second
		case "ms", "msec":
			scale = time.Millisecond
		case "min", "minute", "minutes":
			scale = time.Minute
		case "h", "hr", "hour", "hours":
			scale = time.Hour
		default:
			t.Fatalf("systemd duration %q has an unsupported unit %q", value, unit)
		}
		total += time.Duration(n * float64(scale))
	}
	return total
}
