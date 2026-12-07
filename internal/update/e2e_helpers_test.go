//go:build windows || linux

package update

// Helpers shared by the platform service harnesses in e2e_windows_test.go and
// e2e_linux_test.go: building the throwaway agent images, reading the update
// audit log and state, and serving local management and update origins from the
// test process. Everything either harness asserts is in those files; this file
// only knows how to produce the evidence.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"cscanner/internal/server"
)

// e2eEnv asks for the platform harness, so one runner-script convention covers
// both. The normal test run must stay unprivileged.
const e2eEnv = "CSCANNER_E2E"

// e2eUnreachable is the management server and update origin the throwaway
// service is configured with while only the service-manager path is under test.
// Nothing listens there, so a sync fails with a transport error, which the agent
// deliberately does not blame on the build (AGENT_SPEC.md §9.2) and which never
// triggers a rollback.
const e2eUnreachable = "https://127.0.0.1:1"

// e2eAudit counts the update audit events written so far. The running agent
// appends to it (on Windows through the detached restart helper), which is why
// it is the record of a restart the test did not perform itself; counting lets a
// phase require a record that an earlier phase also wrote to have happened
// again.
func e2eAudit(stateDir string) map[string]int {
	raw, err := os.ReadFile(filepath.Join(stateDir, "update", "audit.log"))
	if err != nil {
		return map[string]int{}
	}
	events := make(map[string]int)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var rec struct {
			Event string `json:"event"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Event != "" {
			events[rec.Event]++
		}
	}
	return events
}

// e2eUpdateState reads the update client's persisted verification state. A
// missing file means no check has completed yet, which is not an error while the
// service is starting; the file itself is written atomically.
func e2eUpdateState(stateDir string) State {
	raw, err := os.ReadFile(filepath.Join(stateDir, "update", "state.json"))
	if err != nil {
		return State{}
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}
	}
	return st
}

// e2eAssertAuditLine requires one audit record to name both the event and the
// build it is about, which is stronger than the event merely appearing.
func e2eAssertAuditLine(t *testing.T, stateDir, event, version string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "update", "audit.log"))
	if err != nil {
		t.Fatalf("reading the update audit log: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, `"event":"`+event+`"`) && strings.Contains(line, version) {
			return
		}
	}
	t.Fatalf("the audit log has no %s record for %s: %s", event, version, raw)
}

func e2eKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// e2eGoExe is the toolchain the runner scripts found, which may be
// .toolchain/go/bin/go and therefore not on PATH.
func e2eGoExe() string {
	if goExe := os.Getenv("CSCANNER_E2E_GO"); goExe != "" {
		return goExe
	}
	return "go"
}

func e2eBuildAgent(t *testing.T, root, out, version string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatalf("creating the build directory: %v", err)
	}
	goExe := e2eGoExe()
	cmd := exec.Command(goExe, "build", "-trimpath",
		"-ldflags", "-X cscanner/internal/buildinfo.Version="+version,
		"-o", out, "./cmd/cscanner-agent")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if raw, err := cmd.CombinedOutput(); err != nil {
		script := "scripts/windows-service-e2e.ps1"
		if runtime.GOOS != "windows" {
			script = "scripts/linux-service-e2e.sh"
		}
		t.Fatalf("building the %s agent with %s: %v (run %s)\n%s", version, goExe, err, script, raw)
	}
}

// e2eLocalOrigins starts the two origins a restarted build needs to prove
// itself, from the test process on loopback:
//
//   - the real management server in its documented local mode (no enrollment),
//     behind httptest's TLS certificate, which the agent is given as -server-ca;
//   - a dev-signed TUF repository (newRepo, the same keys and metadata code the
//     unit tests use) publishing the exact bytes of targetExe, so verifying the
//     repository records the running build instead of installing another one
//     behind the test's back. It is returned so a phase can assert the target
//     was never fetched.
func e2eLocalOrigins(t *testing.T, dir, targetExe, targetVersion string) (syncURL, caFile, updateURL, rootFile string, updateRepo *repo) {
	t.Helper()
	mgmt, err := server.New(server.Config{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("building the local management server: %v", err)
	}
	ts := httptest.NewTLSServer(mgmt.Handler())
	t.Cleanup(ts.Close)
	caFile = filepath.Join(dir, "server-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("writing the local server's certificate: %v", err)
	}

	body, err := os.ReadFile(targetExe)
	if err != nil {
		t.Fatalf("reading the target build for the update repository: %v", err)
	}
	repo := newRepo(t)
	repo.targetBody = body
	repo.targetVersion = targetVersion
	// Published before the URL is handed to the service, so nothing can be
	// fetching metadata while these fields change.
	repo.publish()
	rootFile = filepath.Join(dir, "initial-root.json")
	if err := os.WriteFile(rootFile, repo.rootRaw, 0o600); err != nil {
		t.Fatalf("writing the initial TUF root: %v", err)
	}
	return ts.URL, caFile, repo.server.URL, rootFile, repo
}

func e2eDigest(t *testing.T, path string) (string, int64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("hashing %s: %v", path, err)
	}
	defer f.Close()
	sum := sha256.New()
	n, err := io.Copy(sum, f)
	if err != nil {
		t.Fatalf("hashing %s: %v", path, err)
	}
	return hex.EncodeToString(sum.Sum(nil)), n
}

// e2eAgeRestart moves the recorded start back by age: the state a build that
// crash-looped through its whole window leaves behind. Waiting the real window out
// is the alternative; everything else about the crash loop is real.
func e2eAgeRestart(t *testing.T, stateDir string, age time.Duration) {
	t.Helper()
	path := filepath.Join(stateDir, "update", "restart.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the pending restart record: %v", err)
	}
	var rec restartRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decoding the pending restart record: %v", err)
	}
	if rec.StartedAt == nil {
		t.Fatalf("the restarted build has not recorded its start yet: %s", raw)
	}
	aged := rec.StartedAt.Add(-age)
	rec.StartedAt = &aged
	if raw, err = json.Marshal(rec); err != nil {
		t.Fatalf("encoding the aged restart record: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("aging the restart record: %v", err)
	}
}

// e2eBuildDeadAgent builds a valid executable that answers the installer's
// self-test and exits immediately at any other startup: a build that passes
// verification and then cannot run as the service. The real agent cannot be put
// in that state from outside - either it passes its self-test and runs, or it
// refuses its self-test at install time and is restored before any restart - so
// these phases need a build of their own.
func e2eBuildDeadAgent(t *testing.T, out string) {
	t.Helper()
	src := t.TempDir()
	module := "module cscanner-e2e-dead\n\ngo 1.21\n"
	program := `// A build that answers the install-time self-test and cannot run.
package main

import "os"

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "-selftest" {
			return
		}
	}
	os.Exit(1)
}
`
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte(module), 0o644); err != nil {
		t.Fatalf("writing the go.mod of the build that cannot run: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(program), 0o644); err != nil {
		t.Fatalf("writing the source of the build that cannot run: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatalf("creating the dead build directory: %v", err)
	}
	cmd := exec.Command(e2eGoExe(), "build", "-trimpath", "-o", out, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the build that cannot run: %v\n%s", err, raw)
	}
}

func e2eAgentVersion(t *testing.T, exe string) string {
	t.Helper()
	raw, err := exec.Command(exe, "-version").Output()
	if err != nil {
		t.Fatalf("running %s -version: %v", exe, err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		t.Fatalf("%s -version printed %q", exe, raw)
	}
	return fields[1]
}
