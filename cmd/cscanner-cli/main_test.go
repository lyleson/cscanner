package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol/v1"
)

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// cli runs the CLI against a fake server and returns its exit status and its
// two outputs. The fake server stands in for the management server so the test
// pins what the CLI sends, which is the part the server's own tests cannot see.
func cli(t *testing.T, handler http.HandlerFunc, stdin string, args ...string) (int, string, string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	var out, errOut strings.Builder
	code := run(append([]string{"-server", srv.URL, "-user", "alice"}, args...), os.Getenv,
		strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestApproveNamesTheChannelReleaseAndHash(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var (
		got                 v1.ReleaseDecisionRequest
		method, path        string
		user, pass          string
		reached             bool
		hasBasicCredentials bool
	)
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		reached = true
		method, path = r.Method, r.URL.Path
		user, pass, hasBasicCredentials = r.BasicAuth()
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the decision body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"protocol":1,"release":{"channel":"stable","release":"0.3.0","sha256":%q,"state":"approved","decided_at":"2026-06-02T10:00:00Z","decided_by":"alice"}}`, testSHA)
	}, "", "release", "approve", "-reason", "canary passed", "-not-before", "2026-06-03T00:00:00Z", "stable", "0.3.0", testSHA)

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !reached {
		t.Fatal("no request reached the server")
	}
	if method != http.MethodPost || path != v1.PathReleases {
		t.Errorf("request = %s %s, want POST %s", method, path, v1.PathReleases)
	}
	if !hasBasicCredentials || user != "alice" || pass != "s3cret" {
		t.Errorf("credentials = %q/%q (present %v), want the -user and the password", user, pass, hasBasicCredentials)
	}
	if got.Channel != "stable" || got.Release != "0.3.0" || got.SHA256 != testSHA || got.State != "approved" {
		t.Errorf("decision = %+v, want stable 0.3.0 at the given hash and approved", got)
	}
	if got.Reason != "canary passed" {
		t.Errorf("reason = %q", got.Reason)
	}
	if got.NotBefore == nil || !got.NotBefore.Equal(time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("not_before = %v, want 2026-06-03T00:00:00Z", got.NotBefore)
	}
	if !strings.Contains(out, "approved release 0.3.0") || !strings.Contains(out, testSHA) {
		t.Errorf("output does not name the decision: %q", out)
	}
	if strings.Contains(out+errOut, "s3cret") {
		t.Error("the password was printed")
	}
}

func TestRejectNeedsNoHash(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.ReleaseDecisionRequest
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the decision body: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"protocol":1,"release":{"channel":"beta","release":"0.6.0","state":"rejected","decided_at":"2026-06-02T10:00:00Z","decided_by":"alice"}}`)
	}, "", "release", "reject", "-reason", "regression", "beta", "0.6.0")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if got.State != "rejected" || got.SHA256 != "" || got.Reason != "regression" {
		t.Errorf("decision = %+v, want a rejection without a hash", got)
	}
	if !strings.Contains(out, "rejected release 0.6.0") {
		t.Errorf("output = %q", out)
	}
}

func TestPlanTurnsWaveSpecsIntoWaves(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.RolloutRequest
	var path string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the plan: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"protocol":1,"rollout":{"id":"roll-1","channel":"stable","release":"0.3.0","sha256":%q,"state":"active","starts_at":"2026-06-02T10:00:00Z","created_at":"2026-06-02T10:00:00Z","waves":[{"percent":10,"starts_after_seconds":0,"window_seconds":3600,"state":"pending","starts_at":"2026-06-02T10:00:00Z","devices":0,"completed":0}]}}`, testSHA)
	}, "", "rollout", "plan", "-channel", "stable",
		"-wave", "percent=10,starts_after=0,window=1h",
		"-wave", "group=ring-1,starts_after=1h,promote_on_health")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathRollouts {
		t.Errorf("path = %q, want %q", path, v1.PathRollouts)
	}
	if got.Channel != "stable" || len(got.Waves) != 2 {
		t.Fatalf("plan = %+v, want channel stable with two waves", got)
	}
	first := got.Waves[0]
	if first.Percent != 10 || first.StartsAfterSeconds != 0 || first.WindowSeconds != 3600 {
		t.Errorf("first wave = %+v, want 10%% from the start with a one-hour window", first)
	}
	second := got.Waves[1]
	if len(second.Groups) != 1 || second.Groups[0] != "ring-1" || !second.PromoteOnHealth || second.StartsAfterSeconds != 3600 {
		t.Errorf("second wave = %+v, want group ring-1 one hour in and promoted on health", second)
	}
	if !strings.Contains(out, "roll-1") {
		t.Errorf("output does not name the plan: %q", out)
	}
}

func TestBadWaveSpecIsRefusedBeforeTheRequest(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	cases := []struct{ name, spec, want string }{
		{"unknown field", "percent=10,colour=red", "colour"},
		{"percent out of range", "percent=150", "percent"},
		{"bad duration", "percent=10,window=soon", "duration"},
		{"selects nothing", "promote_on_health", "selects nothing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var reached bool
			code, _, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusInternalServerError)
			}, "", "rollout", "plan", "-channel", "stable", "-wave", tc.spec)
			if code != 2 {
				t.Errorf("exit = %d, want 2 for a bad spec", code)
			}
			if reached {
				t.Error("a malformed wave was sent to the server")
			}
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", errOut, tc.want)
			}
		})
	}
}

func TestHaltSendsTheStateAndReason(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.RolloutStateRequest
	var path string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the state change: %v", err)
		}
		fmt.Fprintf(w, `{"protocol":1,"rollout":{"id":"roll-1","channel":"stable","release":"0.3.0","sha256":%q,"state":"halted","starts_at":"2026-06-02T10:00:00Z","created_at":"2026-06-02T10:00:00Z","waves":[]}}`, testSHA)
	}, "", "rollout", "halt", "-reason", "failures in wave 1", "roll-1")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathRolloutPrefix+"roll-1" {
		t.Errorf("path = %q, want the rollout id appended", path)
	}
	if got.State != "halted" || got.Reason != "failures in wave 1" {
		t.Errorf("body = %+v", got)
	}
	if !strings.Contains(out, "is now halted") {
		t.Errorf("output = %q", out)
	}
}

func TestDeviceGroupAndUngroup(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	cases := []struct {
		name  string
		args  []string
		want  v1.DeviceGroupRequest
		print string
	}{
		{"group", []string{"device", "group", "dev-1", "ring-1"}, v1.DeviceGroupRequest{DeviceID: "dev-1", Group: "ring-1"}, `group "ring-1"`},
		{"ungroup", []string{"device", "ungroup", "dev-1"}, v1.DeviceGroupRequest{DeviceID: "dev-1", Group: ""}, "no group"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got v1.DeviceGroupRequest
			code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
					t.Errorf("decoding the group: %v", err)
				}
				fmt.Fprintf(w, `{"protocol":1,"device_id":%q,"group":%q}`, got.DeviceID, got.Group)
			}, "", tc.args...)
			if code != 0 {
				t.Fatalf("exit = %d, stderr = %q", code, errOut)
			}
			if got != tc.want {
				t.Errorf("body = %+v, want %+v", got, tc.want)
			}
			if !strings.Contains(out, tc.print) {
				t.Errorf("output = %q, want it to mention %q", out, tc.print)
			}
		})
	}
}

func TestApproveDeviceSendsTheDeviceID(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.DeviceApproveRequest
	var path string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the approval: %v", err)
		}
		fmt.Fprint(w, `{"protocol":1,"device_id":"dev-1","approved_at":"2026-06-02T10:00:00Z"}`)
	}, "", "device", "approve", "dev-1")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathDeviceApprove {
		t.Errorf("path = %q, want %q", path, v1.PathDeviceApprove)
	}
	if got.DeviceID != "dev-1" {
		t.Errorf("body = %+v, want dev-1", got)
	}
	if !strings.Contains(out, "approved device dev-1") {
		t.Errorf("output = %q", out)
	}
}

func TestRevokeSendsTheDeviceAndReason(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.RevokeRequest
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the revocation: %v", err)
		}
		fmt.Fprint(w, `{"protocol":1,"device_id":"dev-1","revoked_at":"2026-06-02T10:00:00Z"}`)
	}, "", "device", "revoke", "-reason", "host retired", "dev-1")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if got.DeviceID != "dev-1" || got.Reason != "host retired" {
		t.Errorf("body = %+v", got)
	}
	if !strings.Contains(out, "revoked device dev-1") {
		t.Errorf("output = %q", out)
	}
}

func TestJobCollectUsesTheOnlyImplementedKind(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.JobAssignRequest
	var path string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the job: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"protocol":1,"job":{"id":"job-1","kind":"collect","not_before":"2026-06-02T10:00:00Z","not_after":"2026-06-02T11:00:00Z","deadline":"2026-06-02T11:00:00Z"}}`)
	}, "", "job", "collect", "-profile", "full", "-not-after", "2026-06-02T11:00:00Z", "dev-1")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathJobs {
		t.Errorf("path = %q, want %q", path, v1.PathJobs)
	}
	if got.DeviceID != "dev-1" || got.Kind != v1.JobKindCollect || got.Profile != "full" {
		t.Errorf("body = %+v, want a collect job for dev-1 with the full profile", got)
	}
	if got.NotBefore != nil || got.Deadline != nil {
		t.Errorf("body = %+v, want omitted times left for the server to default", got)
	}
	if got.NotAfter == nil || !got.NotAfter.Equal(time.Date(2026, 6, 2, 11, 0, 0, 0, time.UTC)) {
		t.Errorf("not_after = %v", got.NotAfter)
	}
	if !strings.Contains(out, "assigned collect job job-1") {
		t.Errorf("output = %q", out)
	}
}

func TestJobCancelSendsReason(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var got v1.JobCancelRequest
	var path, method string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding the cancellation: %v", err)
		}
		fmt.Fprint(w, `{"protocol":1,"job_id":"job-1","state":"cancelled","closed_at":"2026-06-02T10:00:00Z"}`)
	}, "", "job", "cancel", "-reason", "stale", "job-1")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if method != http.MethodPost || path != v1.PathJobPrefix+"job-1/cancel" {
		t.Errorf("request = %s %s, want POST %sjob-1/cancel", method, path, v1.PathJobPrefix)
	}
	if got.Reason != "stale" {
		t.Errorf("reason = %q, want stale", got.Reason)
	}
	if !strings.Contains(out, "cancelled job job-1") {
		t.Errorf("output = %q", out)
	}
}

func TestServerRefusalIsReported(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"protocol":1,"error":"forbidden","message":"this action needs the admin role"}`)
	}, "", "release", "approve", "stable", "0.3.0", testSHA)

	if code != 1 {
		t.Errorf("exit = %d, want 1 for a refusal", code)
	}
	if out != "" {
		t.Errorf("stdout = %q, want nothing on a refusal", out)
	}
	for _, want := range []string{"403", "forbidden", "admin role"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr = %q, want it to contain %q", errOut, want)
		}
	}
}

func TestReleaseListShowsTheDecision(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var path, method string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path, method = r.URL.Path, r.Method
		fmt.Fprintf(w, `{"protocol":1,"releases":[{"channel":"stable","release":"0.3.0","sha256":%q,"state":"approved","decided_at":"2026-06-02T10:00:00Z","decided_by":"alice"}]}`, testSHA)
	}, "", "release", "list")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if method != http.MethodGet || path != v1.PathReleases {
		t.Errorf("request = %s %s, want GET %s", method, path, v1.PathReleases)
	}
	for _, want := range []string{"CHANNEL", "stable", "approved", "alice", testSHA} {
		if !strings.Contains(out, want) {
			t.Errorf("output = %q, want it to contain %q", out, want)
		}
	}
}

func TestShowRolloutRendersWavesAndFailures(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var path string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		fmt.Fprintf(w, `{"protocol":1,"rollout":{"id":"roll-1","channel":"stable","release":"0.3.0","sha256":%q,"state":"halted","starts_at":"2026-06-02T10:00:00Z","created_at":"2026-06-02T10:00:00Z","created_by":"alice","waves":[
			{"percent":10,"state":"closed","starts_at":"2026-06-02T10:00:00Z","window_closes_at":"2026-06-02T11:00:00Z","devices":4,"completed":4},
			{"groups":["ring-1"],"promote_on_health":true,"state":"blocked","starts_at":"2026-06-02T11:00:00Z","devices":2,"completed":0,"failed":[{"device_id":"dev-9","at":"2026-06-02T11:30:00Z","message":"hash mismatch"}]}]}}`, testSHA)
	}, "", "rollout", "show", "roll-1")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathRolloutPrefix+"roll-1" {
		t.Errorf("path = %q", path)
	}
	for _, want := range []string{"roll-1", "halted", "closed", "groups ring-1", "promote on health", "dev-9", "hash mismatch"} {
		if !strings.Contains(out, want) {
			t.Errorf("output = %q, want it to contain %q", out, want)
		}
	}
}

// The audit command sends every filter the API takes and prints the records with
// the retention facts, so a shorter trail is never read as the whole one.
func TestAuditSendsEveryFilterAndShowsTheTrail(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var path string
	var query url.Values
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		path, query = r.URL.Path, r.URL.Query()
		fmt.Fprint(w, `{"protocol":1,"retention":{"policy":"the server appends and never deletes","oldest":"2026-06-01T09:00:00Z"},"records":[
			{"time":"2026-06-02T10:00:00Z","actor":"alice","role":"admin","action":"release.approve","target":"stable/0.3.0","outcome":"allowed","detail":"version 0.3.0","remote":"127.0.0.1:50001","request_id":"req-1"},
			{"time":"2026-06-02T09:00:00Z","actor":"vic","role":"viewer","action":"device.revoke","outcome":"refused","detail":"the viewer role does not allow this action"}],"damaged":1,"truncated":true}`)
	}, "", "audit", "-since", "2026-06-01T00:00:00Z", "-actor", "alice",
		"-action", "release.approve", "-outcome", "allowed", "-limit", "20")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathAudit {
		t.Errorf("path = %q, want %q", path, v1.PathAudit)
	}
	for name, want := range map[string]string{
		"since":   "2026-06-01T00:00:00Z",
		"actor":   "alice",
		"action":  "release.approve",
		"outcome": "allowed",
		"limit":   "20",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("query %s = %q, want %q", name, got, want)
		}
	}
	for _, want := range []string{
		"TIME", "ACTOR", "release.approve", "stable/0.3.0", "alice (admin)", "allowed",
		"2026-06-02T10:00:00Z", "device.revoke", "refused", "vic (viewer)",
		"oldest record the server still holds: 2026-06-01T09:00:00Z",
		"the server appends and never deletes",
		"damaged lines: 1",
		"the scan stopped at its size bound",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output = %q, want it to contain %q", out, want)
		}
	}
}

// A since with a fraction of a second is sent as written, so the CLI does not
// widen the window the operator asked for.
func TestAuditKeepsTheFractionInSince(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var query url.Values
	code, _, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query()
		fmt.Fprint(w, `{"protocol":1,"retention":{"policy":"append only"},"records":[]}`)
	}, "", "audit", "-since", "2026-06-01T09:00:00.750+08:00")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if got, want := query.Get("since"), "2026-06-01T01:00:00.75Z"; got != want {
		t.Errorf("query since = %q, want %q in UTC with the fraction kept", got, want)
	}
}

// A filter that cannot be sent is refused before the password or the request
// leaves the machine, and it exits 2 so a script can tell it from a refusal.
func TestAuditRefusesAFilterItCannotSend(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"limit above the maximum", []string{"-limit", "5000"}, "1 to 1000"},
		{"limit zero", []string{"-limit", "0"}, "1 to 1000"},
		{"limit below one", []string{"-limit", "-3"}, "1 to 1000"},
		{"limit is not a number", []string{"-limit", "ten"}, "1 to 1000"},
		{"a time that is not RFC3339", []string{"-since", "yesterday"}, "not a time"},
		{"an argument instead of a flag", []string{"alice"}, "no arguments"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached bool
			code, _, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusInternalServerError)
			}, "", append([]string{"audit"}, tc.args...)...)
			if code != 2 {
				t.Errorf("exit = %d, want 2 for a filter that cannot be sent", code)
			}
			if reached {
				t.Error("a filter that cannot be sent was sent to the server")
			}
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", errOut, tc.want)
			}
		})
	}
}

func TestReleaseBuildRefusesDevTLS(t *testing.T) {
	old := buildinfo.Version
	buildinfo.Version = "1.0.0"
	t.Cleanup(func() { buildinfo.Version = old })
	t.Setenv(envPassword, "s3cret")

	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a release build contacted the server with an unverified certificate")
	}, "", "-insecure-dev-tls", "release", "list")

	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	if out != "" {
		t.Errorf("stdout = %q", out)
	}
	if !strings.Contains(errOut, "insecure-dev-tls") || !strings.Contains(errOut, "1.0.0") {
		t.Errorf("stderr = %q, want it to name the flag and the build", errOut)
	}
}

func TestPlainHTTPIsRefusedOffLoopback(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var out, errOut strings.Builder
	code := run([]string{"-server", "http://192.0.2.1:8443", "-user", "alice", "release", "list"},
		os.Getenv, strings.NewReader(""), &out, &errOut)

	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q", out.String())
	}
	if !strings.Contains(errOut.String(), "https") {
		t.Errorf("stderr = %q, want it to ask for https", errOut.String())
	}
}

func TestVersionPrintsTheBuild(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"-version"}, os.Getenv, strings.NewReader(""), &out, &errOut)

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "cscanner-cli ") {
		t.Errorf("output = %q, want the build line", out.String())
	}
}

func TestPasswordComesFromTheEnvironmentOrAPipe(t *testing.T) {
	t.Run("environment", func(t *testing.T) {
		t.Setenv(envPassword, "from-env")
		var pass string
		code, _, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
			_, pass, _ = r.BasicAuth()
			fmt.Fprint(w, `{"protocol":1,"releases":[]}`)
		}, "", "release", "list")
		if code != 0 || pass != "from-env" {
			t.Errorf("exit = %d, password = %q, stderr = %q", code, pass, errOut)
		}
	})
	t.Run("piped", func(t *testing.T) {
		t.Setenv(envPassword, "")
		var pass string
		code, _, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
			_, pass, _ = r.BasicAuth()
			fmt.Fprint(w, `{"protocol":1,"releases":[]}`)
		}, "from-pipe\n", "release", "list")
		if code != 0 || pass != "from-pipe" {
			t.Errorf("exit = %d, password = %q, stderr = %q", code, pass, errOut)
		}
	})
	t.Run("missing", func(t *testing.T) {
		t.Setenv(envPassword, "")
		code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("a request was sent without a password")
		}, "", "release", "list")
		if code != 2 {
			t.Errorf("exit = %d, want 2", code)
		}
		if out != "" {
			t.Errorf("stdout = %q", out)
		}
		if !strings.Contains(errOut, envPassword) {
			t.Errorf("stderr = %q, want it to name %s", errOut, envPassword)
		}
	})
}
