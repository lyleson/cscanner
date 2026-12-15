package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// fakeServer is an in-process stand-in for the sync endpoint. It records every
// request and answers call n (1-based) with respond(n).
type fakeServer struct {
	t       *testing.T
	srv     *httptest.Server
	respond func(call int) (status int, body any)

	mu       sync.Mutex
	requests []v1.SyncRequest
	arrivals []time.Time
}

func newFakeServer(t *testing.T, respond func(call int) (int, any)) *fakeServer {
	t.Helper()
	f := &fakeServer{t: t, respond: respond}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != v1.PathSync || r.Method != http.MethodPost {
		f.t.Errorf("unexpected request %s %s, want POST %s", r.Method, r.URL.Path, v1.PathSync)
		w.WriteHeader(http.StatusNotFound)
		return
	}

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Errorf("reading sync request: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var req v1.SyncRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		f.t.Errorf("decoding sync request: %v; body: %s", err, raw)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.arrivals = append(f.arrivals, time.Now())
	call := len(f.requests)
	f.mu.Unlock()

	status, body := f.respond(call)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		// Write errors are ignored: a test may cancel the agent while it is
		// still reading the response.
		_ = json.NewEncoder(w).Encode(body)
	}
}

// calls returns a snapshot of the requests received so far.
func (f *fakeServer) calls() []v1.SyncRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]v1.SyncRequest(nil), f.requests...)
}

// gap is the time between the arrivals of call i and call i+1.
func (f *fakeServer) gap(i int) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.arrivals[i+1].Sub(f.arrivals[i])
}

// newStaticServer answers every request with status and body verbatim. Serving
// raw text (rather than a JSON value) keeps malformed-body cases expressible.
func newStaticServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// jsonBody encodes v as the body of a static server.
func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encoding test body: %v", err)
	}
	return string(b)
}

func newTestAgent(t *testing.T, serverURL string, cfg Config) (*Agent, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	cfg.ServerURL = serverURL
	cfg.InsecureDevTLS = true // the fake server is plain http
	cfg.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	a, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a, logs
}

// runAgent runs the loop until the context is cancelled, and fails the test if
// it does not return in time. The logs may be read once it returns.
func runAgent(t *testing.T, a *Agent, ctx context.Context) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
		return nil
	}
}

// The MSI always passes -service so an update can restart the SCM service. A
// service name without an update origin is valid: the agent runs normally and
// simply has no installer to restart.
func TestServiceNameWithoutUpdateURLIsAccepted(t *testing.T) {
	a, err := New(Config{
		ServerURL: "https://example.test",
		StateDir:  t.TempDir(),
		Service:   "cscanner-agent",
		Logger:    quietLogger(),
	})
	if err != nil {
		t.Fatalf("New with a service name and no update URL: %v", err)
	}
	if a.installer != nil {
		t.Error("an agent without an update URL has an installer")
	}
}

func TestRunSyncsAndKeepsGoing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFakeServer(t, func(call int) (int, any) {
		if call >= 2 {
			cancel() // proven that the first sync completed and the loop went on
		}
		return http.StatusOK, v1.SyncResponse{
			Protocol:   v1.Version,
			ServerTime: time.Now().UTC(),
			Sync:       v1.SyncLimits{},
		}
	})

	a, logs := newTestAgent(t, f.srv.URL, Config{Channel: "beta", Interval: 5 * time.Millisecond})
	if err := runAgent(t, a, ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}

	calls := f.calls()
	if len(calls) < 2 {
		t.Fatalf("sync requests = %d, want at least 2", len(calls))
	}

	req := calls[0]
	if req.Protocol != v1.Version {
		t.Errorf("protocol = %d, want %d", req.Protocol, v1.Version)
	}
	if req.Agent.UUID == "" {
		t.Error("agent.uuid is empty")
	}
	if req.Agent.Version != buildinfo.Version {
		t.Errorf("agent.version = %q, want %q", req.Agent.Version, buildinfo.Version)
	}
	if req.Agent.Platform != runtime.GOOS || req.Agent.Arch != runtime.GOARCH {
		t.Errorf("agent platform = %s/%s, want %s/%s",
			req.Agent.Platform, req.Agent.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if req.Agent.Channel != "beta" {
		t.Errorf("agent.channel = %q, want beta", req.Agent.Channel)
	}
	if req.SentAt.IsZero() {
		t.Error("sent_at is zero")
	}
	if req.Queue.Pressure != v1.PressureNormal {
		t.Errorf("queue.pressure = %q, want %q", req.Queue.Pressure, v1.PressureNormal)
	}

	if !strings.Contains(logs.String(), "sync completed") {
		t.Errorf("logs do not record a completed sync:\n%s", logs)
	}
	if a.attempt != 0 {
		t.Errorf("attempt = %d after a successful sync, want 0", a.attempt)
	}
}

func TestRunRetriesWithBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFakeServer(t, func(call int) (int, any) {
		if call == 1 {
			return http.StatusServiceUnavailable, v1.ErrorResponse{
				Protocol: v1.Version,
				Error:    "unavailable",
				Message:  "maintenance window",
			}
		}
		if call >= 3 {
			// The retry at call 2 succeeded; stop the loop on the next round.
			cancel()
		}
		return http.StatusOK, v1.SyncResponse{Protocol: v1.Version, ServerTime: time.Now().UTC()}
	})

	a, logs := newTestAgent(t, f.srv.URL, Config{Interval: 5 * time.Millisecond})
	a.minBackoff = 50 * time.Millisecond
	a.maxBackoff = time.Second

	if err := runAgent(t, a, ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := len(f.calls()); got < 3 {
		t.Fatalf("sync requests = %d, want at least 3 (failure, retry, next round)", got)
	}
	// backoffDelay never returns less than half of the base delay, so a retry
	// that arrives sooner than that did not honour the backoff.
	if gap := f.gap(0); gap < 20*time.Millisecond {
		t.Errorf("retry after %s, want it delayed by the backoff", gap)
	} else if gap > 5*time.Second {
		t.Errorf("retry after %s, want it bounded by the backoff", gap)
	}

	if !strings.Contains(logs.String(), "sync failed") {
		t.Errorf("logs do not record the failed sync:\n%s", logs)
	}
	if !strings.Contains(logs.String(), "attempt=1") {
		t.Errorf("logs do not record the retry attempt:\n%s", logs)
	}
	if a.attempt != 0 {
		t.Errorf("attempt = %d after recovery, want 0", a.attempt)
	}
}

func TestRunWaitsMaxBackoffForIncompatibleAgent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFakeServer(t, func(call int) (int, any) {
		if call == 1 {
			return http.StatusConflict, v1.IncompatibleAgentError{
				Protocol:      protocol.Current,
				Error:         protocol.CodeIncompatibleAgent,
				Reason:        "agent protocol 1 is outside the server support window",
				AgentProtocol: 1,
				Supported:     []int{2},
				Action:        "upgrade the agent to a supported release",
			}
		}
		cancel()
		return http.StatusOK, v1.SyncResponse{Protocol: v1.Version, ServerTime: time.Now().UTC()}
	})

	a, logs := newTestAgent(t, f.srv.URL, Config{Interval: 5 * time.Millisecond})
	a.minBackoff = 5 * time.Millisecond
	a.maxBackoff = 150 * time.Millisecond

	if err := runAgent(t, a, ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := len(f.calls()); got != 2 {
		t.Fatalf("sync requests = %d, want 2", got)
	}
	// The incompatible path waits the full cap, without jitter, instead of
	// hammering a server that will keep refusing this agent.
	if gap := f.gap(0); gap < a.maxBackoff {
		t.Errorf("retry after %s, want at least %s", gap, a.maxBackoff)
	}

	out := logs.String()
	if !strings.Contains(out, "rejected this agent's protocol version") {
		t.Errorf("logs do not record the rejection:\n%s", out)
	}
	if !strings.Contains(out, "upgrade the agent to a supported release") {
		t.Errorf("logs do not surface the server's action:\n%s", out)
	}
	if a.attempt != 0 {
		t.Errorf("attempt = %d after an incompatible response, want 0 (no retry budget burned)", a.attempt)
	}
}

// syncOnceError runs one sync against a static server and returns the error,
// requiring the call to fail without a response.
func syncOnceError(t *testing.T, srv *httptest.Server) error {
	t.Helper()
	a, _ := newTestAgent(t, srv.URL, Config{})
	resp, err := a.SyncOnce(context.Background())
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
	if err == nil {
		t.Error("error = nil, want a failure")
	}
	return err
}

func TestSyncOnceReturnsIncompatibleError(t *testing.T) {
	srv := newStaticServer(t, http.StatusConflict, jsonBody(t, v1.IncompatibleAgentError{
		Protocol:      protocol.Current,
		Error:         protocol.CodeIncompatibleAgent,
		Reason:        "protocol 1 is not supported",
		AgentProtocol: 1,
		Supported:     []int{2},
		Action:        "upgrade the agent",
	}))

	err := syncOnceError(t, srv)

	var inc *IncompatibleError
	if !errors.As(err, &inc) {
		t.Fatalf("error = %v (%T), want *IncompatibleError", err, err)
	}
	if inc.Body.Error != protocol.CodeIncompatibleAgent {
		t.Errorf("error code = %q, want %q", inc.Body.Error, protocol.CodeIncompatibleAgent)
	}
	if inc.Body.AgentProtocol != v1.Version {
		t.Errorf("agent_protocol = %d, want %d", inc.Body.AgentProtocol, v1.Version)
	}
	if len(inc.Body.Supported) != 1 || inc.Body.Supported[0] != 2 {
		t.Errorf("supported = %v, want [2]", inc.Body.Supported)
	}
	if !strings.Contains(inc.Error(), "upgrade the agent") {
		t.Errorf("message = %q, want it to include the server's action", inc.Error())
	}
}

// Every non-2xx answer that is not a structured incompatible_agent result is a
// generic failure carrying the status and whatever the body explained.
func TestSyncOnceReportsServerErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   []string
	}{
		{
			name:   "structured error body",
			status: http.StatusServiceUnavailable,
			body: jsonBody(t, v1.ErrorResponse{
				Protocol: v1.Version,
				Error:    protocol.CodeNotImplemented,
				Message:  "ingestion is not implemented yet",
			}),
			want: []string{"503", protocol.CodeNotImplemented, "ingestion is not implemented yet"},
		},
		{
			name:   "conflict without an incompatible_agent body",
			status: http.StatusConflict,
			body:   jsonBody(t, v1.ErrorResponse{Protocol: v1.Version, Error: "conflict", Message: "duplicate"}),
			want:   []string{"409", "duplicate"},
		},
		{
			name:   "body without an error code",
			status: http.StatusBadGateway,
			body:   jsonBody(t, v1.ErrorResponse{Protocol: v1.Version}),
			want:   []string{"502"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := syncOnceError(t, newStaticServer(t, tc.status, tc.body))

			var inc *IncompatibleError
			if errors.As(err, &inc) {
				t.Fatalf("error = %v, want a generic error, not *IncompatibleError", err)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestSyncOnceReportsUnreachableServer(t *testing.T) {
	srv := newStaticServer(t, http.StatusOK, jsonBody(t, v1.SyncResponse{Protocol: v1.Version}))
	srv.Close() // connection refused from here on

	err := syncOnceError(t, srv)
	if err == nil || !strings.Contains(err.Error(), protocol.CodeServerUnreachable) {
		t.Errorf("error = %v, want it to carry %q", err, protocol.CodeServerUnreachable)
	}
}

// A transport refusal is an operator problem, not a transient one: it must reach
// the Run loop as an IdentityError so the agent backs off instead of retrying a
// request that can never succeed.
func TestSyncOnceReportsTransportRefusalAsIdentityError(t *testing.T) {
	for _, code := range []string{
		protocol.CodeClientCertificateRequired,
		protocol.CodeDeviceMismatch,
		protocol.CodeSignatureInvalid,
	} {
		t.Run(code, func(t *testing.T) {
			srv := newStaticServer(t, http.StatusUnauthorized, jsonBody(t, v1.ErrorResponse{
				Protocol: v1.Version,
				Error:    code,
				Message:  "refused",
			}))
			err := syncOnceError(t, srv)

			var identity *IdentityError
			if !errors.As(err, &identity) {
				t.Fatalf("error = %v (%T), want *IdentityError", err, err)
			}
			if identity.Code != code {
				t.Errorf("identity code = %q, want %q", identity.Code, code)
			}
		})
	}
}

func TestSyncOnceRejectsWrongResponseProtocol(t *testing.T) {
	srv := newStaticServer(t, http.StatusOK, jsonBody(t, v1.SyncResponse{
		Protocol:   v1.Version + 1,
		ServerTime: time.Now().UTC(),
	}))

	err := syncOnceError(t, srv)
	want := fmt.Sprintf("protocol %d, expected %d", v1.Version+1, v1.Version)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want it to report %q", err, want)
	}
}

func TestSyncOnceRejectsMalformedResponse(t *testing.T) {
	srv := newStaticServer(t, http.StatusOK, `{"protocol": 1, "server_time":`)

	err := syncOnceError(t, srv)
	if err == nil || !strings.Contains(err.Error(), "decoding sync response") {
		t.Errorf("error = %v, want a decoding failure", err)
	}
}

// requireWithin fails when got is outside [low, high]; backoffDelay's contract
// is a jittered delay in the upper half of the un-jittered delay (AGENT_SPEC §7).
func requireWithin(t *testing.T, label string, got, low, high time.Duration) {
	t.Helper()
	if got < low || got > high {
		t.Errorf("%s = %s, want within [%s, %s]", label, got, low, high)
	}
}

func TestBackoffDelayGrowsPerAttempt(t *testing.T) {
	const base = 100 * time.Millisecond
	const max = time.Hour

	// attempt n retries after base*2^(n-1), jittered down to no less than half.
	for attempt := 1; attempt <= 8; attempt++ {
		full := base << (attempt - 1)
		for i := 0; i < 20; i++ {
			requireWithin(t, fmt.Sprintf("backoffDelay(%d)", attempt),
				backoffDelay(attempt, base, max), full/2, full)
		}
	}
}

func TestBackoffDelayCapsAtMax(t *testing.T) {
	const base = 10 * time.Millisecond
	const max = 80 * time.Millisecond

	// 10, 20, 40, 80 ms, then every further attempt stays at the cap.
	for _, attempt := range []int{4, 5, 20, 1000} {
		for i := 0; i < 10; i++ {
			requireWithin(t, fmt.Sprintf("backoffDelay(%d)", attempt),
				backoffDelay(attempt, base, max), max/2, max)
		}
	}
}

func TestBackoffDelayCapsWhenMaxIsBelowBase(t *testing.T) {
	const base = time.Second
	const max = 100 * time.Millisecond

	requireWithin(t, "backoffDelay(1)", backoffDelay(1, base, max), max/2, max)
}

func TestBackoffDelayJitterLowerBound(t *testing.T) {
	const base = 400 * time.Millisecond
	const half = base / 2

	lowest, highest := base, time.Duration(0)
	for i := 0; i < 64; i++ {
		got := backoffDelay(1, base, time.Hour)
		requireWithin(t, "backoffDelay(1)", got, half, base)
		if got < lowest {
			lowest = got
		}
		if got > highest {
			highest = got
		}
	}
	// A constant delay means the jitter is not applied at all.
	if lowest == highest {
		t.Errorf("delay was always %s, want it jittered across the window", lowest)
	}
}

func TestBackoffDelayTreatsAttemptsBelowOneAsFirst(t *testing.T) {
	const base = 200 * time.Millisecond

	for _, attempt := range []int{0, -5} {
		requireWithin(t, fmt.Sprintf("backoffDelay(%d)", attempt),
			backoffDelay(attempt, base, time.Hour), base/2, base)
	}
}

func TestBackoffDelayLeavesTinyBaseUnjittered(t *testing.T) {
	// Half of 1ns is 0, so there is no window to jitter inside.
	if got := backoffDelay(1, time.Nanosecond, time.Second); got != time.Nanosecond {
		t.Errorf("backoffDelay(1, 1ns) = %s, want 1ns", got)
	}
}

// uuidV4Pattern is RFC 4122 version 4 with the RFC 4122 variant, lowercase hex.
var uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestEphemeralUUIDIsVersion4(t *testing.T) {
	const n = 100
	seen := make(map[string]struct{}, n)

	for i := 0; i < n; i++ {
		id, err := randomUUID()
		if err != nil {
			t.Fatalf("randomUUID: %v", err)
		}
		if !uuidV4Pattern.MatchString(id) {
			t.Fatalf("randomUUID = %q, want a lowercase version 4 UUID", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("randomUUID repeated %q", id)
		}
		seen[id] = struct{}{}
	}
}
