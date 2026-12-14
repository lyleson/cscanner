package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"cscanner/internal/patch"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv, _ := newTestServerWithStore(t)
	return srv
}

func newTestServerWithStore(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	return newTestServerWithCatalogue(t, nil)
}

func newTestServerWithCatalogue(t *testing.T, catalogue *patch.Catalogue) (*httptest.Server, *store.Store) {
	t.Helper()
	data := store.NewMemory()
	s, err := New(Config{
		Data:      data,
		Addr:      "127.0.0.1:0",
		Catalogue: catalogue,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, data
}

// testCatalogueJSON is illustrative data: one update superseded by a newer one,
// and a build floor above the revision the fixture agent reports.
const testCatalogueJSON = `{
	"catalogue_version": "test-1",
	"entries": [
		{"id": "KB5044277", "products": ["Windows Server 2022 Standard 21H2"],
		 "classification": "Security Updates", "severity": "medium",
		 "cves": ["CVE-2024-0001"], "released_at": "2026-10-08T00:00:00Z"},
		{"id": "KB5044281", "products": ["Windows Server 2022 Standard 21H2"],
		 "supersedes": ["KB5044277"], "classification": "Critical Updates",
		 "released_at": "2026-11-12T00:00:00Z"}
	],
	"baselines": [
		{"os_product": "Windows Server 2022", "os_release": "21H2",
		 "minimum_build": 20348, "minimum_revision": 2000,
		 "cycle_at": "2026-11-01T00:00:00Z", "track": "LTSC"}
	]
}`

func testCatalogue(t *testing.T) *patch.Catalogue {
	t.Helper()
	c, err := patch.Load(strings.NewReader(testCatalogueJSON))
	if err != nil {
		t.Fatalf("loading test catalogue: %v", err)
	}
	return c
}

func postSync(t *testing.T, srv *httptest.Server, body string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Post(srv.URL+v1.PathSync, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", v1.PathSync, err)
	}
	t.Cleanup(func() { resp.Body.Close() })

	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading response: %v", err)
	}
	return resp, payload
}

// syncBody builds a minimal well-formed sync request at the given protocol.
func syncBody(protocolVersion int) string {
	return `{
		"protocol": ` + strconv.Itoa(protocolVersion) + `,
		"agent": {"uuid": "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab", "version": "1.2.0",
		          "platform": "windows", "arch": "amd64", "policy_revision": 0, "channel": "stable"},
		"sent_at": "2026-11-23T09:14:03Z",
		"queue": {"depth": 0, "pressure": "normal"}
	}`
}

func TestSyncRejectsIncompatibleAgent(t *testing.T) {
	srv := newTestServer(t)

	resp, payload := postSync(t, srv, syncBody(99))

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, http.StatusConflict, payload)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}

	var body v1.IncompatibleAgentError
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("decoding body: %v; body: %s", err, payload)
	}
	if body.Error != protocol.CodeIncompatibleAgent {
		t.Errorf("error = %q, want %q", body.Error, protocol.CodeIncompatibleAgent)
	}
	if body.AgentProtocol != 99 {
		t.Errorf("agent_protocol = %d, want 99", body.AgentProtocol)
	}
	if len(body.Supported) != 1 || body.Supported[0] != v1.Version {
		t.Errorf("supported = %v, want [%d]", body.Supported, v1.Version)
	}
	if !strings.Contains(body.Reason, "99") {
		t.Errorf("reason = %q, want it to name the rejected protocol", body.Reason)
	}
	if body.Action == "" {
		t.Error("action is empty, want an operator-actionable instruction")
	}
	if body.Protocol != protocol.Current {
		t.Errorf("protocol = %d, want %d", body.Protocol, protocol.Current)
	}
}

// An agent that omits the protocol version must be treated as unknown, not
// silently accepted (COMPATIBILITY.md §2).
func TestSyncTreatsMissingProtocolAsIncompatible(t *testing.T) {
	srv := newTestServer(t)

	body := `{"agent": {"uuid": "u-1", "version": "1.2.0", "platform": "linux", "arch": "amd64"},
	          "sent_at": "2026-11-23T09:14:03Z", "queue": {"depth": 0, "pressure": "normal"}}`
	resp, payload := postSync(t, srv, body)

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, http.StatusConflict, payload)
	}
	var parsed v1.IncompatibleAgentError
	if err := json.Unmarshal(payload, &parsed); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	if parsed.AgentProtocol != 0 {
		t.Errorf("agent_protocol = %d, want 0", parsed.AgentProtocol)
	}
}

func TestSyncAcceptsSupportedProtocol(t *testing.T) {
	srv := newTestServer(t)

	resp, payload := postSync(t, srv, syncBody(v1.Version))

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, http.StatusOK, payload)
	}
	var body v1.SyncResponse
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	if body.Protocol != v1.Version {
		t.Errorf("protocol = %d, want %d", body.Protocol, v1.Version)
	}
	if body.Sync.MaxBatchItems != v1.MaxItemsPerSync {
		t.Errorf("max_batch_items = %d, want %d", body.Sync.MaxBatchItems, v1.MaxItemsPerSync)
	}
}

// ingestionBody carries one inventory item, one finding and one patch item, in
// the shape a Windows agent sends.
func ingestionBody() string {
	return `{
		"protocol": 1,
		"agent": {"uuid": "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab", "version": "1.2.0",
		          "platform": "windows", "arch": "amd64", "policy_revision": 0, "channel": "stable"},
		"sent_at": "2026-11-23T09:14:03Z",
		"queue": {"depth": 0, "pressure": "normal"},
		"inventory": [{
			"item_id": "inv-1", "collected_at": "2026-11-23T09:14:00Z", "content_hash": "sha256:abc",
			"os": {"name": "Windows Server 2022 Standard", "release": "21H2", "build": "20348", "revision": "1234"},
			"software": [{"name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov"}]
		}],
		"findings": [{
			"item_id": "f-1", "source": "patch", "identifier": "KB5044277", "severity": "critical",
			"observed_at": "2026-11-23T09:14:00Z", "state": "open",
			"evidence": {"superseded_chain": "KB5044277"}
		}],
		"patch": [{
			"item_id": "p-1", "kind": "kb", "collected_at": "2026-11-23T09:14:00Z",
			"os": {"name": "Windows Server 2022 Standard", "release": "21H2", "build": "20348", "revision": "1234"},
			"products": ["Windows Server 2022 Standard 21H2"],
			"installed": ["KB5034439"], "missing": ["KB5044277"],
			"pending_reboot": false, "complete": true
		}]
	}`
}

func TestSyncIngestsAndDeduplicates(t *testing.T) {
	srv, data := newTestServerWithStore(t)

	resp, payload := postSync(t, srv, ingestionBody())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, http.StatusOK, payload)
	}
	var first v1.SyncResponse
	if err := json.Unmarshal(payload, &first); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	wantAccepted := map[string]bool{"inv-1": false, "f-1": false, "p-1": false}
	for _, id := range first.Accepted {
		if _, ok := wantAccepted[id]; !ok {
			t.Errorf("accepted unexpected item %q", id)
		}
		wantAccepted[id] = true
	}
	for id, seen := range wantAccepted {
		if !seen {
			t.Errorf("item %q was not accepted", id)
		}
	}

	devices := data.Devices()
	if len(devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(devices))
	}
	d := devices[0]
	if d.SoftwareCount != 1 {
		t.Errorf("software_count = %d, want 1", d.SoftwareCount)
	}
	if d.OS == nil || d.OS.Build != "20348" || d.OS.Revision != "1234" {
		t.Errorf("os = %+v, want the reported build and revision", d.OS)
	}
	if d.Patch == nil || d.Patch.Missing != 1 || d.Patch.Installed != 1 || !d.Patch.Complete {
		t.Errorf("patch = %+v, want one missing, one installed, complete", d.Patch)
	}
	if d.OpenFindings != 1 {
		t.Errorf("open_findings = %d, want 1", d.OpenFindings)
	}

	// Replaying the batch must be accepted (idempotency) but change nothing.
	resp, payload = postSync(t, srv, ingestionBody())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay status = %d, want %d; body: %s", resp.StatusCode, http.StatusOK, payload)
	}
	replayed := data.Devices()
	if len(replayed) != 1 {
		t.Fatalf("devices after replay = %d, want 1", len(replayed))
	}
	if replayed[0].Syncs != 2 {
		t.Errorf("syncs = %d, want 2", replayed[0].Syncs)
	}
	if len(replayed[0].Findings) != 1 {
		t.Errorf("findings after replay = %d, want 1", len(replayed[0].Findings))
	}
	if replayed[0].Patch == nil || replayed[0].Patch.Missing != 1 {
		t.Errorf("patch after replay = %+v, want unchanged", replayed[0].Patch)
	}
}

func TestDevicesAndConsole(t *testing.T) {
	srv, _ := newTestServerWithStore(t)

	// An empty fleet must still render.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	empty, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(empty), "No devices have synced") {
		t.Errorf("empty console does not explain itself")
	}

	if _, payload := postSync(t, srv, ingestionBody()); !json.Valid(payload) {
		t.Fatalf("sync response is not JSON: %s", payload)
	}

	resp, err = http.Get(srv.URL + "/api/v1/devices")
	if err != nil {
		t.Fatalf("GET /api/v1/devices: %v", err)
	}
	defer resp.Body.Close()
	var view struct {
		Devices []struct {
			UUID     string `json:"uuid"`
			Platform string `json:"platform"`
			Patch    *struct {
				Missing int `json:"missing"`
			} `json:"patch"`
		} `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		t.Fatalf("decoding devices: %v", err)
	}
	if len(view.Devices) != 1 || view.Devices[0].Platform != "windows" {
		t.Fatalf("devices = %+v, want the synced windows device", view.Devices)
	}

	resp, err = http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"0f5f2c1e-5b6a-4d7e-8f00-1234567890ab", "Windows Server 2022 Standard", "KB5044277"} {
		if !strings.Contains(string(html), want) {
			t.Errorf("console does not show %q", want)
		}
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp == "" {
		t.Error("console is served without a Content-Security-Policy")
	}
}

// An incomplete patch search carries no verdict, and must not resolve the
// findings a previous complete assessment produced (ARCHITECTURE.md §6.1.4).
func TestIncompleteAssessmentKeepsPreviousFindings(t *testing.T) {
	srv, data := newTestServerWithCatalogue(t, testCatalogue(t))
	if resp, payload := postSync(t, srv, ingestionBody()); resp.StatusCode != http.StatusOK {
		t.Fatalf("first sync: %d: %s", resp.StatusCode, payload)
	}

	body := `{
		"protocol": 1,
		"agent": {"uuid": "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab", "version": "1.2.0",
		          "platform": "windows", "arch": "amd64", "policy_revision": 0, "channel": "stable"},
		"sent_at": "2026-11-23T10:14:03Z",
		"queue": {"depth": 0, "pressure": "normal"},
		"patch": [{
			"item_id": "p-2", "kind": "kb", "collected_at": "2026-11-23T10:14:00Z",
			"os": {"name": "Windows Server 2022 Standard", "release": "21H2", "build": "20348", "revision": "1234"},
			"products": ["Windows Server 2022 Standard 21H2"],
			"missing": [], "complete": false, "incomplete_reasons": ["wua_search_failed"]
		}]
	}`
	resp, payload := postSync(t, srv, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("incomplete sync: %d: %s", resp.StatusCode, payload)
	}

	devices := data.Devices()
	if len(devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(devices))
	}
	found := make(map[string]bool, len(devices[0].Findings))
	for _, f := range devices[0].Findings {
		found[f.Identifier] = true
	}
	if !found["KB:KB5044281"] || !found["BASELINE:21H2:2026-11-01"] {
		t.Errorf("findings = %v, want the previous assessment retained", found)
	}
	// Two retained assessment findings plus the finding the agent reported.
	if devices[0].OpenFindings != 3 {
		t.Errorf("open_findings = %d, want the retained findings counted", devices[0].OpenFindings)
	}
}

func TestSyncAssessesAgainstCatalogue(t *testing.T) {
	srv, data := newTestServerWithCatalogue(t, testCatalogue(t))

	resp, payload := postSync(t, srv, ingestionBody())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, payload)
	}

	devices := data.Devices()
	if len(devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(devices))
	}
	found := make(map[string]string, len(devices[0].Findings))
	for _, f := range devices[0].Findings {
		found[f.Identifier] = string(f.Severity)
	}
	// Both catalogue entries are outstanding and the newer one supersedes the
	// other, so they collapse into one finding at the resolving update.
	if severity, ok := found["KB:KB5044281"]; !ok || severity != string(v1.SeverityCritical) {
		t.Errorf("findings = %v, want one critical finding at KB:KB5044281", found)
	}
	if _, ok := found["KB:KB5044277"]; ok {
		t.Error("the superseded update is reported separately instead of collapsing into its chain")
	}
	// The reported build 20348.1234 is below the baseline's 20348.2000.
	if _, ok := found["BASELINE:21H2:2026-11-01"]; !ok {
		t.Errorf("findings = %v, want the missed patch cycle", found)
	}

	resp, err := http.Get(srv.URL + "/api/v1/devices")
	if err != nil {
		t.Fatalf("GET /api/v1/devices: %v", err)
	}
	defer resp.Body.Close()
	var view struct {
		Devices []struct {
			Verdict *patch.Verdict `json:"verdict"`
		} `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		t.Fatalf("decoding devices: %v", err)
	}
	if len(view.Devices) != 1 || view.Devices[0].Verdict == nil {
		t.Fatalf("verdict missing from the API: %+v", view.Devices)
	}
	verdict := view.Devices[0].Verdict
	if !verdict.Complete || verdict.CatalogueVersion != "test-1" {
		t.Errorf("verdict = %+v, want a complete assessment from the loaded catalogue", verdict)
	}
	if verdict.ExpectedBuild != "20348.2000" {
		t.Errorf("expected_build = %q, want the baseline floor", verdict.ExpectedBuild)
	}
	if len(verdict.Outstanding) != 1 || verdict.Outstanding[0] != "KB:KB5044281" {
		t.Errorf("outstanding = %v, want the resolving update", verdict.Outstanding)
	}
}

func TestSyncRejectsInvalidPayload(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "malformed json",
			body: `{"protocol": 1, "agent":`,
			want: "unexpected EOF",
		},
		{
			name: "trailing json object",
			body: syncBody(v1.Version) + `{}`,
			want: "exactly one JSON object",
		},
		{
			name: "duplicate item ids",
			body: `{
				"protocol": 1,
				"agent": {"uuid": "u-1", "version": "1.2.0", "platform": "linux", "arch": "amd64"},
				"sent_at": "2026-11-23T09:14:03Z",
				"queue": {"depth": 1, "pressure": "normal"},
				"findings": [
					{"item_id": "dup", "source": "vuln", "identifier": "CVE-2024-0001",
					 "severity": "high", "observed_at": "2026-11-23T08:00:00Z", "state": "open"},
					{"item_id": "dup", "source": "vuln", "identifier": "CVE-2024-0002",
					 "severity": "low", "observed_at": "2026-11-23T08:00:00Z", "state": "open"}
				]
			}`,
			want: "duplicate item_id",
		},
		{
			name: "unknown severity",
			body: `{
				"protocol": 1,
				"agent": {"uuid": "u-1", "version": "1.2.0", "platform": "linux", "arch": "amd64"},
				"sent_at": "2026-11-23T09:14:03Z",
				"queue": {"depth": 1, "pressure": "normal"},
				"findings": [
					{"item_id": "f-1", "source": "vuln", "identifier": "CVE-2024-0001",
					 "severity": "urgent", "observed_at": "2026-11-23T08:00:00Z", "state": "open"}
				]
			}`,
			want: "severity",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			resp, payload := postSync(t, srv, tc.body)

			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, http.StatusBadRequest, payload)
			}
			var body v1.ErrorResponse
			if err := json.Unmarshal(payload, &body); err != nil {
				t.Fatalf("decoding body: %v", err)
			}
			if body.Error != protocol.CodeSchemaInvalid {
				t.Errorf("error = %q, want %q", body.Error, protocol.CodeSchemaInvalid)
			}
			if !strings.Contains(body.Message, tc.want) {
				t.Errorf("message = %q, want it to contain %q", body.Message, tc.want)
			}
		})
	}
}

func TestUnknownPathIsNotFound(t *testing.T) {
	srv := newTestServer(t)

	resp, err := http.Get(srv.URL + "/nope")
	if err != nil {
		t.Fatalf("GET /nope: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestSyncRejectsUnsupportedMethod(t *testing.T) {
	srv := newTestServer(t)

	resp, err := http.Get(srv.URL + v1.PathSync)
	if err != nil {
		t.Fatalf("GET %s: %v", v1.PathSync, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestHealthz(t *testing.T) {
	srv := newTestServer(t)

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var body struct {
		Status    string `json:"status"`
		Protocols []int  `json:"protocols"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	if body.Status != "ok" {
		t.Errorf("status = %q, want ok", body.Status)
	}
	if len(body.Protocols) != 1 || body.Protocols[0] != protocol.Current {
		t.Errorf("protocols = %v, want [%d]", body.Protocols, protocol.Current)
	}
}
