package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

const (
	testAdminUser      = "alice"
	testAdminPassword  = "alice-operator-password-01"
	testViewerUser     = "vic"
	testViewerPassword = "vic-operator-password-001"

	testScopedAdminUser      = "sam"
	testScopedAdminPassword  = "sam-operator-password-001"
	testScopedViewerUser     = "val"
	testScopedViewerPassword = "val-operator-password-001"

	testDeviceAdminUser      = "dana"
	testDeviceAdminPassword  = "dana-operator-password-01"
	testDeviceViewerUser     = "dina"
	testDeviceViewerPassword = "dina-operator-password-01"

	testActionAdminUser     = "ari"
	testActionAdminPassword = "ari-operator-password-001"
)

// sharedTestAccounts hashes the two test passwords once for the whole test
// binary: PBKDF2 is deliberately slow, and the accounts never change.
var sharedTestAccounts = sync.OnceValue(func() *accounts.Set {
	set := accounts.New()
	for _, a := range []struct {
		name    string
		role    accounts.Role
		pass    string
		groups  []string
		devices []string
		actions []string
	}{
		{testAdminUser, accounts.RoleAdmin, testAdminPassword, nil, nil, nil},
		{testViewerUser, accounts.RoleViewer, testViewerPassword, nil, nil, nil},
		{testScopedAdminUser, accounts.RoleAdmin, testScopedAdminPassword, []string{"ring-a"}, nil, nil},
		{testScopedViewerUser, accounts.RoleViewer, testScopedViewerPassword, []string{"ring-a"}, nil, nil},
		{testDeviceAdminUser, accounts.RoleAdmin, testDeviceAdminPassword, nil, []string{"device-dev-a"}, nil},
		{testDeviceViewerUser, accounts.RoleViewer, testDeviceViewerPassword, nil, []string{"device-dev-a"}, nil},
		{testActionAdminUser, accounts.RoleAdmin, testActionAdminPassword, nil, nil,
			[]string{accounts.ActionReleaseApprove, accounts.ActionDeviceRevoke}},
	} {
		hash, err := accounts.HashPassword(a.pass)
		if err != nil {
			panic("hashing the test operator password: " + err.Error())
		}
		if err := set.Add(accounts.Account{Username: a.name, Role: a.role, PasswordHash: hash, Groups: a.groups, Devices: a.devices, Actions: a.actions}); err != nil {
			panic("building the test operator accounts: " + err.Error())
		}
	}
	return set
})

// testAuditLog opens a trail in a temporary directory and returns it with its
// path, which is what the tests read back.
func testAuditLog(t *testing.T) (*audit.Log, string) {
	t.Helper()
	log, err := audit.Open(t.TempDir())
	if err != nil {
		t.Fatalf("opening the audit log: %v", err)
	}
	t.Cleanup(func() { log.Close() })
	return log, log.Path()
}

func adminAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testAdminUser, testAdminPassword)}
}

func viewerAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testViewerUser, testViewerPassword)}
}

func scopedAdminAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testScopedAdminUser, testScopedAdminPassword)}
}

func scopedViewerAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testScopedViewerUser, testScopedViewerPassword)}
}

func deviceAdminAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testDeviceAdminUser, testDeviceAdminPassword)}
}

func deviceViewerAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testDeviceViewerUser, testDeviceViewerPassword)}
}

func actionAdminAuth() map[string]string {
	return map[string]string{"Authorization": basicAuth(testActionAdminUser, testActionAdminPassword)}
}

// newOperatorServer is a local server with the console closed by accounts and no
// enrollment, which is the shape a loopback development instance takes once an
// operator decides the fleet view should not be open even there.
func newOperatorServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv, _, path := newOperatorServerWith(t)
	return srv, path
}

// newOperatorServerWith is newOperatorServer and the *Server, so a test can
// replace the credential check it holds.
func newOperatorServerWith(t *testing.T) (*httptest.Server, *Server, string) {
	t.Helper()
	log, path := testAuditLog(t)
	s, err := New(Config{
		Addr:     "127.0.0.1:0",
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Accounts: sharedTestAccounts(),
		Audit:    log,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, s, path
}

func getWith(t *testing.T, srv *httptest.Server, path string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return resp, body
}

// auditRecord is one line of the trail, read back for assertions.
type auditRecord struct {
	Time      time.Time `json:"time"`
	Actor     string    `json:"actor"`
	Role      string    `json:"role"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail"`
	Remote    string    `json:"remote"`
	RequestID string    `json:"request_id"`
}

func readTrail(t *testing.T, path string) []auditRecord {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the audit trail: %v", err)
	}
	var out []auditRecord
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		var rec auditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decoding audit record %q: %v", line, err)
		}
		if rec.Time.IsZero() || rec.Remote == "" {
			t.Errorf("audit record %+v is missing its time or remote address", rec)
		}
		out = append(out, rec)
	}
	return out
}

// findRecord returns the first record matching actor, action and outcome.
func findRecord(records []auditRecord, actor, action, outcome string) (auditRecord, bool) {
	for _, rec := range records {
		if rec.Actor == actor && rec.Action == action && rec.Outcome == outcome {
			return rec, true
		}
	}
	return auditRecord{}, false
}

// The console and the device view name every device on the server. With
// accounts configured they are closed to a request that does not carry one, a
// refusal must not leak the fleet, and both roles may read them.
func TestConsoleAndDevicesRequireOperatorCredentials(t *testing.T) {
	srv, _ := newOperatorServer(t)
	if resp, payload := postSync(t, srv, ingestionBody()); resp.StatusCode != http.StatusOK {
		t.Fatalf("seeding the fleet: %d: %s", resp.StatusCode, payload)
	}
	const deviceID = "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab"

	t.Run("refusals", func(t *testing.T) {
		for name, headers := range map[string]map[string]string{
			"no credential":      nil,
			"wrong password":     {"Authorization": basicAuth(testAdminUser, "wrong-operator-password")},
			"unknown user":       {"Authorization": basicAuth("nobody", testAdminPassword)},
			"another scheme":     {"Authorization": "Token " + testAdminPassword},
			"bearer is gone":     {"Authorization": "Bearer " + testAdminPassword},
			"agent id as header": {"Authorization": "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab"},
		} {
			resp, body := getWith(t, srv, "/", headers)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: status = %d, want 401", name, resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
				t.Errorf("%s: WWW-Authenticate = %q, want a Basic challenge a browser can use", name, got)
			}
			if strings.Contains(string(body), deviceID) {
				t.Errorf("%s: the refusal leaked the fleet", name)
			}
		}
	})

	t.Run("both roles may read", func(t *testing.T) {
		for name, headers := range map[string]map[string]string{
			"admin":  adminAuth(),
			"viewer": viewerAuth(),
		} {
			resp, body := getWith(t, srv, "/", headers)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: console status = %d, want 200; body: %s", name, resp.StatusCode, body)
			}
			if !strings.Contains(string(body), deviceID) {
				t.Errorf("%s: the console does not show the device", name)
			}
			if csp := resp.Header.Get("Content-Security-Policy"); csp == "" {
				t.Errorf("%s: the console is served without a Content-Security-Policy", name)
			}

			resp, payload := getWith(t, srv, "/api/v1/devices", headers)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: devices status = %d, want 200; body: %s", name, resp.StatusCode, payload)
			}
			var view struct {
				Devices []struct {
					UUID string `json:"uuid"`
				} `json:"devices"`
			}
			if err := json.Unmarshal(payload, &view); err != nil {
				t.Fatalf("%s: decoding devices: %v", name, err)
			}
			if len(view.Devices) != 1 || view.Devices[0].UUID != deviceID {
				t.Errorf("%s: devices = %+v, want the seeded device", name, view.Devices)
			}
		}
	})

	// A load balancer cannot hold a credential, so health has to answer without
	// one.
	if resp, body := getWith(t, srv, "/healthz", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("health status = %d, want 200; body: %s", resp.StatusCode, body)
	}
}

// A refused sign-in is recorded, and a successful read is not: the trail is a
// record of decisions, so reading the fleet through the console does not write to
// it or flush it.
func TestOperatorAuthenticationIsAudited(t *testing.T) {
	srv, path := newOperatorServer(t)

	// The console is several requests and a browser re-sends its credentials on
	// each one; none of them may cost the trail a record.
	for _, p := range []string{"/", "/api/v1/devices"} {
		if resp, body := getWith(t, srv, p, adminAuth()); resp.StatusCode != http.StatusOK {
			t.Fatalf("admin %s status = %d; body: %s", p, resp.StatusCode, body)
		}
		if resp, body := getWith(t, srv, p, viewerAuth()); resp.StatusCode != http.StatusOK {
			t.Fatalf("viewer %s status = %d; body: %s", p, resp.StatusCode, body)
		}
	}
	if records := readTrail(t, path); len(records) != 0 {
		t.Fatalf("authenticated reads wrote %d audit records: %+v", len(records), records)
	}

	if resp, _ := getWith(t, srv, "/", map[string]string{
		"Authorization": basicAuth(testViewerUser, "not-the-viewer-password"),
	}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", resp.StatusCode)
	}

	records := readTrail(t, path)
	if len(records) != 1 {
		t.Fatalf("trail has %d records after one refusal, want 1: %+v", len(records), records)
	}
	refused, ok := findRecord(records, testViewerUser, audit.ActionAuthRefused, audit.OutcomeRefused)
	if !ok {
		t.Fatalf("no auth.refused record for %s: %+v", testViewerUser, records)
	}
	if refused.Role != "" {
		t.Errorf("a refused authentication recorded a role: %+v", refused)
	}
	if refused.Remote == "" {
		t.Errorf("the refusal did not record the remote address: %+v", refused)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the trail: %v", err)
	}
	for _, secret := range []string{testAdminPassword, testViewerPassword, "not-the-viewer-password"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the audit trail contains a password")
		}
	}
}

// A request the server could not verify is told to retry and gets no fleet data.
// The bounded verifier in internal/accounts decides when that happens; this pins
// the answer a client sees, on both the JSON and the console path.
func TestBusyOperatorAnswer(t *testing.T) {
	for _, path := range []string{"/", "/api/v1/devices"} {
		rec := httptest.NewRecorder()
		operatorBusy(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: status = %d, want 503", path, rec.Code)
		}
		if got := rec.Header().Get("Retry-After"); got == "" {
			t.Errorf("%s: no Retry-After header", path)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", path, got)
		}
		if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			assertErrorCode(t, rec.Body.Bytes(), protocol.CodeBusy)
		}
	}
}

// busyVerifier answers every verification the way the bounded verifier does while
// its only hashing slot is in use. It is how a server test reaches that answer
// deterministically: the real slot is free again at most two seconds after a
// request starts, which is too short to hold from outside.
type busyVerifier struct{}

func (busyVerifier) Authenticate(source, username, password string) (accounts.Account, bool, error) {
	return accounts.Account{}, false, accounts.ErrBusy
}

// A server that could not verify anything refuses even a correct password, with
// the busy answer, and writes no audit record: no credential was checked, so
// there is no decision to attribute and no failure to count.
func TestBusyServerRefusesCorrectCredentialsAndWritesNoRecord(t *testing.T) {
	srv, s, path := newOperatorServerWith(t)
	s.verifier = busyVerifier{}

	for _, target := range []struct {
		path    string
		headers map[string]string
	}{
		{"/api/v1/devices", adminAuth()},
		{"/", adminAuth()},
	} {
		resp, body := getWith(t, srv, target.path, target.headers)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s: status = %d, want 503; body: %s", target.path, resp.StatusCode, body)
		}
		if got := resp.Header.Get("Retry-After"); got == "" {
			t.Errorf("%s: no Retry-After header", target.path)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", target.path, got)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			assertErrorCode(t, body, protocol.CodeBusy)
		}
	}

	if records := readTrail(t, path); len(records) != 0 {
		t.Fatalf("a busy server wrote %d audit records for correct credentials: %+v", len(records), records)
	}
}

// Repeated failures lock the account and the address out: the attempt that
// reaches the limit starts a cooldown that is recorded once, and from then on even
// the right password is refused with 429 until it ends. The trail grows by one
// record per refusal plus one for the lockout, not one per probe.
func TestRepeatedSignInFailuresLockTheAccountOut(t *testing.T) {
	srv, path := newOperatorServer(t)
	wrong := map[string]string{
		"Authorization": basicAuth(testAdminUser, "not-the-admin-password"),
	}

	for i := 0; i < accounts.FailureLimit; i++ {
		resp, body := getWith(t, srv, "/api/v1/devices", wrong)
		want := http.StatusUnauthorized
		if i == accounts.FailureLimit-1 {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("failure %d: status = %d, want %d; body: %s", i+1, resp.StatusCode, want, body)
		}
	}

	resp, body := getWith(t, srv, "/api/v1/devices", adminAuth())
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the correct password during the cooldown: status = %d, want 429; body: %s", resp.StatusCode, body)
	}
	assertErrorCode(t, body, protocol.CodeRateLimited)
	if got := resp.Header.Get("Retry-After"); got == "" {
		t.Error("the refused sign-in carries no Retry-After header")
	}

	records := readTrail(t, path)
	if len(records) != accounts.FailureLimit {
		t.Fatalf("trail has %d records, want %d (one per refusal and one for the lockout): %+v",
			len(records), accounts.FailureLimit, records)
	}
	if _, ok := findRecord(records, testAdminUser, audit.ActionAuthRefused, audit.OutcomeRefused); !ok {
		t.Errorf("no auth.refused record for %s: %+v", testAdminUser, records)
	}
	locked, ok := findRecord(records, testAdminUser, audit.ActionAuthLocked, audit.OutcomeRefused)
	if !ok {
		t.Fatalf("no auth.locked record for %s: %+v", testAdminUser, records)
	}
	if locked.Role != "" {
		t.Errorf("a lockout record named a role: %+v", locked)
	}
	if locked.Remote == "" {
		t.Errorf("the lockout record names no remote address: %+v", locked)
	}
}

// A viewer reads the fleet and nothing else: an administrative action is refused
// with 403, recorded, and leaves the device alone.
func TestViewerCannotAdminister(t *testing.T) {
	srv, data, _, _, path := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)

	revoke := `{"device_id":"` + device.ID + `","reason":"retired"}`
	resp, payload := post(t, srv, v1.PathRevoke, revoke, viewerAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer revoke status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeForbidden)

	resp, payload = post(t, srv, "/api/v1/admin/jobs",
		`{"device_id":"`+device.ID+`","kind":"collect"}`, viewerAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer job status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
	assertErrorCode(t, payload, protocol.CodeForbidden)

	records := readTrail(t, path)
	for _, action := range []string{audit.ActionDeviceRevoke, audit.ActionJobAssign} {
		rec, ok := findRecord(records, testViewerUser, action, audit.OutcomeRefused)
		if !ok {
			t.Fatalf("no refused %s record for %s: %+v", action, testViewerUser, records)
		}
		if rec.Role != string(accounts.RoleViewer) {
			t.Errorf("%s refusal recorded role %q, want %q", action, rec.Role, accounts.RoleViewer)
		}
	}

	// The refusal must not have changed anything: the device is still enrolled.
	for _, d := range data.Devices() {
		if d.UUID == device.ID && d.Identity != nil && d.Identity.Revoked {
			t.Fatal("a viewer's refused request revoked the device")
		}
	}
	if resp, payload := syncAs(t, srv, device, syncBodyFor(device.ID)); resp.StatusCode != http.StatusOK {
		t.Fatalf("the device can no longer sync after a refused revocation: %d: %s", resp.StatusCode, payload)
	}
}

// An admin whose optional actions list names only some actions may take those
// and no others: an allowed action succeeds, a disallowed one is refused with
// 403 and recorded, and reading the fleet still works.
func TestActionScopedAdminIsLimitedToItsActions(t *testing.T) {
	srv, _, _, _, path := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)
	approve := `{"channel":"stable","release":"0.3.0","sha256":"` + testApprovalSHA + `"}`
	reject := `{"channel":"stable","release":"0.4.0","sha256":"` + testApprovalSHA + `","state":"rejected"}`

	resp, body := post(t, srv, v1.PathReleases, approve, actionAdminAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("action-scoped admin approval status = %d, want 201; body: %s", resp.StatusCode, body)
	}
	resp, body = post(t, srv, v1.PathRevoke,
		`{"device_id":"`+device.ID+`","reason":"retired"}`, actionAdminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("action-scoped admin revoke status = %d, want 200; body: %s", resp.StatusCode, body)
	}

	resp, body = post(t, srv, v1.PathReleases, reject, actionAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("action-scoped admin reject status = %d, want 403; body: %s", resp.StatusCode, body)
	}
	assertErrorCode(t, body, protocol.CodeForbidden)
	resp, body = post(t, srv, "/api/v1/admin/jobs",
		`{"device_id":"`+device.ID+`","kind":"collect"}`, actionAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("action-scoped admin job status = %d, want 403; body: %s", resp.StatusCode, body)
	}
	assertErrorCode(t, body, protocol.CodeForbidden)

	readReq, err := http.NewRequest(http.MethodGet, srv.URL+v1.PathDevices, nil)
	if err != nil {
		t.Fatalf("building the device list request: %v", err)
	}
	readReq.Header.Set("Authorization", actionAdminAuth()["Authorization"])
	readResp, err := srv.Client().Do(readReq)
	if err != nil {
		t.Fatalf("GET %s: %v", v1.PathDevices, err)
	}
	readResp.Body.Close()
	if readResp.StatusCode != http.StatusOK {
		t.Fatalf("action-scoped admin device list status = %d, want 200", readResp.StatusCode)
	}

	records := readTrail(t, path)
	for _, action := range []string{audit.ActionReleaseApprove, audit.ActionDeviceRevoke} {
		if _, ok := findRecord(records, testActionAdminUser, action, audit.OutcomeAllowed); !ok {
			t.Errorf("no allowed %s record for %s: %+v", action, testActionAdminUser, records)
		}
	}
	for _, action := range []string{audit.ActionReleaseReject, audit.ActionJobAssign} {
		rec, ok := findRecord(records, testActionAdminUser, action, audit.OutcomeRefused)
		if !ok {
			t.Fatalf("no refused %s record for %s: %+v", action, testActionAdminUser, records)
		}
		if rec.Role != string(accounts.RoleAdmin) || !strings.Contains(rec.Detail, "actions list") {
			t.Errorf("%s refusal = %+v, want the admin role and the actions-list reason", action, rec)
		}
	}
}

// An admin may revoke, and the trail names the account, the device and the
// outcome.
func TestAdminRevokeIsAudited(t *testing.T) {
	srv, _, _, _, path := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)

	resp, payload := post(t, srv, "/api/v1/admin/revoke",
		`{"device_id":"`+device.ID+`","reason":"lost"}`, adminAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body: %s", resp.StatusCode, payload)
	}

	rec, ok := findRecord(readTrail(t, path), testAdminUser, audit.ActionDeviceRevoke, audit.OutcomeAllowed)
	if !ok {
		t.Fatalf("no allowed device.revoke record for %s", testAdminUser)
	}
	if rec.Target != device.ID || rec.Detail != "lost" || rec.Role != string(accounts.RoleAdmin) {
		t.Errorf("revoke record = %+v, want the device, the reason and the admin role", rec)
	}

	if resp, payload := syncAs(t, srv, device, syncBodyFor(device.ID)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked device sync status = %d, want 403; body: %s", resp.StatusCode, payload)
	}
}

// Accounts without a trail would authenticate operators and record nothing, which
// is the state this increment replaces.
func TestAccountsRequireAnAuditLog(t *testing.T) {
	if _, err := New(Config{Accounts: sharedTestAccounts()}); err == nil {
		t.Fatal("New accepted operator accounts with no audit log")
	}
	if _, err := New(Config{Accounts: accounts.New(), Audit: &audit.Log{}}); err == nil {
		t.Fatal("New accepted an empty account set")
	}
}

func basicAuth(user, password string) string {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	if err != nil {
		return ""
	}
	req.SetBasicAuth(user, password)
	return req.Header.Get("Authorization")
}
