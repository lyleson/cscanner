package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// getConsoleWith fetches a page with the test server's own client, which trusts
// its TLS certificate, so it works for the enrolled (HTTPS) server too.
func getConsoleWith(t *testing.T, srv *httptest.Server, path string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("building GET %s: %v", path, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading GET %s: %v", path, err)
	}
	return resp, body
}

// consoleTokenFrom returns the form token the console rendered for an account.
func consoleTokenFrom(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("the console page carries no form token")
	}
	return m[1]
}

// postConsoleForm submits one console form without following the redirect, so
// the test sees the 303 and its Location.
func postConsoleForm(t *testing.T, srv *httptest.Server, path string, form url.Values, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	encoded := form.Encode()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(encoded))
	if err != nil {
		t.Fatalf("building the console form request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := *srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading POST %s: %v", path, err)
	}
	return resp, body
}

// seedVulnFinding records one complete vulnerability assessment with one open
// CVE on the device, so the console has a row to triage.
func seedVulnFinding(t *testing.T, data *store.Store, deviceID string) {
	t.Helper()
	now := time.Now().UTC()
	err := data.ApplyVulnAssessment(deviceID, store.VulnAssessmentInput{
		Complete:       true,
		AssessedAt:     now,
		IntelUpdatedAt: now,
		Findings: []store.VulnFindingInput{{
			Identifier: "CVE-2024-0001", Severity: v1.SeverityHigh, ObservedAt: now,
			Summary: "OpenSSL issue", CVSSScore: 8.8, KEV: true,
			Evidence: map[string]string{"packages": "openssl"},
		}},
	}, now)
	if err != nil {
		t.Fatalf("seeding the vulnerability finding: %v", err)
	}
}

// firstJob returns the first job recorded for a device in the fleet view.
func firstJob(t *testing.T, data *store.Store, deviceID string) store.JobView {
	t.Helper()
	for _, d := range data.Devices() {
		if d.UUID == deviceID && len(d.Jobs) > 0 {
			return d.Jobs[0]
		}
	}
	t.Fatalf("no job is recorded for device %s", deviceID)
	return store.JobView{}
}

// firstFinding returns the first vulnerability finding stored on a device.
func firstFinding(t *testing.T, data *store.Store, deviceID string) store.Finding {
	t.Helper()
	for _, d := range data.Devices() {
		if d.UUID != deviceID {
			continue
		}
		for _, f := range d.Findings {
			if f.Source == v1.SourceVuln && f.Identifier == "CVE-2024-0001" {
				return f
			}
		}
	}
	t.Fatalf("no vulnerability finding is stored on device %s", deviceID)
	return store.Finding{}
}

// The console offers each write form only to an account whose role, scope and
// actions list allow that action, and a viewer sees no form and no script.
func TestConsoleOffersActionsOnlyToAccountsThatMayTakeThem(t *testing.T) {
	srv, data, _, _, _ := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)
	seedVulnFinding(t, data, device.ID)

	adminResp, adminPage := getConsoleWith(t, srv, "/", adminAuth())
	adminHTML := string(adminPage)
	if adminResp.StatusCode != http.StatusOK {
		t.Fatalf("admin console status = %d, want 200", adminResp.StatusCode)
	}
	for _, want := range []string{
		`action="/console/jobs"`, `action="/console/releases"`, `action="/console/findings"`,
		`name="csrf"`, "Run collect", "Approve", "Reject", "Acknowledge", "Exception", "Reopen",
	} {
		if !strings.Contains(adminHTML, want) {
			t.Errorf("the admin console does not contain %q", want)
		}
	}
	if strings.Contains(adminHTML, "<script") {
		t.Error("the console carries a script")
	}
	if strings.Contains(adminHTML, `action="/console/device-approve"`) {
		t.Error("the console offers a device approval form for a device that is not pending")
	}

	_, viewerPage := getConsoleWith(t, srv, "/", viewerAuth())
	viewerHTML := string(viewerPage)
	if strings.Contains(viewerHTML, "<form") || strings.Contains(viewerHTML, "<script") {
		t.Error("the viewer console carries a form or a script")
	}

	// An action-scoped admin with release.approve and device.revoke sees the
	// release decision form and neither the job nor the triage form.
	_, ariPage := getConsoleWith(t, srv, "/", actionAdminAuth())
	ariHTML := string(ariPage)
	if !strings.Contains(ariHTML, `action="/console/releases"`) {
		t.Error("the action-scoped admin who may approve a release is not offered the form")
	}
	for _, unwanted := range []string{`action="/console/jobs"`, `action="/console/findings"`, "Run collect", "Reopen"} {
		if strings.Contains(ariHTML, unwanted) {
			t.Errorf("the action-scoped admin is offered %q without that action", unwanted)
		}
	}
	// Posting a triage form with the account's own token is still refused by
	// the shared handler and recorded.
	ariToken := consoleTokenFrom(t, ariHTML)
	form := url.Values{
		"csrf": {ariToken}, "device_id": {device.ID}, "identifier": {"CVE-2024-0001"},
		"action": {"acknowledge"},
	}
	resp, page := postConsoleForm(t, srv, pathConsoleFinding, form, actionAdminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("action-scoped admin triage status = %d, want 403: %s", resp.StatusCode, page)
	}
	if !strings.Contains(string(page), "The action was not done") {
		t.Errorf("the refused triage did not re-render the console with its reason")
	}
	if got := firstFinding(t, data, device.ID); got.Acknowledged {
		t.Error("a refused triage changed the finding")
	}

	// A group-scoped admin sees the job and triage forms for its own device and
	// no fleet-wide release form.
	if resp, payload := post(t, srv, v1.PathDeviceGroup,
		`{"device_id":"`+device.ID+`","group":"ring-a"}`, adminAuth()); resp.StatusCode != http.StatusOK {
		t.Fatalf("setting the device group: %d %s", resp.StatusCode, payload)
	}
	_, samPage := getConsoleWith(t, srv, "/", scopedAdminAuth())
	samHTML := string(samPage)
	if !strings.Contains(samHTML, `action="/console/jobs"`) || !strings.Contains(samHTML, `action="/console/findings"`) {
		t.Error("the scoped admin is not offered the job and triage forms for its own device")
	}
	if strings.Contains(samHTML, `action="/console/releases"`) {
		t.Error("the scoped admin is offered the fleet-wide release form")
	}
}

// The admin console forms perform the jobs, approvals and triage actions through
// the same API handlers, redirect back to the console, and leave the same audit
// records the JSON endpoints do.
func TestConsoleFormsPerformAuditedActions(t *testing.T) {
	srv, data, _, _, auditPath := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)
	seedVulnFinding(t, data, device.ID)

	_, page := getConsoleWith(t, srv, "/", adminAuth())
	token := consoleTokenFrom(t, string(page))

	// Jobs: assign a collect job, then cancel it.
	resp, body := postConsoleForm(t, srv, pathConsoleJobAssign, url.Values{
		"csrf": {token}, "device_id": {device.ID}, "kind": {"collect"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#devices" {
		t.Fatalf("assign job status = %d, location = %q, body: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	job := firstJob(t, data, device.ID)
	if job.Kind != v1.JobKindCollect || job.State != store.JobPending {
		t.Fatalf("recorded job = %+v, want a pending collect job", job)
	}

	resp, body = postConsoleForm(t, srv, pathConsoleJobCancel, url.Values{
		"csrf": {token}, "id": {job.ID}, "reason": {"console cancel"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#devices" {
		t.Fatalf("cancel job status = %d, location = %q, body: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if got := firstJob(t, data, device.ID); got.ID != job.ID || got.State != store.JobCancelled {
		t.Fatalf("job after console cancel = %+v, want cancelled", got)
	}

	// Approvals: approve a release, then reject another decision on the channel.
	resp, body = postConsoleForm(t, srv, pathConsoleRelease, url.Values{
		"csrf": {token}, "channel": {"stable"}, "release": {"0.3.0"},
		"sha256": {testApprovalSHA}, "state": {"approved"}, "reason": {"console pilot"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#releases" {
		t.Fatalf("approve release status = %d, location = %q, body: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	releases := data.Releases()
	if len(releases) != 1 || releases[0].Channel != "stable" || releases[0].Version != "0.3.0" ||
		releases[0].SHA256 != testApprovalSHA || releases[0].State != store.ReleaseApproved ||
		releases[0].DecidedBy != testAdminUser {
		t.Fatalf("releases after console approval = %+v", releases)
	}

	resp, body = postConsoleForm(t, srv, pathConsoleRelease, url.Values{
		"csrf": {token}, "channel": {"stable"}, "release": {"0.4.0"},
		"state": {"rejected"}, "reason": {"failed test"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reject release status = %d, body: %s", resp.StatusCode, body)
	}
	releases = data.Releases()
	if len(releases) != 1 || releases[0].Version != "0.4.0" || releases[0].State != store.ReleaseRejected {
		t.Fatalf("releases after console rejection = %+v", releases)
	}

	// Triage: acknowledge, accept as an exception, then reopen the finding.
	resp, body = postConsoleForm(t, srv, pathConsoleFinding, url.Values{
		"csrf": {token}, "device_id": {device.ID}, "identifier": {"CVE-2024-0001"},
		"action": {"acknowledge"}, "note": {"seen in the console"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#vulnerabilities" {
		t.Fatalf("triage acknowledge status = %d, location = %q, body: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if got := firstFinding(t, data, device.ID); !got.Acknowledged || got.Note != "seen in the console" {
		t.Fatalf("finding after acknowledge = %+v", got)
	}

	resp, body = postConsoleForm(t, srv, pathConsoleFinding, url.Values{
		"csrf": {token}, "device_id": {device.ID}, "identifier": {"CVE-2024-0001"},
		"action": {"exception"}, "note": {"mitigated by firewall"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("triage exception status = %d, body: %s", resp.StatusCode, body)
	}
	if got := firstFinding(t, data, device.ID); got.State != v1.FindingException || got.Acknowledged {
		t.Fatalf("finding after exception = %+v", got)
	}

	resp, body = postConsoleForm(t, srv, pathConsoleFinding, url.Values{
		"csrf": {token}, "device_id": {device.ID}, "identifier": {"CVE-2024-0001"},
		"action": {"reopen"},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("triage reopen status = %d, body: %s", resp.StatusCode, body)
	}
	if got := firstFinding(t, data, device.ID); got.State != v1.FindingOpen || got.Acknowledged {
		t.Fatalf("finding after reopen = %+v", got)
	}

	// The console posts left the same audit records as the API.
	records := readTrail(t, auditPath)
	for _, action := range []string{
		audit.ActionJobAssign, audit.ActionJobCancel, audit.ActionReleaseApprove,
		audit.ActionReleaseReject, audit.ActionFindingTriage,
	} {
		if _, ok := findRecord(records, testAdminUser, action, audit.OutcomeAllowed); !ok {
			t.Errorf("no allowed %s record for %s from the console form: %+v", action, testAdminUser, records)
		}
	}
	if _, ok := findRecord(records, testAdminUser, audit.ActionFindingTriage, audit.OutcomeFailed); ok {
		// Nothing failed in this test; a failed record would mean a refused step
		// left a stale entry.
		t.Errorf("unexpected failed finding.triage record: %+v", records)
	}
}

// A console form submitted without the account's token, or with a wrong one, is
// refused before the action runs and recorded.
func TestConsoleFormsRefuseAMissingOrWrongToken(t *testing.T) {
	srv, data, _, _, auditPath := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)

	form := url.Values{"device_id": {device.ID}, "kind": {"collect"}}
	resp, body := postConsoleForm(t, srv, pathConsoleJobAssign, form, adminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("form without a token status = %d, want 403: %s", resp.StatusCode, body)
	}
	form.Set("csrf", strings.Repeat("0", 64))
	resp, body = postConsoleForm(t, srv, pathConsoleJobAssign, form, adminAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("form with a wrong token status = %d, want 403: %s", resp.StatusCode, body)
	}
	for _, d := range data.Devices() {
		if len(d.Jobs) != 0 {
			t.Fatalf("a form without a valid token assigned a job: %+v", d.Jobs)
		}
	}
	records := readTrail(t, auditPath)
	if _, ok := findRecord(records, testAdminUser, audit.ActionAccessRefused, audit.OutcomeRefused); !ok {
		t.Errorf("no access.refused record for the tokenless form: %+v", records)
	}
	if _, ok := findRecord(records, testAdminUser, audit.ActionJobAssign, audit.OutcomeAllowed); ok {
		t.Errorf("a tokenless form recorded an allowed job.assign: %+v", records)
	}
}

// A form the API refuses re-renders the console with the API's status and
// message, and nothing is changed.
func TestConsoleShowsTheReasonAnActionFailed(t *testing.T) {
	srv, data, _, _, auditPath := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)
	seedVulnFinding(t, data, device.ID)

	_, page := getConsoleWith(t, srv, "/", adminAuth())
	token := consoleTokenFrom(t, string(page))

	// An approval without a full SHA-256 is refused before the audit decision.
	resp, body := postConsoleForm(t, srv, pathConsoleRelease, url.Values{
		"csrf": {token}, "channel": {"stable"}, "release": {"0.3.0"},
		"sha256": {"abc"}, "state": {"approved"},
	}, adminAuth())
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("short hash status = %d, want 400: %s", resp.StatusCode, body)
	}
	html := string(body)
	if ct := resp.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("the failed action did not return the console page: content-type %q", ct)
	}
	for _, want := range []string{"The action was not done", "SHA-256", "<h1>CScanner</h1>"} {
		if !strings.Contains(html, want) {
			t.Errorf("the error page does not contain %q", want)
		}
	}
	if len(data.Releases()) != 0 {
		t.Fatalf("an invalid approval was recorded: %+v", data.Releases())
	}

	// A resolved finding is reopened, not acknowledged; the store's refusal is
	// shown and recorded as a failed triage.
	now := time.Now().UTC()
	if err := data.ApplyVulnAssessment(device.ID, store.VulnAssessmentInput{
		Complete: true, AssessedAt: now, IntelUpdatedAt: now,
	}, now); err != nil {
		t.Fatalf("resolving the finding: %v", err)
	}
	if got := firstFinding(t, data, device.ID); got.State != v1.FindingResolved {
		t.Fatalf("finding state = %q, want resolved before the triage attempt", got.State)
	}
	resp, body = postConsoleForm(t, srv, pathConsoleFinding, url.Values{
		"csrf": {token}, "device_id": {device.ID}, "identifier": {"CVE-2024-0001"},
		"action": {"acknowledge"},
	}, adminAuth())
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("acknowledge of a resolved finding status = %d, want 409: %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "reopened, not acknowledged") {
		t.Errorf("the error page does not show the store's reason: %s", body)
	}
	if _, ok := findRecord(readTrail(t, auditPath), testAdminUser, audit.ActionFindingTriage, audit.OutcomeFailed); !ok {
		t.Error("the refused triage left no failed finding.triage record")
	}
}

// The console approves a pending enrollment with the same handler and audit
// record as the API.
func TestConsoleApprovesAPendingDevice(t *testing.T) {
	tokens := `{"tokens": [{"token": "console-approval-token-01", "label": "review", "require_approval": true, "expires_at": "2028-01-01T00:00:00Z"}]}`
	srv, data, _, _, auditPath := newEnrolledServerWithTokens(t, tokens)
	body, _ := enrollBody(t, "console-approval-token-01")
	resp, payload := post(t, srv, v1.PathEnroll, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d, want 201: %s", resp.StatusCode, payload)
	}
	var enrolled v1.EnrollResponse
	if err := json.Unmarshal(payload, &enrolled); err != nil {
		t.Fatalf("decoding enrollment: %v", err)
	}
	if ident, ok := data.Identity(enrolled.DeviceID); !ok || !ident.PendingApproval {
		t.Fatalf("identity after enrollment = %+v, want pending approval", ident)
	}

	_, page := getConsoleWith(t, srv, "/", adminAuth())
	html := string(page)
	if !strings.Contains(html, `action="/console/device-approve"`) {
		t.Fatal("the console offers no approve form for the pending device")
	}
	token := consoleTokenFrom(t, html)

	resp, respBody := postConsoleForm(t, srv, pathConsoleDeviceApprove, url.Values{
		"csrf": {token}, "device_id": {enrolled.DeviceID},
	}, adminAuth())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#devices" {
		t.Fatalf("approve device status = %d, location = %q, body: %s", resp.StatusCode, resp.Header.Get("Location"), respBody)
	}
	if ident, ok := data.Identity(enrolled.DeviceID); !ok || ident.PendingApproval || ident.ApprovedAt == nil {
		t.Fatalf("identity after console approval = %+v, want approved", ident)
	}
	if _, ok := findRecord(readTrail(t, auditPath), testAdminUser, audit.ActionDeviceApprove, audit.OutcomeAllowed); !ok {
		t.Error("no allowed device.approve record for the console approval")
	}
}

// A server without operator accounts offers no forms and refuses a posted form,
// because there is no account to attribute an action to.
func TestConsoleFormsNeedOperatorAccounts(t *testing.T) {
	srv := newTestServer(t)
	resp, page := getConsoleWith(t, srv, "/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(string(page), "<form") {
		t.Error("the local-mode console offered a write form with no operator account")
	}
	form := url.Values{"device_id": {"some-device"}, "kind": {"collect"}}
	resp, body := postConsoleForm(t, srv, pathConsoleJobAssign, form, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("local-mode form status = %d, want 401: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Error("the refused local-mode form carries no operator challenge")
	}
}

// The console form token is per account, stable for the account file, and
// changes when the stored password hash changes.
func TestConsoleFormTokenBindsTheAccount(t *testing.T) {
	a := sharedTestAccounts().Accounts()[0]
	b := sharedTestAccounts().Accounts()[1]
	if consoleCSRFToken(a) == "" || len(consoleCSRFToken(a)) != 64 {
		t.Fatalf("token = %q, want a 64-digit hex value", consoleCSRFToken(a))
	}
	if consoleCSRFToken(a) == consoleCSRFToken(b) {
		t.Error("two accounts received the same form token")
	}
	changed := a
	changed.PasswordHash = b.PasswordHash
	if consoleCSRFToken(changed) == consoleCSRFToken(a) {
		t.Error("the token does not change when the stored password hash changes")
	}
	if zero := consoleCSRFToken(accounts.Account{}); zero != "" {
		t.Errorf("a local-mode empty account received a token %q", zero)
	}
}

// The refusal of an operator without the operator role never leaves a token the
// front end would accept: a viewer's posted form is refused with 403 and
// recorded, not just hidden.
func TestViewerPostedConsoleFormIsRefusedAndAudited(t *testing.T) {
	srv, data, _, _, auditPath := newEnrolledServerWith(t)
	device := enrollDevice(t, srv)

	// The viewer's page carries no form, but the server must refuse the action
	// even with the viewer's own valid form token: the role check decides.
	viewer, ok := sharedTestAccounts().Lookup(testViewerUser)
	if !ok {
		t.Fatal("the test viewer account is missing")
	}
	resp, body := postConsoleForm(t, srv, pathConsoleJobAssign, url.Values{
		"csrf": {consoleCSRFToken(viewer)}, "device_id": {device.ID}, "kind": {"collect"},
	}, viewerAuth())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer form status = %d, want 403: %s", resp.StatusCode, body)
	}
	for _, d := range data.Devices() {
		if len(d.Jobs) != 0 {
			t.Fatalf("a viewer's form assigned a job: %+v", d.Jobs)
		}
	}
	if _, ok := findRecord(readTrail(t, auditPath), testViewerUser, audit.ActionJobAssign, audit.OutcomeRefused); !ok {
		t.Error("no refused job.assign record for the viewer form")
	}
}
