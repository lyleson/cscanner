package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// Console write actions.
//
// The console's write forms are plain HTML with no script. Each form posts to
// one of these server paths, and the handler hands the submission to the same
// API handler the JSON endpoint uses, with the same authenticated account in
// the request context. Validation, role, device scope, actions-list checks and
// audit records are therefore the API's own and cannot drift from it; the
// console adds no privilege.
//
// A browser sends the operator's Basic credentials with every form post,
// including one submitted by another site. To stop that, every form carries a
// per-account token: an HMAC of the user name keyed with the account's stored
// PBKDF2 hash. The hash never leaves the server, the token is not a credential
// and reveals nothing about the hash, and a submission without the account's
// token is refused before the API handler runs and recorded as access.refused.
// The token stays valid until the password changes or the account file changes.

// Paths of the console write forms. They are server-rendered form targets, not
// agent or admin API routes, so they are not part of the protocol package.
const (
	pathConsoleJobAssign     = "/console/jobs"
	pathConsoleJobCancel     = "/console/jobs/cancel"
	pathConsoleRelease       = "/console/releases"
	pathConsoleFinding       = "/console/findings"
	pathConsoleDeviceApprove = "/console/device-approve"
)

// consoleFormLimit bounds one form submission.
const consoleFormLimit = 64 << 10

// consoleCSRFToken returns the form token for one account. The stored password
// hash is the HMAC key, so the token is stable across server instances that load
// the same account file, invalidates when the password changes, and cannot be
// computed by a client that does not hold the account file.
func consoleCSRFToken(a accounts.Account) string {
	if a.Username == "" || a.PasswordHash == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(a.PasswordHash))
	mac.Write([]byte("cscanner-console-form\x00"))
	mac.Write([]byte(a.Username))
	return hex.EncodeToString(mac.Sum(nil))
}

// consoleReply captures the answer of a shared API handler so the console can
// turn a success into a redirect and a failure into a page with its message.
type consoleReply struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newConsoleReply() *consoleReply { return &consoleReply{header: make(http.Header)} }

func (c *consoleReply) Header() http.Header { return c.header }

func (c *consoleReply) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *consoleReply) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

func (c *consoleReply) code() int {
	if c.status == 0 {
		return http.StatusOK
	}
	return c.status
}

// consoleForm admits one authenticated console form submission. A missing or
// wrong token is refused before any action runs and recorded in the audit trail:
// the request is authenticated, so the browser sent the operator's credentials,
// and a cross-site submission must not be able to change state.
func (s *Server) consoleForm(w http.ResponseWriter, r *http.Request) (accounts.Account, bool) {
	acct, ok := operatorFrom(r.Context())
	if !ok {
		s.challengeOperator(w, r)
		return accounts.Account{}, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, consoleFormLimit)
	if err := r.ParseForm(); err != nil {
		s.appendAudit(w, r, audit.Event{
			Actor: acct.Username, Role: string(acct.Role),
			Action: audit.ActionAccessRefused, Target: r.URL.Path,
			Outcome: audit.OutcomeRefused, Detail: "the console form could not be read",
		})
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "the form could not be read")
		return accounts.Account{}, false
	}
	want := consoleCSRFToken(acct)
	got := r.PostForm.Get("csrf")
	if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		s.appendAudit(w, r, audit.Event{
			Actor: acct.Username, Role: string(acct.Role),
			Action: audit.ActionAccessRefused, Target: r.URL.Path,
			Outcome: audit.OutcomeRefused,
			Detail:  "the console form token is missing or invalid",
		})
		writeError(w, http.StatusForbidden, protocol.CodeForbidden,
			"the console form token is missing or invalid; reload the console and try again")
		return accounts.Account{}, false
	}
	return acct, true
}

// consoleAction is one form submission translated to the admin API call that
// validates, authorises and records it.
type consoleAction struct {
	// path is the API path the handler expects (used for logs and error text).
	path string
	// pathValue is the {id} segment for routes such as job cancellation.
	pathValue string
	// body is encoded as the JSON request body the API handler decodes.
	body any
	// section is the console fragment to return to after the action succeeds.
	section string
}

// runConsoleAction hands the submission to the shared API handler. A success
// redirects back to the console (POST-then-GET, so a reload does not repeat the
// action); a refusal or failure re-renders the console with the API's message
// and status, so the operator sees why nothing changed.
func (s *Server) runConsoleAction(w http.ResponseWriter, r *http.Request, acct accounts.Account, act consoleAction, handler http.HandlerFunc) {
	raw, err := json.Marshal(act.body)
	if err != nil {
		s.renderConsoleActionError(w, r, acct, http.StatusBadRequest, "the form could not be encoded")
		return
	}
	inner := r.Clone(r.Context())
	inner.Method = http.MethodPost
	inner.URL = &url.URL{Path: act.path}
	inner.RequestURI = act.path
	inner.Header = make(http.Header)
	inner.Header.Set("Content-Type", "application/json")
	inner.Body = io.NopCloser(bytes.NewReader(raw))
	inner.ContentLength = int64(len(raw))
	if act.pathValue != "" {
		inner.SetPathValue("id", act.pathValue)
	}
	reply := newConsoleReply()
	// The API handlers copy the request id from the response writer into the
	// audit record; keep the one the middleware set on the real response.
	reply.header.Set("X-Request-Id", w.Header().Get("X-Request-Id"))
	handler(reply, inner)
	if reply.code() >= 200 && reply.code() < 300 {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/"+act.section, http.StatusSeeOther)
		return
	}
	s.renderConsoleActionError(w, r, acct, reply.code(), consoleReplyMessage(reply))
}

// consoleReplyMessage extracts the API's human message from its error body.
func consoleReplyMessage(c *consoleReply) string {
	var apiErr v1.ErrorResponse
	if err := json.Unmarshal(c.body.Bytes(), &apiErr); err == nil && apiErr.Message != "" {
		return apiErr.Message
	}
	return "the server answered status " + strconv.Itoa(c.code())
}

// renderConsoleActionError re-renders the console with the reason the submitted
// action was not applied. The page keeps the account's forms so the operator can
// correct the input; the failed action itself has no form state.
func (s *Server) renderConsoleActionError(w http.ResponseWriter, r *http.Request, acct accounts.Account, status int, message string) {
	if status < http.StatusBadRequest {
		status = http.StatusBadRequest
	}
	view := s.buildConsoleView(r, acct)
	view.ActionError = message
	s.writeConsole(w, status, view)
}

// handleConsoleJobAssign assigns a collect job from the console form. The API
// handler validates the window, checks the account's action and device scope,
// audits and records the job.
func (s *Server) handleConsoleJobAssign(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.consoleForm(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	body := map[string]any{
		"device_id": strings.TrimSpace(form.Get("device_id")),
		"kind":      strings.TrimSpace(form.Get("kind")),
	}
	if v := strings.TrimSpace(form.Get("profile")); v != "" {
		body["profile"] = v
	}
	// The optional window fields are passed as strings so the API's own JSON
	// decoder validates them, exactly as for any other client.
	for _, name := range []string{"not_before", "not_after", "deadline"} {
		if v := strings.TrimSpace(form.Get(name)); v != "" {
			body[name] = v
		}
	}
	s.runConsoleAction(w, r, acct, consoleAction{
		path: v1.PathJobs, body: body, section: "#devices",
	}, s.handleAssignJob)
}

// handleConsoleJobCancel cancels one pending job from the console form.
func (s *Server) handleConsoleJobCancel(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.consoleForm(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	id := strings.TrimSpace(form.Get("id"))
	s.runConsoleAction(w, r, acct, consoleAction{
		path:      v1.PathJobPrefix + id + "/cancel",
		pathValue: id,
		body:      v1.JobCancelRequest{Reason: form.Get("reason")},
		section:   "#devices",
	}, s.handleCancelJob)
}

// handleConsoleRelease records a release approval or rejection from the console
// form.
func (s *Server) handleConsoleRelease(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.consoleForm(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	body := map[string]any{
		"channel": strings.TrimSpace(form.Get("channel")),
		"release": strings.TrimSpace(form.Get("release")),
		"sha256":  strings.TrimSpace(form.Get("sha256")),
		"state":   strings.TrimSpace(form.Get("state")),
	}
	if v := strings.TrimSpace(form.Get("reason")); v != "" {
		body["reason"] = v
	}
	if v := strings.TrimSpace(form.Get("not_before")); v != "" {
		body["not_before"] = v
	}
	s.runConsoleAction(w, r, acct, consoleAction{
		path: v1.PathReleases, body: body, section: "#releases",
	}, s.handleDecideRelease)
}

// handleConsoleFinding acknowledges, accepts as an exception or reopens one
// vulnerability finding from the console form.
func (s *Server) handleConsoleFinding(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.consoleForm(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	body := triageFindingRequest{
		DeviceID:   strings.TrimSpace(form.Get("device_id")),
		Identifier: strings.TrimSpace(form.Get("identifier")),
		Action:     strings.TrimSpace(form.Get("action")),
		Note:       form.Get("note"),
	}
	s.runConsoleAction(w, r, acct, consoleAction{
		path: v1.PathFindings, body: body, section: "#vulnerabilities",
	}, s.handleTriageFinding)
}

// handleConsoleDeviceApprove approves one pending enrollment from the console
// form.
func (s *Server) handleConsoleDeviceApprove(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.consoleForm(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	body := struct {
		DeviceID string `json:"device_id"`
	}{DeviceID: strings.TrimSpace(form.Get("device_id"))}
	s.runConsoleAction(w, r, acct, consoleAction{
		path: v1.PathDeviceApprove, body: body, section: "#devices",
	}, s.handleApproveDevice)
}
