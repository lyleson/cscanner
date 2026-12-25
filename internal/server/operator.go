package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/protocol"
)

// Operator authentication.
//
// Each operator has their own account (internal/accounts) with a role, and the
// console or script presents it as HTTP Basic credentials on every request. The
// console is served to a browser, which cannot attach an Authorization header to
// a navigation and answers a Basic challenge by itself; the password is verified
// against the stored PBKDF2 hash in constant time.
//
// There is no session cookie. Read surfaces are GET-only; the console write
// forms are POSTs with a per-account token (console_actions.go), checked before
// the shared API handler runs, so another site cannot submit a form with the
// browser's credentials and there is no cookie or token in a URL to steal.
// Verification
// is bounded for the whole process (accounts.Verifier), failures are counted per
// attempted account and per peer address and lock the key out for a capped
// cooldown, and a read is not an event: refused credentials and every
// administrative decision are written to the append-only audit trail
// (internal/audit) naming the account that made them, which is what the shared
// operator token could not do.
type operatorKey struct{}

// operatorVerifier is the credential check the operator routes need. The
// implementation is accounts.Verifier; the interface is what lets a test pin the
// answer of a busy server without holding the real hashing slot for two seconds.
type operatorVerifier interface {
	Authenticate(source, username, password string) (accounts.Account, bool, error)
}

// operatorFrom returns the account that authenticated this request.
func operatorFrom(ctx context.Context) (accounts.Account, bool) {
	a, ok := ctx.Value(operatorKey{}).(accounts.Account)
	return a, ok
}

// operatorOrLocal returns the authenticated account, or an unrestricted one in
// the documented local mode where the server has no operator accounts.
func operatorOrLocal(r *http.Request) accounts.Account {
	a, _ := operatorFrom(r.Context())
	return a
}

// operatorRoute closes a handler behind operator authentication when the server
// has accounts. Without them the server is in its documented local mode.
func (s *Server) operatorRoute(h http.HandlerFunc) http.Handler {
	if s.accounts == nil {
		return h
	}
	return s.withOperatorAuth(h)
}

func (s *Server) withOperatorAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok {
			// A request with no credentials is challenged, not audited: an
			// unauthenticated scan of the port must not be able to fill the
			// trail or the disk.
			s.challengeOperator(w, r)
			return
		}
		acct, ok, err := s.verifier.Authenticate(s.operatorSource(r), username, password)
		if err != nil {
			var lock *accounts.LockoutError
			if errors.As(err, &lock) {
				// The attempt was refused without hashing anything because this
				// account or this address had already failed too often. Only the
				// failure that starts a cooldown is recorded: a probe during it says
				// nothing the first record does not, and recording every one would
				// let a refused client fill the trail.
				if lock.Started {
					s.appendAudit(w, r, audit.Event{
						Actor:   strings.TrimSpace(username),
						Action:  audit.ActionAuthLocked,
						Outcome: audit.OutcomeRefused,
						Detail:  lockoutDetail(lock),
					})
				}
				s.log.Warn("operator authentication locked out",
					"path", r.URL.Path, "remote", r.RemoteAddr, "retry", lock.Retry)
				operatorThrottled(w, r, lock.Retry)
				return
			}
			// The work was not done: another verification held the only hashing
			// slot. Nothing was checked, so nothing is recorded and nothing is
			// counted as a failure.
			s.log.Warn("operator verification busy", "path", r.URL.Path, "remote", r.RemoteAddr)
			operatorBusy(w, r)
			return
		}
		if !ok {
			// The attempted user name is recorded; the password never is.
			s.appendAudit(w, r, audit.Event{
				Actor:   strings.TrimSpace(username),
				Action:  audit.ActionAuthRefused,
				Outcome: audit.OutcomeRefused,
				Detail:  "the credentials were refused",
			})
			s.log.Warn("operator authentication refused", "path", r.URL.Path, "remote", r.RemoteAddr)
			s.challengeOperator(w, r)
			return
		}
		// A successful authentication is not a record of its own. The console is
		// several reads and a browser re-sends its credentials on each one, so a
		// record per read would fsync the trail on every page view while saying
		// nothing the administrative records do not: those name the account and
		// role that took the action.
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), operatorKey{}, acct)))
	})
}

// challengeOperator answers an unauthenticated request with the Basic challenge a
// browser can render, and a JSON error everywhere else. It never serves fleet
// data and never echoes the credential.
func (s *Server) challengeOperator(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Basic realm="CScanner operator", charset="UTF-8"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/" {
		// A browser is what asks for the console, so it gets a sentence rather
		// than a JSON error it cannot render.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("operator authentication is required\n"))
		return
	}
	writeError(w, http.StatusUnauthorized, protocol.CodeUnauthorized,
		"operator credentials are required in the Authorization header")
}

// operatorBusy answers a request that could not be authenticated because the
// bounded verification was already in use. It carries no fleet data, records
// nothing, and names a retry delay a client or browser can follow.
func operatorBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("the server is verifying another operator credential; retry in a second\n"))
		return
	}
	writeError(w, http.StatusServiceUnavailable, protocol.CodeBusy,
		"the server is verifying another operator credential; retry shortly")
}

// lockoutDetail names what was locked out, for the audit record.
func lockoutDetail(lock *accounts.LockoutError) string {
	what := "this account"
	if lock.BySource {
		what = "this address"
	}
	return "too many failed sign-ins for " + what + "; refused for " +
		lock.Retry.Round(time.Second).String()
}

// operatorThrottled answers a sign-in refused because that account or address had
// already failed too often. Like the busy answer it carries no fleet data, but it
// carries 429 and the cooldown, and the record that names the lockout was written
// when it started.
func operatorThrottled(w http.ResponseWriter, r *http.Request, retry time.Duration) {
	seconds := int(math.Ceil(retry.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("too many failed sign-ins; retry in " + strconv.Itoa(seconds) + " seconds\n"))
		return
	}
	writeError(w, http.StatusTooManyRequests, protocol.CodeRateLimited,
		"too many failed sign-ins for this account or address; retry shortly")
}

// requireAdmin returns the authenticated account when it may perform an
// administrative action. A viewer, or an admin whose optional actions list
// does not name the action, is refused with 403 and the refusal is audited; the
// action is never performed on a check that did not pass.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request, action, target string) (accounts.Account, bool) {
	acct, ok := operatorFrom(r.Context())
	if !ok {
		// Only reachable if a route were registered without operatorRoute.
		s.challengeOperator(w, r)
		return accounts.Account{}, false
	}
	if acct.AllowsAction(action) {
		return acct, true
	}
	detail := "the " + string(acct.Role) + " role does not allow this action"
	if acct.Role == accounts.RoleAdmin {
		detail = "the account's actions list does not include " + action
	}
	s.appendAudit(w, r, audit.Event{
		Actor:   acct.Username,
		Role:    string(acct.Role),
		Action:  action,
		Target:  target,
		Outcome: audit.OutcomeRefused,
		Detail:  detail,
	})
	writeError(w, http.StatusForbidden, protocol.CodeForbidden,
		"this account's role does not allow that action")
	return accounts.Account{}, false
}

// requireFleetAdmin is requireAdmin plus the rule that a scoped account cannot
// take a fleet-wide action: its scope bounds what it may change, and a release
// decision, rollout or feed refresh reaches devices outside it.
func (s *Server) requireFleetAdmin(w http.ResponseWriter, r *http.Request, action, target string) (accounts.Account, bool) {
	acct, ok := s.requireAdmin(w, r, action, target)
	if !ok {
		return acct, false
	}
	if acct.Scoped() {
		s.appendAudit(w, r, audit.Event{
			Actor:   acct.Username,
			Role:    string(acct.Role),
			Action:  action,
			Target:  target,
			Outcome: audit.OutcomeRefused,
			Detail:  "the account is scoped to its devices and cannot take a fleet-wide action",
		})
		writeError(w, http.StatusForbidden, protocol.CodeForbidden,
			"this account is scoped to its devices and cannot take a fleet-wide action")
		return accounts.Account{}, false
	}
	return acct, true
}

// allowFleetRead refuses a scoped account a fleet-wide view that can name
// devices outside its scope. The refusal is recorded, like every other
// authorization decision. It reports true when the request may proceed.
func (s *Server) allowFleetRead(w http.ResponseWriter, r *http.Request, acct accounts.Account, what string) bool {
	if !acct.Scoped() {
		return true
	}
	s.appendAudit(w, r, audit.Event{
		Actor:   acct.Username,
		Role:    string(acct.Role),
		Action:  audit.ActionAccessRefused,
		Target:  r.URL.Path,
		Outcome: audit.OutcomeRefused,
		Detail:  "the " + what + " is fleet-wide and the account is scoped",
	})
	writeError(w, http.StatusForbidden, protocol.CodeForbidden,
		"this account is scoped to its devices and cannot read that fleet-wide view")
	return false
}

// deviceAdminScope reports whether a scoped account may act on a device. An
// unrestricted account always may (the handler still answers an unknown id with
// 404). For a scoped account the device must exist and be inside its scope —
// its groups, its device list, or both; otherwise the action is refused with
// 403 and recorded.
func (s *Server) deviceAdminScope(w http.ResponseWriter, r *http.Request, acct accounts.Account, action, target, deviceID string) bool {
	if !acct.Scoped() {
		return true
	}
	for _, d := range s.data.Devices() {
		if d.UUID == deviceID && acct.AllowsDevice(d.UUID, d.Group) {
			return true
		}
	}
	s.appendAudit(w, r, audit.Event{
		Actor:   acct.Username,
		Role:    string(acct.Role),
		Action:  action,
		Target:  target,
		Outcome: audit.OutcomeRefused,
		Detail:  "the device is outside the account's scope",
	})
	writeError(w, http.StatusForbidden, protocol.CodeForbidden,
		"this device is outside this account's scope")
	return false
}

// jobDevice returns the device a job is assigned to, found through the device
// read model so a scoped account's job cancellation can be checked against the
// same group rule as the other device actions.
func (s *Server) jobDevice(jobID string) (string, bool) {
	for _, d := range s.data.Devices() {
		for _, j := range d.Jobs {
			if j.ID == jobID {
				return d.UUID, true
			}
		}
	}
	return "", false
}

// appendAudit records an event whose outcome is already decided (a refusal, or a
// failure after the decision was recorded). A write failure is logged; the trail
// is a record of what happened, not a gate on this path.
func (s *Server) appendAudit(w http.ResponseWriter, r *http.Request, ev audit.Event) {
	if s.audit == nil {
		s.log.Error("no audit log configured; dropping record", "action", ev.Action, "actor", ev.Actor)
		return
	}
	ev.Remote = s.operatorSource(r)
	ev.RequestID = w.Header().Get("X-Request-Id")
	if err := s.audit.Append(ev); err != nil {
		s.log.Error("writing audit record", "action", ev.Action, "actor", ev.Actor, "error", err)
	}
}

// auditOrRefuse writes the record and refuses the request when it cannot be
// written. Every administrative action goes through it before it is applied, so
// an action the trail cannot account for is not performed.
func (s *Server) auditOrRefuse(w http.ResponseWriter, r *http.Request, ev audit.Event) bool {
	if s.audit == nil {
		s.log.Error("no audit log configured; refusing the action", "action", ev.Action, "actor", ev.Actor)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the server has no audit log, so the action was refused")
		return false
	}
	ev.Remote = s.operatorSource(r)
	ev.RequestID = w.Header().Get("X-Request-Id")
	if err := s.audit.Append(ev); err != nil {
		s.log.Error("writing audit record", "action", ev.Action, "actor", ev.Actor, "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the action could not be recorded in the audit log, so nothing was changed")
		return false
	}
	return true
}
