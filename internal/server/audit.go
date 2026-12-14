package server

// The audit view.
//
// The trail is written for accountability and forensics, and until now it could
// only be read on the host: an operator had to find the file and parse JSON lines
// to answer who approved a release or which account was locked out. This surface
// serves the same records the server wrote, newest first, to an operator account.
//
// It is a read: it appends nothing, changes nothing, and a viewer may use it. The
// retention rule is stated in the answer rather than implied, because the server
// never deletes a record and the operator owns the file (SECURITY.md §3.4,
// DEPLOYMENT.md §5).

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/protocol"
)

// auditQueryNames are the only query parameters the view accepts. An unknown one
// is refused rather than ignored: a script that misspells `actor` would otherwise
// silently read every operator's records instead of one, and believe the answer.
var auditQueryNames = []string{"action", "actor", "limit", "outcome", "since"}

// auditRetentionView states the rule the trail follows and how far back it
// reaches, so a reader of the answer does not have to guess either.
type auditRetentionView struct {
	Policy string     `json:"policy"`
	Oldest *time.Time `json:"oldest,omitempty"`
}

// auditView is the body of GET /api/v1/admin/audit. Records are newest first,
// exactly as they were written, so the page and the file cannot disagree about
// what happened.
type auditView struct {
	Protocol  int                `json:"protocol"`
	Retention auditRetentionView `json:"retention"`
	Records   []audit.Event      `json:"records"`
	// Damaged counts lines that did not parse, which a torn write after a crash
	// leaves behind. They are reported, never silently dropped.
	Damaged int `json:"damaged"`
	// Truncated reports that the scan stopped at its size bound before it
	// reached the oldest record.
	Truncated bool `json:"truncated"`
}

// handleAudit answers the audit trail read-only for an operator account. A
// viewer may read it: the trail is what accountability means, and hiding it from
// the role that may only read would leave that role unable to check anything.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := operatorFrom(r.Context()); !ok {
		s.challengeOperator(w, r)
		return
	}
	query, err := auditQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	view, err := s.auditView(query)
	if err != nil {
		s.log.Error("reading the audit trail", "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the audit trail could not be read")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// auditView reads the records the query selects. With no trail open — the
// documented local mode, where there are no operator accounts to record — the
// view is empty rather than an error, and it says so through its retention rule.
func (s *Server) auditView(query audit.Query) (auditView, error) {
	view := auditView{
		Protocol:  protocol.Current,
		Records:   []audit.Event{},
		Retention: auditRetentionView{Policy: audit.RetentionPolicy},
	}
	if s.audit == nil {
		return view, nil
	}
	result, err := s.audit.Read(query)
	if err != nil {
		return auditView{}, err
	}
	view.Records = result.Events
	view.Damaged = result.Damaged
	view.Truncated = result.Truncated
	if oldest, ok := s.audit.Span(); ok {
		view.Retention.Oldest = &oldest
	}
	return view, nil
}

// auditQuery turns the request's parameters into a query. Every value is
// validated here, so an operator who mistypes one is told rather than shown a
// different answer than the one asked for.
func auditQuery(r *http.Request) (audit.Query, error) {
	out := audit.Query{Limit: audit.DefaultLimit}
	values := r.URL.Query()
	for name := range values {
		if !slices.Contains(auditQueryNames, name) {
			return out, fmt.Errorf("unknown query parameter %q; this view takes %s",
				name, strings.Join(auditQueryNames, ", "))
		}
	}
	if raw := strings.TrimSpace(values.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > audit.MaxLimit {
			return out, fmt.Errorf("limit must be a whole number from 1 to %d", audit.MaxLimit)
		}
		out.Limit = n
	}
	if raw := strings.TrimSpace(values.Get("since")); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return out, errors.New("since must be an RFC3339 time, such as 2026-12-11T00:00:00Z")
		}
		out.Since = at.UTC()
	}
	out.Actor = strings.TrimSpace(values.Get("actor"))
	out.Action = strings.TrimSpace(values.Get("action"))
	out.Outcome = strings.TrimSpace(values.Get("outcome"))
	return out, nil
}
