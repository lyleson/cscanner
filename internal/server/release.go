package server

import (
	"net/http"
	"strings"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// defaultReleaseChannel is the channel an agent that reports none belongs to, so
// an approval gates a fleet that has no policy-set channel yet instead of
// silently never applying.
const defaultReleaseChannel = "stable"

// handleReleases lists the recorded decisions. Reading them is a read of the
// server's configuration, so a viewer may see them; deciding is an
// administrative action (handleDecideRelease).
func (s *Server) handleReleases(w http.ResponseWriter, r *http.Request) {
	if _, ok := operatorFrom(r.Context()); !ok {
		s.challengeOperator(w, r)
		return
	}
	releases := s.data.Releases()
	out := make([]v1.ReleaseView, 0, len(releases))
	for _, rel := range releases {
		out = append(out, releaseView(rel))
	}
	writeJSON(w, http.StatusOK, v1.ReleaseListResponse{Protocol: protocol.Current, Releases: out})
}

// handleDecideRelease records one operator approval or rejection as a channel's
// install pointer (AGENT_SPEC.md §9). The record is written before the decision
// is applied, like every other administrative action: an approval the trail
// cannot account for is not recorded.
//
// A decision can only restrict what is installed. The agent still verifies the
// package through TUF and refuses anything that is not exactly this release at
// this hash, so the server can hold an update back but cannot ship one.
func (s *Server) handleDecideRelease(w http.ResponseWriter, r *http.Request) {
	var req v1.ReleaseDecisionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}

	state, action := store.ReleaseApproved, audit.ActionReleaseApprove
	switch strings.ToLower(strings.TrimSpace(req.State)) {
	case "", "approved":
	case "rejected":
		state, action = store.ReleaseRejected, audit.ActionReleaseReject
	default:
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			`state must be "approved" or "rejected"`)
		return
	}

	decision := store.Release{
		Channel: strings.TrimSpace(req.Channel),
		Version: strings.TrimSpace(req.Release),
		SHA256:  strings.TrimSpace(req.SHA256),
		Length:  req.Length,
		State:   state,
		Reason:  strings.TrimSpace(req.Reason),
	}
	if req.NotBefore != nil {
		decision.NotBefore = req.NotBefore.UTC()
	}
	// Validated before the role check so a malformed decision is a 400 even for
	// an admin, and so the audit record names the channel and release it is about.
	if err := decision.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	target := decision.Channel + "/" + decision.Version
	operator, ok := s.requireAdmin(w, r, action, target)
	if !ok {
		return
	}
	decision.DecidedBy = operator.Username
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  action,
		Target:  target,
		Outcome: audit.OutcomeAllowed,
		Detail:  releaseDetail(decision),
	}) {
		return
	}
	stored, err := s.data.DecideRelease(decision, time.Now().UTC())
	if err != nil {
		s.log.Error("recording the release decision",
			"channel", decision.Channel, "release", decision.Version, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor:   operator.Username,
			Role:    string(operator.Role),
			Action:  action,
			Target:  target,
			Outcome: audit.OutcomeFailed,
			Detail:  "the store refused the decision",
		})
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the decision could not be recorded; retry")
		return
	}

	s.log.Info("release decision recorded",
		"channel", stored.Channel,
		"release", stored.Version,
		"state", stored.State,
		"sha256", stored.SHA256,
	)
	writeJSON(w, http.StatusCreated, v1.ReleaseDecisionResponse{
		Protocol: protocol.Current,
		Release:  releaseView(stored),
	})
}

// releaseDetail names what the decision means for the fleet, for the audit
// record and the log line.
func releaseDetail(r store.Release) string {
	if r.State == store.ReleaseRejected {
		return "release rejected; the channel offers no install pointer"
	}
	detail := "version " + r.Version + " sha256 " + r.SHA256
	if !r.NotBefore.IsZero() {
		detail += " not before " + r.NotBefore.Format(time.RFC3339)
	}
	return detail
}

// releaseView reduces a stored decision to the API shape.
func releaseView(r store.Release) v1.ReleaseView {
	out := v1.ReleaseView{
		Channel:   r.Channel,
		Release:   r.Version,
		SHA256:    r.SHA256,
		Length:    r.Length,
		State:     string(r.State),
		DecidedAt: r.DecidedAt,
		DecidedBy: r.DecidedBy,
		Reason:    r.Reason,
	}
	if !r.NotBefore.IsZero() {
		at := r.NotBefore
		out.NotBefore = &at
	}
	return out
}
