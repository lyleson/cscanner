package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/enroll"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// handleRollouts lists every rollout, newest first, with its progress.
func (s *Server) handleRollouts(w http.ResponseWriter, r *http.Request) {
	if _, ok := operatorFrom(r.Context()); !ok {
		s.challengeOperator(w, r)
		return
	}
	now := time.Now().UTC()
	list := s.data.Rollouts()
	out := make([]v1.RolloutView, 0, len(list))
	for _, roll := range list {
		out = append(out, s.rolloutView(roll, now))
	}
	writeJSON(w, http.StatusOK, v1.RolloutListResponse{
		Protocol: protocol.Current,
		Rollouts: out,
	})
}

// handleRollout shows one rollout with its waves' progress and the devices that
// reported a failed update during them.
func (s *Server) handleRollout(w http.ResponseWriter, r *http.Request) {
	if _, ok := operatorFrom(r.Context()); !ok {
		s.challengeOperator(w, r)
		return
	}
	roll, ok := s.data.Rollout(strings.TrimSpace(r.PathValue("id")))
	if !ok {
		writeError(w, http.StatusNotFound, protocol.CodeUnknownRollout, "no rollout with that id")
		return
	}
	writeJSON(w, http.StatusOK, v1.RolloutResponse{
		Protocol: protocol.Current,
		Rollout:  s.rolloutView(roll, time.Now().UTC()),
	})
}

// handleCreateRollout plans a staged rollout of the channel's approved release
// (AGENT_SPEC.md §9). The plan names no release: it takes the channel's approved
// version and hash, so a rollout can only narrow what an operator already
// approved, and the package is still verified through TUF by each agent.
func (s *Server) handleCreateRollout(w http.ResponseWriter, r *http.Request) {
	var req v1.RolloutRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	waves := make([]store.Wave, 0, len(req.Waves))
	for _, wave := range req.Waves {
		if wave.StartsAfterSeconds < 0 {
			writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
				"starts_after_seconds must not be negative")
			return
		}
		if wave.WindowSeconds < 0 {
			writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
				"window_seconds must not be negative")
			return
		}
		waves = append(waves, store.Wave{
			Percent:         wave.Percent,
			Devices:         trimmedNames(wave.DeviceIDs),
			Groups:          trimmedNames(wave.Groups),
			PromoteOnHealth: wave.PromoteOnHealth,
			StartsAfter:     time.Duration(wave.StartsAfterSeconds) * time.Second,
			Window:          time.Duration(wave.WindowSeconds) * time.Second,
		})
	}
	plan := store.Rollout{
		Channel: strings.TrimSpace(req.Channel),
		Waves:   waves,
		State:   store.RolloutActive,
	}
	if req.StartsAt != nil {
		plan.StartsAt = req.StartsAt.UTC()
	}
	// The plan's shape is checked before the role, so a malformed plan is a 400
	// and the audit record names the channel it was about. The release itself
	// comes from the channel's approval in the store.
	if err := plan.ValidatePlan(); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	operator, ok := s.requireAdmin(w, r, audit.ActionRolloutStart, plan.Channel)
	if !ok {
		return
	}
	id, err := enroll.DeviceID()
	if err != nil {
		s.log.Error("generating rollout id", "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the rollout id could not be generated; retry")
		return
	}
	plan.ID = id
	plan.CreatedBy = operator.Username
	now := time.Now().UTC()
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  audit.ActionRolloutStart,
		Target:  id,
		Outcome: audit.OutcomeAllowed,
		Detail:  rolloutPlanDetail(plan),
	}) {
		return
	}
	stored, err := s.data.CreateRollout(plan, now)
	if err != nil {
		s.log.Error("recording the rollout", "channel", plan.Channel, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor:   operator.Username,
			Role:    string(operator.Role),
			Action:  audit.ActionRolloutStart,
			Target:  id,
			Outcome: audit.OutcomeFailed,
			Detail:  "the store refused the plan",
		})
		writeError(w, rolloutErrorStatus(err), rolloutErrorCode(err), err.Error())
		return
	}
	s.log.Info("rollout started",
		"rollout", stored.ID, "channel", stored.Channel,
		"release", stored.Version, "waves", len(stored.Waves))
	writeJSON(w, http.StatusCreated, v1.RolloutResponse{
		Protocol: protocol.Current,
		Rollout:  s.rolloutView(stored, now),
	})
}

// handleSetRolloutState halts, resumes or cancels one rollout. A halt withholds
// the release from every device without losing the plan, and a cancel ends it,
// which returns the channel to its pointer.
func (s *Server) handleSetRolloutState(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req v1.RolloutStateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	state, action, ok := rolloutTransition(req.State)
	if !ok {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			`state must be "halted", "active" or "cancelled"`)
		return
	}
	roll, found := s.data.Rollout(id)
	if !found {
		writeError(w, http.StatusNotFound, protocol.CodeUnknownRollout, "no rollout with that id")
		return
	}
	operator, ok := s.requireAdmin(w, r, action, id)
	if !ok {
		return
	}
	detail := "channel " + roll.Channel + " release " + roll.Version + ": " +
		string(roll.State) + " -> " + string(state)
	if reason := strings.TrimSpace(req.Reason); reason != "" {
		detail += " (" + reason + ")"
	}
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  action,
		Target:  id,
		Outcome: audit.OutcomeAllowed,
		Detail:  detail,
	}) {
		return
	}
	stored, err := s.data.SetRolloutState(id, state)
	if err != nil {
		s.log.Error("changing the rollout state", "rollout", id, "state", state, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor:   operator.Username,
			Role:    string(operator.Role),
			Action:  action,
			Target:  id,
			Outcome: audit.OutcomeFailed,
			Detail:  "the store refused the change",
		})
		writeError(w, rolloutErrorStatus(err), rolloutErrorCode(err), err.Error())
		return
	}
	s.log.Info("rollout state changed",
		"rollout", stored.ID, "channel", stored.Channel,
		"release", stored.Version, "state", stored.State)
	writeJSON(w, http.StatusOK, v1.RolloutResponse{
		Protocol: protocol.Current,
		Rollout:  s.rolloutView(stored, time.Now().UTC()),
	})
}

// trimmedNames trims a selection and drops the empty entries, so a request that
// names nothing selects nothing instead of naming a device called "".
func trimmedNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// rolloutTransition maps a requested state to the audit action that records it.
func rolloutTransition(state string) (store.RolloutState, string, bool) {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "halted", "halt":
		return store.RolloutHalted, audit.ActionRolloutHalt, true
	case "active", "resume", "resumed":
		return store.RolloutActive, audit.ActionRolloutResume, true
	case "cancelled", "canceled", "cancel":
		return store.RolloutCancelled, audit.ActionRolloutCancel, true
	}
	return "", "", false
}

// rolloutErrorStatus maps a store refusal to the status a client can act on.
func rolloutErrorStatus(err error) int {
	switch {
	case errors.Is(err, store.ErrUnknownRollout):
		return http.StatusNotFound
	case errors.Is(err, store.ErrNoApprovedRelease), errors.Is(err, store.ErrRolloutInProgress),
		errors.Is(err, store.ErrRolloutFinished):
		return http.StatusConflict
	case errors.Is(err, store.ErrUnknownDevice), errors.Is(err, store.ErrRolloutTarget):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// rolloutErrorCode is the stable error name for a store refusal.
func rolloutErrorCode(err error) string {
	switch {
	case errors.Is(err, store.ErrUnknownRollout):
		return protocol.CodeUnknownRollout
	case errors.Is(err, store.ErrNoApprovedRelease), errors.Is(err, store.ErrRolloutInProgress):
		return protocol.CodeSchemaInvalid
	case errors.Is(err, store.ErrRolloutFinished):
		return protocol.CodeUnknownRollout
	case errors.Is(err, store.ErrUnknownDevice):
		return protocol.CodeUnknownDevice
	case errors.Is(err, store.ErrRolloutTarget):
		return protocol.CodeSchemaInvalid
	}
	return protocol.CodeInternalError
}

// rolloutPlanDetail names a new plan for the audit trail: the release it
// narrows and the waves it uses.
func rolloutPlanDetail(r store.Rollout) string {
	parts := make([]string, 0, len(r.Waves))
	for i, w := range r.Waves {
		part := fmt.Sprintf("[%d:%d%%+%s", i+1, w.Percent, w.StartsAfter)
		if w.Window > 0 {
			part += " window " + w.Window.String()
		}
		if len(w.Devices) > 0 {
			part += " devices " + strings.Join(w.Devices, ",")
		}
		if len(w.Groups) > 0 {
			part += " groups " + strings.Join(w.Groups, ",")
		}
		if w.PromoteOnHealth {
			part += " promote_on_health"
		}
		parts = append(parts, part+"]")
	}
	return "release " + r.Version + " sha256 " + r.SHA256 + " waves " + strings.Join(parts, " ")
}

// rolloutView reports one rollout and its waves' progress. Progress and failure
// review are read from the device records, so a wave's completion is the fleet's
// own statement rather than a server assumption.
func (s *Server) rolloutView(roll store.Rollout, now time.Time) v1.RolloutView {
	status := s.data.Progress(roll, now)
	out := v1.RolloutView{
		ID:         roll.ID,
		Channel:    roll.Channel,
		Release:    roll.Version,
		SHA256:     roll.SHA256,
		State:      string(roll.State),
		StartsAt:   roll.StartsAt,
		CreatedAt:  roll.CreatedAt,
		CreatedBy:  roll.CreatedBy,
		Superseded: status.Superseded,
		Waves:      make([]v1.RolloutWaveView, 0, len(status.Waves)),
	}
	for _, w := range status.Waves {
		selection := roll.Waves[w.Index]
		view := v1.RolloutWaveView{
			Percent:            w.Percent,
			DeviceIDs:          selection.Devices,
			Groups:             selection.Groups,
			PromoteOnHealth:    w.PromoteOnHealth,
			StartsAfterSeconds: int(w.StartsAfter / time.Second),
			WindowSeconds:      int(w.Window / time.Second),
			StartsAt:           w.StartsAt,
			State:              waveState(w),
			Devices:            w.Devices,
			Completed:          w.Completed,
		}
		if !w.WindowClosesAt.IsZero() {
			closes := w.WindowClosesAt
			view.WindowClosesAt = &closes
		}
		for _, f := range w.Failed {
			view.Failed = append(view.Failed, v1.RolloutFailure{
				DeviceID: f.DeviceID, At: f.At, Message: f.Message,
			})
		}
		out.Waves = append(out.Waves, view)
	}
	return out
}

// waveState names a wave for the operator: pending until its window opens,
// blocked while it waits for the wave before it to become healthy (including a
// wave before it that reached no device), complete once every device in it
// reports the release, active in between, and closed once its maintenance window
// has shut, when it no longer offers the release.
func waveState(w store.WaveProgress) string {
	switch {
	case w.Blocked:
		return "blocked"
	case w.WindowClosed:
		return "closed"
	case !w.Started:
		return "pending"
	case w.Complete:
		return "complete"
	default:
		return "active"
	}
}
