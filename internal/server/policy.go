package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/enroll"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// policyForDevice returns the policy revision assigned to a device: the policy
// of the device's group when one is published, otherwise the fleet-wide policy.
// The group is server-side metadata, so an agent cannot choose its policy.
func (s *Server) policyForDevice(deviceID string) (store.PolicyDoc, bool) {
	group := ""
	for _, d := range s.data.Devices() {
		if d.UUID == deviceID {
			group = d.Group
			break
		}
	}
	return s.data.PolicyFor(group)
}

// handlePolicy serves a current policy revision and the signature that binds it
// (AGENT_SPEC.md §8). The revision may be the fleet-wide policy or the policy
// of any device group; the sync response names which one a device must apply.
// Only current revisions are retained, so asking for an older one is a 404
// rather than a stale document: the agent then fetches the revision its sync
// response named.
//
// The fetch is authenticated exactly like a sync: over mutual TLS with the
// issued certificate and a signed envelope over method, path, time, nonce and
// the empty body. Without enrollment the server is in its documented local mode
// and the policy is readable by any host that can reach it, like the rest of the
// API in that mode.
func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if code, message := s.authenticate(r, r.Header.Get(v1.HeaderDevice), nil); code != "" {
		s.log.Warn("policy fetch refused", "code", code)
		writeError(w, envelopeStatus(code), code, message)
		return
	}
	revision, err := strconv.ParseInt(r.PathValue("revision"), 10, 64)
	if err != nil || revision < 1 {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "revision must be a positive integer")
		return
	}
	p, ok := s.data.PolicyByRevision(revision)
	if !ok {
		writeError(w, http.StatusNotFound, protocol.CodePolicyNotFound,
			"this server does not hold that policy revision")
		return
	}
	writeJSON(w, http.StatusOK, v1.PolicyResponse{
		Protocol:      protocol.Current,
		Revision:      p.Revision,
		SchemaVersion: p.SchemaVersion,
		Document:      p.Document,
		Signature:     p.Signature,
	})
}

// handleAssignJob assigns one unit of work to one enrolled device. It requires an
// operator account with the admin role, never an agent certificate: work
// assignment is an administrative action. The default window starts now, lasts an hour and has
// its deadline at the end of the window; an explicit window must be ordered.
func (s *Server) handleAssignJob(w http.ResponseWriter, r *http.Request) {
	if s.enroll == nil {
		writeError(w, http.StatusNotImplemented, protocol.CodeNotImplemented,
			"job assignment needs enrollment: without it there is no device to assign work to")
		return
	}
	operator, ok := s.requireAdmin(w, r, audit.ActionJobAssign, "")
	if !ok {
		return
	}

	var req v1.JobAssignRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "device_id is required")
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = v1.JobKindCollect
	}
	if kind != v1.JobKindCollect {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			"only the collect job kind is implemented; refusing to assign work this agent cannot run")
		return
	}

	now := time.Now().UTC()
	spec := v1.Job{Kind: kind, Profile: strings.TrimSpace(req.Profile), NotBefore: now}
	spec.NotAfter = now.Add(time.Hour)
	if req.NotBefore != nil {
		spec.NotBefore = req.NotBefore.UTC()
	}
	if req.NotAfter != nil {
		spec.NotAfter = req.NotAfter.UTC()
	}
	spec.Deadline = spec.NotAfter
	if req.Deadline != nil {
		spec.Deadline = req.Deadline.UTC()
	}
	if spec.NotAfter.Before(spec.NotBefore) || spec.Deadline.Before(spec.NotAfter) {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			"the window must satisfy not_before <= not_after <= deadline")
		return
	}
	if !s.deviceAdminScope(w, r, operator, audit.ActionJobAssign, deviceID, deviceID) {
		return
	}

	id, err := enroll.DeviceID()
	if err != nil {
		s.log.Error("generating job id", "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the job id could not be generated; retry")
		return
	}
	spec.ID = id
	// Recorded before the change, like a revocation: work the trail cannot
	// account for is not assigned.
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  audit.ActionJobAssign,
		Target:  id,
		Outcome: audit.OutcomeAllowed,
		Detail:  kind + " for device " + deviceID,
	}) {
		return
	}
	if _, err := s.data.CreateJob(store.Job{
		ID:        id,
		DeviceID:  deviceID,
		Kind:      spec.Kind,
		Profile:   spec.Profile,
		NotBefore: spec.NotBefore,
		NotAfter:  spec.NotAfter,
		Deadline:  spec.Deadline,
		State:     store.JobPending,
		CreatedAt: now,
	}); err != nil {
		if errors.Is(err, store.ErrUnknownDevice) {
			s.appendAudit(w, r, audit.Event{
				Actor: operator.Username, Role: string(operator.Role),
				Action: audit.ActionJobAssign, Target: id,
				Outcome: audit.OutcomeFailed, Detail: "unknown device",
			})
			writeError(w, http.StatusNotFound, protocol.CodeUnknownDevice, "no enrolled device has that id")
			return
		}
		s.log.Error("recording job", "device_id", deviceID, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionJobAssign, Target: id,
			Outcome: audit.OutcomeFailed, Detail: "the store refused the job",
		})
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the job could not be recorded; retry")
		return
	}

	s.log.Info("job assigned",
		"job_id", id,
		"device_id", deviceID,
		"kind", kind,
		"not_before", spec.NotBefore,
		"not_after", spec.NotAfter,
		"request_id", w.Header().Get("X-Request-Id"),
	)
	writeJSON(w, http.StatusCreated, v1.JobAssignResponse{Protocol: protocol.Current, Job: spec})
}

// handleCancelJob cancels one pending job at an operator's request. It takes
// the admin role and records the decision in the audit trail. Work that already
// has a result, has expired or was cancelled is refused as closed.
func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req v1.JobCancelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	operator, ok := s.requireAdmin(w, r, audit.ActionJobCancel, id)
	if !ok {
		return
	}
	deviceID, _ := s.jobDevice(id)
	if !s.deviceAdminScope(w, r, operator, audit.ActionJobCancel, id, deviceID) {
		return
	}
	detail := "cancel job"
	if reason := strings.TrimSpace(req.Reason); reason != "" {
		detail += " (" + reason + ")"
	}
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  audit.ActionJobCancel,
		Target:  id,
		Outcome: audit.OutcomeAllowed,
		Detail:  detail,
	}) {
		return
	}
	job, err := s.data.CancelJob(id, time.Now().UTC())
	if err != nil {
		status, code := http.StatusInternalServerError, protocol.CodeInternalError
		switch {
		case errors.Is(err, store.ErrUnknownJob):
			status, code = http.StatusNotFound, protocol.CodeUnknownJob
		case errors.Is(err, store.ErrJobClosed):
			status, code = http.StatusConflict, protocol.CodeJobAlreadyCompleted
		}
		s.appendAudit(w, r, audit.Event{
			Actor:   operator.Username,
			Role:    string(operator.Role),
			Action:  audit.ActionJobCancel,
			Target:  id,
			Outcome: audit.OutcomeFailed,
			Detail:  err.Error(),
		})
		writeError(w, status, code, err.Error())
		return
	}
	closedAt := time.Now().UTC()
	if job.CompletedAt != nil {
		closedAt = *job.CompletedAt
	}
	s.log.Info("job cancelled", "job_id", job.ID, "device_id", job.DeviceID,
		"request_id", w.Header().Get("X-Request-Id"))
	writeJSON(w, http.StatusOK, v1.JobCancelResponse{
		Protocol: protocol.Current,
		JobID:    job.ID,
		State:    string(job.State),
		ClosedAt: closedAt,
	})
}

// jobSweepInterval is how often pending work whose window has closed is moved
// to the expired state. A minute keeps the stored state current without a
// write when nothing has expired.
const jobSweepInterval = time.Minute

func (s *Server) startJobSweeper() {
	s.jobSweepStart.Do(func() { go s.jobSweepLoop() })
}

func (s *Server) stopJobSweeper() {
	s.jobSweepStop.Do(func() { close(s.jobSweepDone) })
}

func (s *Server) jobSweepLoop() {
	s.expireJobs(time.Now().UTC())
	ticker := time.NewTicker(jobSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.jobSweepDone:
			return
		case now := <-ticker.C:
			s.expireJobs(now.UTC())
		}
	}
}

func (s *Server) expireJobs(now time.Time) {
	n, err := s.data.ExpireJobs(now)
	if err != nil {
		s.log.Warn("expiring jobs failed", "error", err)
		return
	}
	if n > 0 {
		s.log.Info("jobs expired", "count", n)
	}
}
