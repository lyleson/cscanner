package server

import (
	"errors"
	"net/http"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// handleHeartbeat records a lightweight liveness report (AGENT_SPEC.md §6): the
// device's last-seen time, reported agent fields and queue state, without a
// batch. It is a mutating agent request, so with enrollment it requires mutual
// TLS and a signed envelope exactly like a sync; the same codes refuse an
// unknown, revoked or pending identity.
//
// A heartbeat is not a sync: it applies no items, counts no sync, and its small
// answer carries no policy, jobs or update pointer, which still arrive with the
// sync response. An unknown device is refused rather than created, so a
// heartbeat alone cannot enroll a device.
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req v1.HeartbeatRequest
	body, err := decodeJSONBody(w, r, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	if code, message := s.authenticate(r, req.Agent.UUID, body); code != "" {
		s.log.Warn("heartbeat refused", "agent_uuid", req.Agent.UUID, "code", code)
		writeError(w, envelopeStatus(code), code, message)
		return
	}
	if !protocol.Supports(req.Protocol) {
		writeIncompatible(w, req.Protocol)
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}

	now := time.Now().UTC()
	if err := s.data.Heartbeat(&req, now); err != nil {
		if errors.Is(err, store.ErrUnknownDevice) {
			writeError(w, http.StatusNotFound, protocol.CodeUnknownDevice,
				"this device has not synced on this server; send a sync before a heartbeat")
			return
		}
		s.log.Error("recording heartbeat failed", "device_id", req.Agent.UUID, "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the heartbeat could not be recorded; retry")
		return
	}
	writeJSON(w, http.StatusOK, v1.HeartbeatResponse{
		Protocol:   protocol.Current,
		ServerTime: now,
		Sync:       v1.SyncLimits{MaxBatchItems: v1.MaxItemsPerSync},
	})
}
