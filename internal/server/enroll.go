package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/enroll"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// authenticate explains why a sync may not proceed. An empty code means the
// request may be ingested: either enrollment is not configured on this server
// (documented local mode, devices trusted by network position), or the request
// arrived over mutual TLS with a certificate for the device it claims and a
// valid signed envelope.
//
// The order matters. The certificate is verified by the TLS stack before the
// request reaches the handler, so a client certificate implies a chain the
// agent CA signed. The device id comes from that certificate, never from the
// body, and the body must agree with it; only then is the signature checked
// against the key recorded at enrollment.
func (s *Server) authenticate(r *http.Request, claimed string, body []byte) (code, message string) {
	if s.enroll == nil {
		return "", ""
	}
	deviceID, code, message := s.authenticateDevice(r)
	if code != "" {
		return code, message
	}
	if claimed != deviceID || r.Header.Get(v1.HeaderDevice) != deviceID {
		return protocol.CodeDeviceMismatch,
			"the batch and its envelope must be attributed to the device the certificate identifies"
	}
	identity, ok := s.data.Identity(deviceID)
	if !ok {
		return protocol.CodeDeviceNotEnrolled,
			"this agent has not enrolled on this server; enroll it with a one-time token before syncing"
	}
	return s.verifyEnvelope(r, identity, body)
}

// authenticateDevice checks the transport identity: the client certificate the
// TLS stack verified, the device it names, and the stored identity's state
// (enrolled, not revoked, not pending approval). It is shared by every enrolled
// agent route; the mutating ones then require a signed envelope in addition,
// while a read-only endpoint such as the update channel has no body to sign.
func (s *Server) authenticateDevice(r *http.Request) (deviceID, code, message string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return "", protocol.CodeClientCertificateRequired,
			"mutual TLS is required: present the certificate issued at enrollment"
	}
	deviceID = r.TLS.PeerCertificates[0].Subject.CommonName
	if deviceID == "" {
		return "", protocol.CodeClientCertificateRequired, "the client certificate does not identify a device"
	}
	identity, ok := s.data.Identity(deviceID)
	switch {
	case !ok:
		return deviceID, protocol.CodeDeviceNotEnrolled,
			"this agent has not enrolled on this server; enroll it with a one-time token before syncing"
	case identity.Revoked():
		return deviceID, protocol.CodeDeviceRevoked,
			"this device's identity was revoked by an operator; re-enrollment needs a new token and operator action"
	case identity.PendingApproval:
		return deviceID, protocol.CodeDevicePendingApproval,
			"this device's enrollment is waiting for operator approval before it may sync"
	}
	return deviceID, "", ""
}

// envelopeStatus is the HTTP status for a transport-authentication code. A
// missing or invalid credential is 401; a valid credential for an identity the
// server will not accept is 403.
func envelopeStatus(code string) int {
	switch code {
	case protocol.CodeClientCertificateRequired, protocol.CodeSignatureInvalid, protocol.CodeReplayDetected:
		return http.StatusUnauthorized
	}
	return http.StatusForbidden
}

// handleEnroll exchanges a single-use enrollment token for a device identity the
// server issues: it chooses the device id and signs the certificate, so an agent
// cannot assert an identity that belongs to another device (AGENT_SPEC.md §4.2).
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if s.enroll == nil {
		writeError(w, http.StatusNotImplemented, protocol.CodeNotImplemented,
			"enrollment is not configured on this server")
		return
	}

	var req v1.EnrollRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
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
	token, err := s.enroll.Tokens.Find(req.Token, now)
	if err != nil {
		// One answer for unknown, expired and spent tokens. The token is a
		// secret, and telling a caller which of the three it hit helps only the
		// caller.
		s.log.Warn("enrollment refused",
			"reason", err,
			"platform", req.Agent.Platform,
			"agent_version", req.Agent.Version,
			"request_id", w.Header().Get("X-Request-Id"),
		)
		writeError(w, http.StatusForbidden, protocol.CodeEnrollTokenInvalid,
			"the enrollment token is unknown, expired or already used; request a new token")
		return
	}

	deviceID, err := enroll.DeviceID()
	if err != nil {
		s.log.Error("generating device id", "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the device identity could not be generated; retry a new enrollment")
		return
	}
	issued, err := s.enroll.Authority.Issue(deviceID, req.CSR, now)
	if err != nil {
		s.log.Warn("rejecting certificate request", "error", err, "device_id", deviceID)
		writeError(w, http.StatusBadRequest, protocol.CodeCSRInvalid,
			"the certificate request could not be accepted; it must be a PEM PKCS#10 request signed by the agent's key")
		return
	}

	err = s.data.EnrollDevice(store.Enrollment{
		DeviceID:        deviceID,
		TokenHash:       enroll.Hash(req.Token),
		Agent:           req.Agent,
		Group:           token.Group,
		RequireApproval: token.RequireApproval,
		Identity: store.Identity{
			Fingerprint: issued.Fingerprint,
			Serial:      issued.Serial,
			PublicKey:   string(issued.PublicKeyPEM),
			IssuedAt:    now,
			ExpiresAt:   issued.ExpiresAt,
		},
	}, now)
	switch {
	case errors.Is(err, store.ErrTokenUsed):
		writeError(w, http.StatusForbidden, protocol.CodeEnrollTokenInvalid,
			"the enrollment token has already been used; request a new token")
		return
	case err != nil:
		s.log.Error("recording enrollment", "device_id", deviceID, "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the enrollment could not be recorded; retry")
		return
	}

	s.log.Info("device enrolled",
		"device_id", deviceID,
		"platform", req.Agent.Platform,
		"arch", req.Agent.Arch,
		"agent_version", req.Agent.Version,
		"group", token.Group,
		"pending_approval", token.RequireApproval,
		"certificate_fingerprint", issued.Fingerprint,
		"certificate_expires_at", issued.ExpiresAt,
	)
	writeJSON(w, http.StatusCreated, v1.EnrollResponse{
		Protocol:    protocol.Current,
		ServerTime:  now,
		DeviceID:    deviceID,
		Certificate: string(issued.CertificatePEM),
		CA:          string(s.enroll.Authority.CACertificatePEM()),
		ExpiresAt:   issued.ExpiresAt,
		Sync:        v1.SyncLimits{MaxBatchItems: v1.MaxItemsPerSync},
		// The policy key is pinned here, once, so a later server compromise
		// cannot hand the agent a policy signed by a key it invented.
		PolicyKey: s.policyKey,
	})
}

// handleApproveDevice admits a device whose enrollment token required operator
// approval (THREAT_MODEL.md TB6). It requires an admin account and is audited
// before the change.
func (s *Server) handleApproveDevice(w http.ResponseWriter, r *http.Request) {
	if s.enroll == nil {
		writeError(w, http.StatusNotImplemented, protocol.CodeNotImplemented,
			"enrollment is not configured on this server")
		return
	}
	operator, ok := s.requireAdmin(w, r, audit.ActionDeviceApprove, "")
	if !ok {
		return
	}
	var req v1.DeviceApproveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "device_id is required")
		return
	}
	if !s.deviceAdminScope(w, r, operator, audit.ActionDeviceApprove, deviceID, deviceID) {
		return
	}
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  audit.ActionDeviceApprove,
		Target:  deviceID,
		Outcome: audit.OutcomeAllowed,
		Detail:  "device enrollment approved",
	}) {
		return
	}
	now := time.Now().UTC()
	err := s.data.ApproveDevice(deviceID, now)
	switch {
	case errors.Is(err, store.ErrUnknownDevice):
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceApprove, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "unknown device",
		})
		writeError(w, http.StatusNotFound, protocol.CodeUnknownDevice, "no device has that id")
		return
	case errors.Is(err, store.ErrDeviceRevoked):
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceApprove, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "the device identity is revoked",
		})
		writeError(w, http.StatusConflict, protocol.CodeDeviceRevoked,
			"this device's identity is revoked and cannot be approved")
		return
	case err != nil:
		s.log.Error("approving device enrollment", "device_id", deviceID, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceApprove, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "the store refused the approval",
		})
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the approval could not be recorded; retry")
		return
	}
	s.log.Info("device enrollment approved",
		"device_id", deviceID,
		"request_id", w.Header().Get("X-Request-Id"))
	writeJSON(w, http.StatusOK, v1.DeviceApproveResponse{
		Protocol:   protocol.Current,
		DeviceID:   deviceID,
		ApprovedAt: now,
	})
}

// handleSetDeviceGroup puts a device in a group, which a rollout wave can target
// by name. It requires an admin account, never an agent certificate: the group is
// the server's record, so a device cannot move itself into a wave.
func (s *Server) handleSetDeviceGroup(w http.ResponseWriter, r *http.Request) {
	operator, ok := s.requireAdmin(w, r, audit.ActionDeviceGroup, "")
	if !ok {
		return
	}
	var req v1.DeviceGroupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "device_id is required")
		return
	}
	group := strings.TrimSpace(req.Group)
	if !s.deviceAdminScope(w, r, operator, audit.ActionDeviceGroup, deviceID, deviceID) {
		return
	}
	if operator.Scoped() && !operator.AllowsGroup(group) {
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceGroup, Target: deviceID,
			Outcome: audit.OutcomeRefused,
			Detail:  "the new group is outside the account's groups",
		})
		writeError(w, http.StatusForbidden, protocol.CodeForbidden,
			"this account may only place devices in its own device groups")
		return
	}

	detail := "group \"\""
	if group != "" {
		detail = "group " + group
	}
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  audit.ActionDeviceGroup,
		Target:  deviceID,
		Outcome: audit.OutcomeAllowed,
		Detail:  detail,
	}) {
		return
	}

	stored, err := s.data.SetDeviceGroup(deviceID, group)
	switch {
	case errors.Is(err, store.ErrUnknownDevice):
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceGroup, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "unknown device",
		})
		writeError(w, http.StatusNotFound, protocol.CodeUnknownDevice, "no device has that id")
		return
	case errors.Is(err, store.ErrInvalidGroup):
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceGroup, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: err.Error(),
		})
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	case err != nil:
		s.log.Error("setting the device group", "device_id", deviceID, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceGroup, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "the store refused the change",
		})
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the group could not be recorded; retry")
		return
	}

	s.log.Info("device group set",
		"device_id", deviceID, "group", stored,
		"request_id", w.Header().Get("X-Request-Id"))
	writeJSON(w, http.StatusOK, v1.DeviceGroupResponse{
		Protocol: protocol.Current,
		DeviceID: deviceID,
		Group:    stored,
	})
}

// handleRevoke ends a device's identity. It requires an operator account with the
// admin role, never an agent certificate: revocation is an administrative action
// on the device, not something a device does to itself.
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if s.enroll == nil {
		writeError(w, http.StatusNotImplemented, protocol.CodeNotImplemented,
			"enrollment is not configured on this server")
		return
	}
	operator, ok := s.requireAdmin(w, r, audit.ActionDeviceRevoke, "")
	if !ok {
		return
	}

	var req v1.RevokeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "device_id is required")
		return
	}
	if !s.deviceAdminScope(w, r, operator, audit.ActionDeviceRevoke, deviceID, deviceID) {
		return
	}

	// Recorded before the change: a revocation the trail cannot account for is
	// not performed.
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor:   operator.Username,
		Role:    string(operator.Role),
		Action:  audit.ActionDeviceRevoke,
		Target:  deviceID,
		Outcome: audit.OutcomeAllowed,
		Detail:  strings.TrimSpace(req.Reason),
	}) {
		return
	}

	revokedAt, err := s.data.Revoke(deviceID, strings.TrimSpace(req.Reason), time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrUnknownDevice):
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceRevoke, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "unknown device",
		})
		writeError(w, http.StatusNotFound, protocol.CodeUnknownDevice,
			"no enrolled device has that id")
		return
	case err != nil:
		s.log.Error("revoking device identity", "device_id", deviceID, "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionDeviceRevoke, Target: deviceID,
			Outcome: audit.OutcomeFailed, Detail: "the store refused the revocation",
		})
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the revocation could not be recorded; retry")
		return
	}

	s.log.Info("device identity revoked",
		"device_id", deviceID,
		"reason", req.Reason,
		"request_id", w.Header().Get("X-Request-Id"),
	)
	writeJSON(w, http.StatusOK, v1.RevokeResponse{
		Protocol:  protocol.Current,
		DeviceID:  deviceID,
		RevokedAt: revokedAt,
	})
}
