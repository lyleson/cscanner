package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// certificateFingerprint is the SHA-256 of the DER certificate, in the form
// stored at enrollment.
func certificateFingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// handleIdentityRenew accepts POST /api/v1/identity/renew: an enrolled agent
// replaces its certificate before the current one expires (AGENT_SPEC.md §4.3).
//
// The request is authenticated exactly like a sync: mutual TLS with the issued
// certificate and a signed envelope over the exact body. The presented
// certificate must be the current certificate on record, and a revoked identity
// is never renewed. The device id and enrollment epoch stay the same; only the
// certificate material changes, so the previous key stops signing requests as
// soon as the replacement is recorded.
func (s *Server) handleIdentityRenew(w http.ResponseWriter, r *http.Request) {
	if s.enroll == nil {
		writeError(w, http.StatusNotImplemented, protocol.CodeNotImplemented,
			"enrollment is not configured on this server")
		return
	}

	var req v1.IdentityRenewRequest
	body, err := decodeJSONBody(w, r, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	if code, message := s.authenticate(r, req.Agent.UUID, body); code != "" {
		s.log.Warn("identity renewal refused", "agent_uuid", req.Agent.UUID, "code", code)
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

	identity, ok := s.data.Identity(req.Agent.UUID)
	if !ok {
		writeError(w, http.StatusForbidden, protocol.CodeDeviceNotEnrolled,
			"this agent has not enrolled on this server; enroll it with a one-time token before renewing")
		return
	}
	if identity.Revoked() {
		writeError(w, http.StatusForbidden, protocol.CodeDeviceRevoked,
			"this device's identity was revoked by an operator; a renewal cannot undo it")
		return
	}
	if identity.PendingApproval {
		writeError(w, http.StatusForbidden, protocol.CodeDevicePendingApproval,
			"this device's enrollment is waiting for operator approval before it may renew")
		return
	}
	// Only the certificate currently on record may renew. An older certificate
	// from the same device is not a second, independent way in.
	cert := r.TLS.PeerCertificates[0]
	if identity.Fingerprint != "" && identity.Fingerprint != certificateFingerprint(cert.Raw) {
		writeError(w, http.StatusForbidden, protocol.CodeDeviceMismatch,
			"the presented certificate is not the current identity for this device")
		return
	}

	now := time.Now().UTC()
	issued, err := s.enroll.Authority.Issue(req.Agent.UUID, req.CSR, now)
	if err != nil {
		s.log.Warn("rejecting renewal certificate request", "device_id", req.Agent.UUID, "error", err)
		writeError(w, http.StatusBadRequest, protocol.CodeCSRInvalid,
			"the certificate request could not be accepted; it must be a PEM PKCS#10 request signed by the agent's key")
		return
	}

	err = s.data.RenewIdentity(req.Agent.UUID, store.Identity{
		Fingerprint: issued.Fingerprint,
		Serial:      issued.Serial,
		PublicKey:   string(issued.PublicKeyPEM),
		IssuedAt:    now,
		ExpiresAt:   issued.ExpiresAt,
	}, now)
	switch {
	case errors.Is(err, store.ErrDeviceRevoked):
		writeError(w, http.StatusForbidden, protocol.CodeDeviceRevoked,
			"this device's identity was revoked by an operator; a renewal cannot undo it")
		return
	case errors.Is(err, store.ErrUnknownDevice):
		writeError(w, http.StatusForbidden, protocol.CodeDeviceNotEnrolled,
			"this agent has not enrolled on this server; enroll it with a one-time token before renewing")
		return
	case err != nil:
		s.log.Error("recording identity renewal", "device_id", req.Agent.UUID, "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the renewed identity could not be recorded; retry")
		return
	}

	s.log.Info("device identity renewed",
		"device_id", req.Agent.UUID,
		"certificate_fingerprint", issued.Fingerprint,
		"certificate_expires_at", issued.ExpiresAt,
		"request_id", w.Header().Get("X-Request-Id"),
	)
	writeJSON(w, http.StatusOK, v1.IdentityRenewResponse{
		Protocol:    protocol.Current,
		ServerTime:  now,
		DeviceID:    req.Agent.UUID,
		Certificate: string(issued.CertificatePEM),
		CA:          strings.TrimSpace(string(s.enroll.Authority.CACertificatePEM())),
		ExpiresAt:   issued.ExpiresAt,
		Sync:        v1.SyncLimits{MaxBatchItems: v1.MaxItemsPerSync},
	})
}
