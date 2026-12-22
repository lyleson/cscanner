package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// DefaultRenewBefore is how long before certificate expiry the agent renews.
// Renewal happens over the existing enrolled identity, so it must be early
// enough that a server outage does not let a valid certificate expire.
const DefaultRenewBefore = 30 * 24 * time.Hour

// renewIdentity replaces the stored certificate before it expires
// (AGENT_SPEC.md §4.3). It runs over the current enrolled identity: mutual TLS
// with the current certificate and a signed envelope with the current key over
// the exact body. The server keeps the device id and issues a new certificate
// for a fresh CSR key; the new credential replaces the old one atomically.
//
// A revoked identity is never renewed. If the server answers device_revoked the
// agent records the revoked state in its state directory and stops trying.
func (a *Agent) renewIdentity(ctx context.Context) error {
	if a.revoked {
		return &IdentityError{
			Code:    protocol.CodeDeviceRevoked,
			Message: "this device's identity was revoked; a new token and operator action are required",
		}
	}
	cred := a.credential
	if cred == nil || cred.DeviceID == "" {
		return nil
	}
	// An old credential without a recorded expiry is left alone: renewing on
	// every sync would churn certificates for no gain.
	if cred.ExpiresAt.IsZero() {
		return nil
	}
	if time.Until(cred.ExpiresAt) > a.renewBefore {
		return nil
	}
	if a.cfg.StateDir == "" {
		return errors.New("identity renewal requires -state-dir: the renewed identity must be persisted")
	}

	keyPEM, csrPEM, err := newKeyAndCSR()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(v1.IdentityRenewRequest{
		Protocol: v1.Version,
		Agent:    a.agentInfo(),
		CSR:      string(csrPEM),
	})
	if err != nil {
		return fmt.Errorf("encoding identity renewal request: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	endpoint := a.endpoint.JoinPath(v1.PathIdentityRenew).String()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building identity renewal request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)
	// Sign with the credential being replaced: the server verifies the request
	// against the key it recorded at enrollment or at the previous renewal.
	if err := signRequestWith(cred, httpReq, payload); err != nil {
		return fmt.Errorf("signing identity renewal request: %w", err)
	}

	a.log.Info("renewing the enrolled identity certificate", "certificate_expires_at", cred.ExpiresAt)
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("identity renewal failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading identity renewal response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		var e v1.ErrorResponse
		if jsonErr := json.Unmarshal(body, &e); jsonErr == nil {
			if e.Error == protocol.CodeDeviceRevoked {
				a.noteRevoked(e.Error, e.Message)
			}
			switch e.Error {
			case protocol.CodeDeviceRevoked, protocol.CodeDeviceNotEnrolled,
				protocol.CodeClientCertificateRequired, protocol.CodeDeviceMismatch,
				protocol.CodeSignatureInvalid:
				return &IdentityError{Code: e.Error, Message: e.Message}
			}
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e v1.ErrorResponse
		if jsonErr := json.Unmarshal(body, &e); jsonErr == nil && e.Error != "" {
			return fmt.Errorf("server returned %d %s: %s", resp.StatusCode, e.Error, e.Message)
		}
		return fmt.Errorf("server returned %d", resp.StatusCode)
	}

	var out v1.IdentityRenewResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("decoding identity renewal response: %w", err)
	}
	if out.Protocol != v1.Version {
		return fmt.Errorf("server responded with protocol %d, expected %d", out.Protocol, v1.Version)
	}
	if out.DeviceID != cred.DeviceID {
		return fmt.Errorf("identity renewal returned device id %q, expected %q", out.DeviceID, cred.DeviceID)
	}
	if strings.TrimSpace(out.Certificate) == "" || out.ExpiresAt.IsZero() {
		return errors.New("identity renewal response is missing the certificate or its expiry")
	}
	ca := out.CA
	if ca == "" {
		ca = cred.CAPEM
	}
	renewed := &credential{
		DeviceID:       cred.DeviceID,
		CertificatePEM: out.Certificate,
		PrivateKeyPEM:  string(keyPEM),
		CAPEM:          ca,
		PolicyKeyPEM:   cred.PolicyKeyPEM,
		ExpiresAt:      out.ExpiresAt,
	}
	if err := saveCredential(a.cfg.StateDir, renewed); err != nil {
		return err
	}
	a.credential = renewed
	// Idle connections still hold the old certificate. Drop them so the next
	// request starts a handshake that presents the renewed one.
	a.client.CloseIdleConnections()
	a.log.Info("enrolled identity certificate renewed",
		"agent_uuid", renewed.DeviceID,
		"certificate_expires_at", renewed.ExpiresAt,
	)
	a.auditLocal("identity_renewed", map[string]any{
		"device_id": renewed.DeviceID, "certificate_expires_at": renewed.ExpiresAt,
	})
	return nil
}
