package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// IdentityError reports that the server refused this device's identity, either
// because it was revoked or because the server has no record of it. Both are
// operator problems: the agent keeps its state and backs off rather than
// inventing a new identity (AGENT_SPEC.md §4.2).
type IdentityError struct {
	Code    string
	Message string
}

func (e *IdentityError) Error() string {
	return fmt.Sprintf("server refused this device's identity (%s): %s", e.Code, e.Message)
}

// agentInfo is the identity block sent on enrollment and on every sync.
func (a *Agent) agentInfo() v1.AgentInfo {
	return v1.AgentInfo{
		UUID:           a.uuid,
		Version:        buildinfo.Version,
		Platform:       runtime.GOOS,
		Arch:           runtime.GOARCH,
		PolicyRevision: a.policyRevision,
		Channel:        a.cfg.Channel,
	}
}

// ensureEnrolled obtains a server-issued identity when the agent has none and an
// enrollment token was configured. The token is used once and never persisted:
// after enrollment the credential is the identity.
func (a *Agent) ensureEnrolled(ctx context.Context) error {
	if a.credential != nil || a.cfg.EnrollmentToken == "" {
		return nil
	}
	if a.revoked {
		return &IdentityError{
			Code:    protocol.CodeDeviceRevoked,
			Message: "this device's identity was revoked; a new token and operator action are required",
		}
	}
	if a.cfg.StateDir == "" {
		return errors.New("enrollment requires -state-dir: the issued identity must be persisted")
	}

	keyPEM, csrPEM, err := newKeyAndCSR()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(v1.EnrollRequest{
		Protocol: v1.Version,
		Token:    a.cfg.EnrollmentToken,
		Agent:    a.agentInfo(),
		CSR:      string(csrPEM),
	})
	if err != nil {
		return fmt.Errorf("encoding enrollment request: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	endpoint := a.endpoint.JoinPath(v1.PathEnroll).String()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building enrollment request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)

	a.log.Info("enrolling with the management server", "server", a.endpoint.String())
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("enrollment failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading enrollment response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e v1.ErrorResponse
		_ = json.Unmarshal(body, &e)
		message := strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, e.Message))
		a.auditLocal("enrollment_failed", map[string]any{"code": e.Error, "message": message})
		return &IdentityError{
			Code:    e.Error,
			Message: message,
		}
	}

	var out v1.EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("decoding enrollment response: %w", err)
	}
	if out.Protocol != v1.Version {
		return fmt.Errorf("server responded with protocol %d, expected %d", out.Protocol, v1.Version)
	}
	if out.DeviceID == "" || out.Certificate == "" || out.CA == "" {
		return errors.New("enrollment response is missing the device id or certificate material")
	}

	issued := &credential{
		DeviceID:       out.DeviceID,
		CertificatePEM: out.Certificate,
		PrivateKeyPEM:  string(keyPEM),
		CAPEM:          out.CA,
		PolicyKeyPEM:   out.PolicyKey,
		ExpiresAt:      out.ExpiresAt,
	}
	if err := saveCredential(a.cfg.StateDir, issued); err != nil {
		return err
	}
	a.credential = issued
	a.uuid = issued.DeviceID
	// The enrollment request was made without a client certificate, so any
	// connection still open would be reused by the next request and be refused
	// for having presented no identity. Drop them so the sync starts a new
	// handshake that presents the certificate.
	a.client.CloseIdleConnections()
	a.log.Info("enrolled with a server-issued identity",
		"agent_uuid", issued.DeviceID,
		"certificate_expires_at", issued.ExpiresAt,
		"policy_key_pinned", issued.PolicyKeyPEM != "",
	)
	a.auditLocal("enrolled", map[string]any{
		"device_id": issued.DeviceID, "certificate_expires_at": issued.ExpiresAt,
		"policy_key_pinned": issued.PolicyKeyPEM != "",
	})
	if issued.PolicyKeyPEM == "" {
		a.log.Warn("the server did not return a policy signing key; policy revisions cannot be verified and will be refused")
	}
	return nil
}

// newKeyAndCSR generates the key pair the agent keeps and the certificate
// request it sends. The server signs the public half, so holding the private key
// is the proof of possession enrollment relies on.
func newKeyAndCSR() (keyPEM, csrPEM []byte, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating agent identity key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{Organization: []string{"CScanner"}},
	}, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("creating certificate request: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("encoding agent identity key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}
