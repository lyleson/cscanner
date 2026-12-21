package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// uploadTimeout bounds one support bundle upload, including TLS and a bundle
// near the server's 16 MiB limit.
const uploadTimeout = 2 * time.Minute

// UploadSupportBundle builds a redacted support bundle and uploads it to
// POST /api/v1/diag/bundle with the agent's enrolled identity and signed
// envelope. It is called only from the explicit local IPC "upload_bundle"
// operation, which an administrator requests; nothing in the sync loop calls
// it, so no bundle is uploaded automatically (AGENT_SPEC.md §10).
func UploadSupportBundle(ctx context.Context, cfg Config, opts DiagOptions) (*BundleManifest, *v1.DiagBundleResponse, error) {
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, nil, errors.New("no management server URL is configured for the support bundle upload")
	}
	if cfg.Channel == "" {
		cfg.Channel = "stable"
	}
	rawURL := strings.TrimRight(cfg.ServerURL, "/")
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid management server URL: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.InsecureDevTLS {
			return nil, nil, errors.New("server URL must use https (use --insecure-dev-tls only for local development builds)")
		}
	default:
		return nil, nil, fmt.Errorf("unsupported server URL scheme %q", u.Scheme)
	}

	cred, err := loadCredential(cfg.StateDir)
	if err != nil {
		return nil, nil, fmt.Errorf("loading agent credential: %w", err)
	}
	deviceID := ""
	if cred != nil {
		deviceID = cred.DeviceID
	}
	if deviceID == "" {
		// Development mode without enrollment: the server authenticates by
		// network position, so the local id is enough to attribute the upload.
		deviceID, err = loadOrCreateID(cfg.StateDir)
		if err != nil {
			return nil, nil, fmt.Errorf("loading agent identity: %w", err)
		}
	}

	manifest, bundle, err := BuildSupportBundle(ctx, cfg, opts)
	if err != nil {
		return nil, nil, err
	}

	reqBody, err := json.Marshal(v1.DiagBundleRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID:     deviceID,
			Version:  buildinfo.Version,
			Platform: runtime.GOOS,
			Arch:     runtime.GOARCH,
			Channel:  cfg.Channel,
		},
		BundleBase64: base64.StdEncoding.EncodeToString(bundle),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("encoding the support bundle upload: %w", err)
	}

	roots, err := loadRootCAs(cfg.RootCAFile)
	if err != nil {
		return nil, nil, err
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureDevTLS, //nolint:gosec // gated to development builds in cmd/cscanner-agent
		RootCAs:            roots,
	}
	if cred != nil {
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			pair, cerr := cred.tlsCertificate()
			if cerr != nil {
				return nil, cerr
			}
			return &pair, nil
		}
	}
	client := &http.Client{
		Timeout: uploadTimeout,
		Transport: &http.Transport{
			TLSClientConfig:       tlsConfig,
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: time.Minute,
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	endpoint := rawURL + v1.PathDiagBundle
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, nil, fmt.Errorf("building the support bundle upload: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)
	if cred != nil {
		if err := signRequestWith(cred, httpReq, reqBody); err != nil {
			return nil, nil, fmt.Errorf("signing the support bundle upload: %w", err)
		}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", protocol.CodeServerUnreachable, err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("reading the support bundle upload response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e v1.ErrorResponse
		if jsonErr := json.Unmarshal(payload, &e); jsonErr == nil && e.Error != "" {
			return nil, nil, fmt.Errorf("support bundle upload refused (%d %s): %s", resp.StatusCode, e.Error, e.Message)
		}
		return nil, nil, fmt.Errorf("support bundle upload refused: server returned %d", resp.StatusCode)
	}
	var out v1.DiagBundleResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, nil, fmt.Errorf("decoding the support bundle upload response: %w", err)
	}
	if out.Protocol != v1.Version {
		return nil, nil, fmt.Errorf("server responded with protocol %d, expected %d", out.Protocol, v1.Version)
	}
	if !out.Stored {
		return nil, nil, errors.New("the server did not confirm that the support bundle was stored")
	}
	return manifest, &out, nil
}
