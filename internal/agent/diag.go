package agent

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

// Diagnostics is the local diagnostic snapshot required by AGENT_SPEC.md §10:
// local health, module status, queue depth and age, last sync detail, an
// optional connectivity test, TUF metadata state and installed versions.
//
// It never contains a private key, a credential, a certificate or an
// enrollment token. Every string is passed through redactText before it is
// returned or written to a support bundle.
type Diagnostics struct {
	SchemaVersion   int           `json:"schema_version"`
	GeneratedAt     time.Time     `json:"generated_at"`
	Agent           AgentDiag     `json:"agent"`
	LocalHealth     HealthDiag    `json:"local_health"`
	Modules         []ModuleDiag  `json:"modules"`
	Queue           QueueDiag     `json:"queue"`
	LastSync        *LastSyncDiag `json:"last_sync,omitempty"`
	Connectivity    *Connectivity `json:"connectivity,omitempty"`
	Identity        IdentityDiag  `json:"identity"`
	TUF             TUFDiag       `json:"tuf"`
	Installed       InstalledDiag `json:"installed_versions"`
	RedactionNotice string        `json:"redaction"`
}

// AgentDiag is the non-secret identity of the running build and its settings.
type AgentDiag struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	Protocol  int    `json:"protocol"`
	Platform  string `json:"platform"`
	Arch      string `json:"arch"`
	Channel   string `json:"channel"`
	ServerURL string `json:"server_url,omitempty"`
	StateDir  string `json:"state_dir,omitempty"`
}

// HealthDiag is the local health result. Status is ok, degraded or failed.
type HealthDiag struct {
	Status string   `json:"status"`
	Issues []string `json:"issues"`
}

// ModuleDiag is the status of one built-in module.
type ModuleDiag struct {
	Module string `json:"module"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// QueueDiag is the local queue view without mutating it. Reading diagnostics
// must not prune or rewrite the queue.
type QueueDiag struct {
	Depth            int        `json:"depth"`
	Bytes            int64      `json:"bytes"`
	Pressure         string     `json:"pressure"`
	Degraded         bool       `json:"degraded"`
	OldestAt         *time.Time `json:"oldest_at,omitempty"`
	OldestAgeSeconds int64      `json:"oldest_age_seconds,omitempty"`
	// Cumulative removal counts kept in queue.json since it was created.
	EvictedLogs      int   `json:"evicted_logs"`
	EvictedInventory int   `json:"evicted_inventory"`
	RetentionRemoved int   `json:"retention_removed"`
	SoftItems        int   `json:"soft_items"`
	HardItems        int   `json:"hard_items"`
	SoftBytes        int64 `json:"soft_bytes"`
	HardBytes        int64 `json:"hard_bytes"`
}

// LastSyncDiag is the last sync attempt, success or failure.
type LastSyncDiag struct {
	At         time.Time `json:"at"`
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	Code       string    `json:"code,omitempty"`
	Accepted   int       `json:"accepted"`
	Rejected   int       `json:"rejected"`
	QueueDepth int       `json:"queue_depth"`
	// ClockSkewSeconds is the last measured offset between the server's clock
	// and the local clock (positive: local clock behind). Zero means either no
	// difference was seen or no response carried server time yet.
	ClockSkewSeconds int64 `json:"clock_skew_seconds,omitempty"`
}

// lastSyncRecord is the persisted form of LastSyncDiag.
type lastSyncRecord = LastSyncDiag

// lastSyncFileName is the last sync record inside the state directory.
const lastSyncFileName = "last-sync.json"

// Connectivity is the result of an operator-requested connectivity test.
type Connectivity struct {
	CheckedAt  time.Time `json:"checked_at"`
	Target     string    `json:"target"`
	Reachable  bool      `json:"reachable"`
	HTTPStatus int       `json:"http_status,omitempty"`
	LatencyMS  int64     `json:"latency_ms"`
	Error      string    `json:"error,omitempty"`
	Code       string    `json:"code,omitempty"`
}

// IdentityDiag reports whether the agent is enrolled. The certificate and
// private key are never included.
type IdentityDiag struct {
	Enrolled             bool       `json:"enrolled"`
	DeviceID             string     `json:"device_id,omitempty"`
	CertificateExpiresAt *time.Time `json:"certificate_expires_at,omitempty"`
	Revoked              bool       `json:"revoked,omitempty"`
}

// TUFDiag is the persisted TUF metadata and update state.
type TUFDiag struct {
	Configured       bool   `json:"configured"`
	StatePresent     bool   `json:"state_present"`
	RootVersion      int64  `json:"root_version"`
	TimestampVersion int64  `json:"timestamp_version"`
	SnapshotVersion  int64  `json:"snapshot_version"`
	TargetsVersion   int64  `json:"targets_version"`
	StagedVersion    string `json:"staged_version,omitempty"`
	StagedSHA256     string `json:"staged_sha256,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FailedVersion    string `json:"failed_version,omitempty"`
	Error            string `json:"error,omitempty"`
}

// InstalledDiag lists the running build and the versions the updater recorded.
type InstalledDiag struct {
	Running               string `json:"running"`
	Executable            string `json:"executable,omitempty"`
	PreviousBinaryPresent bool   `json:"previous_binary_present"`
	PreviousBinaryBytes   int64  `json:"previous_binary_bytes,omitempty"`
	StagedVersion         string `json:"staged_version,omitempty"`
	InstalledRecord       string `json:"installed_record,omitempty"`
	FailedRecord          string `json:"failed_record,omitempty"`
}

// DiagOptions selects optional diagnostic work.
type DiagOptions struct {
	// Connectivity runs an operator-requested connectivity test against the
	// management server. It never runs automatically during a normal sync.
	Connectivity bool
	// Timeout bounds the connectivity test. Zero uses requestTimeout.
	Timeout time.Duration
	// Now overrides the clock for tests.
	Now func() time.Time
}

// BundleEntry describes one member of a support bundle. The manifest lists
// every member before the bundle is uploaded or handed to anyone.
type BundleEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	Redacted    bool   `json:"redacted"`
}

// BundleManifest is manifest.json inside every support bundle.
type BundleManifest struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   time.Time     `json:"generated_at"`
	AgentVersion  string        `json:"agent_version"`
	Entries       []BundleEntry `json:"entries"`
	UploadNotice  string        `json:"upload_notice"`
}

const (
	diagSchemaVersion   = 1
	bundleSchemaVersion = 1
	redactionNotice     = "Support data is redacted: private keys, certificates, credentials and tokens are never included. Bundles are never uploaded automatically; an operator must request an upload explicitly."
)

// Diagnose collects the local diagnostic snapshot. It reads state files and
// does not create, prune or rewrite the queue. The state directory is required.
func Diagnose(ctx context.Context, cfg Config, opts DiagOptions) (*Diagnostics, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("-state-dir is required for diagnostics")
	}
	if cfg.Channel == "" {
		cfg.Channel = "stable"
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	at := now().UTC()

	if info, err := os.Stat(cfg.StateDir); err != nil {
		return nil, fmt.Errorf("state directory is not readable: %w", err)
	} else if !info.IsDir() {
		return nil, fmt.Errorf("state directory %s is not a directory", cfg.StateDir)
	}

	d := &Diagnostics{
		SchemaVersion: diagSchemaVersion,
		GeneratedAt:   at,
		Agent: AgentDiag{
			Version:   buildinfo.Version,
			Commit:    buildinfo.Commit,
			BuildDate: buildinfo.BuildDate,
			Protocol:  v1.Version,
			Platform:  runtime.GOOS,
			Arch:      runtime.GOARCH,
			Channel:   cfg.Channel,
			ServerURL: redactText(strings.TrimRight(cfg.ServerURL, "/")),
			StateDir:  cfg.StateDir,
		},
		Modules:         make([]ModuleDiag, 0, 6),
		RedactionNotice: redactionNotice,
	}
	var fatal bool
	addIssue := func(msg string, isFatal bool) {
		d.LocalHealth.Issues = append(d.LocalHealth.Issues, redactText(msg))
		if isFatal {
			fatal = true
		}
	}

	// Identity: only presence, device id and certificate expiry are reported.
	cred, err := loadCredential(cfg.StateDir)
	if err != nil {
		addIssue("stored identity is unreadable: "+err.Error(), true)
		d.Identity.Enrolled = false
	} else if cred == nil {
		addIssue("the agent is not enrolled yet", false)
	} else {
		d.Identity.Enrolled = true
		d.Identity.DeviceID = cred.DeviceID
		d.Identity.Revoked = revokedMarkerPresent(cfg.StateDir)
		if d.Identity.Revoked {
			addIssue("the server revoked this device identity; a new token and operator action are required", false)
		}
		if !cred.ExpiresAt.IsZero() {
			expires := cred.ExpiresAt
			d.Identity.CertificateExpiresAt = &expires
			if !expires.After(at) {
				addIssue("the stored enrollment certificate is expired", false)
			}
		}
	}

	// Policy.
	policy, err := loadActivePolicy(cfg.StateDir)
	policyStatus, policyDetail := "not_configured", "no policy has been applied yet"
	if err != nil {
		addIssue("stored policy is invalid: "+err.Error(), true)
		policyStatus, policyDetail = "failed", redactText(err.Error())
	} else if policy != nil {
		policyStatus = "ok"
		policyDetail = fmt.Sprintf("revision %d, schema %d, applied %s", policy.Revision, policy.SchemaVersion, policy.AppliedAt.UTC().Format(time.RFC3339))
	}

	// Queue: read the document directly; diagnostics must not mutate it.
	q, err := readQueueDiagnostics(cfg.StateDir, cfg.QueuePolicy)
	if err != nil {
		addIssue("local queue is unreadable: "+err.Error(), true)
	} else {
		d.Queue = q
		switch q.Pressure {
		case string(v1.PressureOverHard):
			addIssue(fmt.Sprintf("local queue is over its hard limit (%d items, %d bytes)", q.Depth, q.Bytes), false)
		case string(v1.PressureSoft):
			addIssue(fmt.Sprintf("local queue is over its soft limit (%d items, %d bytes)", q.Depth, q.Bytes), false)
		}
	}

	// Last sync detail.
	last, err := readLastSync(cfg.StateDir)
	if err != nil {
		addIssue("last sync record is unreadable: "+err.Error(), false)
	} else if last != nil {
		d.LastSync = last
		if !last.OK {
			msg := "the last sync failed"
			if last.Error != "" {
				msg += ": " + last.Error
			}
			addIssue(msg, false)
		}
		skew := time.Duration(last.ClockSkewSeconds) * time.Second
		if skew <= -clockSkewThreshold || skew >= clockSkewThreshold {
			addIssue(fmt.Sprintf("the local clock differs from the server's by %s", skew), false)
		}
		interval := cfg.Interval
		if interval <= 0 {
			interval = DefaultInterval
		}
		if at.Sub(last.At) > 3*interval {
			addIssue(fmt.Sprintf("the last sync attempt is older than %s", (3*interval).String()), false)
		}
	}

	// TUF metadata state and installed versions.
	d.TUF, d.Installed = readUpdateDiagnostics(cfg, cred)
	if d.TUF.Error != "" {
		addIssue("TUF update state is unreadable: "+d.TUF.Error, true)
	} else if cfg.UpdateURL != "" && !d.TUF.StatePresent {
		addIssue("the updater is configured but no verified TUF metadata has been stored yet", false)
	}

	// Module statuses (AGENT_SPEC.md §1, §10).
	coreStatus, coreDetail := "ok", "identity and local state are readable"
	if fatal {
		coreStatus, coreDetail = "failed", "one or more local state files are unreadable"
	} else if len(d.LocalHealth.Issues) > 0 {
		coreStatus, coreDetail = "degraded", "some local checks need attention"
	}
	inventoryStatus, inventoryDetail := "ok", "inventory collection is enabled"
	if !cfg.Collect {
		inventoryStatus, inventoryDetail = "disabled", "collection is disabled by configuration"
	}
	patchStatus, patchDetail := "ok", "patch assessment is enabled"
	if !cfg.Collect {
		patchStatus, patchDetail = "disabled", "collection is disabled by configuration"
	}
	configStatus, configDetail := "ok", "configuration auditing is enabled"
	if !cfg.Collect {
		configStatus, configDetail = "disabled", "collection is disabled by configuration"
	}
	updateStatus, updateDetail := "disabled", "no update repository is configured"
	if cfg.UpdateURL != "" {
		updateStatus, updateDetail = "ok", "TUF update repository is configured"
		if d.TUF.Error != "" {
			updateStatus, updateDetail = "failed", "TUF state is unreadable"
		} else if !d.TUF.StatePresent {
			updateStatus, updateDetail = "degraded", "no verified TUF metadata yet"
		}
	}
	d.Modules = append(d.Modules,
		ModuleDiag{Module: "core", Status: coreStatus, Detail: coreDetail},
		ModuleDiag{Module: "inventory", Status: inventoryStatus, Detail: inventoryDetail},
		ModuleDiag{Module: "patch", Status: patchStatus, Detail: patchDetail},
		ModuleDiag{Module: "config", Status: configStatus, Detail: configDetail},
		ModuleDiag{Module: "policy", Status: policyStatus, Detail: policyDetail},
		ModuleDiag{Module: "update", Status: updateStatus, Detail: updateDetail},
		ModuleDiag{Module: "diag", Status: "ok", Detail: "local diagnostics and support bundle are available"},
	)

	if opts.Connectivity {
		c := testConnectivity(ctx, cfg, opts)
		d.Connectivity = &c
		if !c.Reachable {
			addIssue("connectivity test failed: "+c.Error, false)
		}
	}

	switch {
	case fatal:
		d.LocalHealth.Status = "failed"
	case len(d.LocalHealth.Issues) > 0:
		d.LocalHealth.Status = "degraded"
	default:
		d.LocalHealth.Status = "ok"
	}
	if d.LocalHealth.Issues == nil {
		d.LocalHealth.Issues = []string{}
	}
	return d, nil
}

// readQueueDiagnostics reads queue.json without calling openQueue, so a
// diagnostic command cannot prune or rewrite queued items.
func readQueueDiagnostics(stateDir string, policy QueuePolicy) (QueueDiag, error) {
	pol := policy.withDefaults()
	out := QueueDiag{
		Pressure:  string(v1.PressureNormal),
		SoftItems: pol.SoftItems,
		HardItems: pol.HardItems,
		SoftBytes: pol.SoftBytes,
		HardBytes: pol.HardBytes,
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, queueFileName))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("reading %s: %w", queueFileName, err)
	}
	var doc queueDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, fmt.Errorf("decoding %s: %w", queueFileName, err)
	}
	if doc.SchemaVersion != queueSchemaVersion {
		return out, fmt.Errorf("%s has schema version %d, this agent supports %d", queueFileName, doc.SchemaVersion, queueSchemaVersion)
	}
	out.Depth = len(doc.Items)
	out.EvictedLogs = doc.EvictedLogs
	out.EvictedInventory = doc.EvictedInventory
	out.RetentionRemoved = doc.RetentionRemoved
	oldest := false
	hasLogOrInventory := false
	for _, it := range doc.Items {
		out.Bytes += int64(len(it.Payload) + itemOverhead)
		if !oldest || it.ProducedAt.Before(*out.OldestAt) {
			t := it.ProducedAt
			out.OldestAt = &t
			oldest = true
		}
		if it.Stream == streamLog || it.Stream == streamInventory {
			hasLogOrInventory = true
		}
	}
	if out.OldestAt != nil {
		out.OldestAgeSeconds = int64(time.Since(*out.OldestAt).Seconds())
		if out.OldestAgeSeconds < 0 {
			out.OldestAgeSeconds = 0
		}
	}
	switch {
	case out.Depth > pol.HardItems || out.Bytes > pol.HardBytes:
		out.Pressure = string(v1.PressureOverHard)
		out.Degraded = !hasLogOrInventory
	case out.Depth > pol.SoftItems || out.Bytes > pol.SoftBytes:
		out.Pressure = string(v1.PressureSoft)
	}
	return out, nil
}

// readLastSync reads the last sync record, returning nil when no sync has run.
func readLastSync(stateDir string) (*LastSyncDiag, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, lastSyncFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec LastSyncDiag
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	rec.Error = redactText(rec.Error)
	return &rec, nil
}

// recordLastSync persists the last sync attempt atomically at 0600. It is
// best-effort: a diagnostic record must never fail a sync.
func recordLastSync(stateDir string, rec LastSyncDiag) {
	if stateDir == "" {
		return
	}
	rec.Error = redactText(rec.Error)
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_ = writePrivateFile(filepath.Join(stateDir, lastSyncFileName), raw)
}

// syncErrorCode maps a sync failure to a stable error code for diagnostics.
func syncErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var uerr *update.Error
	if errors.As(err, &uerr) {
		return update.CodeOf(err)
	}
	var ierr *IdentityError
	if errors.As(err, &ierr) {
		return ierr.Code
	}
	var inc *IncompatibleError
	if errors.As(err, &inc) {
		return protocol.CodeIncompatibleAgent
	}
	return ""
}

// readUpdateDiagnostics reads the persisted update state and the files the
// updater records. It never parses or returns private material.
func readUpdateDiagnostics(cfg Config, cred *credential) (TUFDiag, InstalledDiag) {
	tuf := TUFDiag{Configured: cfg.UpdateURL != ""}
	inst := InstalledDiag{
		Running:       buildinfo.String(),
		StagedVersion: "",
	}
	if exe, err := os.Executable(); err == nil {
		inst.Executable = exe
		if info, statErr := os.Stat(exe + ".previous"); statErr == nil {
			inst.PreviousBinaryPresent = true
			inst.PreviousBinaryBytes = info.Size()
		}
	}
	updateDir := filepath.Join(cfg.StateDir, "update")
	raw, err := os.ReadFile(filepath.Join(updateDir, "state.json"))
	switch {
	case err == nil:
		var st update.State
		if jerr := json.Unmarshal(raw, &st); jerr != nil {
			tuf.Error = redactText("decoding update/state.json: " + jerr.Error())
		} else {
			tuf.StatePresent = true
			tuf.TimestampVersion = st.TimestampVersion
			tuf.SnapshotVersion = st.SnapshotVersion
			tuf.TargetsVersion = st.TargetsVersion
			if st.Staged != nil {
				tuf.StagedVersion = st.Staged.Version
				tuf.StagedSHA256 = st.Staged.SHA256
				inst.StagedVersion = st.Staged.Version
			}
			tuf.InstalledVersion = st.InstalledVersion
			tuf.FailedVersion = st.FailedVersion
			inst.InstalledRecord = st.InstalledVersion
			inst.FailedRecord = st.FailedVersion
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		tuf.Error = redactText(err.Error())
	}
	if rootRaw, rerr := os.ReadFile(filepath.Join(updateDir, "root.json")); rerr == nil {
		var env struct {
			Signed struct {
				Version int64 `json:"version"`
			} `json:"signed"`
		}
		if jerr := json.Unmarshal(rootRaw, &env); jerr == nil {
			tuf.RootVersion = env.Signed.Version
		}
	}
	return tuf, inst
}

// testConnectivity checks the management server's /healthz endpoint with the
// same TLS trust and client certificate the agent uses. It is only run when an
// operator asks for it.
func testConnectivity(ctx context.Context, cfg Config, opts DiagOptions) Connectivity {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	out := Connectivity{CheckedAt: now().UTC()}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = requestTimeout
	}
	raw := strings.TrimRight(cfg.ServerURL, "/")
	if raw == "" {
		out.Error = "no management server URL is configured"
		out.Code = protocol.CodeServerUnreachable
		return out
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		out.Error = "the management server URL is invalid"
		out.Code = protocol.CodeServerUnreachable
		return out
	}
	out.Target = u.JoinPath("/healthz").String()
	roots, err := loadRootCAs(cfg.RootCAFile)
	if err != nil {
		out.Error = redactText(err.Error())
		out.Code = protocol.CodeTLSFailure
		return out
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureDevTLS, //nolint:gosec // gated to development builds in cmd/cscanner-agent
		RootCAs:            roots,
	}
	if cred, cerr := loadCredential(cfg.StateDir); cerr == nil && cred != nil {
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			pair, perr := cred.tlsCertificate()
			if perr != nil {
				return nil, perr
			}
			return &pair, nil
		}
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     tlsConfig,
			Proxy:               http.ProxyFromEnvironment,
			TLSHandshakeTimeout: min(timeout, 10*time.Second),
		},
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, out.Target, nil)
	if err != nil {
		out.Error = redactText(err.Error())
		out.Code = protocol.CodeServerUnreachable
		return out
	}
	req.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)
	start := time.Now()
	resp, err := client.Do(req)
	out.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		out.Error = redactText(err.Error())
		var certErr x509.UnknownAuthorityError
		var hostErr x509.HostnameError
		var recordErr tls.RecordHeaderError
		switch {
		case errors.As(err, &certErr), errors.As(err, &hostErr), errors.As(err, &recordErr):
			out.Code = protocol.CodeTLSFailure
		default:
			out.Code = protocol.CodeServerUnreachable
		}
		return out
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	out.HTTPStatus = resp.StatusCode
	out.Reachable = resp.StatusCode >= 200 && resp.StatusCode <= 299
	if !out.Reachable {
		out.Error = fmt.Sprintf("server answered HTTP %d", resp.StatusCode)
		out.Code = protocol.CodeServerUnreachable
	}
	return out
}

// configSummary is the redacted configuration written to a support bundle. It
// contains no enrollment token and no credential material.
type configSummary struct {
	ServerURL      string `json:"server_url,omitempty"`
	Channel        string `json:"channel"`
	StateDir       string `json:"state_dir"`
	Collect        bool   `json:"collect"`
	PatchScope     string `json:"patch_scope"`
	UpdateURL      string `json:"update_url,omitempty"`
	UpdateInstall  bool   `json:"update_install"`
	Service        string `json:"service,omitempty"`
	InsecureDevTLS bool   `json:"insecure_dev_tls"`
}

// BuildSupportBundle returns a redacted support bundle ZIP and its manifest
// without leaving a file behind. It uses the same manifest-first archive and
// redaction path as WriteSupportBundle.
func BuildSupportBundle(ctx context.Context, cfg Config, opts DiagOptions) (*BundleManifest, []byte, error) {
	if cfg.StateDir == "" {
		return nil, nil, errors.New("-state-dir is required for a support bundle")
	}
	tmp, err := os.CreateTemp(cfg.StateDir, ".bundle-build-*.zip")
	if err != nil {
		return nil, nil, fmt.Errorf("creating a temporary support bundle: %w", err)
	}
	path := tmp.Name()
	if cerr := tmp.Close(); cerr != nil {
		_ = os.Remove(path)
		return nil, nil, fmt.Errorf("creating a temporary support bundle: %w", cerr)
	}
	defer os.Remove(path)
	manifest, err := WriteSupportBundle(ctx, cfg, path, opts)
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the support bundle: %w", err)
	}
	return manifest, raw, nil
}

// WriteSupportBundle writes a redacted support bundle ZIP to dest. The first
// member is manifest.json, which lists every other member with its size and
// SHA-256 before any upload. The bundle is never uploaded by this function;
// uploads happen only when an operator explicitly requests one.
//
// The bundle contains diagnostics.json, config.json and, when present, the
// redacted update audit log. No private key, credential, certificate or token
// is copied into it.
func WriteSupportBundle(ctx context.Context, cfg Config, dest string, opts DiagOptions) (*BundleManifest, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("-state-dir is required for a support bundle")
	}
	if dest == "" {
		return nil, errors.New("a support bundle destination path is required")
	}
	diag, err := Diagnose(ctx, cfg, opts)
	if err != nil {
		return nil, err
	}
	diagJSON, err := json.MarshalIndent(diag, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding diagnostics: %w", err)
	}
	diagJSON = []byte(redactText(string(diagJSON)))

	summary := configSummary{
		ServerURL:      redactText(strings.TrimRight(cfg.ServerURL, "/")),
		Channel:        diag.Agent.Channel,
		StateDir:       cfg.StateDir,
		Collect:        cfg.Collect,
		PatchScope:     string(cfg.PatchScope),
		UpdateURL:      redactText(cfg.UpdateURL),
		UpdateInstall:  cfg.UpdateInstall,
		Service:        cfg.Service,
		InsecureDevTLS: cfg.InsecureDevTLS,
	}
	if summary.PatchScope == "" {
		summary.PatchScope = string(PatchScopeSecurity)
	}
	configJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding configuration summary: %w", err)
	}

	type member struct {
		name        string
		description string
		data        []byte
	}
	members := []member{
		{name: "diagnostics.json", description: "Local health, module status, queue, last sync, TUF state and installed versions", data: diagJSON},
		{name: "config.json", description: "Redacted configuration summary (no token or credential)", data: []byte(redactText(string(configJSON)))},
	}
	auditPath := filepath.Join(cfg.StateDir, "update", "audit.log")
	if raw, aerr := os.ReadFile(auditPath); aerr == nil {
		members = append(members, member{
			name:        "update-audit.log",
			description: "Redacted local update audit log",
			data:        []byte(redactText(string(raw))),
		})
	}

	manifest := &BundleManifest{
		SchemaVersion: bundleSchemaVersion,
		GeneratedAt:   diag.GeneratedAt,
		AgentVersion:  buildinfo.Version,
		UploadNotice:  redactionNotice,
	}
	for _, m := range members {
		sum := sha256.Sum256(m.data)
		manifest.Entries = append(manifest.Entries, BundleEntry{
			Name:        m.name,
			Description: m.description,
			Bytes:       int64(len(m.data)),
			SHA256:      hex.EncodeToString(sum[:]),
			Redacted:    true,
		})
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding bundle manifest: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return nil, fmt.Errorf("creating the bundle directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".support-bundle-*")
	if err != nil {
		return nil, fmt.Errorf("creating the support bundle: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("securing the support bundle: %w", err)
	}
	zw := zip.NewWriter(tmp)
	writeEntry := func(name string, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: diag.GeneratedAt}
		h.SetMode(0o600)
		w, werr := zw.CreateHeader(h)
		if werr != nil {
			return werr
		}
		_, werr = w.Write(data)
		return werr
	}
	// The manifest is the first member, so its contents are listed before any
	// other member is read.
	if err := writeEntry("manifest.json", manifestJSON); err != nil {
		zw.Close()
		tmp.Close()
		return nil, fmt.Errorf("writing the bundle manifest: %w", err)
	}
	for _, m := range members {
		if err := writeEntry(m.name, m.data); err != nil {
			zw.Close()
			tmp.Close()
			return nil, fmt.Errorf("writing %s to the support bundle: %w", m.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("closing the support bundle: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("syncing the support bundle: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("closing the support bundle file: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return nil, fmt.Errorf("replacing the support bundle file: %w", err)
	}
	return manifest, nil
}

// Redaction patterns. They are deliberately broad: a support bundle must
// never carry a private key or a credential, even if an error message or an
// audit line contains one.
var (
	pemBlockRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	bearerRE   = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	jsonSecRE  = regexp.MustCompile(`(?i)"(token|enrollment_token|password|passwd|secret|private_key|certificate|ca|policy_key|authorization)"\s*:\s*"[^"]*"`)
	kvSecRE    = regexp.MustCompile(`(?i)\b(token|enrollment_token|password|passwd|secret|private_key|policy_key|api_key|authorization)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}]+)`)
)

// redactText removes private keys, bearer tokens and credential fields from a
// string before it enters diagnostics or a support bundle.
func redactText(s string) string {
	if s == "" {
		return s
	}
	s = pemBlockRE.ReplaceAllString(s, "[REDACTED PEM MATERIAL]")
	s = jsonSecRE.ReplaceAllString(s, `"$1":"[REDACTED]"`)
	s = bearerRE.ReplaceAllString(s, "Bearer [REDACTED]")
	s = kvSecRE.ReplaceAllString(s, `$1$2[REDACTED]`)
	return s
}

// writePrivateFile atomically writes raw at 0600, creating parent directories
// at 0700. It is used for the small local diagnostic state file.
func writePrivateFile(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
