// Package agent implements the CScanner endpoint agent.
//
// This is the skeleton described in ARCHITECTURE.md §5 and AGENT_SPEC.md: one
// service, one binary, a periodic sync loop with jittered exponential backoff,
// protocol negotiation, and a place for each module to live.
//
// Implemented: token-based enrollment with a server-issued identity persisted at
// 0600 (§4), mutual TLS and signed sync envelopes (§5), collection (§6.4),
// read-only configuration auditing (§6.6), the durable local queue with its
// ordering, retry and pressure policy (§7), policy fetch and signature
// verification against the key pinned at enrollment (§8), job execution with
// results (§10), the TUF update client with staged install, health check and
// rollback (§9), and the sync loop with its backoff.
// Not implemented in the agent, and deliberately not faked: local vulnerability
// assessment, which the management server performs from the reported inventory
// and patch state instead. The rollout that schedules an approved release across
// waves is server-side.
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

// Defaults (AGENT_SPEC.md §3, §7, §13).
const (
	// DefaultInterval is the normal sync interval.
	DefaultInterval = 15 * time.Minute

	defaultMinBackoff = 5 * time.Second
	defaultMaxBackoff = time.Hour
	requestTimeout    = 30 * time.Second
)

// Config configures an Agent.
type Config struct {
	// ServerURL is the management server base URL, for example
	// https://cscanner.example.internal.
	ServerURL string
	// Channel is the release channel the agent follows.
	Channel string
	// Interval is the normal sync interval.
	Interval time.Duration
	// InsecureDevTLS disables server certificate verification. It is only
	// accepted by non-release builds and never in production (SECURITY.md §3.3).
	InsecureDevTLS bool
	// StateDir is where the persisted agent identity and the enrolled
	// credential live. Empty means an ephemeral identity, which makes every
	// restart look like a new device, and disables enrollment.
	StateDir string
	// RootCAFile is an optional PEM bundle used to verify the management
	// server's certificate in addition to the system roots. Empty means the
	// system trust store only.
	RootCAFile string
	// EnrollmentToken is a single-use token the server issued out of band. It
	// is used once, when no credential is stored, and then discarded; the
	// issued credential replaces it (AGENT_SPEC.md §4.2).
	EnrollmentToken string
	// Collect enables local collection. When false the agent only exercises the
	// sync protocol, which is useful for connectivity tests and tests.
	Collect bool
	// Collector overrides the platform collector. nil means the default one.
	Collector Collector
	// ConfigAuditor overrides the platform configuration auditor. nil means the
	// default one.
	ConfigAuditor ConfigAuditor
	// PatchScope is the Linux upgrade scope the patch collector reports:
	// PatchScopeSecurity (default) or PatchScopeAll. It is ignored on Windows.
	PatchScope PatchScope
	// QueuePolicy bounds the durable local queue. Zero fields take the
	// documented defaults (AGENT_SPEC.md §7.2).
	QueuePolicy QueuePolicy
	// UpdateURL is the TUF repository base URL. Empty disables update checks.
	UpdateURL string
	// TUFRootFile is the initial trusted TUF root metadata, used until a
	// verified rotation replaces it (AGENT_SPEC.md §9).
	TUFRootFile string
	// UpdateInstall keeps a verified update instead of only staging it. The
	// post-install health check still decides whether it is kept.
	UpdateInstall bool
	// Service is the service that runs this agent: a systemd unit on Linux, an SCM
	// service name on Windows, which is also how the agent knows the service to run
	// under. A successful install restarts it so the new build takes over
	// (AGENT_SPEC.md §9); empty means the agent runs in the foreground, the restart
	// is left to the supervisor and the install is verified on the next start.
	Service string
	// DiagSocket is the local diagnostics IPC endpoint (a unix socket path on
	// Linux, a named pipe path on Windows). Empty disables the local endpoint.
	// cmd/cscanner-agent sets the platform default unless the operator gives a
	// path or "none" (AGENT_SPEC.md §10).
	DiagSocket string
	// Logger receives structured logs.
	Logger *slog.Logger
	// localLog is attached by New so the local IPC server can record refused
	// callers in the protected agent log. Unexported: only this package sets it.
	localLog *localLog
}

// Agent is the endpoint agent service.
type Agent struct {
	cfg           Config
	log           *slog.Logger
	client        *http.Client
	endpoint      *url.URL
	uuid          string
	collect       bool
	collector     Collector
	configAuditor ConfigAuditor
	attempt       int
	// queue holds unsynced results until the server accepts them.
	queue *queue
	// maxBatch is the item ceiling the server most recently set.
	maxBatch int
	// policyRevision is the policy revision this agent verified and applied; it
	// is reported on every sync so the server can see drift.
	policyRevision int64
	// policySchema is the schema version of the applied policy.
	policySchema int
	// inventoryEnabled, patchEnabled and configEnabled are the active policy's
	// module switches. All default to enabled.
	inventoryEnabled bool
	patchEnabled     bool
	configEnabled    bool
	// drainJobs asks Run for one immediate extra sync after a job ran, so its
	// result does not wait a full interval.
	drainJobs bool
	// credential is the server-issued identity, nil until this agent enrolls.
	credential *credential
	// revoked records that the server ended this identity, so the agent never
	// silently re-enrolls with a stale token or renews the certificate.
	revoked bool
	// renewBefore is how long before certificate expiry the agent renews. New
	// sets DefaultRenewBefore; tests lower it to exercise renewal.
	renewBefore time.Duration
	// minBackoff and maxBackoff are the retry bounds. They are fields rather
	// than constants only so tests can shorten them; New always sets the
	// defaults above.
	minBackoff time.Duration
	maxBackoff time.Duration
	// updateClient verifies the TUF repository and stages a target; installer
	// swaps the binary and rolls it back. Both are nil unless -update-url is
	// configured.
	updateClient *update.Client
	installer    *update.Installer
	// checkApproved is the update check SyncOnce performs. Production leaves it
	// nil, so updateClient.CheckApproved runs; a test sets it to see what the
	// sync hands the check, because a gate that is never applied looks exactly
	// like a repository with nothing new to offer.
	checkApproved func(context.Context, *update.Approval) (*update.Staged, error)
	// reportedUpdateVersion is the staged version already reported, so a staged
	// update that is not installed does not queue the same log every sync.
	reportedUpdateVersion string
	// reportedUpdateBlock remembers the last blocked(window) reason reported, so a
	// standing block does not queue the same log every sync.
	reportedUpdateBlock string
	// maintenanceNotBefore and maintenanceNotAfter are the active policy's
	// maintenance window bounds. Both zero means no window is set.
	maintenanceNotBefore time.Time
	maintenanceNotAfter  time.Time
	// pendingRestart is the install this process has to prove after a restart:
	// set once at startup and cleared when it syncs or is rolled back.
	pendingRestart *update.PendingRestart
	// restartResumed makes the post-restart check run once per process, however
	// many syncs follow.
	restartResumed bool
	// localLog is the protected append-only agent log in the state directory
	// (AGENT_SPEC.md §11). Nil when no state directory was configured.
	localLog *localLog
	// syncOK is the last observed sync health, so a transition is logged once.
	syncOK *bool
	// clockSkew is the last measured offset between the server's clock and the
	// local clock (positive: local clock behind), reported once per episode when
	// it reaches the envelope window (AGENT_SPEC.md §7.3). clockSkewReported
	// remembers that the current episode was reported. lastLocalClock detects a
	// local clock that moved backwards during this process.
	clockSkew         time.Duration
	clockSkewReported bool
	lastLocalClock    time.Time
}

// IncompatibleError reports that the server refused this agent's protocol
// version (AGENT_SPEC.md §6.3).
type IncompatibleError struct {
	Body v1.IncompatibleAgentError
}

func (e *IncompatibleError) Error() string {
	return fmt.Sprintf("server rejected protocol %d: %s; supported: %v; action: %s",
		e.Body.AgentProtocol, e.Body.Reason, e.Body.Supported, e.Body.Action)
}

// New validates cfg and builds an Agent.
func New(cfg Config) (*Agent, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Channel == "" {
		cfg.Channel = "stable"
	}
	scope, err := ParsePatchScope(string(cfg.PatchScope))
	if err != nil {
		return nil, err
	}
	cfg.PatchScope = scope

	raw := strings.TrimRight(cfg.ServerURL, "/")
	if raw == "" {
		return nil, errors.New("server URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.InsecureDevTLS {
			return nil, errors.New("server URL must use https (use --insecure-dev-tls only for local development builds)")
		}
	default:
		return nil, fmt.Errorf("unsupported server URL scheme %q", u.Scheme)
	}

	// A stored credential is the identity the server issued; without one the
	// local uuid is used until enrollment replaces it.
	cred, err := loadCredential(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("loading agent credential: %w", err)
	}
	uuid := ""
	if cred != nil {
		uuid = cred.DeviceID
	}
	if uuid == "" {
		if uuid, err = loadOrCreateID(cfg.StateDir); err != nil {
			return nil, fmt.Errorf("loading agent identity: %w", err)
		}
	}
	collector := cfg.Collector
	if collector == nil {
		collector = newDefaultCollector(cfg.PatchScope)
	}
	configAuditor := cfg.ConfigAuditor
	if configAuditor == nil {
		configAuditor = newDefaultConfigAuditor()
	}
	roots, err := loadRootCAs(cfg.RootCAFile)
	if err != nil {
		return nil, err
	}

	q, err := openQueue(cfg.StateDir, cfg.Logger, cfg.QueuePolicy)
	if err != nil {
		return nil, fmt.Errorf("opening the local queue: %w", err)
	}

	var local *localLog
	if cfg.StateDir != "" {
		local = newLocalLog(cfg.StateDir)
		cfg.localLog = local
	}
	a := &Agent{
		cfg:              cfg,
		log:              cfg.Logger,
		endpoint:         u,
		uuid:             uuid,
		collect:          cfg.Collect,
		collector:        collector,
		configAuditor:    configAuditor,
		queue:            q,
		localLog:         local,
		maxBatch:         v1.MaxItemsPerSync,
		credential:       cred,
		revoked:          revokedMarkerPresent(cfg.StateDir),
		minBackoff:       defaultMinBackoff,
		maxBackoff:       defaultMaxBackoff,
		renewBefore:      DefaultRenewBefore,
		inventoryEnabled: true,
		patchEnabled:     true,
		configEnabled:    true,
	}
	if local != nil {
		q.notify = local.record
	}
	if a.revoked {
		a.auditLocal("identity_revoked", map[string]any{
			"code": protocol.CodeDeviceRevoked, "source": "persisted",
		})
	}
	if cfg.UpdateURL != "" {
		if cfg.StateDir == "" {
			return nil, errors.New("--update-url requires --state-dir")
		}
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locating the agent executable for self-update: %w", err)
		}
		uc, err := update.New(update.Config{
			Origin:         cfg.UpdateURL,
			StateDir:       cfg.StateDir,
			RootFile:       cfg.TUFRootFile,
			LivePath:       exe,
			Protocol:       v1.Version,
			Channel:        cfg.Channel,
			CurrentVersion: buildinfo.Version,
			Logger:         cfg.Logger,
		})
		if err != nil {
			return nil, fmt.Errorf("configuring the updater: %w", err)
		}
		a.updateClient = uc
		a.installer = &update.Installer{LivePath: exe, StateDir: cfg.StateDir, Service: cfg.Service, Logger: cfg.Logger}
	} else if cfg.UpdateInstall {
		return nil, errors.New("--update-install requires --update-url")
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureDevTLS, //nolint:gosec // gated to development builds in cmd/cscanner-agent
		RootCAs:            roots,
	}
	// The credential only exists after enrollment, so the client certificate is
	// resolved per handshake instead of being fixed when the agent starts.
	tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if a.credential == nil {
			// crypto/tls requires a non-nil certificate here and sends an
			// empty one, which is what enrollment needs: no identity yet.
			return &tls.Certificate{}, nil
		}
		pair, err := a.credential.tlsCertificate()
		if err != nil {
			return nil, err
		}
		return &pair, nil
	}
	a.client = &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig:       tlsConfig,
			Proxy:                 http.ProxyFromEnvironment,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
		},
	}
	// A stored policy was verified when it was applied; it is re-validated here
	// so a damaged file is reported and ignored rather than acted on.
	if stored, err := loadActivePolicy(cfg.StateDir); err != nil {
		a.log.Warn("ignoring the stored policy", "error", err)
	} else if stored != nil {
		if err := a.activatePolicy(stored); err != nil {
			a.log.Warn("ignoring the stored policy", "error", err)
		}
	}
	return a, nil
}

// Run syncs on a timer until ctx is cancelled. Failures never terminate the
// agent: it backs off and keeps its local state (AGENT_SPEC.md §7).
func (a *Agent) Run(ctx context.Context) error {
	a.log.Info("agent started",
		"agent_uuid", a.uuid,
		"version", buildinfo.Version,
		"platform", runtime.GOOS,
		"arch", runtime.GOARCH,
		"server", a.endpoint.String(),
		"channel", a.cfg.Channel,
		"interval", a.cfg.Interval.String(),
	)
	a.auditLocal("agent_started", map[string]any{
		"version":  buildinfo.Version,
		"platform": runtime.GOOS,
		"arch":     runtime.GOARCH,
		"channel":  a.cfg.Channel,
	})
	defer a.auditLocal("agent_stopped", nil)

	// The local diagnostics endpoint is admin-only and authenticates its caller
	// (AGENT_SPEC.md §10). A bind failure is reported, not fatal: the agent's
	// primary sync work must continue even if a development host lacks the
	// default /run directory.
	if a.cfg.DiagSocket != "" {
		ipcSrv, err := startIPCServer(ctx, a.cfg.DiagSocket, a.cfg, a.log)
		if err != nil {
			a.log.Error("local diagnostics IPC unavailable", "path", a.cfg.DiagSocket, "error", err)
			a.auditLocal("ipc_unavailable", map[string]any{"path": a.cfg.DiagSocket, "error": err.Error()})
		} else {
			defer ipcSrv.Close()
			a.log.Info("local diagnostics IPC listening", "path", a.cfg.DiagSocket)
		}
	}

	for {
		next := a.cfg.Interval

		resp, err := a.SyncOnce(ctx)
		if ctx.Err() != nil {
			a.log.Info("agent stopping")
			return nil
		}

		switch {
		case err == nil:
			a.attempt = 0
			a.log.Info("sync completed",
				"accepted", len(resp.Accepted),
				"rejected", len(resp.Rejected),
				"queue_depth", a.queue.depth(),
				"queue_pressure", string(a.queue.pressure),
				"next_after_seconds", resp.Sync.NextAfterSeconds,
			)
			if a.drainJobs {
				// One immediate extra sync delivers the job result; the flag is
				// cleared so a stubborn server cannot make this loop spin.
				a.drainJobs = false
				a.log.Info("syncing immediately to deliver queued job results")
				continue
			}
			if resp.Sync.NextAfterSeconds > 0 {
				next = time.Duration(resp.Sync.NextAfterSeconds) * time.Second
			}
		default:
			var incompatible *IncompatibleError
			var identity *IdentityError
			switch {
			case errors.As(err, &incompatible):
				// An unsupported agent must not hammer the server: wait the full
				// cap and require operator action (AGENT_SPEC.md §6.3).
				a.log.Error("server rejected this agent's protocol version",
					"reason", incompatible.Body.Reason,
					"supported", incompatible.Body.Supported,
					"action", incompatible.Body.Action,
				)
				next = a.maxBackoff
			case errors.As(err, &identity):
				// An identity problem is an operator problem. Retrying fast cannot
				// fix it, and re-enrolling on its own would replace an identity an
				// operator deliberately ended (AGENT_SPEC.md §4.2).
				a.log.Error("agent identity is not usable",
					"code", identity.Code,
					"detail", identity.Message,
				)
				next = a.maxBackoff
			default:
				a.attempt++
				a.log.Warn("sync failed; results stay queued locally",
					"error", err, "attempt", a.attempt, "queue_depth", a.queue.depth())
				// A restarted build that cannot prove itself is rolled back instead
				// of being left to fail on an endpoint nobody is watching.
				a.checkRestartHealth(ctx, err)
				next = backoffDelay(a.attempt, a.minBackoff, a.maxBackoff)
			}
		}

		a.log.Debug("next sync scheduled", "after", next.String())
		if !a.waitForNextSync(ctx, next) {
			a.log.Info("agent stopping")
			return nil
		}
	}
}

// SyncOnce performs one sync exchange, enrolling first when the agent has no
// identity yet. The caller decides whether to retry. Every attempt, success or
// failure, is recorded in last-sync.json for the diagnostics module (§10).
func (a *Agent) SyncOnce(ctx context.Context) (resp *v1.SyncResponse, err error) {
	defer func() {
		rec := LastSyncDiag{
			At:         time.Now().UTC(),
			OK:         err == nil,
			QueueDepth: a.queue.depth(),
		}
		if err != nil {
			rec.Error = err.Error()
			rec.Code = syncErrorCode(err)
		} else if resp != nil {
			rec.Accepted = len(resp.Accepted)
			rec.Rejected = len(resp.Rejected)
			rec.ClockSkewSeconds = int64(a.clockSkew.Round(time.Second) / time.Second)
		}
		recordLastSync(a.cfg.StateDir, rec)
		if ctx.Err() != nil {
			// A cancelled sync is a shutdown, not a health event.
			return
		}
		if err != nil {
			a.auditLocal("sync_failed", map[string]any{
				"code": rec.Code, "error": rec.Error, "queue_depth": rec.QueueDepth,
			})
			a.setSyncHealth(false)
			return
		}
		fields := map[string]any{
			"accepted": rec.Accepted, "rejected": rec.Rejected, "queue_depth": rec.QueueDepth,
		}
		if resp != nil && len(resp.Rejected) > 0 {
			items := make([]string, 0, len(resp.Rejected))
			for _, r := range resp.Rejected {
				items = append(items, r.ItemID+"="+r.Code)
			}
			fields["rejected_items"] = strings.Join(items, ",")
		}
		a.auditLocal("sync_ok", fields)
		a.setSyncHealth(true)
	}()
	a.observeLocalClock(time.Now().UTC())
	a.recoverUpdate(ctx)
	a.resumeRestart(ctx)
	if err := a.ensureEnrolled(ctx); err != nil {
		return nil, err
	}
	// Renew the certificate before expiry, over the current enrolled identity.
	if err := a.renewIdentity(ctx); err != nil {
		return nil, err
	}

	// Results are queued before they are sent, and only removed once the server
	// accepts them, so a failed sync loses nothing.
	if err := a.collectAndQueue(ctx); err != nil {
		return nil, err
	}

	body, err := json.Marshal(a.buildSyncRequest())
	if err != nil {
		return nil, fmt.Errorf("encoding sync request: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	endpoint := a.endpoint.JoinPath(v1.PathSync).String()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building sync request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)
	if a.credential != nil {
		if err := a.signRequest(httpReq, body); err != nil {
			return nil, fmt.Errorf("signing sync request: %w", err)
		}
	}

	httpResp, err := a.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", protocol.CodeServerUnreachable, err)
	}
	defer httpResp.Body.Close()

	payload, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reading sync response: %w", err)
	}

	// Transport and identity refusals are operator problems: retrying fast cannot
	// create a certificate, repair a key mismatch or undo a revocation, so they
	// take the max-backoff path instead of burning the retry budget.
	if httpResp.StatusCode == http.StatusUnauthorized || httpResp.StatusCode == http.StatusForbidden {
		var e v1.ErrorResponse
		if jsonErr := json.Unmarshal(payload, &e); jsonErr == nil {
			if e.Error == protocol.CodeDeviceRevoked {
				a.noteRevoked(e.Error, e.Message)
			}
			switch e.Error {
			case protocol.CodeDeviceRevoked, protocol.CodeDeviceNotEnrolled,
				protocol.CodeClientCertificateRequired, protocol.CodeDeviceMismatch,
				protocol.CodeSignatureInvalid:
				return nil, &IdentityError{Code: e.Error, Message: e.Message}
			}
		}
	}

	if httpResp.StatusCode == http.StatusConflict {
		var inc v1.IncompatibleAgentError
		if jsonErr := json.Unmarshal(payload, &inc); jsonErr == nil && inc.Error == protocol.CodeIncompatibleAgent {
			return nil, &IncompatibleError{Body: inc}
		}
	}

	if httpResp.StatusCode < 200 || httpResp.StatusCode > 299 {
		var e v1.ErrorResponse
		if jsonErr := json.Unmarshal(payload, &e); jsonErr == nil && e.Error != "" {
			return nil, fmt.Errorf("server returned %d %s: %s", httpResp.StatusCode, e.Error, e.Message)
		}
		return nil, fmt.Errorf("server returned %d", httpResp.StatusCode)
	}

	var out v1.SyncResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("decoding sync response: %w", err)
	}
	if out.Protocol != v1.Version {
		return nil, fmt.Errorf("server responded with protocol %d, expected %d", out.Protocol, v1.Version)
	}
	// Server time corrects scheduling and exposes clock skew; it never rewrites
	// recorded timestamps (AGENT_SPEC.md §7.3).
	a.observeServerTime(out.ServerTime)

	// The response is the only evidence an item was stored: accepted items are
	// dropped here, rejected ones stay queued for a later retry.
	if err := a.queue.acknowledge(out.Accepted, out.Rejected); err != nil {
		a.log.Error("saving the local queue after sync", "error", err)
	}
	if n := out.Sync.MaxBatchItems; n > 0 {
		a.maxBatch = min(n, v1.MaxItemsPerSync)
	}

	// Policy and jobs are handled after the batch is acknowledged, so a policy
	// that fails verification cannot lose results the server already accepted.
	// The request context is deliberately not used here: the response has
	// arrived, and collection for a job may take longer than a request may.
	// A confirmed restart is reported through the same durable queue.
	a.confirmRestart()
	a.applyPolicyRef(ctx, out.Policy)
	if a.runJobs(ctx, out.Jobs) > 0 {
		a.drainJobs = true
	}
	// Update checks happen after the batch and policy, so a slow or failing
	// origin cannot delay results the server is waiting for, and the channel a
	// new policy just set is the one this check follows.
	a.checkForUpdate(ctx, out.Update)
	return &out, nil
}

// collectAndQueue stores a fresh collection in the durable queue. A queue write
// failure aborts the sync instead of sending a batch that was never persisted,
// so results the endpoint produced are not lost silently.
func (a *Agent) collectAndQueue(ctx context.Context) error {
	if !a.collect {
		return nil
	}
	_, err := a.queueCollection(ctx)
	return err
}

// queueCollection runs the collection modules the active policy left enabled and
// queues what they produced. It returns the number of queued items so a job can
// report whether anything was actually collected.
func (a *Agent) queueCollection(ctx context.Context) (int, error) {
	inventory, patch := a.collector.Collect(ctx)
	queued := 0
	if inventory != nil && a.inventoryEnabled {
		if err := a.queue.enqueue(streamInventory, inventory.ItemID, inventory.CollectedAt, *inventory); err != nil {
			return queued, fmt.Errorf("queueing inventory: %w", err)
		}
		queued++
	}
	if patch != nil && a.patchEnabled {
		if err := a.queue.enqueue(streamPatch, patch.ItemID, patch.CollectedAt, *patch); err != nil {
			return queued, fmt.Errorf("queueing patch state: %w", err)
		}
		queued++
	}
	configFindings := 0
	if a.configEnabled && a.configAuditor != nil {
		for _, f := range a.configAuditor.Audit(ctx) {
			if err := a.queue.enqueue(streamFinding, f.ItemID, f.ObservedAt, f); err != nil {
				return queued, fmt.Errorf("queueing configuration finding: %w", err)
			}
			queued++
			configFindings++
		}
	}
	missing, installed := 0, 0
	if patch != nil {
		missing, installed = len(patch.Missing), len(patch.Installed)
	}
	a.log.Debug("collection queued",
		"inventory", inventory != nil && a.inventoryEnabled,
		"patch", patch != nil && a.patchEnabled,
		"config", a.configEnabled,
		"config_findings", configFindings,
		"missing", missing,
		"installed", installed,
		"queue_depth", a.queue.depth(),
	)
	return queued, nil
}

// buildSyncRequest assembles the batch from the queue: the oldest items in
// production order, bounded by the batch ceiling. The queue block reports the
// whole local backlog, including the items in this batch.
func (a *Agent) buildSyncRequest() *v1.SyncRequest {
	state := a.queue.state()
	batch := a.queue.batch(a.maxBatch)
	return &v1.SyncRequest{
		Protocol:   v1.Version,
		Agent:      a.agentInfo(),
		SentAt:     time.Now().UTC(),
		Queue:      state,
		Inventory:  batch.Inventory,
		Findings:   batch.Findings,
		Patch:      batch.Patch,
		JobResults: batch.JobResults,
		Logs:       batch.Logs,
	}
}

// backoffDelay returns a jittered exponential delay in [d/2, d], capped at max
// (AGENT_SPEC.md §7 requires jittered, capped retries).
func backoffDelay(attempt int, base, max time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= max {
			break
		}
		d *= 2
	}
	if d > max {
		d = max
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(jitter(int64(half)+1))
}

// jitter returns a uniform random value in [0, max) using the OS CSPRNG, so
// retry timing cannot be predicted or synchronised across a fleet.
func jitter(max int64) int64 {
	if max <= 1 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(b[:]) % uint64(max))
}
