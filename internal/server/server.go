// Package server implements the CScanner management server's HTTP surface.
//
// This is the skeleton described in ARCHITECTURE.md §4: health reporting,
// request logging, protocol-version negotiation, a versioned route table,
// enrollment, idempotent ingestion, the read-only fleet view, policy
// publication, job assignment, the release approval an operator decides, and the
// staged rollout that narrows it wave by wave with progress and failure review.
// Endpoints are added to the route table as their behaviour lands.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/buildinfo"
	"cscanner/internal/enroll"
	"cscanner/internal/patch"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
	"cscanner/internal/vulnintel"
)

// Config configures a Server. Addr plus defaults is a local, unauthenticated
// development server; a deployment configures Enrollment and TLS.
type Config struct {
	Addr      string
	Data      store.Backend
	Catalogue *patch.Catalogue
	Logger    *slog.Logger
	// TLSCertFile and TLSKeyFile are the server's certificate and key. They are
	// required with Enrollment, because an agent certificate is only useful if
	// the transport that carries it is itself authenticated. Without
	// Enrollment they are optional (HTTPS still works if supplied).
	TLSCertFile string
	TLSKeyFile  string
	// Enrollment enables token-authorised enrollment, mutual TLS with the
	// issued certificate and signed sync envelopes. nil means agents are
	// trusted by network position alone, which is why cmd/cscanner-server
	// refuses a non-loopback bind in that mode.
	Enrollment *Enrollment
	// Accounts are the operator accounts that close the console and
	// GET /api/v1/devices and authorise device revocation and job assignment
	// (operator.go). nil means the documented local mode: the fleet view is
	// open, which is why a non-loopback bind also requires accounts.
	Accounts *accounts.Set
	// Audit receives the append-only record of every refused operator
	// authentication, every lockout and every administrative decision. It is
	// required whenever Accounts is set.
	Audit audit.Trail
	// PolicyPublicKey is the PEM public half of the policy signing key. It is
	// returned at enrollment so the agent can pin it and verify every policy
	// revision; empty means policy is published unsigned, and an agent then
	// refuses to apply it.
	PolicyPublicKey string
	// ReadyMinFree is the free space the data directory must have for GET
	// /readyz to report ready; 0 uses readinessMinFree.
	ReadyMinFree uint64
	// NotifyURL, when set, receives one JSON POST per failed rollout wave update
	// and per device that has not synced for NotifySilentAfter. Empty disables
	// notifications.
	NotifyURL         string
	NotifySilentAfter time.Duration
	// Intel is the local vulnerability intelligence store. nil uses an empty
	// in-memory store, which makes vulnerability assessments incomplete rather
	// than clean.
	Intel *vulnintel.Store
	// IntelFetcher performs scheduled and manual feed refreshes. nil disables
	// automatic refreshes; imported data can still be used and assessed.
	IntelFetcher *vulnintel.Fetcher
	// IntelInterval is how often feeds refresh when IntelFetcher is set; 0 uses
	// six hours. IntelMaxAge is how old a successful refresh may be before it
	// counts as stale; 0 uses 24 hours.
	IntelInterval time.Duration
	IntelMaxAge   time.Duration
	// IntelSyncOnStart refreshes feeds when ListenAndServe starts. Production
	// wires this on unless the operator disables startup refresh.
	IntelSyncOnStart bool
	// DiagBundleDir is where operator-requested support bundles are stored.
	// Empty uses <data-dir>/diag-bundles when the store has a directory; with an
	// in-memory store the bundles stay in memory.
	DiagBundleDir string
	// TrustedProxies are the reverse proxy IP addresses or CIDR ranges whose
	// X-Forwarded-For chain is trusted for the operator per-source lockout and
	// audit remote address. A request whose direct peer is not listed is keyed
	// on its own peer address, so an untrusted client cannot choose its bucket
	// with a header. Empty trusts no proxy.
	TrustedProxies []string
}

// Enrollment is the enrollment authority: the single-use tokens that may enroll
// a device and the CA that signs its identity certificate. Revocation is an
// operator action (operator.go), not part of this authority.
type Enrollment struct {
	Tokens    *enroll.TokenSet
	Authority *enroll.Authority
}

// Server is the management server.
type Server struct {
	log       *slog.Logger
	http      *http.Server
	data      store.Backend
	catalogue *patch.Catalogue
	enroll    *Enrollment
	accounts  *accounts.Set
	verifier  operatorVerifier
	audit     audit.Trail
	policyKey string
	replay    *replayCache

	// minFree is the free-space floor GET /readyz reports against.
	minFree uint64
	// trustedProxies are the parsed TrustedProxies prefixes (proxy.go).
	trustedProxies []netip.Prefix
	// notifier is nil unless a webhook is configured. notifyDone stops the loop
	// on shutdown, and the two Once values make starting and stopping idempotent.
	notifier    *notifier
	notifyDone  chan struct{}
	notifyStart sync.Once
	notifyStop  sync.Once

	intel          *vulnintel.Store
	intelFetcher   *vulnintel.Fetcher
	intelInterval  time.Duration
	intelMaxAge    time.Duration
	intelSyncStart bool
	intelStart     sync.Once
	intelCancelMu  sync.Mutex
	intelCancel    context.CancelFunc
	intelRefreshMu sync.Mutex

	// The job sweeper moves pending work whose window closed to expired. It
	// runs for the lifetime of the listener.
	jobSweepDone  chan struct{}
	jobSweepStart sync.Once
	jobSweepStop  sync.Once

	// diagDir stores uploaded support bundles. diagMem is used only when the
	// store has no directory (in-memory tests); diagMu guards it.
	diagDir   string
	diagMemMu sync.Mutex
	diagMem   map[string][]byte
}

// New builds a server. It does not start listening. A nil data store means
// in-memory, which is what tests use; production passes the store opened by
// cmd/cscanner-server. A nil catalogue means no patch data has been imported, so
// devices are assessed as a catalogue gap rather than as clean.
func New(cfg Config) (*Server, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	data := cfg.Data
	if data == nil {
		data = store.NewMemory()
	}
	catalogue := cfg.Catalogue
	if catalogue == nil {
		catalogue = patch.Empty()
	}
	if e := cfg.Enrollment; e != nil {
		if e.Tokens == nil || e.Authority == nil {
			return nil, errors.New("enrollment requires a token set and a certificate authority")
		}
	}
	if cfg.Accounts != nil && cfg.Accounts.Len() == 0 {
		return nil, errors.New("operator accounts are configured but none were loaded")
	}
	if cfg.Accounts != nil && cfg.Audit == nil {
		// Accountability is why the accounts exist: a server that authenticates
		// operators but records nothing is the state this replaces, not a mode
		// to support.
		return nil, errors.New("operator accounts require an audit log, so every action is attributed to the account that took it")
	}
	if cfg.Enrollment != nil && cfg.Accounts == nil {
		// Revocation must be possible whenever enrollment is enabled, and a
		// server that authenticates agents but not its own console is the
		// half-open case the non-loopback rule exists to prevent.
		return nil, errors.New("enrollment requires at least one operator account, so a device can be revoked and the console can be closed")
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return nil, errors.New("TLS needs both a certificate and a key")
	}
	if cfg.Enrollment != nil && cfg.TLSCertFile == "" {
		return nil, errors.New("enrollment requires TLS: the issued certificate is only enforced when the transport presents it")
	}
	tlsConfig, err := serverTLSConfig(cfg, cfg.Enrollment)
	if err != nil {
		return nil, err
	}
	trustedProxies, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}

	minFree := cfg.ReadyMinFree
	if minFree == 0 {
		minFree = readinessMinFree
	}
	notifier, err := newNotifier(cfg, log)
	if err != nil {
		return nil, err
	}
	intel := cfg.Intel
	if intel == nil {
		intel = vulnintel.NewMemory()
	}
	intelInterval := cfg.IntelInterval
	if intelInterval <= 0 {
		intelInterval = 6 * time.Hour
	}
	intelMaxAge := cfg.IntelMaxAge
	if intelMaxAge <= 0 {
		intelMaxAge = 24 * time.Hour
	}
	s := &Server{
		log:            log,
		data:           data,
		catalogue:      catalogue,
		enroll:         cfg.Enrollment,
		accounts:       cfg.Accounts,
		audit:          cfg.Audit,
		policyKey:      cfg.PolicyPublicKey,
		replay:         newReplayCache(),
		trustedProxies: trustedProxies,
		minFree:        minFree,
		notifier:       notifier,
		intel:          intel,
		intelFetcher:   cfg.IntelFetcher,
		intelInterval:  intelInterval,
		intelMaxAge:    intelMaxAge,
		intelSyncStart: cfg.IntelSyncOnStart,
		diagDir:        cfg.DiagBundleDir,
	}
	if s.diagDir == "" && data.Dir() != "" {
		s.diagDir = filepath.Join(data.Dir(), "diag-bundles")
	}
	if notifier != nil {
		s.notifyDone = make(chan struct{})
	}
	s.jobSweepDone = make(chan struct{})
	if cfg.Accounts != nil {
		// One verifier for the process, so the bound on password hashing is
		// process-wide rather than per connection (internal/accounts).
		s.verifier = accounts.NewVerifier(cfg.Accounts)
	}

	mux := http.NewServeMux()
	// The console, the device view and the two administrative endpoints require
	// an operator account, and each handler then checks the role it needs.
	// Without accounts the server is in its documented local mode and the fleet
	// view stays open.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	// Readiness is open like liveness: a load balancer has no operator account,
	// and the answer carries no device data.
	mux.HandleFunc("GET /readyz", s.handleReady)
	// {$} matches only the exact root, so a request for another path (including
	// GET /api/v1/sync) is not swallowed by the console route and still gets its
	// own 404 or 405.
	mux.Handle("GET /{$}", s.operatorRoute(s.handleConsole))
	// Console write forms post back to this server; each handler hands the
	// submission to the same admin API handler the JSON endpoint uses, so the
	// role, scope, actions-list check and audit record are identical.
	mux.Handle("POST "+pathConsoleJobAssign, s.operatorRoute(s.handleConsoleJobAssign))
	mux.Handle("POST "+pathConsoleJobCancel, s.operatorRoute(s.handleConsoleJobCancel))
	mux.Handle("POST "+pathConsoleRelease, s.operatorRoute(s.handleConsoleRelease))
	mux.Handle("POST "+pathConsoleFinding, s.operatorRoute(s.handleConsoleFinding))
	mux.Handle("POST "+pathConsoleDeviceApprove, s.operatorRoute(s.handleConsoleDeviceApprove))
	mux.Handle("GET "+v1.PathDevices, s.operatorRoute(s.handleDevices))
	mux.HandleFunc("GET "+v1.PathCRL, s.handleCRL)
	mux.HandleFunc("POST "+v1.PathEnroll, s.handleEnroll)
	mux.HandleFunc("GET "+v1.PathUpdateChannel, s.handleUpdateChannel)
	mux.HandleFunc("POST "+v1.PathIdentityRenew, s.handleIdentityRenew)
	mux.Handle("POST "+v1.PathRevoke, s.operatorRoute(s.handleRevoke))
	mux.Handle("POST "+v1.PathDeviceApprove, s.operatorRoute(s.handleApproveDevice))
	mux.HandleFunc("POST "+v1.PathSync, s.handleSync)
	mux.HandleFunc("POST "+v1.PathHeartbeat, s.handleHeartbeat)
	mux.HandleFunc("GET "+v1.PathPolicyPrefix+"{revision}", s.handlePolicy)
	mux.Handle("POST "+v1.PathJobs, s.operatorRoute(s.handleAssignJob))
	mux.Handle("POST "+v1.PathJobPrefix+"{id}/cancel", s.operatorRoute(s.handleCancelJob))
	// Release approvals: a viewer may read the decisions, an admin makes them.
	mux.Handle("GET "+v1.PathReleases, s.operatorRoute(s.handleReleases))
	mux.Handle("POST "+v1.PathReleases, s.operatorRoute(s.handleDecideRelease))
	// Staged rollouts: a viewer may read a plan and its progress, an admin plans
	// one and halts, resumes or cancels it.
	mux.Handle("GET "+v1.PathRollouts, s.operatorRoute(s.handleRollouts))
	mux.Handle("POST "+v1.PathRollouts, s.operatorRoute(s.handleCreateRollout))
	mux.Handle("GET "+v1.PathRolloutPrefix+"{id}", s.operatorRoute(s.handleRollout))
	// A rollout wave can target a device group, which an admin sets.
	mux.Handle("POST "+v1.PathDeviceGroup, s.operatorRoute(s.handleSetDeviceGroup))
	// The audit trail is served read-only; a viewer may read it.
	mux.Handle("GET "+v1.PathAudit, s.operatorRoute(s.handleAudit))
	mux.Handle("POST "+v1.PathRolloutPrefix+"{id}", s.operatorRoute(s.handleSetRolloutState))
	// Vulnerability intelligence health, manual refresh and finding triage.
	mux.Handle("GET "+v1.PathVulnIntel, s.operatorRoute(s.handleVulnIntel))
	mux.Handle("POST "+v1.PathVulnIntelRefresh, s.operatorRoute(s.handleVulnIntelRefresh))
	mux.Handle("POST "+v1.PathFindings, s.operatorRoute(s.handleTriageFinding))
	// The findings export is read-only and additive within protocol 1.
	mux.Handle("GET "+v1.PathFindingsExport, s.operatorRoute(s.handleFindingsExport))
	// Optional, operator-requested support bundle upload from an enrolled agent.
	mux.HandleFunc("POST "+v1.PathDiagBundle, s.handleDiagBundle)

	s.http = &http.Server{
		Addr:              cfg.Addr,
		Handler:           s.withRequestID(s.logRequests(mux)),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	return s, nil
}

// serverTLSConfig loads the server's certificate and, when enrollment is on,
// requires a client certificate signed by the agent CA. VerifyClientCertIfGiven
// is deliberate: the enrollment endpoint is authenticated by its one-time token
// and cannot present a certificate the server has not issued yet, while sync
// requires one (see authenticate).
func serverTLSConfig(cfg Config, enrollment *Enrollment) (*tls.Config, error) {
	if cfg.TLSCertFile == "" {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading the server TLS certificate: %w", err)
	}
	out := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	}
	if enrollment != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(enrollment.Authority.CACertificatePEM()) {
			return nil, errors.New("the agent CA certificate does not parse")
		}
		out.ClientCAs = pool
		out.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return out, nil
}

// Handler exposes the composed handler, which tests drive with httptest.
func (s *Server) Handler() http.Handler { return s.http.Handler }

// TLS reports whether the server terminates TLS on its listener.
func (s *Server) TLS() bool { return s.http.TLSConfig != nil }

// ListenAndServe blocks until the server stops. A graceful shutdown returns
// nil rather than http.ErrServerClosed.
func (s *Server) ListenAndServe() error {
	s.startNotifier()
	s.startIntelligenceLoop()
	s.startJobSweeper()
	var err error
	if s.http.TLSConfig != nil {
		err = s.http.ListenAndServeTLS("", "")
	} else {
		err = s.http.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops accepting connections and waits for in-flight requests. It
// also ends the notification loop, so a shutdown does not wait on a webhook.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopNotifier()
	s.stopIntelligenceLoop()
	s.stopJobSweeper()
	return s.http.Shutdown(ctx)
}

// assess derives the device's patch findings from its merged report and the
// current catalogue. It reports false when the assessment is incomplete, so the
// store keeps the previous findings (ARCHITECTURE.md §6.1.4). It runs inside the
// ingestion write, so a sync costs one durable write, not two.
func (s *Server) assess(state *v1.PatchState) ([]v1.Finding, bool) {
	verdict := s.catalogue.Assess(state, time.Now().UTC())
	if verdict == nil || !verdict.Complete {
		return nil, false
	}
	return verdict.Findings, true
}

// deviceView is a stored device plus the verdict computed from the current
// catalogue, so refreshing the catalogue updates the console without rewriting
// device data.
type deviceView struct {
	store.DeviceSummary
	Verdict *patch.Verdict `json:"verdict,omitempty"`
	// PolicyOffered is the revision the server offers this device's policy
	// stream, and PolicyState compares it with the revision the device last
	// reported holding (ARCHITECTURE.md §4.3). Both are computed on read, so a
	// new policy publication or a group change shows up without waiting for a
	// sync. The fields are additive within protocol 1.
	PolicyOffered *int64 `json:"policy_offered_revision,omitempty"`
	PolicyState   string `json:"policy_state,omitempty"`
}

// Policy drift states. "none" means no policy is published for the device, so
// there is nothing to compare; "ahead" means the device holds a newer revision
// than the one it is currently offered, such as a group policy kept after the
// device left the group.
const (
	policyStateCurrent = "current"
	policyStateBehind  = "behind"
	policyStateAhead   = "ahead"
	policyStateNone    = "none"
)

// policyDrift compares the policy revision a device reported holding with the
// revision the server offers it. It returns the state and the offered revision
// (nil when no policy is published).
func policyDrift(reported int64, offered store.PolicyDoc, offeredOK bool) (string, *int64) {
	if !offeredOK {
		return policyStateNone, nil
	}
	rev := offered.Revision
	switch {
	case reported == rev:
		return policyStateCurrent, &rev
	case reported < rev:
		return policyStateBehind, &rev
	default:
		return policyStateAhead, &rev
	}
}

func (s *Server) deviceViews(acct accounts.Account) []deviceView {
	now := time.Now().UTC()
	devices := s.data.Devices()
	out := make([]deviceView, 0, len(devices))
	for _, d := range devices {
		if !acct.AllowsDevice(d.UUID, d.Group) {
			continue
		}
		offered, offeredOK := s.data.PolicyFor(d.Group)
		state, offeredRev := policyDrift(d.PolicyRevision, offered, offeredOK)
		out = append(out, deviceView{
			DeviceSummary: d,
			Verdict:       s.catalogue.Assess(d.Reported, now),
			PolicyOffered: offeredRev,
			PolicyState:   state,
		})
	}
	return out
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"server_version": buildinfo.Version,
		"protocols":      protocol.Supported(),
		"enrollment":     s.enroll != nil,
		"time":           time.Now().UTC(),
	})
}

// handleSync accepts a batch of queued agent results.
//
// Protocol negotiation, structural validation, idempotent ingestion and the
// documented response body are implemented. Duplicate item ids are accepted
// again without being applied twice (AGENT_SPEC.md §7.1), and a batch is
// persisted as a unit, so a failed write fails the request rather than leaving
// a partial batch behind.
//
// The response also carries the current policy revision and the jobs due to this
// device (AGENT_SPEC.md §6.2, §8). The update directive is the release an operator approved for the agent's channel, and the agent still verifies it through TUF. When
// enrollment is configured the request must
// arrive over mutual TLS with the issued certificate and carry a signed envelope
// (ARCHITECTURE.md §4.4, AGENT_SPEC.md §5); without enrollment the server keeps
// its documented local mode, where agents are trusted by network position.
func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	var req v1.SyncRequest
	body, err := decodeJSONBody(w, r, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	// Identity is checked before any data is accepted, so an unenrolled or
	// revoked device cannot pollute the fleet or re-establish itself by syncing.
	if code, message := s.authenticate(r, req.Agent.UUID, body); code != "" {
		s.log.Warn("sync refused", "agent_uuid", req.Agent.UUID, "code", code)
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

	accepted, rejected, err := s.data.Apply(&req, time.Now().UTC(), s.assess)
	if err != nil {
		s.log.Error("sync ingestion failed",
			"agent_uuid", req.Agent.UUID,
			"items", req.TotalItems(),
			"error", err,
		)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the batch could not be persisted; retry it")
		return
	}

	if err := s.refreshDeviceVuln(req.Agent.UUID, time.Now().UTC()); err != nil {
		s.log.Error("vulnerability assessment after sync failed", "device_id", req.Agent.UUID, "error", err)
	}

	s.log.Info("sync ingested",
		"agent_uuid", req.Agent.UUID,
		"agent_version", req.Agent.Version,
		"platform", req.Agent.Platform,
		"arch", req.Agent.Arch,
		"items", len(accepted),
		"rejected", len(rejected),
		"policy_revision", req.Agent.PolicyRevision,
		"queue_depth", req.Queue.Depth,
	)

	now := time.Now().UTC()
	resp := v1.SyncResponse{
		Protocol:   protocol.Current,
		ServerTime: now,
		Accepted:   accepted,
		Rejected:   rejected,
		Sync:       v1.SyncLimits{MaxBatchItems: v1.MaxItemsPerSync},
	}
	if p, ok := s.policyForDevice(req.Agent.UUID); ok {
		resp.Policy = &v1.PolicyRef{
			Revision:      p.Revision,
			SchemaVersion: p.SchemaVersion,
			Signature:     p.Signature,
		}
	}
	// Dispatch only work that is due now; a job outside its window stays pending
	// and is offered on a later sync.
	resp.Jobs = s.data.DueJobs(req.Agent.UUID, now)
	// The approved release is the channel's install pointer, and it is not trust:
	// the agent still requires a verified TUF target and refuses anything that is
	// not exactly this release at this hash (ARCHITECTURE.md §9).
	channel := strings.TrimSpace(req.Agent.Channel)
	if channel == "" {
		channel = store.DefaultChannel
	}
	// The device id is part of the question: a live rollout offers the release
	// only to the devices whose wave has started.
	if rel, ok := s.data.ApprovedRelease(channel, req.Agent.UUID, now); ok {
		resp.Update = &v1.UpdateDirective{
			Channel:   rel.Channel,
			Release:   rel.Version,
			SHA256:    rel.SHA256,
			NotBefore: rel.NotBefore,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
