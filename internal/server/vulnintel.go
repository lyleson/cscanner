package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/protocol"
	"cscanner/internal/store"
	"cscanner/internal/vulnintel"
)

// Vulnerability intelligence: server-side ingestion, local assessment,
// feed health API and finding triage. Agents are unchanged: the server uses
// their reported inventory and patch state to correlate CVEs.

func (s *Server) intelSnapshot() vulnintel.Snapshot { return s.intel.Snapshot() }

func (s *Server) vulnIntelHealth(now time.Time) vulnintel.HealthView {
	return s.intel.Health(now, s.intelMaxAge)
}

// refreshDeviceVuln reassesses one device against the current intelligence
// snapshot. Incomplete inputs or unavailable feeds are recorded as an
// incomplete assessment, which leaves any previous findings in place.
func (s *Server) refreshDeviceVuln(deviceID string, at time.Time) error {
	var device *store.DeviceSummary
	for _, d := range s.data.Devices() {
		if d.UUID == deviceID {
			copyD := d
			device = &copyD
			break
		}
	}
	if device == nil {
		return store.ErrUnknownDevice
	}
	snap := s.intelSnapshot()
	result := vulnintel.Assess(snap, device.Inventory, device.Reported, at, s.intelMaxAge)
	return s.data.ApplyVulnAssessment(deviceID, vulnAssessmentInput(result), at)
}

func vulnAssessmentInput(result vulnintel.Result) store.VulnAssessmentInput {
	in := store.VulnAssessmentInput{
		Complete:       result.Complete,
		AssessedAt:     result.AssessedAt,
		IntelUpdatedAt: result.IntelUpdatedAt,
		Reasons:        append([]string(nil), result.Reasons...),
		Findings:       make([]store.VulnFindingInput, 0, len(result.Findings)),
	}
	for _, d := range result.Findings {
		evidence := make(map[string]string, len(d.Evidence))
		for k, v := range d.Evidence {
			evidence[k] = v
		}
		in.Findings = append(in.Findings, store.VulnFindingInput{
			Identifier: d.Identifier, Severity: d.Severity, ObservedAt: d.ObservedAt,
			Summary: d.Summary, CVSSScore: d.CVSSScore, CVSSVector: d.CVSSVector,
			EPSSScore: d.EPSSScore, EPSSPercentile: d.EPSSPercentile,
			KEV: d.KEV, KEVAdded: d.KEVAdded, KEVDueDate: d.KEVDueDate,
			Evidence: evidence,
		})
	}
	return in
}

func (s *Server) reassessAllVulns(ctx context.Context) error {
	now := time.Now().UTC()
	var firstErr error
	for _, d := range s.data.Devices() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.refreshDeviceVuln(d.UUID, now); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RefreshIntelligence fetches every configured feed and then reassesses every
// device. It is safe to call manually (API or CLI) and from the scheduler.
func (s *Server) RefreshIntelligence(ctx context.Context) (vulnintel.RefreshReport, error) {
	s.intelRefreshMu.Lock()
	defer s.intelRefreshMu.Unlock()
	if s.intelFetcher == nil {
		return vulnintel.RefreshReport{}, errors.New("vulnerability intelligence feeds are not configured")
	}
	report, err := s.intelFetcher.Refresh(ctx)
	if err != nil {
		return report, err
	}
	if err := s.reassessAllVulns(ctx); err != nil {
		return report, err
	}
	return report, nil
}

func (s *Server) startIntelligenceLoop() {
	if s.intelFetcher == nil {
		return
	}
	s.intelStart.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		s.intelCancelMu.Lock()
		s.intelCancel = cancel
		s.intelCancelMu.Unlock()
		go func() {
			refresh := func() {
				// A first full NVD download is about 224 pages at the NVD rate
				// limit, so the scheduled refresh must allow a long initial run.
				rctx, rcancel := context.WithTimeout(ctx, 60*time.Minute)
				defer rcancel()
				report, err := s.RefreshIntelligence(rctx)
				if err != nil {
					s.log.Warn("vulnerability intelligence refresh failed", "error", err)
					return
				}
				s.log.Info("vulnerability intelligence refreshed", "feeds", len(report.Feeds))
			}
			if s.intelSyncStart {
				refresh()
			}
			ticker := time.NewTicker(s.intelInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					refresh()
				}
			}
		}()
	})
}

func (s *Server) stopIntelligenceLoop() {
	s.intelCancelMu.Lock()
	cancel := s.intelCancel
	s.intelCancel = nil
	s.intelCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type vulnIntelView struct {
	Protocol        int                      `json:"protocol"`
	Health          vulnintel.HealthView     `json:"health"`
	FetchConfigured bool                     `json:"fetch_configured"`
	Report          *vulnintel.RefreshReport `json:"refresh,omitempty"`
}

// handleVulnIntel serves feed health, freshness and dataset counts. It is a
// read, so a viewer may use it.
func (s *Server) handleVulnIntel(w http.ResponseWriter, r *http.Request) {
	acct, ok := operatorFrom(r.Context())
	if !ok {
		s.challengeOperator(w, r)
		return
	}
	if !s.allowFleetRead(w, r, acct, "vulnerability intelligence health") {
		return
	}
	writeJSON(w, http.StatusOK, vulnIntelView{
		Protocol:        protocol.Current,
		Health:          s.vulnIntelHealth(time.Now().UTC()),
		FetchConfigured: s.intelFetcher != nil,
	})
}

// handleVulnIntelRefresh forces a feed refresh and reassessment now. It is an
// administrative action and is audited.
func (s *Server) handleVulnIntelRefresh(w http.ResponseWriter, r *http.Request) {
	operator, ok := s.requireFleetAdmin(w, r, audit.ActionVulnIntelRefresh, "all feeds")
	if !ok {
		return
	}
	if s.intelFetcher == nil {
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionVulnIntelRefresh, Target: "all feeds",
			Outcome: audit.OutcomeFailed, Detail: "no vulnerability feed fetcher is configured",
		})
		writeError(w, http.StatusServiceUnavailable, protocol.CodeNotImplemented,
			"vulnerability intelligence feeds are not configured on this server")
		return
	}
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor: operator.Username, Role: string(operator.Role),
		Action: audit.ActionVulnIntelRefresh, Target: "all feeds",
		Outcome: audit.OutcomeAllowed, Detail: "manual refresh",
	}) {
		return
	}
	if rc := http.NewResponseController(w); rc != nil {
		// The initial full NVD sync can take many minutes without an API key;
		// extend this response's write deadline past the server default.
		_ = rc.SetWriteDeadline(time.Now().Add(61 * time.Minute))
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Minute)
	defer cancel()
	report, err := s.RefreshIntelligence(ctx)
	if err != nil {
		s.log.Error("manual vulnerability intelligence refresh failed", "error", err)
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionVulnIntelRefresh, Target: "all feeds",
			Outcome: audit.OutcomeFailed, Detail: err.Error(),
		})
		writeError(w, http.StatusBadGateway, protocol.CodeInternalError,
			"the vulnerability feed refresh did not complete; health reports the failing feed")
		return
	}
	writeJSON(w, http.StatusOK, vulnIntelView{
		Protocol:        protocol.Current,
		Health:          s.vulnIntelHealth(time.Now().UTC()),
		FetchConfigured: true,
		Report:          &report,
	})
}

type triageFindingRequest struct {
	DeviceID   string `json:"device_id"`
	Identifier string `json:"identifier"`
	Action     string `json:"action"`
	Note       string `json:"note,omitempty"`
}

type triageFindingResponse struct {
	Protocol int           `json:"protocol"`
	Finding  store.Finding `json:"finding"`
}

// handleTriageFinding changes a vulnerability finding's lifecycle state:
// acknowledge, exception (accepted risk) or reopen. It requires an admin and is
// recorded before the change is applied.
func (s *Server) handleTriageFinding(w http.ResponseWriter, r *http.Request) {
	var req triageFindingRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	identifier := strings.ToUpper(strings.TrimSpace(req.Identifier))
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if deviceID == "" || identifier == "" {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, "device_id and identifier are required")
		return
	}
	switch action {
	case "acknowledge", "exception", "reopen":
	default:
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			`action must be "acknowledge", "exception" or "reopen"`)
		return
	}
	target := deviceID + "/" + identifier
	operator, ok := s.requireAdmin(w, r, audit.ActionFindingTriage, target)
	if !ok {
		return
	}
	if !s.deviceAdminScope(w, r, operator, audit.ActionFindingTriage, target, deviceID) {
		return
	}
	detail := action
	if note := strings.TrimSpace(req.Note); note != "" {
		detail += ": " + note
	}
	if !s.auditOrRefuse(w, r, audit.Event{
		Actor: operator.Username, Role: string(operator.Role),
		Action: audit.ActionFindingTriage, Target: target,
		Outcome: audit.OutcomeAllowed, Detail: detail,
	}) {
		return
	}
	finding, err := s.data.TriageVulnFinding(deviceID, identifier, action, operator.Username, req.Note, time.Now().UTC())
	if err != nil {
		outcome := audit.OutcomeFailed
		status, code, message := http.StatusInternalServerError, protocol.CodeInternalError,
			"the finding could not be updated; retry"
		switch {
		case errors.Is(err, store.ErrUnknownDevice):
			status, code, message = http.StatusNotFound, protocol.CodeUnknownDevice, "no device has that id"
		case errors.Is(err, store.ErrUnknownFinding):
			status, code, message = http.StatusNotFound, protocol.CodeUnknownFinding, "that vulnerability finding is not on this device"
		case errors.Is(err, store.ErrInvalidTriage):
			status, code, message = http.StatusConflict, protocol.CodeSchemaInvalid, err.Error()
		}
		s.appendAudit(w, r, audit.Event{
			Actor: operator.Username, Role: string(operator.Role),
			Action: audit.ActionFindingTriage, Target: target,
			Outcome: outcome, Detail: message,
		})
		writeError(w, status, code, message)
		return
	}
	writeJSON(w, http.StatusOK, triageFindingResponse{Protocol: protocol.Current, Finding: finding})
}
