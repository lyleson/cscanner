package store

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// Vulnerability assessment lifecycle and operator triage.

// VulnAssessment records whether the last vulnerability correlation could be
// made, and why not when it could not.
type VulnAssessment struct {
	Complete       bool      `json:"complete"`
	AssessedAt     time.Time `json:"assessed_at,omitempty"`
	IntelUpdatedAt time.Time `json:"intel_updated_at,omitempty"`
	Reasons        []string  `json:"reasons,omitempty"`
	FindingsCount  int       `json:"findings_count"`
	OpenCount      int       `json:"open_count"`
	ResolvedCount  int       `json:"resolved_count"`
}

// VulnFindingInput is one detected CVE from the intelligence assessment.
type VulnFindingInput struct {
	Identifier     string
	Severity       v1.Severity
	ObservedAt     time.Time
	Summary        string
	CVSSScore      float64
	CVSSVector     string
	EPSSScore      float64
	EPSSPercentile float64
	KEV            bool
	KEVAdded       string
	KEVDueDate     string
	Evidence       map[string]string
}

// VulnAssessmentInput is the complete result of one device assessment.
type VulnAssessmentInput struct {
	Complete       bool
	AssessedAt     time.Time
	IntelUpdatedAt time.Time
	Reasons        []string
	Findings       []VulnFindingInput
}

// ErrUnknownFinding is returned when triage names a finding a device does not hold.
var ErrUnknownFinding = errors.New("finding not found on device")

// ErrInvalidTriage is returned for an unknown triage action or a triage change
// that does not apply to the finding's lifecycle state.
var ErrInvalidTriage = errors.New("invalid finding triage")

// ApplyVulnAssessment records a vulnerability assessment for one device.
//
// When in.Complete is false the previous findings and their lifecycle are kept
// untouched; only the assessment status and reasons are updated. An incomplete
// assessment therefore can never resolve an open vulnerability or present the
// endpoint as clean. When in.Complete is true, detected findings are upserted
// with first_seen preservation, disappeared open findings move to resolved with
// resolved_at, and a previously resolved CVE that is detected again reopens
// with its reopen count increased.
func (s *Store) ApplyVulnAssessment(deviceID string, in VulnAssessmentInput, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.state.Devices[deviceID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
	}
	var previous *Device
	if s.dir != "" {
		var err error
		if previous, err = cloneDevice(dev); err != nil {
			return err
		}
	}
	applyVulnAssessmentToDevice(dev, in, at)

	if s.dir == "" {
		return nil
	}
	if err := s.persist(); err != nil {
		if previous != nil {
			s.state.Devices[deviceID] = previous
		}
		return err
	}
	return nil
}

// applyVulnAssessmentToDevice records an assessment on one device record. Both
// store implementations use it, so the JSON document and PostgreSQL keep the
// same lifecycle rules.
func applyVulnAssessmentToDevice(dev *Device, in VulnAssessmentInput, at time.Time) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	at = at.UTC()
	meta := VulnAssessment{
		Complete:       in.Complete,
		AssessedAt:     at,
		IntelUpdatedAt: in.IntelUpdatedAt,
		Reasons:        append([]string(nil), in.Reasons...),
	}
	if in.Complete {
		next := reconcileVulnFindings(dev.VulnFindings, in.Findings, at)
		dev.VulnFindings = next
		for _, f := range next {
			switch f.State {
			case v1.FindingOpen:
				meta.OpenCount++
			case v1.FindingResolved:
				meta.ResolvedCount++
			}
		}
		meta.FindingsCount = len(in.Findings)
	} else if dev.Vuln != nil {
		// Counts describe the retained findings, not a fabricated clean result.
		meta.FindingsCount = dev.Vuln.FindingsCount
		for _, f := range dev.VulnFindings {
			switch f.State {
			case v1.FindingOpen:
				meta.OpenCount++
			case v1.FindingResolved:
				meta.ResolvedCount++
			}
		}
	}
	dev.Vuln = &meta
}

func reconcileVulnFindings(existing []Finding, detected []VulnFindingInput, at time.Time) []Finding {
	old := make(map[string]Finding, len(existing))
	for _, f := range existing {
		old[strings.ToUpper(f.Identifier)] = f
	}
	seen := make(map[string]struct{}, len(detected))
	next := make([]Finding, 0, len(existing)+len(detected))
	for _, in := range detected {
		id := strings.ToUpper(strings.TrimSpace(in.Identifier))
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		observed := in.ObservedAt
		if observed.IsZero() {
			observed = at
		}
		f := Finding{
			Source:         v1.SourceVuln,
			Identifier:     id,
			Severity:       in.Severity,
			State:          v1.FindingOpen,
			FirstSeen:      observed,
			LastSeen:       observed,
			Evidence:       in.Evidence,
			Summary:        in.Summary,
			CVSSScore:      in.CVSSScore,
			CVSSVector:     in.CVSSVector,
			EPSSScore:      in.EPSSScore,
			EPSSPercentile: in.EPSSPercentile,
			KEV:            in.KEV,
			KEVAdded:       in.KEVAdded,
			KEVDueDate:     in.KEVDueDate,
		}
		if prev, ok := old[id]; ok {
			f.FirstSeen = prev.FirstSeen
			f.ResolvedAt = nil
			f.Acknowledged = prev.Acknowledged
			f.AcknowledgedAt = prev.AcknowledgedAt
			f.AcknowledgedBy = prev.AcknowledgedBy
			f.Note = prev.Note
			f.Reopens = prev.Reopens
			switch {
			case prev.State == v1.FindingResolved:
				f.State = v1.FindingOpen
				f.Reopens++
			case prev.State == v1.FindingException:
				f.State = v1.FindingException
			default:
				f.State = v1.FindingOpen
			}
		}
		next = append(next, f)
	}
	for _, prev := range existing {
		id := strings.ToUpper(prev.Identifier)
		if _, ok := seen[id]; ok {
			continue
		}
		if prev.State != v1.FindingResolved {
			prev.State = v1.FindingResolved
			resolved := at
			prev.ResolvedAt = &resolved
		}
		next = append(next, prev)
	}
	sort.Slice(next, func(i, j int) bool {
		if next[i].Identifier == next[j].Identifier {
			return next[i].State < next[j].State
		}
		return next[i].Identifier < next[j].Identifier
	})
	return next
}

// TriageVulnFinding changes the operator-visible lifecycle of one detected CVE.
// Actions: acknowledge (keep open, record acknowledgement and note), exception
// (accepted risk, excluded from open count), reopen (return to open). Resolved
// findings can be reopened by hand; a fresh detection also reopens them.
func (s *Store) TriageVulnFinding(deviceID, identifier, action, actor, note string, at time.Time) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.state.Devices[deviceID]
	if !ok {
		return Finding{}, fmt.Errorf("%w: %s", ErrUnknownDevice, deviceID)
	}
	f, previous, idx, err := triageOnDevice(dev, identifier, action, actor, note, at)
	if err != nil {
		return Finding{}, err
	}
	if s.dir == "" {
		return f, nil
	}
	if err := s.persist(); err != nil {
		dev.VulnFindings[idx] = previous
		return Finding{}, err
	}
	return f, nil
}

// triageOnDevice applies one operator triage action to a device record and
// returns the updated finding, its previous value and its index in
// dev.VulnFindings, so a failed write can put the previous value back.
func triageOnDevice(dev *Device, identifier, action, actor, note string, at time.Time) (Finding, Finding, int, error) {
	id := strings.ToUpper(strings.TrimSpace(identifier))
	idx := -1
	for i := range dev.VulnFindings {
		if strings.ToUpper(dev.VulnFindings[i].Identifier) == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Finding{}, Finding{}, -1, fmt.Errorf("%w: %s on %s", ErrUnknownFinding, id, dev.UUID)
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	at = at.UTC()
	f := dev.VulnFindings[idx]
	previous := f
	note = strings.TrimSpace(note)
	if len(note) > 500 {
		note = note[:500]
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "acknowledge":
		if f.State == v1.FindingResolved {
			return Finding{}, Finding{}, -1, fmt.Errorf("%w: a resolved finding is reopened, not acknowledged", ErrInvalidTriage)
		}
		f.State = v1.FindingOpen
		f.Acknowledged = true
		f.AcknowledgedAt = &at
		f.AcknowledgedBy = actor
		f.ResolvedAt = nil
		if note != "" {
			f.Note = note
		}
	case "exception":
		f.State = v1.FindingException
		f.Acknowledged = false
		f.AcknowledgedAt = &at
		f.AcknowledgedBy = actor
		f.ResolvedAt = nil
		if note != "" {
			f.Note = note
		}
	case "reopen":
		if f.State == v1.FindingResolved {
			f.Reopens++
			f.ResolvedAt = nil
		}
		f.State = v1.FindingOpen
		f.Acknowledged = false
		f.AcknowledgedAt = nil
		f.AcknowledgedBy = ""
		if note != "" {
			f.Note = note
		}
	default:
		return Finding{}, Finding{}, -1, fmt.Errorf("%w: action %q (want acknowledge, exception or reopen)", ErrInvalidTriage, action)
	}
	dev.VulnFindings[idx] = f
	return f, previous, idx, nil
}
