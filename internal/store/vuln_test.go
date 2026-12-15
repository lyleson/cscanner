package store

import (
	"errors"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

func vulnInput(complete bool, at time.Time, ids ...string) VulnAssessmentInput {
	in := VulnAssessmentInput{Complete: complete, AssessedAt: at, IntelUpdatedAt: at, Reasons: []string{"feed_unavailable"}}
	for _, id := range ids {
		in.Findings = append(in.Findings, VulnFindingInput{
			Identifier: id, Severity: v1.SeverityHigh, ObservedAt: at,
			Summary: "test issue", CVSSScore: 8.1,
			KEV: true, KEVAdded: "2026-01-01", EPSSScore: 0.31, EPSSPercentile: 0.9,
			Evidence: map[string]string{"packages": "openssl", "fixed": "3.0.13-1"},
		})
	}
	if complete {
		in.Reasons = nil
	}
	return in
}

func TestVulnFindingLifecyclePersistsAndKeepsIncompleteFindings(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	id := "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab"

	// Detect CVE-A and CVE-B.
	if err := s.ApplyVulnAssessment(id, vulnInput(true, now, "CVE-2026-0001", "CVE-2026-0002"), now); err != nil {
		t.Fatalf("ApplyVulnAssessment detect: %v", err)
	}
	d := s.Devices()[0]
	if d.Vuln == nil || !d.Vuln.Complete || d.Vuln.OpenCount != 2 || d.OpenFindings != 3 {
		t.Fatalf("after detection: vuln=%+v open=%d, want 2 open CVEs plus the agent finding", d.Vuln, d.OpenFindings)
	}
	if len(d.Findings) < 3 {
		t.Fatalf("findings not merged into the device view: %+v", d.Findings)
	}

	// Acknowledge then accept risk (exception). Acknowledged still counts open;
	// an exception does not.
	if _, err := s.TriageVulnFinding(id, "cve-2026-0001", "acknowledge", "alice", "change ticket 42", now.Add(time.Minute)); err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	f := findVuln(s.Devices()[0], "CVE-2026-0001")
	if !f.Acknowledged || f.State != v1.FindingOpen || f.Note != "change ticket 42" || f.AcknowledgedBy != "alice" {
		t.Errorf("acknowledged finding = %+v", f)
	}
	if _, err := s.TriageVulnFinding(id, "CVE-2026-0001", "exception", "alice", "mitigated by firewall", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("exception: %v", err)
	}
	if f := findVuln(s.Devices()[0], "CVE-2026-0001"); f.State != v1.FindingException {
		t.Errorf("exception finding state = %q, want %q", f.State, v1.FindingException)
	}
	if got := s.Devices()[0].OpenFindings; got != 2 {
		// One open vuln (CVE-B) plus the one agent finding; the exception does not count.
		t.Errorf("open findings after exception = %d, want 2", got)
	}

	// A complete assessment with no findings resolves both; the exception and
	// acknowledgement history stay on the record.
	later := now.Add(time.Hour)
	if err := s.ApplyVulnAssessment(id, vulnInput(true, later), later); err != nil {
		t.Fatalf("ApplyVulnAssessment resolve: %v", err)
	}
	f = findVuln(s.Devices()[0], "CVE-2026-0001")
	if f.State != v1.FindingResolved || f.ResolvedAt == nil || !f.ResolvedAt.Equal(later) {
		t.Errorf("resolved finding = %+v, want resolved_at %v", f, later)
	}
	if f.Note != "mitigated by firewall" || f.AcknowledgedBy != "alice" {
		t.Errorf("triage history lost on resolution: %+v", f)
	}
	if got := s.Devices()[0].Vuln.OpenCount; got != 0 {
		t.Errorf("open count after complete clean assessment = %d, want 0", got)
	}

	// A CVE detected again reopens with first_seen preserved and reopen count 1.
	reopenAt := now.Add(2 * time.Hour)
	if err := s.ApplyVulnAssessment(id, vulnInput(true, reopenAt, "CVE-2026-0001"), reopenAt); err != nil {
		t.Fatalf("ApplyVulnAssessment reopen: %v", err)
	}
	f = findVuln(s.Devices()[0], "CVE-2026-0001")
	if f.State != v1.FindingOpen || f.Reopens != 1 || f.ResolvedAt != nil || !f.FirstSeen.Equal(now) || !f.LastSeen.Equal(reopenAt) {
		t.Errorf("reopened finding = %+v, want open, reopens=1, first_seen preserved", f)
	}
	if !f.KEV || f.CVSSScore != 8.1 || f.EPSSScore != 0.31 || f.Evidence["packages"] != "openssl" {
		t.Errorf("enrichment lost: %+v", f)
	}

	// An incomplete assessment keeps the finding open and records why it could
	// not be judged; it never resolves anything or reads as clean.
	incompleteAt := now.Add(3 * time.Hour)
	if err := s.ApplyVulnAssessment(id, vulnInput(false, incompleteAt), incompleteAt); err != nil {
		t.Fatalf("ApplyVulnAssessment incomplete: %v", err)
	}
	d = s.Devices()[0]
	if d.Vuln.Complete || len(d.Vuln.Reasons) == 0 || d.Vuln.OpenCount != 1 {
		t.Errorf("incomplete assessment = %+v", d.Vuln)
	}
	if f := findVuln(d, "CVE-2026-0001"); f.State != v1.FindingOpen {
		t.Errorf("incomplete assessment changed finding state to %q", f.State)
	}
	if d.OpenFindings != 2 {
		t.Errorf("open findings after incomplete assessment = %d, want the retained CVE and agent finding", d.OpenFindings)
	}

	// Reload from disk: lifecycle and enrichment must survive.
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rd := reopened.Devices()[0]
	f = findVuln(rd, "CVE-2026-0001")
	if f.State != v1.FindingOpen || f.Reopens != 1 || !f.KEV || f.Note == "" || rd.Vuln == nil || rd.Vuln.Complete {
		t.Errorf("reopened finding = %+v, vuln = %+v", f, rd.Vuln)
	}
}

func TestTriageRejectsUnknownOrInvalidActions(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if _, _, err := s.Apply(testRequest(), now, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	id := "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab"
	if err := s.ApplyVulnAssessment(id, vulnInput(true, now, "CVE-2026-0001"), now); err != nil {
		t.Fatalf("ApplyVulnAssessment: %v", err)
	}
	if _, err := s.TriageVulnFinding("missing-device", "CVE-2026-0001", "acknowledge", "a", "", now); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("unknown device error = %v, want ErrUnknownDevice", err)
	}
	if _, err := s.TriageVulnFinding(id, "CVE-2026-9999", "acknowledge", "a", "", now); !errors.Is(err, ErrUnknownFinding) {
		t.Errorf("unknown finding error = %v, want ErrUnknownFinding", err)
	}
	if _, err := s.TriageVulnFinding(id, "CVE-2026-0001", "delete", "a", "", now); !errors.Is(err, ErrInvalidTriage) {
		t.Errorf("bad action error = %v, want ErrInvalidTriage", err)
	}
	if err := s.ApplyVulnAssessment(id, vulnInput(true, now.Add(time.Hour)), now.Add(time.Hour)); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if _, err := s.TriageVulnFinding(id, "CVE-2026-0001", "acknowledge", "a", "", now); !errors.Is(err, ErrInvalidTriage) {
		t.Errorf("acknowledge resolved error = %v, want ErrInvalidTriage", err)
	}
	if f, err := s.TriageVulnFinding(id, "CVE-2026-0001", "reopen", "a", "rechecked", now.Add(2*time.Hour)); err != nil || f.State != v1.FindingOpen || f.Reopens != 1 {
		t.Errorf("manual reopen = %+v, %v; want open with reopen counted", f, err)
	}
}

func findVuln(d DeviceSummary, id string) Finding {
	for _, f := range d.Findings {
		if f.Source == v1.SourceVuln && f.Identifier == id {
			return f
		}
	}
	return Finding{}
}
