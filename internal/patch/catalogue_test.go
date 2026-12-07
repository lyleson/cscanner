package patch

import (
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

var assessmentTime = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func newCatalogue(t *testing.T, entries []Entry, baselines []Baseline) *Catalogue {
	t.Helper()
	c := &Catalogue{Version: "test-1", Entries: entries, Baselines: baselines}
	if err := c.prepare(); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	return c
}

func state(installed, missing []string) *v1.PatchState {
	return &v1.PatchState{
		ItemID:      "p-1",
		Kind:        v1.PatchKindKB,
		CollectedAt: assessmentTime,
		OS:          &v1.OSInfo{Name: "Windows Server 2022 Standard", Release: "21H2", Build: "20348", Revision: "2500"},
		Products:    []string{"Windows Server 2022 Standard 21H2"},
		Installed:   installed,
		Missing:     missing,
		Complete:    true,
	}
}

func identifiers(v *Verdict) []string {
	out := make([]string, 0, len(v.Findings))
	for _, f := range v.Findings {
		out = append(out, f.Identifier)
	}
	return out
}

func has(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// A cumulative update satisfies everything it supersedes, transitively. Missing
// this is the bug that makes a fully patched server look stale.
func TestAssessTreatsInstalledSuccessorAsSatisfied(t *testing.T) {
	c := newCatalogue(t, []Entry{
		{ID: "KB1"},
		{ID: "KB2", Supersedes: []string{"KB1"}},
		{ID: "KB3", Supersedes: []string{"KB2"}},
	}, nil)

	v := c.Assess(state([]string{"KB3"}, nil), assessmentTime)
	if len(v.Findings) != 0 {
		t.Fatalf("findings = %v, want none for a satisfied chain", identifiers(v))
	}
}

func TestAssessCollapsesClusterToResolvingUpdate(t *testing.T) {
	c := newCatalogue(t, []Entry{
		{ID: "KB5044277", CVEs: []string{"CVE-2024-0001"}, Severity: v1.SeverityMedium},
		{ID: "KB5044281", Supersedes: []string{"KB5044277"}, Classification: "Critical Updates", Severity: v1.SeverityLow},
	}, nil)

	v := c.Assess(state([]string{"KB5034439"}, []string{"KB5044277", "KB5044281"}), assessmentTime)
	if len(v.Findings) != 1 {
		t.Fatalf("findings = %v, want one per cluster", identifiers(v))
	}
	f := v.Findings[0]
	if f.Identifier != "KB:KB5044281" {
		t.Errorf("identifier = %q, want the update that resolves the cluster", f.Identifier)
	}
	if f.Severity != v1.SeverityCritical {
		t.Errorf("severity = %q, want the classification floor applied", f.Severity)
	}
	if got := f.Evidence["superseded_chain"]; got != "KB5044277,KB5044281" {
		t.Errorf("superseded_chain = %q, want the ascending chain", got)
	}
	if f.Evidence["cves"] != "CVE-2024-0001" {
		t.Errorf("cves = %q, want the cluster's CVEs", f.Evidence["cves"])
	}
	if len(v.Outstanding) != 1 || v.Outstanding[0] != "KB:KB5044281" {
		t.Errorf("outstanding = %v, want the resolving update", v.Outstanding)
	}
	if f.Evidence["catalogue_version"] != "test-1" {
		t.Errorf("catalogue_version = %q, want the version that judged the finding", f.Evidence["catalogue_version"])
	}
}

func TestAssessIgnoresOutOfScopeProducts(t *testing.T) {
	c := newCatalogue(t, []Entry{
		{ID: "KB10", Products: []string{"Windows 11 23H2"}},
		{ID: "KB20", Products: []string{"Windows Server 2022 Standard 21H2"}},
	}, nil)

	v := c.Assess(state([]string{"KB1"}, nil), assessmentTime)
	if len(v.Findings) != 1 || v.Findings[0].Identifier != "KB:KB20" {
		t.Errorf("findings = %v, want only the in-scope update", identifiers(v))
	}
}

// A package entry is not an applicable update for a KB report: the namespace is
// part of the scope, so one device never inherits another platform's updates.
func TestAssessSeparatesIdentifierNamespaces(t *testing.T) {
	c := newCatalogue(t, []Entry{
		{ID: "KB10"},
		{ID: "openssl", Kind: v1.PatchKindPackage},
	}, nil)

	v := c.Assess(state(nil, nil), assessmentTime)
	ids := identifiers(v)
	if len(ids) != 1 || ids[0] != "KB:KB10" {
		t.Errorf("findings = %v, want only the KB-namespace update", ids)
	}
}

func TestAssessReportsMissedPatchCycle(t *testing.T) {
	baseline := Baseline{
		OSProduct:       "Windows Server 2022",
		OSRelease:       "21H2",
		MinimumBuild:    20348,
		MinimumRevision: 3000,
		CycleAt:         time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		Track:           "LTSC",
	}
	c := newCatalogue(t, nil, []Baseline{baseline})

	v := c.Assess(state(nil, nil), assessmentTime)
	if len(v.Findings) != 1 || v.Findings[0].Identifier != "BASELINE:21H2:2026-11-01" {
		t.Fatalf("findings = %v, want the missed patch cycle", identifiers(v))
	}
	if v.Findings[0].Evidence["expected_build"] != "20348.3000" {
		t.Errorf("evidence = %v, want the expected build", v.Findings[0].Evidence)
	}
	if v.Findings[0].Evidence["catalogue_version"] != "test-1" {
		t.Errorf("catalogue_version = %q, want the version that judged the finding", v.Findings[0].Evidence["catalogue_version"])
	}
	if v.ExpectedBuild != "20348.3000" {
		t.Errorf("expected_build = %q", v.ExpectedBuild)
	}

	newer := state(nil, nil)
	newer.OS.Revision = "3000"
	if v := c.Assess(newer, assessmentTime); len(v.Findings) != 0 {
		t.Errorf("findings = %v, want none at the baseline", identifiers(v))
	}
}

func TestAssessReportsCatalogueGap(t *testing.T) {
	c := newCatalogue(t, nil, nil)
	v := c.Assess(state(nil, nil), assessmentTime)
	if !has(noticeCodes(v), NoticeCatalogueGap) {
		t.Errorf("notices = %v, want %q for a release with no baseline", noticeCodes(v), NoticeCatalogueGap)
	}
	if !v.Complete {
		t.Error("complete = false: the update part was still assessable")
	}

	empty := Empty().Assess(state(nil, nil), assessmentTime)
	if empty.Complete || !has(noticeCodes(empty), NoticeCatalogueGap) {
		t.Errorf("empty catalogue verdict = %+v, want an explicit gap and no verdict", empty)
	}
}

func TestAssessIncompleteIsNotClean(t *testing.T) {
	c := newCatalogue(t, []Entry{{ID: "KB10"}}, nil)
	s := state(nil, nil)
	s.Complete = false
	s.IncompleteReasons = []string{"wua_search_failed"}

	v := c.Assess(s, assessmentTime)
	if v.Complete {
		t.Error("complete = true for a failed search")
	}
	if len(v.Findings) != 0 {
		t.Errorf("findings = %v, want none from an incomplete assessment", identifiers(v))
	}
	if !has(noticeCodes(v), NoticeAssessmentIncomplete) {
		t.Errorf("notices = %v, want %q", noticeCodes(v), NoticeAssessmentIncomplete)
	}
}

func TestAssessAggregatesUnsupportedOS(t *testing.T) {
	c := newCatalogue(t, []Entry{
		{ID: "KB1", Severity: v1.SeverityCritical, CVEs: []string{"CVE-2024-0001"}},
		{ID: "KB2", Severity: v1.SeverityHigh, CVEs: []string{"CVE-2024-0002"}},
	}, []Baseline{
		{
			OSRelease:    "21H2",
			MinimumBuild: 20348,
			SupportEnd:   time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC),
		},
	})

	v := c.Assess(state(nil, nil), assessmentTime)
	ids := identifiers(v)
	if len(ids) != 2 || !has(ids, "EOL:21H2") || !has(ids, "os_unsupported_unpatched") {
		t.Fatalf("findings = %v, want the OS facts and no per-CVE list", ids)
	}
	for _, f := range v.Findings {
		if f.Identifier == "os_unsupported_unpatched" && f.Severity != v1.SeverityCritical {
			t.Errorf("aggregated severity = %q, want the highest of the aggregated findings", f.Severity)
		}
	}
}

func TestLoadRejectsBadCatalogue(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"missing version", `{"entries": []}`},
		{"duplicate id", `{"catalogue_version": "1", "entries": [{"id": "KB1"}, {"id": "KB1"}]}`},
		{"unknown field", `{"catalogue_version": "1", "entries": [{"id": "KB1", "sevverity": "high"}]}`},
		{"invalid kind", `{"catalogue_version": "1", "entries": [{"id": "KB1", "kind": "driver"}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(strings.NewReader(tc.doc)); err == nil {
				t.Fatal("Load accepted an invalid catalogue")
			}
		})
	}
}

func noticeCodes(v *Verdict) []string {
	out := make([]string, 0, len(v.Notices))
	for _, n := range v.Notices {
		out = append(out, n.Code)
	}
	return out
}
