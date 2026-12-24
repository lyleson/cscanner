package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// syncFindings performs one sync that reports the given agent findings.
func syncFindings(t *testing.T, srv *httptest.Server, uuid string, findings []v1.Finding) {
	t.Helper()
	body, err := json.Marshal(v1.SyncRequest{
		Protocol: v1.Version,
		Agent: v1.AgentInfo{
			UUID: uuid, Version: "0.4.0", Platform: "windows", Arch: "amd64", Channel: "stable",
		},
		SentAt:   time.Now().UTC(),
		Findings: findings,
	})
	if err != nil {
		t.Fatalf("encoding the sync request: %v", err)
	}
	resp, err := http.Post(srv.URL+v1.PathSync, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sync status = %d, want 200", resp.StatusCode)
	}
}

// The export serves the merged findings read-only, as JSON and CSV, to either
// role, and reading it writes no audit record.
func TestFindingsExportServesJSONAndCSV(t *testing.T) {
	srv, s, path := newOperatorServerWith(t)
	at := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)
	syncFindings(t, srv, "device-a", []v1.Finding{{
		ItemID: "f-1", Source: v1.SourcePatch, Identifier: "KB5044277",
		Severity: v1.SeverityCritical, ObservedAt: at, State: v1.FindingOpen,
	}})
	if err := s.data.ApplyVulnAssessment("device-a", store.VulnAssessmentInput{
		Complete: true, AssessedAt: at,
		Findings: []store.VulnFindingInput{{
			Identifier: "CVE-2026-0001", Severity: v1.SeverityHigh,
			ObservedAt: at, Summary: "=1+1",
		}},
	}, at); err != nil {
		t.Fatalf("ApplyVulnAssessment: %v", err)
	}
	if _, err := s.data.TriageVulnFinding("device-a", "CVE-2026-0001", "acknowledge",
		testAdminUser, "=cmd|' /C calc'!A0", at.Add(time.Minute)); err != nil {
		t.Fatalf("TriageVulnFinding: %v", err)
	}

	for name, headers := range map[string]map[string]string{
		"admin":  adminAuth(),
		"viewer": viewerAuth(),
	} {
		resp, body := getWith(t, srv, v1.PathFindingsExport, headers)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200; body: %s", name, resp.StatusCode, body)
		}
		var view v1.FindingsExportView
		if err := json.Unmarshal(body, &view); err != nil {
			t.Fatalf("%s: decoding the view: %v; body: %s", name, err, body)
		}
		if len(view.Findings) != 2 {
			t.Fatalf("%s: findings = %+v, want the agent and the vulnerability finding", name, view.Findings)
		}
		if view.Findings[0].DeviceID != "device-a" || view.Findings[0].Source != v1.SourcePatch || view.Findings[0].Identifier != "KB5044277" {
			t.Errorf("%s: first finding = %+v", name, view.Findings[0])
		}
		if view.Findings[1].Source != v1.SourceVuln || view.Findings[1].Identifier != "CVE-2026-0001" ||
			!view.Findings[1].Acknowledged || view.Findings[1].Note == "" || view.Findings[1].Summary != "=1+1" {
			t.Errorf("%s: second finding = %+v, want the enriched acknowledged CVE", name, view.Findings[1])
		}
		if view.ExportedAt.IsZero() {
			t.Errorf("%s: exported_at is empty", name)
		}
	}

	// CSV carries the same rows with a stable header and the formula-like
	// cells neutralised so a spreadsheet shows them as text.
	resp, body := getWith(t, srv, v1.PathFindingsExport+"?format=csv", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csv status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("csv content type = %q, want text/csv", ct)
	}
	rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parsing csv: %v\n%s", err, body)
	}
	if len(rows) != 3 {
		t.Fatalf("csv rows = %d, want a header and two findings:\n%s", len(rows), body)
	}
	if got, want := strings.Join(rows[0], ","), strings.Join(findingsExportColumns, ","); got != want {
		t.Errorf("csv header = %q, want %q", got, want)
	}
	noteCol := columnIndex(rows[0], "note")
	summaryCol := columnIndex(rows[0], "summary")
	if rows[2][noteCol] != "'=cmd|' /C calc'!A0" {
		t.Errorf("csv note = %q, want the formula-prefixed note", rows[2][noteCol])
	}
	if rows[2][summaryCol] != "'=1+1" {
		t.Errorf("csv summary = %q, want the formula-prefixed summary", rows[2][summaryCol])
	}

	if records := readTrail(t, path); len(records) != 0 {
		t.Errorf("the trail has %d records after reads, want 0: reading must not record", len(records))
	}

	// A mistyped format or an unknown parameter is refused rather than guessed.
	for _, query := range []string{"?format=xml", "?formt=json"} {
		resp, body := getWith(t, srv, v1.PathFindingsExport+query, viewerAuth())
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400; body: %s", query, resp.StatusCode, body)
		}
	}
	// Without credentials nothing is served.
	if resp, body := getWith(t, srv, v1.PathFindingsExport, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	} else if strings.Contains(string(body), "KB5044277") {
		t.Error("the refusal leaked findings")
	}
}

// A scoped account exports only the findings of the devices it may see.
func TestFindingsExportIsScopedToTheAccount(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)
	at := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)
	for _, id := range []string{"device-ring-a", "device-ring-b"} {
		syncFindings(t, srv, id, []v1.Finding{{
			ItemID: "f-" + id, Source: v1.SourceConfig, Identifier: "CFG:TEST",
			Severity: v1.SeverityMedium, ObservedAt: at, State: v1.FindingOpen,
		}})
	}
	for id, group := range map[string]string{"device-ring-a": "ring-a", "device-ring-b": "ring-b"} {
		if _, err := s.data.SetDeviceGroup(id, group); err != nil {
			t.Fatalf("SetDeviceGroup(%s): %v", id, err)
		}
	}

	resp, body := getWith(t, srv, v1.PathFindingsExport, scopedViewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	var view v1.FindingsExportView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("decoding the view: %v", err)
	}
	if len(view.Findings) != 1 || view.Findings[0].DeviceID != "device-ring-a" {
		t.Fatalf("scoped findings = %+v, want only device-ring-a", view.Findings)
	}
	if strings.Contains(string(body), "device-ring-b") {
		t.Error("the scoped export named a device outside the account's scope")
	}
}

func columnIndex(header []string, name string) int {
	for i, h := range header {
		if h == name {
			return i
		}
	}
	return -1
}
