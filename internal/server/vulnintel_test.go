package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cscanner/internal/store"
	"cscanner/internal/vulnintel"
)

func TestVulnerabilityIntelligenceEndToEndServerConsoleAndTriage(t *testing.T) {
	clock := time.Now().UTC().Truncate(time.Second)
	var failNVD atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		if failNVD.Load() {
			http.Error(w, "nvd down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0001","published":"2024-01-01T00:00:00Z","lastModified":"2026-12-10T00:00:00Z","descriptions":[{"lang":"en","value":"OpenSSL issue"}],"metrics":{"cvssMetricV31":[{"cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}`))
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"OpenSSL","product":"OpenSSL","vulnerabilityName":"OpenSSL RCE","dateAdded":"2024-01-10","dueDate":"2024-02-10","requiredAction":"Patch","knownRansomwareCampaignUse":"Known"}]}`))
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cve,epss,percentile\nCVE-2024-0001,0.42000,0.97000\n"))
	})
	mux.HandleFunc("/vendor", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vendor":"ubuntu","advisories":[{"id":"USN-1001-1","os":["ubuntu"],"fixed_versions":{"24.04":"3.0.13-1ubuntu1"},"package":"openssl","cves":["CVE-2024-0001"],"severity":"high","published":"2024-01-15T00:00:00Z"}]}`))
	})
	feeds := httptest.NewServer(mux)
	defer feeds.Close()

	intel := vulnintel.NewMemory()
	fetcher := &vulnintel.Fetcher{
		Store:       intel,
		Now:         func() time.Time { return clock },
		NVDInterval: 5 * time.Millisecond,
		Configs: []vulnintel.FeedConfig{
			{Name: "nvd", Kind: vulnintel.KindNVD, URL: feeds.URL + "/nvd"},
			{Name: "kev", Kind: vulnintel.KindKEV, URL: feeds.URL + "/kev"},
			{Name: "epss", Kind: vulnintel.KindEPSS, URL: feeds.URL + "/epss"},
			{Name: "ubuntu", Kind: vulnintel.KindVendor, URL: feeds.URL + "/vendor"},
		},
	}
	auditLog, auditPath := testAuditLog(t)
	data := store.NewMemory()
	s, err := New(Config{
		Data: data, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Accounts: sharedTestAccounts(), Audit: auditLog,
		Intel: intel, IntelFetcher: fetcher, IntelMaxAge: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	body := `{
		"protocol": 1,
		"agent": {"uuid": "vuln-device-1", "version": "0.1.0-alpha.1", "platform": "linux", "arch": "amd64", "policy_revision": 0, "channel": "stable"},
		"sent_at": "2026-12-15T10:00:00Z",
		"queue": {"depth": 0, "pressure": "normal"},
		"inventory": [{
			"item_id": "inv-1", "collected_at": "2026-12-15T10:00:00Z", "content_hash": "sha256:test",
			"os": {"name": "Ubuntu", "release": "24.04", "build": "6.8.0"},
			"software": [{"name": "openssl", "version": "3.0.11-1ubuntu1", "publisher": "Ubuntu"}]
		}],
		"patch": [{
			"item_id": "p-1", "kind": "package", "collected_at": "2026-12-15T10:00:00Z",
			"os": {"name": "Ubuntu", "release": "24.04", "build": "6.8.0"},
			"products": ["Ubuntu 24.04"], "installed": ["openssl"], "missing": [], "complete": true
		}]
	}`
	resp, payload := postSync(t, ts, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sync status = %d, body: %s", resp.StatusCode, payload)
	}

	// Before any feed refresh the endpoint is not assessed as clean.
	d := data.Devices()[0]
	if d.Vuln == nil || d.Vuln.Complete || len(d.Vuln.Reasons) == 0 {
		t.Fatalf("vulnerability assessment before refresh = %+v, want incomplete with reasons", d.Vuln)
	}

	// Refresh all feeds and reassess: the CVE must be correlated and enriched.
	if _, err := s.RefreshIntelligence(context.Background()); err != nil {
		t.Fatalf("RefreshIntelligence: %v", err)
	}
	d = data.Devices()[0]
	if d.Vuln == nil || !d.Vuln.Complete || d.Vuln.OpenCount != 1 {
		t.Fatalf("vulnerability assessment after refresh = %+v", d.Vuln)
	}
	_, raw := getWith(t, ts, "/api/v1/devices", adminAuth())
	var view struct {
		Devices []struct {
			UUID     string `json:"uuid"`
			Findings []struct {
				Source         string            `json:"source"`
				Identifier     string            `json:"identifier"`
				Severity       string            `json:"severity"`
				CVSSScore      float64           `json:"cvss_score"`
				EPSSScore      float64           `json:"epss_score"`
				EPSSPercentile float64           `json:"epss_percentile"`
				KEV            bool              `json:"kev"`
				KEVAdded       string            `json:"kev_added"`
				Evidence       map[string]string `json:"evidence"`
			} `json:"findings"`
			Vuln *store.VulnAssessment `json:"vulnerability_assessment"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatalf("decoding devices: %v: %s", err, raw)
	}
	if len(view.Devices) != 1 || len(view.Devices[0].Findings) == 0 {
		t.Fatalf("devices view = %s, want one device with vulnerability findings", raw)
	}
	found := false
	for _, f := range view.Devices[0].Findings {
		if f.Source != "vuln" || f.Identifier != "CVE-2024-0001" {
			continue
		}
		found = true
		if f.Severity != "critical" || f.CVSSScore != 9.8 || f.EPSSScore != 0.42 || f.EPSSPercentile != 0.97 || !f.KEV || f.KEVAdded != "2024-01-10" {
			t.Errorf("enriched finding = %+v", f)
		}
		if f.Evidence["packages"] != "openssl" || f.Evidence["fixed"] != "3.0.13-1ubuntu1" || f.Evidence["advisories"] != "USN-1001-1" {
			t.Errorf("finding evidence = %+v", f.Evidence)
		}
	}
	if !found {
		t.Errorf("CVE-2024-0001 missing from device findings: %+v", view.Devices[0].Findings)
	}

	// Intelligence health is readable by a viewer.
	resp, payload = getWith(t, ts, "/api/v1/admin/vuln-intel", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET vuln-intel status = %d: %s", resp.StatusCode, payload)
	}
	var healthView struct {
		Health struct {
			Available  bool                            `json:"available"`
			Status     string                          `json:"status"`
			CVEs       int                             `json:"cves"`
			Advisories int                             `json:"advisories"`
			Feeds      []struct{ Name, Status string } `json:"feeds"`
		} `json:"health"`
	}
	if err := json.Unmarshal(payload, &healthView); err != nil {
		t.Fatalf("decoding health: %v", err)
	}
	if !healthView.Health.Available || healthView.Health.Status != "available" || healthView.Health.CVEs != 1 || healthView.Health.Advisories != 1 || len(healthView.Health.Feeds) != 4 {
		t.Errorf("health view = %+v", healthView)
	}

	// The console shows actual vulnerability findings, enrichment and feed health.
	resp, html := getWith(t, ts, "/", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d", resp.StatusCode)
	}
	for _, want := range []string{"Vulnerability intelligence", "CVE-2024-0001", "9.8", "0.42", "KEV", "USN-1001-1", "openssl", "3.0.13-1ubuntu1", "nvd", "fresh", "Vulnerability intelligence"} {
		if !strings.Contains(string(html), want) {
			t.Errorf("console does not show %q", want)
		}
	}

	// A viewer cannot triage; an admin can, and the change is audited.
	triage := `{"device_id":"vuln-device-1","identifier":"CVE-2024-0001","action":"exception","note":"mitigated by firewall"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/findings", strings.NewReader(triage))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(testViewerUser, testViewerPassword)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer triage status = %d, want 403", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/findings", strings.NewReader(triage))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(testAdminUser, testAdminPassword)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("admin triage request: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin triage status = %d: %s", resp.StatusCode, bodyBytes)
	}
	var triaged struct {
		Finding struct {
			State string `json:"state"`
			Note  string `json:"note"`
		} `json:"finding"`
	}
	if err := json.Unmarshal(bodyBytes, &triaged); err != nil {
		t.Fatalf("decoding triage response: %v", err)
	}
	if triaged.Finding.State != "exception" || triaged.Finding.Note != "mitigated by firewall" {
		t.Errorf("triaged finding = %+v", triaged.Finding)
	}
	auditRaw, err := readFileString(auditPath)
	if err != nil {
		t.Fatalf("reading audit: %v", err)
	}
	if !strings.Contains(auditRaw, `"finding.triage"`) || !strings.Contains(auditRaw, `"finding.triage"`) {
		t.Errorf("audit trail does not record finding.triage: %s", auditRaw)
	}

	// After a feed failure the endpoint is not clean and the previous finding
	// is retained, never resolved.
	failNVD.Store(true)
	clock = clock.Add(2 * time.Hour)
	if _, err := s.RefreshIntelligence(context.Background()); err != nil {
		t.Fatalf("RefreshIntelligence with failing NVD: %v", err)
	}
	d = data.Devices()[0]
	if d.Vuln == nil || d.Vuln.Complete || len(d.Vuln.Reasons) == 0 {
		t.Fatalf("assessment after feed failure = %+v, want incomplete", d.Vuln)
	}
	if d.Vuln.OpenCount != 0 || d.Vuln.ResolvedCount != 0 {
		// The one finding is an exception, not open and not resolved.
		t.Errorf("counts after feed failure = %+v, want the exception finding retained", d.Vuln)
	}
	kept := false
	for _, f := range d.Findings {
		if f.Source == "vuln" && f.Identifier == "CVE-2024-0001" && f.State == "exception" {
			kept = true
		}
	}
	if !kept {
		t.Errorf("feed failure removed or changed the existing finding: %+v", d.Findings)
	}
	_, html = getWith(t, ts, "/", viewerAuth())
	for _, want := range []string{"Intelligence is incomplete", "not assessed", "intelligence_unavailable"} {
		if !strings.Contains(string(html), want) {
			t.Errorf("console after feed failure does not show %q", want)
		}
	}
}

func readFileString(path string) (string, error) {
	raw, err := os.ReadFile(path)
	return string(raw), err
}
