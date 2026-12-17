package vulnintel

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

func TestVendorVersionComparators(t *testing.T) {
	debian := [][3]string{
		{"1.2.3-1", "1.2.3-2", "-"},
		{"1.2.3~rc1-1", "1.2.3-1", "-"},
		{"1:1.0-1", "9.9.9-9", "+"},
		{"3.0.11-1ubuntu1", "3.0.13-1ubuntu1", "-"},
		{"3.0.13-1ubuntu2", "3.0.13-1ubuntu1", "+"},
		{"5.15.0-91-generic", "5.15.0-91-generic", "0"},
	}
	for _, tc := range debian {
		if got := sign(CompareDebian(tc[0], tc[1])); got != tc[2] {
			t.Errorf("CompareDebian(%q,%q) = %s, want %s", tc[0], tc[1], got, tc[2])
		}
		if got := sign(CompareDebian(tc[1], tc[0])); got != flip(tc[2]) {
			t.Errorf("CompareDebian(%q,%q) = %s, want antisymmetric %s", tc[1], tc[0], got, flip(tc[2]))
		}
	}
	rpm := [][3]string{
		{"1.0-1.el9", "1.0-2.el9", "-"},
		{"1.0~rc1-1.el9", "1.0-1.el9", "-"},
		{"1.0^git1-1.el9", "1.0-1.el9", "+"},
		{"1:1.0-1.el9", "9.9-9.el9", "+"},
		{"8.0.1-0.el9", "8.0.1-1.el9", "-"},
		{"8.0.1-1.el9", "8.0.1-1.el9", "0"},
	}
	for _, tc := range rpm {
		if got := sign(CompareRPM(tc[0], tc[1])); got != tc[2] {
			t.Errorf("CompareRPM(%q,%q) = %s, want %s", tc[0], tc[1], got, tc[2])
		}
	}
	dotted := [][3]string{
		{"20348.2500", "20348.3000", "-"},
		{"10.0.1", "9.9.9", "+"},
		{"1.2", "1.2.0", "0"},
	}
	for _, tc := range dotted {
		if got := sign(CompareDotted(tc[0], tc[1])); got != tc[2] {
			t.Errorf("CompareDotted(%q,%q) = %s, want %s", tc[0], tc[1], got, tc[2])
		}
	}
}

func sign(n int) string {
	switch {
	case n < 0:
		return "-"
	case n > 0:
		return "+"
	default:
		return "0"
	}
}

func flip(s string) string {
	switch s {
	case "-":
		return "+"
	case "+":
		return "-"
	default:
		return "0"
	}
}

func TestFeedIngestionEnrichmentPersistenceAndFreshness(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var failKEV atomic.Bool
	var incremental atomic.Bool
	var sawIncremental atomic.Bool
	var sawAPIKey atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") == "test-key" {
			sawAPIKey.Store(true)
		}
		if r.URL.Query().Get("lastModStartDate") != "" {
			sawIncremental.Store(true)
			if incremental.Load() {
				w.Header().Set("ETag", `"nvd-v2"`)
				_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0002","published":"2024-02-01T00:00:00Z","lastModified":"2026-12-15T10:00:00Z","descriptions":[{"lang":"en","value":"Second CVE"}],"metrics":{"cvssMetricV31":[{"cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}`))
				return
			}
		}
		w.Header().Set("ETag", `"nvd-v1"`)
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0001","published":"2024-01-01T00:00:00Z","lastModified":"2026-12-10T00:00:00Z","descriptions":[{"lang":"en","value":"OpenSSL issue"}],"metrics":{"cvssMetricV31":[{"cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","baseScore":7.5,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.13"}]}]}]}}]}`))
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		if failKEV.Load() {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"OpenSSL","product":"OpenSSL","vulnerabilityName":"OpenSSL RCE","dateAdded":"2024-01-10","dueDate":"2024-02-10","requiredAction":"Patch","knownRansomwareCampaignUse":"Known"}]}`))
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		// The real EPSS daily CSV is gzip-compressed and served as a download.
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte("#model_version:v1,score_date:2026-12-15T12:00:00Z\ncve,epss,percentile\nCVE-2024-0001,0.42000,0.97000\n"))
		_ = zw.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(buf.Bytes())
	})
	mux.HandleFunc("/vendor", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vendor":"ubuntu","advisories":[{"id":"USN-1001-1","os":["ubuntu"],"fixed_versions":{"24.04":"3.0.13-1ubuntu1"},"package":"openssl","cves":["CVE-2024-0001"],"severity":"high","published":"2024-01-15T00:00:00Z"}]}`))
	})
	feeds := httptest.NewServer(mux)
	defer feeds.Close()

	path := filepath.Join(t.TempDir(), "vuln-intel.json")
	intel, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	clock := now
	f := &Fetcher{
		Store: intel, NVDAPIKey: "test-key",
		Now: func() time.Time { return clock },
		Configs: []FeedConfig{
			{Name: "nvd", Kind: KindNVD, URL: feeds.URL + "/nvd"},
			{Name: "kev", Kind: KindKEV, URL: feeds.URL + "/kev"},
			{Name: "epss", Kind: KindEPSS, URL: feeds.URL + "/epss"},
			{Name: "ubuntu", Kind: KindVendor, URL: feeds.URL + "/vendor"},
		},
	}
	report, err := f.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if len(report.Feeds) != 4 {
		t.Fatalf("feeds = %d, want 4", len(report.Feeds))
	}
	for _, r := range report.Feeds {
		if !r.Success {
			t.Errorf("feed %s failed: %s", r.Name, r.Error)
		}
	}
	if !sawAPIKey.Load() {
		t.Error("NVD request did not carry the apiKey header")
	}
	health := intel.Health(now, 24*time.Hour)
	if !health.Available || health.Status != "available" || health.CVEs != 1 || health.Advisories != 1 {
		t.Fatalf("health = %+v, want available with 1 CVE and 1 advisory", health)
	}
	snap := intel.Snapshot()
	c := snap.CVEs["CVE-2024-0001"]
	if c.CVSSScore != 7.5 || c.CVSSSeverity != "high" || !c.KEV || c.EPSSScore != 0.42 {
		t.Errorf("CVE = %+v, want CVSS 7.5 high, KEV and EPSS 0.42", c)
	}
	if len(c.CPEs) != 1 || c.CPEs[0].Product != "openssl" || c.CPEs[0].VersionEndExcluding != "3.0.13" {
		t.Errorf("CPEs = %+v, want the NVD range parsed", c.CPEs)
	}
	adv := snap.Advisories["ubuntu:USN-1001-1"]
	if adv.FixedVersions["24.04"] != "3.0.13-1ubuntu1" {
		t.Errorf("advisory = %+v, want the fixed version map", adv)
	}

	// A reopen must return exactly the stored intelligence and feed cursors.
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	again := reopened.Snapshot()
	if again.CVEs["CVE-2024-0001"].EPSSScore != 0.42 || again.Advisories["ubuntu:USN-1001-1"].Package != "openssl" {
		t.Errorf("reopened snapshot lost data: %+v", again)
	}
	if reopened.Health(now, 24*time.Hour).Feeds[0].LastSuccess.IsZero() {
		t.Error("feed health time was not persisted")
	}

	// Incremental refresh asks NVD for modified records after the last success
	// and adds the newly changed CVE.
	clock = now.Add(6 * time.Hour)
	incremental.Store(true)
	f2 := *f
	f2.Store = reopened
	if _, err := f2.Refresh(context.Background()); err != nil {
		t.Fatalf("second Refresh: %v", err)
	}
	if !sawIncremental.Load() {
		t.Error("second NVD request did not use lastModStartDate/lastModEndDate")
	}
	if _, ok := reopened.Snapshot().CVEs["CVE-2024-0002"]; !ok {
		t.Error("incremental refresh did not add the changed CVE")
	}
	wantItems := map[string]int{"nvd": 2, "kev": 1, "epss": 1, "ubuntu": 1}
	for _, feed := range reopened.Health(clock, 24*time.Hour).Feeds {
		if feed.Items != wantItems[feed.Name] {
			t.Errorf("feed %s items = %d, want loaded count %d", feed.Name, feed.Items, wantItems[feed.Name])
		}
	}

	// A failed feed is persisted as degraded; assessment must not call the
	// device clean while any configured feed is unhealthy.
	clock = now.Add(12 * time.Hour)
	failKEV.Store(true)
	if _, err := f2.Refresh(context.Background()); err != nil {
		t.Fatalf("third Refresh: %v", err)
	}
	health = reopened.Health(clock, 24*time.Hour)
	if health.Available || health.Status != "incomplete" {
		t.Fatalf("health after KEV failure = %+v, want unavailable/incomplete", health)
	}
	res := Assess(reopened.Snapshot(), nil, nil, clock, 24*time.Hour)
	if res.Complete || len(res.Findings) != 0 {
		t.Errorf("assessment with failed feed = %+v, want incomplete", res)
	}
	foundReason := false
	for _, r := range res.Reasons {
		if strings.Contains(r, "kev") && strings.Contains(r, "degraded") {
			foundReason = true
		}
	}
	if !foundReason {
		t.Errorf("reasons = %v, want the degraded kev feed named", res.Reasons)
	}
}

func TestKEVAndEPSSConditionalRequestsReturnNotModified(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	clock := now
	const (
		kevETag      = `"kev-v1"`
		kevModified  = "Wed, 16 Dec 2026 20:17:57 GMT"
		epssETag     = `"epss-v1"`
		epssModified = "Wed, 16 Dec 2026 13:30:36 GMT"
		kevBody      = `{"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"OpenSSL","product":"OpenSSL","vulnerabilityName":"OpenSSL issue","dateAdded":"2024-01-10","dueDate":"2024-02-10","requiredAction":"Patch","knownRansomwareCampaignUse":"Known"}]}`
		epssCSV      = "cve,epss,percentile\nCVE-2024-0001,0.42000,0.97000\n"
	)
	var epssGzip bytes.Buffer
	zw := gzip.NewWriter(&epssGzip)
	_, _ = zw.Write([]byte(epssCSV))
	_ = zw.Close()

	var kevCalls, epssCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		if kevCalls.Add(1) == 1 {
			w.Header().Set("ETag", kevETag)
			w.Header().Set("Last-Modified", kevModified)
			_, _ = w.Write([]byte(kevBody))
			return
		}
		if got := r.Header.Get("If-None-Match"); got != kevETag {
			t.Errorf("KEV If-None-Match = %q, want %q", got, kevETag)
		}
		if got := r.Header.Get("If-Modified-Since"); got != kevModified {
			t.Errorf("KEV If-Modified-Since = %q, want %q", got, kevModified)
		}
		w.WriteHeader(http.StatusNotModified)
	})
	// The live EPSS URL redirects to the dated daily CSV, so the test does too.
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/epss-daily.csv.gz", http.StatusFound)
	})
	mux.HandleFunc("/epss-daily.csv.gz", func(w http.ResponseWriter, r *http.Request) {
		if epssCalls.Add(1) == 1 {
			w.Header().Set("ETag", epssETag)
			w.Header().Set("Last-Modified", epssModified)
			_, _ = w.Write(epssGzip.Bytes())
			return
		}
		if got := r.Header.Get("If-None-Match"); got != epssETag {
			t.Errorf("EPSS If-None-Match = %q, want %q", got, epssETag)
		}
		if got := r.Header.Get("If-Modified-Since"); got != epssModified {
			t.Errorf("EPSS If-Modified-Since = %q, want %q", got, epssModified)
		}
		w.WriteHeader(http.StatusNotModified)
	})
	feeds := httptest.NewServer(mux)
	defer feeds.Close()

	path := filepath.Join(t.TempDir(), "vuln-intel.json")
	intel, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	f := &Fetcher{
		Store: intel, Now: func() time.Time { return clock },
		Configs: []FeedConfig{
			{Name: "kev", Kind: KindKEV, URL: feeds.URL + "/kev"},
			{Name: "epss", Kind: KindEPSS, URL: feeds.URL + "/epss"},
		},
	}
	first, err := f.Refresh(context.Background())
	if err != nil {
		t.Fatalf("first Refresh: %v", err)
	}
	for _, feed := range first.Feeds {
		if !feed.Success || feed.Changed != 1 {
			t.Fatalf("first refresh feed = %+v, want success with 1 changed item", feed)
		}
	}

	// Reopen the store so the conditional request relies on persisted validators.
	intel, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	f.Store = intel
	clock = now.Add(time.Hour)
	second, err := f.Refresh(context.Background())
	if err != nil {
		t.Fatalf("second Refresh: %v", err)
	}
	for _, feed := range second.Feeds {
		if !feed.Success || feed.Changed != 0 {
			t.Fatalf("second refresh feed = %+v, want success with 0 changes on 304", feed)
		}
	}
	if kevCalls.Load() != 2 || epssCalls.Load() != 2 {
		t.Fatalf("calls kev=%d epss=%d, want 2 each", kevCalls.Load(), epssCalls.Load())
	}
	snap := intel.Snapshot()
	cve, ok := snap.CVEs["CVE-2024-0001"]
	if !ok || !cve.KEV || cve.EPSSScore != 0.42 {
		t.Fatalf("stored CVE = %+v ok=%v, want retained KEV and EPSS enrichment", cve, ok)
	}
	if snap.Feeds["kev"].ETag != kevETag || snap.Feeds["kev"].LastModified != kevModified {
		t.Errorf("KEV validators after 304 = %+v, want retained", snap.Feeds["kev"])
	}
	if snap.Feeds["epss"].ETag != epssETag || snap.Feeds["epss"].LastModified != epssModified {
		t.Errorf("EPSS validators after 304 = %+v, want retained", snap.Feeds["epss"])
	}
	for _, name := range []string{"kev", "epss"} {
		if snap.Feeds[name].Items != 1 {
			t.Errorf("%s items after 304 = %d, want retained count 1", name, snap.Feeds[name].Items)
		}
	}
	if health := intel.Health(clock, 24*time.Hour); !health.Available || health.Status != "available" {
		t.Errorf("health after 304 = %+v, want available", health)
	}
}

func TestNVDRetriesRateLimitAndPagesWithDelay(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	var firstStart atomic.Int32
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "limit", http.StatusTooManyRequests)
			return
		}
		first, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		if first == 0 {
			firstStart.Store(n)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2024-0011"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":1,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2024-0012"}}]}`))
	}))
	defer feeds.Close()
	intel := NewMemory()
	f := &Fetcher{Store: intel, Now: func() time.Time { return now }, NVDInterval: 5 * time.Millisecond,
		Configs: []FeedConfig{{Name: "nvd", Kind: KindNVD, URL: feeds.URL}}}
	report, err := f.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if len(report.Feeds) != 1 || !report.Feeds[0].Success || report.Feeds[0].Changed != 2 {
		t.Fatalf("report = %+v, want 2 CVEs after retry and page 2", report)
	}
	if calls.Load() != 3 || firstStart.Load() != 2 {
		t.Fatalf("calls = %d, first page call = %d; want a 429 then page 1 then page 2", calls.Load(), firstStart.Load())
	}
	if _, ok := intel.Snapshot().CVEs["CVE-2024-0012"]; !ok {
		t.Error("second NVD page was not stored")
	}
}

func TestNVDRetriesTransientReadError(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte(`{"resultsPerPage":`))
			panic(http.ErrAbortHandler)
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0021"}}]}`))
	}))
	defer feeds.Close()
	intel := NewMemory()
	f := &Fetcher{Store: intel, Now: func() time.Time { return now }, NVDInterval: 5 * time.Millisecond,
		Configs: []FeedConfig{{Name: "nvd", Kind: KindNVD, URL: feeds.URL}}}
	report, err := f.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !report.Feeds[0].Success || report.Feeds[0].Changed != 1 || calls.Load() != 2 {
		t.Fatalf("report = %+v calls = %d, want one retry after a broken body", report, calls.Load())
	}
	if _, ok := intel.Snapshot().CVEs["CVE-2024-0021"]; !ok {
		t.Error("CVE after retry was not stored")
	}
}

func TestRetryWaitStopsOnCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if wait, retry := retryWait(ctx, fmt.Errorf("transport stopped"), time.Second, 0); retry || wait != 0 {
		t.Fatalf("retryWait(canceled context) = (%v, %v), want (0, false)", wait, retry)
	}
}

type timeoutOnceTransport struct {
	calls atomic.Int32
	base  http.RoundTripper
}

func (t *timeoutOnceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.calls.Add(1) == 1 {
		// Match the error shape net/http returns when Client.Timeout expires.
		return nil, fmt.Errorf("Get %q: %w", req.URL.String(), context.DeadlineExceeded)
	}
	return t.base.RoundTrip(req)
}

func TestNVDRetriesClientTimeout(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0031"}}]}`))
	}))
	defer feeds.Close()
	transport := &timeoutOnceTransport{base: http.DefaultTransport}
	intel := NewMemory()
	f := &Fetcher{
		Store: intel, Now: func() time.Time { return now }, NVDInterval: 5 * time.Millisecond,
		Client:  &http.Client{Transport: transport},
		Configs: []FeedConfig{{Name: "nvd", Kind: KindNVD, URL: feeds.URL}},
	}
	report, err := f.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !report.Feeds[0].Success || report.Feeds[0].Changed != 1 || transport.calls.Load() != 2 {
		t.Fatalf("report = %+v calls = %d, want one retry after a client timeout", report, transport.calls.Load())
	}
	if _, ok := intel.Snapshot().CVEs["CVE-2024-0031"]; !ok {
		t.Error("CVE after retry was not stored")
	}
}

func TestFeedRejectsInsecureURLAndBadData(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	intel := NewMemory()
	f := &Fetcher{Store: intel, Now: func() time.Time { return now }, Configs: []FeedConfig{
		{Name: "kev", Kind: KindKEV, URL: "http://example.com/kev.json"},
	}}
	if _, err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	h := intel.Health(now, 24*time.Hour)
	if h.Available || len(h.Feeds) != 1 || h.Feeds[0].Status != HealthUnavailable || !strings.Contains(h.Feeds[0].LastError, "https") {
		t.Errorf("health = %+v, want https refusal recorded", h)
	}

	if _, err := parseEPSS([]byte("cve,epss,percentile\nCVE-2024-0001,2.0,0.5\n"), now); err == nil {
		t.Error("parseEPSS accepted a score above 1")
	}
	if _, err := parseEPSS([]byte("cve,epss,percentile\nCVE-2024-0001,not-a-number,0.5\n"), now); err == nil {
		t.Error("parseEPSS accepted a non-numeric score")
	}
	bad := `{"vendor":"ubuntu","advisories":[{"id":"A","package":"x","cves":["CVE-1"]}]}`
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(bad)) }))
	defer feeds.Close()
	f = &Fetcher{Store: intel, Now: func() time.Time { return now }, Configs: []FeedConfig{
		{Name: "bad-vendor", Kind: KindVendor, URL: feeds.URL},
	}}
	if _, err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if len(intel.Snapshot().Advisories) != 0 {
		t.Error("a vendor advisory without a fixed version was imported")
	}
}

// freshSnapshot builds an available intelligence snapshot for assessment tests.
func freshSnapshot(now time.Time, cves []CVE, advisories []Advisory) Snapshot {
	snap := Snapshot{
		UpdatedAt: now,
		Feeds: map[string]FeedStatus{
			"nvd":  {Name: "nvd", Kind: KindNVD, LastAttempt: now, LastSuccess: now},
			"kev":  {Name: "kev", Kind: KindKEV, LastAttempt: now, LastSuccess: now},
			"epss": {Name: "epss", Kind: KindEPSS, LastAttempt: now, LastSuccess: now},
		},
		CVEs:       map[string]CVE{},
		Advisories: map[string]Advisory{},
	}
	for _, c := range cves {
		snap.CVEs[c.ID] = c
	}
	for _, a := range advisories {
		snap.Advisories[a.Vendor+":"+a.ID] = a
	}
	return snap
}

// TestDetectionAccuracy is the milestone's detection accuracy test. Its table
// contains true positives, fixed-version false-positive guards, wrong-vendor
// guards, CPE range matching, enrichment and incomplete/unavailable cases; the
// assertion requires an exact finding set (zero false positives or negatives).
func TestDetectionAccuracy(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cves := []CVE{
		{ID: "CVE-2024-0001", Summary: "OpenSSL issue", CVSSScore: 9.8, CVSSSeverity: "critical", CVSSVector: "CVSS:3.1/AV:N", KEV: true, KEVAdded: time.Date(2024, 1, 10, 0, 0, 0, 0, time.UTC), KEVDueDate: time.Date(2024, 2, 10, 0, 0, 0, 0, time.UTC), EPSSScore: 0.42, EPSSPercentile: 0.97, EPSSUpdatedAt: now},
		{ID: "CVE-2024-0002", Summary: "Windows issue", CVSSSeverity: "high"},
		{ID: "CVE-2024-0003", Summary: "zlib issue", CVSSSeverity: "medium", CPEs: []AffectedProduct{{Vendor: "zlib", Product: "zlib", VersionStartIncluding: "1.2.0", VersionEndExcluding: "1.3.1", Criteria: "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*"}}},
		{ID: "CVE-2024-0004", Summary: "curl RHEL issue", CVSSSeverity: "high"},
	}
	advisories := []Advisory{
		{ID: "USN-1001-1", Vendor: "ubuntu", OS: []string{"ubuntu"}, Package: "openssl", FixedVersions: map[string]string{"24.04": "3.0.13-1ubuntu1"}, CVEs: []string{"CVE-2024-0001"}, Severity: "high"},
		{ID: "DSA-1", Vendor: "debian", OS: []string{"debian"}, Package: "openssl", FixedVersions: map[string]string{"12": "3.0.13-1~deb12u1"}, CVEs: []string{"CVE-2024-0001"}, Severity: "high"},
		{ID: "RHSA-1", Vendor: "redhat", OS: []string{"redhat", "rhel"}, Package: "curl", FixedVersions: map[string]string{"9": "8.0.1-1.el9"}, CVEs: []string{"CVE-2024-0004"}, Severity: "high"},
		{ID: "MSRC-1", Vendor: "microsoft", OS: []string{"windows"}, Product: "Windows Server 2022", FixedBuild: "20348.3000", KBs: []string{"KB5044281"}, CVEs: []string{"CVE-2024-0002"}, Severity: "high"},
	}
	snap := freshSnapshot(now, cves, advisories)

	linuxInv := func(sw ...v1.SoftwareItem) *v1.InventoryItem {
		return &v1.InventoryItem{OS: &v1.OSInfo{Name: "Ubuntu", Release: "24.04", Build: "6.8.0"}, Software: sw}
	}
	linuxPatch := &v1.PatchState{Kind: v1.PatchKindPackage, Complete: true, CollectedAt: now, OS: &v1.OSInfo{Name: "Ubuntu", Release: "24.04", Build: "6.8.0"}}
	windowsInv := &v1.InventoryItem{OS: &v1.OSInfo{Name: "Windows Server 2022", Release: "21H2", Build: "20348", Revision: "2500"}, Software: []v1.SoftwareItem{{Name: "7-Zip", Version: "23.01", Publisher: "Igor Pavlov"}}}
	windowsPatch := &v1.PatchState{Kind: v1.PatchKindKB, Complete: true, CollectedAt: now, OS: windowsInv.OS}
	installedWindows := *windowsPatch
	installedWindows.Installed = []string{"KB5044281"}
	staleSnap := snap
	staleSnap.Feeds = map[string]FeedStatus{}
	for name, st := range snap.Feeds {
		st.LastAttempt = now.Add(-2 * time.Hour)
		st.LastSuccess = now.Add(-2 * time.Hour)
		staleSnap.Feeds[name] = st
	}

	tests := []struct {
		name       string
		snap       Snapshot
		inv        *v1.InventoryItem
		patch      *v1.PatchState
		maxAge     time.Duration
		want       []string
		complete   bool
		reasonPart string
	}{
		{
			name: "vulnerable Ubuntu openssl is detected and enriched",
			snap: snap, inv: linuxInv(v1.SoftwareItem{Name: "openssl", Version: "3.0.11-1ubuntu1", Publisher: "Ubuntu"}),
			patch: linuxPatch, maxAge: 24 * time.Hour, want: []string{"CVE-2024-0001"}, complete: true,
		},
		{
			name: "fixed Ubuntu openssl is not reported",
			snap: snap, inv: linuxInv(v1.SoftwareItem{Name: "openssl", Version: "3.0.13-1ubuntu2", Publisher: "Ubuntu"}),
			patch: linuxPatch, maxAge: 24 * time.Hour, want: nil, complete: true,
		},
		{
			name: "wrong distribution advisory is not applied",
			snap: Snapshot{UpdatedAt: snap.UpdatedAt, Feeds: snap.Feeds, CVEs: snap.CVEs, Advisories: map[string]Advisory{"debian:DSA-1": advisories[1]}},
			inv:  linuxInv(v1.SoftwareItem{Name: "openssl", Version: "3.0.11-1ubuntu1"}), patch: linuxPatch,
			maxAge: 24 * time.Hour, want: nil, complete: true,
		},
		{
			name: "RHEL curl fixed version is not reported",
			snap: snap, inv: &v1.InventoryItem{OS: &v1.OSInfo{Name: "Red Hat Enterprise Linux", Release: "9"}, Software: []v1.SoftwareItem{{Name: "curl", Version: "8.0.1-1.el9"}}},
			patch:  &v1.PatchState{Complete: true, Kind: v1.PatchKindPackage, OS: &v1.OSInfo{Name: "Red Hat Enterprise Linux", Release: "9"}},
			maxAge: 24 * time.Hour, want: nil, complete: true,
		},
		{
			name: "RHEL curl older release is vulnerable",
			snap: snap, inv: &v1.InventoryItem{OS: &v1.OSInfo{Name: "Red Hat Enterprise Linux", Release: "9"}, Software: []v1.SoftwareItem{{Name: "curl", Version: "8.0.1-0.el9"}}},
			patch:  &v1.PatchState{Complete: true, Kind: v1.PatchKindPackage, OS: &v1.OSInfo{Name: "Red Hat Enterprise Linux", Release: "9"}},
			maxAge: 24 * time.Hour, want: []string{"CVE-2024-0004"}, complete: true,
		},
		{
			name: "unpatched Windows build is vulnerable",
			snap: snap, inv: windowsInv, patch: windowsPatch, maxAge: 24 * time.Hour,
			want: []string{"CVE-2024-0002"}, complete: true,
		},
		{
			name: "Windows KB resolves the vulnerability",
			snap: snap, inv: windowsInv, patch: &installedWindows, maxAge: 24 * time.Hour,
			want: nil, complete: true,
		},
		{
			name: "NVD CPE range detects vulnerable zlib",
			snap: snap, inv: linuxInv(v1.SoftwareItem{Name: "zlib", Version: "1.3.0", Publisher: "zlib"}),
			patch: linuxPatch, maxAge: 24 * time.Hour, want: []string{"CVE-2024-0003"}, complete: true,
		},
		{
			name: "NVD CPE range excludes fixed zlib",
			snap: snap, inv: linuxInv(v1.SoftwareItem{Name: "zlib", Version: "1.3.1", Publisher: "zlib"}),
			patch: linuxPatch, maxAge: 24 * time.Hour, want: nil, complete: true,
		},
		{
			name: "incomplete agent patch report is never clean",
			snap: snap, inv: linuxInv(v1.SoftwareItem{Name: "openssl", Version: "3.0.11-1ubuntu1"}),
			patch:  &v1.PatchState{Complete: false, IncompleteReasons: []string{"wua_search_failed"}},
			maxAge: 24 * time.Hour, want: nil, complete: false, reasonPart: "assessment_incomplete:wua_search_failed",
		},
		{
			name: "stale feed is never clean",
			snap: staleSnap, inv: linuxInv(v1.SoftwareItem{Name: "openssl", Version: "3.0.11-1ubuntu1"}), patch: linuxPatch,
			maxAge: time.Hour, want: nil, complete: false, reasonPart: "stale",
		},
		{
			name: "no feeds is never clean",
			snap: Snapshot{}, inv: linuxInv(v1.SoftwareItem{Name: "openssl", Version: "3.0.11-1ubuntu1"}), patch: linuxPatch,
			maxAge: 24 * time.Hour, want: nil, complete: false, reasonPart: "no vulnerability feeds are configured",
		},
		{
			name: "missing inventory is never clean",
			snap: snap, inv: nil, patch: linuxPatch, maxAge: 24 * time.Hour, want: nil, complete: false, reasonPart: "inventory_unavailable",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Assess(tc.snap, tc.inv, tc.patch, now, tc.maxAge)
			if res.Complete != tc.complete {
				t.Fatalf("complete = %v, want %v; reasons = %v", res.Complete, tc.complete, res.Reasons)
			}
			got := make([]string, 0, len(res.Findings))
			for _, f := range res.Findings {
				got = append(got, f.Identifier)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("findings = %v, want exactly %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("findings = %v, want exactly %v", got, tc.want)
				}
			}
			if tc.reasonPart != "" {
				found := false
				for _, r := range res.Reasons {
					if strings.Contains(r, tc.reasonPart) {
						found = true
					}
				}
				if !found {
					t.Errorf("reasons = %v, want one containing %q", res.Reasons, tc.reasonPart)
				}
			}
			if tc.name == "vulnerable Ubuntu openssl is detected and enriched" {
				f := res.Findings[0]
				if !f.KEV || f.EPSSScore != 0.42 || f.CVSSScore != 9.8 || f.Severity != v1.SeverityCritical || f.KEVAdded != "2024-01-10" || f.KEVDueDate != "2024-02-10" {
					t.Errorf("detection enrichment = %+v", f)
				}
				if f.Evidence["packages"] != "openssl" || f.Evidence["fixed"] != "3.0.13-1ubuntu1" || f.Evidence["advisories"] != "USN-1001-1" {
					t.Errorf("evidence = %+v", f.Evidence)
				}
			}
		})
	}
}
