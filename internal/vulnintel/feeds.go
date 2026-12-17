package vulnintel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Default public endpoints. Operators can override them, and air-gapped
// deployments can mirror the same feeds internally with -vuln-feed-url.
const (
	DefaultNVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Fetcher performs automated, incremental ingestion from the configured feeds.
type Fetcher struct {
	Store     *Store
	Configs   []FeedConfig
	Client    *http.Client
	Now       func() time.Time
	NVDAPIKey string
	MaxBody   int64
	// NVDInterval overrides the wait between NVD pages. Zero selects the
	// documented NVD limit: 6 seconds without an API key, 600ms with one.
	NVDInterval time.Duration
}

// FeedResult reports one feed's outcome in this refresh.
type FeedResult struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Success bool   `json:"success"`
	Changed int    `json:"changed"`
	Error   string `json:"error,omitempty"`
}

// RefreshReport summarises one refresh cycle.
type RefreshReport struct {
	StartedAt time.Time    `json:"started_at"`
	EndedAt   time.Time    `json:"ended_at"`
	Feeds     []FeedResult `json:"feeds"`
}

const (
	defaultMaxBody      = 64 << 20
	maxNVDLookbackDays  = 119
	maxNVDPages         = 1000
	nvdIncrementalSlack = 2 * time.Minute
	nvdKeyInterval      = 600 * time.Millisecond
	nvdNoKeyInterval    = 6 * time.Second
)

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now().UTC()
	}
	return time.Now().UTC()
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 90 * time.Second}
}

func (f *Fetcher) maxBody() int64 {
	if f.MaxBody > 0 {
		return f.MaxBody
	}
	return defaultMaxBody
}

func (f *Fetcher) nvdInterval() time.Duration {
	if f.NVDInterval > 0 {
		return f.NVDInterval
	}
	if f.NVDAPIKey != "" {
		return nvdKeyInterval
	}
	return nvdNoKeyInterval
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Refresh fetches every configured feed. One feed failing never prevents the
// others from updating; its LastError is persisted and health reports it.
func (f *Fetcher) Refresh(ctx context.Context) (RefreshReport, error) {
	if f.Store == nil {
		return RefreshReport{}, errors.New("vulnerability fetcher has no store")
	}
	started := f.now()
	report := RefreshReport{StartedAt: started, Feeds: make([]FeedResult, 0, len(f.Configs))}
	if err := f.Store.Configure(f.Configs, started); err != nil {
		return report, err
	}
	for _, cfg := range f.Configs {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		res := FeedResult{Name: cfg.Name, Kind: cfg.Kind}
		prev := f.Store.Snapshot().Feeds[cfg.Name]
		status := prev
		status.Name, status.Kind, status.URL = cfg.Name, cfg.Kind, cfg.URL
		status.LastAttempt = f.now()
		fetchStart := status.LastAttempt

		var apply func(*database)
		var changed int
		var etag, lastModified string
		var err error
		switch cfg.Kind {
		case KindNVD:
			var delta map[string]CVE
			delta, etag, lastModified, err = f.fetchNVD(ctx, cfg, prev)
			if err == nil {
				changed = len(delta)
				apply = func(db *database) {
					for id, c := range delta {
						db.CVEs[id] = c
					}
				}
			}
		case KindKEV:
			var delta map[string]CVE
			delta, etag, lastModified, err = f.fetchKEV(ctx, cfg, prev)
			if err == nil {
				changed = len(delta)
				apply = func(db *database) {
					for id, c := range delta {
						existing := db.CVEs[id]
						existing.ID = id
						existing.KEV = true
						existing.KEVVendor = c.KEVVendor
						existing.KEVProduct = c.KEVProduct
						existing.KEVName = c.KEVName
						existing.KEVAdded = c.KEVAdded
						existing.KEVDueDate = c.KEVDueDate
						existing.KEVRequiredAction = c.KEVRequiredAction
						existing.KEVRansomware = c.KEVRansomware
						db.CVEs[id] = existing
					}
				}
			}
		case KindEPSS:
			var delta map[string]CVE
			delta, etag, lastModified, err = f.fetchEPSS(ctx, cfg, prev)
			if err == nil {
				changed = len(delta)
				apply = func(db *database) {
					for id, c := range delta {
						existing := db.CVEs[id]
						existing.ID = id
						existing.EPSSScore = c.EPSSScore
						existing.EPSSPercentile = c.EPSSPercentile
						existing.EPSSUpdatedAt = c.EPSSUpdatedAt
						db.CVEs[id] = existing
					}
				}
			}
		case KindVendor:
			var advisories []Advisory
			advisories, etag, lastModified, err = f.fetchVendor(ctx, cfg, prev)
			if err == nil {
				changed = len(advisories)
				apply = func(db *database) {
					_, _ = db.MergeAdvisories(advisories)
				}
			}
		default:
			err = fmt.Errorf("unknown feed kind %q", cfg.Kind)
		}

		if err != nil {
			status.LastError = err.Error()
			status.Changed = 0
			apply = nil
			res.Error = err.Error()
		} else {
			status.LastSuccess = fetchStart
			status.LastError = ""
			status.ETag = etag
			status.LastModified = lastModified
			status.Changed = changed
			res.Changed = changed
		}
		if err == nil {
			status.Items = changed
		} else {
			status.Items = prev.Items
		}
		res.Success = err == nil
		if applyErr := f.Store.ApplyFeed(status, apply); applyErr != nil {
			res.Success = false
			res.Error = applyErr.Error()
			report.Feeds = append(report.Feeds, res)
			report.EndedAt = f.now()
			return report, applyErr
		}
		report.Feeds = append(report.Feeds, res)
	}
	report.EndedAt = f.now()
	return report, nil
}

type httpResult struct {
	body         []byte
	etag         string
	lastModified string
	notModified  bool
}

func (f *Fetcher) get(ctx context.Context, rawURL string, etag, lastModified string) (httpResult, error) {
	return f.getWithHeaders(ctx, rawURL, etag, lastModified, nil)
}

type httpStatusError struct {
	code       int
	host       string
	retryAfter time.Duration
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d from %s", e.code, e.host)
}

func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil {
		if d := time.Until(when); d > 0 {
			return d
		}
	}
	return 0
}

func (f *Fetcher) getWithHeaders(ctx context.Context, rawURL string, etag, lastModified string, headers map[string]string) (httpResult, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return httpResult{}, fmt.Errorf("invalid feed URL: %w", err)
	}
	if u.Scheme != "https" {
		if u.Scheme != "http" || !loopbackHost(u.Hostname()) {
			return httpResult{}, fmt.Errorf("feed URL %q must use https (http is allowed only on loopback)", rawURL)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return httpResult{}, err
	}
	req.Header.Set("Accept", "application/json, text/csv;q=0.9, */*;q=0.1")
	req.Header.Set("User-Agent", "CScanner vulnerability-intelligence/1")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return httpResult{etag: etag, lastModified: lastModified, notModified: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return httpResult{}, &httpStatusError{
			code: resp.StatusCode, host: u.Host,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}
	limit := f.maxBody()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return httpResult{}, fmt.Errorf("reading feed body: %w", err)
	}
	if int64(len(raw)) > limit {
		return httpResult{}, fmt.Errorf("feed body exceeds the %d byte limit", limit)
	}
	// The EPSS daily CSV is a gzip file served as a plain download, so Go's
	// transport does not decompress it. Detect the gzip magic and enforce the
	// same size limit on the expanded data.
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return httpResult{}, fmt.Errorf("decoding gzip feed body: %w", err)
		}
		defer zr.Close()
		raw, err = io.ReadAll(io.LimitReader(zr, limit+1))
		if err != nil {
			return httpResult{}, fmt.Errorf("decoding gzip feed body: %w", err)
		}
		if int64(len(raw)) > limit {
			return httpResult{}, fmt.Errorf("expanded feed body exceeds the %d byte limit", limit)
		}
	}
	return httpResult{
		body: raw, etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified"),
	}, nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NVD -----------------------------------------------------------------------

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []nvdCPEMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdMetric struct {
	BaseSeverity string `json:"baseSeverity"`
	CVSSData     struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// retryWait decides whether a failed NVD page is worth retrying. Rate limits,
// 5xx responses, client timeouts and transport/read failures are transient;
// local validation, size-limit, redirect and 4xx errors are not.
func retryWait(ctx context.Context, err error, base time.Duration, attempt int) (time.Duration, bool) {
	// A done caller context stops the refresh. A request-level client timeout
	// leaves ctx alive, so it is transient and must be retried.
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return 0, false
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		if statusErr.code != http.StatusTooManyRequests && statusErr.code < 500 {
			return 0, false
		}
		if statusErr.retryAfter > 0 {
			return minDuration(statusErr.retryAfter, 2*time.Minute), true
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "byte limit") || strings.Contains(msg, "must use https") ||
		strings.Contains(msg, "invalid feed URL") || strings.Contains(msg, "invalid NVD URL") {
		return 0, false
	}
	wait := base
	for i := 0; i < attempt; i++ {
		wait *= 2
		if wait >= 60*time.Second {
			return 60 * time.Second, true
		}
	}
	return wait, true
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func (f *Fetcher) fetchNVD(ctx context.Context, cfg FeedConfig, prev FeedStatus) (map[string]CVE, string, string, error) {
	now := f.now()
	base, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, "", "", fmt.Errorf("invalid NVD URL: %w", err)
	}
	var etag, lastModified string
	delta := map[string]CVE{}
	startIndex := 0
	for page := 0; page < maxNVDPages; page++ {
		q := base.Query()
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", strconv.Itoa(startIndex))
		if !prev.LastSuccess.IsZero() {
			since := prev.LastSuccess.Add(-nvdIncrementalSlack)
			oldest := now.Add(-maxNVDLookbackDays * 24 * time.Hour)
			if since.Before(oldest) {
				since = oldest
			}
			q.Set("lastModStartDate", since.UTC().Format("2006-01-02T15:04:05.000Z"))
			q.Set("lastModEndDate", now.UTC().Format("2006-01-02T15:04:05.000Z"))
		}
		pageURL := *base
		pageURL.RawQuery = q.Encode()
		var headers map[string]string
		if f.NVDAPIKey != "" {
			headers = map[string]string{"apiKey": f.NVDAPIKey}
		}
		if page > 0 {
			if err := sleepContext(ctx, f.nvdInterval()); err != nil {
				return nil, "", "", err
			}
		}
		res, err := f.getWithHeaders(ctx, pageURL.String(), etagForPage(page, prev), lastModifiedForPage(page, prev), headers)
		for attempt := 0; err != nil; attempt++ {
			wait, retry := retryWait(ctx, err, f.nvdInterval(), attempt)
			if !retry || attempt >= 5 {
				break
			}
			if err := sleepContext(ctx, wait); err != nil {
				return nil, "", "", err
			}
			res, err = f.getWithHeaders(ctx, pageURL.String(), etagForPage(page, prev), lastModifiedForPage(page, prev), headers)
		}
		if err != nil {
			return nil, "", "", err
		}
		if res.notModified {
			return delta, prev.ETag, prev.LastModified, nil
		}
		if page == 0 {
			etag, lastModified = res.etag, res.lastModified
		}
		var doc nvdResponse
		if err := json.Unmarshal(res.body, &doc); err != nil {
			return nil, "", "", fmt.Errorf("decoding NVD response: %w", err)
		}
		for i := range doc.Vulnerabilities {
			c := parseNVDCVE(doc.Vulnerabilities[i].CVE)
			if c.ID == "" {
				continue
			}
			delta[c.ID] = c
		}
		startIndex += len(doc.Vulnerabilities)
		if len(doc.Vulnerabilities) == 0 || startIndex >= doc.TotalResults || doc.TotalResults == 0 {
			break
		}
	}
	return delta, etag, lastModified, nil
}

// A conditional request is only meaningful for the first page of an
// incremental query, so later pages are fetched unconditionally.
func etagForPage(page int, prev FeedStatus) string {
	if page == 0 {
		return prev.ETag
	}
	return ""
}

func lastModifiedForPage(page int, prev FeedStatus) string {
	if page == 0 {
		return prev.LastModified
	}
	return ""
}

func parseNVDCVE(doc nvdCVE) CVE {
	c := CVE{
		ID:        strings.ToUpper(strings.TrimSpace(doc.ID)),
		Published: parseFeedTime(doc.Published),
		Modified:  parseFeedTime(doc.LastModified),
	}
	for _, d := range doc.Descriptions {
		if strings.EqualFold(d.Lang, "en") && strings.TrimSpace(d.Value) != "" {
			c.Summary = d.Value
			break
		}
	}
	metric, version := pickNVDFirst(doc.Metrics.V31, doc.Metrics.V30, doc.Metrics.V2)
	if metric == nil {
		// A CVE with no CVSS metric is still recorded; severity falls back to
		// the advisory or medium during detection and is never invented.
		c.CVSSVersion = version
	} else {
		c.CVSSScore = metric.CVSSData.BaseScore
		c.CVSSVector = metric.CVSSData.VectorString
		c.CVSSVersion = metric.CVSSData.Version
		if c.CVSSVersion == "" {
			c.CVSSVersion = version
		}
		c.CVSSSeverity = strings.ToLower(strings.TrimSpace(metric.CVSSData.BaseSeverity))
		if c.CVSSSeverity == "" {
			c.CVSSSeverity = strings.ToLower(strings.TrimSpace(metric.BaseSeverity))
		}
		if c.CVSSSeverity == "" {
			c.CVSSSeverity = severityFromScore(c.CVSSScore)
		}
	}
	seen := map[string]struct{}{}
	for _, conf := range doc.Configurations {
		for _, node := range conf.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				vendor, product := cpeVendorProduct(m.Criteria)
				if vendor == "" || product == "" {
					continue
				}
				key := m.Criteria + "|" + m.VersionStartIncluding + "|" + m.VersionStartExcluding + "|" + m.VersionEndIncluding + "|" + m.VersionEndExcluding
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				c.CPEs = append(c.CPEs, AffectedProduct{
					Vendor: vendor, Product: product, Criteria: m.Criteria,
					VersionStartIncluding: m.VersionStartIncluding,
					VersionStartExcluding: m.VersionStartExcluding,
					VersionEndIncluding:   m.VersionEndIncluding,
					VersionEndExcluding:   m.VersionEndExcluding,
				})
			}
		}
	}
	return c
}

func pickNVDFirst(groups ...[]nvdMetric) (*nvdMetric, string) {
	versions := []string{"3.1", "3.0", "2.0"}
	for i, group := range groups {
		if len(group) > 0 {
			return &group[0], versions[i]
		}
	}
	return nil, ""
}

// cpeVendorProduct extracts vendor and product from a CPE 2.3 criteria string.
func cpeVendorProduct(criteria string) (string, string) {
	parts := strings.Split(criteria, ":")
	if len(parts) < 5 {
		return "", ""
	}
	return strings.ToLower(parts[3]), strings.ToLower(parts[4])
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return ""
	}
}

func parseFeedTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000", "2006-01-02", "2006-01-02T15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// KEV -----------------------------------------------------------------------

type kevResponse struct {
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		VendorProject              string `json:"vendorProject"`
		Product                    string `json:"product"`
		VulnerabilityName          string `json:"vulnerabilityName"`
		DateAdded                  string `json:"dateAdded"`
		ShortDescription           string `json:"shortDescription"`
		RequiredAction             string `json:"requiredAction"`
		DueDate                    string `json:"dueDate"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

func (f *Fetcher) fetchKEV(ctx context.Context, cfg FeedConfig, prev FeedStatus) (map[string]CVE, string, string, error) {
	res, err := f.get(ctx, cfg.URL, prev.ETag, prev.LastModified)
	if err != nil {
		return nil, "", "", err
	}
	if res.notModified {
		return map[string]CVE{}, prev.ETag, prev.LastModified, nil
	}
	var doc kevResponse
	if err := json.Unmarshal(res.body, &doc); err != nil {
		return nil, "", "", fmt.Errorf("decoding CISA KEV feed: %w", err)
	}
	delta := make(map[string]CVE, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id == "" {
			continue
		}
		delta[id] = CVE{
			ID: id, KEVVendor: v.VendorProject, KEVProduct: v.Product, KEVName: v.VulnerabilityName,
			KEVAdded: parseFeedTime(v.DateAdded), KEVDueDate: parseFeedTime(v.DueDate),
			KEVRequiredAction: v.RequiredAction, KEVRansomware: v.KnownRansomwareCampaignUse,
		}
	}
	return delta, res.etag, res.lastModified, nil
}

// EPSS ----------------------------------------------------------------------

func (f *Fetcher) fetchEPSS(ctx context.Context, cfg FeedConfig, prev FeedStatus) (map[string]CVE, string, string, error) {
	res, err := f.get(ctx, cfg.URL, prev.ETag, prev.LastModified)
	if err != nil {
		return nil, "", "", err
	}
	if res.notModified {
		return map[string]CVE{}, prev.ETag, prev.LastModified, nil
	}
	delta, err := parseEPSS(res.body, f.now())
	if err != nil {
		return nil, "", "", err
	}
	return delta, res.etag, res.lastModified, nil
}

func parseEPSS(raw []byte, now time.Time) (map[string]CVE, error) {
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	r.LazyQuotes = true
	out := map[string]CVE{}
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading EPSS CSV: %w", err)
		}
		if len(rec) < 2 {
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(rec[0]))
		if !strings.HasPrefix(id, "CVE-") {
			continue // header or comment
		}
		score, err := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		if err != nil || score < 0 || score > 1 {
			return nil, fmt.Errorf("EPSS row for %s has invalid score %q", id, rec[1])
		}
		var percentile float64
		if len(rec) >= 3 && strings.TrimSpace(rec[2]) != "" {
			percentile, err = strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
			if err != nil || percentile < 0 || percentile > 1 {
				return nil, fmt.Errorf("EPSS row for %s has invalid percentile %q", id, rec[2])
			}
		}
		out[id] = CVE{ID: id, EPSSScore: score, EPSSPercentile: percentile, EPSSUpdatedAt: now.UTC()}
	}
	return out, nil
}

// Vendor feeds --------------------------------------------------------------

func (f *Fetcher) fetchVendor(ctx context.Context, cfg FeedConfig, prev FeedStatus) ([]Advisory, string, string, error) {
	res, err := f.get(ctx, cfg.URL, prev.ETag, prev.LastModified)
	if err != nil {
		return nil, "", "", err
	}
	if res.notModified {
		return nil, prev.ETag, prev.LastModified, nil
	}
	trimmed := strings.TrimSpace(string(res.body))
	var feed VendorFeed
	switch {
	case strings.HasPrefix(trimmed, "["):
		if err := json.Unmarshal(res.body, &feed.Advisories); err != nil {
			return nil, "", "", fmt.Errorf("decoding vendor advisory feed %s: %w", cfg.Name, err)
		}
	case strings.HasPrefix(trimmed, "{"):
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&feed); err != nil {
			return nil, "", "", fmt.Errorf("decoding vendor advisory feed %s: %w", cfg.Name, err)
		}
	default:
		return nil, "", "", fmt.Errorf("vendor advisory feed %s is not JSON", cfg.Name)
	}
	if feed.Vendor != "" {
		for i := range feed.Advisories {
			if strings.TrimSpace(feed.Advisories[i].Vendor) == "" {
				feed.Advisories[i].Vendor = feed.Vendor
			}
		}
	}
	// Validate the whole batch before it is merged, so a malformed advisory
	// cannot leave a half-imported fixed-version set in local storage.
	tmp := newDatabase()
	if _, err := tmp.MergeAdvisories(feed.Advisories); err != nil {
		return nil, "", "", fmt.Errorf("vendor advisory feed %s: %w", cfg.Name, err)
	}
	return feed.Advisories, res.etag, res.lastModified, nil
}
