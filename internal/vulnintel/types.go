// Package vulnintel implements CScanner's server-side vulnerability
// intelligence pipeline: ingestion of public vulnerability feeds, local
// persistence with health tracking, vendor-specific version matching and
// detection enrichment (CVSS, CISA KEV, EPSS).
//
// The package is server-side only. Agents never receive intelligence data and
// no decision here changes an agent's trust relationship or update path.
package vulnintel

import (
	"time"
)

// SchemaVersion is the on-disk format of the local intelligence database.
const SchemaVersion = 1

// Feed kinds supported by the fetcher.
const (
	KindNVD    = "nvd"
	KindKEV    = "kev"
	KindEPSS   = "epss"
	KindVendor = "vendor"
)

// Feed health status values.
const (
	HealthFresh       = "fresh"
	HealthStale       = "stale"
	HealthDegraded    = "degraded"
	HealthUnavailable = "unavailable"
)

// FeedConfig declares one configured intelligence source.
type FeedConfig struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	URL  string `json:"url"`
}

// FeedStatus is the persisted health and incremental-update cursor of one feed.
type FeedStatus struct {
	Name         string    `json:"name"`
	Kind         string    `json:"kind"`
	URL          string    `json:"url"`
	LastAttempt  time.Time `json:"last_attempt,omitempty"`
	LastSuccess  time.Time `json:"last_success,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Items        int       `json:"items"` // loaded records from this feed
	Changed      int       `json:"changed_last_run,omitempty"`
}

// Health reports freshness at the given time. "degraded" means usable data
// exists but the latest refresh failed; "stale" means the newest successful
// refresh is older than maxAge; "unavailable" means the feed never succeeded.
func (f FeedStatus) Health(now time.Time, maxAge time.Duration) string {
	if f.LastSuccess.IsZero() {
		return HealthUnavailable
	}
	if !f.LastAttempt.IsZero() && f.LastAttempt.After(f.LastSuccess) && f.LastError != "" {
		return HealthDegraded
	}
	if maxAge > 0 && now.Sub(f.LastSuccess) > maxAge {
		return HealthStale
	}
	return HealthFresh
}

// AffectedProduct is the NVD CPE applicability data retained for a CVE.
type AffectedProduct struct {
	Vendor                string `json:"vendor,omitempty"`
	Product               string `json:"product,omitempty"`
	VersionStartIncluding string `json:"version_start_including,omitempty"`
	VersionStartExcluding string `json:"version_start_excluding,omitempty"`
	VersionEndIncluding   string `json:"version_end_including,omitempty"`
	VersionEndExcluding   string `json:"version_end_excluding,omitempty"`
	Criteria              string `json:"criteria,omitempty"`
}

// CVE is one vulnerability record with its enrichment. Zero values mean the
// source did not supply the value; they are never shown as a real score.
type CVE struct {
	ID                string            `json:"id"`
	Summary           string            `json:"summary,omitempty"`
	CVSSScore         float64           `json:"cvss_score,omitempty"`
	CVSSVector        string            `json:"cvss_vector,omitempty"`
	CVSSSeverity      string            `json:"cvss_severity,omitempty"`
	CVSSVersion       string            `json:"cvss_version,omitempty"`
	EPSSScore         float64           `json:"epss_score,omitempty"`
	EPSSPercentile    float64           `json:"epss_percentile,omitempty"`
	EPSSUpdatedAt     time.Time         `json:"epss_updated_at,omitempty"`
	KEV               bool              `json:"kev,omitempty"`
	KEVVendor         string            `json:"kev_vendor,omitempty"`
	KEVProduct        string            `json:"kev_product,omitempty"`
	KEVName           string            `json:"kev_name,omitempty"`
	KEVAdded          time.Time         `json:"kev_added,omitempty"`
	KEVDueDate        time.Time         `json:"kev_due_date,omitempty"`
	KEVRequiredAction string            `json:"kev_required_action,omitempty"`
	KEVRansomware     string            `json:"kev_ransomware,omitempty"`
	Published         time.Time         `json:"published,omitempty"`
	Modified          time.Time         `json:"modified,omitempty"`
	CPEs              []AffectedProduct `json:"cpes,omitempty"`
}

// Advisory is a vendor-specific fixed-version statement. It may cover one OS
// release (Release + FixedVersion) or several (FixedVersions keyed by release
// or distribution name). Package applies to package ecosystems; Product
// applies to application and operating-system product matching.
type Advisory struct {
	ID            string            `json:"id"`
	Vendor        string            `json:"vendor"`
	OS            []string          `json:"os,omitempty"`
	Release       string            `json:"release,omitempty"`
	Package       string            `json:"package,omitempty"`
	Product       string            `json:"product,omitempty"`
	FixedVersion  string            `json:"fixed_version,omitempty"`
	FixedVersions map[string]string `json:"fixed_versions,omitempty"`
	FixedBuild    string            `json:"fixed_build,omitempty"`
	KBs           []string          `json:"kbs,omitempty"`
	CVEs          []string          `json:"cves"`
	Severity      string            `json:"severity,omitempty"`
	Published     time.Time         `json:"published,omitempty"`
	URL           string            `json:"url,omitempty"`
}

// VendorFeed is the documented JSON envelope accepted by a vendor feed URL.
// A feed may also be a bare JSON array of Advisory objects.
type VendorFeed struct {
	Vendor     string     `json:"vendor"`
	Advisories []Advisory `json:"advisories"`
}

// database is the persisted intelligence document.
type database struct {
	SchemaVersion int                   `json:"schema_version"`
	UpdatedAt     time.Time             `json:"updated_at,omitempty"`
	Feeds         map[string]FeedStatus `json:"feeds,omitempty"`
	CVEs          map[string]CVE        `json:"cves,omitempty"`
	Advisories    map[string]Advisory   `json:"advisories,omitempty"`
}

// Snapshot is a read-only copy of the intelligence data for assessment and
// API rendering. Maps are copied so callers never race with a refresh.
type Snapshot struct {
	UpdatedAt  time.Time
	Feeds      map[string]FeedStatus
	CVEs       map[string]CVE
	Advisories map[string]Advisory
	// ReadError is set when the PostgreSQL store held cached data but could not
	// be reloaded. The snapshot then carries the last known data, not the
	// current database state, and health reports it as stale.
	ReadError string
}

// FeedHealthView is the API and console view of one feed.
type FeedHealthView struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	URL         string    `json:"url"`
	Status      string    `json:"status"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Items       int       `json:"items"`
	Changed     int       `json:"changed_last_run,omitempty"`
}

// HealthView is the API and console view of vulnerability intelligence health.
type HealthView struct {
	UpdatedAt  time.Time        `json:"updated_at,omitempty"`
	StaleAfter string           `json:"stale_after,omitempty"`
	Available  bool             `json:"available"`
	Status     string           `json:"status"`
	Reasons    []string         `json:"reasons,omitempty"`
	CVEs       int              `json:"cves"`
	Advisories int              `json:"advisories"`
	Feeds      []FeedHealthView `json:"feeds"`
}
