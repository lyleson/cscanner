package vulnintel

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// Result is the vulnerability assessment of one endpoint. Complete is false
// when the agent report or intelligence feeds cannot support a verdict; in
// that case Findings is empty and the server must keep previous findings.
type Result struct {
	Complete       bool        `json:"complete"`
	Reasons        []string    `json:"reasons,omitempty"`
	AssessedAt     time.Time   `json:"assessed_at"`
	IntelUpdatedAt time.Time   `json:"intel_updated_at,omitempty"`
	Findings       []Detection `json:"findings,omitempty"`
}

// Detection is one correlated CVE for one endpoint with its enrichment and
// the evidence that produced the match.
type Detection struct {
	Identifier     string            `json:"identifier"`
	Severity       v1.Severity       `json:"severity"`
	ObservedAt     time.Time         `json:"observed_at"`
	Summary        string            `json:"summary,omitempty"`
	CVSSScore      float64           `json:"cvss_score,omitempty"`
	CVSSVector     string            `json:"cvss_vector,omitempty"`
	EPSSScore      float64           `json:"epss_score,omitempty"`
	EPSSPercentile float64           `json:"epss_percentile,omitempty"`
	KEV            bool              `json:"kev,omitempty"`
	KEVAdded       string            `json:"kev_added,omitempty"`
	KEVDueDate     string            `json:"kev_due_date,omitempty"`
	Evidence       map[string]string `json:"evidence,omitempty"`
}

// Assess correlates endpoint inventory and patch state against the snapshot.
// It requires a complete agent patch assessment, an inventory snapshot and
// fresh, available intelligence. Only then is an empty finding list a clean
// result; otherwise Complete is false with explicit reasons.
func Assess(snap Snapshot, inv *v1.InventoryItem, patch *v1.PatchState, now time.Time, maxAge time.Duration) Result {
	res := Result{AssessedAt: now.UTC(), IntelUpdatedAt: snap.UpdatedAt}
	if inv == nil {
		res.Reasons = append(res.Reasons, "inventory_unavailable")
	}
	if patch == nil {
		res.Reasons = append(res.Reasons, "patch_state_unavailable")
	} else if !patch.Complete {
		detail := strings.Join(patch.IncompleteReasons, ",")
		if detail == "" {
			detail = "reason_not_reported"
		}
		res.Reasons = append(res.Reasons, "assessment_incomplete:"+detail)
	}
	health := snap.HealthOf(now, maxAge)
	if !health.Available {
		for _, r := range health.Reasons {
			res.Reasons = append(res.Reasons, "intelligence_unavailable: "+r)
		}
		if len(health.Reasons) == 0 {
			res.Reasons = append(res.Reasons, "intelligence_unavailable")
		}
	}
	if len(res.Reasons) > 0 {
		res.Complete = false
		return res
	}
	res.Complete = true

	osInfo := inv.OS
	if osInfo == nil {
		osInfo = patch.OS
	}
	software := inv.Software
	matched := map[string]*matchCandidate{}

	// Vendor advisories: authoritative fixed versions for packages, products
	// and operating-system builds/KBs.
	advKeys := make([]string, 0, len(snap.Advisories))
	for k := range snap.Advisories {
		advKeys = append(advKeys, k)
	}
	sort.Strings(advKeys)
	for _, key := range advKeys {
		adv := snap.Advisories[key]
		for _, m := range matchAdvisory(adv, osInfo, patch, software) {
			for _, cve := range adv.CVEs {
				addCandidate(matched, cve, m, "vendor_advisory", now)
			}
		}
	}

	// NVD CPE applicability: covers CVEs that have no vendor fixed-version
	// advisory yet, using product names and version ranges from NVD data.
	cveIDs := make([]string, 0, len(snap.CVEs))
	for id := range snap.CVEs {
		cveIDs = append(cveIDs, id)
	}
	sort.Strings(cveIDs)
	for _, id := range cveIDs {
		c := snap.CVEs[id]
		if len(c.CPEs) == 0 {
			continue
		}
		for _, ap := range c.CPEs {
			if m, ok := matchCPE(ap, software); ok {
				m.vendor = "nvd"
				addCandidate(matched, id, m, "nvd_cpe", now)
			}
		}
	}

	ids := make([]string, 0, len(matched))
	for id := range matched {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	res.Findings = make([]Detection, 0, len(ids))
	for _, id := range ids {
		res.Findings = append(res.Findings, buildDetection(id, matched[id], snap.CVEs[id], now))
	}
	return res
}

type matchCandidate struct {
	vendor     string
	packages   map[string]struct{}
	installed  map[string]struct{}
	fixed      map[string]struct{}
	advisories map[string]struct{}
	sources    map[string]struct{}
	severity   v1.Severity
	cpeProduct string
}

func addCandidate(all map[string]*matchCandidate, cve string, in matchCandidate, source string, now time.Time) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return
	}
	c := all[cve]
	if c == nil {
		c = &matchCandidate{
			packages: map[string]struct{}{}, installed: map[string]struct{}{},
			fixed: map[string]struct{}{}, advisories: map[string]struct{}{},
			sources: map[string]struct{}{},
		}
		all[cve] = c
	}
	if c.vendor == "" {
		c.vendor = in.vendor
	}
	for k := range in.packages {
		c.packages[k] = struct{}{}
	}
	for k := range in.installed {
		c.installed[k] = struct{}{}
	}
	for k := range in.fixed {
		c.fixed[k] = struct{}{}
	}
	for k := range in.advisories {
		c.advisories[k] = struct{}{}
	}
	c.sources[source] = struct{}{}
	if severityRank[in.severity] > severityRank[c.severity] {
		c.severity = in.severity
	}
	if in.cpeProduct != "" {
		c.cpeProduct = in.cpeProduct
	}
}

func newMatch(vendor string) matchCandidate {
	return matchCandidate{
		vendor:   vendor,
		packages: map[string]struct{}{}, installed: map[string]struct{}{},
		fixed: map[string]struct{}{}, advisories: map[string]struct{}{},
		sources: map[string]struct{}{},
	}
}

func (m *matchCandidate) addPackage(name, installed, fixed string) {
	m.packages[name] = struct{}{}
	m.installed[installed] = struct{}{}
	if fixed != "" {
		m.fixed[fixed] = struct{}{}
	}
}

// matchAdvisory returns the matching facts if the advisory applies to this
// endpoint. It deliberately avoids matching a package advisory against another
// vendor or release: a fixed version from Ubuntu 24.04 is not a fixed version
// for Debian 12 or RHEL 9.
func matchAdvisory(a Advisory, osInfo *v1.OSInfo, patch *v1.PatchState, software []v1.SoftwareItem) []matchCandidate {
	var out []matchCandidate
	vendor := strings.ToLower(strings.TrimSpace(a.Vendor))
	if osInfo != nil && !advisoryOSMatches(a, vendor, osInfo) {
		return nil
	}
	if len(a.OS) > 0 && (osInfo == nil || !advisoryOSListMatches(a.OS, osInfo)) {
		return nil
	}

	// Package ecosystems.
	if a.Package != "" {
		fixedForRelease := advisoryFixedVersions(a, vendor, osInfo)
		if len(fixedForRelease) == 0 {
			return nil
		}
		for _, sw := range software {
			if !packageNameMatches(a.Package, sw.Name) {
				continue
			}
			for _, fixed := range fixedForRelease {
				if fixed == "" {
					continue
				}
				if CompareVersion(vendor, sw.Version, fixed) < 0 {
					m := newMatch(vendor)
					m.addPackage(sw.Name, sw.Version, fixed)
					m.advisories[a.ID] = struct{}{}
					m.severity = normalizeSeverity(a.Severity)
					out = append(out, m)
				}
			}
		}
		return out
	}

	// OS build / KB advisories (typically Microsoft).
	if a.Product != "" && osInfo != nil && productMatchesOS(a.Product, osInfo) {
		if advisoryKBInstalled(a.KBs, patch) {
			return nil
		}
		fixed := strings.TrimSpace(a.FixedBuild)
		if fixed != "" {
			if CompareDotted(buildString(osInfo), fixed) < 0 {
				m := newMatch(vendor)
				m.packages[strings.TrimSpace(a.Product)] = struct{}{}
				m.installed[buildString(osInfo)] = struct{}{}
				m.fixed[fixed] = struct{}{}
				m.advisories[a.ID] = struct{}{}
				m.severity = normalizeSeverity(a.Severity)
				m.cpeProduct = a.Product
				out = append(out, m)
			}
		}
	}

	// Application product advisories.
	if a.Product != "" {
		fixed := strings.TrimSpace(a.FixedVersion)
		if fixed != "" {
			for _, sw := range software {
				if !productNameMatches(a.Product, sw.Name) {
					continue
				}
				if CompareVersion(vendor, sw.Version, fixed) < 0 {
					m := newMatch(vendor)
					m.addPackage(sw.Name, sw.Version, fixed)
					m.advisories[a.ID] = struct{}{}
					m.severity = normalizeSeverity(a.Severity)
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func advisoryOSMatches(a Advisory, vendor string, os *v1.OSInfo) bool {
	if vendor == "" {
		return true
	}
	name := strings.ToLower(os.Name)
	release := strings.ToLower(os.Release)
	if strings.Contains(name, vendor) || strings.Contains(release, vendor) {
		return true
	}
	// Distribution family aliases used in vendor advisory feeds.
	switch vendor {
	case "ubuntu":
		return strings.Contains(name, "ubuntu")
	case "debian":
		return strings.Contains(name, "debian")
	case "redhat", "rhel":
		for _, alias := range []string{"red hat", "rhel", "fedora", "centos", "rocky", "alma", "oracle"} {
			if strings.Contains(name, alias) {
				return true
			}
		}
	case "microsoft":
		return strings.Contains(name, "windows")
	}
	for _, id := range a.OS {
		if osMatchesToken(id, os) {
			return true
		}
	}
	return false
}

func advisoryOSListMatches(list []string, os *v1.OSInfo) bool {
	for _, token := range list {
		if osMatchesToken(token, os) {
			return true
		}
	}
	return false
}

func osMatchesToken(token string, os *v1.OSInfo) bool {
	t := strings.ToLower(strings.TrimSpace(token))
	if t == "" || t == "*" || t == "all" {
		return true
	}
	name := strings.ToLower(os.Name)
	release := strings.ToLower(os.Release)
	if strings.Contains(name, t) || release == t || strings.Contains(release, t) {
		return true
	}
	// Family aliases used by vendor feeds: a RHEL advisory names rhel/redhat,
	// while os-release calls the product Red Hat Enterprise Linux.
	switch t {
	case "rhel", "redhat":
		for _, alias := range []string{"red hat", "fedora", "centos", "rocky", "alma", "oracle"} {
			if strings.Contains(name, alias) {
				return true
			}
		}
	case "ubuntu":
		return strings.Contains(name, "ubuntu")
	case "debian":
		return strings.Contains(name, "debian")
	case "microsoft", "windows":
		return strings.Contains(name, "windows")
	}
	return false
}

// advisoryFixedVersions returns the fixed versions that apply to the device's
// OS release. With FixedVersions it selects only matching keys; with a single
// FixedVersion it checks Release when given.
func advisoryFixedVersions(a Advisory, vendor string, os *v1.OSInfo) []string {
	release := ""
	if os != nil {
		release = strings.TrimSpace(os.Release)
	}
	if len(a.FixedVersions) > 0 {
		var out []string
		keys := make([]string, 0, len(a.FixedVersions))
		for k := range a.FixedVersions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "" || strings.EqualFold(k, "all") || strings.EqualFold(k, "default") {
				out = append(out, a.FixedVersions[k])
				continue
			}
			if release != "" && strings.EqualFold(k, release) {
				out = append(out, a.FixedVersions[k])
				continue
			}
			if os != nil && strings.EqualFold(k, strings.TrimSpace(os.Name)) {
				out = append(out, a.FixedVersions[k])
			}
		}
		return dedupeStrings(out)
	}
	if a.FixedVersion == "" {
		return nil
	}
	if a.Release != "" && !strings.EqualFold(a.Release, "all") && (release == "" || !strings.EqualFold(a.Release, release)) {
		// A Ubuntu advisory might name the codename instead of VERSION_ID; do
		// not match a release-specific advisory to an unknown release.
		if os == nil || !strings.EqualFold(a.Release, strings.TrimSpace(os.Name)) {
			return nil
		}
	}
	return []string{a.FixedVersion}
}

func advisoryKBInstalled(kbs []string, patch *v1.PatchState) bool {
	if patch == nil || len(kbs) == 0 {
		return false
	}
	for _, kb := range kbs {
		for _, installed := range patch.Installed {
			if strings.EqualFold(strings.TrimSpace(kb), strings.TrimSpace(installed)) {
				return true
			}
		}
	}
	return false
}

func packageNameMatches(want, got string) bool {
	want = strings.TrimSpace(want)
	got = strings.TrimSpace(got)
	if want == "" || got == "" {
		return false
	}
	return strings.EqualFold(want, got)
}

func productMatchesOS(product string, os *v1.OSInfo) bool {
	p := strings.ToLower(strings.TrimSpace(product))
	if p == "" {
		return false
	}
	return strings.Contains(strings.ToLower(os.Name), p)
}

func productNameMatches(product, name string) bool {
	p := normalizeName(product)
	n := normalizeName(name)
	if p == "" || n == "" {
		return false
	}
	return p == n || strings.Contains(n, p) || strings.Contains(p, n)
}

func matchCPE(ap AffectedProduct, software []v1.SoftwareItem) (matchCandidate, bool) {
	m := newMatch("nvd")
	if ap.Product == "" {
		return m, false
	}
	prodNorm := normalizeName(ap.Product)
	for _, sw := range software {
		nameNorm := normalizeName(sw.Name)
		if nameNorm == "" || prodNorm == "" {
			continue
		}
		if nameNorm != prodNorm && !strings.HasPrefix(nameNorm, prodNorm+" ") && !strings.HasPrefix(nameNorm, prodNorm+":") {
			continue
		}
		// The CPE vendor must agree with the software publisher when both are
		// present; this keeps an unrelated same-named package from matching.
		vendor := normalizeName(ap.Vendor)
		if vendor != "" && vendor != "*" && vendor != "-" && sw.Publisher != "" {
			pub := normalizeName(sw.Publisher)
			if pub != vendor && !strings.Contains(pub, vendor) && !strings.Contains(vendor, pub) && vendor != prodNorm {
				continue
			}
		}
		version := strings.TrimSpace(sw.Version)
		if !cpeVersionAffected(ap, version) {
			continue
		}
		fixed := cpeFixedBound(ap)
		m.addPackage(sw.Name, version, fixed)
		m.cpeProduct = ap.Product
		m.sources["nvd_cpe"] = struct{}{}
		return m, true
	}
	return m, false
}

func cpeVersionAffected(ap AffectedProduct, installed string) bool {
	if installed == "" {
		return false
	}
	// Concrete version in the criteria string.
	if ap.VersionStartIncluding == "" && ap.VersionStartExcluding == "" &&
		ap.VersionEndIncluding == "" && ap.VersionEndExcluding == "" {
		ver := cpeVersion(ap.Criteria)
		if ver == "" || ver == "*" || ver == "-" {
			return true // product-level match with any installed version
		}
		return CompareDotted(installed, ver) == 0
	}
	if ap.VersionStartIncluding != "" && CompareDotted(installed, ap.VersionStartIncluding) < 0 {
		return false
	}
	if ap.VersionStartExcluding != "" && CompareDotted(installed, ap.VersionStartExcluding) <= 0 {
		return false
	}
	if ap.VersionEndIncluding != "" && CompareDotted(installed, ap.VersionEndIncluding) > 0 {
		return false
	}
	if ap.VersionEndExcluding != "" && CompareDotted(installed, ap.VersionEndExcluding) >= 0 {
		return false
	}
	return true
}

func cpeVersion(criteria string) string {
	parts := strings.Split(criteria, ":")
	if len(parts) < 6 {
		return ""
	}
	return parts[5]
}

func cpeFixedBound(ap AffectedProduct) string {
	if ap.VersionEndExcluding != "" {
		return ap.VersionEndExcluding
	}
	if ap.VersionEndIncluding != "" {
		return ap.VersionEndIncluding
	}
	return ""
}

func buildDetection(id string, m *matchCandidate, cve CVE, now time.Time) Detection {
	d := Detection{Identifier: id, ObservedAt: now.UTC(), Summary: cve.Summary}
	sev := normalizeSeverity(cve.CVSSSeverity)
	if cve.CVSSScore > 0 && sev == "" {
		sev = normalizeSeverity(severityFromScore(cve.CVSSScore))
	}
	if severityRank[sev] == 0 {
		sev = m.severity
	}
	if severityRank[sev] == 0 {
		// A confirmed CVE without a score is still actionable; medium is the
		// documented fallback and evidence says no score was published.
		sev = v1.SeverityMedium
	}
	d.Severity = sev
	d.CVSSScore = cve.CVSSScore
	d.CVSSVector = cve.CVSSVector
	d.EPSSScore = cve.EPSSScore
	d.EPSSPercentile = cve.EPSSPercentile
	d.KEV = cve.KEV
	if !cve.KEVAdded.IsZero() {
		d.KEVAdded = cve.KEVAdded.UTC().Format("2006-01-02")
	}
	if !cve.KEVDueDate.IsZero() {
		d.KEVDueDate = cve.KEVDueDate.UTC().Format("2006-01-02")
	}
	ev := map[string]string{
		"cve":        id,
		"vendor":     m.vendor,
		"advisories": joinSorted(m.advisories),
		"sources":    joinSorted(m.sources),
		"packages":   joinSorted(m.packages),
		"installed":  joinSorted(m.installed),
		"fixed":      joinSorted(m.fixed),
	}
	if cve.Summary != "" {
		ev["summary"] = truncate(cve.Summary, 300)
	}
	if cve.CVSSScore > 0 {
		ev["cvss_score"] = strconv.FormatFloat(cve.CVSSScore, 'f', 1, 64)
		ev["cvss_vector"] = cve.CVSSVector
	}
	if cve.KEV {
		ev["kev"] = "true"
		if d.KEVAdded != "" {
			ev["kev_added"] = d.KEVAdded
		}
		if d.KEVDueDate != "" {
			ev["kev_due_date"] = d.KEVDueDate
		}
		if cve.KEVRequiredAction != "" {
			ev["kev_required_action"] = cve.KEVRequiredAction
		}
		if cve.KEVRansomware != "" {
			ev["kev_ransomware"] = cve.KEVRansomware
		}
	}
	if cve.EPSSScore > 0 || cve.EPSSUpdatedAt.After(time.Time{}) {
		ev["epss_score"] = strconv.FormatFloat(cve.EPSSScore, 'f', 4, 64)
		ev["epss_percentile"] = strconv.FormatFloat(cve.EPSSPercentile, 'f', 4, 64)
	}
	if cve.Published.After(time.Time{}) {
		ev["published"] = cve.Published.UTC().Format("2006-01-02")
	}
	d.Evidence = ev
	return d
}

func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' || r == '_' || r == '.' || r == '/' {
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func normalizeSeverity(s string) v1.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return v1.SeverityCritical
	case "high", "important":
		return v1.SeverityHigh
	case "medium", "moderate":
		return v1.SeverityMedium
	case "low":
		return v1.SeverityLow
	case "info", "informational", "none":
		return v1.SeverityInfo
	}
	return ""
}

var severityRank = map[v1.Severity]int{
	"":                  0,
	v1.SeverityInfo:     1,
	v1.SeverityLow:      2,
	v1.SeverityMedium:   3,
	v1.SeverityHigh:     4,
	v1.SeverityCritical: 5,
}

func joinSorted(m map[string]struct{}) string {
	if len(m) == 0 {
		return ""
	}
	list := make([]string, 0, len(m))
	for k := range m {
		if strings.TrimSpace(k) != "" {
			list = append(list, k)
		}
	}
	sort.Strings(list)
	return strings.Join(list, ",")
}

func dedupeStrings(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func buildString(os *v1.OSInfo) string {
	if os == nil {
		return ""
	}
	if os.Revision == "" {
		return os.Build
	}
	return os.Build + "." + os.Revision
}
