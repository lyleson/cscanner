// Package patch implements the server-side patch catalogue and the assessment it
// produces (ARCHITECTURE.md §6.1).
//
// The catalogue is data, not code: entries give an update identifier its meaning
// (classification, severity, supersedence) and baselines state the build floor a
// release is expected to be on. Assessment combines those facts with what the
// agent reported. It never recomputes applicability, because only the endpoint's
// own update stack can know that (ARCHITECTURE.md §6.1, MANDATORY).
package patch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// Notice codes. They are stable: operators search logs and the console for them.
const (
	NoticeAssessmentIncomplete = "assessment_incomplete"
	NoticeCatalogueGap         = "catalogue_gap"
)

// Entry is one update in the catalogue.
type Entry struct {
	ID             string       `json:"id"`
	Kind           v1.PatchKind `json:"kind,omitempty"`
	Products       []string     `json:"products,omitempty"`
	Classification string       `json:"classification,omitempty"`
	Severity       v1.Severity  `json:"severity,omitempty"`
	CVEs           []string     `json:"cves,omitempty"`
	Supersedes     []string     `json:"supersedes,omitempty"`
	SupersededBy   []string     `json:"superseded_by,omitempty"`
	ReleasedAt     time.Time    `json:"released_at,omitempty"`
}

// Baseline is the expected build floor for one OS release.
type Baseline struct {
	OSProduct       string    `json:"os_product,omitempty"`
	OSRelease       string    `json:"os_release"`
	BuildPrefix     string    `json:"build_prefix,omitempty"`
	MinimumBuild    int       `json:"minimum_build"`
	MinimumRevision int       `json:"minimum_revision,omitempty"`
	CycleAt         time.Time `json:"cycle_at"`
	SupportEnd      time.Time `json:"support_end,omitempty"`
	Track           string    `json:"track,omitempty"`
}

// Catalogue is the server-maintained patch data (ARCHITECTURE.md §6, §6.1.1).
// Nothing here is signed or trusted by an agent, because an agent makes no
// decision from it.
type Catalogue struct {
	Version   string     `json:"catalogue_version"`
	Entries   []Entry    `json:"entries"`
	Baselines []Baseline `json:"baselines"`

	byID       map[string]*Entry
	supersedes map[string][]string
}

// Load decodes and validates a catalogue document. Unknown fields are rejected:
// a typo in hand-maintained data would otherwise silently drop supersedence and
// make a fully patched device look stale.
func Load(r io.Reader) (*Catalogue, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var c Catalogue
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decoding catalogue: %w", err)
	}
	if strings.TrimSpace(c.Version) == "" {
		return nil, fmt.Errorf("catalogue_version is required")
	}
	if err := c.prepare(); err != nil {
		return nil, err
	}
	return &c, nil
}

// LoadFile loads a catalogue from a JSON file.
func LoadFile(path string) (*Catalogue, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Load(f)
}

// Empty is the catalogue used when no data has been imported. It knows nothing,
// so every device gets a catalogue_gap notice instead of a verdict.
func Empty() *Catalogue {
	c := &Catalogue{}
	c.index()
	return c
}

func (c *Catalogue) prepare() error {
	seen := make(map[string]struct{}, len(c.Entries))
	for i := range c.Entries {
		e := &c.Entries[i]
		if strings.TrimSpace(e.ID) == "" {
			return fmt.Errorf("entries[%d]: id is required", i)
		}
		if _, dup := seen[e.ID]; dup {
			return fmt.Errorf("entries[%d]: duplicate id %q", i, e.ID)
		}
		seen[e.ID] = struct{}{}
		if e.Kind == "" {
			e.Kind = v1.PatchKindKB
		}
		if !e.Kind.Valid() {
			return fmt.Errorf("entries[%d] (%s): kind %q is not valid", i, e.ID, e.Kind)
		}
		if e.Severity != "" && !e.Severity.Valid() {
			return fmt.Errorf("entries[%d] (%s): severity %q is not valid", i, e.ID, e.Severity)
		}
	}
	seenBaselines := make(map[string]int, len(c.Baselines))
	for i := range c.Baselines {
		b := &c.Baselines[i]
		if strings.TrimSpace(b.OSRelease) == "" {
			return fmt.Errorf("baselines[%d]: os_release is required", i)
		}
		key := strings.ToLower(strings.TrimSpace(b.OSProduct)) + "\x00" + strings.ToLower(strings.TrimSpace(b.OSRelease))
		if prev, dup := seenBaselines[key]; dup {
			return fmt.Errorf("baselines[%d]: duplicate baseline for product %q release %q (first at baselines[%d])",
				i, b.OSProduct, b.OSRelease, prev)
		}
		seenBaselines[key] = i
	}
	c.index()
	if err := c.checkCycles(); err != nil {
		return err
	}
	return nil
}

// checkCycles refuses a supersedence graph with a cycle: supersedence is a DAG
// (ARCHITECTURE.md §6.1.1), and a loop would make the satisfied set and the
// update that resolves a cluster depend on where the walk started.
func (c *Catalogue) checkCycles() error {
	const (
		unvisited = iota
		visiting
		done
	)
	state := make(map[string]int, len(c.Entries))
	var stack []string
	var visit func(id string) error
	visit = func(id string) error {
		switch state[id] {
		case visiting:
			start := 0
			for i, v := range stack {
				if v == id {
					start = i
					break
				}
			}
			cycle := append(append([]string(nil), stack[start:]...), id)
			return fmt.Errorf("supersedence cycle: %s", strings.Join(cycle, " -> "))
		case done:
			return nil
		}
		state[id] = visiting
		stack = append(stack, id)
		for _, next := range c.supersedes[id] {
			if err := visit(next); err != nil {
				return err
			}
		}
		stack = stack[:len(stack)-1]
		state[id] = done
		return nil
	}
	for i := range c.Entries {
		id := c.Entries[i].ID
		if state[id] == unvisited {
			if err := visit(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// Canonical returns the catalogue in the normalized form the import tool
// writes: the supersedence graph transitively reduced, superseded_by filled in
// as the inverse of every catalogued edge, duplicate edges dropped, and entries
// and baselines sorted so identical data produces identical bytes. The
// receiver is not changed.
func (c *Catalogue) Canonical() *Catalogue {
	out := &Catalogue{
		Version:   c.Version,
		Entries:   make([]Entry, len(c.Entries)),
		Baselines: append([]Baseline(nil), c.Baselines...),
	}
	if out.Baselines == nil {
		out.Baselines = []Baseline{}
	}
	byID := make(map[string]*Entry, len(c.Entries))
	for i := range c.Entries {
		e := c.Entries[i]
		e.Products = append([]string(nil), e.Products...)
		e.CVEs = append([]string(nil), e.CVEs...)
		e.Supersedes = nil
		e.SupersededBy = nil
		out.Entries[i] = e
		byID[e.ID] = &out.Entries[i]
	}

	// The deduplicated edge set comes from both fields, because either side
	// can express the same relation.
	edges := make(map[string]map[string]struct{})
	nodes := make(map[string]struct{})
	addEdge := func(from, to string) {
		if from == "" || to == "" || from == to {
			return
		}
		if edges[from] == nil {
			edges[from] = make(map[string]struct{})
		}
		edges[from][to] = struct{}{}
		nodes[from] = struct{}{}
		nodes[to] = struct{}{}
	}
	for from, targets := range c.supersedes {
		for _, to := range targets {
			addEdge(from, to)
		}
	}

	// Reachability from every node, so a direct edge that another path already
	// covers can be removed (transitive reduction of the DAG).
	reach := make(map[string]map[string]bool, len(nodes))
	for start := range nodes {
		seen := map[string]bool{}
		var queue []string
		for to := range edges[start] {
			if !seen[to] {
				seen[to] = true
				queue = append(queue, to)
			}
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for to := range edges[cur] {
				if !seen[to] {
					seen[to] = true
					queue = append(queue, to)
				}
			}
		}
		reach[start] = seen
	}
	direct := make(map[string]map[string]struct{}, len(edges))
	for from, targets := range edges {
		kept := make(map[string]struct{}, len(targets))
		for to := range targets {
			redundant := false
			for via := range targets {
				if via != to && reach[via] != nil && reach[via][to] {
					redundant = true
					break
				}
			}
			if !redundant {
				kept[to] = struct{}{}
			}
		}
		if len(kept) > 0 {
			direct[from] = kept
		}
	}

	for from, targets := range direct {
		for to := range targets {
			if e := byID[from]; e != nil {
				e.Supersedes = append(e.Supersedes, to)
			}
			if e := byID[to]; e != nil {
				e.SupersededBy = append(e.SupersededBy, from)
			}
		}
	}
	for i := range out.Entries {
		e := &out.Entries[i]
		sort.Strings(e.Supersedes)
		sort.Strings(e.SupersededBy)
		sort.Strings(e.CVEs)
		sort.Strings(e.Products)
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].ID < out.Entries[j].ID })
	sort.SliceStable(out.Baselines, func(i, j int) bool {
		if out.Baselines[i].OSProduct != out.Baselines[j].OSProduct {
			return out.Baselines[i].OSProduct < out.Baselines[j].OSProduct
		}
		return out.Baselines[i].OSRelease < out.Baselines[j].OSRelease
	})
	// Index the result so a canonical catalogue is directly usable and
	// canonicalizing it again produces the same graph.
	out.index()
	return out
}

// CanonicalJSON renders the canonical form as indented JSON with a trailing
// newline, so identical data produces identical bytes.
func (c *Catalogue) CanonicalJSON() ([]byte, error) {
	raw, err := json.MarshalIndent(c.Canonical(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// index prepares the lookup tables and the supersedence graph. A
// superseded_by edge is the inverse of a supersedes edge, so both forms build
// the same graph whichever side the data uses.
func (c *Catalogue) index() {
	c.byID = make(map[string]*Entry, len(c.Entries))
	c.supersedes = make(map[string][]string, len(c.Entries))
	for i := range c.Entries {
		e := &c.Entries[i]
		c.byID[e.ID] = e
		c.supersedes[e.ID] = append(c.supersedes[e.ID], e.Supersedes...)
		for _, successor := range e.SupersededBy {
			c.supersedes[successor] = append(c.supersedes[successor], e.ID)
		}
	}
}

// ancestors returns everything id supersedes, transitively. Referenced ids that
// are not catalogued themselves are still walked: they only stop mattering
// because they never become a candidate update.
func (c *Catalogue) ancestors(id string) []string {
	seen := map[string]struct{}{id: {}}
	var out []string
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, parent := range c.supersedes[cur] {
			if _, dup := seen[parent]; dup {
				continue
			}
			seen[parent] = struct{}{}
			out = append(out, parent)
			queue = append(queue, parent)
		}
	}
	return out
}

// Verdict is the server's assessment of one device's reported patch state.
//
// Complete is false when the assessment could not be made, which is not the
// same as "nothing wrong": a caller must keep the previous findings instead of
// resolving them (ARCHITECTURE.md §6.1.4).
type Verdict struct {
	CatalogueVersion string       `json:"catalogue_version,omitempty"`
	Complete         bool         `json:"complete"`
	ExpectedBuild    string       `json:"expected_build,omitempty"`
	Outstanding      []string     `json:"outstanding,omitempty"`
	Notices          []Notice     `json:"notices,omitempty"`
	Findings         []v1.Finding `json:"findings,omitempty"`
}

// Notice explains why an assessment is incomplete or ungoverned.
type Notice struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Assess evaluates one reported patch item against the catalogue. It returns
// findings with the stable identifiers of ARCHITECTURE.md §6.1.5 and never
// installs, removes or hides an update.
func (c *Catalogue) Assess(state *v1.PatchState, now time.Time) *Verdict {
	if state == nil {
		return nil
	}
	v := &Verdict{CatalogueVersion: c.Version, Complete: state.Complete}
	if c.Version == "" {
		v.Complete = false
		v.Notices = append(v.Notices, Notice{Code: NoticeCatalogueGap, Detail: "no patch catalogue has been imported"})
		return v
	}
	if !state.Complete {
		v.Notices = append(v.Notices, Notice{
			Code:   NoticeAssessmentIncomplete,
			Detail: strings.Join(state.IncompleteReasons, ","),
		})
		return v
	}
	at := state.CollectedAt
	if at.IsZero() {
		at = now
	}

	// 1. Satisfied set: everything reachable through supersedence from what is
	// installed. An installed successor satisfies its ancestors.
	installed := make(map[string]struct{}, len(state.Installed))
	for _, id := range state.Installed {
		installed[id] = struct{}{}
	}
	satisfied := make(map[string]struct{}, len(state.Installed))
	for id := range installed {
		for _, ancestor := range c.ancestors(id) {
			satisfied[ancestor] = struct{}{}
		}
	}

	// 2. Outstanding: applicable to this device's scope and not satisfied.
	var outstanding []*Entry
	for i := range c.Entries {
		e := &c.Entries[i]
		if !e.appliesTo(state) {
			continue
		}
		if _, ok := installed[e.ID]; ok {
			continue
		}
		if _, ok := satisfied[e.ID]; ok {
			continue
		}
		outstanding = append(outstanding, e)
	}

	// 3-5. One finding per supersedence cluster, at the update that resolves it.
	updateFindings := c.clusterFindings(outstanding, at)
	for _, f := range updateFindings {
		v.Outstanding = append(v.Outstanding, f.Identifier)
	}
	v.Findings = append(v.Findings, updateFindings...)

	// Per-release build floor and end-of-support (ARCHITECTURE.md §6.1.3).
	var baselineFindings []v1.Finding
	bl := c.baseline(state)
	if bl == nil {
		v.Notices = append(v.Notices, Notice{
			Code:   NoticeCatalogueGap,
			Detail: "no baseline for " + scopeOf(state),
		})
	} else {
		v.ExpectedBuild = fmt.Sprintf("%d.%d", bl.MinimumBuild, bl.MinimumRevision)
		build, revision, ok := parseBuild(state.OS)
		switch {
		case !ok:
			v.Notices = append(v.Notices, Notice{
				Code:   NoticeCatalogueGap,
				Detail: "the reported build cannot be compared with the baseline",
			})
		case belowFloor(build, revision, bl):
			baselineFindings = append(baselineFindings, newFinding(
				"BASELINE:"+bl.OSRelease+":"+bl.CycleAt.UTC().Format("2006-01-02"),
				v1.SeverityHigh, at,
				map[string]string{
					"expected_build": v.ExpectedBuild,
					"reported_build": buildString(state.OS),
					"cycle":          bl.CycleAt.UTC().Format("2006-01-02"),
					"track":          bl.Track,
				},
			))
		}
		if !bl.SupportEnd.IsZero() && now.After(bl.SupportEnd) {
			supportEnd := bl.SupportEnd.UTC().Format("2006-01-02")
			eol := newFinding("EOL:"+bl.OSRelease, v1.SeverityHigh, at,
				map[string]string{"support_end": supportEnd})
			aggregated := []v1.Finding{eol}
			if len(updateFindings) > 0 {
				aggregated = append(aggregated, newFinding(
					"os_unsupported_unpatched", maxSeverity(updateFindings), at,
					map[string]string{
						"outstanding": strconv.Itoa(len(updateFindings)),
						"support_end": supportEnd,
					},
				))
			}
			// An unsupported OS is the actionable fact; enumerating hundreds of
			// CVEs on it buries that behind noise.
			v.Findings = append(baselineFindings, aggregated...)
			c.stampVersion(v.Findings)
			return v
		}
	}
	v.Findings = append(v.Findings, baselineFindings...)
	sort.Slice(v.Findings, func(i, j int) bool { return v.Findings[i].Identifier < v.Findings[j].Identifier })
	c.stampVersion(v.Findings)
	return v
}

// stampVersion records the catalogue version on every finding. A verdict on
// unchanged device data changes when the catalogue does, so the finding itself
// has to say which data judged it (COMPATIBILITY.md §4.1).
func (c *Catalogue) stampVersion(findings []v1.Finding) {
	for i := range findings {
		if findings[i].Evidence == nil {
			findings[i].Evidence = make(map[string]string, 1)
		}
		findings[i].Evidence["catalogue_version"] = c.Version
	}
}

// clusterFindings groups outstanding updates by connected component of the
// supersedence graph and reports one finding per cluster.
func (c *Catalogue) clusterFindings(outstanding []*Entry, at time.Time) []v1.Finding {
	if len(outstanding) == 0 {
		return nil
	}
	byID := make(map[string]*Entry, len(outstanding))
	for _, e := range outstanding {
		byID[e.ID] = e
	}
	adjacent := make(map[string][]string, len(outstanding))
	for _, e := range outstanding {
		for _, other := range c.supersedes[e.ID] {
			if _, ok := byID[other]; ok {
				adjacent[e.ID] = append(adjacent[e.ID], other)
				adjacent[other] = append(adjacent[other], e.ID)
			}
		}
	}

	var out []v1.Finding
	visited := make(map[string]struct{}, len(outstanding))
	for _, start := range outstanding {
		if _, done := visited[start.ID]; done {
			continue
		}
		visited[start.ID] = struct{}{}
		cluster := []*Entry{start}
		queue := []string{start.ID}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, next := range adjacent[cur] {
				if _, done := visited[next]; done {
					continue
				}
				visited[next] = struct{}{}
				cluster = append(cluster, byID[next])
				queue = append(queue, next)
			}
		}

		resolving := clusterHead(cluster)
		sort.Slice(cluster, func(i, j int) bool { return cluster[i].ID < cluster[j].ID })
		chain := make([]string, 0, len(cluster))
		cves := make(map[string]struct{})
		for _, e := range cluster {
			chain = append(chain, e.ID)
			for _, cve := range e.CVEs {
				cves[cve] = struct{}{}
			}
		}
		evidence := map[string]string{"superseded_chain": strings.Join(chain, ",")}
		if len(cves) > 0 {
			names := make([]string, 0, len(cves))
			for cve := range cves {
				names = append(names, cve)
			}
			sort.Strings(names)
			evidence["cves"] = strings.Join(names, ",")
		}
		out = append(out, newFinding(resolving.identifier(), clusterSeverity(cluster), at, evidence))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identifier < out[j].Identifier })
	return out
}

// clusterHead is the member no other member supersedes: the update that
// actually resolves the cluster. If the data is cyclic, the newest member is
// chosen so the result stays deterministic.
func clusterHead(cluster []*Entry) *Entry {
	superseded := make(map[string]struct{}, len(cluster))
	for _, e := range cluster {
		for _, s := range e.Supersedes {
			superseded[s] = struct{}{}
		}
	}
	heads := make([]*Entry, 0, 1)
	for _, e := range cluster {
		if _, ok := superseded[e.ID]; !ok {
			heads = append(heads, e)
		}
	}
	if len(heads) == 0 {
		heads = cluster
	}
	best := heads[0]
	for _, h := range heads[1:] {
		if h.ReleasedAt.After(best.ReleasedAt) || (h.ReleasedAt.Equal(best.ReleasedAt) && h.ID > best.ID) {
			best = h
		}
	}
	return best
}

// identifier namespaces the update so a patch finding never collides with a
// vulnerability or configuration finding (ARCHITECTURE.md §6.1.5).
func (e *Entry) identifier() string {
	if e.Kind == v1.PatchKindPackage {
		return "PKG:" + e.ID
	}
	return "KB:" + e.ID
}

// appliesTo reports whether the entry is in scope for the reported products and
// identifier namespace. An entry with no products applies to every product of
// its kind; a package entry never applies to a KB report, or a Linux device
// would inherit Windows updates.
func (e *Entry) appliesTo(state *v1.PatchState) bool {
	kind := state.Kind
	if kind == "" {
		kind = v1.PatchKindKB
	}
	if e.Kind != kind {
		return false
	}
	if len(e.Products) == 0 {
		return true
	}
	for _, want := range e.Products {
		for _, reported := range state.Products {
			if strings.EqualFold(strings.TrimSpace(want), strings.TrimSpace(reported)) {
				return true
			}
		}
	}
	return false
}

// baseline finds the row for the device's release. It is a data lookup, never a
// guess: no matching row means the device cannot be evaluated (§6.1.3).
func (c *Catalogue) baseline(state *v1.PatchState) *Baseline {
	if state.OS == nil {
		return nil
	}
	for i := range c.Baselines {
		b := &c.Baselines[i]
		if !strings.EqualFold(strings.TrimSpace(b.OSRelease), strings.TrimSpace(state.OS.Release)) {
			continue
		}
		if b.OSProduct != "" && !strings.Contains(strings.ToLower(state.OS.Name), strings.ToLower(b.OSProduct)) {
			continue
		}
		if b.BuildPrefix != "" && !strings.HasPrefix(strings.TrimSpace(state.OS.Build), b.BuildPrefix) {
			continue
		}
		return b
	}
	return nil
}

func belowFloor(build, revision int, b *Baseline) bool {
	if build != b.MinimumBuild {
		return build < b.MinimumBuild
	}
	return revision < b.MinimumRevision
}

// parseBuild reads the numeric build and revision. A non-numeric build cannot be
// compared, which is reported as a catalogue gap rather than assumed patched.
func parseBuild(info *v1.OSInfo) (build, revision int, ok bool) {
	if info == nil {
		return 0, 0, false
	}
	build, err := strconv.Atoi(strings.TrimSpace(info.Build))
	if err != nil {
		return 0, 0, false
	}
	revision = 0
	if s := strings.TrimSpace(info.Revision); s != "" {
		revision, err = strconv.Atoi(s)
		if err != nil {
			return 0, 0, false
		}
	}
	return build, revision, true
}

func buildString(info *v1.OSInfo) string {
	if info == nil {
		return ""
	}
	if info.Revision == "" {
		return info.Build
	}
	return info.Build + "." + info.Revision
}

func scopeOf(state *v1.PatchState) string {
	if state.OS == nil {
		return "an unreported operating system"
	}
	if state.OS.Release == "" {
		return state.OS.Name
	}
	return state.OS.Name + " " + state.OS.Release
}

var severityRank = map[v1.Severity]int{
	"":                  0,
	v1.SeverityInfo:     1,
	v1.SeverityLow:      2,
	v1.SeverityMedium:   3,
	v1.SeverityHigh:     4,
	v1.SeverityCritical: 5,
}

// clusterSeverity is the maximum severity in the cluster, with a floor from the
// update classification: a security classification is never downgraded by a
// missing CVSS score (ARCHITECTURE.md §6.1.2 rule 5).
func clusterSeverity(cluster []*Entry) v1.Severity {
	best := v1.SeverityInfo
	for _, e := range cluster {
		if severityRank[e.Severity] > severityRank[best] {
			best = e.Severity
		}
		if floor := classificationFloor(e.Classification); severityRank[floor] > severityRank[best] {
			best = floor
		}
	}
	return best
}

// classificationFloor maps a vendor classification to the severity it cannot be
// downgraded below.
func classificationFloor(classification string) v1.Severity {
	c := strings.ToLower(classification)
	switch {
	case strings.Contains(c, "critical"):
		return v1.SeverityCritical
	case strings.Contains(c, "security"), strings.Contains(c, "important"):
		return v1.SeverityHigh
	}
	return ""
}

func maxSeverity(findings []v1.Finding) v1.Severity {
	best := v1.SeverityInfo
	for _, f := range findings {
		if severityRank[f.Severity] > severityRank[best] {
			best = f.Severity
		}
	}
	return best
}

func newFinding(identifier string, severity v1.Severity, at time.Time, evidence map[string]string) v1.Finding {
	return v1.Finding{
		ItemID:     "patch/" + identifier,
		Source:     v1.SourcePatch,
		Identifier: identifier,
		Severity:   severity,
		ObservedAt: at,
		State:      v1.FindingOpen,
		Evidence:   evidence,
	}
}
