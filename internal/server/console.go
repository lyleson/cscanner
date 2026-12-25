package server

import (
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
	"cscanner/internal/vulnintel"
)

// The console is server-rendered HTML with no external assets, so it works on
// an air-gapped deployment and needs no build step or browser-side data access.
// Reading renders state; the write actions (collect jobs, release decisions,
// finding triage and pending enrollment approval) are plain POST forms to this
// server that hand the submission to the same API handler, authorization and
// audit trail the JSON endpoint uses (console_actions.go). The page carries no
// script. A viewer sees no forms, and every form carries a per-account token so
// another site cannot submit it with the browser's credentials.
var consoleTemplate = template.Must(template.New("console").Funcs(template.FuncMap{
	// can reports whether the signed-in account may take an action; the
	// template offers only actions the account is allowed to take.
	"can": func(a accounts.Account, action string) bool { return a.AllowsAction(action) },
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 MST")
	},
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		d := time.Since(t)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return plural(int(d.Minutes()), "minute") + " ago"
		case d < 24*time.Hour:
			return plural(int(d.Hours()), "hour") + " ago"
		default:
			return plural(int(d.Hours()/24), "day") + " ago"
		}
	},
	"plural": plural,
	// tsp renders an optional time; a wave with no end has none.
	"tsp": func(t *time.Time) string {
		if t == nil || t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 MST")
	},
	"num": func(n int) int { return n + 1 },
	"yesno": func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	},
}).Parse(consoleHTML))

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

// consoleAuditLimit is how many audit records the page shows. The trail is read
// newest first, so the page carries the latest decisions and the API follows any
// query further back.
const consoleAuditLimit = 50

// consoleView is what the template renders.
type consoleView struct {
	Version     string
	Now         time.Time
	Enrollment  bool
	Totals      store.Totals
	Releases    []v1.ReleaseView
	Rollouts    []v1.RolloutView
	Policies    []store.PolicyAssignment
	Devices     []deviceView
	FleetFilter string
	Incomplete  int
	Audit       []audit.Event
	AuditOldest *time.Time
	AuditOn     bool
	// AuditDamaged and AuditTruncated are what the read could not show, so the
	// page does not pass a shorter list off as the whole trail.
	AuditDamaged   int
	AuditTruncated bool
	Retention      string

	IntelHealth    vulnintel.HealthView
	VulnRows       []vulnFindingRow
	VulnIncomplete int
	// Scoped reports that the account is limited to particular device groups or
	// devices, so the page shows only its devices and hides the fleet-wide sections.
	Scoped bool
	// Account is the authenticated operator. The template offers only the actions
	// its role, device scope and actions list allow; a local server with no
	// accounts has none, so it offers no forms.
	Account accounts.Account
	// CSRF is the per-account token every write form carries.
	CSRF string
	// ActionError is the reason a submitted form was not applied, shown above
	// the page when the console re-renders a refused or failed action.
	ActionError string
}

// totalsFor computes the console header counts over the devices the operator
// may see. An unrestricted account uses the store's fleet-wide totals; a
// group-scoped account's totals cover only its own devices.
func totalsFor(devices []deviceView) store.Totals {
	var t store.Totals
	for _, d := range devices {
		t.Devices++
		t.OpenFindings += d.OpenFindings
		if p := d.Patch; p != nil {
			t.MissingPatches += p.Missing
			if !p.Complete {
				t.IncompletePatches++
			}
			if p.PendingReboot {
				t.PendingReboot++
			}
		}
	}
	return t
}

// vulnFindingRow is one detected CVE with its endpoint and triage label.
type vulnFindingRow struct {
	DeviceID string
	Finding  store.Finding
	Triage   string
}

func findingTriage(f store.Finding) string {
	switch {
	case f.State == v1.FindingResolved:
		return "resolved"
	case f.State == v1.FindingException:
		return "exception (accepted)"
	case f.Acknowledged:
		return "acknowledged"
	default:
		return "open"
	}
}

func incompleteAssessment(d deviceView) bool {
	return d.Patch == nil || !d.Patch.Complete || d.Verdict == nil || !d.Verdict.Complete
}

// filterFleet narrows the request-local slice without changing the stored fleet.
func filterFleet(devices []deviceView, filter string) []deviceView {
	out := devices[:0]
	for _, d := range devices {
		var match bool
		switch filter {
		case "incomplete":
			match = incompleteAssessment(d)
		case "findings":
			match = d.OpenFindings > 0
		case "missing":
			match = d.Patch != nil && d.Patch.Missing > 0
		case "reboot":
			match = d.Patch != nil && d.Patch.PendingReboot
		case "policy":
			match = d.PolicyState == policyStateBehind || d.PolicyState == policyStateAhead
		case "windows", "linux":
			match = d.Platform == filter
		default:
			return devices
		}
		if match {
			out = append(out, d)
		}
	}
	return out
}

// handleConsole renders the fleet, release, rollout and audit view, with the
// write forms the signed-in account may use.
func (s *Server) handleConsole(w http.ResponseWriter, r *http.Request) {
	acct := operatorOrLocal(r)
	s.writeConsole(w, http.StatusOK, s.buildConsoleView(r, acct))
}

// buildConsoleView computes everything the page renders for one account.
func (s *Server) buildConsoleView(r *http.Request, acct accounts.Account) consoleView {
	now := time.Now().UTC()
	devices := s.deviceViews(acct)
	totals := s.data.Totals()
	if acct.Scoped() {
		totals = totalsFor(devices)
	}
	view := consoleView{
		Version:     buildinfo.Version,
		Now:         now,
		Enrollment:  s.enroll != nil,
		Totals:      totals,
		Devices:     devices,
		AuditOn:     s.audit != nil,
		Retention:   audit.RetentionPolicy,
		IntelHealth: s.vulnIntelHealth(now),
		Scoped:      acct.Scoped(),
		Account:     acct,
		CSRF:        consoleCSRFToken(acct),
	}
	if !acct.Scoped() {
		view.Releases = s.releaseViews()
		view.Rollouts = s.rolloutViews(now)
		view.Policies = s.data.PolicyAssignments()
	}
	// Count coverage across the whole fleet before narrowing the device table.
	for _, d := range devices {
		if incompleteAssessment(d) {
			view.Incomplete++
		}
		if d.Vuln == nil || !d.Vuln.Complete {
			view.VulnIncomplete++
		}
		for _, f := range d.Findings {
			if f.Source == v1.SourceVuln {
				view.VulnRows = append(view.VulnRows, vulnFindingRow{DeviceID: d.UUID, Finding: f, Triage: findingTriage(f)})
			}
		}
	}
	sort.Slice(view.VulnRows, func(i, j int) bool {
		if view.VulnRows[i].Finding.KEV != view.VulnRows[j].Finding.KEV {
			return view.VulnRows[i].Finding.KEV
		}
		if view.VulnRows[i].Finding.Identifier == view.VulnRows[j].Finding.Identifier {
			return view.VulnRows[i].DeviceID < view.VulnRows[j].DeviceID
		}
		return view.VulnRows[i].Finding.Identifier < view.VulnRows[j].Finding.Identifier
	})
	view.FleetFilter = r.URL.Query().Get("fleet")
	view.Devices = filterFleet(view.Devices, view.FleetFilter)
	if !acct.Scoped() {
		auditPart := s.consoleAudit()
		view.Audit = auditPart.Events
		view.AuditOldest = auditPart.Oldest
		view.AuditDamaged = auditPart.Damaged
		view.AuditTruncated = auditPart.Truncated
	}
	return view
}

// writeConsole sends one rendered console page. Form submission is limited to
// this server (form-action 'self'): the write forms post back here and nowhere
// else, and the page still carries no script.
func (s *Server) writeConsole(w http.ResponseWriter, status int, view consoleView) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")

	w.WriteHeader(status)
	if err := consoleTemplate.Execute(w, view); err != nil {
		s.log.Error("rendering console", "error", err)
	}
}

// consoleAuditView is the newest records for the page, with what the read could
// not show: a line that did not parse and a scan that stopped at its size bound.
type consoleAuditView struct {
	Events    []audit.Event
	Oldest    *time.Time
	Damaged   int
	Truncated bool
}

// consoleAudit reads the newest audit records for the page. A trail that cannot
// be read is logged and left out rather than failing the page: the fleet view is
// more useful than an error, and the API reports the problem.
func (s *Server) consoleAudit() consoleAuditView {
	if s.audit == nil {
		return consoleAuditView{}
	}
	result, err := s.audit.Read(audit.Query{Limit: consoleAuditLimit})
	if err != nil {
		s.log.Error("reading the audit trail for the console", "error", err)
		return consoleAuditView{}
	}
	out := consoleAuditView{Events: result.Events, Damaged: result.Damaged, Truncated: result.Truncated}
	if at, ok := s.audit.Span(); ok {
		out.Oldest = &at
	}
	return out
}

// releaseViews lists the channel decisions in the API shape. The console and
// GET /api/v1/admin/releases both render it, so the page and a script cannot
// disagree about a decision.
func (s *Server) releaseViews() []v1.ReleaseView {
	releases := s.data.Releases()
	out := make([]v1.ReleaseView, 0, len(releases))
	for _, rel := range releases {
		out = append(out, releaseView(rel))
	}
	return out
}

// rolloutViews lists every rollout with the progress and wave states of the API
// shape. The console and GET /api/v1/admin/rollouts both render it, so an
// operator reads one answer on both surfaces.
func (s *Server) rolloutViews(now time.Time) []v1.RolloutView {
	list := s.data.Rollouts()
	out := make([]v1.RolloutView, 0, len(list))
	for _, roll := range list {
		out = append(out, s.rolloutView(roll, now))
	}
	return out
}

// handleDevices serves the same read model as JSON for scripts and tests. A
// group-scoped account sees only its own devices and totals over them.
func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	acct := operatorOrLocal(r)
	devices := s.deviceViews(acct)
	totals := s.data.Totals()
	if acct.Scoped() {
		totals = totalsFor(devices)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"protocol": protocol.Current,
		"totals":   totals,
		"devices":  devices,
	})
}

const consoleHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CScanner</title>
<style>
  :root { color-scheme: light dark; --line: #8883; --muted: #6b7280; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 2rem 1.5rem 4rem; font: 15px/1.5 ui-sans-serif, system-ui, sans-serif; }
  header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 1rem; margin-bottom: 1.5rem; }
  h1 { font-size: 1.5rem; margin: 0; letter-spacing: -0.01em; }
  h2 { font-size: 1rem; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin: 2rem 0 .5rem; }
  .sub { color: var(--muted); }
  nav { display: flex; flex-wrap: wrap; gap: .5rem; margin: .75rem 0 1rem; }
  nav a { padding: .4rem .75rem; color: inherit; border: 1px solid var(--line); border-radius: .45rem; text-decoration: none; }
  nav a:hover, nav a:focus-visible { text-decoration: underline; }
  nav a[aria-current] { background: #155e75; color: white; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .75rem; margin-bottom: .5rem; }
  .card { border: 1px solid var(--line); border-radius: .5rem; padding: .75rem 1rem; }
  .card b { display: block; font-size: 1.5rem; line-height: 1.2; font-variant-numeric: tabular-nums; }
  .card span { color: var(--muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .06em; }
  .card.warn b { color: #b45309; }
  table { width: 100%; border-collapse: collapse; font-size: .9rem; }
  th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { font-weight: 600; color: var(--muted); white-space: nowrap; }
  td.num { font-variant-numeric: tabular-nums; }
  code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85em; }
  .muted { color: var(--muted); }
  .badge { display: inline-block; padding: 0 .4rem; border-radius: .3rem; border: 1px solid currentColor; font-size: .75rem; text-transform: uppercase; letter-spacing: .04em; }
  .badge.warn { color: #b45309; }
  .critical { color: #b91c1c; }
  .high { color: #c2410c; }
  .medium { color: #a16207; }
  .low { color: #0369a1; }
  .info { color: var(--muted); }
  details summary { cursor: pointer; color: var(--muted); }
  details table { margin-top: .5rem; }
  /* A table wider than the viewport scrolls inside its section instead of
     pushing the whole page sideways. */
  .scroll { overflow-x: auto; }
  /* A timestamp or an id is one value: it must not split at its own spaces when
     a column is narrow. A hash is one unbroken token, so it is allowed to break
     between characters rather than widen the table past the section. */
  .nowrap { white-space: nowrap; }
  /* A SHA-256 is 64 characters: a 32ch width breaks it in two even lines
     instead of a ragged tail, and stays inside its cell. */
  .hash { display: inline-block; width: 32ch; overflow-wrap: anywhere; }
  /* A list of ids may break inside one id when the row is narrow; a single hash
     in its own cell never does. */
  .wrap { overflow-wrap: anywhere; }
  .wave { border-top: 1px solid var(--line); padding: .5rem 0; }
  .wave:first-of-type { border-top: 0; padding-top: .25rem; }
  .wave-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: .5rem; }
  /* An endpoint's failure message can carry a hash or a path with no space in it:
     break it rather than push the plan sideways. */
  .wave p { margin: .3rem 0 0; overflow-wrap: anywhere; }
  .empty { border: 1px dashed var(--line); border-radius: .5rem; padding: 2rem; text-align: center; color: var(--muted); }
  /* Write forms are plain HTML with no script: one row of fields and a button. */
  form.inline { display: inline; }
  .formrow { display: flex; flex-wrap: wrap; gap: .35rem; align-items: center; margin-top: .4rem; }
  .formrow input[type="text"] { font: inherit; padding: .25rem .45rem; border: 1px solid var(--line); border-radius: .35rem; background: transparent; color: inherit; max-width: 100%; }
  form button { font: inherit; padding: .25rem .6rem; border: 1px solid var(--line); border-radius: .35rem; background: transparent; color: inherit; cursor: pointer; }
  form button:hover, form button:focus-visible { border-color: currentColor; }
  .action-error { border: 1px solid #b45309; border-radius: .5rem; padding: .75rem 1rem; margin-bottom: 1rem; }
  footer { margin-top: 3rem; color: var(--muted); font-size: .8rem; }
  @media (max-width: 44rem) {
    body { padding: 1.25rem 1rem 3rem; font-size: 14px; }
    h1 { font-size: 1.25rem; }
    header { gap: .25rem .75rem; margin-bottom: 1rem; }
    h2 { margin-top: 1.75rem; }
    th, td { padding: .4rem .45rem; }
    table { font-size: .82rem; }
    .card b { font-size: 1.3rem; }
    .card span { font-size: .72rem; }
    .empty { padding: 1.25rem; }
    /* A wide table cannot fit a phone: each row becomes a labelled block, so no
       column is cut off at the edge and nothing needs sideways scrolling. */
    table.stack, table.stack tbody, table.stack tr, table.stack td { display: block; }
    table.stack thead { display: none; }
    table.stack tr { border-bottom: 1px solid var(--line); padding: .6rem 0; }
    table.stack td { border: 0; padding: .2rem 0; }
    table.stack td::before {
      content: attr(data-label);
      display: block;
      color: var(--muted);
      font-size: .68rem;
      text-transform: uppercase;
      letter-spacing: .06em;
    }
    table.stack details table { display: table; }
    table.stack details { display: block; }
    table.stack details thead { display: table-header-group; }
    table.stack details tbody, table.stack details tr, table.stack details td { display: revert; }
    table.stack details td { border-bottom: 1px solid var(--line); padding: .45rem .6rem; }
    table.stack details td::before { content: none; }
  }
</style>
</head>
<body>
<header>
  <h1>CScanner</h1>
  <span class="sub">server <code>{{.Version}}</code> &middot; operator console &middot; <span class="nowrap">{{ts .Now}}</span>{{if .Account.Username}} &middot; signed in as <span class="mono">{{.Account.Username}}</span> ({{.Account.Role}}){{end}}</span>
</header>
{{if .ActionError}}<p class="action-error" role="alert"><strong>The action was not done.</strong> <span class="wrap">{{.ActionError}}</span></p>{{end}}
<nav aria-label="Console sections">
  <a href="#vulnerabilities">Vulnerabilities</a><a href="#devices">Devices</a>
  {{if not .Scoped}}<a href="#policy">Policy</a><a href="#releases">Releases</a><a href="#rollouts">Rollouts</a><a href="#audit">Audit trail</a>{{end}}
</nav>

<div class="cards">
  <div class="card"><b>{{.Totals.Devices}}</b><span>devices</span></div>
  <div class="card"><b>{{.Totals.OpenFindings}}</b><span>open findings</span></div>
  <div class="card"><b>{{.Totals.MissingPatches}}</b><span>missing patches</span></div>
  <div class="card{{if .Incomplete}} warn{{end}}"><b>{{.Incomplete}}</b><span>incomplete assessments</span></div>
  <div class="card"><b>{{.Totals.PendingReboot}}</b><span>pending reboot</span></div>
  <div class="card{{if not .IntelHealth.Available}} warn{{end}}"><b>{{.IntelHealth.Status}}</b><span>intelligence feeds</span></div>
  <div class="card{{if .VulnIncomplete}} warn{{end}}"><b>{{.VulnIncomplete}}</b><span>incomplete vulnerability assessments</span></div>
</div>

<section id="vulnerabilities">
<h2>Vulnerability intelligence</h2>
{{if .IntelHealth.Feeds}}
<div class="scroll">
<table class="stack">
  <thead><tr><th>Feed</th><th>Kind</th><th>Status</th><th>Last success</th><th>Last error</th><th>Items</th></tr></thead>
  <tbody>
  {{range .IntelHealth.Feeds}}
    <tr>
      <td class="mono" data-label="Feed">{{.Name}}</td>
      <td data-label="Kind">{{.Kind}}</td>
      <td data-label="Status"><span class="badge{{if ne .Status "fresh"}} warn{{end}}">{{.Status}}</span></td>
      <td data-label="Last success">{{if .LastSuccess}}{{ago .LastSuccess}}<br><span class="muted nowrap">{{ts .LastSuccess}}</span>{{else}}<span class="muted">never</span>{{end}}</td>
      <td data-label="Last error">{{if .LastError}}<span class="wrap">{{.LastError}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      <td class="num" data-label="Items">{{.Items}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{else}}
<p class="empty">No vulnerability feeds are configured. Vulnerability assessment is unavailable, not clean.</p>
{{end}}
<p class="muted">Data updated <span class="nowrap">{{ts .IntelHealth.UpdatedAt}}</span> &middot; {{.IntelHealth.CVEs}} CVEs &middot; {{.IntelHealth.Advisories}} vendor advisories &middot; stale after {{.IntelHealth.StaleAfter}}.</p>
{{if not .IntelHealth.Available}}
<p class="empty"><strong>Intelligence is {{.IntelHealth.Status}}.</strong> Endpoints with an unavailable, failed or stale feed are not assessed as clean; previous findings stay in place and the reasons are: {{range $i, $r := .IntelHealth.Reasons}}{{if $i}}; {{end}}{{$r}}{{end}}</p>
{{end}}
{{if .VulnRows}}
<div class="scroll">
<table class="stack">
  <thead><tr><th>Device</th><th>CVE</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Matched package</th><th>Lifecycle</th><th>Last seen</th></tr></thead>
  <tbody>
  {{range .VulnRows}}
    <tr>
      <td data-label="Device"><span class="mono">{{.DeviceID}}</span></td>
      <td data-label="CVE"><span class="mono">{{.Finding.Identifier}}</span>{{if .Finding.Summary}}<br><span class="muted wrap">{{.Finding.Summary}}</span>{{end}}</td>
      <td class="{{.Finding.Severity}}" data-label="Severity">{{.Finding.Severity}}</td>
      <td class="num" data-label="CVSS">{{if .Finding.CVSSScore}}{{printf "%.1f" .Finding.CVSSScore}}{{else}}<span class="muted">not published</span>{{end}}</td>
      <td class="num" data-label="EPSS">{{if index .Finding.Evidence "epss_score"}}{{.Finding.EPSSScore}} ({{.Finding.EPSSPercentile}} pct){{else}}<span class="muted">not published</span>{{end}}</td>
      <td data-label="KEV">{{if .Finding.KEV}}<span class="badge warn">KEV</span>{{if .Finding.KEVDueDate}}<br><span class="muted nowrap">due {{.Finding.KEVDueDate}}</span>{{end}}{{else}}<span class="muted">no</span>{{end}}</td>
      <td data-label="Matched package"><span class="wrap">{{index .Finding.Evidence "packages"}}</span>{{with index .Finding.Evidence "installed"}}<br><span class="muted">installed {{.}}</span>{{end}}{{with index .Finding.Evidence "fixed"}} &middot; fixed {{.}}{{end}}{{with index .Finding.Evidence "advisories"}}<br><span class="muted">{{.}}</span>{{end}}</td>
      <td data-label="Lifecycle"><span class="badge{{if ne .Finding.State "open"}} warn{{end}}">{{.Finding.State}}</span><br><span class="muted">{{.Triage}}{{if .Finding.ResolvedAt}} {{tsp .Finding.ResolvedAt}}{{end}}{{if .Finding.Reopens}} &middot; reopened {{.Finding.Reopens}}x{{end}}{{if .Finding.Note}}<br>{{.Finding.Note}}{{end}}</span>
        {{if can $.Account "finding.triage"}}
        <form method="post" action="/console/findings" class="formrow">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="device_id" value="{{.DeviceID}}">
          <input type="hidden" name="identifier" value="{{.Finding.Identifier}}">
          <input type="text" name="note" maxlength="500" placeholder="note (optional)" aria-label="Triage note for {{.Finding.Identifier}}">
          {{if ne .Finding.State "resolved"}}<button type="submit" name="action" value="acknowledge">Acknowledge</button><button type="submit" name="action" value="exception">Exception</button>{{end}}
          <button type="submit" name="action" value="reopen">Reopen</button>
        </form>
        {{end}}
      </td>
      <td data-label="Last seen">{{ago .Finding.LastSeen}}<br><span class="muted nowrap">{{ts .Finding.LastSeen}}</span><br><span class="muted">first {{ts .Finding.FirstSeen}}</span></td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{else}}
<p class="empty">{{if .VulnIncomplete}}No vulnerability findings are recorded. {{.VulnIncomplete}} endpoint(s) have an incomplete vulnerability assessment and are not clean.{{else if .IntelHealth.Available}}No known vulnerability findings match the current intelligence for the assessed endpoints.{{else}}No endpoints are assessed as clean while intelligence is unavailable.{{end}}</p>
{{end}}
</section>

{{if not .Scoped}}
<section id="policy">
<h2>Policy</h2>
{{if .Policies}}
<div class="scroll">
<table class="stack">
  <thead>
    <tr><th>Applies to</th><th>Revision</th><th>Schema</th><th>Published</th></tr>
  </thead>
  <tbody>
  {{range .Policies}}
    <tr>
      <td data-label="Applies to">{{if .Group}}<span class="muted">group</span> <span class="mono">{{.Group}}</span>{{else}}<span>Fleet-wide</span>{{end}}</td>
      <td class="num" data-label="Revision">{{.Revision}}</td>
      <td class="num" data-label="Schema">{{.SchemaVersion}}</td>
      <td data-label="Published">{{ago .PublishedAt}}<br><span class="muted nowrap">{{ts .PublishedAt}}</span></td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
<p class="muted">Sync responses name the revision a device must apply: its group's policy when one is published, otherwise the fleet-wide policy.</p>
{{else}}
<p class="empty">No policy published yet. Publish one with <code>-policy</code> or <code>-policy-group</code>; the sync response names the revision a device must apply.</p>
{{end}}
</section>

<section id="releases">
<h2>Releases</h2>
{{if .Releases}}
<div class="scroll">
<table class="stack">
  <thead>
    <tr><th>Channel</th><th>Release</th><th>Decision</th><th>Decided</th><th>Not before</th><th>Reason</th></tr>
  </thead>
  <tbody>
  {{range .Releases}}
    <tr>
      <td class="mono" data-label="Channel">{{.Channel}}</td>
      <td data-label="Release"><span class="mono nowrap">{{.Release}}</span>{{if .SHA256}}<br><span class="muted mono hash">{{.SHA256}}</span>{{end}}</td>
      <td data-label="Decision"><span class="badge{{if eq .State "rejected"}} warn{{end}}">{{.State}}</span></td>
      <td data-label="Decided">{{ago .DecidedAt}}<br><span class="muted nowrap">{{ts .DecidedAt}}</span>{{if .DecidedBy}}<br><span class="muted">{{.DecidedBy}}</span>{{end}}</td>
      <td data-label="Not before">{{if .NotBefore}}<span class="nowrap">{{tsp .NotBefore}}</span>{{else}}<span class="muted">none</span>{{end}}</td>
      <td data-label="Reason">{{if .Reason}}{{.Reason}}{{else}}<span class="muted">&mdash;</span>{{end}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{else}}
<p class="empty">No release decisions yet. An operator approves one release per channel and its exact package hash before any agent will install it.</p>
{{end}}
{{if and (not .Scoped) (or (can .Account "release.approve") (can .Account "release.reject"))}}
<form method="post" action="/console/releases" class="formrow" aria-label="Record a release decision">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="text" name="channel" placeholder="channel (for example stable)" aria-label="Channel" required>
  <input type="text" name="release" placeholder="release version" aria-label="Release version" required>
  <input type="text" name="sha256" placeholder="package SHA-256 (needed to approve)" aria-label="Package SHA-256">
  <input type="text" name="not_before" placeholder="not before, RFC3339 (optional)" aria-label="Not before">
  <input type="text" name="reason" placeholder="reason (optional)" aria-label="Reason">
  {{if can .Account "release.approve"}}<button type="submit" name="state" value="approved">Approve</button>{{end}}
  {{if can .Account "release.reject"}}<button type="submit" name="state" value="rejected">Reject</button>{{end}}
</form>
{{end}}

</section>

<section id="rollouts">
<h2>Rollouts</h2>
{{if .Rollouts}}
<div class="scroll">
<table class="stack">
  <thead>
    <tr><th>Rollout</th><th>Channel</th><th>Release</th><th>State</th><th>Scheduled</th><th>Waves</th></tr>
  </thead>
  <tbody>
  {{range .Rollouts}}
    <tr>
      <td data-label="Rollout">
        <span class="mono nowrap">{{.ID}}</span><br>
        <span class="muted">planned {{ago .CreatedAt}}{{if .CreatedBy}} by {{.CreatedBy}}{{end}}</span>
      </td>
      <td class="mono" data-label="Channel">{{.Channel}}</td>
      <td data-label="Release">
        <span class="mono">{{.Release}}</span><br>
        <span class="muted mono hash">{{.SHA256}}</span>
        {{if .Superseded}}<br><span class="badge warn">superseded</span>{{end}}
      </td>
      <td data-label="State"><span class="badge{{if eq .State "halted"}} warn{{end}}">{{.State}}</span></td>
      <td class="nowrap" data-label="Scheduled">{{ts .StartsAt}}</td>
      <td data-label="Waves">
        <details>
          <summary>{{len .Waves}} waves</summary>
          {{range $i, $w := .Waves}}
          <div class="wave">
            <div class="wave-head">
              <span class="mono">wave {{num $i}}</span>
              <span class="badge{{if eq $w.State "blocked"}} warn{{end}}">{{$w.State}}</span>
              <span class="muted">{{$w.Completed}} of {{$w.Devices}} installed</span>
              <span class="muted nowrap">{{if $w.WindowSeconds}}closes {{tsp $w.WindowClosesAt}}{{else}}no end{{end}}</span>
            </div>
            <p>
              {{if $w.Percent}}{{$w.Percent}}% of the channel{{end}}
              {{if $w.DeviceIDs}}{{if $w.Percent}} &middot; {{end}}devices <span class="mono wrap">{{range $j, $id := $w.DeviceIDs}}{{if $j}}, {{end}}{{$id}}{{end}}</span>{{end}}
              {{if $w.Groups}}{{if or $w.Percent $w.DeviceIDs}} &middot; {{end}}groups <span class="mono wrap">{{range $j, $g := $w.Groups}}{{if $j}}, {{end}}{{$g}}{{end}}</span>{{end}}
              {{if $w.PromoteOnHealth}}<br><span class="muted">waits for the wave before it to be healthy</span>{{end}}
            </p>
            <p class="muted">opens <span class="nowrap">{{ts $w.StartsAt}}</span></p>
            {{range $w.Failed}}
            <p><span class="mono">{{.DeviceID}}</span> <span class="muted">{{ago .At}}</span><br><span class="critical">{{.Message}}</span></p>
            {{end}}
          </div>
          {{end}}
        </details>
      </td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{else}}
<p class="empty">No rollouts have been planned. An approved release is offered to the whole channel until an operator narrows it with a staged plan.</p>
{{end}}

</section>

{{end}}
<section id="devices">
<h2>Devices</h2>
<nav aria-label="Filter devices">
  <a href="/#devices"{{if eq .FleetFilter ""}} aria-current="page"{{end}}>All devices</a>
  <a href="/?fleet=incomplete#devices"{{if eq .FleetFilter "incomplete"}} aria-current="page"{{end}}>Incomplete assessments</a>
  <a href="/?fleet=findings#devices"{{if eq .FleetFilter "findings"}} aria-current="page"{{end}}>Open findings</a>
  <a href="/?fleet=missing#devices"{{if eq .FleetFilter "missing"}} aria-current="page"{{end}}>Missing patches</a>
  <a href="/?fleet=reboot#devices"{{if eq .FleetFilter "reboot"}} aria-current="page"{{end}}>Pending reboot</a>
  <a href="/?fleet=policy#devices"{{if eq .FleetFilter "policy"}} aria-current="page"{{end}}>Policy drift</a>
  <a href="/?fleet=windows#devices"{{if eq .FleetFilter "windows"}} aria-current="page"{{end}}>Windows</a>
  <a href="/?fleet=linux#devices"{{if eq .FleetFilter "linux"}} aria-current="page"{{end}}>Linux</a>
</nav>
{{if .Scoped}}<p>This account is scoped to its device groups or listed devices. Showing {{len .Devices}} of {{.Totals.Devices}} devices.</p>{{else}}<p>Showing {{len .Devices}} of {{.Totals.Devices}} devices. Overview totals cover the entire fleet.</p>{{end}}
{{if .Devices}}
<div class="scroll">
<table class="stack">
  <thead>
    <tr>
      <th>Device</th><th>OS</th><th>Agent</th><th>Policy</th><th>Last seen</th>
      <th>Patch state</th><th>Findings</th><th>Jobs</th>
    </tr>
  </thead>
  <tbody>
  {{range .Devices}}
    <tr>
      <td data-label="Device">
        <span class="mono">{{.UUID}}</span><br>
        <span class="muted">{{.Platform}}/{{.Arch}}{{if .Channel}} &middot; {{.Channel}}{{end}}{{if .Group}} &middot; group <span class="mono">{{.Group}}</span>{{end}} &middot; {{.Syncs}} syncs</span>
        {{if .Identity}}
          {{if .Identity.Revoked}}<br><span class="badge warn">revoked</span>
          {{else if .Identity.PendingApproval}}<br><span class="badge warn">pending approval</span>
            {{if can $.Account "device.approve"}}
            <form method="post" action="/console/device-approve" class="inline">
              <input type="hidden" name="csrf" value="{{$.CSRF}}">
              <input type="hidden" name="device_id" value="{{.UUID}}">
              <button type="submit">Approve</button>
            </form>
            {{end}}
          {{else}}<br><span class="badge">enrolled</span> <span class="muted">cert <span class="nowrap">{{ts .Identity.ExpiresAt}}</span></span>{{end}}
        {{else if $.Enrollment}}<br><span class="badge warn">unenrolled</span>{{end}}
      </td>
      <td data-label="OS">
        {{if .OS}}{{.OS.Name}}{{if .OS.Release}} {{.OS.Release}}{{end}}{{if .OS.Build}}<br><span class="muted">build {{.OS.Build}}{{if .OS.Revision}}.{{.OS.Revision}}{{end}}</span>{{end}}{{else}}<span class="muted">not reported</span>{{end}}
      </td>
      <td data-label="Agent">{{.AgentVersion}}<br><span class="muted">protocol {{.ProtocolVersion}}</span></td>
      <td data-label="Policy">
        {{if eq .PolicyState "none"}}<span class="muted">no policy</span>
        {{else}}<span class="badge{{if ne .PolicyState "current"}} warn{{end}}">{{.PolicyState}}</span>
          <br><span class="muted">reported {{.PolicyRevision}} &middot; offered {{with .PolicyOffered}}{{.}}{{else}}none{{end}}</span>{{end}}
      </td>
      <td data-label="Last seen">{{ago .LastSeen}}<br><span class="muted nowrap">{{ts .LastSeen}}</span></td>
      <td data-label="Patch state">
        {{if .Patch}}
          {{if .Patch.Complete}}<span class="badge">complete</span>{{else}}<span class="badge warn">incomplete</span>{{end}}
          <br><span class="muted">
            {{.Patch.Missing}} missing &middot; {{.Patch.Installed}} installed{{if .Patch.InstalledTruncated}} (truncated){{end}}
            {{if .Patch.PendingReboot}}<br>reboot pending{{end}}
            {{if .Patch.IncompleteReasons}}<br>reasons: {{range $i, $r := .Patch.IncompleteReasons}}{{if $i}}, {{end}}{{$r}}{{end}}{{end}}
            <br>collected {{ago .Patch.CollectedAt}}
          </span>
          {{if .Verdict}}
            <br><span class="muted">assessment: {{if .Verdict.Complete}}{{len .Verdict.Outstanding}} outstanding{{else}}not assessed{{end}}{{if .Verdict.ExpectedBuild}} &middot; expected build {{.Verdict.ExpectedBuild}}{{end}}{{if .Verdict.CatalogueVersion}} &middot; catalogue {{.Verdict.CatalogueVersion}}{{end}}</span>
            {{if .Verdict.Notices}}<br><span class="muted">notices: {{range $i, $n := .Verdict.Notices}}{{if $i}}, {{end}}{{$n.Code}}{{end}}</span>{{end}}
          {{end}}
          <br><span class="muted">vulnerabilities: {{if .Vuln}}{{if .Vuln.Complete}}{{.Vuln.FindingsCount}} detected &middot; {{.Vuln.OpenCount}} open{{else}}<span class="badge warn">not assessed</span> {{range $i, $r := .Vuln.Reasons}}{{if $i}}; {{end}}{{$r}}{{end}}{{end}}{{else}}<span class="badge warn">not assessed</span>{{end}}</span>
        {{else}}<span class="muted">no patch report</span>{{end}}
      </td>
      <td data-label="Findings">
        {{if .Findings}}
          <details>
            <summary>{{.OpenFindings}} open of {{len .Findings}}</summary>
            <div class="scroll">
            <table>
              <thead><tr><th>Severity</th><th>Identifier</th><th>State</th><th>Last seen</th></tr></thead>
              <tbody>
              {{range .Findings}}
                <tr>
                  <td class="{{.Severity}}">{{.Severity}}</td>
                  <td class="mono">{{.Source}}:{{.Identifier}}</td>
                  <td>{{.State}}</td>
                  <td>{{ago .LastSeen}}</td>
                </tr>
              {{end}}
              </tbody>
            </table>
            </div>
          </details>
        {{else}}<span class="muted">none</span>{{end}}
      </td>
      <td data-label="Jobs">
        {{$device := .UUID}}
        {{range .Jobs}}
          <div>
            <span class="mono">{{.Kind}}</span>
            <span class="badge{{if eq .State "pending"}} warn{{end}}">{{.State}}</span>
            {{if and (eq .State "pending") (can $.Account "job.cancel")}}
            <form method="post" action="/console/jobs/cancel" class="inline">
              <input type="hidden" name="csrf" value="{{$.CSRF}}">
              <input type="hidden" name="id" value="{{.ID}}">
              <button type="submit">Cancel</button>
            </form>
            {{end}}
            <br><span class="muted mono wrap">{{.ID}}</span>
          </div>
        {{else}}<span class="muted">none</span>{{end}}
        {{if can $.Account "job.assign"}}
        <form method="post" action="/console/jobs" class="formrow">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="device_id" value="{{$device}}">
          <input type="hidden" name="kind" value="collect">
          <button type="submit">Run collect</button>
        </form>
        {{end}}
      </td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{else if .Totals.Devices}}
<p class="empty">No devices match this filter. <a href="/#devices">Show all devices</a></p>
{{else}}
<p class="empty">No devices have synced yet. Start an agent with <code>--server</code> pointing at this instance.</p>
{{end}}

</section>

{{if not .Scoped}}
<section id="audit">
<h2>Audit trail</h2>
{{if not .AuditOn}}
<p class="empty">The audit trail is off. It is written when operator accounts are configured with <code>-users-file</code>, and the server never edits it.</p>
{{else if .Audit}}
<div class="scroll">
<table class="stack">
  <thead>
    <tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Detail</th></tr>
  </thead>
  <tbody>
  {{range .Audit}}
    <tr>
      <td class="nowrap" data-label="Time">{{ts .Time}}</td>
      <td data-label="Actor">
        {{if .Actor}}<span class="mono">{{.Actor}}</span>{{if .Role}}<br><span class="muted">{{.Role}}</span>{{end}}
        {{else}}<span class="muted">never authenticated</span>{{end}}
      </td>
      <td class="mono" data-label="Action">{{.Action}}</td>
      <td data-label="Target">{{if .Target}}<span class="mono wrap">{{.Target}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      <td data-label="Outcome"><span class="badge{{if ne .Outcome "allowed"}} warn{{end}}">{{.Outcome}}</span></td>
      <td data-label="Detail">{{if .Detail}}<span class="wrap">{{.Detail}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{if .AuditDamaged}}<p class="empty">{{plural .AuditDamaged "line"}} did not parse and could not be shown. A crash can leave a torn record, and so can an edit made outside the server; it is counted here rather than hidden.</p>
{{end}}
{{if .AuditTruncated}}<p class="empty">The scan stopped at its size bound before it reached the oldest record, so this list is only the newest part of the trail; the older records are in the file on the server host.</p>
{{end}}
<p class="muted">The newest {{len .Audit}} records{{if .AuditOldest}}, and the oldest one the server still holds is <span class="nowrap">{{tsp .AuditOldest}}</span>{{end}}. This page is served as <code>GET /api/v1/admin/audit</code> too, which reads further back. Retention: {{.Retention}}.</p>
{{else}}
<p class="empty">No audit records yet. A refused sign-in and every administrative decision are appended here, and nothing else.</p>
{{end}}

</section>
{{end}}

<footer>
  Inventory snapshots and patch state are reported by the agents and stored as sent.
  Applicability is the endpoint's own verdict and is never recomputed here.
  Supersedence, severity and the expected build come from the patch catalogue;
  without one, the assessment reads <code>not assessed</code> with a
  <code>catalogue_gap</code> notice instead of a clean bill of health.
  Each assessment finding records the <code>catalogue_version</code> that judged
  it, so a verdict that changes on unchanged device data is explained.
  Remediation stays with the OS update mechanism.
  Vulnerability findings come from server-side correlation of reported software
  and patch inventory against NVD, CISA KEV, EPSS and vendor fixed-version
  advisories. A stale or unavailable feed, or an incomplete endpoint report,
  leaves the endpoint <strong>not assessed</strong>, never clean.
  Release decisions and rollout progress are shown exactly as the API reports
  them: a plan can only narrow the release its channel already approved, and a
  wave stops offering it when its maintenance window closes.
  Console actions (collect jobs, release decisions, finding triage and pending
  enrollment approval) post back to this server only, use the same handlers,
  role, device scope and actions-list checks and audit records as the admin API,
  and carry a per-account form token. A viewer sees no forms.
  The audit trail is shown as it was written, newest first: the server appends to
  it and never deletes, truncates or rewrites a record.
</footer>
</body>
</html>
`
