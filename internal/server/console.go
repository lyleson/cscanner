package server

import (
	"html/template"
	"net/http"
	"strconv"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/store"
)

// The console is server-rendered HTML with no external assets, so it works on
// an air-gapped deployment and needs no build step or browser-side data access.
// It is read-only: nothing here can change state or reach an endpoint.
var consoleTemplate = template.Must(template.New("console").Funcs(template.FuncMap{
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

// consoleView is what the template renders.
type consoleView struct {
	Version    string
	Now        time.Time
	Enrollment bool
	Totals     store.Totals
	Devices    []deviceView
}

// handleConsole renders the read-only fleet view.
func (s *Server) handleConsole(w http.ResponseWriter, r *http.Request) {
	view := consoleView{
		Version:    buildinfo.Version,
		Now:        time.Now().UTC(),
		Enrollment: s.enroll != nil,
		Totals:     s.data.Totals(),
		Devices:    s.deviceViews(),
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")

	w.WriteHeader(http.StatusOK)
	if err := consoleTemplate.Execute(w, view); err != nil {
		s.log.Error("rendering console", "error", err)
	}
}

// handleDevices serves the same read model as JSON for scripts and tests.
func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"protocol": protocol.Current,
		"totals":   s.data.Totals(),
		"devices":  s.deviceViews(),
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
  .critical { color: #b91c1c; }
  .high { color: #c2410c; }
  .medium { color: #a16207; }
  .low { color: #0369a1; }
  .info { color: var(--muted); }
  details summary { cursor: pointer; color: var(--muted); }
  details table { margin-top: .5rem; }
  .empty { border: 1px dashed var(--line); border-radius: .5rem; padding: 2rem; text-align: center; color: var(--muted); }
  footer { margin-top: 3rem; color: var(--muted); font-size: .8rem; }
</style>
</head>
<body>
<header>
  <h1>CScanner</h1>
  <span class="sub">server <code>{{.Version}}</code> &middot; read-only view &middot; {{ts .Now}}</span>
</header>

<div class="cards">
  <div class="card"><b>{{.Totals.Devices}}</b><span>devices</span></div>
  <div class="card"><b>{{.Totals.OpenFindings}}</b><span>open findings</span></div>
  <div class="card"><b>{{.Totals.MissingPatches}}</b><span>missing patches</span></div>
  <div class="card{{if .Totals.IncompletePatches}} warn{{end}}"><b>{{.Totals.IncompletePatches}}</b><span>incomplete assessments</span></div>
  <div class="card"><b>{{.Totals.PendingReboot}}</b><span>pending reboot</span></div>
</div>

<h2>Devices</h2>
{{if .Devices}}
<table>
  <thead>
    <tr>
      <th>Device</th><th>OS</th><th>Agent</th><th>Last seen</th>
      <th>Patch state</th><th>Findings</th>
    </tr>
  </thead>
  <tbody>
  {{range .Devices}}
    <tr>
      <td>
        <span class="mono">{{.UUID}}</span><br>
        <span class="muted">{{.Platform}}/{{.Arch}}{{if .Channel}} &middot; {{.Channel}}{{end}} &middot; {{.Syncs}} syncs</span>
        {{if .Identity}}
          {{if .Identity.Revoked}}<br><span class="badge warn">revoked</span>
          {{else}}<br><span class="badge">enrolled</span> <span class="muted">cert {{ts .Identity.ExpiresAt}}</span>{{end}}
        {{else if $.Enrollment}}<br><span class="badge warn">unenrolled</span>{{end}}
      </td>
      <td>
        {{if .OS}}{{.OS.Name}}{{if .OS.Release}} {{.OS.Release}}{{end}}{{if .OS.Build}}<br><span class="muted">build {{.OS.Build}}{{if .OS.Revision}}.{{.OS.Revision}}{{end}}</span>{{end}}{{else}}<span class="muted">not reported</span>{{end}}
      </td>
      <td>{{.AgentVersion}}<br><span class="muted">protocol {{.ProtocolVersion}}</span></td>
      <td>{{ago .LastSeen}}<br><span class="muted">{{ts .LastSeen}}</span></td>
      <td>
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
        {{else}}<span class="muted">no patch report</span>{{end}}
      </td>
      <td>
        {{if .Findings}}
          <details>
            <summary>{{.OpenFindings}} open of {{len .Findings}}</summary>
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
          </details>
        {{else}}<span class="muted">none</span>{{end}}
      </td>
    </tr>
  {{end}}
  </tbody>
</table>
{{else}}
<p class="empty">No devices have synced yet. Start an agent with <code>--server</code> pointing at this instance.</p>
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
</footer>
</body>
</html>
`
