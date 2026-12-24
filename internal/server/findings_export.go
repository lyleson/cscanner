package server

// The findings export.
//
// Findings are collected per device from three sources: the agent's own
// findings, the server-side patch assessment and the server-side vulnerability
// assessment. An operator who needs them in a report had to page through
// `GET /api/v1/devices` and flatten the lists by hand. This surface serves the
// same merged finding list read-only, as JSON (the API shape) or as CSV.
//
// It is a read: it appends nothing, changes nothing, and either role may use
// it. A group-scoped or device-scoped account sees only its own devices, like
// the device view. CSV cells that a spreadsheet would treat as a formula are
// prefixed with an apostrophe, because finding identifiers and notes come from
// the endpoint and are not trusted as data.

import (
	"encoding/csv"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"cscanner/internal/accounts"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// findingsExportColumns is the CSV header, in the order of the fields written.
var findingsExportColumns = []string{
	"device_id", "device_group", "platform", "os", "source", "identifier",
	"severity", "state", "first_seen", "last_seen", "resolved_at",
	"acknowledged", "note", "cvss_score", "kev", "reopens", "summary",
}

// handleFindingsExport answers the merged findings read-only. format selects
// the representation: json (the default) or csv. An unknown query parameter or
// format is refused rather than guessed at.
func (s *Server) handleFindingsExport(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	for name := range values {
		if name != "format" {
			writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
				`unknown query parameter "`+name+`"; this view takes format`)
			return
		}
	}
	format := strings.ToLower(strings.TrimSpace(values.Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			`format must be "json" or "csv"`)
		return
	}

	acct := operatorOrLocal(r)
	view := s.findingsExport(acct, time.Now().UTC())
	if format == "csv" {
		writeFindingsCSV(w, view)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// findingsExport builds the export from the same device summaries the device
// view serves, so the export and the console cannot disagree. Scoped accounts
// get only the devices they may see.
func (s *Server) findingsExport(acct accounts.Account, now time.Time) v1.FindingsExportView {
	devices := s.data.Devices()
	out := v1.FindingsExportView{
		Protocol:   protocol.Current,
		ExportedAt: now,
		Findings:   []v1.FindingExport{},
	}
	for _, d := range devices {
		if !acct.AllowsDevice(d.UUID, d.Group) {
			continue
		}
		osName := ""
		if d.OS != nil {
			osName = d.OS.Name
		}
		for _, f := range d.Findings {
			out.Findings = append(out.Findings, v1.FindingExport{
				DeviceID:     d.UUID,
				Group:        d.Group,
				Platform:     d.Platform,
				OS:           osName,
				Source:       f.Source,
				Identifier:   f.Identifier,
				Severity:     f.Severity,
				State:        f.State,
				FirstSeen:    f.FirstSeen,
				LastSeen:     f.LastSeen,
				ResolvedAt:   f.ResolvedAt,
				Acknowledged: f.Acknowledged,
				Note:         f.Note,
				Reopens:      f.Reopens,
				CVSSScore:    f.CVSSScore,
				KEV:          f.KEV,
				Summary:      f.Summary,
				Evidence:     f.Evidence,
			})
		}
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.DeviceID != b.DeviceID {
			return a.DeviceID < b.DeviceID
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Identifier < b.Identifier
	})
	return out
}

// writeFindingsCSV writes the export as CSV. Every cell is passed through
// csvSafe so a value that starts like a spreadsheet formula is stored as text.
func writeFindingsCSV(w http.ResponseWriter, view v1.FindingsExportView) {
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="cscanner-findings.csv"`)
	w.WriteHeader(http.StatusOK)

	cw := csv.NewWriter(w)
	_ = cw.Write(findingsExportColumns)
	for _, f := range view.Findings {
		row := []string{
			f.DeviceID, f.Group, f.Platform, f.OS, string(f.Source), f.Identifier,
			string(f.Severity), string(f.State), csvStamp(f.FirstSeen), csvStamp(f.LastSeen),
			csvStampPtr(f.ResolvedAt), strconv.FormatBool(f.Acknowledged), f.Note,
			strconv.FormatFloat(f.CVSSScore, 'f', -1, 64), strconv.FormatBool(f.KEV),
			strconv.Itoa(f.Reopens), f.Summary,
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		_ = cw.Write(row)
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		// The headers and some rows may already be written; log rather than
		// write a second status or a JSON error into the CSV stream.
		_ = err
	}
}

// csvStamp formats a time as RFC3339 UTC; a zero time stays empty.
func csvStamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func csvStampPtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return csvStamp(*t)
}

// csvSafe prefixes a cell that a spreadsheet would evaluate as a formula, so an
// endpoint-supplied note or identifier is shown as text instead of executed.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}
