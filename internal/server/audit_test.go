package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"cscanner/internal/audit"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// seedAudit writes two records an operator would look for: a release approval
// and a refused administrative action.
func seedAudit(t *testing.T, s *Server, at time.Time) {
	t.Helper()
	for _, ev := range []audit.Event{
		{
			Time: at, Actor: testAdminUser, Role: "admin",
			Action: audit.ActionReleaseApprove, Target: "stable/0.3.0",
			Outcome: audit.OutcomeAllowed, Detail: "version 0.3.0 sha256 abc",
			Remote: "127.0.0.1:50001", RequestID: "req-1",
		},
		{
			Time: at.Add(time.Minute), Actor: testViewerUser, Role: "viewer",
			Action: audit.ActionDeviceRevoke, Target: "dev-1",
			Outcome: audit.OutcomeRefused, Detail: "the viewer role does not allow this action",
			Remote: "127.0.0.1:50002", RequestID: "req-2",
		},
	} {
		if err := s.audit.Append(ev); err != nil {
			t.Fatalf("appending the audit record: %v", err)
		}
	}
}

// The API serves what the file holds, newest first, to either role, and reading
// it is not itself a record: the trail is decisions, not page views.
func TestAuditViewServesTheTrail(t *testing.T) {
	srv, s, path := newOperatorServerWith(t)
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	seedAudit(t, s, base)

	for name, headers := range map[string]map[string]string{
		"admin":  adminAuth(),
		"viewer": viewerAuth(),
	} {
		resp, body := getWith(t, srv, v1.PathAudit, headers)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200; body: %s", name, resp.StatusCode, body)
		}
		var view v1.AuditView
		if err := json.Unmarshal(body, &view); err != nil {
			t.Fatalf("%s: decoding the view: %v; body: %s", name, err, body)
		}
		if len(view.Records) != 2 {
			t.Fatalf("%s: records = %+v, want both", name, view.Records)
		}
		if view.Records[0].Action != audit.ActionDeviceRevoke || view.Records[1].Action != audit.ActionReleaseApprove {
			t.Errorf("%s: records are not newest first: %+v", name, view.Records)
		}
		if view.Records[1].Actor != testAdminUser || view.Records[1].Target != "stable/0.3.0" {
			t.Errorf("%s: the approval record lost its actor or target: %+v", name, view.Records[1])
		}
		if view.Retention.Policy == "" {
			t.Errorf("%s: the answer states no retention rule", name)
		}
		if view.Retention.Oldest == nil || !view.Retention.Oldest.Equal(base) {
			t.Errorf("%s: oldest = %v, want %s", name, view.Retention.Oldest, base)
		}
		if view.Protocol != protocol.Current {
			t.Errorf("%s: protocol = %d", name, view.Protocol)
		}
	}

	if records := readTrail(t, path); len(records) != 2 {
		t.Errorf("the trail has %d records after two reads, want 2: reading must not record", len(records))
	}

	// A request with no credentials gets no record and no trail.
	if resp, body := getWith(t, srv, v1.PathAudit, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	} else if strings.Contains(string(body), audit.ActionReleaseApprove) {
		t.Error("the refusal leaked the audit trail")
	}
}

// A filter that a script mistyped is refused rather than ignored: the wrong
// answer read as the right one is how a mistake becomes a report.
func TestAuditViewRefusesABadQuery(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)
	seedAudit(t, s, time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC))

	for _, tc := range []struct {
		name string
		path string
	}{
		{"bad time", v1.PathAudit + "?since=yesterday"},
		{"zero limit", v1.PathAudit + "?limit=0"},
		{"limit over the maximum", v1.PathAudit + "?limit=5000"},
		{"limit is not a number", v1.PathAudit + "?limit=ten"},
		{"unknown parameter", v1.PathAudit + "?actr=" + testAdminUser},
	} {
		resp, body := getWith(t, srv, tc.path, viewerAuth())
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400; body: %s", tc.name, resp.StatusCode, body)
			continue
		}
		assertErrorCode(t, body, protocol.CodeSchemaInvalid)
	}

	// The filters that are valid narrow the answer.
	resp, body := getWith(t, srv, v1.PathAudit+"?actor="+testViewerUser+"&limit=1", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered status = %d; body: %s", resp.StatusCode, body)
	}
	var view v1.AuditView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("decoding the filtered view: %v", err)
	}
	if len(view.Records) != 1 || view.Records[0].Actor != testViewerUser {
		t.Errorf("filtered records = %+v, want the one record the actor wrote", view.Records)
	}
}

// The console shows the same records and states the retention rule, so an
// operator reading the page knows what the trail promises without opening the
// documents.
func TestConsoleShowsTheAuditTrail(t *testing.T) {
	srv, s, _ := newOperatorServerWith(t)
	seedAudit(t, s, time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC))

	resp, body := getWith(t, srv, "/", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d, want 200", resp.StatusCode)
	}
	page := string(body)
	for _, want := range []string{
		"Audit trail",
		audit.ActionReleaseApprove,
		audit.ActionDeviceRevoke,
		"stable/0.3.0",
		testViewerUser,
		"retain at least one year",
		"2026-12-11",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the console does not show %q", want)
		}
	}
}

// The console reports a line it could not parse instead of showing a shorter
// trail as if it were the whole one, and the API counts the same line.
func TestConsoleReportsADamagedAuditLine(t *testing.T) {
	srv, s, path := newOperatorServerWith(t)
	seedAudit(t, s, time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC))

	// A torn last line, which a crash can leave behind.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("opening the trail to leave a torn line: %v", err)
	}
	if _, err := f.WriteString("{\"time\":\"2026-12-11T09:05:00Z\",\"act\n"); err != nil {
		t.Fatalf("writing the torn line: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing the trail: %v", err)
	}

	resp, body := getWith(t, srv, "/", viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d, want 200", resp.StatusCode)
	}
	if page := string(body); !strings.Contains(page, "1 line did not parse") {
		t.Error("the console does not report the line that did not parse")
	}

	resp, body = getWith(t, srv, v1.PathAudit, viewerAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	var view v1.AuditView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("decoding the view: %v; body: %s", err, body)
	}
	if view.Damaged != 1 {
		t.Errorf("damaged = %d, want the one torn line", view.Damaged)
	}
	if len(view.Records) != 2 {
		t.Errorf("records = %d, want the two intact ones", len(view.Records))
	}
}

// Without operator accounts there is no trail, and the page says so instead of
// showing an empty table that reads as a quiet fleet.
func TestConsoleSaysTheAuditTrailIsOff(t *testing.T) {
	s, err := New(Config{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("console status = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "The audit trail is off") {
		t.Error("the console does not say the audit trail is off")
	}
}
