package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"cscanner/internal/protocol/v1"
)

// The export command reads the findings export in the requested format. CSV is
// written exactly as the server sent it so a script can redirect it to a file.
func TestFindingsExportReadsCSVAndJSON(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var path, rawQuery string
	handler := func(w http.ResponseWriter, r *http.Request) {
		path, rawQuery = r.URL.Path, r.URL.RawQuery
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			fmt.Fprint(w, "device_id,source,identifier\ndev-1,patch,KB5044277\n")
			return
		}
		fmt.Fprint(w, `{"protocol":1,"exported_at":"2026-06-02T10:00:00Z","findings":[{"device_id":"dev-1","source":"patch","identifier":"KB5044277","severity":"critical","state":"open"}]}`)
	}

	code, out, errOut := cli(t, handler, "", "findings", "export", "-format", "csv")
	if code != 0 {
		t.Fatalf("csv exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathFindingsExport || rawQuery != "format=csv" {
		t.Errorf("request = %s?%s, want %s?format=csv", path, rawQuery, v1.PathFindingsExport)
	}
	if out != "device_id,source,identifier\ndev-1,patch,KB5044277\n" {
		t.Errorf("csv output = %q, want the server's CSV unchanged", out)
	}

	code, out, errOut = cli(t, handler, "", "findings", "export")
	if code != 0 {
		t.Fatalf("json exit = %d, stderr = %q", code, errOut)
	}
	if path != v1.PathFindingsExport || rawQuery != "format=json" {
		t.Errorf("request = %s?%s, want %s?format=json", path, rawQuery, v1.PathFindingsExport)
	}
	for _, want := range []string{"KB5044277", "dev-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("json output = %q, want it to contain %q", out, want)
		}
	}
}

func TestFindingsExportRefusesABadFormat(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	reached := false
	code, _, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}, "", "findings", "export", "-format", "xml")
	if code != 2 {
		t.Errorf("exit = %d, want 2 (usage error)", code)
	}
	if reached {
		t.Error("a bad format still sent a request")
	}
	if !strings.Contains(errOut, "json") || !strings.Contains(errOut, "csv") {
		t.Errorf("stderr = %q, want it to name the formats", errOut)
	}
}
