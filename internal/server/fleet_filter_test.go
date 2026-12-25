package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFleetFilters(t *testing.T) {
	srv := newTestServer(t)
	postSync(t, srv, ingestionBody())
	for _, tc := range []struct {
		filter string
		want   string
	}{
		{"windows", "Showing 1 of 1 devices"},
		{"linux", "No devices match this filter"},
		{"incomplete", "Showing 1 of 1 devices"},
		{"unknown", "Showing 1 of 1 devices"},
		{"", "Showing 1 of 1 devices"},
	} {
		resp, err := http.Get(srv.URL + "/?fleet=" + tc.filter)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), tc.want) {
			t.Errorf("filter %q: expected %q, status %d", tc.filter, tc.want, resp.StatusCode)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "form-action 'self'") {
			t.Errorf("console CSP %q does not block scripts and limit form submission to this server", csp)
		}
	}
}

func TestMissingPatchReportIsIncomplete(t *testing.T) {
	if !incompleteAssessment(deviceView{}) {
		t.Fatal("device without evidence counted as assessed")
	}
}
