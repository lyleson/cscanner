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
		if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "form-action 'none'") {
			t.Error("console form submission is not disabled")
		}
	}
}

func TestMissingPatchReportIsIncomplete(t *testing.T) {
	if !incompleteAssessment(deviceView{}) {
		t.Fatal("device without evidence counted as assessed")
	}
}
