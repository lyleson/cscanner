package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"cscanner/internal/protocol/v1"
)

// The policy drift command reads the fleet view and prints only the devices
// whose reported revision differs from the one the server offers them.
func TestPolicyDriftListsOnlyDriftedDevices(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	var method, path string
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		fmt.Fprint(w, `{"protocol":1,"totals":{"devices":3},"devices":[
			{"uuid":"dev-behind","group":"ring-a","policy_revision":4,"policy_offered_revision":5,"policy_state":"behind","last_seen":"2026-06-02T10:00:00Z"},
			{"uuid":"dev-current","policy_revision":5,"policy_offered_revision":5,"policy_state":"current","last_seen":"2026-06-02T10:00:00Z"},
			{"uuid":"dev-none","policy_revision":0,"policy_state":"none","last_seen":"2026-06-02T10:00:00Z"}]}`)
	}, "", "policy", "drift")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if method != http.MethodGet || path != v1.PathDevices {
		t.Errorf("request = %s %s, want GET %s", method, path, v1.PathDevices)
	}
	for _, want := range []string{"DEVICE", "REPORTED", "OFFERED", "STATE", "dev-behind", "ring-a", "behind", "5"} {
		if !strings.Contains(out, want) {
			t.Errorf("output = %q, want it to contain %q", out, want)
		}
	}
	for _, unwanted := range []string{"dev-current", "dev-none"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output = %q, want it to omit %s", out, unwanted)
		}
	}
}

func TestPolicyDriftReportsWhenNothingIsDrifted(t *testing.T) {
	t.Setenv(envPassword, "s3cret")
	code, out, errOut := cli(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"protocol":1,"devices":[
			{"uuid":"dev-current","policy_revision":4,"policy_offered_revision":4,"policy_state":"current","last_seen":"2026-06-02T10:00:00Z"}]}`)
	}, "", "policy", "drift")

	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "No device is behind or ahead") {
		t.Errorf("output = %q, want the no-drift message", out)
	}
}
