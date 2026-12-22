package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cscanner/internal/accounts"
	"cscanner/internal/audit"
	"cscanner/internal/protocol"
)

func TestOperatorSourceTrustedProxyRules(t *testing.T) {
	trusted, err := parseTrustedProxies([]string{"10.0.0.0/8", "::1"})
	if err != nil {
		t.Fatalf("parseTrustedProxies: %v", err)
	}
	s := &Server{trustedProxies: trusted}
	cases := []struct {
		name, remote, xff, want string
	}{
		{"untrusted peer ignores the header", "192.0.2.5:4123", "203.0.113.9", "192.0.2.5"},
		{"trusted proxy uses forwarded client", "10.1.2.3:443", "203.0.113.9", "203.0.113.9"},
		{"rightmost untrusted hop wins", "10.1.2.3:443", "198.51.100.7, 203.0.113.9", "203.0.113.9"},
		{"trusted hops are skipped", "10.1.2.3:443", "203.0.113.9, 10.9.8.7, 10.0.0.1", "203.0.113.9"},
		{"no header falls back to peer", "10.1.2.3:443", "", "10.1.2.3"},
		{"malformed rightmost falls back to peer", "10.1.2.3:443", "203.0.113.9, not-an-ip", "10.1.2.3"},
		{"forwarded port is stripped", "10.1.2.3:443", "203.0.113.9:5555", "203.0.113.9"},
		{"ipv6 loopback proxy", "[::1]:443", "2001:db8::5", "2001:db8::5"},
		{"ipv6 mapped peer is unmapped", "[::ffff:10.1.2.3]:443", "203.0.113.9", "203.0.113.9"},
		{"unparsable peer is kept", "unix", "203.0.113.9", "unix"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
			req.RemoteAddr = tc.remote
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := s.operatorSource(req); got != tc.want {
				t.Errorf("operatorSource = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestServerRejectsInvalidTrustedProxy(t *testing.T) {
	if _, err := New(Config{TrustedProxies: []string{"not-an-ip"}}); err == nil {
		t.Fatal("New accepted an invalid trusted proxy")
	} else if !strings.Contains(err.Error(), "trusted proxy") {
		t.Errorf("error = %v, want it to name the trusted proxy", err)
	}
}

// Behind a trusted proxy every request shares the proxy's peer address, so the
// forwarded client address must select the lockout bucket: a client that fails
// too often must not lock out another client behind the same proxy, and an
// untrusted client cannot choose its bucket with a header.
func TestTrustedProxyGivesEachForwardedClientItsOwnBucket(t *testing.T) {
	log, path := testAuditLog(t)
	s, err := New(Config{
		Addr:           "127.0.0.1:0",
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Accounts:       sharedTestAccounts(),
		Audit:          log,
		TrustedProxies: []string{"127.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)

	wrong := basicAuth("probe-account", "not-the-password")
	for i := 0; i < accounts.FailureLimit; i++ {
		resp, body := getWith(t, srv, "/api/v1/devices", map[string]string{
			"Authorization":   wrong,
			"X-Forwarded-For": "203.0.113.10",
		})
		want := http.StatusUnauthorized
		if i == accounts.FailureLimit-1 {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("failure %d: status = %d, want %d; body: %s", i+1, resp.StatusCode, want, body)
		}
	}

	resp, body := getWith(t, srv, "/api/v1/devices", map[string]string{
		"Authorization":   basicAuth(testAdminUser, testAdminPassword),
		"X-Forwarded-For": "203.0.113.10",
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the locked forwarded client: status = %d, want 429; body: %s", resp.StatusCode, body)
	}
	assertErrorCode(t, body, protocol.CodeRateLimited)

	resp, body = getWith(t, srv, "/api/v1/devices", map[string]string{
		"Authorization":   basicAuth(testAdminUser, testAdminPassword),
		"X-Forwarded-For": "203.0.113.11",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("another forwarded client behind the same proxy: status = %d, want 200; body: %s", resp.StatusCode, body)
	}

	records := readTrail(t, path)
	for _, rec := range records {
		if rec.Remote != "203.0.113.10" {
			t.Errorf("audit record names remote %q, want the forwarded client: %+v", rec.Remote, rec)
		}
	}
	if _, ok := findRecord(records, "probe-account", audit.ActionAuthLocked, audit.OutcomeRefused); !ok {
		t.Errorf("no auth.locked record for the probe account: %+v", records)
	}
}
