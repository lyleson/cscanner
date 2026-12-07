package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cscanner/internal/protocol"
)

const testOperatorToken = "test-operator-token-0123456789"

// newOperatorServer is a local server with the console closed by a token and no
// enrollment, which is the shape a loopback development instance takes once an
// operator decides the fleet view should not be open even there.
func newOperatorServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	s, err := New(Config{
		Addr:          "127.0.0.1:0",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		OperatorToken: token,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func getWith(t *testing.T, srv *httptest.Server, path string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return resp, body
}

// The console and the device view are what an operator sees, and they name every
// device on the server. With an operator token configured they must be closed to
// a request that does not carry it, in both the browser (Basic) and script
// (Bearer) form, and a refusal must not leak the fleet.
func TestConsoleAndDevicesRequireOperatorToken(t *testing.T) {
	srv := newOperatorServer(t, testOperatorToken)
	if resp, payload := postSync(t, srv, ingestionBody()); resp.StatusCode != http.StatusOK {
		t.Fatalf("seeding the fleet: %d: %s", resp.StatusCode, payload)
	}
	const deviceID = "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab"

	t.Run("console", func(t *testing.T) {
		for name, headers := range map[string]map[string]string{
			"no credential":  nil,
			"wrong bearer":   {"Authorization": "Bearer wrong-operator-token-000"},
			"wrong basic":    {"Authorization": basicAuth("operator", "wrong-operator-token-000")},
			"empty basic":    {"Authorization": basicAuth("operator", "")},
			"another scheme": {"Authorization": "Token " + testOperatorToken},
		} {
			resp, body := getWith(t, srv, "/", headers)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: status = %d, want 401", name, resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
				t.Errorf("%s: WWW-Authenticate = %q, want a Basic challenge a browser can use", name, got)
			}
			if strings.Contains(string(body), deviceID) {
				t.Errorf("%s: the refusal leaked the fleet", name)
			}
		}

		resp, body := getWith(t, srv, "/", map[string]string{
			"Authorization": basicAuth("operator", testOperatorToken),
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("basic auth status = %d, want 200; body: %s", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), deviceID) {
			t.Error("the authenticated console does not show the device")
		}
		if csp := resp.Header.Get("Content-Security-Policy"); csp == "" {
			t.Error("the authenticated console is served without a Content-Security-Policy")
		}
	})

	t.Run("devices api", func(t *testing.T) {
		resp, payload := getWith(t, srv, "/api/v1/devices", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body: %s", resp.StatusCode, payload)
		}
		assertErrorCode(t, payload, protocol.CodeUnauthorized)

		resp, payload = getWith(t, srv, "/api/v1/devices", map[string]string{
			"Authorization": "Bearer " + testOperatorToken,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, payload)
		}
		var view struct {
			Devices []struct {
				UUID string `json:"uuid"`
			} `json:"devices"`
		}
		if err := json.Unmarshal(payload, &view); err != nil {
			t.Fatalf("decoding devices: %v", err)
		}
		if len(view.Devices) != 1 || view.Devices[0].UUID != deviceID {
			t.Errorf("devices = %+v, want the seeded device", view.Devices)
		}
	})

	// A load balancer cannot hold the credential, so health has to answer
	// without it.
	if resp, body := getWith(t, srv, "/healthz", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("health status = %d, want 200; body: %s", resp.StatusCode, body)
	}
}

// An operator token too short to be a secret is refused at configuration time,
// the same way the enrollment token is.
func TestOperatorTokenMustBeLongEnough(t *testing.T) {
	if _, err := New(Config{OperatorToken: "short"}); err == nil {
		t.Fatal("New accepted a short operator token")
	}
}

func basicAuth(user, password string) string {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	if err != nil {
		return ""
	}
	req.SetBasicAuth(user, password)
	return req.Header.Get("Authorization")
}
