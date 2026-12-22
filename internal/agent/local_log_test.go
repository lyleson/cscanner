package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

func TestLocalLogIsPrivateRotatesAndRedacts(t *testing.T) {
	dir := t.TempDir()
	ll := newLocalLog(dir)
	if ll == nil {
		t.Fatal("newLocalLog returned nil for a state directory")
	}
	ll.maxBytes = 512
	ll.record("policy_rejected", map[string]any{
		"detail": "token=TOPSECRET123 Authorization: Bearer abc.def " +
			"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY----- password=hunter2",
		"code": "invalid_policy",
	})

	path := filepath.Join(dir, localLogFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the protected log: %v", err)
	}
	for _, secret := range []string{"TOPSECRET123", "abc.def", "MIIB", "hunter2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("protected log contains secret %q: %s", secret, raw)
		}
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("protected log line is not JSON: %v; line: %s", err, raw)
	}
	if rec["event"] != "policy_rejected" || rec["code"] != "invalid_policy" {
		t.Errorf("record = %v, want policy_rejected with code invalid_policy", rec)
	}
	if at, _ := rec["at"].(string); at == "" {
		t.Error("record has no timestamp")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat protected log: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("protected log mode = %o, want 600", perm)
		}
	}

	for i := 0; i < 40; i++ {
		ll.record("sync_ok", map[string]any{"accepted": i})
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the current protected log: %v", err)
	}
	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("reading the rotated protected log: %v", err)
	}
	for name, data := range map[string][]byte{"current": current, "rotated": rotated} {
		if len(data) == 0 {
			t.Errorf("%s log is empty", name)
		}
		if int64(len(data)) > ll.maxBytes {
			t.Errorf("%s log is %d bytes, want at most %d", name, len(data), ll.maxBytes)
		}
	}
	if !strings.Contains(string(current), `"event":"sync_ok"`) {
		t.Errorf("current log does not hold the latest event:\n%s", current)
	}
	if !strings.Contains(string(rotated), `"event":"sync_ok"`) {
		t.Errorf("rotated log does not hold the previous events:\n%s", rotated)
	}
	if strings.Contains(string(rotated), `"event":"policy_rejected"`) {
		t.Errorf("bounded retention kept the oldest event after several rotations:\n%s", rotated)
	}
}

func TestAgentLocalLogRecordsLifecycle(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFakeServer(t, func(call int) (int, any) {
		if call >= 2 {
			cancel()
		}
		return http.StatusOK, v1.SyncResponse{
			Protocol:   v1.Version,
			ServerTime: time.Now().UTC(),
			Sync:       v1.SyncLimits{},
		}
	})
	a, _ := newTestAgent(t, f.srv.URL, Config{
		Channel: "stable", Interval: 5 * time.Millisecond, StateDir: dir,
	})
	if err := runAgent(t, a, ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, localLogFileName))
	if err != nil {
		t.Fatalf("reading the protected log: %v", err)
	}
	events := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("protected log line is not JSON: %v; line: %s", err, line)
		}
		ev, _ := rec["event"].(string)
		events[ev]++
	}
	for _, want := range []string{"agent_started", "sync_ok", "agent_stopped"} {
		if events[want] == 0 {
			t.Errorf("protected log has no %s event; events: %v\n%s", want, events, raw)
		}
	}
}
