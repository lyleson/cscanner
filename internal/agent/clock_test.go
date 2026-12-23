package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func countQueuedLogs(a *Agent) []v1.LogEntry {
	var out []v1.LogEntry
	for _, it := range a.queue.items {
		if it.Stream != streamLog {
			continue
		}
		var entry v1.LogEntry
		if err := json.Unmarshal(it.Payload, &entry); err == nil {
			out = append(out, entry)
		}
	}
	return out
}

// A local clock that differs from the server's by the envelope window is
// reported once per episode: one queued warning for the server, one local log
// event, and the offset in the last-sync record and diagnostics. A standing
// offset is not reported again every sync, and a return to normal resets the
// episode.
func TestClockSkewIsReportedOncePerEpisode(t *testing.T) {
	var requests []v1.SyncRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req v1.SyncRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("decoding sync request: %v", err)
		}
		requests = append(requests, req)
		n := len(requests) - 1
		serverTime := time.Now().UTC().Add(10 * time.Minute)
		if n == 2 {
			serverTime = time.Now().UTC()
		}
		accepted := make([]string, 0, len(req.Logs))
		for _, l := range req.Logs {
			accepted = append(accepted, l.ItemID)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v1.SyncResponse{
			Protocol:   v1.Version,
			ServerTime: serverTime,
			Accepted:   accepted,
			Sync:       v1.SyncLimits{},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	a, err := New(Config{ServerURL: srv.URL, InsecureDevTLS: true, StateDir: dir, Logger: discardLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if _, err := a.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce %d: %v", i+1, err)
		}
	}

	countClockLogs := func(i int) int {
		n := 0
		for _, l := range requests[i].Logs {
			if l.Level == "warn" && l.Module == "core" && l.Message != "" {
				n++
			}
		}
		return n
	}
	// The first sync measured the skew and queued one notice; the second sync
	// sent it and, with the offset still present, queued no second notice.
	if got := countClockLogs(1); got != 1 {
		t.Errorf("second sync request carried %d notices, want 1", got)
	}
	if got := countClockLogs(2); got != 0 {
		t.Errorf("third sync request carried %d notices, want 0 while the episode is already reported", got)
	}
	if got := countClockLogs(3); got != 0 {
		t.Errorf("fourth sync request carried %d notices, want 0 after the clock returned to normal", got)
	}
	// The fourth response skewed again, so one new episode notice is queued.
	queued := countQueuedLogs(a)
	if len(queued) != 1 || queued[0].Level != "warn" || queued[0].Module != "core" {
		t.Fatalf("queued logs after a new skew episode = %+v, want one core warning", queued)
	}
	if got := queued[0].Message; len(got) < 10 || got[:10] != "clock_skew" {
		t.Errorf("notice message = %q, want it to start with clock_skew", got)
	}

	last, err := readLastSync(dir)
	if err != nil || last == nil {
		t.Fatalf("readLastSync = %v, %v", last, err)
	}
	if last.ClockSkewSeconds < 590 || last.ClockSkewSeconds > 610 {
		t.Errorf("last sync clock_skew_seconds = %d, want about 600", last.ClockSkewSeconds)
	}

	d, err := Diagnose(context.Background(), Config{StateDir: dir, ServerURL: srv.URL}, DiagOptions{})
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	found := false
	for _, issue := range d.LocalHealth.Issues {
		if len(issue) >= 17 && issue[:17] == "the local clock d" {
			found = true
		}
	}
	if !found {
		t.Errorf("diagnostics issues = %v, want one naming the local clock difference", d.LocalHealth.Issues)
	}
}

// A heartbeat response also carries server time, so it reports the skew when no
// sync has measured it yet.
func TestHeartbeatObservesClockSkew(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v1.HeartbeatResponse{
			Protocol:   v1.Version,
			ServerTime: time.Now().UTC().Add(-15 * time.Minute),
			Sync:       v1.SyncLimits{},
		})
	}))
	defer srv.Close()

	a, err := New(Config{ServerURL: srv.URL, InsecureDevTLS: true, Logger: discardLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.Heartbeat(context.Background()); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	logs := countQueuedLogs(a)
	if len(logs) != 1 || len(logs[0].Message) < 10 || logs[0].Message[:10] != "clock_skew" {
		t.Fatalf("queued logs = %+v, want one clock_skew notice", logs)
	}
}
