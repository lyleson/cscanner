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

// The agent's heartbeat is a small signed request on its own path carrying the
// same agent info and queue state as a sync, and a server refusal is returned
// as an error so the loop can log it without stopping.
func TestHeartbeatSendsLightweightRequest(t *testing.T) {
	var got v1.HeartbeatRequest
	var method, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Errorf("decoding heartbeat: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v1.HeartbeatResponse{
			Protocol:   v1.Version,
			ServerTime: time.Now().UTC(),
			Sync:       v1.SyncLimits{MaxBatchItems: v1.MaxItemsPerSync},
		})
	}))
	defer srv.Close()

	a, err := New(Config{
		ServerURL:      srv.URL,
		InsecureDevTLS: true,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.Heartbeat(context.Background()); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if method != http.MethodPost || path != v1.PathHeartbeat {
		t.Errorf("request = %s %s, want POST %s", method, path, v1.PathHeartbeat)
	}
	if got.Protocol != v1.Version || got.Agent.UUID == "" || got.Agent.Platform == "" {
		t.Errorf("heartbeat = %+v, want protocol and agent info", got)
	}
	if got.SentAt.IsZero() {
		t.Error("sent_at is zero")
	}
	if got.Queue.Pressure == "" {
		t.Error("queue pressure is empty")
	}

	// A server that refuses the heartbeat returns an error, not a panic.
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"protocol":1,"error":"not_found","message":"no such route"}`)
	}))
	defer refusing.Close()
	b, err := New(Config{
		ServerURL:      refusing.URL,
		InsecureDevTLS: true,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Heartbeat(context.Background()); err == nil {
		t.Fatal("Heartbeat against a refusing server returned nil error")
	}
}
