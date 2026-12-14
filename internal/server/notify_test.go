package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// webhook records the events it receives and answers with the given status.
type webhook struct {
	mu     sync.Mutex
	events []notification
	status int
}

func (w *webhook) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	var ev notification
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, ev)
	status := w.status
	if status == 0 {
		status = http.StatusNoContent
	}
	rw.WriteHeader(status)
}

func (w *webhook) received() []notification {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]notification(nil), w.events...)
}

// notifyServer builds a server that reports to hook.
func notifyServer(t *testing.T, data *store.Store, url string, silent time.Duration) *Server {
	t.Helper()
	s, err := New(Config{
		Data:              data,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		NotifyURL:         url,
		NotifySilentAfter: silent,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// seedFailedWave stores a device on the stable channel whose update failed
// inside a started wave of the approved release.
func seedFailedWave(t *testing.T, data *store.Store, now time.Time) {
	t.Helper()
	started := now.Add(-2 * time.Hour)
	if _, _, err := data.Apply(&v1.SyncRequest{
		Protocol: 1,
		Agent:    v1.AgentInfo{UUID: "dev-1", Version: "0.2.0", Platform: "windows", Arch: "amd64"},
		Logs: []v1.LogEntry{{
			ItemID: "log-1", Level: "error", Module: "update",
			At: now.Add(-time.Hour), Message: "install failed: hash mismatch",
		}},
	}, started, nil); err != nil {
		t.Fatalf("recording the device: %v", err)
	}
	if _, err := data.DecideRelease(store.Release{
		Channel: "stable", Version: "0.3.0", SHA256: testApprovalSHA, State: store.ReleaseApproved,
	}, now.Add(-3*time.Hour)); err != nil {
		t.Fatalf("approving the release: %v", err)
	}
	if _, err := data.CreateRollout(store.Rollout{
		ID: "roll-1", Channel: "stable",
		Waves:    []store.Wave{{Percent: 100}},
		StartsAt: started,
	}, now.Add(-3*time.Hour)); err != nil {
		t.Fatalf("planning the rollout: %v", err)
	}
}

func TestNotifyPostsAFailedWaveOnce(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	hook := &webhook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	data := store.NewMemory()
	seedFailedWave(t, data, now)
	s := notifyServer(t, data, srv.URL, 24*time.Hour)

	s.notifyScan(now)
	events := hook.received()
	if len(events) != 1 {
		t.Fatalf("sent %d events, want 1: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Event != EventWaveFailed || ev.DeviceID != "dev-1" || ev.Rollout != "roll-1" ||
		ev.Wave != 1 || ev.Channel != "stable" || ev.Release != "0.3.0" {
		t.Errorf("event = %+v, want the failed wave of roll-1 with its device", ev)
	}
	if !strings.Contains(ev.Message, "hash mismatch") {
		t.Errorf("message = %q, want the device's failure text", ev.Message)
	}
	if ev.Protocol != 1 {
		t.Errorf("protocol = %d", ev.Protocol)
	}

	// The same failure is not sent twice while it is the same event.
	s.notifyScan(now.Add(time.Minute))
	if got := len(hook.received()); got != 1 {
		t.Errorf("sent %d events after a second scan, want 1", got)
	}
}

func TestNotifyRetriesAFailedDelivery(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	hook := &webhook{status: http.StatusInternalServerError}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	data := store.NewMemory()
	seedFailedWave(t, data, now)
	s := notifyServer(t, data, srv.URL, 24*time.Hour)

	s.notifyScan(now)
	if got := len(hook.received()); got != 1 {
		t.Fatalf("sent %d events, want the first attempt", got)
	}
	// The endpoint recovers; the next scan delivers the event it could not.
	hook.mu.Lock()
	hook.status = http.StatusNoContent
	hook.mu.Unlock()
	s.notifyScan(now.Add(time.Minute))
	if got := len(hook.received()); got != 2 {
		t.Errorf("sent %d events, want the retry", got)
	}
	// Once delivered it is not sent again.
	s.notifyScan(now.Add(2 * time.Minute))
	if got := len(hook.received()); got != 2 {
		t.Errorf("sent %d events after the retry, want no repeat", got)
	}
}

func TestNotifyReportsASilentDeviceOncePerEpisode(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	hook := &webhook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	data := store.NewMemory()
	if _, _, err := data.Apply(&v1.SyncRequest{
		Protocol: 1,
		Agent:    v1.AgentInfo{UUID: "dev-silent", Version: "0.2.0", Channel: "stable"},
	}, now.Add(-48*time.Hour), nil); err != nil {
		t.Fatalf("recording the device: %v", err)
	}
	s := notifyServer(t, data, srv.URL, 24*time.Hour)

	s.notifyScan(now)
	events := hook.received()
	if len(events) != 1 {
		t.Fatalf("sent %d events, want one silent device: %+v", len(events), events)
	}
	if events[0].Event != EventDeviceSilent || events[0].DeviceID != "dev-silent" ||
		events[0].LastSeen == nil || events[0].SilentAfter != "24h0m0s" {
		t.Errorf("event = %+v, want a silent-device report with its last sync", events[0])
	}

	s.notifyScan(now.Add(time.Minute))
	if got := len(hook.received()); got != 1 {
		t.Errorf("sent %d events during one silent episode, want 1", got)
	}

	// The device syncs again, then goes silent a second time: a new episode.
	if _, _, err := data.Apply(&v1.SyncRequest{
		Protocol: 1,
		Agent:    v1.AgentInfo{UUID: "dev-silent", Version: "0.2.0", Channel: "stable"},
	}, now, nil); err != nil {
		t.Fatalf("recording the sync: %v", err)
	}
	s.notifyScan(now.Add(time.Hour))
	if got := len(hook.received()); got != 1 {
		t.Errorf("sent %d events after the device synced, want none", got)
	}
	s.notifyScan(now.Add(48 * time.Hour))
	if got := len(hook.received()); got != 2 {
		t.Errorf("sent %d events after a second silent episode, want 2", got)
	}
}

func TestNotifySkipsARevokedDevice(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	hook := &webhook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	data := store.NewMemory()
	if _, _, err := data.Apply(&v1.SyncRequest{
		Protocol: 1,
		Agent:    v1.AgentInfo{UUID: "dev-gone", Version: "0.2.0", Channel: "stable"},
	}, now.Add(-48*time.Hour), nil); err != nil {
		t.Fatalf("recording the device: %v", err)
	}
	if err := data.EnrollDevice(store.Enrollment{
		DeviceID:  "dev-gone",
		TokenHash: "token-hash",
		Agent:     v1.AgentInfo{Platform: "windows", Arch: "amd64", Channel: "stable"},
		Identity:  store.Identity{Fingerprint: "sha256:abc", Serial: "1", IssuedAt: now.Add(-40 * time.Hour)},
	}, now.Add(-40*time.Hour)); err != nil {
		t.Fatalf("enrolling the device: %v", err)
	}
	if _, err := data.Revoke("dev-gone", "replaced", now.Add(-time.Hour)); err != nil {
		t.Fatalf("revoking the device: %v", err)
	}
	s := notifyServer(t, data, srv.URL, 24*time.Hour)

	// The device cannot sync again, so its silence is the operator's decision.
	s.notifyScan(now)
	if events := hook.received(); len(events) != 0 {
		t.Errorf("sent %+v, want no report for a revoked device", events)
	}
}

func TestNotifyForgetsEventsTheStateNoLongerHolds(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	hook := &webhook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	data := store.NewMemory()
	if _, _, err := data.Apply(&v1.SyncRequest{
		Protocol: 1,
		Agent:    v1.AgentInfo{UUID: "dev-silent", Version: "0.2.0", Channel: "stable"},
	}, now.Add(-48*time.Hour), nil); err != nil {
		t.Fatalf("recording the device: %v", err)
	}
	s := notifyServer(t, data, srv.URL, 24*time.Hour)

	s.notifyScan(now)
	if got := len(hook.received()); got != 1 {
		t.Fatalf("sent %d events, want the silent device", got)
	}
	s.notifier.mu.Lock()
	remembered := len(s.notifier.sent)
	s.notifier.mu.Unlock()
	if remembered != 1 {
		t.Fatalf("remembered %d events, want the one delivered", remembered)
	}

	// The device syncs, so the episode is over and the record of it can go: a
	// silent device must not leave a permanent entry behind.
	if _, _, err := data.Apply(&v1.SyncRequest{
		Protocol: 1,
		Agent:    v1.AgentInfo{UUID: "dev-silent", Version: "0.2.0", Channel: "stable"},
	}, now.Add(time.Hour), nil); err != nil {
		t.Fatalf("recording the sync: %v", err)
	}
	s.notifyScan(now.Add(2 * time.Hour))
	s.notifier.mu.Lock()
	remembered = len(s.notifier.sent)
	s.notifier.mu.Unlock()
	if remembered != 0 {
		t.Errorf("remembered %d events after the episode ended, want none", remembered)
	}
}

func TestNotifyDoesNotFollowARedirect(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()

	data := store.NewMemory()
	seedFailedWave(t, data, now)
	s := notifyServer(t, data, source.URL, 24*time.Hour)

	s.notifyScan(now)
	if targetHits != 0 {
		t.Errorf("the redirect target received %d events, want 0", targetHits)
	}
}

func TestNotifyRefusesABadWebhookURL(t *testing.T) {
	for _, raw := range []string{"not a url", "ftp://example.invalid/hook", "https:///hook"} {
		if _, err := New(Config{NotifyURL: raw, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}); err == nil {
			t.Errorf("New accepted the webhook %q, want a refusal", raw)
		}
	}
}

func TestNotifyIsOffWithoutAWebhook(t *testing.T) {
	s, err := New(Config{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.notifier != nil {
		t.Fatal("a notifier exists without -notify-url")
	}
	// A scan with no webhook must not panic or build events.
	s.notifyScan(time.Now())
	if events := s.notifyEvents(time.Now()); events != nil {
		t.Errorf("events = %+v, want none", events)
	}
}
