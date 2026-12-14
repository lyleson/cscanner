package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/store"
)

// The notification loop looks for an event it has not delivered yet this often.
// A minute is quick enough for a rollout failure and cheap enough that an
// unconfigured or unreachable endpoint costs nothing between events.
const notifyInterval = time.Minute

// notifyTimeout bounds one delivery, so a hung endpoint cannot hold the loop.
const notifyTimeout = 10 * time.Second

// defaultSilentAfter is how long a device may go without a sync before it is
// reported silent, when the operator does not choose a window.
const defaultSilentAfter = 24 * time.Hour

// The two events this build reports. Both are read from stored state, so a
// notification never announces an outcome the server did not record.
const (
	EventWaveFailed   = "rollout.wave_failed"
	EventDeviceSilent = "device.silent"
)

// notification is the body of one webhook POST. It is an operator signal with a
// documented shape, not an agent protocol: no agent reads it, and no decision
// depends on it.
type notification struct {
	Protocol    int        `json:"protocol"`
	Event       string     `json:"event"`
	At          time.Time  `json:"at"`
	DeviceID    string     `json:"device_id,omitempty"`
	Rollout     string     `json:"rollout,omitempty"`
	Channel     string     `json:"channel,omitempty"`
	Release     string     `json:"release,omitempty"`
	Wave        int        `json:"wave,omitempty"`
	Message     string     `json:"message,omitempty"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
	SilentAfter string     `json:"silent_after,omitempty"`
}

// key identifies one event across scans. A failed update is the same event
// while its device id, wave and failure time do not change; a silent device is
// the same episode while its last sync does not change. A device that syncs
// again and later goes silent is a new episode with a new key.
func (n notification) key() string {
	switch n.Event {
	case EventDeviceSilent:
		if n.LastSeen == nil {
			return n.Event + "|" + n.DeviceID
		}
		return n.Event + "|" + n.DeviceID + "|" + n.LastSeen.UTC().Format(time.RFC3339Nano)
	default:
		return fmt.Sprintf("%s|%s|%d|%s|%s", n.Event, n.Rollout, n.Wave, n.DeviceID,
			n.At.UTC().Format(time.RFC3339Nano))
	}
}

// notifier delivers events to one operator-configured webhook. It keeps no
// durable record of what it sent: after a restart an event that is still in the
// stored state is reported once more, which is safer than forgetting it.
type notifier struct {
	url         string
	silentAfter time.Duration
	client      *http.Client
	log         *slog.Logger

	mu   sync.Mutex
	sent map[string]struct{}
}

// newNotifier builds the notifier when a webhook is configured. The URL is
// operator input, so it is validated here rather than failing at the first
// event: a server that cannot report a failed rollout is worse than one that
// refuses to start with a typo in its configuration.
func newNotifier(cfg Config, log *slog.Logger) (*notifier, error) {
	raw := strings.TrimSpace(cfg.NotifyURL)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("the notification webhook %q is not a URL: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("the notification webhook %q must be an http or https URL with a host", raw)
	}
	silentAfter := cfg.NotifySilentAfter
	if silentAfter <= 0 {
		silentAfter = defaultSilentAfter
	}
	return &notifier{
		url:         raw,
		silentAfter: silentAfter,
		log:         log,
		sent:        make(map[string]struct{}),
		client: &http.Client{
			Timeout: notifyTimeout,
			// A redirect would send the event to a host the operator did not
			// configure, so it is reported as a failed delivery instead.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// deliver posts one event. A non-2xx answer is a failure like a transport error:
// the caller retries it on the next scan.
func (n *notifier) deliver(ev notification) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encoding the event: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "cscanner-server")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Read a little of the answer so the connection can be reused; the body is
	// not part of the contract.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the endpoint answered %d", resp.StatusCode)
	}
	return nil
}

func (n *notifier) alreadySent(key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, ok := n.sent[key]
	return ok
}

func (n *notifier) remember(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent[key] = struct{}{}
}

// retain forgets every event the stored state no longer holds, so the record of
// what was delivered stays the size of what is outstanding instead of growing
// for the life of the process. A forgotten key cannot come back: a cancelled
// rollout is final, a device's last sync only moves forward, and a failure
// carries the time it happened.
func (n *notifier) retain(live map[string]struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for key := range n.sent {
		if _, ok := live[key]; !ok {
			delete(n.sent, key)
		}
	}
}

// startNotifier launches the loop once. It is called when the server starts
// listening, so tests drive notifyScan directly.
func (s *Server) startNotifier() {
	if s.notifier == nil {
		return
	}
	s.notifyStart.Do(func() { go s.notifyLoop() })
}

func (s *Server) stopNotifier() {
	if s.notifier == nil {
		return
	}
	s.notifyStop.Do(func() { close(s.notifyDone) })
}

func (s *Server) notifyLoop() {
	ticker := time.NewTicker(notifyInterval)
	defer ticker.Stop()
	// One scan at start, so a restart reports what is already wrong instead of
	// waiting a minute.
	s.notifyScan(time.Now().UTC())
	for {
		select {
		case <-s.notifyDone:
			return
		case now := <-ticker.C:
			s.notifyScan(now.UTC())
		}
	}
}

// notifyScan sends one event for each failed rollout wave update and each
// device that has been silent for the configured window, skipping events it has
// already delivered. A delivery that fails is logged and left for the next scan,
// so a short outage at the endpoint loses nothing.
func (s *Server) notifyScan(now time.Time) {
	if s.notifier == nil {
		return
	}
	events := s.notifyEvents(now)
	live := make(map[string]struct{}, len(events))
	for _, ev := range events {
		live[ev.key()] = struct{}{}
	}
	for _, ev := range events {
		key := ev.key()
		if s.notifier.alreadySent(key) {
			continue
		}
		if err := s.notifier.deliver(ev); err != nil {
			s.log.Warn("notification not delivered; it will be retried",
				"event", ev.Event, "device_id", ev.DeviceID, "rollout", ev.Rollout, "error", err)
			continue
		}
		s.notifier.remember(key)
		s.log.Info("notification sent",
			"event", ev.Event, "device_id", ev.DeviceID, "rollout", ev.Rollout, "wave", ev.Wave)
	}
	s.notifier.retain(live)
}

// notifyEvents reads the events the stored state holds now: a failed update
// reported by a device in a wave, and a device whose last sync is older than the
// silent window. Cancelled rollouts are skipped because the plan is over.
func (s *Server) notifyEvents(now time.Time) []notification {
	if s.notifier == nil {
		return nil
	}
	events := make([]notification, 0)

	rollouts := s.data.Rollouts()
	sort.Slice(rollouts, func(i, j int) bool {
		if rollouts[i].CreatedAt.Equal(rollouts[j].CreatedAt) {
			return rollouts[i].ID < rollouts[j].ID
		}
		return rollouts[i].CreatedAt.Before(rollouts[j].CreatedAt)
	})
	for _, roll := range rollouts {
		if roll.State == store.RolloutCancelled {
			continue
		}
		status := s.data.Progress(roll, now)
		for i, wave := range status.Waves {
			for _, failure := range wave.Failed {
				events = append(events, notification{
					Protocol: protocol.Current,
					Event:    EventWaveFailed,
					At:       failure.At.UTC(),
					DeviceID: failure.DeviceID,
					Rollout:  roll.ID,
					Channel:  roll.Channel,
					Release:  roll.Version,
					Wave:     i + 1,
					Message:  failure.Message,
				})
			}
		}
	}

	devices := s.data.Devices()
	sort.Slice(devices, func(i, j int) bool { return devices[i].UUID < devices[j].UUID })
	for _, device := range devices {
		if device.Identity != nil && device.Identity.Revoked {
			// A revoked device cannot sync again, so its silence is the outcome
			// an operator chose, not a fault to report.
			continue
		}
		if device.LastSeen.IsZero() || now.Sub(device.LastSeen) < s.notifier.silentAfter {
			continue
		}
		lastSeen := device.LastSeen.UTC()
		events = append(events, notification{
			Protocol:    protocol.Current,
			Event:       EventDeviceSilent,
			At:          now.UTC(),
			DeviceID:    device.UUID,
			LastSeen:    &lastSeen,
			SilentAfter: s.notifier.silentAfter.String(),
		})
	}
	return events
}
