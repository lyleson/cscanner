package agent

import (
	"fmt"
	"time"

	"cscanner/internal/protocol/v1"
)

// clockSkewThreshold is how far the local clock may differ from the server's
// before the difference is reported. The server refuses signed envelopes whose
// timestamp is outside a five-minute window (AGENT_SPEC.md §5), so a clock this
// far off is about to make sync fail (AGENT_SPEC.md §7.3).
const clockSkewThreshold = 5 * time.Minute

// observeServerTime records the offset between the server's clock and the local
// clock from a sync or heartbeat response. When the offset reaches the envelope
// window it is reported once per episode: to the agent log, as a queued warning
// log entry for the server, and in the diagnostics snapshot. Server time
// corrects scheduling only; recorded timestamps are never rewritten.
func (a *Agent) observeServerTime(serverTime time.Time) {
	if serverTime.IsZero() {
		return
	}
	local := time.Now().UTC()
	skew := serverTime.Sub(local) // positive: the server is ahead, the local clock behind
	a.clockSkew = skew
	if skew > -clockSkewThreshold && skew < clockSkewThreshold {
		a.clockSkewReported = false
		return
	}
	if a.clockSkewReported {
		return
	}
	a.clockSkewReported = true
	direction := "ahead of"
	if skew > 0 {
		direction = "behind"
	}
	rounded := skew.Round(time.Second)
	if rounded < 0 {
		rounded = -rounded
	}
	message := fmt.Sprintf("clock_skew: local clock is %s %s server time", rounded, direction)
	a.log.Warn("local clock differs from server time",
		"skew", skew.Round(time.Second).String(), "threshold", clockSkewThreshold.String())
	a.auditLocal("clock_skew", map[string]any{
		"skew_seconds": int64(skew.Round(time.Second) / time.Second),
		"source":       "server_time",
	})
	a.queueClockSkewNotice(message, local)
}

// observeLocalClock reports a local wall clock that moved backwards during this
// process. Production order is already kept by the queue's sequence counter, so
// the notice does not reorder or re-timestamp anything.
func (a *Agent) observeLocalClock(now time.Time) {
	if !a.lastLocalClock.IsZero() && now.Before(a.lastLocalClock.Add(-time.Second)) {
		moved := a.lastLocalClock.Sub(now).Round(time.Second)
		message := fmt.Sprintf("clock_skew: local clock moved backwards by %s", moved)
		a.log.Warn("local clock moved backwards", "by", moved.String())
		a.auditLocal("clock_skew", map[string]any{
			"backwards_seconds": int64(moved / time.Second),
			"source":            "local_clock",
		})
		a.queueClockSkewNotice(message, now)
		a.lastLocalClock = now
		return
	}
	if now.After(a.lastLocalClock) {
		a.lastLocalClock = now
	}
}

// queueClockSkewNotice queues one warning log entry for the server so the
// management side sees the endpoint's clock problem on the next sync. A queue
// failure is logged and never stops the sync.
func (a *Agent) queueClockSkewNotice(message string, at time.Time) {
	id := mustUUID()
	if err := a.queue.enqueue(streamLog, id, at, v1.LogEntry{
		ItemID:  id,
		Level:   "warn",
		Module:  "core",
		At:      at,
		Message: message,
	}); err != nil {
		a.log.Warn("queueing the clock skew notice", "error", err)
	}
}
