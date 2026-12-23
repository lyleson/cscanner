package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// heartbeatMinInterval is the shortest sync interval that gets a midpoint
// heartbeat. Below it a heartbeat would add traffic without telling the server
// anything a sync would not report sooner.
const heartbeatMinInterval = 2 * time.Minute

// Heartbeat sends a lightweight liveness report (AGENT_SPEC.md §6): liveness,
// health and queue depth without a batch. It is signed with the same envelope
// as sync when the agent is enrolled. A heartbeat is additive: an older server
// answers 404 and the next sync still reports everything a heartbeat would.
func (a *Agent) Heartbeat(ctx context.Context) error {
	body, err := json.Marshal(&v1.HeartbeatRequest{
		Protocol: v1.Version,
		Agent:    a.agentInfo(),
		SentAt:   time.Now().UTC(),
		Queue:    a.queue.state(),
	})
	if err != nil {
		return fmt.Errorf("encoding heartbeat request: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	endpoint := a.endpoint.JoinPath(v1.PathHeartbeat).String()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("building heartbeat request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)
	if a.credential != nil {
		if err := a.signRequest(httpReq, body); err != nil {
			return fmt.Errorf("signing heartbeat request: %w", err)
		}
	}

	httpResp, err := a.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("%s: %w", protocol.CodeServerUnreachable, err)
	}
	defer httpResp.Body.Close()

	payload, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading heartbeat response: %w", err)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode > 299 {
		var e v1.ErrorResponse
		if jsonErr := json.Unmarshal(payload, &e); jsonErr == nil && e.Error != "" {
			return fmt.Errorf("server returned %d %s: %s", httpResp.StatusCode, e.Error, e.Message)
		}
		return fmt.Errorf("server returned %d", httpResp.StatusCode)
	}

	var out v1.HeartbeatResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		return fmt.Errorf("decoding heartbeat response: %w", err)
	}
	if out.Protocol != v1.Version {
		return fmt.Errorf("server responded with protocol %d, expected %d", out.Protocol, v1.Version)
	}
	a.observeServerTime(out.ServerTime)
	return nil
}

// waitForNextSync waits for the next sync interval and sends one heartbeat at
// its midpoint when the interval is long enough to benefit. It returns false
// when the context ended first. A failed heartbeat is logged and never stops
// the sync loop: the next sync reports the real state.
func (a *Agent) waitForNextSync(ctx context.Context, next time.Duration) bool {
	if next < 2*heartbeatMinInterval {
		timer := time.NewTimer(next)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	timer := time.NewTimer(next)
	defer timer.Stop()
	beat := time.NewTimer(next / 2)
	defer beat.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-beat.C:
		if err := a.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("heartbeat failed", "error", err)
		}
	case <-timer.C:
		return true
	}
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
