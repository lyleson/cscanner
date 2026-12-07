package v1

import (
	"fmt"
	"strings"
)

// Validate checks a sync request against the protocol v1 contract before the
// server accepts any of its data (AGENT_SPEC.md §6.1, §7.1). Validation is
// structural only: authorization, idempotency and deduplication are server
// concerns and happen after it succeeds.
//
// It does not check whether the server supports the protocol version; callers
// use protocol.Supports for that so an incompatible agent gets the documented
// 409 response instead of a generic validation error.
func (r *SyncRequest) Validate() error {
	if r.Protocol == 0 {
		return fmt.Errorf("protocol is required")
	}
	if err := r.Agent.Validate(); err != nil {
		return err
	}
	if r.SentAt.IsZero() {
		return fmt.Errorf("sent_at is required")
	}
	if r.Queue.Depth < 0 {
		return fmt.Errorf("queue.depth must not be negative")
	}
	switch r.Queue.Pressure {
	case "", PressureNormal, PressureSoft, PressureOverHard:
	default:
		return fmt.Errorf("queue.pressure %q is not a known pressure state", r.Queue.Pressure)
	}
	if n := r.TotalItems(); n > MaxItemsPerSync {
		return fmt.Errorf("batch contains %d items, the limit is %d", n, MaxItemsPerSync)
	}

	seen := make(map[string]struct{}, r.TotalItems())
	unique := func(kind, id string) error {
		if id == "" {
			return fmt.Errorf("%s item_id is required", kind)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate item_id %q", id)
		}
		seen[id] = struct{}{}
		return nil
	}

	for i, item := range r.Inventory {
		if err := unique("inventory", item.ItemID); err != nil {
			return err
		}
		if item.CollectedAt.IsZero() {
			return fmt.Errorf("inventory[%d]: collected_at is required", i)
		}
		if item.ContentHash == "" {
			return fmt.Errorf("inventory[%d]: content_hash is required", i)
		}
	}

	for i, f := range r.Findings {
		if err := unique("finding", f.ItemID); err != nil {
			return err
		}
		if !f.Source.Valid() {
			return fmt.Errorf("findings[%d]: source %q is not valid", i, f.Source)
		}
		if f.Identifier == "" {
			return fmt.Errorf("findings[%d]: identifier is required", i)
		}
		if !f.Severity.Valid() {
			return fmt.Errorf("findings[%d]: severity %q is not valid", i, f.Severity)
		}
		if !f.State.Valid() {
			return fmt.Errorf("findings[%d]: state %q is not valid", i, f.State)
		}
		if f.ObservedAt.IsZero() {
			return fmt.Errorf("findings[%d]: observed_at is required", i)
		}
	}

	for i, p := range r.Patch {
		if err := unique("patch", p.ItemID); err != nil {
			return err
		}
		if p.CollectedAt.IsZero() {
			return fmt.Errorf("patch[%d]: collected_at is required", i)
		}
		if p.Kind != "" && !p.Kind.Valid() {
			return fmt.Errorf("patch[%d]: kind %q is not valid", i, p.Kind)
		}
	}

	for i, res := range r.JobResults {
		if err := unique("job_result", res.ItemID); err != nil {
			return err
		}
		if res.JobID == "" {
			return fmt.Errorf("job_results[%d]: job_id is required", i)
		}
		if !res.State.Valid() {
			return fmt.Errorf("job_results[%d]: state %q is not valid", i, res.State)
		}
		if res.StartedAt.IsZero() || res.FinishedAt.IsZero() {
			return fmt.Errorf("job_results[%d]: started_at and finished_at are required", i)
		}
		if res.FinishedAt.Before(res.StartedAt) {
			return fmt.Errorf("job_results[%d]: finished_at precedes started_at", i)
		}
	}

	for i, l := range r.Logs {
		if err := unique("log", l.ItemID); err != nil {
			return err
		}
		if l.Module == "" {
			return fmt.Errorf("logs[%d]: module is required", i)
		}
		if l.At.IsZero() {
			return fmt.Errorf("logs[%d]: at is required", i)
		}
	}

	return nil
}

// Validate checks an enrollment request structurally. Whether the token is
// known, unused and unexpired is an authorization decision the server makes
// after this succeeds.
func (r *EnrollRequest) Validate() error {
	if r.Protocol == 0 {
		return fmt.Errorf("protocol is required")
	}
	if strings.TrimSpace(r.Token) == "" {
		return fmt.Errorf("token is required")
	}
	if strings.TrimSpace(r.CSR) == "" {
		return fmt.Errorf("csr is required")
	}
	if r.Agent.Version == "" {
		return fmt.Errorf("agent.version is required")
	}
	if r.Agent.Platform == "" {
		return fmt.Errorf("agent.platform is required")
	}
	if r.Agent.Arch == "" {
		return fmt.Errorf("agent.arch is required")
	}
	return nil
}

// Validate checks the agent identity block.
func (a *AgentInfo) Validate() error {
	if a.UUID == "" {
		return fmt.Errorf("agent.uuid is required")
	}
	if a.Version == "" {
		return fmt.Errorf("agent.version is required")
	}
	if a.Platform == "" {
		return fmt.Errorf("agent.platform is required")
	}
	if a.Arch == "" {
		return fmt.Errorf("agent.arch is required")
	}
	return nil
}

// TotalItems is the number of item-bearing records in the batch.
func (r *SyncRequest) TotalItems() int {
	return len(r.Inventory) + len(r.Findings) + len(r.Patch) +
		len(r.JobResults) + len(r.Logs)
}
