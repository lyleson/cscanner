package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// The local queue stores unsynced results until the server accepts them
// (AGENT_SPEC.md §7). It is ordered by a local sequence counter rather than by
// wall-clock time, so a clock that jumps backwards cannot reorder production,
// and every item keeps the item_id and production timestamp it was created
// with, so a retry is the same item to the server.

// Item streams. They are the protocol's batch vocabulary, so a queued item is
// decoded into exactly the slice its stream names.
const (
	streamInventory = "inventory"
	streamFinding   = "finding"
	streamPatch     = "patch"
	streamJobResult = "job_result"
	streamLog       = "log"
)

// queueFileName is the queue document inside the agent state directory.
const queueFileName = "queue.json"

// queueSchemaVersion guards the on-disk format. A future format change bumps it
// and decides how to migrate, instead of reading an unknown document as if it
// were this one.
const queueSchemaVersion = 1

// itemOverhead is the per-item accounting overhead (ids, timestamps, framing).
// Byte limits are guard rails against exhausting the endpoint's disk, not a
// byte-exact quota, so an approximate size is intentional.
const itemOverhead = 128

// Default queue limits (AGENT_SPEC.md §7.2).
const (
	defaultSoftItems = 50_000
	defaultHardItems = 200_000
	defaultSoftBytes = 256 << 20
	defaultHardBytes = 512 << 20
	defaultRetention = 90 * 24 * time.Hour
)

// QueuePolicy bounds the local queue. Zero fields take the documented defaults;
// a negative Retention disables age-based pruning. It is operator
// configuration, not a wire contract.
type QueuePolicy struct {
	SoftItems int
	HardItems int
	SoftBytes int64
	HardBytes int64
	Retention time.Duration
}

// withDefaults fills the unspecified fields, keeping any explicit choice.
func (p QueuePolicy) withDefaults() QueuePolicy {
	if p.SoftItems <= 0 {
		p.SoftItems = defaultSoftItems
	}
	if p.HardItems <= 0 {
		p.HardItems = defaultHardItems
	}
	if p.SoftBytes <= 0 {
		p.SoftBytes = defaultSoftBytes
	}
	if p.HardBytes <= 0 {
		p.HardBytes = defaultHardBytes
	}
	if p.HardBytes < p.SoftBytes {
		p.HardBytes = p.SoftBytes
	}
	if p.HardItems < p.SoftItems {
		p.HardItems = p.SoftItems
	}
	if p.Retention == 0 {
		p.Retention = defaultRetention
	}
	return p
}

// queuedItem is one unsynced record. Payload is the exact JSON of the protocol
// item, so it is sent byte-for-byte as it was produced.
type queuedItem struct {
	ItemID      string          `json:"item_id"`
	Seq         int64           `json:"seq"`
	Stream      string          `json:"stream"`
	ProducedAt  time.Time       `json:"produced_at"`
	ContentHash string          `json:"content_hash,omitempty"`
	Payload     json.RawMessage `json:"payload"`
	Attempts    int             `json:"attempts,omitempty"`
}

// queueDoc is the persisted document.
type queueDoc struct {
	SchemaVersion int   `json:"schema_version"`
	Sequence      int64 `json:"sequence"`
	// LastInventoryHash is the content hash of the most recent inventory
	// snapshot the queue accepted, so an unchanged snapshot is not queued again
	// under hard pressure.
	LastInventoryHash string       `json:"last_inventory_hash,omitempty"`
	Items             []queuedItem `json:"items"`
	// Cumulative removal counters survive restarts, so diagnostics report how
	// much the queue has shed, not only what is queued now (AGENT_SPEC.md §7.2).
	EvictedLogs      int `json:"evicted_logs,omitempty"`
	EvictedInventory int `json:"evicted_inventory,omitempty"`
	RetentionRemoved int `json:"retention_removed,omitempty"`
}

// queue is the durable local queue. With an empty directory it is memory-only,
// which is a one-shot connectivity mode, not an offline deployment.
type queue struct {
	dir string
	log *slog.Logger
	// notify, when set, records pressure and eviction events in the protected
	// agent log (AGENT_SPEC.md §11). Best effort like that log itself.
	notify func(event string, fields map[string]any)
	policy QueuePolicy

	items             []queuedItem
	seq               int64
	bytes             int64
	lastInventoryHash string
	pressure          v1.Pressure
	degraded          bool

	// Cumulative removal counters, persisted with the queue document.
	evictedLogs      int
	evictedInventory int
	retentionRemoved int
}

// openQueue loads the queue from dir, creating it when it does not exist, and
// applies retention and pressure compaction to whatever a previous run left.
func openQueue(dir string, log *slog.Logger, policy QueuePolicy) (*queue, error) {
	if log == nil {
		log = slog.Default()
	}
	q := &queue{
		dir:      dir,
		log:      log,
		policy:   policy.withDefaults(),
		pressure: v1.PressureNormal,
	}
	if dir == "" {
		return q, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the agent state directory: %w", err)
	}
	path := filepath.Join(dir, queueFileName)
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return q, nil
	case err != nil:
		return nil, fmt.Errorf("reading the local queue: %w", err)
	}

	var doc queueDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decoding the local queue %s: %w", path, err)
	}
	if doc.SchemaVersion != queueSchemaVersion {
		return nil, fmt.Errorf("local queue %s has schema version %d, this agent supports %d",
			path, doc.SchemaVersion, queueSchemaVersion)
	}
	q.items = doc.Items
	q.seq = doc.Sequence
	q.lastInventoryHash = doc.LastInventoryHash
	q.evictedLogs = doc.EvictedLogs
	q.evictedInventory = doc.EvictedInventory
	q.retentionRemoved = doc.RetentionRemoved
	q.account()
	for _, it := range q.items {
		if it.Seq > q.seq {
			q.seq = it.Seq
		}
	}

	before := len(q.items)
	q.maintain(time.Now().UTC())
	if len(q.items) != before {
		if err := q.persist(); err != nil {
			return nil, err
		}
	}
	if len(q.items) > 0 {
		q.log.Info("loaded the local queue",
			"depth", len(q.items), "bytes", q.bytes, "pressure", string(q.pressure))
	}
	return q, nil
}

// enqueue appends one result. A repeated item_id is a no-op: the same item may
// be produced twice only through a retry, and retries must not duplicate it.
func (q *queue) enqueue(stream, itemID string, producedAt time.Time, payload any) error {
	if itemID == "" {
		return errors.New("queued item has no item_id")
	}
	if !knownStream(stream) {
		return fmt.Errorf("queued item %s has unknown stream %q", itemID, stream)
	}
	if producedAt.IsZero() {
		return fmt.Errorf("queued item %s has no production time", itemID)
	}
	for _, it := range q.items {
		if it.ItemID == itemID {
			return nil
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encoding queued %s item: %w", stream, err)
	}
	item := queuedItem{
		ItemID:     itemID,
		Seq:        q.seq + 1,
		Stream:     stream,
		ProducedAt: producedAt.UTC(),
		Payload:    raw,
	}
	if inv, ok := payload.(v1.InventoryItem); ok {
		item.ContentHash = inv.ContentHash
	}

	// Over the hard limit only protected data and material changes are still
	// collected: verbose logs and a repeated unchanged inventory snapshot are
	// not (AGENT_SPEC.md §7.2).
	if q.pressure == v1.PressureOverHard {
		if stream == streamLog && !essentialLog(payload) {
			q.log.Debug("low-value log not queued under storage pressure", "level", logLevel(payload))
			return nil
		}
		if stream == streamInventory && item.ContentHash != "" && item.ContentHash == q.lastInventoryHash {
			q.log.Debug("unchanged inventory not queued under storage pressure")
			return nil
		}
	}

	q.seq = item.Seq
	q.items = append(q.items, item)
	q.bytes += itemSize(item)
	if stream == streamInventory && item.ContentHash != "" {
		q.lastInventoryHash = item.ContentHash
	}

	q.maintain(time.Now().UTC())
	return q.persist()
}

// acknowledge applies a sync response: accepted items are removed, rejected
// ones stay for a later retry with an incremented attempt count, and an item
// the server neither accepted nor rejected is left untouched (AGENT_SPEC.md
// §7.1, §7.2).
func (q *queue) acknowledge(accepted []string, rejected []v1.RejectedItem) error {
	if len(accepted) == 0 && len(rejected) == 0 {
		return nil
	}
	drop := make(map[string]struct{}, len(accepted))
	for _, id := range accepted {
		drop[id] = struct{}{}
	}
	reject := make(map[string]v1.RejectedItem, len(rejected))
	for _, r := range rejected {
		reject[r.ItemID] = r
	}

	var newestInventorySeq int64
	newestInventoryHash := ""
	kept := q.items[:0]
	for _, it := range q.items {
		if _, ok := drop[it.ItemID]; ok {
			if it.Stream == streamInventory && it.ContentHash != "" && it.Seq > newestInventorySeq {
				newestInventorySeq, newestInventoryHash = it.Seq, it.ContentHash
			}
			continue
		}
		if r, ok := reject[it.ItemID]; ok {
			it.Attempts++
			q.log.Warn("server rejected a queued item; keeping it for retry",
				"item_id", it.ItemID, "stream", it.Stream,
				"code", r.Code, "message", r.Message, "attempts", it.Attempts)
		}
		kept = append(kept, it)
	}
	q.items = kept
	if newestInventoryHash != "" {
		q.lastInventoryHash = newestInventoryHash
	}

	q.account()
	q.maintain(time.Now().UTC())
	return q.persist()
}

// queueBatch is one sync batch, decoded into the protocol's slices.
type queueBatch struct {
	IDs        []string
	Inventory  []v1.InventoryItem
	Findings   []v1.Finding
	Patch      []v1.PatchState
	JobResults []v1.JobResult
	Logs       []v1.LogEntry
}

// batch takes the oldest items in production order, bounded by the item and
// byte ceilings of the sync request. Order is never reordered, so a partially
// accepted batch retries its remaining items in the same order.
func (q *queue) batch(maxItems int) queueBatch {
	if maxItems <= 0 || maxItems > v1.MaxItemsPerSync {
		maxItems = v1.MaxItemsPerSync
	}
	var out queueBatch
	bytes := 0
	dropped := false

	for i := 0; i < len(q.items) && len(out.IDs) < maxItems; {
		it := q.items[i]
		if len(out.IDs) > 0 && bytes+len(it.Payload) > v1.MaxBatchBytes {
			break
		}
		if err := out.add(it); err != nil {
			// A payload that cannot be decoded cannot be sent. Keeping it would
			// block the queue head forever, so it is reported and removed.
			q.log.Error("dropping an unreadable queued item",
				"item_id", it.ItemID, "stream", it.Stream, "error", err)
			q.removeAt(i)
			dropped = true
			continue
		}
		out.IDs = append(out.IDs, it.ItemID)
		bytes += len(it.Payload)
		i++
	}
	if dropped {
		q.account()
		if err := q.persist(); err != nil {
			q.log.Error("saving the local queue", "error", err)
		}
	}
	return out
}

// add decodes one queued item into the batch slice its stream names.
func (b *queueBatch) add(it queuedItem) error {
	switch it.Stream {
	case streamInventory:
		var v v1.InventoryItem
		if err := json.Unmarshal(it.Payload, &v); err != nil {
			return err
		}
		b.Inventory = append(b.Inventory, v)
	case streamFinding:
		var v v1.Finding
		if err := json.Unmarshal(it.Payload, &v); err != nil {
			return err
		}
		b.Findings = append(b.Findings, v)
	case streamPatch:
		var v v1.PatchState
		if err := json.Unmarshal(it.Payload, &v); err != nil {
			return err
		}
		b.Patch = append(b.Patch, v)
	case streamJobResult:
		var v v1.JobResult
		if err := json.Unmarshal(it.Payload, &v); err != nil {
			return err
		}
		b.JobResults = append(b.JobResults, v)
	case streamLog:
		var v v1.LogEntry
		if err := json.Unmarshal(it.Payload, &v); err != nil {
			return err
		}
		b.Logs = append(b.Logs, v)
	default:
		return fmt.Errorf("unknown stream %q", it.Stream)
	}
	return nil
}

// state is the queue block reported on every sync.
func (q *queue) state() v1.QueueState {
	st := v1.QueueState{Depth: len(q.items), Pressure: q.pressure}
	if st.Pressure == "" {
		st.Pressure = v1.PressureNormal
	}
	if len(q.items) > 0 {
		oldest := q.items[0].ProducedAt
		st.OldestAt = &oldest
	}
	return st
}

// depth is the number of unsynced items.
func (q *queue) depth() int { return len(q.items) }

// hasJobResult reports whether a result for jobID is already queued, so a job
// the server re-dispatches while its result is still unsent is not run twice.
func (q *queue) hasJobResult(jobID string) bool {
	for _, it := range q.items {
		if it.Stream != streamJobResult {
			continue
		}
		var res v1.JobResult
		if err := json.Unmarshal(it.Payload, &res); err == nil && res.JobID == jobID {
			return true
		}
	}
	return false
}

// setRetention applies a policy change to the queue's retention window and
// immediately prunes what is already older than it.
func (q *queue) setRetention(d time.Duration) error {
	q.policy.Retention = d
	q.maintain(time.Now().UTC())
	return q.persist()
}

// maintain applies age retention, then compaction and the pressure state.
func (q *queue) maintain(now time.Time) {
	q.dropRetained(now)
	q.shedLowValue()
	q.updatePressure()
}

// dropRetained removes non-protected items older than the retention window.
func (q *queue) dropRetained(now time.Time) {
	if q.policy.Retention <= 0 {
		return
	}
	cutoff := now.Add(-q.policy.Retention)
	kept := q.items[:0]
	dropped := 0
	for _, it := range q.items {
		if !protectedStream(it.Stream) && it.ProducedAt.Before(cutoff) {
			q.release(it)
			dropped++
			continue
		}
		kept = append(kept, it)
	}
	if dropped == 0 {
		return
	}
	q.items = kept
	q.account()
	q.retentionRemoved += dropped
	q.log.Info("local queue retention removed items",
		"items", dropped, "retention", q.policy.Retention.String(), "total", q.retentionRemoved)
	if q.notify != nil {
		q.notify("queue_retention", map[string]any{
			"items": dropped, "retention": q.policy.Retention.String(),
			"depth": len(q.items), "bytes": q.bytes,
		})
	}
}

// shedLowValue compacts the queue. Under soft pressure it prunes low-value
// logs only: unsynced inventory is endpoint state the server has not seen, and
// the soft limit authorises pruning already-synced items and low-value logs,
// not that (AGENT_SPEC.md §7.2). Once the hard limit is exceeded it sheds
// everything droppable — the remaining logs, then the oldest inventory
// snapshots. Findings, patch reports and job results are never candidates.
func (q *queue) shedLowValue() {
	if !q.over(q.policy.SoftBytes, q.policy.SoftItems) {
		return
	}
	evicted := map[string]int{}
	for q.over(q.policy.SoftBytes, q.policy.SoftItems) {
		i := q.oldestLowValueLog()
		if i < 0 {
			break
		}
		q.removeAt(i)
		evicted[streamLog]++
	}
	if q.over(q.policy.HardBytes, q.policy.HardItems) {
		for _, stream := range []string{streamLog, streamInventory} {
			for q.over(q.policy.HardBytes, q.policy.HardItems) {
				i := q.oldestIndex(stream)
				if i < 0 {
					break
				}
				q.removeAt(i)
				evicted[stream]++
			}
		}
	}
	if len(evicted) == 0 {
		return
	}
	q.account()
	q.evictedLogs += evicted[streamLog]
	q.evictedInventory += evicted[streamInventory]
	q.log.Warn("local queue compacted under storage pressure",
		"logs", evicted[streamLog], "inventory", evicted[streamInventory],
		"evicted_logs_total", q.evictedLogs, "evicted_inventory_total", q.evictedInventory,
		"depth", len(q.items), "bytes", q.bytes)
	if q.notify != nil {
		q.notify("queue_evicted", map[string]any{
			"logs": evicted[streamLog], "inventory": evicted[streamInventory],
			"evicted_logs_total": q.evictedLogs, "evicted_inventory_total": q.evictedInventory,
			"depth": len(q.items), "bytes": q.bytes,
		})
	}
}

// oldestLowValueLog returns the position of the oldest log that carries no
// security-relevant level, or -1 when every queued log is essential. An
// unreadable log is left for batch(), which reports and removes it.
func (q *queue) oldestLowValueLog() int {
	for i, it := range q.items {
		if it.Stream != streamLog {
			continue
		}
		var entry v1.LogEntry
		if err := json.Unmarshal(it.Payload, &entry); err != nil {
			continue
		}
		if !essentialLog(entry) {
			return i
		}
	}
	return -1
}

// updatePressure records the pressure state and reports each transition. Over
// the hard limit with nothing droppable left the agent is degraded: the
// protected items stay, and the server sees the pressure and depth on every
// sync instead of the data being deleted (AGENT_SPEC.md §7.2).
func (q *queue) updatePressure() {
	next := q.computedPressure()
	if next == q.pressure {
		return
	}
	switch next {
	case v1.PressureSoft:
		q.log.Warn("local queue is over its soft limit; low-value logs are being pruned",
			"depth", len(q.items), "bytes", q.bytes,
			"soft_items", q.policy.SoftItems, "soft_bytes", q.policy.SoftBytes)
	case v1.PressureOverHard:
		q.degraded = q.oldestIndex(streamLog) < 0 && q.oldestIndex(streamInventory) < 0
		q.log.Error("local queue is over its hard limit; low-value collection is suspended",
			"depth", len(q.items), "bytes", q.bytes,
			"hard_items", q.policy.HardItems, "hard_bytes", q.policy.HardBytes)
		if q.degraded {
			q.log.Error("local queue holds only protected results and cannot shed further; keeping them and reporting pressure to the server")
		}
	case v1.PressureNormal:
		if q.pressure != "" {
			q.log.Info("local queue pressure cleared", "depth", len(q.items), "bytes", q.bytes)
		}
		q.degraded = false
	}
	if q.notify != nil {
		q.notify("queue_pressure", map[string]any{
			"pressure": string(next), "depth": len(q.items), "bytes": q.bytes,
			"degraded": q.degraded,
		})
	}
	q.pressure = next
}

// computedPressure derives the reported state from the current contents.
func (q *queue) computedPressure() v1.Pressure {
	switch {
	case q.over(q.policy.HardBytes, q.policy.HardItems):
		return v1.PressureOverHard
	case q.over(q.policy.SoftBytes, q.policy.SoftItems):
		return v1.PressureSoft
	}
	return v1.PressureNormal
}

// over reports whether the queue exceeds either limit.
func (q *queue) over(maxBytes int64, maxItems int) bool {
	return len(q.items) > maxItems || q.bytes > maxBytes
}

// oldestIndex returns the position of the oldest item of a stream, or -1 when
// the queue holds none. Items are appended in production order, so the first
// match is the oldest.
func (q *queue) oldestIndex(stream string) int {
	for i, it := range q.items {
		if it.Stream == stream {
			return i
		}
	}
	return -1
}

// removeAt deletes one item and releases anything derived from it.
func (q *queue) removeAt(i int) {
	it := q.items[i]
	q.release(it)
	q.items = append(q.items[:i], q.items[i+1:]...)
	q.bytes -= itemSize(it)
	if q.bytes < 0 {
		q.bytes = 0
	}
}

// release forgets the inventory hash when the item that carried it is gone, so
// a later snapshot with the same content is recognised as a change of state
// rather than suppressed as a duplicate.
func (q *queue) release(it queuedItem) {
	if it.Stream == streamInventory && it.ContentHash != "" && it.ContentHash == q.lastInventoryHash {
		q.lastInventoryHash = ""
	}
}

// account recomputes the byte estimate from the items present.
func (q *queue) account() {
	q.bytes = 0
	for _, it := range q.items {
		q.bytes += itemSize(it)
	}
}

// persist replaces the queue document atomically, so a crash leaves either the
// previous document or the new one, never a half-written queue.
func (q *queue) persist() error {
	if q.dir == "" {
		return nil
	}
	doc := queueDoc{
		SchemaVersion:     queueSchemaVersion,
		Sequence:          q.seq,
		LastInventoryHash: q.lastInventoryHash,
		Items:             q.items,
		EvictedLogs:       q.evictedLogs,
		EvictedInventory:  q.evictedInventory,
		RetentionRemoved:  q.retentionRemoved,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encoding the local queue: %w", err)
	}
	tmp, err := os.CreateTemp(q.dir, "queue-*")
	if err != nil {
		return fmt.Errorf("creating the queue file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing the queue file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing the local queue: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing the local queue: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing the queue file: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(q.dir, queueFileName)); err != nil {
		return fmt.Errorf("replacing the local queue: %w", err)
	}
	return nil
}

// itemSize is the approximate accounting size of one item.
func itemSize(it queuedItem) int64 {
	return int64(len(it.Payload)) + itemOverhead
}

// knownStream reports whether stream is one the queue can decode.
func knownStream(stream string) bool {
	switch stream {
	case streamInventory, streamFinding, streamPatch, streamJobResult, streamLog:
		return true
	}
	return false
}

// protectedStream reports whether an item is security data that must never be
// dropped to reclaim space (AGENT_SPEC.md §7.2).
func protectedStream(stream string) bool {
	switch stream {
	case streamFinding, streamPatch, streamJobResult:
		return true
	}
	return false
}

// essentialLog reports whether a queued log is worth keeping under hard
// pressure: warnings and errors are, verbose informational logs are not.
func essentialLog(payload any) bool {
	entry, ok := payload.(v1.LogEntry)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(entry.Level)) {
	case "warn", "warning", "error", "critical":
		return true
	}
	return false
}

// logLevel is the level of a queued log payload, for logging.
func logLevel(payload any) string {
	if entry, ok := payload.(v1.LogEntry); ok {
		return entry.Level
	}
	return ""
}
