package agent

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// newTestQueue opens a queue and returns it with its log buffer.
func newTestQueue(t *testing.T, dir string, policy QueuePolicy) (*queue, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	q, err := openQueue(dir, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), policy)
	if err != nil {
		t.Fatalf("openQueue: %v", err)
	}
	return q, logs
}

func testInventory(id, hash string, at time.Time) v1.InventoryItem {
	return v1.InventoryItem{
		ItemID:      id,
		CollectedAt: at,
		ContentHash: hash,
		OS:          &v1.OSInfo{Name: "Test OS", Build: "1"},
	}
}

func testPatch(id string, at time.Time) v1.PatchState {
	return v1.PatchState{
		ItemID:      id,
		Kind:        v1.PatchKindKB,
		CollectedAt: at,
		Complete:    true,
		Missing:     []string{"KB1"},
	}
}

func testFinding(id string, at time.Time) v1.Finding {
	return v1.Finding{
		ItemID:     id,
		Source:     v1.SourceVuln,
		Identifier: "CVE-2026-0001",
		Severity:   v1.SeverityHigh,
		ObservedAt: at,
		State:      v1.FindingOpen,
	}
}

func testLog(id, level string, at time.Time) v1.LogEntry {
	return v1.LogEntry{ItemID: id, Level: level, Module: "comms", At: at, Message: "message"}
}

func enqueue(t *testing.T, q *queue, stream, id string, at time.Time, payload any) {
	t.Helper()
	if err := q.enqueue(stream, id, at, payload); err != nil {
		t.Fatalf("enqueue %s/%s: %v", stream, id, err)
	}
}

func batchIDs(b queueBatch) []string { return b.IDs }

// Eviction and retention removal counts are cumulative and persist with the
// queue document, so diagnostics report what the queue shed across restarts.
func TestQueueKeepsCumulativeRemovalCounts(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	policy := QueuePolicy{SoftItems: 1, HardItems: 2, Retention: time.Hour}

	q, _ := newTestQueue(t, dir, policy)
	old := now.Add(-2 * time.Hour)
	enqueue(t, q, streamLog, "log-old", old, testLog("log-old", "info", old))
	if q.retentionRemoved != 1 || q.depth() != 0 {
		t.Fatalf("after retention: removed = %d, depth = %d; want 1 removed and an empty queue", q.retentionRemoved, q.depth())
	}
	// Over the soft limit the informational log is evicted; over the hard limit
	// the oldest inventory snapshot is shed.
	enqueue(t, q, streamInventory, "inv-1", now, testInventory("inv-1", "hash-1", now))
	enqueue(t, q, streamLog, "log-1", now, testLog("log-1", "info", now))
	enqueue(t, q, streamInventory, "inv-2", now, testInventory("inv-2", "hash-2", now))
	enqueue(t, q, streamInventory, "inv-3", now, testInventory("inv-3", "hash-3", now))
	if q.evictedLogs != 1 || q.evictedInventory != 1 {
		t.Fatalf("evicted logs = %d, inventory = %d; want 1 and 1", q.evictedLogs, q.evictedInventory)
	}

	// The counters survive a restart.
	reopened, _ := newTestQueue(t, dir, policy)
	if reopened.retentionRemoved != 1 || reopened.evictedLogs != 1 || reopened.evictedInventory != 1 {
		t.Errorf("after restart: retention = %d, evicted logs = %d, inventory = %d; want 1, 1, 1",
			reopened.retentionRemoved, reopened.evictedLogs, reopened.evictedInventory)
	}

	// Diagnostics reads the same counters without mutating the queue.
	diag, err := readQueueDiagnostics(dir, policy)
	if err != nil {
		t.Fatalf("readQueueDiagnostics: %v", err)
	}
	if diag.RetentionRemoved != 1 || diag.EvictedLogs != 1 || diag.EvictedInventory != 1 {
		t.Errorf("queue diagnostics = %+v, want removal counts 1, 1, 1", diag)
	}
}

func TestQueueSurvivesRestartInProductionOrder(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	q, _ := newTestQueue(t, dir, QueuePolicy{})
	enqueue(t, q, streamInventory, "inv-1", now, testInventory("inv-1", "hash-1", now))
	enqueue(t, q, streamPatch, "pat-1", now.Add(time.Second), testPatch("pat-1", now.Add(time.Second)))
	enqueue(t, q, streamLog, "log-1", now.Add(2*time.Second), testLog("log-1", "info", now.Add(2*time.Second)))

	reopened, _ := newTestQueue(t, dir, QueuePolicy{})
	if got := reopened.depth(); got != 3 {
		t.Fatalf("queue depth after restart = %d, want 3", got)
	}

	got := batchIDs(reopened.batch(10))
	want := []string{"inv-1", "pat-1", "log-1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("batch order after restart = %v, want %v", got, want)
	}

	state := reopened.state()
	if state.Depth != 3 {
		t.Errorf("reported depth = %d, want 3", state.Depth)
	}
	if state.Pressure != v1.PressureNormal {
		t.Errorf("reported pressure = %q, want %q", state.Pressure, v1.PressureNormal)
	}
	if state.OldestAt == nil || !state.OldestAt.Equal(now) {
		t.Errorf("reported oldest_at = %v, want %v", state.OldestAt, now)
	}
}

// Ordering comes from the local sequence counter, not the wall clock: a clock
// that steps backwards must not reorder production (AGENT_SPEC.md §7.3).
func TestQueueOrdersByProductionSequenceNotClock(t *testing.T) {
	q, _ := newTestQueue(t, "", QueuePolicy{})
	now := time.Now().UTC()

	enqueue(t, q, streamPatch, "pat-1", now, testPatch("pat-1", now))
	enqueue(t, q, streamPatch, "pat-2", now.Add(-time.Hour), testPatch("pat-2", now.Add(-time.Hour)))

	got := batchIDs(q.batch(10))
	if len(got) != 2 || got[0] != "pat-1" || got[1] != "pat-2" {
		t.Errorf("batch order = %v, want [pat-1 pat-2] (enqueue order, not clock order)", got)
	}
}

func TestQueueAcknowledgeDropsAcceptedAndKeepsRejected(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	q, logs := newTestQueue(t, dir, QueuePolicy{})
	enqueue(t, q, streamInventory, "inv-1", now, testInventory("inv-1", "hash-1", now))
	enqueue(t, q, streamPatch, "pat-1", now, testPatch("pat-1", now))
	enqueue(t, q, streamLog, "log-1", now, testLog("log-1", "info", now))

	err := q.acknowledge([]string{"inv-1"}, []v1.RejectedItem{{
		ItemID: "pat-1", Code: "schema_invalid", Message: "missing products",
	}})
	if err != nil {
		t.Fatalf("acknowledge: %v", err)
	}

	got := batchIDs(q.batch(10))
	if strings.Join(got, ",") != "pat-1,log-1" {
		t.Errorf("queued items after acknowledgement = %v, want [pat-1 log-1]", got)
	}
	if !strings.Contains(logs.String(), "schema_invalid") || !strings.Contains(logs.String(), "pat-1") {
		t.Errorf("the rejection reason is not logged:\n%s", logs)
	}

	// The attempt count survives a restart, so a repeatedly rejected item is
	// visible to an operator instead of looking untouched.
	reopened, _ := newTestQueue(t, dir, QueuePolicy{})
	reopenedItems := reopened.items
	if len(reopenedItems) == 0 || reopenedItems[0].ItemID != "pat-1" {
		t.Fatalf("first queued item after restart = %+v, want pat-1", reopenedItems)
	}
	if reopenedItems[0].Attempts != 1 {
		t.Errorf("attempts after one rejection = %d, want 1", reopenedItems[0].Attempts)
	}
}

func TestQueueIgnoresRepeatedItemID(t *testing.T) {
	q, _ := newTestQueue(t, "", QueuePolicy{})
	now := time.Now().UTC()

	enqueue(t, q, streamFinding, "fnd-1", now, testFinding("fnd-1", now))
	enqueue(t, q, streamFinding, "fnd-1", now, testFinding("fnd-1", now))

	if got := q.depth(); got != 1 {
		t.Errorf("queue depth = %d after a repeated item_id, want 1", got)
	}
}

func TestQueueBatchRespectsItemCeiling(t *testing.T) {
	q, _ := newTestQueue(t, "", QueuePolicy{})
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		id := string(rune('a'+i)) + "-finding"
		enqueue(t, q, streamFinding, id, now, testFinding(id, now))
	}

	b := q.batch(2)
	if len(b.IDs) != 2 {
		t.Errorf("batch items = %d with a ceiling of 2, want 2", len(b.IDs))
	}
	if len(b.Findings) != 2 {
		t.Errorf("decoded findings = %d, want 2", len(b.Findings))
	}
	if got := q.depth(); got != 5 {
		t.Errorf("taking a batch removed items: depth = %d, want 5", got)
	}
}

func TestQueueSoftLimitDropsLogsBeforeProtectedData(t *testing.T) {
	now := time.Now().UTC()
	q, logs := newTestQueue(t, "", QueuePolicy{SoftItems: 2, HardItems: 100})

	enqueue(t, q, streamFinding, "fnd-1", now, testFinding("fnd-1", now))
	enqueue(t, q, streamLog, "log-1", now, testLog("log-1", "info", now))
	enqueue(t, q, streamLog, "log-2", now, testLog("log-2", "info", now))

	if got := q.depth(); got != 2 {
		t.Errorf("queue depth = %d after compaction, want 2", got)
	}
	ids := strings.Join(batchIDs(q.batch(10)), ",")
	if ids != "fnd-1,log-2" {
		t.Errorf("queued items = %q, want the oldest log evicted and the finding kept", ids)
	}
	if q.state().Pressure != v1.PressureNormal {
		t.Errorf("pressure = %q after compaction back under the soft limit, want normal", q.state().Pressure)
	}
	if !strings.Contains(logs.String(), "compacted") {
		t.Errorf("compaction is not logged:\n%s", logs)
	}
}

// The soft limit authorises pruning already-synced items and low-value logs
// only. Unsynced inventory is endpoint state the server has not seen, so it is
// kept until the hard limit (AGENT_SPEC.md §7.2).
func TestQueueSoftLimitKeepsUnsyncedInventory(t *testing.T) {
	now := time.Now().UTC()
	q, logs := newTestQueue(t, "", QueuePolicy{SoftItems: 2, HardItems: 5, Retention: -1})

	for i := 1; i <= 3; i++ {
		id := "inv-" + string(rune('0'+i))
		enqueue(t, q, streamInventory, id, now, testInventory(id, "hash-"+id, now))
	}

	if got := q.depth(); got != 3 {
		t.Errorf("queue depth = %d over the soft limit, want all 3 inventory snapshots kept", got)
	}
	if ids := strings.Join(batchIDs(q.batch(10)), ","); ids != "inv-1,inv-2,inv-3" {
		t.Errorf("queued inventory = %q, want every unsynced snapshot kept", ids)
	}
	if got := q.state().Pressure; got != v1.PressureSoft {
		t.Errorf("pressure = %q over the soft limit, want %q", got, v1.PressureSoft)
	}
	if strings.Contains(logs.String(), "compacted") {
		t.Errorf("unsynced inventory was shed at the soft limit:\n%s", logs)
	}
}

// Past the hard limit unsynced inventory is droppable, oldest first.
func TestQueueHardLimitShedsOldestInventory(t *testing.T) {
	now := time.Now().UTC()
	q, _ := newTestQueue(t, "", QueuePolicy{SoftItems: 2, HardItems: 3, Retention: -1})

	for i := 1; i <= 4; i++ {
		id := "inv-" + string(rune('0'+i))
		enqueue(t, q, streamInventory, id, now, testInventory(id, "hash-"+id, now))
	}

	if got := q.depth(); got != 3 {
		t.Errorf("queue depth = %d over the hard limit, want 3 after shedding the oldest inventory", got)
	}
	if ids := strings.Join(batchIDs(q.batch(10)), ","); ids != "inv-2,inv-3,inv-4" {
		t.Errorf("queued inventory = %q, want the oldest snapshot shed and the rest kept", ids)
	}
	if got := q.state().Pressure; got != v1.PressureSoft {
		t.Errorf("pressure = %q after shedding back under the hard limit, want %q", got, v1.PressureSoft)
	}
}

func TestQueueHardLimitKeepsProtectedDataAndSuspendsLowValueCollection(t *testing.T) {
	now := time.Now().UTC()
	q, logs := newTestQueue(t, "", QueuePolicy{SoftItems: 3, HardItems: 3, Retention: -1})

	// The server accepted an inventory snapshot, so the agent knows its hash.
	enqueue(t, q, streamInventory, "inv-1", now, testInventory("inv-1", "hash-1", now))
	if err := q.acknowledge([]string{"inv-1"}, nil); err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	for i := 1; i <= 4; i++ {
		id := "fnd-" + string(rune('0'+i))
		enqueue(t, q, streamFinding, id, now, testFinding(id, now))
	}

	if got := q.depth(); got != 4 {
		t.Fatalf("queue depth = %d, want 4 protected findings", got)
	}
	if got := q.state().Pressure; got != v1.PressureOverHard {
		t.Errorf("pressure = %q over the hard limit, want %q", got, v1.PressureOverHard)
	}
	if !q.degraded {
		t.Error("queue is not marked degraded with only protected data left")
	}
	if !strings.Contains(logs.String(), "hard limit") {
		t.Errorf("the hard-limit transition is not logged:\n%s", logs)
	}

	// Low-value collection stops; an error log is still collected.
	enqueue(t, q, streamLog, "log-info", now, testLog("log-info", "info", now))
	enqueue(t, q, streamLog, "log-error", now, testLog("log-error", "error", now))
	enqueue(t, q, streamInventory, "inv-2", now, testInventory("inv-2", "hash-1", now))

	ids := strings.Join(batchIDs(q.batch(100)), ",")
	if !strings.Contains(ids, "fnd-4") {
		t.Errorf("protected findings were dropped: %q", ids)
	}
	if strings.Contains(ids, "log-info") {
		t.Errorf("an informational log was queued under hard pressure: %q", ids)
	}
	if !strings.Contains(logs.String(), "low-value log not queued") {
		t.Errorf("dropping a low-value log is not recorded:\n%s", logs)
	}
}

func TestQueueRetentionDropsOldLowValueItemsOnly(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-48 * time.Hour)
	q, _ := newTestQueue(t, "", QueuePolicy{Retention: 24 * time.Hour})

	enqueue(t, q, streamLog, "log-old", old, testLog("log-old", "info", old))
	enqueue(t, q, streamFinding, "fnd-old", old, testFinding("fnd-old", old))

	ids := strings.Join(batchIDs(q.batch(10)), ",")
	if ids != "fnd-old" {
		t.Errorf("queued items after retention = %q, want only the protected finding", ids)
	}
}

func TestQueueRejectsUnknownSchema(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, queueFileName), []byte(`{"schema_version": 99, "items": []}`), 0o600); err != nil {
		t.Fatalf("writing queue fixture: %v", err)
	}
	if _, err := openQueue(dir, nil, QueuePolicy{}); err == nil {
		t.Error("openQueue accepted an unknown schema version")
	}
}
