package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// The trail is the project's evidence of who did what. Reopening it must extend
// it rather than replace it, every line must be a complete record, and the order
// must be the order the actions happened.
func TestTrailOnlyEverGrows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := log.Append(Event{Actor: "alice", Role: "admin", Action: ActionDeviceRevoke, Target: "device-1", Outcome: OutcomeAllowed}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := log.Append(Event{Actor: "vic", Role: "viewer", Action: ActionDeviceRevoke, Target: "device-1", Outcome: OutcomeRefused}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A restart of the server must not truncate what the previous process wrote.
	log, err = Open(dir)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	if err := log.Append(Event{Actor: "alice", Role: "admin", Action: ActionJobAssign, Target: "job-1", Outcome: OutcomeAllowed}); err != nil {
		t.Fatalf("Append after reopen: %v", err)
	}
	path := log.Path()
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the trail: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("trail has %d records, want 3:\n%s", len(lines), raw)
	}
	wantActors := []string{"alice", "vic", "alice"}
	wantActions := []string{ActionDeviceRevoke, ActionDeviceRevoke, ActionJobAssign}
	for i, line := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("record %d is not one JSON object: %v; line: %s", i, err, line)
		}
		if ev.Actor != wantActors[i] || ev.Action != wantActions[i] {
			t.Errorf("record %d = %s by %s, want %s by %s", i, ev.Action, ev.Actor, wantActions[i], wantActors[i])
		}
		if ev.Time.IsZero() {
			t.Errorf("record %d has no timestamp", i)
		}
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("trail mode = %o, want 600", perm)
		}
		if info, err := os.Stat(dir); err != nil {
			t.Fatalf("Stat(dir): %v", err)
		} else if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("audit directory mode = %o, want 700", perm)
		}
	}
}

// A record that cannot be written is an error, not silence: the handlers refuse
// the action when this happens.
func TestAppendAfterCloseIsAnError(t *testing.T) {
	log, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := log.Append(Event{Action: ActionAuthRefused, Outcome: OutcomeRefused}); err == nil {
		t.Error("Append reported success on a closed trail")
	}
}

// Records are written one per call under a mutex, so a concurrent request cannot
// split another request's record.
func TestConcurrentAppendsProduceWholeRecords(t *testing.T) {
	log, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	path := log.Path()

	const writers, perWriter = 8, 10
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if err := log.Append(Event{Actor: "alice", Action: ActionJobAssign, Outcome: OutcomeAllowed, Detail: strings.Repeat("x", 512)}); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the trail: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != writers*perWriter {
		t.Fatalf("trail has %d records, want %d", len(lines), writers*perWriter)
	}
	for i, line := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("record %d is not one JSON object: %v", i, err)
		}
	}
}
