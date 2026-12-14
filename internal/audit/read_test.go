package audit

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// openTrail opens a trail in a temporary directory.
func openTrail(t *testing.T) *Log {
	t.Helper()
	log, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("opening the trail: %v", err)
	}
	t.Cleanup(func() { log.Close() })
	return log
}

// appendRecord writes one record and fails the test when it cannot.
func appendRecord(t *testing.T, log *Log, ev Event) {
	t.Helper()
	if err := log.Append(ev); err != nil {
		t.Fatalf("appending %+v: %v", ev, err)
	}
}

func TestReadReturnsTheNewestRecordsFirst(t *testing.T) {
	log := openTrail(t)
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		appendRecord(t, log, Event{
			Time:    base.Add(time.Duration(i) * time.Minute),
			Actor:   "alice",
			Action:  ActionReleaseApprove,
			Outcome: OutcomeAllowed,
		})
	}

	result, err := log.Read(Query{Limit: 3})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(result.Events) != 3 {
		t.Fatalf("read %d records, want the 3 newest: %+v", len(result.Events), result.Events)
	}
	// The newest record is first, and the answer is the last three written.
	for i, ev := range result.Events {
		want := base.Add(time.Duration(4-i) * time.Minute)
		if !ev.Time.Equal(want) {
			t.Errorf("record %d is at %s, want %s: newest first", i, ev.Time, want)
		}
	}
	if result.Damaged != 0 || result.Truncated {
		t.Errorf("result = %+v, want nothing damaged or truncated", result)
	}
}

func TestReadAppliesEveryFilter(t *testing.T) {
	log := openTrail(t)
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	appendRecord(t, log, Event{Time: base, Actor: "alice", Action: ActionReleaseApprove, Outcome: OutcomeAllowed})
	appendRecord(t, log, Event{Time: base.Add(time.Minute), Actor: "vic", Action: ActionReleaseApprove, Outcome: OutcomeRefused})
	appendRecord(t, log, Event{Time: base.Add(2 * time.Minute), Actor: "alice", Action: ActionDeviceRevoke, Outcome: OutcomeAllowed})
	appendRecord(t, log, Event{Time: base.Add(3 * time.Minute), Actor: "alice", Action: ActionReleaseApprove, Outcome: OutcomeAllowed})

	for _, tc := range []struct {
		name  string
		query Query
		want  int
	}{
		{"actor", Query{Actor: "alice"}, 3},
		{"actor ignores case", Query{Actor: "ALICE"}, 3},
		{"action", Query{Action: ActionDeviceRevoke}, 1},
		{"outcome", Query{Outcome: OutcomeRefused}, 1},
		{"since", Query{Since: base.Add(time.Minute)}, 3},
		{"since is inclusive", Query{Since: base.Add(2 * time.Minute)}, 2},
		{"filters combine", Query{Actor: "alice", Action: ActionReleaseApprove}, 2},
		{"nothing matches", Query{Actor: "nobody"}, 0},
	} {
		result, err := log.Read(tc.query)
		if err != nil {
			t.Fatalf("%s: Read: %v", tc.name, err)
		}
		if len(result.Events) != tc.want {
			t.Errorf("%s: read %d records, want %d: %+v", tc.name, len(result.Events), tc.want, result.Events)
		}
	}
}

// A trail larger than one read block must be walked across the boundary without
// dropping or duplicating a line, which is what the carry between blocks is for.
func TestReadAcrossBlocksKeepsEveryRecord(t *testing.T) {
	log := openTrail(t)
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	const records = 400
	padding := strings.Repeat("x", 200)
	for i := 0; i < records; i++ {
		appendRecord(t, log, Event{
			Time:    base.Add(time.Duration(i) * time.Second),
			Actor:   "alice",
			Action:  ActionJobAssign,
			Target:  fmt.Sprintf("job-%04d", i),
			Outcome: OutcomeAllowed,
			Detail:  padding,
		})
	}

	result, err := log.Read(Query{Limit: MaxLimit})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(result.Events) != records {
		t.Fatalf("read %d records, want all %d", len(result.Events), records)
	}
	seen := make(map[string]struct{}, records)
	for i, ev := range result.Events {
		want := fmt.Sprintf("job-%04d", records-1-i)
		if ev.Target != want {
			t.Fatalf("record %d names %q, want %q: newest first and complete", i, ev.Target, want)
		}
		if _, dup := seen[ev.Target]; dup {
			t.Errorf("record %q was returned twice", ev.Target)
		}
		seen[ev.Target] = struct{}{}
	}
}

// A torn line, which a crash can leave behind, is reported rather than silently
// dropped, and it does not stop the records on either side of it.
func TestReadReportsADamagedLine(t *testing.T) {
	log := openTrail(t)
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	appendRecord(t, log, Event{Time: base, Actor: "alice", Action: ActionReleaseApprove, Outcome: OutcomeAllowed})
	if _, err := log.file.WriteString("{\"time\":\"2026-12-11T09:01:00Z\",\"act\n"); err != nil {
		t.Fatalf("writing the damaged line: %v", err)
	}
	appendRecord(t, log, Event{Time: base.Add(2 * time.Minute), Actor: "alice", Action: ActionDeviceRevoke, Outcome: OutcomeAllowed})

	result, err := log.Read(Query{})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(result.Events) != 2 {
		t.Errorf("read %d records, want the two intact ones: %+v", len(result.Events), result.Events)
	}
	if result.Damaged != 1 {
		t.Errorf("damaged = %d, want the one torn line reported", result.Damaged)
	}
}

// A scan that stops at its size bound says so, so an operator does not read a
// partial answer as the whole trail.
func TestReadReportsATruncatedScan(t *testing.T) {
	log := openTrail(t)
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		appendRecord(t, log, Event{
			Time: base.Add(time.Duration(i) * time.Second), Actor: "alice",
			Action: ActionJobAssign, Target: fmt.Sprintf("job-%03d", i), Outcome: OutcomeAllowed,
			Detail: strings.Repeat("x", 200),
		})
	}

	original := maxScanBytes
	maxScanBytes = readBlock / 4
	defer func() { maxScanBytes = original }()

	result, err := log.Read(Query{Limit: MaxLimit})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !result.Truncated {
		t.Error("a scan that stopped at its size bound did not report it")
	}
	if len(result.Events) == 0 || len(result.Events) == 200 {
		t.Errorf("read %d records, want some of them and not all: the scan is bounded", len(result.Events))
	}
}

func TestSpanReportsTheOldestRecord(t *testing.T) {
	log := openTrail(t)
	if _, ok := log.Span(); ok {
		t.Error("an empty trail reported an oldest record")
	}
	base := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	appendRecord(t, log, Event{Time: base, Actor: "alice", Action: ActionReleaseApprove, Outcome: OutcomeAllowed})
	appendRecord(t, log, Event{Time: base.Add(time.Hour), Actor: "alice", Action: ActionDeviceRevoke, Outcome: OutcomeAllowed})

	oldest, ok := log.Span()
	if !ok {
		t.Fatal("Span reported no oldest record")
	}
	if !oldest.Equal(base) {
		t.Errorf("oldest = %s, want the first record at %s", oldest, base)
	}
}
