package vulnintel

import (
	"strings"
	"testing"
	"time"
)

func TestSnapshotReadErrorMarksHealthStale(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	snap := Snapshot{
		UpdatedAt: now,
		Feeds: map[string]FeedStatus{
			"nvd": {Name: "nvd", Kind: KindNVD, LastSuccess: now},
		},
		CVEs:      map[string]CVE{"CVE-2024-0001": {ID: "CVE-2024-0001"}},
		ReadError: "connection refused",
	}
	health := snap.HealthOf(now, 24*time.Hour)
	if health.Available {
		t.Fatalf("health with a read error is available: %+v", health)
	}
	if health.Status != HealthStale {
		t.Errorf("health status = %q, want %q", health.Status, HealthStale)
	}
	if !strings.Contains(strings.Join(health.Reasons, "; "), "connection refused") {
		t.Errorf("health reasons = %v, want the read error", health.Reasons)
	}

	empty := Snapshot{ReadError: "connection refused"}
	if h := empty.HealthOf(now, 24*time.Hour); h.Status != "unavailable" {
		t.Errorf("empty snapshot with a read error has status %q, want unavailable", h.Status)
	}

	res := Assess(snap, nil, nil, now, 24*time.Hour)
	if res.Complete {
		t.Error("assessment against a snapshot with a read error is complete")
	}
}
