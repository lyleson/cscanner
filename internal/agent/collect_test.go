package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// fakeCollector returns fixed items so the sync path can be tested without an
// operating system behind it.
type fakeCollector struct {
	inventory *v1.InventoryItem
	patch     *v1.PatchState
	calls     int
}

func (f *fakeCollector) Collect(context.Context) (*v1.InventoryItem, *v1.PatchState) {
	f.calls++
	return f.inventory, f.patch
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestIdentityPersistsAcrossRestarts(t *testing.T) {
	dir := t.TempDir()

	first, err := New(Config{ServerURL: "https://example.test", StateDir: dir, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	second, err := New(Config{ServerURL: "https://example.test", StateDir: dir, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if first.uuid != second.uuid {
		t.Errorf("identity changed across restarts: %q then %q", first.uuid, second.uuid)
	}
	if matched, _ := filepath.Match("????????-????-4???-[89ab]???-????????????", first.uuid); !matched {
		t.Errorf("uuid = %q, want a lowercase version 4 UUID", first.uuid)
	}
	if got := filepath.Base(filepath.Join(dir, idFileName)); got != idFileName {
		t.Errorf("identity file = %q, want %q", got, idFileName)
	}

	third, err := New(Config{ServerURL: "https://example.test", Logger: quietLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if third.uuid == first.uuid {
		t.Error("an agent without a state directory reused a persisted identity")
	}
}

func TestBuildSyncRequestIncludesCollection(t *testing.T) {
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	collector := &fakeCollector{
		inventory: &v1.InventoryItem{
			ItemID:      "inv-1",
			CollectedAt: at,
			ContentHash: "sha256:abc",
			OS:          &v1.OSInfo{Name: "Windows 11 Pro", Release: "23H2", Build: "22631", Revision: "4460"},
			Software:    []v1.SoftwareItem{{Name: "7-Zip", Version: "23.01"}},
		},
		patch: &v1.PatchState{
			ItemID:      "p-1",
			Kind:        v1.PatchKindKB,
			CollectedAt: at,
			Installed:   []string{"KB5034439"},
			Missing:     []string{"KB5044277"},
			Complete:    true,
		},
	}

	a, err := New(Config{
		ServerURL: "https://example.test",
		Collect:   true,
		Collector: collector,
		Logger:    quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := a.collectAndQueue(context.Background()); err != nil {
		t.Fatalf("collectAndQueue: %v", err)
	}
	req := a.buildSyncRequest()
	if collector.calls != 1 {
		t.Errorf("collector calls = %d, want 1", collector.calls)
	}
	if len(req.Inventory) != 1 || len(req.Patch) != 1 {
		t.Fatalf("inventory = %d, patch = %d, want 1 each", len(req.Inventory), len(req.Patch))
	}
	// Whatever the agent sends must satisfy the same contract the server
	// enforces, or every collection would be rejected.
	if err := req.Validate(); err != nil {
		t.Errorf("collected request failed validation: %v", err)
	}

	off, err := New(Config{ServerURL: "https://example.test", Logger: quietLogger(), Collector: collector})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := off.collectAndQueue(context.Background()); err != nil {
		t.Fatalf("collectAndQueue: %v", err)
	}
	if req := off.buildSyncRequest(); req.TotalItems() != 0 {
		t.Errorf("collection ran while disabled: %d items", req.TotalItems())
	}
}

func TestWindowsCollectorParsesOutput(t *testing.T) {
	inventoryJSON := `{
		"name": "Windows 11 Pro",
		"release": "23H2",
		"build": "22631",
		"revision": "4460",
		"software": [
			{"name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov"},
			{"name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov"},
			{"name": "", "version": "1.0", "publisher": "ignored"}
		]
	}`
	patchJSON := `{
		"missing": ["KB5044277", "KB5044277", " "],
		"installed": [
			{"id": "KB5034439", "installed_on": "2026-10-08T00:00:00Z"},
			{"id": "KB5041585", "installed_on": null}
		],
		"pending_reboot": true,
		"complete": true,
		"reasons": []
	}`

	c := &windowsCollector{run: func(_ context.Context, script string) ([]byte, error) {
		switch script {
		case inventoryScript:
			return []byte(inventoryJSON), nil
		case patchScript:
			return []byte(patchJSON), nil
		}
		return nil, errors.New("unexpected script")
	}}

	inventory, patch := c.Collect(context.Background())
	if inventory == nil || patch == nil {
		t.Fatalf("inventory = %v, patch = %v, want both", inventory, patch)
	}
	if inventory.OS.Build != "22631" || inventory.OS.Revision != "4460" || inventory.OS.Release != "23H2" {
		t.Errorf("os = %+v, want the reported build identity", inventory.OS)
	}
	if len(inventory.Software) != 2 {
		t.Errorf("software = %d, want the duplicate and the unnamed entry dropped", len(inventory.Software))
	}
	if !strings.HasPrefix(inventory.ContentHash, "sha256:") {
		t.Errorf("content_hash = %q, want a sha256 prefix", inventory.ContentHash)
	}
	if patch.Kind != v1.PatchKindKB {
		t.Errorf("kind = %q, want %q", patch.Kind, v1.PatchKindKB)
	}
	if len(patch.Missing) != 1 || patch.Missing[0] != "KB5044277" {
		t.Errorf("missing = %v, want the deduplicated ids", patch.Missing)
	}
	if !patch.PendingReboot || !patch.Complete {
		t.Errorf("patch = %+v, want complete with a pending reboot", patch)
	}
	if len(patch.Products) != 1 || !strings.Contains(patch.Products[0], "Windows 11 Pro") {
		t.Errorf("products = %v, want the OS product scope", patch.Products)
	}
	if !patch.CollectedAt.Equal(inventory.CollectedAt) && patch.CollectedAt.Before(inventory.CollectedAt) {
		t.Errorf("patch collected_at %v precedes inventory %v", patch.CollectedAt, inventory.CollectedAt)
	}
}

func TestWindowsCollectorReportsFailureInsteadOfClean(t *testing.T) {
	t.Run("script fails", func(t *testing.T) {
		c := &windowsCollector{run: func(context.Context, string) ([]byte, error) {
			return nil, errors.New("wua unavailable")
		}}
		inventory, patch := c.Collect(context.Background())
		if inventory != nil {
			t.Errorf("inventory = %+v, want nil when collection failed", inventory)
		}
		if patch == nil {
			t.Fatal("patch is nil: a failed assessment must still be reported")
		}
		if patch.Complete || len(patch.IncompleteReasons) == 0 {
			t.Errorf("patch = %+v, want complete=false with a reason", patch)
		}
	})

	t.Run("search reported failure", func(t *testing.T) {
		c := &windowsCollector{run: func(_ context.Context, script string) ([]byte, error) {
			if script == patchScript {
				return []byte(`{"missing":[],"installed":[{"id":"KB1","installed_on":null}],"pending_reboot":false,"complete":false,"reasons":["wua_search_failed"]}`), nil
			}
			return []byte(`{"name":"Windows Server 2022","release":"21H2","build":"20348","revision":"1","software":[]}`), nil
		}}
		_, patch := c.Collect(context.Background())
		if patch == nil || patch.Complete {
			t.Fatalf("patch = %+v, want incomplete", patch)
		}
		if len(patch.IncompleteReasons) != 1 || patch.IncompleteReasons[0] != "wua_search_failed" {
			t.Errorf("reasons = %v, want the script's reason", patch.IncompleteReasons)
		}
	})
}

// The bound must keep the most recently installed updates. This fixture makes
// identifier order the opposite of recency: KB9999999 is years older than every
// KB000xxxx entry, so keeping the highest ids would report the stale update and
// drop a current one.
func TestWindowsCollectorKeepsMostRecentlyInstalled(t *testing.T) {
	oldest := time.Date(2019, 1, 8, 0, 0, 0, 0, time.UTC)
	newest := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	dated := func(at time.Time) *time.Time { return &at }

	installed := make([]installedUpdate, 0, maxInstalledIDs+2)
	installed = append(installed, installedUpdate{ID: "KB9999999", InstalledOn: dated(oldest)})
	for i := 0; i < maxInstalledIDs; i++ {
		at := newest.Add(-time.Duration(i) * time.Minute)
		installed = append(installed, installedUpdate{ID: fmt.Sprintf("KB%07d", i), InstalledOn: dated(at)})
	}
	// A re-report of an already installed update with a later date must not
	// occupy a second slot in the bounded set.
	installed = append(installed, installedUpdate{ID: "KB0000000", InstalledOn: dated(newest.Add(time.Hour))})

	doc, err := json.Marshal(windowsPatch{Installed: installed, Complete: true})
	if err != nil {
		t.Fatalf("encoding patch doc: %v", err)
	}

	c := &windowsCollector{run: func(_ context.Context, script string) ([]byte, error) {
		if script == patchScript {
			return doc, nil
		}
		return []byte(`{"name":"Windows 11 Pro","build":"22631","revision":"1","software":[]}`), nil
	}}
	_, patch := c.Collect(context.Background())
	if patch == nil {
		t.Fatal("patch is nil")
	}
	if !patch.InstalledTruncated {
		t.Error("installed_truncated = false, want true")
	}
	if len(patch.Installed) != maxInstalledIDs {
		t.Fatalf("installed = %d, want the %d bound", len(patch.Installed), maxInstalledIDs)
	}

	kept := make(map[string]bool, len(patch.Installed))
	for _, id := range patch.Installed {
		kept[id] = true
	}
	if kept["KB9999999"] {
		t.Error("the oldest update was kept: truncation followed identifier order, not install recency")
	}
	for _, want := range []string{"KB0000000", fmt.Sprintf("KB%07d", maxInstalledIDs-1)} {
		if !kept[want] {
			t.Errorf("installed update %q was dropped, want the most recently installed kept", want)
		}
	}
}
