package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// Collector produces the per-sync payload: one inventory snapshot and one patch
// state item. It exists as an interface so tests can drive the sync path without
// a real operating system behind it (AGENT_SPEC.md §6.1, §6.4).
type Collector interface {
	Collect(ctx context.Context) (inventory *v1.InventoryItem, patch *v1.PatchState)
}

// collectionTimeout bounds a single collection. Querying the Windows Update
// Agent is slow on a cold machine and must not block a sync forever.
const collectionTimeout = 10 * time.Minute

// maxInstalledIDs is the reported bound for installed identifiers. Reaching it
// sets installed_truncated; no side may read a truncated set as proof that an
// update is absent (AGENT_SPEC.md §6.4 requirement 5).
const maxInstalledIDs = 2000

// maxSoftwareItems bounds the inventory payload.
const maxSoftwareItems = 5000

// windowsCollector reads inventory and patch state from a Windows endpoint
// through PowerShell and the Windows Update Agent.
//
// The commands it runs are read-only: it never installs, removes or hides an
// update (AGENT_SPEC.md §6.4 requirement 8).
type windowsCollector struct {
	// run executes a PowerShell script and returns its stdout. It is a field so
	// the scripts' parsing can be tested with recorded output.
	run func(ctx context.Context, script string) ([]byte, error)
}

func newDefaultCollector(scope PatchScope) Collector {
	if scope == "" {
		scope = PatchScopeSecurity
	}
	switch runtime.GOOS {
	case "windows":
		return &windowsCollector{run: runPowerShell}
	case "linux":
		return &linuxCollector{
			scope:      scope,
			run:        runCommand,
			readFile:   os.ReadFile,
			lookPath:   exec.LookPath,
			fileExists: fileExists,
		}
	default:
		// No collector module for this platform yet. Reporting nothing is
		// honest: the server sees an empty batch rather than a fabricated
		// clean result.
		return noopCollector{}
	}
}

// noopCollector reports nothing, for platforms without a collector module yet.
type noopCollector struct{}

func (noopCollector) Collect(context.Context) (*v1.InventoryItem, *v1.PatchState) {
	return nil, nil
}

// Collect gathers both items. A collection failure is never fatal: it is
// reported inside the item so the server can distinguish "nothing missing" from
// "could not tell" (AGENT_SPEC.md §6.4 requirement 4).
func (c *windowsCollector) Collect(ctx context.Context) (*v1.InventoryItem, *v1.PatchState) {
	ctx, cancel := context.WithTimeout(ctx, collectionTimeout)
	defer cancel()

	inventory := c.inventory(ctx)
	patch := c.patch(ctx, inventory)
	return inventory, patch
}

// windowsInventory is the JSON document the inventory script emits.
type windowsInventory struct {
	Name     string `json:"name"`
	Release  string `json:"release"`
	Build    string `json:"build"`
	Revision string `json:"revision"`
	Software []struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Publisher string `json:"publisher"`
	} `json:"software"`
}

func (c *windowsCollector) inventory(ctx context.Context) *v1.InventoryItem {
	out, err := c.run(ctx, inventoryScript)
	if err != nil {
		return nil
	}
	var doc windowsInventory
	if err := json.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return nil
	}

	osInfo := &v1.OSInfo{
		Name:     doc.Name,
		Release:  doc.Release,
		Build:    doc.Build,
		Revision: doc.Revision,
	}
	software := make([]v1.SoftwareItem, 0, len(doc.Software))
	for _, s := range doc.Software {
		if s.Name == "" {
			continue
		}
		software = append(software, v1.SoftwareItem{
			Name:      s.Name,
			Version:   s.Version,
			Publisher: s.Publisher,
		})
		if len(software) == maxSoftwareItems {
			break
		}
	}

	collected := time.Now().UTC()
	return &v1.InventoryItem{
		ItemID:      mustUUID(),
		CollectedAt: collected,
		ContentHash: contentHash(osInfo, software),
		OS:          osInfo,
		Software:    software,
	}
}

// installedUpdate is one installed update as the script reports it: the
// identifier and, where the update stack knows it, when it was installed. The
// date exists only to decide which entries survive the bound; it is not sent.
type installedUpdate struct {
	ID          string     `json:"id"`
	InstalledOn *time.Time `json:"installed_on"`
}

// windowsPatch is the JSON document the patch script emits.
type windowsPatch struct {
	Missing       []string          `json:"missing"`
	Installed     []installedUpdate `json:"installed"`
	PendingReboot bool              `json:"pending_reboot"`
	Complete      bool              `json:"complete"`
	Reasons       []string          `json:"reasons"`
}

func (c *windowsCollector) patch(ctx context.Context, inventory *v1.InventoryItem) *v1.PatchState {
	state := &v1.PatchState{
		ItemID:      mustUUID(),
		Kind:        v1.PatchKindKB,
		CollectedAt: time.Now().UTC(),
	}

	out, err := c.run(ctx, patchScript)
	if err != nil {
		state.Complete = false
		state.IncompleteReasons = []string{"update_stack_unavailable"}
	} else {
		var doc windowsPatch
		if jsonErr := json.Unmarshal(bytes.TrimSpace(out), &doc); jsonErr != nil {
			state.Complete = false
			state.IncompleteReasons = []string{"update_stack_unreadable"}
		} else {
			state.Missing = dedupeSorted(doc.Missing)
			state.Installed, state.InstalledTruncated = boundInstalled(doc.Installed)
			state.PendingReboot = doc.PendingReboot
			state.Complete = doc.Complete && len(doc.Reasons) == 0
			state.IncompleteReasons = dedupeSorted(doc.Reasons)
		}
	}

	if inventory != nil && inventory.OS != nil {
		state.OS = inventory.OS
		if name := strings.TrimSpace(inventory.OS.Name); name != "" {
			product := name
			if release := strings.TrimSpace(inventory.OS.Release); release != "" {
				product += " " + release
			}
			state.Products = []string{product}
		}
	}
	return state
}

// boundInstalled deduplicates installed updates and, when the set exceeds the
// bound, keeps the most recently installed entries. Recency comes from the
// update stack's install date; an update without one sorts last, because a dated
// update is the more recent observation. Identifier order is meaningless here:
// KB numbers are not chronological (AGENT_SPEC.md §6.4 requirement 5).
func boundInstalled(in []installedUpdate) (ids []string, truncated bool) {
	latest := make(map[string]time.Time, len(in))
	for _, u := range in {
		id := strings.TrimSpace(u.ID)
		if id == "" {
			continue
		}
		at := time.Time{}
		if u.InstalledOn != nil {
			at = u.InstalledOn.UTC()
		}
		if previous, dup := latest[id]; dup && !at.After(previous) {
			continue
		}
		latest[id] = at
	}

	type dated struct {
		id string
		at time.Time
	}
	all := make([]dated, 0, len(latest))
	for id, at := range latest {
		all = append(all, dated{id: id, at: at})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].at.Equal(all[j].at) {
			return all[i].id < all[j].id
		}
		return all[i].at.After(all[j].at)
	})
	if len(all) > maxInstalledIDs {
		all = all[:maxInstalledIDs]
		truncated = true
	}

	ids = make([]string, len(all))
	for i, d := range all {
		ids[i] = d.id
	}
	sort.Strings(ids)
	return ids, truncated
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// contentHash makes an unchanged collection identical across syncs, so the
// server can deduplicate snapshots by content (ARCHITECTURE.md §6).
func contentHash(osInfo *v1.OSInfo, software []v1.SoftwareItem) string {
	doc := struct {
		OS       *v1.OSInfo        `json:"os"`
		Software []v1.SoftwareItem `json:"software"`
	}{OS: osInfo, Software: software}
	raw, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mustUUID() string {
	id, err := randomUUID()
	if err != nil {
		// The OS CSPRNG failing is not recoverable; a zero id would be worse
		// than a panic because it would silently collide across items.
		panic(fmt.Sprintf("cscanner-agent: generating item id: %v", err))
	}
	return id
}

// runPowerShell executes a read-only script with a clean profile and returns its
// standard output. UTF-8 is forced so non-ASCII product names survive.
func runPowerShell(ctx context.Context, script string) ([]byte, error) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		return nil, fmt.Errorf("powershell.exe not found: %w", err)
	}
	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoLogo", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-Command", script,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("running collection script: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.Len() == 0 {
		return nil, errors.New("collection script produced no output")
	}
	return stdout.Bytes(), nil
}

// The scripts below read state only. Get-HotFix is the servicing stack's
// installed-update list on Windows; the Windows Update Agent search supplies the
// applicable-and-not-installed verdict, which the agent must not filter.
const inventoryScript = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$paths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$sw = @()
foreach ($p in $paths) {
  $sw += Get-ItemProperty $p | Where-Object { $_.DisplayName } | ForEach-Object {
    [pscustomobject]@{
      name      = [string]$_.DisplayName
      version   = [string]$_.DisplayVersion
      publisher = [string]$_.Publisher
    }
  }
}
[pscustomobject]@{
  name     = [string]$cv.ProductName
  release  = [string]$cv.DisplayVersion
  build    = [string]$cv.CurrentBuild
  revision = [string]$cv.UBR
  software = @($sw | Sort-Object name, version -Unique)
} | ConvertTo-Json -Depth 4 -Compress
`

const patchScript = `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$r = [ordered]@{ missing = @(); installed = @(); pending_reboot = $false; complete = $true; reasons = @() }
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $missing = @()
  foreach ($u in $found.Updates) { $missing += [string]$u.Title }
  $r.missing = @($missing)
} catch {
  $r.complete = $false
  $r.reasons += 'wua_search_failed'
}
try {
  $installed = @()
  foreach ($h in Get-HotFix) {
    if (-not $h.HotFixID) { continue }
    $when = $null
    try { if ($h.InstalledOn) { $when = $h.InstalledOn.ToUniversalTime().ToString('o') } } catch { }
    $installed += [pscustomobject]@{ id = [string]$h.HotFixID; installed_on = $when }
  }
  $r.installed = @($installed)
} catch {
  $r.complete = $false
  $r.reasons += 'hotfix_query_failed'
}
try {
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r.pending_reboot = $true }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r.pending_reboot = $true }
  $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations).PendingFileRenameOperations
  if ($pfro) { $r.pending_reboot = $true }
} catch {
  # Reboot state is a hint, not part of the missing/installed verdict.
}
$r | ConvertTo-Json -Depth 3 -Compress
`
