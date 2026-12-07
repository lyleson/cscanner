package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// PatchScope selects which available upgrades the Linux patch collector reports.
// It is agent configuration, not a wire value: the server only sees the
// resulting `missing` list (AGENT_SPEC.md §6.4).
type PatchScope string

const (
	// PatchScopeSecurity reports the upgrades the package manager classifies as
	// security updates. It is the default.
	PatchScopeSecurity PatchScope = "security"
	// PatchScopeAll reports every available upgrade.
	PatchScopeAll PatchScope = "all"
)

// ParsePatchScope validates an operator-supplied scope. An empty value selects
// the security scope.
func ParsePatchScope(s string) (PatchScope, error) {
	switch normalized := PatchScope(strings.ToLower(strings.TrimSpace(s))); normalized {
	case "", PatchScopeSecurity:
		return PatchScopeSecurity, nil
	case PatchScopeAll:
		return PatchScopeAll, nil
	default:
		return "", fmt.Errorf("unknown patch scope %q (want %q or %q)", s, PatchScopeSecurity, PatchScopeAll)
	}
}

// osRelease is the subset of /etc/os-release the collector needs.
type osRelease struct {
	Name    string
	Release string
	Pretty  string
	IDs     []string
}

// parseOSRelease reads the shell-style KEY=VALUE file. Only the fields used for
// device identity and product scope are kept.
func parseOSRelease(raw []byte) osRelease {
	fields := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	rel := osRelease{
		Name:    fields["NAME"],
		Release: fields["VERSION_ID"],
		Pretty:  fields["PRETTY_NAME"],
	}
	for _, source := range []string{"ID", "ID_LIKE"} {
		rel.IDs = append(rel.IDs, strings.Fields(fields[source])...)
	}
	return rel
}

// packageManager is the update stack the collector drives.
type packageManager string

const (
	managerNone packageManager = ""
	managerAPT  packageManager = "apt"
	managerDNF  packageManager = "dnf"
)

// linuxCollector reads inventory and patch state from a Linux endpoint through
// the distribution's own package database and update stack: dpkg/apt on the
// Debian family and rpm/dnf on the Fedora family. Every command it runs is
// read-only; it never installs, upgrades or removes a package (AGENT_SPEC.md
// §6.4).
type linuxCollector struct {
	// scope narrows `missing` to security upgrades or reports every upgrade.
	scope PatchScope
	// run executes a query and returns its stdout. It is a field so the parsing
	// can be tested against recorded package-manager output.
	run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// readFile reads /etc/os-release and the kernel release.
	readFile func(string) ([]byte, error)
	// lookPath decides the package manager when os-release does not name a
	// known distribution.
	lookPath func(string) (string, error)
	// fileExists reports the reboot-required marker.
	fileExists func(string) bool
}

// Collect gathers both items. A failed query is never fatal: it is reported
// inside the patch item so the server can distinguish "nothing missing" from
// "could not tell" (AGENT_SPEC.md §6.4 requirement 4).
func (c *linuxCollector) Collect(ctx context.Context) (*v1.InventoryItem, *v1.PatchState) {
	ctx, cancel := context.WithTimeout(ctx, collectionTimeout)
	defer cancel()

	var release osRelease
	if raw, err := c.readFile("/etc/os-release"); err == nil {
		release = parseOSRelease(raw)
	}
	manager := c.manager(release)
	software, softwareErr := c.software(ctx, manager)
	inventory := c.inventory(release, software)
	patch := c.patchState(ctx, inventory, manager, software, softwareErr)
	return inventory, patch
}

// manager identifies the update stack from os-release, falling back to the
// installed package manager when os-release is missing or unrecognised.
func (c *linuxCollector) manager(release osRelease) packageManager {
	for _, id := range release.IDs {
		switch strings.ToLower(id) {
		case "debian", "ubuntu":
			return managerAPT
		case "fedora", "rhel", "centos", "rocky", "almalinux", "ol":
			return managerDNF
		}
	}
	if _, err := c.lookPath("apt-get"); err == nil {
		return managerAPT
	}
	if _, err := c.lookPath("dnf"); err == nil {
		return managerDNF
	}
	return managerNone
}

// inventory builds the snapshot from os-release, the kernel release and the
// installed package list. It reports nothing only when neither os-release nor
// the kernel identified the platform.
func (c *linuxCollector) inventory(release osRelease, software []v1.SoftwareItem) *v1.InventoryItem {
	osInfo := &v1.OSInfo{Name: release.Name, Release: release.Release}
	if osInfo.Name == "" {
		osInfo.Name = release.Pretty
	}
	if raw, err := c.readFile("/proc/sys/kernel/osrelease"); err == nil {
		osInfo.Build = strings.TrimSpace(string(raw))
	}
	if osInfo.Name == "" && osInfo.Build == "" {
		return nil
	}
	return &v1.InventoryItem{
		ItemID:      mustUUID(),
		CollectedAt: time.Now().UTC(),
		ContentHash: contentHash(osInfo, software),
		OS:          osInfo,
		Software:    software,
	}
}

// software lists installed packages from the platform's own package database.
func (c *linuxCollector) software(ctx context.Context, manager packageManager) ([]v1.SoftwareItem, error) {
	var out []byte
	var err error
	switch manager {
	case managerAPT:
		out, err = c.run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n")
	case managerDNF:
		out, err = c.run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n")
	default:
		return nil, fmt.Errorf("no supported package manager found: %w", exec.ErrNotFound)
	}
	if err != nil {
		return nil, err
	}

	items := make([]v1.SoftwareItem, 0, 512)
	seen := make(map[string]struct{}, 512)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		name := strings.TrimSpace(parts[0])
		if name == "" {
			continue
		}
		var version, publisher string
		if len(parts) > 1 {
			version = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			publisher = strings.TrimSpace(parts[2])
			if publisher == "(none)" {
				// rpm reports a missing vendor this way.
				publisher = ""
			}
		}
		key := name + "\x00" + version
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		items = append(items, v1.SoftwareItem{Name: name, Version: version, Publisher: publisher})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name == items[j].Name {
			return items[i].Version < items[j].Version
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > maxSoftwareItems {
		items = items[:maxSoftwareItems]
	}
	return items, nil
}

// missing asks the update stack which upgrades it considers applicable. The
// security scope is decided by the package manager's own metadata, never by the
// agent comparing versions.
func (c *linuxCollector) missing(ctx context.Context, manager packageManager) ([]string, error) {
	var out []byte
	var err error
	switch manager {
	case managerAPT:
		// A simulation prints the upgrade plan and changes nothing. Apt marks
		// the repositories offering each candidate, which is its security
		// classification.
		out, err = c.run(ctx, "apt-get", "-s", "upgrade")
		if err != nil {
			return nil, err
		}
		return parseAPTUpgrades(string(out), c.scope == PatchScopeSecurity), nil
	case managerDNF:
		args := []string{"-q", "updateinfo", "list", "--updates"}
		if c.scope == PatchScopeSecurity {
			args = append(args, "--security")
		}
		out, err = c.run(ctx, "dnf", args...)
		if err != nil {
			return nil, err
		}
		return parseDNFUpdates(string(out)), nil
	}
	return nil, errors.New("no supported package manager found")
}

// patchState reports the update stack's verdict for this device.
func (c *linuxCollector) patchState(ctx context.Context, inventory *v1.InventoryItem, manager packageManager, software []v1.SoftwareItem, softwareErr error) *v1.PatchState {
	state := &v1.PatchState{
		ItemID:      mustUUID(),
		Kind:        v1.PatchKindPackage,
		CollectedAt: time.Now().UTC(),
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

	var reasons []string
	if softwareErr != nil {
		// Without the installed set the item cannot be read as a complete
		// assessment, even if the upgrade search succeeded.
		reasons = append(reasons, queryReason(softwareErr))
	} else {
		state.Installed, state.InstalledTruncated = installedPackages(software)
	}

	if manager == managerNone {
		reasons = append(reasons, "package_manager_unavailable")
	} else if missing, err := c.missing(ctx, manager); err != nil {
		reasons = append(reasons, queryReason(err))
	} else {
		state.Missing = missing
	}

	state.PendingReboot = c.pendingReboot(ctx, manager)
	state.IncompleteReasons = dedupeSorted(reasons)
	state.Complete = len(state.IncompleteReasons) == 0
	return state
}

// installedPackages returns the installed package identifiers, bounded by
// maxInstalledIDs and reported truncated when bounded (AGENT_SPEC.md §6.4
// requirement 5). The package database has no install-date order comparable to
// a KB list, so the bound keeps package-name order.
func installedPackages(software []v1.SoftwareItem) (ids []string, truncated bool) {
	names := make([]string, 0, len(software))
	for _, s := range software {
		if name := strings.TrimSpace(s.Name); name != "" {
			names = append(names, name)
		}
	}
	ids = dedupeSorted(names)
	if len(ids) > maxInstalledIDs {
		ids = ids[:maxInstalledIDs]
		truncated = true
	}
	return ids, truncated
}

// pendingReboot reports whether the update stack left a restart outstanding.
// Debian-family systems mark it with /run/reboot-required; dnf-utils'
// needs-restarting exits 1 when a restart is needed. A missing helper means
// unknown, not "no reboot pending", but it does not invalidate the
// missing/installed verdict.
func (c *linuxCollector) pendingReboot(ctx context.Context, manager packageManager) bool {
	if c.fileExists("/run/reboot-required") || c.fileExists("/var/run/reboot-required") {
		return true
	}
	if manager == managerDNF {
		if _, err := c.run(ctx, "needs-restarting", "-r"); err != nil {
			var exit *exec.ExitError
			return errors.As(err, &exit) && exit.ExitCode() == 1
		}
	}
	return false
}

// parseAPTUpgrades reads the simulated upgrade plan. Apt prints one "Inst" line
// per package it would change, with the candidate version and the repositories
// offering it in parentheses, so the security scope follows apt's own origin
// text rather than a version comparison by the agent.
func parseAPTUpgrades(out string, securityOnly bool) []string {
	ids := make([]string, 0, 32)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "Inst" {
			continue
		}
		if securityOnly && !strings.Contains(strings.ToLower(aptOrigins(line)), "security") {
			continue
		}
		ids = append(ids, fields[1])
	}
	return dedupeSorted(ids)
}

// aptOrigins returns the repository part of an apt simulation line, between the
// candidate version in parentheses and the architecture in brackets.
func aptOrigins(line string) string {
	open := strings.IndexByte(line, '(')
	if open < 0 {
		return ""
	}
	rest := line[open+1:]
	if end := strings.IndexAny(rest, "[)"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// parseDNFUpdates reads `dnf updateinfo list` output: one advisory per line,
// formatted "<advisory> <type> <name>-<version>-<release>.<arch>". dnf applies
// the security filter; the collector only extracts the package names.
func parseDNFUpdates(out string) []string {
	ids := make([]string, 0, 32)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if name := nevraName(fields[len(fields)-1]); name != "" {
			ids = append(ids, name)
		}
	}
	return dedupeSorted(ids)
}

// nevraName turns name-[epoch:]version-release.arch into the package name.
// Version and release never contain a dash, so they are stripped from the right;
// the architecture is stripped only when it is a known one.
func nevraName(nevra string) string {
	if i := strings.LastIndexByte(nevra, '.'); i > 0 && knownArch(nevra[i+1:]) {
		nevra = nevra[:i]
	}
	if i := strings.LastIndexByte(nevra, '-'); i > 0 {
		nevra = nevra[:i]
		if j := strings.LastIndexByte(nevra, '-'); j > 0 {
			nevra = nevra[:j]
		}
	}
	return nevra
}

// knownArch reports whether s is a package architecture suffix rather than part
// of a package name.
func knownArch(s string) bool {
	switch s {
	case "x86_64", "x86_64_v2", "x86_64_v3", "aarch64", "armv7hl", "armv6hl",
		"i686", "i586", "i386", "noarch", "ppc64le", "ppc64", "s390x", "riscv64":
		return true
	}
	return false
}

// queryReason maps a package-manager failure to the bounded reason code the
// patch item reports, so the server can tell a blind spot from a clean result
// (AGENT_SPEC.md §6.4 requirement 4). A held lock is named separately because it
// is transient.
func queryReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, exec.ErrNotFound) {
		return "package_manager_unavailable"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "lock"):
		return "package_manager_locked"
	case strings.Contains(msg, "not found"), strings.Contains(msg, "no such file"):
		return "package_manager_unavailable"
	}
	return "update_search_failed"
}

// runCommand executes a read-only package-manager query. stderr is kept in the
// error so a lock or a missing tool can be classified.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("running %s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// fileExists reports whether path exists.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
