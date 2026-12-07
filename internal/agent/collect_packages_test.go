package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"cscanner/internal/protocol/v1"
)

const debianOSRelease = `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
`

// linuxTestCollector builds a collector whose files, commands and reboot marker
// are all supplied by the test: a key in files reads back its value and marks
// the path as existing.
func linuxTestCollector(scope PatchScope, files map[string]string, run func(context.Context, string, ...string) ([]byte, error)) *linuxCollector {
	return &linuxCollector{
		scope: scope,
		run:   run,
		readFile: func(path string) ([]byte, error) {
			if body, ok := files[path]; ok {
				return []byte(body), nil
			}
			return nil, errors.New("no such file")
		},
		lookPath: func(string) (string, error) { return "", errors.New("not found") },
		fileExists: func(path string) bool {
			_, ok := files[path]
			return ok
		},
	}
}

func aptSimulation() string {
	return `
NOTE: This is only a simulation!
Inst libssl3 [3.0.11-1] (3.0.13-1~deb12u1 Debian-Security:12/stable [amd64])
Inst curl [7.88.1-10] (7.88.1-10+deb12u8 Debian:12.9/stable [amd64])
Conf libssl3 (3.0.13-1~deb12u1 Debian-Security:12/stable [amd64])
Inst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.9/stable [all])
`
}

func dpkgOutput() string {
	return "libssl3\t3.0.11-1\tDebian OpenSSL Team\n" +
		"libssl3\t3.0.11-1\tDebian OpenSSL Team\n" +
		"curl\t7.88.1-10\tDomenico Andreoli\n"
}

func TestLinuxCollectorParsesAPTSecurityUpgrades(t *testing.T) {
	files := map[string]string{
		"/etc/os-release":            debianOSRelease,
		"/proc/sys/kernel/osrelease": "6.1.0-28-amd64\n",
		"/run/reboot-required":       "",
	}
	c := linuxTestCollector(PatchScopeSecurity, files,
		func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "dpkg-query":
				return []byte(dpkgOutput()), nil
			case "apt-get":
				if len(args) != 2 || args[0] != "-s" || args[1] != "upgrade" {
					return nil, fmt.Errorf("apt-get called as %v, want a simulated upgrade", args)
				}
				return []byte(aptSimulation()), nil
			}
			return nil, fmt.Errorf("unexpected command %s %v", name, args)
		})

	inventory, patch := c.Collect(context.Background())
	if inventory == nil || patch == nil {
		t.Fatalf("inventory = %v, patch = %v, want both", inventory, patch)
	}
	if inventory.OS.Name != "Debian GNU/Linux" || inventory.OS.Release != "12" {
		t.Errorf("os = %+v, want the os-release identity", inventory.OS)
	}
	if inventory.OS.Build != "6.1.0-28-amd64" {
		t.Errorf("os.build = %q, want the kernel release", inventory.OS.Build)
	}
	if len(inventory.Software) != 2 {
		t.Errorf("software = %d, want the duplicate dpkg entry collapsed", len(inventory.Software))
	}
	if !strings.HasPrefix(inventory.ContentHash, "sha256:") {
		t.Errorf("content_hash = %q, want a sha256 prefix", inventory.ContentHash)
	}

	if patch.Kind != v1.PatchKindPackage {
		t.Errorf("kind = %q, want %q", patch.Kind, v1.PatchKindPackage)
	}
	if got := strings.Join(patch.Missing, ","); got != "libssl3" {
		t.Errorf("missing = %q, want only the security upgrade", got)
	}
	if got := strings.Join(patch.Installed, ","); got != "curl,libssl3" {
		t.Errorf("installed = %q, want the installed package identifiers", got)
	}
	if patch.InstalledTruncated {
		t.Error("installed_truncated = true for two packages")
	}
	if len(patch.Products) != 1 || patch.Products[0] != "Debian GNU/Linux 12" {
		t.Errorf("products = %v, want the distribution scope", patch.Products)
	}
	if !patch.Complete || len(patch.IncompleteReasons) != 0 {
		t.Errorf("patch = %+v, want a complete assessment", patch)
	}
	if !patch.PendingReboot {
		t.Error("pending_reboot = false with /run/reboot-required present")
	}
	if patch.CollectedAt.Before(inventory.CollectedAt) {
		t.Errorf("patch collected_at %v precedes inventory %v", patch.CollectedAt, inventory.CollectedAt)
	}
}

func TestLinuxCollectorAllScopeReportsEveryUpgrade(t *testing.T) {
	files := map[string]string{
		"/etc/os-release":            debianOSRelease,
		"/proc/sys/kernel/osrelease": "6.1.0-28-amd64\n",
	}
	c := linuxTestCollector(PatchScopeAll, files,
		func(_ context.Context, name string, _ ...string) ([]byte, error) {
			switch name {
			case "dpkg-query":
				return []byte(dpkgOutput()), nil
			case "apt-get":
				return []byte(aptSimulation()), nil
			}
			return nil, fmt.Errorf("unexpected command %s", name)
		})

	_, patch := c.Collect(context.Background())
	if got := strings.Join(patch.Missing, ","); got != "curl,libssl3,tzdata" {
		t.Errorf("missing = %q, want every available upgrade in the all scope", got)
	}
}

func TestLinuxCollectorParsesDNFSecurityUpdates(t *testing.T) {
	fedoraOSRelease := "NAME=\"Fedora Linux\"\nVERSION_ID=\"41\"\nID=fedora\nPRETTY_NAME=\"Fedora Linux 41 (Workstation Edition)\"\n"
	files := map[string]string{
		"/etc/os-release":            fedoraOSRelease,
		"/proc/sys/kernel/osrelease": "6.11.3-300.fc41.x86_64\n",
	}
	sawSecurity := false
	c := linuxTestCollector(PatchScopeSecurity, files,
		func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "rpm":
				return []byte("bash\t5.2.26-4.fc41\tFedora Project\n" +
					"bash\t5.2.26-4.fc41\tFedora Project\n" +
					"openssl-libs\t3.0.13-1.fc41\tFedora Project\n"), nil
			case "dnf":
				for _, a := range args {
					if a == "--security" {
						sawSecurity = true
					}
				}
				// dnf applies the filter itself; these are security rows only.
				return []byte("FEDORA-2026-abc123 Important/Sec. openssl-libs-3.0.13-1.fc41.x86_64\n" +
					"FEDORA-2026-def456 security openssl-libs-3.0.13-1.fc41.i686\n"), nil
			case "needs-restarting":
				return []byte("No reboot needed\n"), nil
			}
			return nil, fmt.Errorf("unexpected command %s %v", name, args)
		})

	inventory, patch := c.Collect(context.Background())
	if inventory == nil || inventory.OS.Release != "41" {
		t.Fatalf("inventory = %+v, want the Fedora release", inventory)
	}
	if !sawSecurity {
		t.Error("dnf was not asked for the security scope")
	}
	if got := strings.Join(patch.Missing, ","); got != "openssl-libs" {
		t.Errorf("missing = %q, want the package name from the advisory rows, deduplicated across architectures", got)
	}
	if got := strings.Join(patch.Installed, ","); got != "bash,openssl-libs" {
		t.Errorf("installed = %q, want the rpm package names", got)
	}
	if !patch.Complete {
		t.Errorf("patch = %+v, want complete", patch)
	}
	if !strings.HasPrefix(patch.Products[0], "Fedora Linux 41") {
		t.Errorf("products = %v, want the distribution scope", patch.Products)
	}
}

// A failed query must never look like a clean device (AGENT_SPEC.md §6.4).
func TestLinuxCollectorReportsFailureInsteadOfClean(t *testing.T) {
	t.Run("package manager locked", func(t *testing.T) {
		files := map[string]string{
			"/etc/os-release":            debianOSRelease,
			"/proc/sys/kernel/osrelease": "6.1.0-28-amd64\n",
		}
		c := linuxTestCollector(PatchScopeSecurity, files,
			func(_ context.Context, name string, _ ...string) ([]byte, error) {
				switch name {
				case "dpkg-query":
					return []byte(dpkgOutput()), nil
				case "apt-get":
					return nil, errors.New("running apt-get: exit status 100: E: Could not get lock /var/lib/dpkg/lock-frontend")
				}
				return nil, fmt.Errorf("unexpected command %s", name)
			})

		_, patch := c.Collect(context.Background())
		if patch == nil || patch.Complete {
			t.Fatalf("patch = %+v, want an incomplete assessment", patch)
		}
		if got := strings.Join(patch.IncompleteReasons, ","); got != "package_manager_locked" {
			t.Errorf("incomplete_reasons = %q, want the lock reason", got)
		}
		if len(patch.Missing) != 0 {
			t.Errorf("missing = %v, want none when the search failed", patch.Missing)
		}
		if len(patch.Installed) != 2 {
			t.Errorf("installed = %v, want the package database that was readable", patch.Installed)
		}
	})

	t.Run("package database unreadable", func(t *testing.T) {
		files := map[string]string{
			"/etc/os-release":            debianOSRelease,
			"/proc/sys/kernel/osrelease": "6.1.0-28-amd64\n",
		}
		c := linuxTestCollector(PatchScopeSecurity, files,
			func(_ context.Context, name string, _ ...string) ([]byte, error) {
				switch name {
				case "dpkg-query":
					return nil, errors.New("dpkg-query not found")
				case "apt-get":
					return []byte(aptSimulation()), nil
				}
				return nil, fmt.Errorf("unexpected command %s", name)
			})

		_, patch := c.Collect(context.Background())
		if patch == nil || patch.Complete {
			t.Fatalf("patch = %+v, want an incomplete assessment", patch)
		}
		if got := strings.Join(patch.IncompleteReasons, ","); got != "package_manager_unavailable" {
			t.Errorf("incomplete_reasons = %q, want the unavailable reason", got)
		}
		if got := strings.Join(patch.Missing, ","); got != "libssl3" {
			t.Errorf("missing = %q, want the search result kept even though installed is unknown", got)
		}
	})

	t.Run("search failed", func(t *testing.T) {
		files := map[string]string{
			"/etc/os-release":            debianOSRelease,
			"/proc/sys/kernel/osrelease": "6.1.0-28-amd64\n",
		}
		c := linuxTestCollector(PatchScopeSecurity, files,
			func(_ context.Context, name string, _ ...string) ([]byte, error) {
				switch name {
				case "dpkg-query":
					return []byte(dpkgOutput()), nil
				case "apt-get":
					return nil, errors.New("running apt-get: exit status 100: E: The package lists could not be read")
				}
				return nil, fmt.Errorf("unexpected command %s", name)
			})

		_, patch := c.Collect(context.Background())
		if got := strings.Join(patch.IncompleteReasons, ","); got != "update_search_failed" {
			t.Errorf("incomplete_reasons = %q, want the search reason", got)
		}
	})
}

// An unsupported distribution still reports identity, and its patch item says
// why no verdict exists instead of claiming a clean device.
func TestLinuxCollectorWithoutSupportedPackageManager(t *testing.T) {
	files := map[string]string{
		"/etc/os-release":            "NAME=\"openSUSE Leap\"\nVERSION_ID=\"15.6\"\nID=opensuse-leap\n",
		"/proc/sys/kernel/osrelease": "6.4.0-150600.23.33-default\n",
	}
	c := linuxTestCollector(PatchScopeSecurity, files,
		func(_ context.Context, name string, _ ...string) ([]byte, error) {
			return nil, fmt.Errorf("command %s should not run without a package manager", name)
		})

	inventory, patch := c.Collect(context.Background())
	if inventory == nil || inventory.OS.Name != "openSUSE Leap" {
		t.Fatalf("inventory = %+v, want the distribution identity", inventory)
	}
	if len(inventory.Software) != 0 {
		t.Errorf("software = %v, want none without a package manager", inventory.Software)
	}
	if patch == nil || patch.Complete {
		t.Fatalf("patch = %+v, want an incomplete assessment", patch)
	}
	if got := strings.Join(patch.IncompleteReasons, ","); got != "package_manager_unavailable" {
		t.Errorf("incomplete_reasons = %q, want the unavailable reason", got)
	}
	if patch.Kind != v1.PatchKindPackage {
		t.Errorf("kind = %q, want %q", patch.Kind, v1.PatchKindPackage)
	}
}

func TestLinuxInstalledPackagesAreBoundedAndReportedTruncated(t *testing.T) {
	software := make([]v1.SoftwareItem, 0, maxInstalledIDs+1)
	for i := 0; i <= maxInstalledIDs; i++ {
		software = append(software, v1.SoftwareItem{Name: fmt.Sprintf("pkg%05d", i)})
	}

	ids, truncated := installedPackages(software)
	if len(ids) != maxInstalledIDs {
		t.Errorf("installed = %d, want the %d bound", len(ids), maxInstalledIDs)
	}
	if !truncated {
		t.Error("installed_truncated = false, want true when the bound is reached")
	}
}

func TestParsePatchScope(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want PatchScope
		ok   bool
	}{
		{"", PatchScopeSecurity, true},
		{"security", PatchScopeSecurity, true},
		{" SECURITY ", PatchScopeSecurity, true},
		{"all", PatchScopeAll, true},
		{"everything", "", false},
	} {
		got, err := ParsePatchScope(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("ParsePatchScope(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("ParsePatchScope(%q) accepted an unknown scope", tc.in)
		}
	}
}
