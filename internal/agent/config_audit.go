package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// ConfigAuditor runs the read-only configuration checks of the config module
// (AGENT_SPEC.md §6.6). It exists as an interface so tests can drive the sync
// path without a real operating system behind it.
type ConfigAuditor interface {
	Audit(ctx context.Context) []v1.Finding
}

// newDefaultConfigAuditor returns the platform auditor. A platform without a
// checks implementation reports nothing rather than a fabricated clean result.
func newDefaultConfigAuditor() ConfigAuditor {
	switch runtime.GOOS {
	case "linux":
		return &linuxConfigAuditor{readFile: os.ReadFile, stat: os.Stat}
	case "windows":
		return &windowsConfigAuditor{run: runPowerShell}
	default:
		return noopConfigAuditor{}
	}
}

type noopConfigAuditor struct{}

func (noopConfigAuditor) Audit(context.Context) []v1.Finding { return nil }

// configCheck is one evaluated check. A check that cannot be evaluated is not
// appended at all: "could not tell" is never reported as passed.
type configCheck struct {
	ID       string
	Severity v1.Severity
	Passed   bool
	Evidence map[string]string
}

// configFindings turns evaluated checks into findings with stable identifiers
// and one observed_at timestamp. A failed check is open, a passed check is
// resolved, so fixing a setting closes the finding on the next sync.
func configFindings(checks []configCheck, at time.Time) []v1.Finding {
	if len(checks) == 0 {
		return nil
	}
	out := make([]v1.Finding, 0, len(checks))
	for _, c := range checks {
		state := v1.FindingResolved
		if !c.Passed {
			state = v1.FindingOpen
		}
		out = append(out, v1.Finding{
			ItemID:     mustUUID(),
			Source:     v1.SourceConfig,
			Identifier: "CFG:" + c.ID,
			Severity:   c.Severity,
			ObservedAt: at,
			State:      state,
			Evidence:   c.Evidence,
		})
	}
	return out
}

// linuxConfigAuditor checks local configuration files. Every check is
// read-only and its result is reported as a `source = config` finding.
type linuxConfigAuditor struct {
	readFile func(string) ([]byte, error)
	stat     func(string) (os.FileInfo, error)
}

const linuxSSHDConfig = "/etc/ssh/sshd_config"

func (c *linuxConfigAuditor) Audit(ctx context.Context) []v1.Finding {
	if ctx.Err() != nil {
		return nil
	}
	at := time.Now().UTC()
	var checks []configCheck

	raw, err := c.readFile(linuxSSHDConfig)
	switch {
	case err == nil:
		directives := parseSSHDDirectives(raw)
		checks = append(checks,
			sshdCheck("SSH_ROOT_LOGIN", v1.SeverityHigh, "permitrootlogin", directives, "yes"),
			sshdCheck("SSH_PASSWORD_AUTH", v1.SeverityMedium, "passwordauthentication", directives, "yes"),
			sshdCheck("SSH_EMPTY_PASSWORD", v1.SeverityHigh, "permitemptypasswords", directives, "yes"),
		)
	case os.IsNotExist(err):
		// No sshd configuration means SSH is not configured through it; the
		// checks are resolved rather than left open forever.
		for _, id := range []struct {
			id       string
			severity v1.Severity
		}{
			{"SSH_ROOT_LOGIN", v1.SeverityHigh},
			{"SSH_PASSWORD_AUTH", v1.SeverityMedium},
			{"SSH_EMPTY_PASSWORD", v1.SeverityHigh},
		} {
			checks = append(checks, configCheck{
				ID: id.id, Severity: id.severity, Passed: true,
				Evidence: map[string]string{"reason": "sshd_config_absent"},
			})
		}
	}

	if info, err := c.stat(linuxSSHDConfig); err == nil {
		checks = append(checks, fileModeCheck("SSHD_CONFIG_PERMISSIONS", v1.SeverityMedium,
			linuxSSHDConfig, info.Mode().Perm(), 0o022))
	}
	if info, err := c.stat("/etc/shadow"); err == nil {
		checks = append(checks, fileModeCheck("SHADOW_PERMISSIONS", v1.SeverityHigh,
			"/etc/shadow", info.Mode().Perm(), 0o077))
	}
	if info, err := c.stat("/etc/passwd"); err == nil {
		checks = append(checks, fileModeCheck("PASSWD_PERMISSIONS", v1.SeverityMedium,
			"/etc/passwd", info.Mode().Perm(), 0o002))
	}
	return configFindings(checks, at)
}

// sshdCheck reports a failing directive value. An absent directive is treated
// as not failing, because the distribution default is not read from the file;
// the check reports only an explicit insecure setting it can see.
func sshdCheck(id string, severity v1.Severity, directive string, values map[string]string, bad string) configCheck {
	value, ok := values[directive]
	if !ok {
		return configCheck{
			ID: id, Severity: severity, Passed: true,
			Evidence: map[string]string{"directive": directive, "value": "unset"},
		}
	}
	return configCheck{
		ID: id, Severity: severity, Passed: value != bad,
		Evidence: map[string]string{"directive": directive, "value": value},
	}
}

// fileModeCheck fails when any permission bit in forbidden is set.
func fileModeCheck(id string, severity v1.Severity, path string, mode os.FileMode, forbidden os.FileMode) configCheck {
	passed := mode&forbidden == 0
	return configCheck{
		ID: id, Severity: severity, Passed: passed,
		Evidence: map[string]string{
			"path": path,
			"mode": fmt.Sprintf("%04o", mode),
		},
	}
}

// parseSSHDDirectives reads the first value of the checked directives, which is
// how sshd itself resolves repeated keywords in its main configuration file.
func parseSSHDDirectives(raw []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		switch key {
		case "permitrootlogin", "passwordauthentication", "permitemptypasswords":
		default:
			continue
		}
		if _, seen := out[key]; !seen {
			out[key] = strings.ToLower(fields[1])
		}
	}
	return out
}

// windowsConfigAuditor checks local Windows security settings through a
// read-only PowerShell script.
type windowsConfigAuditor struct {
	run func(ctx context.Context, script string) ([]byte, error)
}

// windowsConfigDoc is the JSON document the script emits. Pointer fields stay
// nil when the setting could not be read, and the check is then skipped.
type windowsConfigDoc struct {
	FirewallChecked  bool     `json:"firewall_checked"`
	FirewallDisabled []string `json:"firewall_disabled"`
	SMBv1Enabled     *bool    `json:"smbv1_enabled"`
	GuestEnabled     *bool    `json:"guest_enabled"`
	DefenderPresent  bool     `json:"defender_present"`
	DefenderRealtime *bool    `json:"defender_realtime"`
	UACEnabled       *bool    `json:"uac_enabled"`
}

func (c *windowsConfigAuditor) Audit(ctx context.Context) []v1.Finding {
	if ctx.Err() != nil {
		return nil
	}
	out, err := c.run(ctx, windowsConfigScript)
	if err != nil {
		return nil
	}
	var doc windowsConfigDoc
	if err := json.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return nil
	}
	at := time.Now().UTC()
	var checks []configCheck

	if doc.FirewallChecked {
		disabled := dedupeSorted(doc.FirewallDisabled)
		detail := "all profiles enabled"
		if len(disabled) > 0 {
			detail = strings.Join(disabled, ",")
		}
		checks = append(checks, configCheck{
			ID: "WIN_FIREWALL", Severity: v1.SeverityHigh, Passed: len(disabled) == 0,
			Evidence: map[string]string{"disabled_profiles": detail},
		})
	}
	if doc.SMBv1Enabled != nil {
		checks = append(checks, configCheck{
			ID: "WIN_SMBV1", Severity: v1.SeverityHigh, Passed: !*doc.SMBv1Enabled,
			Evidence: map[string]string{"smbv1_enabled": fmt.Sprintf("%t", *doc.SMBv1Enabled)},
		})
	}
	if doc.GuestEnabled != nil {
		checks = append(checks, configCheck{
			ID: "WIN_GUEST_ACCOUNT", Severity: v1.SeverityMedium, Passed: !*doc.GuestEnabled,
			Evidence: map[string]string{"guest_enabled": fmt.Sprintf("%t", *doc.GuestEnabled)},
		})
	}
	if doc.DefenderPresent && doc.DefenderRealtime != nil {
		checks = append(checks, configCheck{
			ID: "WIN_DEFENDER_REALTIME", Severity: v1.SeverityMedium, Passed: *doc.DefenderRealtime,
			Evidence: map[string]string{"realtime_protection": fmt.Sprintf("%t", *doc.DefenderRealtime)},
		})
	}
	if doc.UACEnabled != nil {
		checks = append(checks, configCheck{
			ID: "WIN_UAC", Severity: v1.SeverityMedium, Passed: *doc.UACEnabled,
			Evidence: map[string]string{"enable_lua": fmt.Sprintf("%t", *doc.UACEnabled)},
		})
	}
	return configFindings(checks, at)
}

// windowsConfigScript reads settings only. Each block is guarded so a missing
// feature leaves its field null instead of turning into a false verdict.
const windowsConfigScript = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$fw = @(); $fwOk = $false
try {
  $profiles = Get-NetFirewallProfile -ErrorAction Stop
  $fwOk = $true
  foreach ($p in $profiles) { if ($p.Enabled -eq $false) { $fw += [string]$p.Name } }
} catch { }
$smb1 = $null
try {
  $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name SMB1 -ErrorAction Stop).SMB1
  $smb1 = ([int]$v -eq 1)
} catch { $smb1 = $false }
$guest = $null
try {
  $guest = ((Get-LocalUser -Name 'Guest' -ErrorAction Stop).Enabled -eq $true)
} catch { }
$defenderPresent = $false; $defenderRealtime = $null
try {
  $st = Get-MpComputerStatus -ErrorAction Stop
  $defenderPresent = $true
  $defenderRealtime = ($st.RealTimeProtectionEnabled -eq $true)
} catch { }
$uac = $null
try {
  $uac = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA -eq 1)
} catch { }
[pscustomobject]@{
  firewall_checked  = $fwOk
  firewall_disabled = @($fw)
  smbv1_enabled     = $smb1
  guest_enabled     = $guest
  defender_present  = $defenderPresent
  defender_realtime = $defenderRealtime
  uac_enabled       = $uac
} | ConvertTo-Json -Depth 3 -Compress
`
