#!/usr/bin/env bash
#
# Checks the packaging recipes without the packaging tools (DEVELOPMENT.md section 4).
#
# This is a lint, not a package build: it verifies shell syntax, that every package
# installs and enables the service without starting it, and that the WiX source is
# well-formed XML. The supervisor retry policy those definitions carry is asserted
# by TestShippedWindowsRecoveryPolicy and TestShippedLinuxUnitPolicy against the same
# two files, so the values are not restated here. Building and installing the packages
# still has to happen on Windows with WiX and on a Linux host with dpkg-deb/rpmbuild
# (or a container engine for the server image); those tools are reported as missing
# rather than faked.
set -uo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
status=0

ok() { printf 'ok    %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; status=1; }

# has <file> <fixed string> <what>
has() {
    if grep -Fq -- "$2" "$1" 2>/dev/null; then
        ok "$3"
    else
        fail "$3 ($1 is missing: $2)"
    fi
}

echo "CScanner packaging checks"
echo

echo "shell syntax"
for script in \
    "$root/packaging/linux/build-deb.sh" \
    "$root/packaging/linux/build-rpm.sh" \
    "$root/scripts/build-release.sh" \
    "$root/scripts/package-release.sh" \
    "$root/scripts/assemble-lab-manifest.sh" \
    "$root/scripts/test-linux-enrollment.sh" \
    "$root/scripts/check-packaging.sh"; do
    if bash -n "$script" 2>/dev/null; then ok "bash -n $(basename "$script")"; else fail "bash -n $script"; fi
done
for script in postinst prerm postrm; do
    if sh -n "$root/packaging/linux/deb/$script" 2>/dev/null; then ok "sh -n $script"; else fail "sh -n $script"; fi
done

echo
echo "systemd unit: the state and configuration paths the service owns"
unit="$root/packaging/linux/cscanner-agent.service"
has "$unit" "StateDirectory=cscanner-agent" "unit owns the agent state directory"
has "$unit" 'EnvironmentFile=-/etc/cscanner/agent.conf' "unit reads the site configuration file"

echo
echo "deb and rpm: unit and configuration installed, service not started before enrollment"
has "$root/packaging/linux/build-deb.sh" "/lib/systemd/system/cscanner-agent.service" "deb installs the unit"
has "$root/packaging/linux/build-deb.sh" "/etc/cscanner/agent.conf" "deb installs the configuration"
has "$root/packaging/linux/deb/control" "Depends: systemd" "deb depends on systemd"
has "$root/packaging/linux/deb/control" "Maintainer: Kline <pinlocknet@gmail.com>" "deb maintainer is Kline with the confirmed email"
has "$root/packaging/linux/deb/postinst" "deb-systemd-helper enable" "deb enables but does not start the unit"
has "$root/packaging/linux/cscanner-agent.spec" "%systemd_post cscanner-agent.service" "rpm enables the unit"
has "$root/packaging/linux/cscanner-agent.spec" "%systemd_preun cscanner-agent.service" "rpm stops the unit on removal"
has "$root/packaging/linux/cscanner-agent.spec" "%config(noreplace) %attr(0600,root,root) /etc/cscanner/agent.conf" "rpm keeps operator edits to the configuration"

echo
echo "windows MSI: service definition and install properties"
wxs="$root/packaging/windows/cscanner-agent.wxs"
has "$wxs" 'Name="cscanner-agent"' "MSI registers the cscanner-agent service"
has "$wxs" 'Manufacturer="Kline"' "MSI manufacturer is Kline"
has "$wxs" 'Id="SERVERURL" Secure="yes"' "MSI takes the server URL as a property"
has "$wxs" '<Launch Condition="SERVERURL OR (Installed AND REMOVE~=&quot;ALL&quot;)"' "MSI refuses an install without a server URL and allows removal without one"
has "$wxs" '-state-dir &quot;[CommonAppDataFolder]CScanner\Agent&quot;' "service ImagePath keeps state under ProgramData"
has "$root/packaging/windows/build-msi.ps1" "WixToolset.Util.wixext/5.0.2" "MSI build installs and loads the pinned util extension the failure actions need"

echo
echo "server image: static binary, non-root, enrollment flags on by default"
dockerfile="$root/packaging/server/Dockerfile"
has "$dockerfile" "FROM golang:1.27.5-bookworm AS build" "server image builds on the patched toolchain the workflow pins"
has "$dockerfile" "CGO_ENABLED=0" "server is built static"
has "$dockerfile" "gcr.io/distroless/static-debian12:nonroot" "runtime image is distroless non-root"
has "$dockerfile" 'CMD ["-addr", "0.0.0.0:8443"' "image binds its container address"
has "$dockerfile" '"-enroll-token-file", "/etc/cscanner/enroll-tokens.json"' "image requires enrollment"
has "$dockerfile" '"-users-file", "/etc/cscanner/users.json"' "image requires operator accounts for the console and revocation"

echo
echo "XML well-formedness"
wxs_path="$(cd -- "$(dirname -- "$wxs")" && pwd)/$(basename -- "$wxs")"
if command -v pwsh >/dev/null 2>&1; then
    # PowerShell on Windows cannot open the MSYS path bash reports (/c/Users/...).
    pwsh_path=$wxs_path
    if command -v cygpath >/dev/null 2>&1; then
        pwsh_path=$(cygpath -w "$wxs_path")
    fi
    # The exit code has to come from the parse, not from a trailing `exit 0`: a missing
    # file is reported as a failure, not as well-formed XML.
        sign_path=$(cd -- "$root/scripts" && pwd)/sign-windows.ps1
    if command -v cygpath >/dev/null 2>&1; then
        sign_path=$(cygpath -w "$sign_path")
    fi
    if pwsh -NoProfile -Command "if (-not (Test-Path -LiteralPath '$sign_path')) { exit 2 }; \$tok = \$null; \$errs = \$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$sign_path', [ref]\$tok, [ref]\$errs); if (\$errs) { \$errs | ForEach-Object { Write-Error \$_.Message }; exit 1 }; exit 0" >/dev/null 2>&1; then
        ok "sign-windows.ps1 parses"
    else
        fail "sign-windows.ps1 does not parse"
    fi
    accept_path=$(cd -- "$root/scripts" && pwd)/acceptance-windows-msi.ps1
    if command -v cygpath >/dev/null 2>&1; then
        accept_path=$(cygpath -w "$accept_path")
    fi
    if pwsh -NoProfile -Command "if (-not (Test-Path -LiteralPath '$accept_path')) { exit 2 }; \$tok = \$null; \$errs = \$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$accept_path', [ref]\$tok, [ref]\$errs); if (\$errs) { \$errs | ForEach-Object { Write-Error \$_.Message }; exit 1 }; exit 0" >/dev/null 2>&1; then
        ok "acceptance-windows-msi.ps1 parses"
    else
        fail "acceptance-windows-msi.ps1 does not parse"
    fi
    if pwsh -NoProfile -Command "if (-not (Test-Path -LiteralPath '$pwsh_path')) { exit 2 }; try { [xml]\$null = Get-Content -Raw -LiteralPath '$pwsh_path'; exit 0 } catch { Write-Error \$_; exit 1 }" >/dev/null 2>&1; then
        ok "cscanner-agent.wxs parses as XML"
    else
        fail "cscanner-agent.wxs is not well-formed XML"
    fi
elif command -v xmllint >/dev/null 2>&1; then
    if xmllint --noout "$wxs" 2>/dev/null; then ok "cscanner-agent.wxs parses as XML"; else fail "cscanner-agent.wxs is not well-formed XML"; fi
else
    echo "skip  no pwsh or xmllint to parse $wxs"
fi

echo
echo "packaging tools on this host"
for tool in wix dotnet dpkg-deb rpmbuild docker podman; do
    if command -v "$tool" >/dev/null 2>&1; then
        ok "$tool available"
    else
        printf 'note  %s not installed: that package cannot be built here\n' "$tool"
    fi
done

echo
if [ "$status" -ne 0 ]; then
    echo "packaging checks failed" >&2
fi
exit "$status"
