<#
.SYNOPSIS
Runs the CScanner agent's Windows service end-to-end harness against a real SCM service.

.DESCRIPTION
Registers a throwaway service, starts and stops it, installs a new build and lets the
detached -restart-service helper replace the running agent, then repeatedly requests a
stop while the service is starting. Every SCM state the harness observes is printed.

The harness must run in an elevated PowerShell window. It deletes the service again when
it finishes, including when it fails. See DEVELOPMENT.md section 4.

.PARAMETER GoExe
The Go binary used to build the agent. Defaults to .toolchain\go\bin\go.exe when present,
otherwise go from PATH.

.PARAMETER TimeoutSeconds
The go test timeout. Defaults to 600 seconds.
#>
[CmdletBinding()]
param(
    [string]$GoExe = "",
    [int]$TimeoutSeconds = 600
)

$ErrorActionPreference = "Stop"

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "The service harness creates, starts, stops and deletes an SCM service, so it needs an elevated shell." -ForegroundColor Yellow
    Write-Host "Open PowerShell as Administrator and run:" -ForegroundColor Yellow
    Write-Host ("  " + $PSCommandPath)
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($GoExe)) {
    $toolchainGo = Join-Path $root ".toolchain\go\bin\go.exe"
    if (Test-Path $toolchainGo) {
        $GoExe = $toolchainGo
    } else {
        $GoExe = "go"
    }
}
try {
    & $GoExe version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "go version exited $LASTEXITCODE" }
    $env:CSCANNER_E2E_GO = (Get-Command $GoExe).Source
} catch {
    Write-Host "Go was not found or does not run ($GoExe). Pass -GoExe with the path to go.exe." -ForegroundColor Red
    exit 1
}

$env:CSCANNER_E2E = "1"
$env:CGO_ENABLED = "0"
$env:GOTOOLCHAIN = "local"

Write-Host "CScanner Windows service end-to-end harness" -ForegroundColor Cyan
Write-Host "  repository: $root"
Write-Host "  go:         $env:CSCANNER_E2E_GO"
Write-Host "  builds the agent, registers and removes a throwaway service, prints SCM transitions."
Write-Host ""

Push-Location $root
try {
    & $GoExe test -v -count=1 -timeout "$($TimeoutSeconds)s" -run "^TestWindowsServiceEndToEnd$" ./internal/update
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
