<#
.SYNOPSIS
    Builds the CScanner Windows agent MSI.

.DESCRIPTION
    Builds cmd/cscanner-agent for windows/amd64 with the release version stamped into
    internal/buildinfo and into the executable's VERSIONINFO resource, stages the
    executable, and packages it with WiX v4 including the SCM service definition and
    its recovery actions (cscanner-agent.wxs). The version resource is what the MSI's
    File table records; without it the package lists the file with a blank version.

    WiX is not part of the Go toolchain. Install it once with:

        dotnet tool install --global wix --version 5.*

    The Util extension the recovery actions need is added below, pinned to 5.0.2,
    so a clean machine needs no manual extension step. It has to be pinned: an
    unversioned add resolves to the newest release, which a WiX 5 toolset rejects
    with WIX0144. The add goes to the user-level cache (-g), never into the
    repository.

    The MSI is left unsigned: signing needs the project owner's code-signing
    certificate, which DEVELOPMENT.md section 10 tracks as a release blocker.

.PARAMETER Version
    The agent version stamped into the binary and the package, for example 1.2.0.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging/windows/build-msi.ps1 -Version 1.2.0
#>
[CmdletBinding()]
param(
    [string]$Version = "0.0.0",
    [string]$GoExe = "",
    [string]$WixExe = "wix",
    [string]$Output = ""
)

$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$dist = Join-Path $root "dist"
$stage = Join-Path $dist "stage/windows-amd64"

if ($Version -notmatch '^\d+\.\d+\.\d+') {
    throw "Version must be numeric (MAJOR.MINOR.PATCH) for MSI, got '$Version'."
}
if ($Version -eq "0.0.0") {
    Write-Warning "building development version 0.0.0; pass -Version for a release"
}

if (-not $GoExe) {
    $local = Join-Path $root ".toolchain/go/bin/go.exe"
    $GoExe = if (Test-Path $local) { $local } else { "go" }
}

Push-Location $root
try {
    if (-not (Get-Command $WixExe -ErrorAction SilentlyContinue)) {
        throw "WiX was not found ($WixExe). Install it with: dotnet tool install --global wix --version 5.*"
    }

    # util:ServiceConfig (the SCM recovery actions) needs the Util extension. Adding
    # it here is idempotent - WiX exits 0 when the pinned version is already cached -
    # so a machine that only installed the tool still builds, and no checkout can
    # silently build against a different extension version.
    $utilExtension = "WixToolset.Util.wixext/5.0.2"
    Write-Host "ensuring WiX extension $utilExtension is installed"
    & $WixExe extension add -g $utilExtension
    if ($LASTEXITCODE -ne 0) { throw "wix extension add $utilExtension failed with exit code $LASTEXITCODE" }

    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $exe = Join-Path $stage "cscanner-agent.exe"

    # The package installs the licence notice beside the binary, so a distributed
    # copy carries it as the MIT terms require.
    Copy-Item (Join-Path $PSScriptRoot "..\..\LICENSE") (Join-Path $stage "LICENSE") -Force

    # The MSI fills the File table's Version column from the executable's
    # VERSIONINFO resource, which neither the Go toolchain nor WiX adds on its
    # own. Stamp it from the same version the binary reports, so the two cannot
    # disagree. This runs on the host, before GOOS is switched to windows, and
    # the .syso it writes is a build artifact (not tracked) that only
    # windows/amd64 builds link, so it is regenerated for every version.
    $env:GOTOOLCHAIN = "local"
    $syso = "cmd/cscanner-agent/versioninfo_windows_amd64.syso"
    Write-Host "stamping VERSIONINFO $Version into $syso"
    & $GoExe run ./scripts/gen-versioninfo -version $Version -name cscanner-agent -description "CScanner Agent" -o $syso
    if ($LASTEXITCODE -ne 0) { throw "gen-versioninfo failed with exit code $LASTEXITCODE" }

    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"

    Write-Host "building cscanner-agent $Version for windows/amd64"
    & $GoExe build -trimpath `
        -ldflags "-s -w -X cscanner/internal/buildinfo.Version=$Version" `
        -o $exe ./cmd/cscanner-agent
    if ($LASTEXITCODE -ne 0) { throw "go build failed with exit code $LASTEXITCODE" }

    if (-not $Output) {
        $Output = Join-Path $dist "cscanner-agent-$Version-x64.msi"
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Output) | Out-Null

    Write-Host "packaging $Output"
    & $WixExe build (Join-Path $PSScriptRoot "cscanner-agent.wxs") `
        -arch x64 `
        -ext $utilExtension `
        -d "Version=$Version" `
        -d "Stage=$stage" `
        -o $Output
    if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }

    Write-Host ""
    Write-Host "built $Output"
    Write-Host "install:  msiexec /i `"$Output`" SERVERURL=https://cscanner.example.internal"
    Write-Host "with updates: AGENTARGS=`"-update-url https://updates.example.internal/cscanner -tuf-root C:\ProgramData\CScanner\Agent\tuf-root.json -update-install`""
    Write-Host "enroll:   & `"C:\Program Files\CScanner\Agent\cscanner-agent.exe`" -server https://cscanner.example.internal -state-dir `"C:\ProgramData\CScanner\Agent`" -enroll-token <token> -once"
    Write-Host "start:    sc.exe start cscanner-agent"
}
finally {
    Pop-Location
}
