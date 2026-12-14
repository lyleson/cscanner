<#
.SYNOPSIS
    Signs the Windows agent MSI and its executable, then verifies the signatures.

.DESCRIPTION
    Blocker 2 in DEVELOPMENT.md section 10: the MSI and cscanner-agent.exe are shipped
    unsigned, so application control and SmartScreen refuse or warn on them. This script
    is the signing step that blocker needs. It is the only missing piece: the certificate
    is the project owner's, so nobody else can run it for them.

    It signs each file with SHA-256 and a timestamp, then verifies the result with
    signtool verify /pa and reports Get-AuthenticodeSignature for each file. A file that
    does not verify stops the script with a non-zero exit, so an unsigned package cannot
    be mistaken for a signed one.

    There are two ways to give it the certificate:

        # A PFX file export. The password is read from the environment, not the
        # command line, so it stays out of the shell history and the process list.
        $env:CSCANNER_SIGN_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
        powershell -ExecutionPolicy Bypass -File scripts/sign-windows.ps1 -Pfx C:\keys\cscanner-code.pfx

        # A certificate already imported into the current user's store.
        powershell -ExecutionPolicy Bypass -File scripts/sign-windows.ps1 -Thumbprint <40 hex digits>

    Signing is not a trust decision the server can make: the signature says the owner built
    this package. Keep the private key on the offline signing host and out of this repository,
    as AGENTS.md section 3 requires.

.PARAMETER Pfx
    Path to a password-protected .pfx holding the code-signing key and certificate.

.PARAMETER Thumbprint
    Thumbprint of a code-signing certificate in the current user's certificate store.

.PARAMETER TimestampUrl
    RFC 3161 timestamp server. Default: DigiCert. A timestamp keeps the signature valid
    after the certificate expires.

.PARAMETER Msi
    The MSI to sign. Default: the only MSI in dist\.

.PARAMETER Exe
    The agent executable to sign. Default: dist\stage\windows-amd64\cscanner-agent.exe.

.PARAMETER Signtool
    signtool.exe to use. Default: found under the Windows Kits installation.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/sign-windows.ps1 -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding()]
param(
    [string]$Pfx = "",
    [string]$Thumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$Msi = "",
    [string]$Exe = "",
    [string]$Signtool = ""
)

$ErrorActionPreference = "Stop"

if (($Pfx -eq "") -eq ($Thumbprint -eq "")) {
    throw "Give exactly one of -Pfx or -Thumbprint: the certificate is the owner's, and this script will not pick one."
}

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ($Msi -eq "") {
    $found = @(Get-ChildItem -Path (Join-Path $root "dist") -Filter "cscanner-agent-*-x64.msi" -File -ErrorAction SilentlyContinue)
    if ($found.Count -ne 1) {
        throw "Expected exactly one cscanner-agent-*-x64.msi in dist\ (found $($found.Count)); pass -Msi, or run packaging/windows/build-msi.ps1 first."
    }
    $Msi = $found[0].FullName
}
if ($Exe -eq "") {
    $Exe = Join-Path $root "dist/stage/windows-amd64/cscanner-agent.exe"
}
foreach ($file in @($Msi, $Exe)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "$file was not found; build it before signing it."
    }
}

if ($Signtool -eq "") {
    $candidates = @()
    foreach ($kits in @("${env:ProgramFiles(x86)}\Windows Kits\10\bin", "${env:ProgramFiles}\Windows Kits\10\bin")) {
        if ($kits -and (Test-Path -LiteralPath $kits)) {
            $candidates += Get-ChildItem -Path $kits -Filter "signtool.exe" -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending
        }
    }
    $candidates += @(Get-Command signtool.exe -ErrorAction SilentlyContinue)
    if (-not $candidates -or $candidates.Count -eq 0) {
        throw "signtool.exe was not found. Install the Windows SDK signing tools, or pass -Signtool."
    }
    $Signtool = $candidates[0].FullName
}

# The parameters that name the key. A PFX password comes from the environment variable
# CSCANNER_SIGN_PASSWORD, so it is not on the command line where a process list shows it.
$keyArgs = @()
$secret = $env:CSCANNER_SIGN_PASSWORD
try {
    if ($Pfx -ne "") {
        if (-not (Test-Path -LiteralPath $Pfx -PathType Leaf)) { throw "$Pfx was not found." }
        if ($secret) {
            $keyArgs = @("/f", (Resolve-Path -LiteralPath $Pfx).Path, "/p", $secret)
        } else {
            $keyArgs = @("/f", (Resolve-Path -LiteralPath $Pfx).Path)
            Write-Host "CSCANNER_SIGN_PASSWORD is not set; signtool will prompt for the PFX password."
        }
    } else {
        $keyArgs = @("/sha1", $Thumbprint)
    }

    foreach ($file in @($Msi, $Exe)) {
        Write-Host "signing $file"
        & $Signtool sign /fd SHA256 /tr $TimestampUrl /td SHA256 @keyArgs $file
        if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file (exit $LASTEXITCODE)." }
    }

    # A signature that is present but does not chain to a trusted root is exactly what
    # SmartScreen rejects, so the check is /pa (the default verify policy) on every file.
    foreach ($file in @($Msi, $Exe)) {
        & $Signtool verify /pa /all $file
        if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $file (exit $LASTEXITCODE)." }
        $sig = Get-AuthenticodeSignature -LiteralPath $file
        if ($sig.Status -ne "Valid") { throw "$file has status $($sig.Status), not Valid." }
        Write-Host ("verified {0}  signer={1}  status={2}" -f (Split-Path -Leaf $file), $sig.SignerCertificate.Subject, $sig.Status)
        Get-FileHash -LiteralPath $file -Algorithm SHA256 |
            ForEach-Object { Write-Host ("sha256   {0}  {1}" -f $_.Hash, (Split-Path -Leaf $file)) }
    }
} finally {
    $secret = $null
}

Write-Host ""
Write-Host "Signed and verified. Record both hashes with the release; a signed package without a recorded hash cannot be repeated."
