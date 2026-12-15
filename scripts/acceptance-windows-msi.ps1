<#
.SYNOPSIS
    Runs the Windows MSI acceptance check on a clean, disposable Windows host.

.DESCRIPTION
    Installs the MSI, enrolls the installed agent against a loopback CScanner
    server, starts the service, kills it and waits for the SCM recovery action to
    restart it, verifies the restarted agent syncs, then uninstalls and checks
    that the service and program files are gone while the state directory stays.

    This is the automated form of DEPLOYMENT.md section 10 for blocker 1. It must
    run elevated on a host with no existing cscanner-agent service. It is meant
    for CI runners and isolated test machines, not production hosts.

.PARAMETER Msi
    Path to the built MSI, for example dist/cscanner-agent-0.1.0-alpha.1-x64.msi.

.PARAMETER Version
    Version stamped in the MSI, used to check the enrolled device version.

.PARAMETER EvidenceDir
    Directory for the acceptance evidence markdown. Defaults to dist/acceptance.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$EvidenceDir = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $EvidenceDir) { $EvidenceDir = Join-Path $root "dist/acceptance" }
if (-not (Test-Path $Msi)) { throw "MSI not found: $Msi" }
$Msi = (Resolve-Path $Msi).Path

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This acceptance run installs a service, so it needs an elevated PowerShell."
}

$lab = "C:\cscanner-lab"
# Keep the CA where DEPLOYMENT.md section 10.5 puts it: under ProgramData, which
# the LocalSystem service can read without relying on the root directory ACL.
$ca = Join-Path $env:ProgramData "CScanner\server-ca.pem"
$dataDir = Join-Path $lab "data"
$serverExe = Join-Path $lab "cscanner-server.exe"
$usersFile = Join-Path $lab "users.json"
$tokensFile = Join-Path $lab "tokens.json"
$serverLog = Join-Path $lab "server.log"
$serverErr = Join-Path $lab "server.err"
$serviceState = Join-Path $env:ProgramData "CScanner\Agent"
$installDir = Join-Path $env:ProgramFiles "CScanner\Agent"
$exe = Join-Path $installDir "cscanner-agent.exe"
$url = "https://127.0.0.1:18443"
$evidence = [ordered]@{}

if (Get-Service -Name cscanner-agent -ErrorAction SilentlyContinue) {
    throw "A cscanner-agent service already exists; run this on a clean host."
}
if (Test-Path $installDir) { throw "Expected no existing agent installation at $installDir" }

$goExe = if (Test-Path (Join-Path $root ".toolchain/go/bin/go.exe")) { Join-Path $root ".toolchain/go/bin/go.exe" } else { "go" }
& $goExe version | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Go was not found or does not run ($goExe)" }

if (Test-Path $lab) { Remove-Item -Recurse -Force $lab }
New-Item -ItemType Directory -Force -Path $lab | Out-Null

$token = -join ((1..48) | ForEach-Object { "0123456789abcdef"[(Get-Random -Maximum 16)] })
$password = -join ((1..48) | ForEach-Object { "0123456789abcdef"[(Get-Random -Maximum 16)] })
$expires = (Get-Date).ToUniversalTime().AddHours(1).ToString("yyyy-MM-ddTHH:mm:ssZ")
Set-Content -Path $tokensFile -NoNewline -Value (@{ tokens = @(@{ token = $token; label = "win-ci"; expires_at = $expires }) } | ConvertTo-Json -Depth 4)
Push-Location $root
try {
    & $goExe build -o $serverExe ./cmd/cscanner-server
    if ($LASTEXITCODE -ne 0) { throw "go build ./cmd/cscanner-server failed" }
    $password | & $serverExe -add-operator lab -users-file $usersFile
    if ($LASTEXITCODE -ne 0) { throw "add-operator failed" }
} finally {
    Pop-Location
}

$server = $null
function Get-Fleet {
    $raw = & curl.exe -fsS --cacert $ca -u "lab:$password" "$url/api/v1/devices"
    if ($LASTEXITCODE -ne 0) { throw "device read failed: $raw" }
    return $raw | ConvertFrom-Json
}
function Wait-For([scriptblock]$Condition, [int]$Seconds, [string]$What) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try { if (& $Condition) { return } } catch { }
        Start-Sleep -Seconds 3
    }
    throw "Timed out after $Seconds seconds waiting for $What"
}

$msiLog = Join-Path $lab "msi-install.log"
$removeLog = Join-Path $lab "msi-remove.log"
try {
    $server = Start-Process -FilePath $serverExe -ArgumentList @(
        "-addr", "127.0.0.1:18443", "-data-dir", $dataDir,
        "-users-file", $usersFile, "-enroll-token-file", $tokensFile
    ) -PassThru -WindowStyle Hidden -RedirectStandardOutput $serverLog -RedirectStandardError $serverErr

    Wait-For {
        Test-Path (Join-Path $dataDir "tls\server.crt")
    } 60 "the server's development TLS certificate"
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ca) | Out-Null
    Copy-Item (Join-Path $dataDir "tls\server.crt") $ca -Force
    Wait-For {
        $code = & curl.exe -sS -o NUL -w "%{http_code}" --cacert $ca "$url/healthz"
        $code -eq "200"
    } 60 "server /healthz"
    $evidence["server_healthz"] = "200"

    $unauth = & curl.exe -sS -o NUL -w "%{http_code}" --cacert $ca "$url/api/v1/devices"
    if ($unauth -ne "401") { throw "unauthenticated device read returned $unauth, want 401" }
    $evidence["unauthenticated_read"] = "401"
    $wrong = & curl.exe -sS -o NUL -w "%{http_code}" --cacert $ca -u "lab:wrong-password" "$url/api/v1/devices"
    if ($wrong -ne "401") { throw "wrong password returned $wrong, want 401" }
    $audit = & curl.exe -fsS --cacert $ca -u "lab:$password" "$url/api/v1/admin/audit?limit=5" | ConvertFrom-Json
    if (-not ($audit.records | Where-Object { $_.action -eq "auth.refused" })) {
        throw "the refused sign-in is not in the audit trail"
    }
    $evidence["wrong_password_audit"] = "auth.refused present"

    $argLine = "/i `"$Msi`" /qn /norestart /L*v `"$msiLog`" SERVERURL=$url AGENTARGS=`"-server-ca $ca`""
    $install = Start-Process msiexec.exe -ArgumentList $argLine -Wait -PassThru
    if ($install.ExitCode -ne 0) { throw "MSI install failed with exit code $($install.ExitCode); see $msiLog" }
    $evidence["msi_install"] = "exit $($install.ExitCode)"
    if (-not (Test-Path $exe)) { throw "agent binary missing after install" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='cscanner-agent'"
    if ($svc.State -ne "Stopped" -or $svc.StartMode -ne "Auto" -or $svc.StartName -ne "LocalSystem") {
        throw "unexpected service registration: state=$($svc.State) start=$($svc.StartMode) account=$($svc.StartName)"
    }
    if (-not $svc.PathName.Contains("-server `"$url`"") -or -not $svc.PathName.Contains("$ca")) {
        throw "service command line does not carry the server URL and CA: $($svc.PathName)"
    }
    $recovery = (& sc.exe qfailure cscanner-agent) -join "`n"
    if ($LASTEXITCODE -ne 0 -or
        ([regex]::Matches($recovery, "RESTART\s*--\s*Delay\s*=\s*120000", "IgnoreCase")).Count -ne 3 -or
        $recovery -notmatch "RESET_PERIOD[\s\S]*86400") {
        throw "unexpected recovery policy: $recovery"
    }
    if ($svc.PathName.Contains($token)) { throw "enrollment token appears in the service command line" }
    $evidence["msi_install_state"] = "service STOPPED, Auto, LocalSystem; recovery 3 x 120000 ms; token absent"

    $enrollOut = & $exe -server $url -state-dir $serviceState -server-ca $ca -enroll-token $token -once 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $enrollOut -notmatch '"msg":"sync completed"') {
        throw "enrollment or first sync failed: $enrollOut"
    }
    foreach ($name in @("agent-id", "credential.json")) {
        if (-not (Test-Path (Join-Path $serviceState $name))) { throw "missing identity file $name" }
    }
    $evidence["enrollment"] = "agent-id and credential.json written; sync completed"

    # Prove the installed agent can read its identity and CA as LocalSystem
    # before the SCM starts it. A .cmd wrapper keeps the quoting simple and
    # captures the error the service itself cannot log.
    $systemCmd = Join-Path $lab "system-check.cmd"
    $systemLog = Join-Path $lab "system-check.log"
    @(
        "@echo off",
        "`"$exe`" -server $url -state-dir `"$serviceState`" -server-ca `"$ca`" -once > `"$systemLog`" 2>&1"
    ) | Set-Content -Path $systemCmd -Encoding ascii
    $diagName = "cscanner-system-check"
    try {
        $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/c `"$systemCmd`""
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $diagName -Action $action -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName $diagName
        Wait-For { (Get-ScheduledTask -TaskName $diagName).State -eq "Ready" } 180 "LocalSystem once run"
    } finally {
        Unregister-ScheduledTask -TaskName $diagName -Confirm:$false -ErrorAction SilentlyContinue
    }
    $systemOut = if (Test-Path $systemLog) { Get-Content $systemLog -Raw } else { "" }
    if ($systemOut -notmatch '"msg":"sync completed"') {
        throw "the installed agent cannot run as LocalSystem: $systemOut"
    }

    $scStart = (& sc.exe start cscanner-agent 2>&1) -join "`n"
    Write-Host $scStart
    try {
        Wait-For { (Get-Service cscanner-agent).Status -eq "Running" } 120 "service RUNNING"
    } catch {
        Write-Host "sc query: $((& sc.exe query cscanner-agent 2>&1) -join "`n")"
        Write-Host "sc qc: $((& sc.exe qc cscanner-agent 2>&1) -join "`n")"
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager' } -MaxEvents 15 -ErrorAction SilentlyContinue |
            ForEach-Object { "$($_.TimeCreated.ToString('o')) $($_.Id) $($_.Message)" }
        Write-Host "SCM events:`n$($events -join "`n")"
        if (Test-Path $serverLog) { Write-Host "server log:`n$(Get-Content $serverLog -Raw)" }
        if (Test-Path $serverErr) { Write-Host "server err:`n$(Get-Content $serverErr -Raw)" }
        throw
    }
    Wait-For {
        $fleet = Get-Fleet
        $fleet.devices.Count -eq 1 -and $fleet.devices[0].platform -eq "windows" -and
            $fleet.devices[0].agent_version -eq $Version -and $fleet.devices[0].syncs -ge 1
    } 180 "device enrolled and synced by the service"
    $fleet = Get-Fleet
    $uuid = $fleet.devices[0].uuid
    $syncsBefore = $fleet.devices[0].syncs
    $evidence["service_sync"] = "device $uuid, version $Version, syncs=$syncsBefore"

    $old = Get-Process cscanner-agent
    $oldPid = $old.Id
    $killTime = Get-Date
    Stop-Process -Id $oldPid -Force
    Wait-For { (Get-Service cscanner-agent).Status -ne "Running" } 30 "service to report the crash"
    Wait-For {
        $p = Get-Process cscanner-agent -ErrorAction SilentlyContinue
        $p -and $p.Id -ne $oldPid -and (Get-Service cscanner-agent).Status -eq "Running"
    } 240 "SCM recovery to restart the service with a new process"
    $evidence["scm_recovery"] = "new process after $([int]((Get-Date) - $killTime).TotalSeconds) s"

    Wait-For {
        $f = Get-Fleet
        $f.devices[0].syncs -gt $syncsBefore
    } 120 "restarted agent to sync"
    $fleet = Get-Fleet
    $evidence["restart_sync"] = "syncs $syncsBefore -> $($fleet.devices[0].syncs)"

    $remove = Start-Process msiexec.exe -ArgumentList "/x `"$Msi`" /qn /norestart /L*v `"$removeLog`"" -Wait -PassThru
    if ($remove.ExitCode -ne 0) { throw "MSI uninstall failed with exit code $($remove.ExitCode); see $removeLog" }
    if (Get-Service cscanner-agent -ErrorAction SilentlyContinue) { throw "service still exists after uninstall" }
    if (Test-Path $exe) { throw "agent binary still exists after uninstall" }
    if (-not (Test-Path (Join-Path $serviceState "agent-id"))) { throw "uninstall discarded the agent state directory" }
    $evidence["uninstall"] = "service and program files removed; state directory retained"
} finally {
    if ($server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    }
}

New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$msiHash = (Get-FileHash $Msi -Algorithm SHA256).Hash.ToLowerInvariant()
$out = @()
$out += "# Windows MSI acceptance evidence"
$out += ""
$out += "Generated by ``scripts/acceptance-windows-msi.ps1`` on a disposable Windows runner."
$out += ""
$out += "| Check | Observed | Pass |"
$out += "| --- | --- | --- |"
$out += "| MSI SHA-256 | ``$msiHash`` | Pass |"
$out += "| Server answers ``/healthz`` | $($evidence['server_healthz']) | Pass |"
$out += "| Unauthenticated device read refused | $($evidence['unauthenticated_read']) | Pass |"
$out += "| Wrong password recorded in audit trail | $($evidence['wrong_password_audit']) | Pass |"
$out += "| MSI install | $($evidence['msi_install']) | Pass |"
$out += "| Service registration and recovery policy | $($evidence['msi_install_state']) | Pass |"
$out += "| Enrollment and initial sync | $($evidence['enrollment']) | Pass |"
$out += "| Service started and synced | $($evidence['service_sync']) | Pass |"
$out += "| Killed agent restarted by the SCM | $($evidence['scm_recovery']) | Pass |"
$out += "| Restarted agent synced | $($evidence['restart_sync']) | Pass |"
$out += "| Uninstall | $($evidence['uninstall']) | Pass |"
$evidencePath = Join-Path $EvidenceDir "windows-msi-acceptance.md"
Set-Content -Path $evidencePath -Value $out -Encoding utf8
Write-Host "wrote $evidencePath"
Write-Host ($out -join "`n")
