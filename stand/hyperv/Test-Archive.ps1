# Test-Archive.ps1 - the plan's "ready" check: unpack the archive into an empty
# folder of the guest and work without a single key. The guest's C:\rabz (where
# the stand keeps its own copy) is not touched: the archive proves that it is
# self-contained.
#
#   1. the archive goes through the shared folder and is unpacked to C:\rabz-archive
#   2. rabz test, rabz update --check, rabz run - all with the archive's rabz.toml
#   3. the service: install, start, a request, stop, remove - from the same folder
#
# The engine writes in Russian: reports are saved on the host as UTF-8 files in
# E:\VMs\scratch\archive and printed by whatever reads UTF-8. Needs administrator's
# PowerShell on the host; the archive - from pack\Build-Archive.ps1.

param(
    [string]$VmName = 'WinDivert-Test',
    [Parameter(Mandatory)][string]$Archive,
    [string]$Folder = 'C:\rabz-archive',
    [int]$RunSeconds = 12,
    # Probes per target in the tester.
    [int]$Attempts = 1,
    # Also run the real list update while the service runs.
    [switch]$Update
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'
$outDir = 'E:\VMs\scratch\archive'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$Archive = (Resolve-Path -LiteralPath $Archive).Path

# A service of the stand's own copy must not be running: two engines interfere.
In-Guest {
    Get-Process -Name rabz -ErrorAction SilentlyContinue | Stop-Process -Force
    & sc.exe stop WinDivert 2>&1 | Out-Null
}

# 1. Through the shared folder.
$ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
$remote = "\\$ip\Share"
net use $remote '' /user:Admin | Out-Null
try {
    Copy-Item -LiteralPath $Archive -Destination "$remote\rabz.zip" -Force
} finally {
    net use $remote /delete | Out-Null
}

$in = Join-Path $Folder 'rabz'
$place = {
    param($a)
    $ErrorActionPreference = 'Stop'
    Remove-Item -LiteralPath $a.folder -Recurse -Force -ErrorAction SilentlyContinue
    Expand-Archive -LiteralPath 'C:\Share\rabz.zip' -DestinationPath $a.folder
    $in = Join-Path $a.folder 'rabz'
    Get-ChildItem -LiteralPath $in | ForEach-Object { "{0,-24} {1}" -f $_.Name, $(if ($_.PSIsContainer) { '<dir>' } else { $_.Length }) }
}
"--- unpacked to $Folder :"
In-Guest $place @{ folder = $Folder } | ForEach-Object { "  $_" }

# 2. Commands without keys; every report is saved in the guest and read back as UTF-8.
function In-Folder([string]$Command) {
    (In-Guest {
        param($a)
        Set-Location -LiteralPath $a.in
        # The engine writes UTF-8; a redirected report is read back as UTF-8.
        & cmd.exe /c "$($a.command) > `"$($a.log)`" 2>&1"
        "exit $LASTEXITCODE"
        Get-Content -LiteralPath $a.log -Encoding UTF8
    } @{ in = $in; command = $Command; log = "$Folder\report.txt" }) -join "`n"
}
function Save([string]$Name, [string]$Text) {
    [IO.File]::WriteAllText((Join-Path $outDir "$Name.txt"), $Text, (New-Object Text.UTF8Encoding $false))
    "  saved: $outDir\$Name.txt"
}

"--- rabz test (no keys): the archive's rabz.toml names the strategy, the lists and targets.txt)"
$report = In-Folder ".\rabz.exe test --attempts $Attempts --timeout 6"
Save 'test' $report
"--- rabz update --check"
$report = In-Folder '.\rabz.exe update --check'
Save 'update-check' $report
"--- rabz run --duration $RunSeconds"
$report = In-Folder ".\rabz.exe run --duration $RunSeconds"
Save 'run' $report
Start-Sleep -Seconds 1

"--- service from the same folder"
$service = {
    param($a)
    Set-Location -LiteralPath $a.in
    # The engine writes UTF-8: that is how PowerShell must read its output.
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $log = @()
    foreach ($step in 'install', 'start') {
        $out = & .\rabz.exe $step 2>&1
        $log += "$step exit $LASTEXITCODE : $($out -join ' | ')"
    }
    Start-Sleep -Seconds 4
    $log += "status: $((& .\rabz.exe status 2>&1) -join ' ')"
    # Measured by the stand's WebProbe.ps1: the guest's curl may not know --write-out.
    . C:\rabz\WebProbe.ps1
    foreach ($i in 1..2) {
        $p = Get-WebProbe -Url https://www.youtube.com -TimeoutSec 10
        $log += "through the service: exit $($p.Exit) $($p.Code) tls=$($p.TlsMs)ms"
    }
    $log += "service command line: " + ((Get-CimInstance Win32_Service -Filter "Name='rabz'" | ForEach-Object { $_.PathName }) -join '')
    # The real update while the service runs: files change, the service restarts.
    if ($a.update) {
        $out = & .\rabz.exe update 2>&1
        $log += "update (the service running) exit $LASTEXITCODE :"
        $log += $out | ForEach-Object { "    $_" }
        Start-Sleep -Seconds 4
        $log += "status after update: $((& .\rabz.exe status 2>&1) -join ' ')"
        $p = Get-WebProbe -Url https://www.youtube.com -TimeoutSec 10
        $log += "through the restarted service: exit $($p.Exit) $($p.Code) tls=$($p.TlsMs)ms"
        $log += "lists after update:"
        $log += Get-ChildItem -LiteralPath .\lists -File | Sort-Object Name |
            ForEach-Object { "    {0,-28} {1,8}" -f $_.Name, $_.Length }
    }
    foreach ($step in 'stop', 'remove') {
        $out = & .\rabz.exe $step 2>&1
        $log += "$step exit $LASTEXITCODE : $($out -join ' | ')"
    }
    $log += "status after remove: $((& .\rabz.exe status 2>&1) -join ' ')"
    $log
}
$lines = In-Guest $service @{ in = $in; update = [bool]$Update }
Save 'service' ($lines -join "`n")
$lines | ForEach-Object { "  $_" }
$serviceLog = In-Guest {
    param($a)
    Set-Location -LiteralPath $a.in
    Get-ChildItem -LiteralPath . -Filter *.log | ForEach-Object { "== $($_.Name)"; Get-Content -LiteralPath $_.FullName -Encoding UTF8 }
} @{ in = $in }
Save 'service-log' ($serviceLog -join "`n")
