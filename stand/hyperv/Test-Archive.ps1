# Test-Archive.ps1 - the plan's "ready" check: unpack the archive into an empty
# folder of the guest and work without a single key. The guest's C:\rabz (where
# the stand keeps its own copy) is not touched: the archive proves that it is
# self-contained.
#
#   1. the archive goes through the shared folder and is unpacked to C:\rabz-archive
#   2. rabz test, rabz update --check, rabz run - all with the archive's rabz.toml
#   3. the service: install, start, a request, stop, remove - from the same folder
#   4. with -Update, while the service runs: its lists are edited by hand, the
#      autolist too, then `rabz update` replaces a list; the service log must show
#      a re-read after each change and no restart, and the report after the stop
#      must count the four connections that followed the edits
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
    # Also change the lists while the service runs: hand edits and the real update.
    [switch]$Update,
    # A site outside the archive's lists and reachable from the guest: it is added to
    # the lists by the -Update check. It must answer steadily: www.gnu.org did not.
    [string]$ReloadHost = 'example.com'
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
    $logPath = Join-Path (Get-Location) 'rabz.log'
    # While the service runs, its lists change three ways: a hand edit, a hand edit of
    # the autolist and `rabz update`. The service re-reads them itself - nothing is
    # restarted - and the connections that follow go by the new lists.
    if ($a.update) {
        $started = (Get-Process -Name rabz).StartTime.Ticks
        # Functions see the variables of this block; a hashtable is the one way to change one.
        $state = @{ mark = @(Get-Content -LiteralPath $logPath -Encoding UTF8).Count }
        # The engine's log is Russian: its lines are told apart by code points, so that
        # this script stays ASCII.
        $reloaded = [regex]::Unescape('\u041b\u0438\u0441\u0442\u044b \u043f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u043d\u044b')
        $autolist = [regex]::Unescape('\u0410\u0432\u0442\u043e\u043b\u0438\u0441\u0442 \u043f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u043d')
        # The report line "packets with actions by profiles".
        $withActions = '\u041f\u0430\u043a\u0435\u0442\u043e\u0432 \u0441 \u0432'
        $utf8 = New-Object Text.UTF8Encoding $false
        function New-Lines {
            # The service checks its files once a second and takes a change that stayed
            # the same for two checks: four seconds is enough for the line to appear.
            Start-Sleep -Seconds 4
            $all = @(Get-Content -LiteralPath $logPath -Encoding UTF8)
            $from = $state.mark
            $state.mark = $all.Count
            $all | Select-Object -Skip $from
        }
        function Host-Probes {
            foreach ($i in 1..2) {
                Get-WebProbe -Url "https://$($a.host)" -TimeoutSec 10
            }
        }
        function Show-Probes($probes) {
            $probes | ForEach-Object { "  https://$($a.host): exit $($_.Exit) $($_.Code) tls=$($_.TlsMs)ms ip=$($_.Ip)" }
        }
        $log += "list re-reading with $($a.host): the lines of the service log that say"
        $log += "  `"$reloaded`" (lists re-read) and `"$autolist`" (the autolist re-read)"
        $log += "--- the host is outside the lists"
        $first = @(Host-Probes)
        $log += Show-Probes $first
        if (@($first | Where-Object { $_.Code -eq 0 }).Count) {
            # So it was with www.gnu.org on 11.12.2026: it stopped answering the guest.
            $log += "  the host gave no answer before any edit of the lists:"
            $log += "  the connections below say nothing about the engine, the service log does"
        }
        # 1. A hand edit of the user list: the service re-reads it.
        $userList = Join-Path (Get-Location) 'lists\list-general-user.txt'
        $text = [IO.File]::ReadAllText($userList, $utf8)
        if (-not $text.EndsWith("`n")) { $text += "`n" }
        [IO.File]::WriteAllText($userList, $text + "$($a.host)`n", $utf8)
        $log += "--- list-general-user.txt edited by hand, then two connections"
        $log += New-Lines
        $log += Show-Probes @(Host-Probes)
        # 2. The edit is taken back.
        [IO.File]::WriteAllText($userList, $text, $utf8)
        $log += "--- list-general-user.txt restored"
        $log += New-Lines
        # 3. A hand edit of the autolist: the file is above what the engine keeps in memory.
        $autoList = Join-Path (Get-Location) 'lists\list-auto.txt'
        [IO.File]::WriteAllText($autoList, "$($a.host)`n", $utf8)
        $log += "--- list-auto.txt written by hand, then two connections"
        $log += New-Lines
        $log += Show-Probes @(Host-Probes)
        Remove-Item -LiteralPath $autoList
        $log += "--- list-auto.txt removed"
        $log += New-Lines
        # 4. rabz update: the local copy of a list is made stale on purpose, so that
        #    there is something to replace.
        $general = Join-Path (Get-Location) 'lists\list-general.txt'
        $content = [IO.File]::ReadAllLines($general, $utf8)
        [IO.File]::WriteAllLines($general, [string[]]@($content | Select-Object -Skip 1), $utf8)
        $log += "--- list-general.txt made stale"
        $log += New-Lines
        $out = & .\rabz.exe update 2>&1
        $log += "update (the service running) exit $LASTEXITCODE :"
        $log += $out | ForEach-Object { "    $_" }
        $log += "--- rabz update: the service log"
        $log += New-Lines
        $log += "status after update: $((& .\rabz.exe status 2>&1) -join ' ')"
        $log += "the service process is the same one: $((Get-Process -Name rabz).StartTime.Ticks -eq $started)"
        $p = Get-WebProbe -Url https://www.youtube.com -TimeoutSec 10
        $log += "through the same service: exit $($p.Exit) $($p.Code) tls=$($p.TlsMs)ms"
        $log += "lists after update:"
        $log += Get-ChildItem -LiteralPath .\lists -File | Sort-Object Name |
            ForEach-Object { "    {0,-28} {1,8}" -f $_.Name, $_.Length }
    }
    foreach ($step in 'stop', 'remove') {
        $out = & .\rabz.exe $step 2>&1
        $log += "$step exit $LASTEXITCODE : $($out -join ' | ')"
    }
    if ($a.update) {
        # What the engine counted: the four connections made after the edits went by the
        # re-read lists (the profile "Domain TLS"); those made before were left alone.
        $log += "--- packets with actions by profiles: the report after the stop"
        $log += @(Get-Content -LiteralPath $logPath -Encoding UTF8 |
            Where-Object { $_ -match $withActions })
    }
    $log += "status after remove: $((& .\rabz.exe status 2>&1) -join ' ')"
    $log
}
$lines = In-Guest $service @{ in = $in; update = [bool]$Update; host = $ReloadHost }
Save 'service' ($lines -join "`n")
$lines | ForEach-Object { "  $_" }
$serviceLog = In-Guest {
    param($a)
    Set-Location -LiteralPath $a.in
    Get-ChildItem -LiteralPath . -Filter *.log | ForEach-Object { "== $($_.Name)"; Get-Content -LiteralPath $_.FullName -Encoding UTF8 }
} @{ in = $in }
Save 'service-log' ($serviceLog -join "`n")
