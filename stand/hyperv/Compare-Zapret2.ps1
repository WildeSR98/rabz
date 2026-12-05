# Compare-Zapret2.ps1 - the original of bundle 2.0.0 (winws2.exe) and the engine in
# the guest, by turns: the same probes under capture for each, then the two captures
# compared probe by probe (stand\wire\compare.py). Two interceptors cannot run in one
# guest at once.
#
#   powershell -File Compare-Zapret2.ps1 -Bundle <working copy of the bundle> `
#       [-Bat 'general (ALT).bat'] [-Strategy general-alt.toml] [-YoutubeWs ws-fake] `
#       [-Scenarios @(...)] [-Side both|original|engine|baseline|compare]
#
# The original side is Capture-Original.ps1 with the same scenarios and, by default,
# with the game filter switched off - the engine's files are converted that way
# (-GameFilter all goes with files made by --game-filter all). The engine side
# runs from the archive unpacked by Test-Archive.ps1 (-EngineFolder in the guest):
# rabz run --duration, one capture per the same scenarios. The original's captures,
# command and logs land in -Out\original, the engine's captures and report - in
# -Out\engine, the comparison - in -Out\compare.txt. -Side compare only compares
# the captures that are in -Out already.
#
# -Side baseline (once for all strategies, before comparing): the same probes with
# no interceptor, two passes into -Baseline\1 and -Baseline\2. By them compare.py
# knows the client's own request and its random fields, so a corrupted template or
# a fake in place of a real part is told from two different sessions of the client.
#
# -Strategy is the engine's file in the archive's strategies folder; by default it is
# the file of the bat: general.bat - the service strategy. A path on the host is
# copied into the archive instead (a Youtube WS mode that is not the default comes
# from tools\bundle2toml.py --youtube-ws).
#
# Scenarios - as in Capture-Original.ps1. Without -Scenarios: curl to a listed host
# (one ClientHello) and to a host outside the hostlists (the profile by address), a
# ClientHello in two segments, QUIC Initial in one and two datagrams and to a host
# outside the lists, the Discord voice, any protocol over TCP and UDP, and Youtube WS
# (gvfind + gvcurl). Plain ASCII.

param(
    [string]$VmName = 'WinDivert-Test',
    [Parameter(Mandatory)][string]$Bundle,
    [string]$Bat = 'general.bat',
    [string]$Strategy = '',
    [string]$YoutubeWs = '',
    # The game filter of the original's working copy, as in the menu of service.bat.
    [string]$GameFilter = 'off',
    [string]$Ipset = '',
    [string[]]$Scenarios = @(
        'curl|https://www.youtube.com',
        'curl|https://discord.com',
        'curl|https://example.com',
        'probe|tls-two|discord.com',
        'probe|quic-one|discord.com',
        'probe|quic-two|discord.com',
        'probe|quic-unlisted|discord.com',
        'probe|discord-voice|discord.com',
        'probe|tcp-any|speed.cloudflare.com',
        'probe|udp-any|speed.cloudflare.com',
        'gvfind',
        # Twice in a row: the first connection to a googlevideo host is reset, the
        # second one goes with the window edits and the split.
        'gvcurl',
        'gvcurl'
    ),
    [ValidateSet('both', 'original', 'engine', 'baseline', 'compare')][string]$Side = 'both',
    [string]$EngineFolder = 'C:\rabz-archive\rabz',
    [string]$GuestRoot = 'C:\zapret2',
    [string]$Out = 'E:\VMs\scratch\zapret2\compare',
    # Two captures of the same probes with no interceptor at all (-Side baseline):
    # they tell compare.py the client's own request and its random fields. Shared
    # by all strategies: the probes do not depend on the strategy.
    [string]$Baseline = 'E:\VMs\scratch\zapret2\compare\baseline'
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$originalDir = Join-Path $Out 'original'
$engineDir = Join-Path $Out 'engine'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
# python prints UTF-8; that is how PowerShell must read it.
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

if (-not $Strategy) {
    if ($Bat -eq 'general.bat') { $Strategy = 'zapret-discord-youtube-2.0.0.toml' }
    # The same rule as the converter's file names: general (FAKE TLS AUTO).bat - general-fake-tls-auto.toml.
    else { $Strategy = ((($Bat -replace '\.bat$', '') -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLower() + '.toml') }
}

# The address a scenario went to, from the guest's lines: the probe prints it, so does gvcurl.
function Read-Targets([string[]]$Lines) {
    $map = @{}
    $scenario = ''
    foreach ($line in $Lines) {
        if ($line -match '^--- (.+?)( : .*)?$') { $scenario = $Matches[1] }
        elseif ($line -match '^\s+(target|gvcurl \S+) (\d+\.\d+\.\d+\.\d+)') { $map[$scenario] = $Matches[2] }
    }
    $map
}

# The local ports of the probes of Send-Probe.ps1: by them a flow is told from the guest's own traffic.
$probePorts = @{
    'quic-one' = 47001; 'quic-two' = 47002; 'quic-unlisted' = 47003; 'discord-voice' = 47004
    'tcp-any' = 47005; 'udp-any' = 47006; 'tls-two' = 47007; 'tcp-many' = 47008
}

# What compare.py needs to pick the flows of a probe out of a capture.
function Compare-Args([string]$Scenario, [string]$Target) {
    $parts = $Scenario -split '\|'
    $extra = @()
    if ($parts[0] -eq 'probe') {
        if ('quic-one', 'quic-two', 'quic-unlisted', 'discord-voice', 'udp-any' -contains $parts[1]) { $extra += '--udp' }
        if ($probePorts[$parts[1]]) { $extra += @('--sport', "$($probePorts[$parts[1]])") }
        elseif ($Target) { $extra += @('--server', $Target) }
    }
    elseif ($parts[0] -eq 'curl') { $extra += @('--sni', ([uri]$parts[1]).Host) }
    elseif ($Target) { $extra += @('--server', $Target) }
    $extra
}

$originalTargets = @{}
$engineTargets = @{}
# The name of a scenario's files: gvfind makes no capture.
$byLabel = @{}
$index = 0
foreach ($scenario in $Scenarios) {
    $parts = $scenario -split '\|'
    if ($parts[0] -eq 'gvfind') { continue }
    $index++
    $byLabel[(Get-ScenarioLabel $index $parts)] = $scenario
}

if ($Side -eq 'baseline') {
    '=== baseline: the same probes with no interceptor'
    In-Guest {
        Get-Process -Name rabz, winws, winws2 -ErrorAction SilentlyContinue | Stop-Process -Force
        & sc.exe stop WinDivert 2>&1 | Out-Null
    }
    $gv = $null
    foreach ($scenario in $Scenarios | Where-Object { $_ -eq 'gvfind' }) {
        $gv = Find-GooglevideoHost
        "--- gvfind : $(if ($gv) { $gv.host } else { 'googlevideo host not found in the page' })"
    }
    foreach ($pass in 1, 2) {
        In-Guest { Remove-Item -LiteralPath C:\Share\*.pcapng -Force -ErrorAction SilentlyContinue }
        foreach ($label in ($byLabel.Keys | Sort-Object)) {
            $parts = $byLabel[$label] -split '\|'
            "--- pass $pass : $($byLabel[$label])"
            foreach ($line in @(Invoke-Scenario -Kind $parts[0] -Parts $parts -Label $label -Gv $gv)) { "  $line" }
        }
        Get-ShareFiles (Join-Path $Baseline "$pass") @('.pcapng')
    }
    "baseline captures in $Baseline\1 and $Baseline\2"
    exit 0
}
if ($Side -eq 'compare') {
    # The addresses of the probes - from the saved lines of both sides.
    $originalTargets = Read-Targets @(Get-Content -LiteralPath (Join-Path $originalDir 'host.log') -Encoding UTF8)
    $engineTargets = Read-Targets @(Get-Content -LiteralPath (Join-Path $engineDir 'host.log') -Encoding UTF8)
}
if ($Side -in 'both', 'original') {
    '=== original'
    $capture = @{ VmName = $VmName; Bundle = $Bundle; Bat = $Bat; Scenarios = $Scenarios; Out = $Out; Name = 'original'; GuestRoot = $GuestRoot }
    if ($YoutubeWs) { $capture.YoutubeWs = $YoutubeWs }
    if ($GameFilter) { $capture.GameFilter = $GameFilter }
    if ($Ipset) { $capture.Ipset = $Ipset }
    $log = @(& (Join-Path $PSScriptRoot 'Capture-Original.ps1') @capture)
    [IO.File]::WriteAllText((Join-Path $originalDir 'host.log'), ($log -join "`n"), (New-Object Text.UTF8Encoding $false))
    $log | Where-Object { $_ -match '^---|exit|target|STOP' } | ForEach-Object { "  $_" }
    $originalTargets = Read-Targets $log
}

if ($Side -in 'both', 'engine') {
    '=== engine'
    if (-not (In-Guest { param($a) Test-Path -LiteralPath (Join-Path $a.folder 'rabz.exe') } @{ folder = $EngineFolder })) {
        throw "The archive is not unpacked in the guest: $EngineFolder (run Test-Archive.ps1)"
    }
    In-Guest {
        Get-Process -Name rabz, winws, winws2 -ErrorAction SilentlyContinue | Stop-Process -Force
        & sc.exe stop WinDivert 2>&1 | Out-Null
        Remove-Item -LiteralPath C:\Share\*.pcapng, C:\Share\*.log -Force -ErrorAction SilentlyContinue
    }
    # A strategy file of the host goes into the archive's strategies folder.
    if (Test-Path -LiteralPath $Strategy -PathType Leaf) {
        $Strategy = (Resolve-Path -LiteralPath $Strategy).Path
        Use-Share {
            param($remote)
            Copy-Item -LiteralPath $Strategy -Destination $remote -Force
        } | Out-Null
        $Strategy = Split-Path -Leaf $Strategy
        In-Guest {
            param($a)
            Move-Item -LiteralPath "C:\Share\$($a.name)" -Destination (Join-Path $a.folder "strategies\$($a.name)") -Force
        } @{ folder = $EngineFolder; name = $Strategy }
    }
    if (-not (In-Guest { param($a) Test-Path -LiteralPath (Join-Path $a.folder "strategies\$($a.name)") } @{ folder = $EngineFolder; name = $Strategy })) {
        throw "The archive has no strategy $Strategy (rebuild it or pass -Strategy <file on the host>)"
    }
    "strategy: $Strategy"

    # The engine lives until --duration runs out: that is when it prints its totals.
    # The scenarios take up to 10 s each, pauses and capture work included.
    $seconds = @($Scenarios | Where-Object { $_ -notmatch '^gvfind' }).Count * 10 + 20
    $started = In-Guest {
        param($a)
        foreach ($log in 'out.log', 'err.log') { Remove-Item -LiteralPath (Join-Path $a.folder $log) -Force -ErrorAction SilentlyContinue }
        $process = Start-Process -FilePath (Join-Path $a.folder 'rabz.exe') `
            -ArgumentList @('run', '--strategy', "strategies\$($a.strategy)", '--duration', "$($a.seconds)", '--log-level', 'debug') `
            -WorkingDirectory $a.folder -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $a.folder 'out.log') -RedirectStandardError (Join-Path $a.folder 'err.log')
        Start-Sleep -Seconds 3
        $process.Refresh()
        "rabz pid $($process.Id), exited: $($process.HasExited)"
        if ($process.HasExited) {
            "exit code: $($process.ExitCode)"
            Get-Content -LiteralPath (Join-Path $a.folder 'out.log'), (Join-Path $a.folder 'err.log') -Encoding UTF8 -ErrorAction SilentlyContinue |
                Select-Object -Last 25
        }
    } @{ folder = $EngineFolder; strategy = $Strategy; seconds = $seconds }
    $started | ForEach-Object { "  $_" }
    if ($started -match 'exited: True') { throw 'rabz did not start' }

    $log = New-Object System.Collections.Generic.List[string]
    try {
        $index = 0
        $gv = $null
        foreach ($scenario in $Scenarios) {
            $parts = $scenario -split '\|'
            if ($parts[0] -eq 'gvfind') {
                $gv = Find-GooglevideoHost
                $log.Add("--- gvfind : $(if ($gv) { $gv.host } else { 'googlevideo host not found in the page' })")
                continue
            }
            $index++
            $label = Get-ScenarioLabel $index $parts
            $log.Add("--- $scenario")
            foreach ($line in @(Invoke-Scenario -Kind $parts[0] -Parts $parts -Label $label -Gv $gv)) { $log.Add("  $line") }
        }
    } finally {
        $finished = In-Guest {
            param($a)
            $deadline = (Get-Date).AddSeconds($a.timeout)
            while ((Get-Process -Name rabz -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            if (Get-Process -Name rabz -ErrorAction SilentlyContinue) { Stop-Process -Name rabz -Force; 'rabz was still running: stopped' }
            else { 'rabz stopped by itself' }
            pktmon stop 2>&1 | Out-Null
            pktmon filter remove 2>&1 | Out-Null
            foreach ($name in 'out.log', 'err.log') {
                if (Test-Path -LiteralPath (Join-Path $a.folder $name)) { Copy-Item -LiteralPath (Join-Path $a.folder $name) -Destination "C:\Share\$name" -Force }
            }
        } @{ folder = $EngineFolder; timeout = $seconds + 30 }
        $finished | ForEach-Object { $log.Add("  $_") }
        Get-ShareFiles $engineDir
    }
    [IO.File]::WriteAllText((Join-Path $engineDir 'host.log'), ($log -join "`n"), (New-Object Text.UTF8Encoding $false))
    $log | Where-Object { $_ -match '^---|exit|target|stopped|still running' } | ForEach-Object { "  $_" }
    $engineTargets = Read-Targets $log
    if (Test-Path -LiteralPath (Join-Path $engineDir 'out.log')) {
        '--- engine totals'
        Get-Content -LiteralPath (Join-Path $engineDir 'out.log') -Encoding UTF8 |
            Where-Object { $_ -notmatch '^\s+\d' -and $_.Trim() } | Select-Object -Last 12 | ForEach-Object { "  $_" }
    }
}

if ($Side -in 'original', 'engine') { exit 0 }

# === the two captures, probe by probe
'=== comparison'
$guestIp = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
$compare = Join-Path $repo 'stand\wire\compare.py'
$report = New-Object System.Collections.Generic.List[string]
$same, $different, $missing, $unchecked = 0, 0, 0, 0
foreach ($label in ($byLabel.Keys | Sort-Object)) {
    $scenario = $byLabel[$label]
    $report.Add("--- $label.pcapng")
    $engineFile = Join-Path $engineDir "$label.pcapng"
    if (-not (Test-Path -LiteralPath (Join-Path $originalDir "$label.pcapng")) -or -not (Test-Path -LiteralPath $engineFile)) {
        $report.Add("  no capture: $(if (Test-Path -LiteralPath (Join-Path $originalDir "$label.pcapng")) { 'engine' } else { 'original' })")
        $missing++
        continue
    }
    $target = $originalTargets[$scenario]
    if (-not $target) { $target = $engineTargets[$scenario] }
    $pythonArgs = @('-I', '-X', 'utf8', $compare, (Join-Path $originalDir "$label.pcapng"), $engineFile, $guestIp) +
        (Compare-Args $scenario $target) + @('--blobs', (Join-Path $Bundle 'bin'))
    $base1, $base2 = (Join-Path $Baseline "1\$label.pcapng"), (Join-Path $Baseline "2\$label.pcapng")
    if ((Test-Path -LiteralPath $base1) -and (Test-Path -LiteralPath $base2)) {
        $pythonArgs += @('--base1', $base1, '--base2', $base2)
    } else {
        $report.Add('  no baseline captures (-Side baseline): the layout and the whole templates are compared')
    }
    $lines = @(& python @pythonArgs 2>&1 | ForEach-Object { "$_" })
    foreach ($line in $lines) { $report.Add($line) }
    # 0 - the same, 1 - different, 2 - the same layout, but the payloads were not fully checked.
    if ($LASTEXITCODE -eq 0) { $same++ } elseif ($LASTEXITCODE -eq 1) { $different++ } else { $unchecked++ }
}
$report.Add("RESULT: same $same, different $different, no capture $missing, payload not checked $unchecked ($($byLabel.Count) probes)")
[IO.File]::WriteAllText((Join-Path $Out 'compare.txt'), ($report -join "`n"), (New-Object Text.UTF8Encoding $false))
$report | ForEach-Object { $_ }
