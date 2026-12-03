# Capture-Original.ps1 - the original of bundle 2.0.0 (winws2.exe) in the guest,
# started with the command of one strategy file, under capture: what it really
# sends. The service of the original on the host is not touched.
#
#   powershell -File Capture-Original.ps1 -Bundle <working copy of the bundle> `
#       -Bat 'general (ALT).bat' [-YoutubeWs disabled|ws-fake|ws-disorder|ws-disorder2] `
#       [-GameFilter all|tcp|udp|off] [-Ipset loaded|none|any] -Scenarios @(...)
#
# The command comes from tools/bundle2toml.py --command: the same parsing that
# converts the strategies for the engine. winws2 runs with --debug=@file, so the
# debug log shows what the Lua resolved. One capture per scenario; the captures,
# the logs and the debug log land in -Out\<name>.
#
# Scenarios (one capture each):
#   curl|<url>[|host:port:ip]   curl GET from the guest; the third part goes to
#                               --resolve, so the name on the wire is <host>
#   probe|<name>|<host-or-ip>   a probe of Send-Probe.ps1 from the guest:
#                               quic-one, quic-two, quic-unlisted, discord-voice,
#                               tcp-any, udp-any, tls-two
#   gvfind                      a real *.googlevideo.com host from a watch page,
#                               taken on the host (the strategy under test can block
#                               YouTube in the guest itself); makes no capture
#   gvcurl                      GET https://<found host>/videoplayback from the guest
#   pause|<seconds>             nothing, just that long under capture
#
# -GameFilter and -Ipset change the working copy of the bundle the way the menu
# of service.bat does: utils\game_filter.enabled and lists\ipset-all.txt. Pass a
# copy, not the unpacked release. Plain ASCII.

param(
    [string]$VmName = 'WinDivert-Test',
    [Parameter(Mandatory)][string]$Bundle,
    [string]$Bat = 'general.bat',
    [string]$YoutubeWs = '',
    [string]$GameFilter = '',
    [string]$Ipset = '',
    [string[]]$Scenarios = @(),
    [string]$GuestRoot = 'C:\zapret2',
    [int]$Component = 17,
    [string]$Out = 'E:\VMs\scratch\zapret2',
    [string]$Name = ''
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Bundle = (Resolve-Path -LiteralPath $Bundle).Path
if (-not $Name) { $Name = ($Bat -replace '\.bat$', '') -replace '[^A-Za-z0-9]+', '-' }
$dir = Join-Path $Out $Name
New-Item -ItemType Directory -Force -Path $dir | Out-Null

# 1. The bundle the way the menu of service.bat would have it.
$flag = Join-Path $Bundle 'utils\game_filter.enabled'
if ($GameFilter -eq 'off') {
    Remove-Item -LiteralPath $flag -Force -ErrorAction SilentlyContinue
} elseif ($GameFilter) {
    New-Item -ItemType Directory -Force -Path (Split-Path $flag) | Out-Null
    Set-Content -LiteralPath $flag -Encoding ASCII -Value @("mode=$GameFilter", 'tcp=1024-65535', 'udp=1024-65535')
}
$ipsetFile = Join-Path $Bundle 'lists\ipset-all.txt'
$ipsetBackup = "$ipsetFile.backup"
switch ($Ipset) {
    'loaded' { Copy-Item -LiteralPath $ipsetBackup -Destination $ipsetFile -Force }
    'none' { Set-Content -LiteralPath $ipsetFile -Encoding ASCII -Value '203.0.113.113/32' }
    'any' { Set-Content -LiteralPath $ipsetFile -Encoding ASCII -Value '' }
}
# The user's lists: service.bat (:load_user_lists) creates them at the first start.
$userLists = @{
    'ipset-exclude-user.txt' = '203.0.113.113/32'
    'list-general-user.txt' = "# Never leave this file empty`ndomain.example.abc"
    'list-exclude-user.txt' = 'domain.example.abc'
}
foreach ($list in $userLists.Keys) {
    $path = Join-Path $Bundle "lists\$list"
    if (-not (Test-Path -LiteralPath $path)) { Set-Content -LiteralPath $path -Encoding ASCII -Value $userLists[$list] }
}

# 2. The command of the strategy - the converter's reading of the bat file.
$tool = @('-I', '-X', 'utf8', (Join-Path $repo 'tools\bundle2toml.py'), '--bundle', $Bundle, '--command', $Bat, '--root', $GuestRoot)
if ($YoutubeWs) { $tool += @('--youtube-ws', $YoutubeWs) }
$command = (& python @tool | Out-String).Trim()
if ($LASTEXITCODE -or -not $command) { throw "bundle2toml.py could not read $Bat" }
[IO.File]::WriteAllText((Join-Path $dir 'command.txt'), $command, (New-Object Text.UTF8Encoding $false))
"winws2.exe $command" | ForEach-Object { "command: $($_.Substring(0, [Math]::Min(200, $_.Length)))..." }

# 3. The bundle goes to the guest through the shared folder.
$guestIp = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $guestIp) { throw "The guest of '$VmName' has no IPv4 address yet" }
$remote = "\\$guestIp\Share"
net use $remote '' /user:Admin | Out-Null
try {
    $stage = "$remote\zapret2"
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    foreach ($sub in 'bin', 'lists', 'lua', 'utils') {
        Copy-Item -LiteralPath (Join-Path $Bundle $sub) -Destination $stage -Recurse -Force
    }
    Copy-Item -LiteralPath (Join-Path $Bundle $Bat) -Destination $stage -Force
} finally {
    net use $remote /delete | Out-Null
}

$placed = In-Guest {
    param($a)
    Get-Process -Name rabz, winws, winws2 -ErrorAction SilentlyContinue | Stop-Process -Force
    & sc.exe stop WinDivert 2>&1 | Out-Null
    Start-Sleep -Milliseconds 500
    $stage = 'C:\Share\zapret2'
    if (Test-Path -LiteralPath "$($a.root)\bin\winws2.exe") {
        # bin stays: the driver file is locked while the driver is loaded.
        foreach ($sub in 'lists', 'lua', 'utils') {
            Remove-Item -LiteralPath "$($a.root)\$sub" -Recurse -Force
            Move-Item -LiteralPath "$stage\$sub" -Destination "$($a.root)\$sub"
        }
        Move-Item -LiteralPath "$stage\$($a.bat)" -Destination "$($a.root)\$($a.bat)" -Force
        Remove-Item -LiteralPath $stage -Recurse -Force
    } else {
        if (Test-Path -LiteralPath $a.root) { Remove-Item -LiteralPath $a.root -Recurse -Force }
        Move-Item -LiteralPath $stage -Destination $a.root
    }
    & netsh interface tcp set global timestamps=enabled 2>&1 | Out-Null
    Remove-Item -LiteralPath C:\Share\*.pcapng, C:\Share\*.log -Force -ErrorAction SilentlyContinue
    "placed: $((Get-ChildItem -LiteralPath "$($a.root)\bin" -File).Count) files in bin, ipset-all.txt $((Get-Content -LiteralPath "$($a.root)\lists\ipset-all.txt" | Measure-Object -Line).Lines) lines"
} @{ root = $GuestRoot; bat = $Bat }
$placed | ForEach-Object { "  $_" }

# 4. The original starts with the debug log in a file.
$started = In-Guest {
    param($a)
    $root = $a.root
    Remove-Item -LiteralPath "$root\out.log", "$root\err.log", "$root\debug.log" -Force -ErrorAction SilentlyContinue
    $process = Start-Process -FilePath "$root\bin\winws2.exe" -ArgumentList $a.command -WorkingDirectory "$root\bin" `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput "$root\out.log" -RedirectStandardError "$root\err.log"
    Start-Sleep -Seconds 3
    $process.Refresh()
    "winws2 pid $($process.Id), exited: $($process.HasExited)"
    if ($process.HasExited) {
        "exit code: $($process.ExitCode)"
        Get-Content -LiteralPath "$root\out.log", "$root\err.log" -ErrorAction SilentlyContinue | Select-Object -Last 25
    }
} @{ root = $GuestRoot; command = "$command --debug=@$GuestRoot\debug.log" }
$started | ForEach-Object { "  $_" }
if ($started -match 'exited: True') { throw 'winws2 did not start' }

try {
    # 5. One scenario - one capture.
    $index = 0
    $gv = $null
    foreach ($scenario in $Scenarios) {
        $parts = $scenario -split '\|'
        if ($parts[0] -eq 'gvfind') {
            # Taken on the host: the strategy under test can block YouTube in the guest.
            $page = & curl.exe -s -m 25 'https://www.youtube.com/watch?v=dQw4w9WgXcQ' 2>&1 | Out-String
            $found = [regex]::Match($page, 'https://([a-z0-9\-]+\.googlevideo\.com)/videoplayback')
            if ($found.Success) {
                $gv = @{ host = $found.Groups[1].Value; ip = '' }
                "--- gvfind : $($gv.host)"
            } else {
                "--- gvfind : googlevideo host not found in the page ($($page.Length) chars)"
            }
            continue
        }
        $index++
        $label = '{0:d2}-{1}' -f $index, (($parts -join '_') -replace '[^A-Za-z0-9._-]', '_')
        "--- $scenario"
        $lines = In-Guest {
            param($a)
            pktmon stop 2>&1 | Out-Null
            pktmon filter remove 2>&1 | Out-Null
            foreach ($port in 443, 80, 8080, 50001, 12345) { pktmon filter add "p$port" -p $port 2>&1 | Out-Null }
            Remove-Item -LiteralPath C:\cap.etl -Force -ErrorAction SilentlyContinue
            pktmon start --capture --comp $a.comp --pkt-size 0 -f C:\cap.etl 2>&1 | Out-Null
            $out = @()
            switch ($a.kind) {
                'curl' {
                    $extra = @()
                    if ($a.parts.Count -ge 3 -and $a.parts[2]) { $extra = @('--resolve', $a.parts[2]) }
                    $url = $a.parts[1]
                    & curl.exe -s -o NUL -m 12 @extra $url 2>&1 | Out-Null
                    $out += "curl exit $LASTEXITCODE"
                }
                'gvcurl' {
                    $gvHost = $a.gv.host
                    $gvIp = (Resolve-DnsName $gvHost -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
                    & curl.exe -s -o NUL -m 12 --resolve "$($gvHost):443:$gvIp" "https://$gvHost/videoplayback" 2>&1 | Out-Null
                    $out += "gvcurl $gvHost $gvIp exit $LASTEXITCODE"
                }
                'probe' {
                    $ip = $a.parts[2]
                    if ($ip -notmatch '^\d+\.\d+\.\d+\.\d+$') {
                        $ip = (Resolve-DnsName $ip -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
                    }
                    $out += & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\rabz\send-probe.ps1 `
                        -Probe $a.parts[1] -Ip $ip -Dir C:\rabz\fixtures 2>&1
                    $out += "target $ip"
                }
                'pause' { Start-Sleep -Seconds ([int]$a.parts[1]) }
                default { throw "unknown scenario '$($a.kind)'" }
            }
            Start-Sleep -Milliseconds 800
            pktmon stop 2>&1 | Out-Null
            pktmon etl2pcap C:\cap.etl -o "C:\Share\$($a.label).pcapng" 2>&1 | Out-Null
            Remove-Item -LiteralPath C:\cap.etl -Force -ErrorAction SilentlyContinue
            $out
        } @{ kind = $parts[0]; parts = $parts; comp = $Component; label = $label; gv = $gv }
        $lines | ForEach-Object { "  $_" }
    }
} finally {
    # 6. The original stops; the logs go to the host.
    $stopped = In-Guest {
        param($a)
        Get-Process -Name winws2 -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Milliseconds 500
        pktmon stop 2>&1 | Out-Null
        pktmon filter remove 2>&1 | Out-Null
        foreach ($log in 'out.log', 'err.log', 'debug.log') {
            if (Test-Path -LiteralPath "$($a.root)\$log") { Copy-Item -LiteralPath "$($a.root)\$log" -Destination "C:\Share\$log" -Force }
        }
        'winws2 stopped'
    } @{ root = $GuestRoot }
    $stopped | ForEach-Object { "  $_" }
    net use $remote '' /user:Admin | Out-Null
    try {
        Get-ChildItem -LiteralPath $remote -File | Where-Object { $_.Extension -in '.pcapng', '.log', '.txt' } |
            Copy-Item -Destination $dir -Force
        Get-ChildItem -LiteralPath $remote -File | Where-Object { $_.Extension -in '.pcapng', '.log', '.txt' } | Remove-Item -Force
    } finally {
        net use $remote /delete | Out-Null
    }
}
"guest $guestIp"
"files in $dir"
Get-ChildItem -LiteralPath $dir -File | ForEach-Object { "  {0,10}  {1}" -f $_.Length, $_.Name }
