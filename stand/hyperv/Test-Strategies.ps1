# Test-Strategies.ps1 - the tester over several strategies of the archive in the
# guest: does each strategy start and open the targets. The archive must be
# unpacked in the guest already (Test-Archive.ps1); nothing may be running
# there - the script stops the engine and the service first.
#
# Without -Strategies every strategy of the archive goes, in name order.
#
# A short target list keeps a run to seconds per strategy: a blocked target
# waits the whole timeout. The tester makes three probes per address (HTTP/1.1,
# TLS 1.2, TLS 1.3), so one strategy takes up to nine timeouts. The provider is
# not constant, so the table shows what worked at this minute, not what always
# works. In the end the script repeats the tester's own count for every
# strategy: how many targets opened by all three probes.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Folder = 'C:\rabz-archive\rabz',
    [string[]]$Strategies = @(),
    [string]$Targets = 'short-targets.txt',
    [int]$Attempts = 1,
    [int]$TimeoutSec = 6
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'

In-Guest {
    Get-Process -Name rabz -ErrorAction SilentlyContinue | Stop-Process -Force
    & sc.exe stop WinDivert 2>&1 | Out-Null
}

if (-not (In-Guest { param($a) Test-Path -LiteralPath $a.folder } @{ folder = $Folder })) {
    throw "The archive is not unpacked in the guest: $Folder (run Test-Archive.ps1)"
}
if (-not $Strategies) {
    $Strategies = @(In-Guest {
        param($a)
        Get-ChildItem -LiteralPath (Join-Path $a.folder 'strategies') -Filter *.toml | Sort-Object Name |
            ForEach-Object { $_.Name }
    } @{ folder = $Folder })
}

# The short target list goes next to the strategies.
$ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
$remote = "\\$ip\Share"
net use $remote '' /user:Admin | Out-Null
try {
    Set-Content -LiteralPath "$remote\short-targets.txt" -Encoding ASCII -Value @(
        'YouTubeWeb = "https://www.youtube.com"',
        'DiscordMain = "https://discord.com"',
        'Example = "https://example.com"'
    )
} finally {
    net use $remote /delete | Out-Null
}
In-Guest {
    param($a)
    Move-Item -LiteralPath "C:\Share\$($a.targets)" -Destination (Join-Path $a.folder $a.targets) -Force
} @{ folder = $Folder; targets = $Targets }

$run = {
    param($a)
    Set-Location -LiteralPath $a.folder
    # The engine writes UTF-8: that is how PowerShell must read its output.
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $out = & .\rabz.exe test --strategy (Join-Path 'strategies' $a.strategy) --no-baseline `
        --targets $a.targets --attempts $a.attempts --timeout $a.timeout 2>&1
    "exit $LASTEXITCODE"
    $out | ForEach-Object { "$_" }
}

# The engine writes in Russian; its lines are told apart by code points so that
# this file stays plain ASCII.
function Read-Russian([int[]]$Codes) {
    -join ($Codes | ForEach-Object { [char]$_ })
}
# The words the tester prints at the start of a check ("proverka", "check"),
# and at the start of its count ("luchshie po chislu", "best by the number"):
# "... of open targets: <strategies> - N of M".
$check = Read-Russian @(0x43F, 0x440, 0x43E, 0x432, 0x435, 0x440, 0x43A, 0x430, 0x20) + ' '
$best = Read-Russian @(0x41B, 0x443, 0x447, 0x448, 0x438, 0x435, 0x20, 0x43F, 0x43E, 0x20, 0x447, 0x438, 0x441, 0x43B, 0x443)

$failed = @()
$opened = @()
foreach ($strategy in $Strategies) {
    if (-not (In-Guest { param($a) Test-Path -LiteralPath (Join-Path $a.folder "strategies\$($a.strategy)") } `
            @{ folder = $Folder; strategy = $strategy })) {
        $failed += "$strategy (not in the archive)"
        "=== $strategy : not in the archive"
        continue
    }
    "=== $strategy"
    $lines = In-Guest $run @{ folder = $Folder; strategy = $strategy; targets = $Targets; attempts = $Attempts; timeout = $TimeoutSec }
    $lines | Where-Object { -not $_.StartsWith($check) } | ForEach-Object { "  $_" }
    if ($lines[0] -ne 'exit 0') { $failed += $strategy }
    $count = @($lines | Where-Object { $_.StartsWith($best) })
    if ($count.Count) { $opened += $count[0] }
}
''
if ($opened.Count) {
    'targets opened by all three probes, by the tester''s own count:'
    $opened | ForEach-Object { "  $_" }
}
''
if ($failed.Count) { "FAILED: $($failed -join ', ')" } else { "RESULT: all $($Strategies.Count) strategies started and ran the tester" }
