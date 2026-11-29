# Test-Strategies.ps1 - the tester over several strategies of the archive in the
# guest: does each strategy start and open the targets. The archive must be
# unpacked in the guest already (Test-Archive.ps1); nothing may be running
# there - the script stops the engine and the service first.
#
# A short target list keeps a run to seconds per strategy: a blocked target
# waits the whole timeout. The provider is not constant, so the table shows
# what worked at this minute, not what always works.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Folder = 'C:\rabz-archive\rabz',
    [string[]]$Strategies = @(
        'zapret-discord-youtube-1.10.4.toml', 'general.toml', 'general-simple-fake.toml',
        'general-alt.toml', 'general-alt3.toml', 'general-alt4.toml', 'general-alt5.toml',
        'general-alt7.toml', 'general-alt8.toml', 'general-alt9.toml',
        'general-fake-tls-auto.toml', 'general-fake-tls-auto-alt.toml', 'general-exp.toml'
    ),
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

# The engine writes in Russian; the line it prints at the start of a check is
# spelled with Unicode escapes so that this file stays plain ASCII.
$check = -join ([int[]](0x43F, 0x440, 0x43E, 0x432, 0x435, 0x440, 0x43A, 0x430, 0x20) | ForEach-Object { [char]$_ })

$failed = @()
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
}
''
if ($failed.Count) { "FAILED: $($failed -join ', ')" } else { "RESULT: all $($Strategies.Count) strategies started and ran the tester" }
