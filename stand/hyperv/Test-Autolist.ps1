# Test-Autolist.ps1 - the detector and the autolist on a real blocked host.
#
# The hosts that the provider blocks and that are in no list of the strategy
# are requested three times each: every attempt fails, the detector counts the
# series and puts the host into the autolist; the next attempt already gets the
# effect of the profile that keeps the autolist.
#
# A failure is visible to the detector only as a repeated request (the answer
# never comes), an RST at the start of the connection or a foreign redirect.
# A host whose request is acknowledged and then swallowed (x.com on this
# provider) gives no signal at all - neither rabz nor the original can list it.
# Such candidates are skipped with a note and the next one is taken.
#
# The strategy is the autolist copy of the bundle's nine profiles (made by
# Install-EngineInGuest.ps1): the profile "domain" keeps the autolist and gets
# every TCP flow on ports 80 and 443, so flows to hosts outside the lists are
# watched.
#
# Needs the administrator's PowerShell on the host. Plain ASCII: PowerShell 5.1.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Strategy = 'C:\rabz\strategies\autolist.toml',
    [string[]]$Candidates = @(
        'https://twitter.com', 'https://www.instagram.com', 'https://www.facebook.com', 'https://meduza.io',
        'https://www.bbc.com', 'https://navalny.com', 'https://www.zerkalo.io', 'https://x.com'
    ),
    [string]$BlockedHost = '',
    [int]$Attempts = 3,
    [int]$TimeoutSec = 12,
    [int]$Seconds = 0
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
Write-RunCmd

# One HTTPS request: exit code, HTTP code, the server's address, timings (WebProbe.ps1).
function Once([string]$Url, [int]$Timeout) {
    (In-Guest {
        param($a)
        . C:\rabz\WebProbe.ps1
        $p = Get-WebProbe -Url $a.url -TimeoutSec $a.timeout
        "{0}  exit {1}  {2:000} ip={3} tls={4}ms total={5}ms" -f $a.url, $p.Exit, $p.Code, $p.Ip, $p.TlsMs, $p.TotalMs
    } @{ url = $Url; timeout = $Timeout }) -join ' '
}

function Attempts([string]$Url, [int]$Count, [int]$Timeout) {
    In-Guest {
        param($a)
        . C:\rabz\WebProbe.ps1
        for ($i = 0; $i -lt $a.n; $i++) {
            $p = Get-WebProbe -Url $a.url -TimeoutSec $a.timeout
            "{0}  attempt {1}  exit {2}  {3:000} ip={4} tls={5}ms total={6}ms" -f $a.url, ($i + 1), $p.Exit, $p.Code, $p.Ip, $p.TlsMs, $p.TotalMs
        }
    } @{ url = $Url; n = $Count; timeout = $Timeout } | ForEach-Object { "  $_" }
}

function InAutolist([string]$Name) {
    ((In-Guest {
        param($a)
        $lines = @(Get-Content -LiteralPath C:\rabz\lists\list-auto.txt -ErrorAction SilentlyContinue)
        @($lines | Where-Object { $_ -eq $a.host }).Count
    } @{ host = $Name }) -join '') -eq '1'
}

# 1. Blocked hosts outside the lists: from the guest without the engine.
In-Guest { Remove-Item -LiteralPath C:\rabz\lists\list-auto.txt -ErrorAction SilentlyContinue }
$blocked = @()
if ($BlockedHost) {
    $blocked = @($BlockedHost)
} else {
    '--- which candidates are blocked (guest without the engine)'
    foreach ($candidate in $Candidates) {
        $r = Once $candidate 8
        "  $r"
        if ($r -match 'exit \d+\s+000') { $blocked += ([uri]$candidate).Host }
        if ($blocked.Count -ge 3) { break }
    }
    if (-not $blocked) { throw 'no candidate is blocked from the guest: the detector cannot be shown' }
    "blocked: $($blocked -join ', ')"
}
foreach ($name in $blocked) {
    "in the hostlists of the bundle? " + $name + ': ' + ((In-Guest {
        param($a)
        $hits = @()
        foreach ($list in 'list-general.txt', 'list-general-user.txt', 'list-google.txt') {
            $text = Get-Content -LiteralPath "C:\rabz\lists\$list" -ErrorAction SilentlyContinue
            if ($text -match ('(?im)^\^?' + [regex]::Escape($a.host) + '(\||$)')) { $hits += $list }
        }
        if ($hits) { $hits -join ', ' } else { 'no' }
    } @{ host = $name }) -join '')
}

# 2. Under the engine: a series of failing attempts to each blocked host; the
#    first host that gives the detector its signal lands in the autolist.
$seconds = if ($Seconds) { $Seconds } else { [Math]::Min(600, $blocked.Count * $Attempts * $TimeoutSec + 40) }
"--- engine with the autolist strategy for $seconds s"
Start-And-Check "--strategy $Strategy" $seconds
Start-Sleep -Seconds 2
$listed = ''
try {
    foreach ($name in $blocked) {
        "--- $Attempts attempts to $name"
        Attempts "https://$name" $Attempts $TimeoutSec
        Start-Sleep -Seconds 1
        if (InAutolist $name) {
            "  $name is in the autolist file: C:\rabz\lists\list-auto.txt"
            $listed = $name
            break
        }
        "  $name gave the detector no signal (the request is acknowledged and swallowed): not detectable, next host"
    }
} finally {
    if ($listed) {
        "--- the next attempt to $listed - already with the effect of the profile that keeps the autolist:"
        Attempts "https://$listed" 1 $TimeoutSec
        Start-Sleep -Seconds 1
    }
    Wait-Engine ($seconds + 15) | ForEach-Object { "  $_" }
}

# 3. The log and the counters.
In-Guest { Get-Content -LiteralPath C:\rabz\out.log -Encoding UTF8 } | Out-File -FilePath E:\VMs\scratch\guest-log.txt -Encoding utf8
In-Guest { Get-Content -LiteralPath C:\rabz\err.log -Encoding UTF8 } | Out-File -FilePath E:\VMs\scratch\guest-err.txt -Encoding utf8
# The engine writes in Russian; the beginnings of its lines are spelled with
# Unicode escapes so that this file stays plain ASCII.
function Word([int[]]$Codes) { -join ($Codes | ForEach-Object { [char]$_ }) }
$pattern = @(
    (Word 0x430, 0x432, 0x442, 0x43E, 0x43B, 0x438, 0x441, 0x442),           # the autolist lines and events
    (Word 0x412, 0x441, 0x435, 0x433, 0x43E),                                 # the totals
    (Word 0x421, 0x431, 0x43E, 0x440, 0x43A, 0x430),                           # the assembly line
    (Word 0x414, 0x435, 0x442, 0x435, 0x43A, 0x442, 0x43E, 0x440),             # the detector line
    (Word 0x417, 0x430, 0x43F, 0x440, 0x43E, 0x441, 0x43E, 0x432)              # requests by profile
) | ForEach-Object { "^$_" }
Get-Content -LiteralPath E:\VMs\scratch\guest-log.txt -Encoding utf8 |
    Where-Object { $_ -match ($pattern -join '|') } | ForEach-Object { "  $_" }
$err = Get-Content -LiteralPath E:\VMs\scratch\guest-err.txt -Encoding utf8
if ($err) { '--- stderr:'; $err | ForEach-Object { "  $_" } }
if (-not $listed) { 'RESULT: no blocked host gave the detector a signal' } else { "RESULT: $listed added to the autolist" }
