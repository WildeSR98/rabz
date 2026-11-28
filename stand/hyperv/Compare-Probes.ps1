# Compare-Probes.ps1 - the original on the host against rabz in the guest,
# probe by probe: the same probe is sent from both machines and what left the
# machine is captured on the host's physical NIC.
#
#   quic-one        QUIC Initial with a ClientHello for a listed host, one packet
#   quic-two        the same in two packets, host name in the tail (as browsers do)
#   quic-unlisted   QUIC Initial with a ClientHello for a host outside the lists
#   discord-voice   Discord address discovery request to a voice port
#   tcp-any         four garbage segments over TCP to a high port of an ipset address
#   udp-any         five garbage datagrams to a high port of an ipset address
#
# The guest runs the strategy with all the profiles of the bundle (nine.toml,
# put there by Install-EngineInGuest.ps1). The captures stay in -Out: they hold
# the machine's other traffic too, so they are not for the repository.
#
# Needs the administrator's PowerShell on the host.

param(
    [string]$VmName = 'WinDivert-Test',
    [string[]]$Probes = @('quic-one', 'quic-two', 'quic-unlisted', 'discord-voice', 'tcp-any', 'udp-any', 'tls-two'),
    # An address of discord.com: listed in the hostlist, outside the ipset.
    [string]$DiscordIp = '',
    # An address from ipset-all that accepts TCP on 8080 (Cloudflare does).
    [string]$IpsetIp = '',
    [string]$Strategy = 'C:\rabz\strategies\nine.toml',
    [string]$Bundle = '',
    [string]$FixturesDir = '',
    [string]$Out = 'E:\VMs\probes'
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$blobs = Join-Path $Out 'blobs'

if (-not $Bundle) {
    $running = Get-CimInstance Win32_Process -Filter "Name='winws.exe' OR Name='winws2.exe'" | Select-Object -First 1
    # The path of a process running as administrator is not readable without rights.
    if ($running -and $running.ExecutablePath) { $Bundle = Split-Path -Parent (Split-Path -Parent $running.ExecutablePath) }
}
if (-not $Bundle) { throw 'Pass -Bundle <folder with bin and lists>.' }
if (-not $DiscordIp) { $DiscordIp = @(Resolve-DnsName discord.com -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress }
if (-not $IpsetIp) { $IpsetIp = @(Resolve-DnsName speed.cloudflare.com -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress }
if (-not $FixturesDir) { $FixturesDir = Join-Path $Out 'fixtures' }

New-Item -ItemType Directory -Force -Path $Out, $blobs | Out-Null
if (-not @(Get-ChildItem $blobs -File).Count) {
    Get-ChildItem (Join-Path $Bundle 'bin') -Filter *.bin | Copy-Item -Destination $blobs
}
if (-not @(Get-ChildItem $FixturesDir -File -ErrorAction SilentlyContinue).Count) {
    Push-Location $repo
    try { cargo run --release --features testutil --example fixtures -- $FixturesDir | Out-Null } finally { Pop-Location }
}

# The host's own address on the physical adapter: the one that reaches the guest.
$guestIp = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
$hostIp = @(Find-NetRoute -RemoteIPAddress $guestIp | Where-Object { $_.IPAddress -match '^\d+\.\d+\.\d+\.\d+$' } |
    Select-Object -First 1).IPAddress
"host $hostIp, guest $guestIp, discord $DiscordIp, ipset target $IpsetIp"
if ($DiscordIp -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $IpsetIp -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw 'no addresses resolved' }

function Capture([string]$Name, [scriptblock]$Send) {
    $etl = Join-Path $Out "$Name.etl"
    $pcap = Join-Path $Out "$Name.pcapng"
    Remove-Item -LiteralPath $etl, $pcap -Force -ErrorAction SilentlyContinue
    pktmon start --capture --comp 188 --pkt-size 0 -f $etl | Out-Null
    try { & $Send | Out-Null } finally { pktmon stop | Out-Null }
    pktmon etl2pcap $etl -o $pcap | Out-Null
    Remove-Item -LiteralPath $etl -Force
    $pcap
}

# The engine lives until --duration runs out; that is when it prints its totals.
$analyzer = Join-Path $repo 'stand\wire\probes.py'
# Local ports of the probes - the same on both machines (see Send-Probe.ps1).
$ports = @{
    'quic-one' = 47001; 'quic-two' = 47002; 'quic-unlisted' = 47003;
    'discord-voice' = 47004; 'tcp-any' = 47005; 'udp-any' = 47006; 'tls-two' = 47007
}
$seconds = $Probes.Count * 15 + 30
Start-And-Check "--strategy $Strategy" $seconds
try {
    foreach ($probe in $Probes) {
        $target = if ($probe -match '^(tcp|udp)-any$') { $IpsetIp } else { $DiscordIp }
        $port = $ports[$probe]
        ''
        "=== $probe -> $target : $port"
        '--- original (host)'
        $pcap = Capture "$probe-original" { & (Join-Path $PSScriptRoot 'Send-Probe.ps1') -Probe $probe -Ip $target -Dir $FixturesDir }
        python -I "$analyzer" $pcap $hostIp $target $blobs --sport $port
        '--- rabz (guest)'
        $pcap = Capture "$probe-rabz" {
            In-Guest {
                param($a)
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\rabz\send-probe.ps1 -Probe $a.probe -Ip $a.ip -Dir C:\rabz\fixtures
            } @{ probe = $probe; ip = $target }
        }
        python -I "$analyzer" $pcap $guestIp $target $blobs --dedupe --sport $port
    }
} finally {
    Wait-Engine ($seconds + 15) | ForEach-Object { "  $_" }
    Show-Totals | ForEach-Object { "  $_" }
}
