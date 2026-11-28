# Capture-Wire.ps1 - record on the host's physical NIC what the engine sends
# from the guest, for every engine setting against every listed host.
#
# The capture is read afterwards with ..\wire\flows.py:
#   python -I ..\wire\flows.py <out>\wire.pcapng <guest address> --dedupe www.youtube.com discord.com
# and put next to the same picture taken from the original on the host
# (the same pktmon commands, a request from the host, no --dedupe).
#
# The capture holds everything that passed the NIC on the port, including the
# host's own traffic: it is for the local check only, not for the repository.
#
# Needs the administrator's PowerShell on the host; the files must already be in
# C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string[]]$Listed = @('https://www.youtube.com', 'https://discord.com'),
    [string[]]$Settings = @(
        '--hostlist C:\rabz\lists\list-google.txt --fake C:\rabz\blobs\tls_clienthello_www_google_com.bin --repeats 8 --fake-ttl 0 --fooling ts --split-pos 1 --seqovl 681 --seqovl-pattern C:\rabz\blobs\tls_clienthello_www_google_com.bin --ip-id zero',
        '--hostlist C:\rabz\lists\list-general.txt --hostlist C:\rabz\lists\list-general-user.txt --fake C:\rabz\blobs\stun2.bin --fake C:\rabz\blobs\tls_clienthello_www_sferum_ru.bin --repeats 8 --fake-ttl 0 --fooling ts --split-pos 1 --seqovl 664 --seqovl-pattern C:\rabz\blobs\tls_clienthello_www_sferum_ru.bin'
    ),
    [int]$Rounds = 3,
    [string]$Out = 'E:\VMs\wire'
)

. (Join-Path $PSScriptRoot 'Guest.ps1')

$ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address" }
if (Test-EngineAlive) { Stop-Engine | Out-Null }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$etl = Join-Path $Out 'wire.etl'
$pcapng = Join-Path $Out 'wire.pcapng'
"guest address: $ip"

pktmon filter remove | Out-Null
pktmon filter add rabzwire -p 443 | Out-Null
pktmon start --capture --comp 188 --pkt-size 0 -f $etl | Out-Null
try {
    $number = 0
    # The engine lives until --duration runs out; that is when it prints its totals.
    $seconds = $Rounds * $Listed.Count * 10 + 15
    foreach ($setting in $Settings) {
        $number++
        "=== $number. $setting"
        Start-And-Check $setting $seconds
        for ($round = 1; $round -le $Rounds; $round++) {
            foreach ($url in $Listed) {
                In-Guest {
                    param($a)
                    $out = & curl.exe -s -o NUL -m 10 -w '%{http_code} ip=%{remote_ip} tls=%{time_appconnect}s' $a.url 2>&1
                    "{0,-26} exit {1}  {2}" -f $a.url, $LASTEXITCODE, ($out -join ' ')
                } @{ url = $url } | ForEach-Object { "  $_" }
            }
        }
        Wait-Engine ($seconds + 15) | ForEach-Object { "  $_" }
        Show-Totals | ForEach-Object { "  $_" }
    }
} finally {
    pktmon stop | Out-Null
    pktmon filter remove rabzwire | Out-Null
    if (Test-EngineAlive) { Stop-Engine | Out-Null }
}
pktmon etl2pcap $etl -o $pcapng | Out-Null
"capture: $pcapng ($((Get-Item -LiteralPath $pcapng).Length) bytes)"
"read it: python -I wire\flows.py wire.pcapng $ip --dedupe " + (@($Listed | ForEach-Object { ([uri]$_).Host }) -join ' ')
