# Try-BypassInGuest.ps1 - try engine settings against the real network path of the guest.
#
# Every setting is a full set of engine arguments (without `run` and `--duration`).
# The defaults are the two TLS profiles of the zapret bundle 1.10.4 as it runs on
# the host: "Youtube" (list-google.txt) and "Domain TLS" (list-general.txt).
# Whether a setting works depends on the provider's DPI; the guest must be on the
# LAN bridge (New-LanBridge.ps1), not behind NAT.
#
# Needs the administrator's PowerShell on the host; the files must already be in
# C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string[]]$Listed = @('https://www.youtube.com', 'https://discord.com'),
    [string[]]$Unlisted = @('https://example.com', 'https://www.wikipedia.org'),
    [string[]]$Settings = @(
        '--hostlist C:\rabz\lists\list-google.txt --fake C:\rabz\blobs\tls_clienthello_www_google_com.bin --repeats 8 --fake-ttl 0 --fooling ts --split-pos 1 --seqovl 681 --seqovl-pattern C:\rabz\blobs\tls_clienthello_www_google_com.bin --ip-id zero',
        '--hostlist C:\rabz\lists\list-general.txt --hostlist C:\rabz\lists\list-general-user.txt --fake C:\rabz\blobs\stun2.bin --fake C:\rabz\blobs\tls_clienthello_www_sferum_ru.bin --repeats 8 --fake-ttl 0 --fooling ts --split-pos 1 --seqovl 664 --seqovl-pattern C:\rabz\blobs\tls_clienthello_www_sferum_ru.bin'
    ),
    [int]$Rounds = 2,
    [int]$TimeoutSec = 10
)

. (Join-Path $PSScriptRoot 'Guest.ps1')

$all = @($Listed) + @($Unlisted)
Write-RunCmd

'baseline without the engine:'
Probe $all $TimeoutSec

$number = 0
foreach ($setting in $Settings) {
    $number++
    $seconds = $Rounds * $all.Count * $TimeoutSec + 15
    "=== $number. $setting ==="
    Start-And-Check $setting $seconds
    for ($round = 0; $round -lt $Rounds; $round++) { Probe $all $TimeoutSec }
    Wait-Engine
    Show-Totals
}
