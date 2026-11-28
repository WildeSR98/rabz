# Try-BypassInGuest.ps1 - try engine settings against the real network path of the guest.
#
# For every setting it starts the engine in the guest, asks the listed and the
# unlisted hosts over HTTPS and prints what came of it. Whether a setting works
# depends on the provider's DPI between the guest and the internet.
#
# Needs the administrator's PowerShell on the host; the files must already be
# in C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string[]]$Listed = @('https://www.youtube.com', 'https://discord.com'),
    [string[]]$Unlisted = @('https://example.com', 'https://www.wikipedia.org'),
    # Engine settings to try. One string, variants separated by "|".
    [string]$Settings = '--repeats 6 --split-pos 1 --seq-offset 1000|--repeats 6 --split-pos 1|--split-pos 1 --repeats 0|--repeats 6 --split-pos 1 --seq-offset 1000 --ttl 12'
)

. (Join-Path $PSScriptRoot 'Guest.ps1')

$lists = '--hostlist C:\rabz\lists\list-general.txt --hostlist C:\rabz\lists\list-google.txt'
$all = @($Listed) + @($Unlisted)
Write-RunCmd

"baseline without the engine:"
Probe $all

$number = 0
foreach ($setting in ($Settings -split '\|' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    $number++
    $seconds = 3 * $all.Count + 12
    "=== $number. $setting ==="
    Start-And-Check "$lists $setting" $seconds
    Probe $all
    Probe $all
    Wait-Engine
    Show-Totals
}
