# Test-EngineInGuest.ps1 - exercise the engine inside the guest VM and print what happened.
#
# Stages:
#   0. baseline: the guest's HTTPS and download speed without the engine
#   1. empty lists: filters compile, the engine starts, every packet is passed through
#   2. real lists: fakes go only to the listed hosts, HTTPS keeps working
#   3. real lists with the TCP split: same again
#   4. hard stop: the engine is killed, traffic must go on
#
# Needs the administrator's PowerShell on the host; the files must already be
# in C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string[]]$Listed = @('https://www.youtube.com', 'https://discord.com'),
    [string[]]$Unlisted = @('https://example.com', 'https://www.wikipedia.org'),
    [int]$Seconds = 50
)

. (Join-Path $PSScriptRoot 'Guest.ps1')

$lists = '--hostlist C:\rabz\lists\list-general.txt --hostlist C:\rabz\lists\list-google.txt'
$all = @($Listed) + @($Unlisted)
Write-RunCmd

'=== 0. baseline without the engine ==='
Probe $all
Speed

'=== 1. empty lists: filters compile, engine starts, every packet passes ==='
Start-And-Check '--hostlist C:\rabz\lists\empty.txt' $Seconds
Probe $all
Speed
Wait-Engine
Show-Log

'=== 2. real lists: fakes only for listed hosts ==='
Start-And-Check $lists $Seconds
Probe $all
Probe $all
Wait-Engine
Show-Log

'=== 3. real lists with the TCP split ==='
Start-And-Check "$lists --split-pos 1" $Seconds
Probe $all
Wait-Engine
Show-Log

'=== 4. hard stop: kill the engine, traffic must go on ==='
Start-Engine $lists 60
Start-Sleep -Seconds 4
"engine process alive: $(Test-EngineAlive)"
In-Guest { Stop-Process -Name rabz -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 3
"engine process alive after kill: $(Test-EngineAlive)"
Probe $all
"driver service in the guest: $(In-Guest { (Get-Service WinDivert -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Status) ($($_.StartType))" }) -join ', ' })"
