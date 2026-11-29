# Test-ServiceReboot.ps1 - the service survives a reboot of the guest: after
# `rabz install` the guest restarts, the service comes up by itself and opens a
# target; then it is stopped and removed.
#
# Needs the administrator's PowerShell on the host; the files must already be in
# C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Strategy = 'C:\rabz\strategies\nine.toml',
    [string]$Name = 'rabz',
    [string]$Url = 'https://www.youtube.com',
    # How long to wait for the guest to boot again.
    [int]$BootSeconds = 240
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'

# A command of the engine in the guest: its lines and the exit code. The engine
# writes UTF-8: that is how the guest's PowerShell must read its output.
function Run([string[]]$Arguments) {
    (In-Guest {
        param($a)
        [Console]::OutputEncoding = [Text.Encoding]::UTF8
        $arguments = $a.arguments
        $out = & C:\rabz\rabz.exe @arguments 2>&1
        $code = $LASTEXITCODE
        @($out | ForEach-Object { "$_" }) + "exit $code"
    } @{ arguments = $Arguments }) -join ' | '
}
function Status { Run @('status', '--name', $Name) }
function Probe {
    (In-Guest {
        param($a)
        . C:\rabz\WebProbe.ps1
        $p = Get-WebProbe -Url $a.url -TimeoutSec 10
        "exit $($p.Exit) $($p.Code) tls=$($p.TlsMs)ms"
    } @{ url = $Url }) -join ' '
}

'--- install'
Run @('install', '--strategy', $Strategy, '--log', 'C:\rabz\service.log', '--name', $Name)
"status: $(Status)"
'--- start before the reboot'
Run @('start', '--name', $Name)
Start-Sleep -Seconds 5
"status: $(Status)"

"--- the guest restarts at $(Get-Date -Format 'HH:mm:ss')"
$before = (Get-VM -Name $VmName).Uptime
try { In-Guest { Restart-Computer -Force } | Out-Null } catch { "  (the session closed as expected: $($_.Exception.Message))" }
$deadline = (Get-Date).AddSeconds($BootSeconds)
$rebooted = $false
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
    $vm = Get-VM -Name $VmName
    if ($vm.State -ne 'Running') { continue }
    if (-not $rebooted -and $vm.Uptime -lt $before) { $rebooted = $true }
    if ($rebooted -and $vm.Uptime.TotalSeconds -gt 45) { break }
}
if (-not $rebooted) { throw "the guest did not restart within $BootSeconds s" }
"guest is up again at $(Get-Date -Format 'HH:mm:ss')"

# The service starts by itself; the driver needs a few seconds after the logon.
$ready = $false
foreach ($attempt in 1..12) {
    try {
        $status = Status
        "status: $status"
        if ($status -match 'Running') { $ready = $true; break }
    } catch { "  guest not ready yet: $($_.Exception.Message)" }
    Start-Sleep -Seconds 10
}
Start-Sleep -Seconds 5
"through the service after the reboot: $(Probe)"
"through the service after the reboot: $(Probe)"
"service start mode: " + ((In-Guest { param($a) Get-CimInstance Win32_Service -Filter "Name='$($a.name)'" | ForEach-Object { "$($_.StartMode) / $($_.State)" } } @{ name = $Name }) -join '')
'--- stop and remove'
Run @('stop', '--name', $Name)
Start-Sleep -Seconds 2
Run @('remove', '--name', $Name)
Start-Sleep -Seconds 2
"status: $(Status)"
if ($ready) { 'RESULT: the service came up by itself after the reboot' } else { 'RESULT: the service did not start after the reboot' }
