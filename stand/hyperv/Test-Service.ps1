# Test-Service.ps1 - the engine as a Windows service in the guest: install,
# start, a request through the running service, stop, remove.
#
# Needs the administrator's PowerShell on the host; the files must already be in
# C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Strategy = 'C:\rabz\strategies\nine.toml',
    [string]$Name = 'rabz',
    [string]$Url = 'https://www.youtube.com'
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'

function Say($text) { $text; $text | Out-File -FilePath E:\VMs\scratch\service-log.txt -Encoding utf8 -Append }
'' | Out-File -FilePath E:\VMs\scratch\service-log.txt -Encoding utf8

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
    } @{ arguments = $Arguments }) -join "`n"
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

"--- without the service: $(Probe)"
'--- install'
Say (Run @('install', '--strategy', $Strategy, '--log', 'C:\rabz\service.log', '--name', $Name))
"status: $(Status)"
"service command line: " + ((In-Guest { param($a) (Get-CimInstance Win32_Service -Filter "Name='$($a.name)'" | ForEach-Object { "$($_.PathName) | start=$($_.StartMode) | state=$($_.State)" }) } @{ name = $Name }) -join '')
'--- start'
Say (Run @('start', '--name', $Name))
Start-Sleep -Seconds 5
"status: $(Status)"
"through the service: $(Probe)"
"through the service: $(Probe)"
Start-Sleep -Seconds 6
'--- stop'
Say (Run @('stop', '--name', $Name))
Start-Sleep -Seconds 2
"status: $(Status)"
"after stop: $(Probe)"
'--- remove'
Say (Run @('remove', '--name', $Name))
Start-Sleep -Seconds 2
"status: $(Status)"
"--- service log (C:\rabz\service.log):"
In-Guest { Get-Content -LiteralPath C:\rabz\service.log -Encoding UTF8 } | Out-File -FilePath E:\VMs\scratch\service-guest-log.txt -Encoding utf8
Get-Content -LiteralPath E:\VMs\scratch\service-guest-log.txt -Encoding UTF8 | ForEach-Object { "  $_" }
