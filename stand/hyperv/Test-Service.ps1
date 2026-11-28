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

function Status { (In-Guest { param($a) & C:\rabz\rabz.exe status --name $a.name 2>&1 | ForEach-Object { "$_" } } @{ name = $Name }) -join ' ' }
function Probe { (In-Guest { param($a) $out = & curl.exe -s -o NUL -m 10 -w '%{http_code} tls=%{time_appconnect}s' $a.url 2>&1; "exit $LASTEXITCODE $($out -join ' ')" } @{ url = $Url }) -join ' ' }

"--- without the service: $(Probe)"
'--- install'
Say (In-Guest { param($a) & C:\rabz\rabz.exe install --strategy $a.strategy --log C:\rabz\service.log --name $a.name 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" } @{ strategy = $Strategy; name = $Name })
"status: $(Status)"
"service command line: " + ((In-Guest { param($a) (Get-CimInstance Win32_Service -Filter "Name='$($a.name)'" | ForEach-Object { "$($_.PathName) | start=$($_.StartMode) | state=$($_.State)" }) } @{ name = $Name }) -join '')
'--- start'
Say (In-Guest { param($a) & C:\rabz\rabz.exe start --name $a.name 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" } @{ name = $Name })
Start-Sleep -Seconds 5
"status: $(Status)"
"through the service: $(Probe)"
"through the service: $(Probe)"
Start-Sleep -Seconds 6
'--- stop'
Say (In-Guest { param($a) & C:\rabz\rabz.exe stop --name $a.name 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" } @{ name = $Name })
Start-Sleep -Seconds 2
"status: $(Status)"
"after stop: $(Probe)"
'--- remove'
Say (In-Guest { param($a) & C:\rabz\rabz.exe remove --name $a.name 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" } @{ name = $Name })
Start-Sleep -Seconds 2
"status: $(Status)"
"--- service log (C:\rabz\service.log):"
In-Guest { Get-Content -LiteralPath C:\rabz\service.log -Encoding UTF8 } | Out-File -FilePath E:\VMs\scratch\service-guest-log.txt -Encoding utf8
Get-Content -LiteralPath E:\VMs\scratch\service-guest-log.txt -Encoding utf8 | ForEach-Object { "  $_" }
