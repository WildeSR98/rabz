# Test-Special.ps1 - three checks that need more than a request:
#
#   mtu     ClientHello cut into two TCP segments. The guest's MTU is lowered
#           so that the hello no longer fits in one segment (browsers send a
#           ~1.8 KB hello, the name at the end); the engine must assemble it.
#           The MTU is restored afterwards.
#   http    plain HTTP (port 80) to a listed host: the host comes from the
#           Host header.
#   log     the engine's log of the guest as UTF-8.
#
# Needs the administrator's PowerShell on the host.

param(
    [string]$VmName = 'WinDivert-Test',
    [ValidateSet('mtu', 'http', 'log')][string]$Check = 'mtu',
    [string]$Strategy = 'C:\rabz\strategies\nine.toml',
    [int]$Mtu = 576,
    [int]$Seconds = 90
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
Write-RunCmd

if ($Check -eq 'log') {
    In-Guest { Get-Content -LiteralPath C:\rabz\out.log -Encoding UTF8 } | Out-File -FilePath E:\VMs\scratch\guest-log.txt -Encoding utf8
    In-Guest { Get-Content -LiteralPath C:\rabz\err.log -Encoding UTF8 } | Out-File -FilePath E:\VMs\scratch\guest-err.txt -Encoding utf8
    'saved'
    exit 0
}

if ($Check -eq 'mtu') {
    $adapter = In-Guest { (Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'Loopback' } | Select-Object -First 1).InterfaceAlias }
    $before = In-Guest { Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'Loopback' } | Select-Object -First 1 -ExpandProperty NlMtu }
    "guest adapter '$adapter', MTU $before -> $Mtu"
    In-Guest {
        param($a)
        Set-NetIPInterface -InterfaceAlias $a.adapter -AddressFamily IPv4 -NlMtuBytes $a.mtu | Out-Null
        # The route cache keeps the old path MTU: without the flush the stack drops
        # what the engine sends for the addresses it has already seen.
        netsh interface ipv4 delete destinationcache | Out-Null
        (Get-NetIPInterface -InterfaceAlias $a.adapter -AddressFamily IPv4).NlMtu
    } @{ adapter = $adapter; mtu = $Mtu } | ForEach-Object { "  MTU now $_" }
}

$measure = {
    param($a)
    foreach ($url in $a.urls) {
        $ok = 0
        $codes = @()
        $tls = @()
        for ($i = 0; $i -lt $a.n; $i++) {
            $out = & curl.exe -s -o NUL -m 10 -w '%{http_code} %{time_appconnect}' $url 2>&1
            $p = "$out" -split ' '
            $codes += $p[0]
            if ($LASTEXITCODE -eq 0 -and $p[0] -match '^[23]') { $ok++; $tls += [double]::Parse($p[1], [Globalization.CultureInfo]::InvariantCulture) }
        }
        "{0,-30} {1}/{2}  [{3}]  tls {4}" -f $url, $ok, $a.n, ($codes -join ' '), (($tls | ForEach-Object { [int]($_ * 1000) }) -join ' ')
    }
}
$urls = if ($Check -eq 'http') { @('http://discord.com', 'http://www.youtube.com', 'http://example.com') } else { @('https://www.youtube.com', 'https://discord.com', 'https://example.com') }

'--- without the engine'
In-Guest $measure @{ urls = $urls; n = 2 }
Start-And-Check "--strategy $Strategy" $Seconds
Start-Sleep -Seconds 2
'--- with the engine'
In-Guest $measure @{ urls = $urls; n = 3 }
Wait-Engine ($Seconds + 15) | ForEach-Object { "  $_" }
Show-Totals | Out-File -FilePath E:\VMs\scratch\guest-totals.txt -Encoding utf8
Get-Content -LiteralPath E:\VMs\scratch\guest-totals.txt -Encoding utf8 | ForEach-Object { "  $_" }

if ($Check -eq 'mtu') {
    In-Guest {
        param($a)
        Set-NetIPInterface -InterfaceAlias $a.adapter -AddressFamily IPv4 -NlMtuBytes $a.mtu | Out-Null
        netsh interface ipv4 delete destinationcache | Out-Null
        (Get-NetIPInterface -InterfaceAlias $a.adapter -AddressFamily IPv4).NlMtu
    } @{ adapter = $adapter; mtu = $before } | ForEach-Object { "MTU restored: $_" }
}
