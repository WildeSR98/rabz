# Guest.ps1 - shared helpers for talking to the guest VM from the host.
#
# Dot-source it from a script that defines $VmName:
#   . (Join-Path $PSScriptRoot 'Guest.ps1')
#
# The guest account is Admin with a blank password; everything goes over the
# Hyper-V bus (PowerShell Direct), no network needed.
#
# Every helper passes its arguments to the guest as ONE hashtable: PowerShell
# unfolds plain arrays on the way, and a guest script block would receive the
# first element only.

$ErrorActionPreference = 'Stop'

$empty = New-Object System.Security.SecureString
$GuestCredential = New-Object System.Management.Automation.PSCredential('Admin', $empty)

# The stand's scratch folder on the host: guest logs and decoded reports. What lands
# here is for the local check only, not for the repository.
New-Item -ItemType Directory -Force -Path 'E:\VMs\scratch' | Out-Null

function In-Guest {
    param([scriptblock]$Body, [hashtable]$Arguments = @{})
    Invoke-Command -VMName $VmName -Credential $GuestCredential -ScriptBlock $Body -ArgumentList (,$Arguments)
}

# Start the engine in the guest through run.cmd for $Seconds with $Arguments.
function Start-Engine {
    param([string]$Arguments, [int]$Seconds)
    In-Guest {
        param($a)
        Remove-Item -LiteralPath C:\rabz\out.log, C:\rabz\err.log, C:\rabz\exit.txt -ErrorAction SilentlyContinue
        $parts = @('run', '--duration', "$($a.seconds)") + @($a.arguments -split ' ' | Where-Object { $_ })
        Start-Process -FilePath C:\rabz\run.cmd -ArgumentList $parts `
            -WorkingDirectory C:\rabz -WindowStyle Hidden | Out-Null
    } @{ arguments = $Arguments; seconds = $Seconds }
}

function Test-EngineAlive {
    In-Guest { [bool](Get-Process -Name rabz -ErrorAction SilentlyContinue) }
}

# Start the engine and make sure it is running; otherwise print why and stop.
function Start-And-Check {
    param([string]$Arguments, [int]$Seconds)
    Start-Engine $Arguments $Seconds
    Start-Sleep -Seconds 4
    if (-not (Test-EngineAlive)) {
        Wait-Engine 5
        Show-Log
        'STOP: the engine did not start'
        exit 1
    }
}

function Wait-Engine {
    param([int]$TimeoutSec = 200)
    In-Guest {
        param($a)
        $deadline = (Get-Date).AddSeconds($a.timeout)
        while ((Get-Process -Name rabz -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
        }
        if (Get-Process -Name rabz -ErrorAction SilentlyContinue) { "engine still running after $($a.timeout) s" }
        else { "engine exit code: $(Get-Content -LiteralPath C:\rabz\exit.txt -ErrorAction SilentlyContinue)" }
    } @{ timeout = $TimeoutSec }
}

# Stop the engine at once, without waiting for --duration. WinDivert gives back
# the packets the process held, so open connections survive (the hard stop is
# checked by Test-EngineInGuest.ps1); the totals are not printed, though.
function Stop-Engine {
    In-Guest {
        Get-Process -Name rabz -ErrorAction SilentlyContinue | Stop-Process -Force
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Process -Name rabz -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 200
        }
        if (Get-Process -Name rabz -ErrorAction SilentlyContinue) { 'engine still running' } else { 'engine stopped' }
    }
}

function Show-Log {
    In-Guest {
        $err = Get-Content -LiteralPath C:\rabz\err.log -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($err) { '--- stderr ---'; $err }
        $out = @(Get-Content -LiteralPath C:\rabz\out.log -Encoding UTF8 -ErrorAction SilentlyContinue)
        "--- stdout: $($out.Count) lines ---"
        $out | Select-Object -First 5
        if ($out.Count -gt 17) { '  ...' }
        $out | Select-Object -Last 12
    }
}

# Only the engine's final report: the lines that do not start with the per-second
# status (those begin with spaces and a number).
function Show-Totals {
    In-Guest {
        Get-Content -LiteralPath C:\rabz\out.log -Encoding UTF8 -ErrorAction SilentlyContinue |
            Where-Object { $_.Trim() -and $_ -notmatch '^\s+\d' } | Select-Object -Last 6
    }
}

# HTTPS GET of each URL from the guest: HTTP code, timings, curl's exit code.
# Measured by WebProbe.ps1 - the copy next to the engine, put there by
# Install-EngineInGuest.ps1: curl's --write-out is not used (see that file).
function Probe {
    param([string[]]$Urls, [int]$TimeoutSec = 10)
    In-Guest {
        param($a)
        . C:\rabz\WebProbe.ps1
        foreach ($url in $a.urls) { Format-WebProbe (Get-WebProbe -Url $url -TimeoutSec $a.timeout) }
    } @{ urls = $Urls; timeout = $TimeoutSec }
}

function Speed {
    In-Guest {
        . C:\rabz\WebProbe.ps1
        $p = Get-WebProbe -Url 'https://speed.cloudflare.com/__down?bytes=25000000' -TimeoutSec 120
        "download 25 MB: {0:N1} Mbit/s in {1:0.0} s (HTTP {2}, curl exit {3})" -f $p.MbitS, ($p.TotalMs / 1000), $p.Code, $p.Exit
    }
}

# One probe scenario in the guest under capture (pktmon): the capture lands in
# C:\Share\<label>.pcapng, the guest's lines about the probe come back. Kinds:
#   curl|<url>[|host:port:ip]   curl GET; the third part goes to --resolve
#   gvcurl                      GET https://<host>/videoplayback, the host is the
#                               hashtable @{ host = ... } found on the host (gvfind)
#   probe|<name>|<host-or-ip>   a probe of the copy of Send-Probe.ps1 in C:\rabz
#   pause|<seconds>             nothing, just that long under capture
# The ports of the capture are those of the strategies and the probes.
function Invoke-Scenario {
    param([string]$Kind, [string[]]$Parts = @(), [string]$Label, [hashtable]$Gv = @{}, [int]$Component = 17)
    In-Guest {
        param($a)
        pktmon stop 2>&1 | Out-Null
        pktmon filter remove 2>&1 | Out-Null
        foreach ($port in 443, 80, 8080, 50001, 12345) { pktmon filter add "p$port" -p $port 2>&1 | Out-Null }
        Remove-Item -LiteralPath C:\cap.etl -Force -ErrorAction SilentlyContinue
        pktmon start --capture --comp $a.comp --pkt-size 0 -f C:\cap.etl 2>&1 | Out-Null
        $out = @()
        switch ($a.kind) {
            'curl' {
                $extra = @()
                if ($a.parts.Count -ge 3 -and $a.parts[2]) { $extra = @('--resolve', $a.parts[2]) }
                $url = $a.parts[1]
                & curl.exe -s -o NUL -m 12 @extra $url 2>&1 | Out-Null
                $out += "curl exit $LASTEXITCODE"
            }
            'gvcurl' {
                if (-not $a.gv.host) { throw 'no googlevideo host: run gvfind before gvcurl' }
                $gvHost = $a.gv.host
                $gvIp = (Resolve-DnsName $gvHost -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
                & curl.exe -s -o NUL -m 12 --resolve "$($gvHost):443:$gvIp" "https://$gvHost/videoplayback" 2>&1 | Out-Null
                $out += "gvcurl $gvHost $gvIp exit $LASTEXITCODE"
            }
            'probe' {
                $ip = $a.parts[2]
                if ($ip -notmatch '^\d+\.\d+\.\d+\.\d+$') {
                    $ip = (Resolve-DnsName $ip -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
                }
                $out += & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\rabz\send-probe.ps1 `
                    -Probe $a.parts[1] -Ip $ip -Dir C:\rabz\fixtures 2>&1
                $out += "target $ip"
            }
            'pause' { Start-Sleep -Seconds ([int]$a.parts[1]) }
            default { throw "unknown scenario '$($a.kind)'" }
        }
        Start-Sleep -Milliseconds 800
        pktmon stop 2>&1 | Out-Null
        pktmon etl2pcap C:\cap.etl -o "C:\Share\$($a.label).pcapng" 2>&1 | Out-Null
        Remove-Item -LiteralPath C:\cap.etl -Force -ErrorAction SilentlyContinue
        $out
    } @{ kind = $Kind; parts = $Parts; comp = $Component; label = $Label; gv = $Gv }
}

# The name of a scenario's files: the number and the scenario with only file-safe signs.
function Get-ScenarioLabel([int]$Index, [string[]]$Parts) {
    '{0:d2}-{1}' -f $Index, (($Parts -join '_') -replace '[^A-Za-z0-9._-]', '_')
}

# A real *.googlevideo.com host from a watch page, taken on the host - the
# strategy under test can block YouTube in the guest; for the gvcurl scenario.
# $null when the page has none.
function Find-GooglevideoHost {
    $page = & curl.exe -s -m 25 'https://www.youtube.com/watch?v=dQw4w9WgXcQ' 2>&1 | Out-String
    $found = [regex]::Match($page, 'https://([a-z0-9\-]+\.googlevideo\.com)/videoplayback')
    if ($found.Success) { @{ host = $found.Groups[1].Value; ip = '' } }
}

# The shared folder of the guest over the network: call the script block with its
# UNC path, then the connection is closed.
function Use-Share([scriptblock]$Body) {
    $ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
        Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
    if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
    $remote = "\\$ip\Share"
    net use $remote '' /user:Admin | Out-Null
    try { & $Body $remote } finally { net use $remote /delete | Out-Null }
}

# Everything of one type (by extension) from the shared folder of the guest to the host.
function Get-ShareFiles([string]$Destination, [string[]]$Extensions = @('.pcapng', '.log', '.txt')) {
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    Use-Share {
        param($remote)
        $files = @(Get-ChildItem -LiteralPath $remote -File | Where-Object { $Extensions -contains $_.Extension })
        $files | Copy-Item -Destination $Destination -Force
        $files | Remove-Item -Force
    }
}

# run.cmd: the engine with its output in files and its exit code recorded.
function Write-RunCmd {
    In-Guest {
        Set-Content -LiteralPath C:\rabz\run.cmd -Encoding ASCII -Value @(
            '@echo off',
            'C:\rabz\rabz.exe %* > C:\rabz\out.log 2> C:\rabz\err.log',
            'echo %errorlevel% > C:\rabz\exit.txt'
        )
    }
}
