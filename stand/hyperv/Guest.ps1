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
function Probe {
    param([string[]]$Urls, [int]$TimeoutSec = 10)
    In-Guest {
        param($a)
        foreach ($url in $a.urls) {
            $out = & curl.exe -s -o NUL -m $a.timeout `
                -w '%{http_code} connect=%{time_connect}s tls=%{time_appconnect}s total=%{time_total}s' $url 2>&1
            "{0,-30} curl exit {1}  {2}" -f $url, $LASTEXITCODE, ($out -join ' ')
        }
    } @{ urls = $Urls; timeout = $TimeoutSec }
}

function Speed {
    In-Guest {
        $out = & curl.exe -s -o NUL -m 120 -w '%{speed_download} %{time_total} %{http_code}' `
            'https://speed.cloudflare.com/__down?bytes=25000000' 2>&1
        $parts = "$out" -split ' '
        "download 25 MB: {0:N1} Mbit/s in {1} s (HTTP {2}, curl exit {3})" -f `
            (([double]$parts[0] * 8) / 1e6), $parts[1], $parts[2], $LASTEXITCODE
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
