# Measure-Load.ps1 - the plan's speed measurement in the guest: how many packets
# per second reach the engine and how much processor time it spends on them.
#
# The same load twice: with the engine off (what the client gets alone) and
# with it on (the archive's rabz.toml names the strategy). Two kinds of load:
#   requests - many short HTTPS requests: each is a handshake, a request and a
#              close, three payload packets or so per request;
#   upload   - 32 MB POSTs in a row: a payload packet per MSS segment.
# The engine's status line every 5 s carries packets per second, the share of
# one core and the price of a packet. Needs the archive unpacked in the guest
# (Test-Archive.ps1); -Engine copies a freshly built rabz.exe there first.
# Plain ASCII: Windows PowerShell 5.1.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Folder = 'C:\rabz-archive\rabz',
    [string]$Engine = '',
    [int]$Workers = 8,
    [int]$Requests = 120,
    [int]$Uploads = 5,
    [int]$Duration = 75
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'

if ($Engine) {
    $Engine = (Resolve-Path -LiteralPath $Engine).Path
    $ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
        Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
    if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
    $remote = "\\$ip\Share"
    net use $remote '' /user:Admin | Out-Null
    try {
        Copy-Item -LiteralPath $Engine -Destination "$remote\rabz-new.exe" -Force
    } finally {
        net use $remote /delete | Out-Null
    }
    In-Guest {
        param($a)
        Get-Process -Name rabz -ErrorAction SilentlyContinue | Stop-Process -Force
        Move-Item -LiteralPath C:\Share\rabz-new.exe -Destination (Join-Path $a.folder 'rabz.exe') -Force
    } @{ folder = $Folder } | Out-Null
    "engine copied: $((Get-Item -LiteralPath $Engine).Length) bytes"
}
if (-not (In-Guest { param($a) Test-Path -LiteralPath $a.folder } @{ folder = $Folder })) {
    throw "The archive is not unpacked in the guest: $Folder (run Test-Archive.ps1)"
}

$load = {
    param($a)
    $ErrorActionPreference = 'Continue'
    $dir = $a.folder
    Get-Process -Name rabz -ErrorAction SilentlyContinue | Stop-Process -Force
    & sc.exe stop WinDivert 2>&1 | Out-Null
    if (-not (Test-Path -LiteralPath C:\load.bin)) { fsutil file createnew C:\load.bin 33554432 | Out-Null }
    $size = (Get-Item -LiteralPath C:\load.bin).Length

    foreach ($mode in 'off', 'on') {
        $out = "$dir\load-out.log"
        $err = "$dir\load-err.log"
        Remove-Item -LiteralPath $out, $err -ErrorAction SilentlyContinue
        $process = $null
        if ($mode -eq 'on') {
            $process = Start-Process -FilePath "$dir\rabz.exe" `
                -ArgumentList @('run', '--duration', "$($a.duration)", '--log-level', 'debug') `
                -WorkingDirectory $dir -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
            Start-Sleep -Seconds 5
        }

        # Requests: parallel workers, a fixed number each.
        $t0 = Get-Date
        $workers = foreach ($worker in 1..$a.workers) {
            Start-Process -FilePath cmd.exe -WindowStyle Hidden -PassThru -ArgumentList `
                "/c for /L %i in (1,1,$($a.requests)) do curl.exe -s -o NUL -m 10 https://example.com/?%i"
        }
        $workers | Wait-Process
        $requestsSec = ($a.workers * $a.requests) / ((Get-Date) - $t0).TotalSeconds
        Start-Sleep -Seconds 6

        # Uploads: one after another on new connections.
        $t1 = Get-Date
        foreach ($upload in 1..$a.uploads) {
            & curl.exe -s -o NUL -m 90 -X POST --data-binary '@C:\load.bin' https://speed.cloudflare.com/__up
        }
        $uploadSec = ((Get-Date) - $t1).TotalSeconds
        $mbits = ($a.uploads * $size * 8) / $uploadSec / 1e6

        if ($process) {
            $process | Wait-Process -Timeout ($a.duration + 40)
            "--- engine ${mode}: load requests/s {0:N0}  upload {1:N0} Mbit/s ({2:N1} s for {3} x {4} MB)" -f $requestsSec, $mbits, $uploadSec, $a.uploads, ($size / 1MB)
            $lines = @(Get-Content -LiteralPath $out -Encoding UTF8)
            "status windows:"
            $lines | Where-Object { $_ -match '^\s+\d' } | ForEach-Object { "  $_" }
            "report:"
            $lines | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s+\d' } | ForEach-Object { "  $_" }
            $errorText = @(Get-Content -LiteralPath $err -Encoding UTF8)
            if ($errorText.Count) { "stderr:"; $errorText | ForEach-Object { "  $_" } }
        } else {
            "--- engine ${mode}: load requests/s {0:N0}  upload {1:N0} Mbit/s ({2:N1} s for {3} x {4} MB)" -f $requestsSec, $mbits, $uploadSec, $a.uploads, ($size / 1MB)
        }
    }
}

In-Guest $load @{ folder = $Folder; workers = $Workers; requests = $Requests; uploads = $Uploads; duration = $Duration } |
    ForEach-Object { "$_" }
