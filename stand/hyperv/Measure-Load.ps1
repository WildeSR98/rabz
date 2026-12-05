# Measure-Load.ps1 - the plan's speed measurement in the guest: how many packets
# per second reach the engine and how much processor time it spends on them.
#
# The same load twice: with the engine off (what the client gets alone) and
# with it on (the archive's rabz.toml names the strategy). Three kinds of load:
#   requests - many short HTTPS requests: each is a handshake, a request and a
#              close, three payload packets or so per request;
#   upload   - 32 MB POSTs in a row: a payload packet per MSS segment;
#   download - large responses one after another: the client sends almost only
#              empty acknowledgements, which the engine sees with Youtube WS alone;
#              with it the engine also sees the empty packets and the server's
#              SYN-ACK of every new connection.
# The pauses between the kinds are longer than the status window, so each kind
# has windows of its own. The engine's status line every 5 s carries packets per
# second, the share of
# one core and the price of a packet. Needs the archive unpacked in the guest
# (Test-Archive.ps1); -Engine copies a freshly built rabz.exe there first.
# -Strategy is a file of the archive's strategies folder, or a file on the host
# (it is copied there) - to measure a strategy other than the one rabz.toml names,
# for instance the same one with Youtube WS switched off. Plain ASCII: Windows
# PowerShell 5.1.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Folder = 'C:\rabz-archive\rabz',
    [string]$Engine = '',
    [string]$Strategy = '',
    [int]$Workers = 8,
    [int]$Requests = 120,
    [int]$Uploads = 5,
    # Split into responses of 90 MB: one response lasts seconds, enough for status windows.
    [int]$DownloadMb = 360,
    # A large file over HTTPS in place of speed.cloudflare.com/__down: the size is then
    # asked for by ranges. The endpoint answers 403 from 100000000 bytes and, after
    # much downloading, 429 for about an hour (Retry-After).
    [string]$DownloadUrl = '',
    # Long enough for all three kinds even when the target answers slowly.
    [int]$Duration = 150
)

. (Join-Path $PSScriptRoot 'Guest.ps1')
$ErrorActionPreference = 'Stop'

$arguments = @('run', '--duration', "$Duration", '--log-level', 'debug')
if ($Strategy) {
    # A file of the host goes into the archive's strategies folder; a name is the archive's own.
    if (Test-Path -LiteralPath $Strategy -PathType Leaf) {
        $Strategy = (Resolve-Path -LiteralPath $Strategy).Path
        Use-Share {
            param($remote)
            Copy-Item -LiteralPath $Strategy -Destination $remote -Force
        } | Out-Null
        $Strategy = Split-Path -Leaf $Strategy
        In-Guest {
            param($a)
            Move-Item -LiteralPath "C:\Share\$($a.name)" -Destination (Join-Path $a.folder "strategies\$($a.name)") -Force
        } @{ folder = $Folder; name = $Strategy } | Out-Null
    }
    $arguments += @('--strategy', "strategies\$Strategy")
}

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
                -ArgumentList $a.arguments -WorkingDirectory $dir -WindowStyle Hidden `
                -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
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
        Start-Sleep -Seconds 7

        # Uploads: one after another on new connections.
        $t1 = Get-Date
        foreach ($upload in 1..$a.uploads) {
            & curl.exe -s -o NUL -m 90 -X POST --data-binary '@C:\load.bin' https://speed.cloudflare.com/__up
        }
        $uploadSec = ((Get-Date) - $t1).TotalSeconds
        $mbits = ($a.uploads * $size * 8) / $uploadSec / 1e6
        Start-Sleep -Seconds 7

        # Download: large responses one after another, each on a new connection; the
        # client sends almost only empty acknowledgements. The endpoint answers 403
        # from 100000000 bytes and now and then drops a connection at once: the size
        # is split into responses of 90 MB, a failed one is repeated up to three
        # times (after much downloading the endpoint answers 429 for some time).
        # A -DownloadUrl file is asked for by ranges, 90 MB each, from the start.
        # No -w here: the system curl 8.8.0 of the guest breaks off an HTTPS request
        # with it (exit 43), so the size is read from the file.
        $t2 = Get-Date
        $got, $responses = 0, 0
        $file = "$env:TEMP\load-dl.bin"
        $left = [long]$a.download_mb * 1MB
        $offset = 0
        while ($left -gt 0) {
            $bytes = [Math]::Min($left, 90MB)
            $request = if ($a.download_url) { @('-r', "$offset-$($offset + $bytes - 1)", $a.download_url) }
                else { @("https://speed.cloudflare.com/__down?bytes=$bytes") }
            $part = 0
            foreach ($attempt in 1..3) {
                Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
                & curl.exe -s -o $file -m 120 @request 2>$null
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $file)) { $part = (Get-Item -LiteralPath $file).Length }
                if ($part -eq $bytes) { break }
                Start-Sleep -Seconds 1
            }
            if ($part -ne $bytes) { break }
            $got += $part
            $left -= $bytes
            $offset += $bytes
            $responses++
        }
        Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
        $downSec = ((Get-Date) - $t2).TotalSeconds
        $downMbits = if ($got) { ($got * 8) / $downSec / 1e6 } else { 0 }

        $up = '{0:N0} Mbit/s ({1:N1} s for {2} x {3} MB)' -f $mbits, $uploadSec, $a.uploads, ($size / 1MB)
        $down = '{0:N0} Mbit/s ({1:N1} s for {2} MB in {3} responses)' -f $downMbits, $downSec, ($got / 1MB), $responses
        $line = "--- engine ${mode}: load requests/s {0:N0}  upload $up  download $down" -f $requestsSec
        if ($process) {
            $process | Wait-Process -Timeout ($a.duration + 40)
            $line
            $lines = @(Get-Content -LiteralPath $out -Encoding UTF8)
            "status windows:"
            $lines | Where-Object { $_ -match '^\s+\d' } | ForEach-Object { "  $_" }
            "report:"
            $lines | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s+\d' } | ForEach-Object { "  $_" }
            $errorText = @(Get-Content -LiteralPath $err -Encoding UTF8)
            if ($errorText.Count) { "stderr:"; $errorText | ForEach-Object { "  $_" } }
        } else {
            $line
        }
    }
}

In-Guest $load @{ folder = $Folder; workers = $Workers; requests = $Requests; uploads = $Uploads; download_mb = $DownloadMb;
    download_url = $DownloadUrl; duration = $Duration; arguments = $arguments } |
    ForEach-Object { "$_" }
