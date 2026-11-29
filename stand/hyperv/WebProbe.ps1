# WebProbe.ps1 - one HTTPS request measured without curl's --write-out.
#
# Windows Server 2025 and the first build of Windows 11 24H2 ship curl 8.8.0,
# where -w breaks every HTTPS request: curl stops with exit code 43 before any
# answer (curl issue 13845, fixed in later versions). The numbers here come from
# curl's own verbose trace with timestamps instead - the same way on any curl:
#
#   02:40:33.973685 * Connected to example.com (8.47.69.0) port 443
#   02:40:34.005606 > GET / HTTP/1.1
#   02:40:34.033624 < HTTP/1.1 200 OK
#
# Inside the guest the file lies next to the engine (Install-EngineInGuest.ps1
# puts it in C:\rabz); on the host it is dot-sourced from the repository.
# Read-only for the system; the body goes to a temporary file that is removed.
# Plain ASCII: PowerShell 5.1 reads BOM-less files in the ANSI code page.

function Get-WebProbe {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [int]$TimeoutSec = 10
    )
    # The verbose trace goes to stderr: a native command's stderr must not stop the caller.
    $ErrorActionPreference = 'Continue'
    $body = [IO.Path]::GetTempFileName()
    try {
        $lines = @(& curl.exe -s -o $body -m $TimeoutSec -v --trace-time $Url 2>&1 |
            ForEach-Object { "$_" })
        $exit = $LASTEXITCODE
        $bytes = (Get-Item -LiteralPath $body -ErrorAction SilentlyContinue).Length
    } finally {
        Remove-Item -LiteralPath $body -Force -ErrorAction SilentlyContinue
    }

    # Every trace line starts with the time of the local clock, HH:mm:ss.uuuuuu.
    $clock = {
        param($line)
        if ($line -match '^(\d\d):(\d\d):(\d\d)\.(\d{6}) ') {
            [timespan]::FromSeconds([int]$Matches[1] * 3600 + [int]$Matches[2] * 60 + [int]$Matches[3] + [int]$Matches[4] / 1e6)
        }
    }
    # Milliseconds between two stamps; a trace may cross midnight.
    $since = {
        param($from, $to)
        if ($null -eq $from -or $null -eq $to) { return $null }
        $gap = $to - $from
        if ($gap.TotalMilliseconds -lt 0) { $gap = $gap.Add([timespan]::FromDays(1)) }
        [int][math]::Round($gap.TotalMilliseconds)
    }

    $start = & $clock ($lines | Select-Object -First 1)
    $end = & $clock ($lines | Select-Object -Last 1)
    $connected = $lines | Where-Object { $_ -match '\* Connected to ' } | Select-Object -First 1
    $ip = if ($connected -match '\* Connected to \S+ \(([^)]+)\) port') { $Matches[1] } else { '' }
    # The request goes out only after the handshake: its first header line marks the end of it.
    $sent = $lines | Where-Object { $_ -match '^\d\d:\d\d:\d\d\.\d{6} > ' } | Select-Object -First 1
    $code = 0
    foreach ($line in $lines) {
        if ($line -match '< HTTP/\S+ (\d{3})') { $code = [int]$Matches[1] }
    }
    $total = & $since $start $end
    [pscustomobject]@{
        Url       = $Url
        Exit      = $exit
        Code      = $code
        Ip        = $ip
        ConnectMs = & $since $start (& $clock $connected)
        TlsMs     = & $since $start (& $clock $sent)
        TotalMs   = $total
        Bytes     = [int]$bytes
        MbitS     = if ($total -gt 0) { ($bytes * 8) / 1e6 / ($total / 1000) } else { 0 }
    }
}

# The same line the stand printed in the times of --write-out.
function Format-WebProbe {
    param($Probe)
    '{0,-30} curl exit {1}  {2} connect={3}ms tls={4}ms total={5}ms ip={6}' -f $Probe.Url, $Probe.Exit,
        $Probe.Code, $Probe.ConnectMs, $Probe.TlsMs, $Probe.TotalMs, $Probe.Ip
}
