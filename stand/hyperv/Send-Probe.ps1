# Send-Probe.ps1 - send one test probe from this machine: the same probe can be
# sent from the host (where the original runs) and from the guest (where rabz
# runs), so that the two wire pictures can be put side by side.
#
#   quic-one        QUIC Initial with a ClientHello for a listed host, one packet
#   quic-two        the same in two packets, host name in the tail (as browsers do)
#   quic-unlisted   QUIC Initial with a ClientHello for a host outside the hostlists
#   discord-voice   Discord address discovery request (74 bytes) to a voice port
#   tcp-any         four garbage segments over TCP to a high port
#   tcp-many        an HTTP request in six segments over TCP to a high port,
#                   150 ms apart: the server waits for the end of the headers,
#                   so all six leave before any answer
#   udp-any         five garbage datagrams to a high port
#   tls-two         browser-sized ClientHello (name at the end) written to a
#                   TLS port in one go: the stack cuts it into two segments
#
# Every probe leaves from its own local port, so that the capture can be told
# apart from the machine's own traffic to the same address.
# -Dir is the folder with the datagrams made by
# `cargo run --features testutil --example fixtures -- DIR`.

param(
    [Parameter(Mandatory)][string]$Probe,
    [Parameter(Mandatory)][string]$Ip,
    [int]$Port = 0,
    [string]$Dir = 'C:\rabz\fixtures'
)

$ports = @{
    'quic-one' = 47001; 'quic-two' = 47002; 'quic-unlisted' = 47003;
    'discord-voice' = 47004; 'tcp-any' = 47005; 'udp-any' = 47006; 'tls-two' = 47007; 'tcp-many' = 47008
}
if (-not $Port) { $Port = $ports[$Probe] }
$local = New-Object Net.IPEndPoint([Net.IPAddress]::Any, $Port)

function New-ProbeTcpClient($endpoint) {
    # The same probe runs again a minute later (the original, then the engine): the
    # fixed port must be free even if the previous connection is still in TIME_WAIT
    # (05.12.2026: "Only one usage of each socket address" on the second run).
    $client = New-Object Net.Sockets.TcpClient
    $client.Client.ReuseAddress = $true
    $client.Client.Bind($endpoint)
    $client
}

function Send-UdpFile($path, $ip, $port) {
    $client = New-Object Net.Sockets.UdpClient($local)
    $bytes = [IO.File]::ReadAllBytes($path)
    [void]$client.Send($bytes, $bytes.Length, $ip, $port)
    $client.Close()
}

switch ($Probe) {
    'quic-one'        { Send-UdpFile "$Dir\quic-one-discord.bin" $Ip 443 }
    'quic-two'        {
        $client = New-Object Net.Sockets.UdpClient($local)
        $client.Connect($Ip, 443)
        foreach ($part in 'a', 'b') {
            $bytes = [IO.File]::ReadAllBytes("$Dir\quic-two-discord-$part.bin")
            [void]$client.Send($bytes, $bytes.Length)
        }
        $client.Close()
    }
    'quic-unlisted'   { Send-UdpFile "$Dir\quic-one-unlisted.bin" $Ip 443 }
    'discord-voice'   {
        $client = New-Object Net.Sockets.UdpClient($local)
        $bytes = New-Object byte[] 74
        $bytes[1] = 1
        $bytes[3] = 70
        [void]$client.Send($bytes, 74, $Ip, 50001)
        $client.Close()
    }
    'tcp-any'         {
        $client = New-ProbeTcpClient $local
        try {
            $async = $client.BeginConnect($Ip, 8080, $null, $null)
            if (-not $async.AsyncWaitHandle.WaitOne(4000)) { throw 'connection timed out' }
            $client.EndConnect($async)
            $stream = $client.GetStream()
            $bytes = New-Object byte[] 300
            for ($i = 0; $i -lt 4; $i++) {
                $stream.Write($bytes, 0, 300)
                $stream.Flush()
                Start-Sleep -Milliseconds 200
            }
            Start-Sleep -Milliseconds 600
        } catch {
            "probe: $_"
        } finally {
            $client.Close()
        }
    }
    'tcp-many' {
        $client = New-ProbeTcpClient $local
        try {
            $async = $client.BeginConnect($Ip, 8080, $null, $null)
            if (-not $async.AsyncWaitHandle.WaitOne(4000)) { throw 'connection timed out' }
            $client.EndConnect($async)
            $client.NoDelay = $true
            $client.ReceiveTimeout = 3000
            $stream = $client.GetStream()
            foreach ($line in 'GET / HTTP/', "1.1`r`n", "Host: x`r`n", "A: b`r`n", "C: d`r`n", "`r`n") {
                $bytes = [Text.Encoding]::ASCII.GetBytes($line)
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
                Start-Sleep -Milliseconds 150
            }
            $buffer = New-Object byte[] 64
            try { "server answered: $($stream.Read($buffer, 0, 64)) bytes" } catch { 'no answer within 3 s' }
        } catch {
            "probe: $_"
        } finally {
            $client.Close()
        }
    }
    'udp-any'         {
        $client = New-Object Net.Sockets.UdpClient($local)
        $bytes = New-Object byte[] 300
        for ($i = 0; $i -lt 5; $i++) {
            [void]$client.Send($bytes, 300, $Ip, 12345)
            Start-Sleep -Milliseconds 200
        }
        $client.Close()
    }
    'tls-two'         {
        # The hello is not completed: any answer from the server (ServerHello or
        # an alert) means the request has passed; a blocked one gets no answer.
        $client = New-ProbeTcpClient $local
        try {
            $async = $client.BeginConnect($Ip, 443, $null, $null)
            if (-not $async.AsyncWaitHandle.WaitOne(4000)) { throw 'connection timed out' }
            $client.EndConnect($async)
            $client.NoDelay = $true
            $stream = $client.GetStream()
            $bytes = [IO.File]::ReadAllBytes("$Dir\tls-two-discord.bin")
            $stream.Write($bytes, 0, $bytes.Length)
            $buffer = New-Object byte[] 64
            $read = $stream.ReadAsync($buffer, 0, 64)
            if ($read.Wait(4000)) { "server answered: $($read.Result) bytes" } else { 'no answer within 4 s' }
        } catch {
            "probe: $_"
        } finally {
            # Close with a reset: an unanswered connection would otherwise keep
            # the fixed local port busy and retransmit its hello into the next round.
            $client.LingerState = New-Object Net.Sockets.LingerOption($true, 0)
            $client.Close()
        }
    }
    default { throw "unknown probe '$Probe'" }
}
"sent $Probe to $Ip from port $Port at $([DateTime]::Now.ToString('HH:mm:ss.fff'))"
