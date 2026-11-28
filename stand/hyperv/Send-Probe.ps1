# Send-Probe.ps1 - send one test probe from this machine: the same probe can be
# sent from the host (where the original runs) and from the guest (where rabz
# runs), so that the two wire pictures can be put side by side.
#
#   quic-one        QUIC Initial with a ClientHello for a listed host, one packet
#   quic-two        the same in two packets, host name in the tail (as browsers do)
#   quic-unlisted   QUIC Initial with a ClientHello for a host outside the lists
#   discord-voice   Discord address discovery request (74 bytes) to a voice port
#   tcp-any         four garbage segments over TCP to a high port
#   udp-any         five garbage datagrams to a high port
#
# -Dir is the folder with the datagrams made by `cargo run --features testutil --example fixtures -- DIR`.

param(
    [Parameter(Mandatory)][string]$Probe,
    [Parameter(Mandatory)][string]$Ip,
    [string]$Dir = 'C:\rabz\fixtures'
)

function Send-UdpFile($path, $ip, $port) {
    $client = New-Object Net.Sockets.UdpClient
    $bytes = [IO.File]::ReadAllBytes($path)
    [void]$client.Send($bytes, $bytes.Length, $ip, $port)
    $client.Close()
}

switch ($Probe) {
    'quic-one'        { Send-UdpFile "$Dir\quic-one-discord.bin" $Ip 443 }
    'quic-two'        {
        $client = New-Object Net.Sockets.UdpClient
        $client.Connect($Ip, 443)
        foreach ($part in 'a', 'b') {
            $bytes = [IO.File]::ReadAllBytes("$Dir\quic-two-discord-$part.bin")
            [void]$client.Send($bytes, $bytes.Length)
        }
        $client.Close()
    }
    'quic-unlisted'   { Send-UdpFile "$Dir\quic-one-unlisted.bin" $Ip 443 }
    'discord-voice'   {
        $client = New-Object Net.Sockets.UdpClient
        $bytes = New-Object byte[] 74
        $bytes[1] = 1
        $bytes[3] = 70
        [void]$client.Send($bytes, 74, $Ip, 50001)
        $client.Close()
    }
    'tcp-any'         {
        $client = New-Object Net.Sockets.TcpClient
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
    'udp-any'         {
        $client = New-Object Net.Sockets.UdpClient
        $bytes = New-Object byte[] 300
        for ($i = 0; $i -lt 5; $i++) {
            [void]$client.Send($bytes, 300, $Ip, 12345)
            Start-Sleep -Milliseconds 200
        }
        $client.Close()
    }
    default { throw "unknown probe '$Probe'" }
}
"sent $Probe to $Ip at $([DateTime]::Now.ToString('HH:mm:ss.fff'))"
