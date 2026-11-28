# New-LanBridge.ps1 - create the external Hyper-V switch (bridge mode) on the physical adapter.
#
# With the external switch a VM is a separate computer on the LAN: its packets
# go to the provider without the host's NAT in between, as the engine's bypass
# techniques require.
#
# Binding the adapter interrupts the host's network for a few seconds. The
# script waits for the host to get online again; if it does not within the
# timeout, the switch is removed and the adapter goes back to the host.
#
# A VM on this switch is visible to the whole LAN.

param(
    [string]$SwitchName = 'LAN-Bridge',
    [string]$AdapterName = 'Ethernet',
    [int]$OnlineTimeoutSec = 90
)

$ErrorActionPreference = 'Stop'

function Test-Tcp {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        if (-not $task.Wait($TimeoutMs)) { return $false }
        return $client.Connected
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

# By name (DNS works) or by address (DNS may lag behind).
function Test-Online {
    (Test-Tcp 'github.com' 443) -or (Test-Tcp '1.1.1.1' 443)
}

function Wait-Online {
    param([int]$Seconds)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        if (Test-Online) { return $true }
    }
    return $false
}

$adapter = Get-NetAdapter -Name $AdapterName -Physical -ErrorAction SilentlyContinue
if (-not $adapter) { throw "Physical adapter '$AdapterName' not found" }

$existing = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.SwitchType -ne 'External' -or $existing.NetAdapterInterfaceDescription -notcontains $adapter.InterfaceDescription) {
        throw "A different switch '$SwitchName' already exists"
    }
    "switch '$SwitchName' already exists on '$AdapterName'"
    exit 0
}

if (-not (Test-Online)) { throw 'The host is offline already - fix that first' }
"creating the external switch '$SwitchName' on '$AdapterName' ..."
$started = Get-Date
New-VMSwitch -Name $SwitchName -NetAdapterName $AdapterName -AllowManagementOS $true | Out-Null

if (-not (Wait-Online $OnlineTimeoutSec)) {
    "the host did not get online within $OnlineTimeoutSec s: removing the switch"
    Remove-VMSwitch -Name $SwitchName -Force
    $restored = Wait-Online 60
    "adapter given back to the host; online: $restored"
    exit 1
}
"host online again after $([int]((Get-Date) - $started).TotalSeconds) s"

# What the host looks like now.
Get-VMSwitch -Name $SwitchName | ForEach-Object { "switch: $($_.Name)  $($_.SwitchType)  on $($_.NetAdapterInterfaceDescription -join ', ')" }
Get-NetAdapter | Where-Object { $_.Name -like "vEthernet ($SwitchName)*" } | ForEach-Object {
    "host adapter: $($_.Name)  $($_.Status)"
    Get-NetIPAddress -InterfaceAlias $_.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { "  IPv4 $($_.IPAddress)/$($_.PrefixLength)" }
    Get-NetRoute -InterfaceAlias $_.Name -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        ForEach-Object { "  gateway $($_.NextHop)" }
    Get-NetConnectionProfile -InterfaceAlias $_.Name -ErrorAction SilentlyContinue |
        ForEach-Object { "  network '$($_.Name)' / $($_.NetworkCategory)" }
}
exit 0
