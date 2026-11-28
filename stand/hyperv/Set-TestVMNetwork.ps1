# Set-TestVMNetwork.ps1 - move the VM between the LAN bridge and NAT.
#
#   -Mode Bridge  the external switch (New-LanBridge.ps1): the VM is a separate
#                 computer on the LAN, its packets go to the provider without NAT.
#   -Mode Nat     the Default Switch: the VM sits behind the host's NAT. Good for
#                 checks of the engine itself, useless for bypass checks.
#
# Works on a running or a stopped VM; the guest gets another address.

param(
    [string]$VmName = 'WinDivert-Test',
    [ValidateSet('Bridge', 'Nat')][string]$Mode = 'Bridge',
    [string]$BridgeSwitch = 'LAN-Bridge'
)

$ErrorActionPreference = 'Stop'

$switch = if ($Mode -eq 'Bridge') { $BridgeSwitch } else { 'Default Switch' }
if (-not (Get-VMSwitch -Name $switch -ErrorAction SilentlyContinue)) {
    throw "Switch '$switch' does not exist. Run New-LanBridge.ps1 first."
}

Get-VMNetworkAdapter -VMName $VmName | Connect-VMNetworkAdapter -SwitchName $switch
Get-VMNetworkAdapter -VMName $VmName | ForEach-Object {
    "$VmName -> $($_.SwitchName)  addresses: $($_.IPAddresses -join ', ')"
}
