# Boot-InstallMedia.ps1 - power-cycle the VM so it boots the installation DVD from the top.
#
# With Secure Boot off the DVD asks "Press any key to boot from CD or DVD", and
# the prompt lives only a few seconds. So the key presses start in the same
# script, right after Start-VM, with no gap between commands.
#
# Safe only while nothing valuable is in the VM: the power is cut hard.

$ErrorActionPreference = 'Stop'

$vmName = 'WinDivert-Test'

$vm = Get-VM -Name $vmName
if ($vm.State -ne 'Off') { Stop-VM -Name $vmName -TurnOff -Passthru | Out-Null }
Start-VM -Name $vmName
"VM started at $(Get-Date -Format 'HH:mm:ss')"
& "$PSScriptRoot\Send-VMKey.ps1" -VmName $vmName -Seconds 60
