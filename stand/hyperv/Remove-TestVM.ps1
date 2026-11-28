# Remove-TestVM.ps1 - delete the WinDivert-Test VM and everything under E:\VMs\TestWinDivert.
#
# Checkpoints go too. Nothing outside the VM's own folder is touched: if the VM
# keeps any file elsewhere, the script refuses. A VM built under another name
# (New-TestVM.ps1 -VmName X -Root E:\VMs\TestWinDivertX) is removed the same way.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Root = 'E:\VMs\TestWinDivert'
)

$ErrorActionPreference = 'Stop'

$vmName = $VmName
$root   = $Root

$vm = Get-VM -Name $vmName -ErrorAction SilentlyContinue
if ($vm) {
    $outside = @($vm.Path, $vm.SnapshotFileLocation, $vm.SmartPagingFilePath,
            (Get-VMHardDiskDrive -VMName $vmName).Path) |
        Where-Object { $_ -and -not $_.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) }
    if ($outside.Count -gt 0) { throw "VM '$vmName' keeps files outside ${root}: $($outside -join '; ')" }
    if ($vm.State -ne 'Off') { Stop-VM -Name $vmName -TurnOff -Passthru | Out-Null }
    Remove-VM -Name $vmName -Force
    "removed VM $vmName"
}

if ($root -notlike 'E:\VMs\TestWinDivert*') { throw "Refusing to clean unexpected folder $root" }
if (Test-Path -LiteralPath $root) {
    Get-ChildItem -LiteralPath $root -Force | Remove-Item -Recurse -Force
}
"cleaned $root"
