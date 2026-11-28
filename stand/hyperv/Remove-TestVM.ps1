# Remove-TestVM.ps1 - delete the WinDivert-Test VM and everything under E:\VMs\TestWinDivert.
#
# Checkpoints go too. Nothing outside E:\VMs\TestWinDivert is touched: if the VM
# keeps any file elsewhere, the script refuses.

$ErrorActionPreference = 'Stop'

$vmName = 'WinDivert-Test'
$root   = 'E:\VMs\TestWinDivert'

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

if ($root -ne 'E:\VMs\TestWinDivert') { throw "Refusing to clean unexpected folder $root" }
if (Test-Path -LiteralPath $root) {
    Get-ChildItem -LiteralPath $root -Force | Remove-Item -Recurse -Force
}
"cleaned $root"
