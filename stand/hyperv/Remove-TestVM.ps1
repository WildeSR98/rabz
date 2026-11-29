# Remove-TestVM.ps1 - delete the WinDivert-Test VM and everything under E:\VMs\TestWinDivertNew.
#
# Checkpoints go too. Nothing outside the VM's own folder is touched: if the VM
# keeps any file elsewhere, the script refuses. A VM built under another name
# (New-TestVM.ps1 -VmName X -Root E:\VMs\TestWinDivertX) is removed the same way.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Root = 'E:\VMs\TestWinDivertNew'
)

$ErrorActionPreference = 'Stop'

$vmName = $VmName
$root   = $Root

# Checked before anything is deleted: only the stand's own folders are cleaned.
if ($root -notlike 'E:\VMs\TestWinDivert*') { throw "Refusing to clean unexpected folder $root" }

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

if (Test-Path -LiteralPath $root) {
    Remove-Item -LiteralPath $root -Recurse -Force
}
"cleaned $root"
