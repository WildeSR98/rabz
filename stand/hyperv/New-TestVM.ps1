# New-TestVM.ps1 - create the WinDivert-Test VM on E: and boot the unattended installation.
#
# Usage:
#   powershell -File New-TestVM.ps1      # create and start the installation
#   powershell -File Remove-TestVM.ps1   # delete the VM and all its files, to start over
#
# Secure Boot is turned off in the VM: the 2021 boot loader of the LTSC image is
# signed with the previous certificate and the current host rejects it, and
# test-signed drivers need Secure Boot off anyway. With Secure Boot off a
# generation 2 VM asks for a key press before booting the DVD - run
# Send-VMKey.ps1 right after this script.
#
# The VM goes to the LAN bridge by default (New-LanBridge.ps1): bypass checks
# need it. Pass -SwitchName 'Default Switch' to put the VM behind NAT instead.

param([string]$SwitchName = 'LAN-Bridge')

$ErrorActionPreference = 'Stop'

if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "Switch '$SwitchName' does not exist. Run New-LanBridge.ps1 first."
}

$vmName = 'WinDivert-Test'
$root   = 'E:\VMs\TestWinDivert'
$disk   = "$root\disk.vhdx"
$iso    = 'E:\VMs\ISO\19044.1288.211006-0501.21h2_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso'
$answer = 'E:\VMs\ISO\unattend\unattend.iso'

foreach ($file in @($iso, $answer)) {
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing $file" }
}
if (Get-VM -Name $vmName -ErrorAction SilentlyContinue) {
    throw "VM '$vmName' already exists. Run Remove-TestVM.ps1 first to start over."
}
if (Test-Path -LiteralPath $disk) { throw "'$disk' already exists. Run Remove-TestVM.ps1 first." }

# 1. New VMs and disks go to E:\VMs by default.
$defaults = Get-VMHost
if ($defaults.VirtualHardDiskPath -ne 'E:\VMs' -or $defaults.VirtualMachinePath -ne 'E:\VMs') {
    Set-VMHost -VirtualHardDiskPath 'E:\VMs' -VirtualMachinePath 'E:\VMs'
}
New-Item -ItemType Directory -Force -Path "$root\Snapshots" | Out-Null

# 2. The VM: generation 2 (UEFI), 4 GB, 4 vCPU, dynamic 40 GB disk, on $SwitchName.
New-VM -Name $vmName -Generation 2 -Path $root -MemoryStartupBytes 4GB `
    -NewVHDPath $disk -NewVHDSizeBytes 40GB -SwitchName $SwitchName | Out-Null
Set-VMMemory -VMName $vmName -StartupBytes 4GB -DynamicMemoryEnabled $false
Set-VMProcessor -VMName $vmName -Count 4
Set-VM -Name $vmName -SnapshotFileLocation "$root\Snapshots" `
    -SmartPagingFilePath $root -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
# Guest Service Interface (host-to-guest file copy). Its name is localized, so by id.
Get-VMIntegrationService -VMName $vmName |
    Where-Object { $_.Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480*' } | Enable-VMIntegrationService
Set-VMFirmware -VMName $vmName -EnableSecureBoot Off

# New-VM leaves an empty "Virtual Machines" folder next to the VM folder.
$stray = "$root\Virtual Machines"
if ((Test-Path -LiteralPath $stray) -and
    @(Get-ChildItem -LiteralPath $stray -Recurse -Force -File).Count -eq 0) {
    Remove-Item -LiteralPath $stray -Recurse
}

# 3. Media and boot order: installation DVD, disk, answer-file DVD. No PXE.
$install = Add-VMDvdDrive -VMName $vmName -Path $iso -Passthru
$answers = Add-VMDvdDrive -VMName $vmName -Path $answer -Passthru
$bootDisk = Get-VMHardDiskDrive -VMName $vmName
Set-VMFirmware -VMName $vmName -BootOrder @($install, $bootDisk, $answers)

# 4. Start the installation. The DVD asks for a key press within a few seconds
#    after power-on, so the keys are sent from here, without any gap.
Start-VM -Name $vmName
"VM:          $vmName  generation 2"
"Config:      $((Get-VM -Name $vmName).Path)"
"Disk:        $disk"
"Snapshots:   $root\Snapshots"
"Network:     $((Get-VMNetworkAdapter -VMName $vmName).SwitchName)"
"Secure Boot: $((Get-VMFirmware -VMName $vmName).SecureBoot)"
"Started at:  $(Get-Date -Format 'HH:mm:ss')"
& "$PSScriptRoot\Send-VMKey.ps1" -VmName $vmName -Seconds 60
