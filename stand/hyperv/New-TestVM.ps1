# New-TestVM.ps1 - create the WinDivert-Test VM on E: and boot the unattended installation.
#
# Usage:
#   powershell -File New-TestVM.ps1      # create and start the installation
#   powershell -File Remove-TestVM.ps1   # delete the VM and all its files, to start over
#   powershell -File New-TestVM.ps1 -VmName WinDivert-New -Root E:\VMs\TestWinDivertFresh
#                                        # build under another name while the old VM still works
#
# The image is Windows Server 2025 Standard Evaluation (Desktop Experience). The
# evaluation runs 180 days from the activation, not from the installation:
# Wait-Install.ps1 activates it at the end. The earlier Windows 10 LTSC 2021
# Evaluation image had expired and shut the VM down every hour.
#
# The machine of the stand lives in E:\VMs\TestWinDivertNew: it was built under
# the name WinDivert-New on 29.11.2026, while the LTSC machine still existed,
# and renamed after its checks.
#
# Secure Boot is off: the host's trust base rejects the image's boot loader
# ("The boot loader failed") - as it did with the LTSC 2021 image before. The
# driver is signed either way. With Secure Boot off a generation 2 VM asks for
# a key press before booting the DVD, so the key is sent from here.
#
# The VM goes to the LAN bridge by default (New-LanBridge.ps1): bypass checks
# need it. Pass -SwitchName 'Default Switch' to put the VM behind NAT instead.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Root = 'E:\VMs\TestWinDivertNew',
    [string]$Iso = 'E:\VMs\ISO\26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso',
    [string]$Answer = 'E:\VMs\ISO\unattend\unattend.iso',
    [ValidateSet('On', 'Off')][string]$SecureBoot = 'Off',
    [string]$SwitchName = 'LAN-Bridge'
)

$ErrorActionPreference = 'Stop'

if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "Switch '$SwitchName' does not exist. Run New-LanBridge.ps1 first."
}

$disk = "$Root\disk.vhdx"

foreach ($file in @($Iso, $Answer)) {
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing $file" }
}
if (Get-VM -Name $VmName -ErrorAction SilentlyContinue) {
    throw "VM '$VmName' already exists. Run Remove-TestVM.ps1 first to start over."
}
if (Test-Path -LiteralPath $disk) { throw "'$disk' already exists. Run Remove-TestVM.ps1 first." }

# 1. New VMs and disks go to E:\VMs by default.
$defaults = Get-VMHost
if ($defaults.VirtualHardDiskPath -ne 'E:\VMs' -or $defaults.VirtualMachinePath -ne 'E:\VMs') {
    Set-VMHost -VirtualHardDiskPath 'E:\VMs' -VirtualMachinePath 'E:\VMs'
}
New-Item -ItemType Directory -Force -Path "$Root\Snapshots" | Out-Null

# 2. The VM: generation 2 (UEFI), 4 GB, 4 vCPU, dynamic 40 GB disk, on $SwitchName.
New-VM -Name $VmName -Generation 2 -Path $Root -MemoryStartupBytes 4GB `
    -NewVHDPath $disk -NewVHDSizeBytes 40GB -SwitchName $SwitchName | Out-Null
Set-VMMemory -VMName $VmName -StartupBytes 4GB -DynamicMemoryEnabled $false
Set-VMProcessor -VMName $VmName -Count 4
Set-VM -Name $VmName -SnapshotFileLocation "$Root\Snapshots" `
    -SmartPagingFilePath $Root -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
# Guest Service Interface (host-to-guest file copy). Its name is localized, so by id.
Get-VMIntegrationService -VMName $VmName |
    Where-Object { $_.Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480*' } | Enable-VMIntegrationService
Set-VMFirmware -VMName $VmName -EnableSecureBoot $SecureBoot

# New-VM leaves an empty "Virtual Machines" folder next to the VM folder.
$stray = "$Root\Virtual Machines"
if ((Test-Path -LiteralPath $stray) -and
    @(Get-ChildItem -LiteralPath $stray -Recurse -Force -File).Count -eq 0) {
    Remove-Item -LiteralPath $stray -Recurse
}

# 3. Media and boot order: installation DVD, disk, answer-file DVD. No PXE.
$install = Add-VMDvdDrive -VMName $VmName -Path $Iso -Passthru
$answers = Add-VMDvdDrive -VMName $VmName -Path $Answer -Passthru
$bootDisk = Get-VMHardDiskDrive -VMName $VmName
Set-VMFirmware -VmName $VmName -BootOrder @($install, $bootDisk, $answers)

# 4. Start the installation.
Start-VM -Name $VmName
"VM:          $VmName  generation 2"
"Config:      $((Get-VM -Name $VmName).Path)"
"Disk:        $disk"
"Network:     $((Get-VMNetworkAdapter -VMName $VmName).SwitchName)"
"Secure Boot: $((Get-VMFirmware -VMName $VmName).SecureBoot)"
"Started at:  $(Get-Date -Format 'HH:mm:ss')"
if ($SecureBoot -eq 'Off') {
    # The DVD asks for a key press within a few seconds after power-on; the keys
    # go without any gap.
    & "$PSScriptRoot\Send-VMKey.ps1" -VmName $VmName -Seconds 60
}
