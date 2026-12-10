# Get-VMScreen.ps1 - save a thumbnail of a running VM's screen as PNG through Hyper-V WMI.
# Usage: powershell -File Get-VMScreen.ps1 -VmName WinDivert-Test -OutFile E:\VMs\scratch\screen.png
param(
    [string]$VmName = 'WinDivert-Test',
    # The stand's scratch folder: it is created when missing.
    [string]$OutFile = 'E:\VMs\scratch\screen.png',
    [int]$Width = 640,
    [int]$Height = 480
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutFile) | Out-Null

$namespace = 'root\virtualization\v2'
$system = Get-CimInstance -Namespace $namespace -ClassName Msvm_ComputerSystem -Filter "ElementName='$VmName'"
if (-not $system) { throw "VM '$VmName' not found" }
$settings = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_VirtualSystemSettingData |
    Where-Object { $_.VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized' }
$service = Get-CimInstance -Namespace $namespace -ClassName Msvm_VirtualSystemManagementService
$thumb = Invoke-CimMethod -InputObject $service -MethodName GetVirtualSystemThumbnailImage `
    -Arguments @{ TargetSystem = $settings; WidthPixels = $Width; HeightPixels = $Height }
if ($thumb.ReturnValue -ne 0) { throw "GetVirtualSystemThumbnailImage returned $($thumb.ReturnValue)" }

# The thumbnail is 16 bits per pixel, RGB 565, little-endian. Convert to RGB24.
$bytes = $thumb.ImageData
$table5 = 0..31 | ForEach-Object { [byte](($_ * 255) / 31) }
$table6 = 0..63 | ForEach-Object { [byte](($_ * 255) / 63) }
$stride = $Width * 3
$buffer = New-Object byte[] ($stride * $Height)
for ($y = 0; $y -lt $Height; $y++) {
    $row = $y * $stride
    $index = $y * $Width * 2
    for ($x = 0; $x -lt $Width; $x++) {
        $pixel = [int]$bytes[$index] -bor ([int]$bytes[$index + 1] -shl 8)
        $o = $row + $x * 3
        $buffer[$o] = $table5[$pixel -band 0x1F]                 # blue
        $buffer[$o + 1] = $table6[($pixel -shr 5) -band 0x3F]    # green
        $buffer[$o + 2] = $table5[($pixel -shr 11) -band 0x1F]   # red
        $index += 2
    }
}

Add-Type -AssemblyName System.Drawing
$pin = [System.Runtime.InteropServices.GCHandle]::Alloc($buffer, [System.Runtime.InteropServices.GCHandleType]::Pinned)
try {
    $bitmap = New-Object System.Drawing.Bitmap $Width, $Height, $stride,
        ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb), $pin.AddrOfPinnedObject()
    try { $bitmap.Save($OutFile, [System.Drawing.Imaging.ImageFormat]::Png) } finally { $bitmap.Dispose() }
} finally { $pin.Free() }

"saved $OutFile ($([math]::Round((Get-Item -LiteralPath $OutFile).Length / 1KB)) KB) from '$VmName' at $(Get-Date -Format 'HH:mm:ss')"
