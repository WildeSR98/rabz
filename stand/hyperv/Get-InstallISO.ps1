# Get-InstallISO.ps1 - download the Windows Server 2025 Standard Evaluation ISO to E:\VMs\ISO.
#
# The link is the official Microsoft Evaluation Center download (it redirects to
# software-static.download.prss.microsoft.com). Nothing is downloaded if the
# file is already there with the expected size.

$ErrorActionPreference = 'Stop'

$name = '26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso'
$dir  = 'E:\VMs\ISO'
$iso  = Join-Path $dir $name
$size = 6014152704
$url  = 'https://go.microsoft.com/fwlink/?linkid=2293312&clcid=0x409&culture=en-us'

New-Item -ItemType Directory -Force -Path $dir | Out-Null
if ((Test-Path -LiteralPath $iso) -and (Get-Item -LiteralPath $iso).Length -eq $size) {
    "already here: $iso"
    exit 0
}

"downloading to $iso ..."
# -C - resumes an interrupted download.
& curl.exe -fL --retry 5 --retry-delay 5 --retry-all-errors -C - -sS -o $iso $url
if ($LASTEXITCODE -ne 0) { throw "curl exit code $LASTEXITCODE" }

$actual = (Get-Item -LiteralPath $iso).Length
if ($actual -ne $size) { throw "downloaded $actual bytes, expected $size" }
"downloaded: $iso"
