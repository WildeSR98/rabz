# Get-InstallISO.ps1 - download the Windows 10 Enterprise LTSC 2021 Evaluation ISO to E:\VMs\ISO.
#
# The link is the official Microsoft Evaluation Center download. Nothing is
# downloaded if the file is already there with the expected size.

$ErrorActionPreference = 'Stop'

$name = '19044.1288.211006-0501.21h2_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso'
$dir  = 'E:\VMs\ISO'
$iso  = Join-Path $dir $name
$size = 4898582528
$url  = "https://software-download.microsoft.com/download/db/444969d5-f34g-4e03-ac9d-1f9786c69161/$name"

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
