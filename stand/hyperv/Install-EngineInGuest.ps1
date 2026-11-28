# Install-EngineInGuest.ps1 - put the engine, the WinDivert driver files and the lists into the guest.
#
# * rabz.exe is copied over the shared folder from the host build.
# * The driver files are downloaded inside the guest straight from the zapret
#   bundle (Flowseal/zapret-discord-youtube) - nothing of the driver touches the
#   host - and checked against the SHA-256 recorded in docs/plan.md. If either
#   hash differs, the script says so and exits with code 1.
# * The lists are downloaded into the guest too.
#
# Needs the administrator's PowerShell on the host (Hyper-V cmdlets and
# PowerShell Direct). The guest account is Admin with a blank password.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$EngineExe = '',
    [string]$DriverSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2',
    [string]$LibrarySha256 = '16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0'
)

$ErrorActionPreference = 'Stop'

if (-not $EngineExe) {
    # <repo>\stand\hyperv -> <repo>\target\release\rabz.exe
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $EngineExe = Join-Path $repo 'target\release\rabz.exe'
}
if (-not (Test-Path -LiteralPath $EngineExe)) { throw "Engine not found: $EngineExe (run 'cargo build --release')" }

$empty = New-Object System.Security.SecureString
$credential = New-Object System.Management.Automation.PSCredential('Admin', $empty)

# 1. The engine goes through the shared folder.
$ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
$remote = "\\$ip\Share"
net use $remote '' /user:Admin | Out-Null
try {
    New-Item -ItemType Directory -Force -Path "$remote\rabz" | Out-Null
    Copy-Item -LiteralPath $EngineExe -Destination "$remote\rabz\rabz.exe" -Force
} finally {
    net use $remote /delete | Out-Null
}
"engine copied to the guest: $EngineExe ($((Get-Item -LiteralPath $EngineExe).Length) bytes)"

# 2. Inside the guest: move the engine, download the driver files and the lists.
$setup = {
    param($expectedDriver, $expectedLibrary)
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $dir = 'C:\rabz'
    New-Item -ItemType Directory -Force -Path "$dir\lists" | Out-Null
    Move-Item -LiteralPath 'C:\Share\rabz\rabz.exe' -Destination "$dir\rabz.exe" -Force
    Remove-Item -LiteralPath 'C:\Share\rabz' -Recurse -Force

    $bundle = 'https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main'
    foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
        Invoke-WebRequest -Uri "$bundle/bin/$name" -OutFile "$dir\$name" -UseBasicParsing
    }
    foreach ($name in 'list-general.txt', 'list-google.txt', 'ipset-all.txt') {
        Invoke-WebRequest -Uri "$bundle/lists/$name" -OutFile "$dir\lists\$name" -UseBasicParsing
    }
    # An empty hostlist: nothing matches, every packet is passed through untouched.
    Set-Content -LiteralPath "$dir\lists\empty.txt" -Value '' -Encoding ASCII

    $signature = Get-AuthenticodeSignature -LiteralPath "$dir\WinDivert64.sys"
    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Driver       = (Get-FileHash -LiteralPath "$dir\WinDivert64.sys" -Algorithm SHA256).Hash.ToLower()
        Library      = (Get-FileHash -LiteralPath "$dir\WinDivert.dll" -Algorithm SHA256).Hash.ToLower()
        DriverOk     = ((Get-FileHash -LiteralPath "$dir\WinDivert64.sys" -Algorithm SHA256).Hash.ToLower() -eq $expectedDriver)
        LibraryOk    = ((Get-FileHash -LiteralPath "$dir\WinDivert.dll" -Algorithm SHA256).Hash.ToLower() -eq $expectedLibrary)
        DriverSigner = "$($signature.Status): $($signature.SignerCertificate.Subject)"
        Defender     = if ($defender) { "enabled=$($defender.RealTimeProtectionEnabled)" } else { 'not available' }
        Detections   = @((Get-MpThreatDetection -ErrorAction SilentlyContinue).Resources | ForEach-Object { $_ }) -join '; '
        Files        = @(Get-ChildItem -LiteralPath $dir -Recurse -File |
            ForEach-Object { "{0}  {1}" -f $_.FullName.Substring($dir.Length + 1), $_.Length }) -join "`n"
    }
}
$report = Invoke-Command -VMName $VmName -Credential $credential -ScriptBlock $setup `
    -ArgumentList $DriverSha256, $LibrarySha256

$report.Files -split "`n" | ForEach-Object { "  guest file: $_" }
"driver signature : $($report.DriverSigner)"
"driver SHA-256   : $($report.Driver)  match: $($report.DriverOk)"
"library SHA-256  : $($report.Library)  match: $($report.LibraryOk)"
"Defender in guest: $($report.Defender)  detections: [$($report.Detections)]"
if (-not $report.DriverOk -or -not $report.LibraryOk) {
    "STOP: the files differ from the ones recorded in docs/plan.md - nothing is started."
    exit 1
}
exit 0
