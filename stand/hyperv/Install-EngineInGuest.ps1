# Install-EngineInGuest.ps1 - put the engine and the reference files into the guest.
#
# * rabz.exe comes from the host build (target\release) over the shared folder.
# * Lists, fake blobs and the WinDivert files come from the zapret bundle that is
#   installed on the host - the running winws.exe tells where it is - so the
#   engine works with exactly what the original uses. The driver is verified
#   against the SHA-256 recorded in docs/plan.md; on a mismatch the script says
#   so and exits with code 1. The library is taken from the same folder and is
#   only reported against the plan: bundle versions ship different builds of it
#   (1.10.4 differs from the hash in the plan).
# * TCP timestamps are switched on in the guest: the original's installer does
#   the same on the host, and fooling by timestamp does not work without them.
#
# Needs the administrator's PowerShell on the host (Hyper-V cmdlets, PowerShell
# Direct, reading the other process's path). The guest account is Admin with a
# blank password.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$EngineExe = '',
    [string]$Bundle = '',
    [string]$DriverSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2',
    [string]$LibrarySha256 = '16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0'
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Guest.ps1')

if (-not $EngineExe) {
    # <repo>\stand\hyperv -> <repo>\target\release\rabz.exe
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $EngineExe = Join-Path $repo 'target\release\rabz.exe'
}
if (-not (Test-Path -LiteralPath $EngineExe)) { throw "Engine not found: $EngineExe (run 'cargo build --release')" }

# Where the original is installed: by the running process, or anywhere on E:.
if (-not $Bundle) {
    $running = Get-CimInstance Win32_Process -Filter "Name='winws.exe' OR Name='winws2.exe'" | Select-Object -First 1
    if ($running) { $Bundle = Split-Path -Parent (Split-Path -Parent $running.ExecutablePath) }
    else { $Bundle = (Get-Item 'E:\*\zapret-discord-youtube-*\*\bin\WinDivert.dll' -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName | Split-Path -Parent }
}
if (-not $Bundle -or -not (Test-Path -LiteralPath (Join-Path $Bundle 'bin\WinDivert.dll'))) {
    throw 'The zapret bundle is not found. Pass -Bundle <folder with bin and lists>.'
}
"bundle: $Bundle"

$files = [ordered]@{
    'WinDivert.dll'                    = 'driver'
    'WinDivert64.sys'                  = 'driver'
    'tls_clienthello_www_google_com.bin' = 'blobs'
    'tls_clienthello_www_sferum_ru.bin'  = 'blobs'
    'stun2.bin'                        = 'blobs'
    'quic_initial_www_google_com.bin'  = 'blobs'
}
$lists = @('list-general.txt', 'list-general-user.txt', 'list-google.txt', 'ipset-all.txt')

# 1. Everything goes through the shared folder.
$ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
$remote = "\\$ip\Share"
net use $remote '' /user:Admin | Out-Null
try {
    $stage = "$remote\rabz"
    New-Item -ItemType Directory -Force -Path $stage, "$stage\lists" | Out-Null
    Copy-Item -LiteralPath $EngineExe -Destination "$stage\rabz.exe" -Force
    foreach ($name in $files.Keys) {
        Copy-Item -LiteralPath (Join-Path $Bundle "bin\$name") -Destination "$stage\$name" -Force
    }
    foreach ($name in $lists) {
        Copy-Item -LiteralPath (Join-Path $Bundle "lists\$name") -Destination "$stage\lists\$name" -Force
    }
} finally {
    net use $remote /delete | Out-Null
}
"copied: engine $((Get-Item -LiteralPath $EngineExe).Length) bytes, $($files.Count) files and $($lists.Count) lists from the bundle"

# 2. Inside the guest: put the files in place, check the driver, switch on timestamps.
$place = {
    param($a)
    $ErrorActionPreference = 'Stop'
    $expectedDriver = $a.driver
    $expectedLibrary = $a.library
    $dir = 'C:\rabz'
    New-Item -ItemType Directory -Force -Path "$dir\lists", "$dir\blobs" | Out-Null
    $stage = 'C:\Share\rabz'
    Move-Item -LiteralPath "$stage\rabz.exe" -Destination "$dir\rabz.exe" -Force
    foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
        Move-Item -LiteralPath "$stage\$name" -Destination "$dir\$name" -Force
    }
    foreach ($name in 'tls_clienthello_www_google_com.bin', 'tls_clienthello_www_sferum_ru.bin', 'stun2.bin', 'quic_initial_www_google_com.bin') {
        Move-Item -LiteralPath "$stage\$name" -Destination "$dir\blobs\$name" -Force
    }
    Get-ChildItem -LiteralPath "$stage\lists" -File | ForEach-Object {
        Move-Item -LiteralPath $_.FullName -Destination "$dir\lists\$($_.Name)" -Force
    }
    Remove-Item -LiteralPath 'C:\Share\rabz' -Recurse -Force
    # An empty hostlist: nothing matches, every packet is passed through untouched.
    Set-Content -LiteralPath "$dir\lists\empty.txt" -Value '' -Encoding ASCII

    # Fooling by timestamp needs TCP timestamps, as on the host where the original runs.
    netsh interface tcp set global timestamps=enabled | Out-Null
    $timestamps = (netsh interface tcp show global | Select-String -Pattern 'Timestamps').Line.Trim()

    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Driver       = (Get-FileHash -LiteralPath "$dir\WinDivert64.sys" -Algorithm SHA256).Hash.ToLower()
        Library      = (Get-FileHash -LiteralPath "$dir\WinDivert.dll" -Algorithm SHA256).Hash.ToLower()
        DriverOk     = ((Get-FileHash -LiteralPath "$dir\WinDivert64.sys" -Algorithm SHA256).Hash.ToLower() -eq $expectedDriver)
        LibraryOk    = ((Get-FileHash -LiteralPath "$dir\WinDivert.dll" -Algorithm SHA256).Hash.ToLower() -eq $expectedLibrary)
        Timestamps   = $timestamps
        Defender     = if ($defender) { "enabled=$($defender.RealTimeProtectionEnabled)" } else { 'not available' }
        Detections   = @((Get-MpThreatDetection -ErrorAction SilentlyContinue).Resources | ForEach-Object { $_ }) -join '; '
        Files        = @(Get-ChildItem -LiteralPath $dir -Recurse -File |
            ForEach-Object { "{0}  {1}" -f $_.FullName.Substring($dir.Length + 1), $_.Length }) -join "`n"
    }
}
$report = Invoke-Command -VMName $VmName -Credential $GuestCredential -ScriptBlock $place `
    -ArgumentList (, @{ driver = $DriverSha256; library = $LibrarySha256 })

$report.Files -split "`n" | ForEach-Object { "  guest file: $_" }
"driver SHA-256   : $($report.Driver)  match: $($report.DriverOk)"
"library SHA-256  : $($report.Library)  match: $($report.LibraryOk)"
"TCP timestamps   : $($report.Timestamps)"
"Defender in guest: $($report.Defender)  detections: [$($report.Detections)]"
if (-not $report.DriverOk) {
    'STOP: the driver differs from the one recorded in docs/plan.md - nothing is started.'
    exit 1
}
if (-not $report.LibraryOk) {
    'note: the library differs from the hash in docs/plan.md. It is the one the original runs with.'
}
exit 0
