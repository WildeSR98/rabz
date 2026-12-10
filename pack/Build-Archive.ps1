# Build-Archive.ps1 - assemble the distributable archive of rabz.
#
# The archive holds one folder `rabz\`: the engine, the driver files, the settings
# with defaults, strategies, lists, fake blobs, the tester's targets, the licenses
# and a short manual. Unpack, run as administrator - that is the "ready" test of
# the plan.
#
# The engine and its data come from the repository; the driver files, the lists
# and the blobs are taken from the zapret bundle installed on this machine (the
# same files the stand copies into the guest), or from the folder named by -Bundle.
# The bundle must be 2.0.0: the strategies are written in its language.
#
#   powershell -ExecutionPolicy Bypass -File pack\Build-Archive.ps1 -Bundle E:\path\to\bundle
#
# The result: target\pack\rabz-<version>-windows-x64.zip. Plain ASCII: PowerShell 5.1.

param(
    [string]$Bundle = '',
    [string]$Out = '',
    # The strategy that rabz.toml names as active.
    [string]$Strategy = 'zapret-discord-youtube-2.0.0.toml',
    # Lists that the bundle ships but the archive does not need.
    [string[]]$SkipLists = @('*.backup')
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $repo 'target\release\rabz.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Build first: cargo build --release ($exe is missing)" }

if (-not $Bundle) {
    # By the running winws2.exe - the bundle 2.0.0; without the rights to read its
    # path - nowhere. The 1.10.4 bundle (winws.exe) does not suit the strategies.
    $running = Get-CimInstance Win32_Process -Filter "Name='winws2.exe'" | Select-Object -First 1
    if ($running -and $running.ExecutablePath) { $Bundle = Split-Path -Parent (Split-Path -Parent $running.ExecutablePath) }
    if (-not $Bundle) {
        $old = Get-CimInstance Win32_Process -Filter "Name='winws.exe'" | Select-Object -First 1
        if ($old) { throw 'The running bundle is 1.10.4 (winws.exe); the strategies are for 2.0.0. Pass -Bundle <folder with bin and lists of zapret-discord-youtube 2.0.0>.' }
    }
}
if (-not $Bundle) { throw 'Pass -Bundle <folder with bin and lists of the zapret bundle 2.0.0>.' }
foreach ($part in 'bin\WinDivert.dll', 'bin\WinDivert64.sys', 'lists', 'bin', 'utils\targets.txt') {
    if (-not (Test-Path -LiteralPath (Join-Path $Bundle $part))) { throw "The bundle has no $part" }
}
$strategies = Join-Path $repo 'strategies'
if (-not (Test-Path -LiteralPath (Join-Path $strategies $Strategy))) { throw "Strategy not found: $Strategy" }

$manifest = Get-Content -LiteralPath (Join-Path $repo 'Cargo.toml') -Raw
$version = [regex]::Match($manifest, '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
if (-not $version) { throw 'No version in Cargo.toml' }

$pack = Join-Path $repo 'target\pack'
$stage = Join-Path $pack 'stage'
$root = Join-Path $stage 'rabz'
if (-not $Out) { $Out = Join-Path $pack "rabz-$version-windows-x64.zip" }
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Force }
foreach ($sub in '', 'strategies', 'lists', 'bin', 'licenses') {
    New-Item -ItemType Directory -Force -Path (Join-Path $root $sub) | Out-Null
}

# The engine and the driver.
Copy-Item -LiteralPath $exe -Destination $root
Copy-Item -LiteralPath (Join-Path $Bundle 'bin\WinDivert.dll'), (Join-Path $Bundle 'bin\WinDivert64.sys') -Destination $root

# Settings with defaults: the strategy by its name, lists and the log level.
$settings = @"
# Settings of the engine rabz: what is common for the console, the tester and the service.
# Values are relative to this file; command-line keys are stronger than the file.
strategy = "strategies/$Strategy"
lists = "lists"
log = "info"
"@
[IO.File]::WriteAllText((Join-Path $root 'rabz.toml'), $settings, (New-Object Text.UTF8Encoding $false))

# Strategies and the fake blobs they name.
Get-ChildItem -LiteralPath $strategies -Filter *.toml | Copy-Item -Destination (Join-Path $root 'strategies')
$blobs = Get-ChildItem -LiteralPath (Join-Path $root 'strategies') -Filter *.toml | ForEach-Object {
    [regex]::Matches((Get-Content -LiteralPath $_.FullName -Raw), 'bin/([A-Za-z0-9_.-]+)') | ForEach-Object { $_.Groups[1].Value }
} | Sort-Object -Unique
foreach ($blob in $blobs) {
    $source = Join-Path $Bundle "bin\$blob"
    if (-not (Test-Path -LiteralPath $source)) { throw "A strategy names the blob $blob, the bundle has no such file" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $root 'bin')
}

# Lists as the bundle ships them; the tester's targets.
Get-ChildItem -LiteralPath (Join-Path $Bundle 'lists') -Filter *.txt | Where-Object {
    $name = $_.Name
    -not @($SkipLists | Where-Object { $name -like $_ }).Count
} | Copy-Item -Destination (Join-Path $root 'lists')
Copy-Item -LiteralPath (Join-Path $Bundle 'utils\targets.txt') -Destination $root

# The report script: what the engine does on the user's own machine.
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Get-Report.ps1') -Destination $root

# Licenses and the manual.
Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination $root
Get-ChildItem -LiteralPath (Join-Path $repo 'licenses') -File | Copy-Item -Destination (Join-Path $root 'licenses')
$readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'README.txt') -Raw -Encoding UTF8
$readme = $readme.Replace('@VERSION@', $version)
[IO.File]::WriteAllText((Join-Path $root 'README.txt'), $readme, (New-Object Text.UTF8Encoding $true))

# The zip: the folder `rabz` itself goes in, so that unpacking gives one folder.
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $Out, [System.IO.Compression.CompressionLevel]::Optimal, $false)

"archive: $Out ($([int]((Get-Item -LiteralPath $Out).Length / 1024)) KB)"
Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object { "  {0,-46} {1,10}" -f $_.FullName.Substring($root.Length + 1), $_.Length }
