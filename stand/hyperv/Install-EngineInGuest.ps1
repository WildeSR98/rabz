# Install-EngineInGuest.ps1 - put the engine, the strategy and the reference files into the guest.
#
# * rabz.exe comes from the host build (target\release) over the shared folder.
# * WebProbe.ps1 (the request measurer of every check) and send-probe.ps1 go
#   next to it in C:\rabz.
# * Lists, fake blobs and the WinDivert files come from the zapret bundle 2.0.0 -
#   the running winws2.exe tells where it is, or -Bundle names the folder - so
#   the engine works with exactly what the original uses. Without the path of the
#   running process (no rights to read it) the search on E: may take the 1.10.4
#   folder first: its blobs do not suit the strategies 2.0.0, so pass -Bundle.
#   The driver is verified against the SHA-256 recorded in docs/plan.md; on a
#   mismatch the script says so and exits with code 1. The library is taken from
#   the same folder and is only reported against the plan: bundle versions ship
#   different builds of it (1.10.4 differs from the hash in the plan).
# * The strategy of the repo (strategies\*.toml), by default the service one, is
#   copied as nine.toml with its base pointed to C:\rabz - the name the other
#   stand scripts start. The blobs and lists are only those its profiles name.
#   A second copy under the name autolist.toml is what Test-Autolist.ps1 starts.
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
    [string]$Strategy = '',
    [string]$DriverSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2',
    [string]$LibrarySha256 = '16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0',
    # Folder with test datagrams for the guest (made by `cargo run --features testutil --example fixtures -- DIR`).
    [string]$FixturesDir = ''
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Guest.ps1')

if (-not $EngineExe) {
    # <repo>\stand\hyperv -> <repo>\target\release\rabz.exe
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $EngineExe = Join-Path $repo 'target\release\rabz.exe'
}
if (-not (Test-Path -LiteralPath $EngineExe)) { throw "Engine not found: $EngineExe (run 'cargo build --release')" }
if (-not $Strategy) { $Strategy = Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'strategies\zapret-discord-youtube-2.0.0.toml' }
if (-not (Test-Path -LiteralPath $Strategy)) { throw "Strategy not found: $Strategy" }

# Where the original is installed: by the running process, or anywhere on E:.
if (-not $Bundle) {
    $running = Get-CimInstance Win32_Process -Filter "Name='winws.exe' OR Name='winws2.exe'" | Select-Object -First 1
    # The path of a process running as administrator is not readable without rights: then search on E:.
    if ($running -and $running.ExecutablePath) { $Bundle = Split-Path -Parent (Split-Path -Parent $running.ExecutablePath) }
    else { $Bundle = (Get-Item 'E:\*\zapret-discord-youtube-*\*\bin\WinDivert.dll' -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName | Split-Path -Parent }
}
if (-not $Bundle -or -not (Test-Path -LiteralPath (Join-Path $Bundle 'bin\WinDivert.dll'))) {
    throw 'The zapret bundle is not found. Pass -Bundle <folder with bin and lists>.'
}
"bundle: $Bundle"

# The blobs and the lists the strategy's profiles name; [update] names remote paths too,
# and the autolist file is the engine's own - those are left out.
$profileText = ([IO.File]::ReadAllText($Strategy) -split '(?m)^\[update\]')[0]
$blobs = @([regex]::Matches($profileText, 'bin/([A-Za-z0-9_.-]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$lists = @([regex]::Matches($profileText, '\b((?:list|ipset)-[a-z-]+\.txt)') | ForEach-Object { $_.Groups[1].Value } |
    Sort-Object -Unique | Where-Object { Test-Path -LiteralPath (Join-Path $Bundle "lists\$_") })
$missing = @([regex]::Matches($profileText, '\b((?:list|ipset)-[a-z-]+\.txt)') | ForEach-Object { $_.Groups[1].Value } |
    Sort-Object -Unique | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Bundle "lists\$_")) })
if ($missing) { "not in the bundle (left out): $($missing -join ', ')" }
$fixtureCount = 0

# The guest copy of the strategy: blobs are looked up from C:\rabz, lists come from the
# lists folder named by rabz.toml. The strategy keeps the autolist itself; a second copy
# under the name autolist.toml is what Test-Autolist.ps1 starts.
$strategyText = [IO.File]::ReadAllText($Strategy) -replace '(?m)^base\s*=.*$', "base = 'C:\rabz'"
if ($strategyText -notmatch 'autolist\s*=\s*true') { throw 'The strategy has no profile with an autolist: the autolist copy is not made' }
$autolistText = $strategyText
# The engine's settings in the guest: found next to rabz.exe, so every command takes them.
# The stand keeps the status line every 5 s in the log: level debug.
$settingsText = "strategy = `"strategies/nine.toml`"`nlists = `"lists`"`nlog = `"debug`"`n"

# 1. Everything goes through the shared folder.
$ip = @(Get-VMNetworkAdapter -VMName $VmName).IPAddresses |
    Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $ip) { throw "The guest of '$VmName' has no IPv4 address yet" }
$remote = "\\$ip\Share"
net use $remote '' /user:Admin | Out-Null
try {
    $stage = "$remote\rabz"
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($sub in 'lists', 'bin', 'strategies', 'fixtures') { New-Item -ItemType Directory -Force -Path "$stage\$sub" | Out-Null }
    Copy-Item -LiteralPath $EngineExe -Destination "$stage\rabz.exe" -Force
    foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
        Copy-Item -LiteralPath (Join-Path $Bundle "bin\$name") -Destination "$stage\$name" -Force
    }
    foreach ($name in $blobs) {
        Copy-Item -LiteralPath (Join-Path $Bundle "bin\$name") -Destination "$stage\bin\$name" -Force
    }
    foreach ($name in $lists) {
        Copy-Item -LiteralPath (Join-Path $Bundle "lists\$name") -Destination "$stage\lists\$name" -Force
    }
    [IO.File]::WriteAllText("$stage\strategies\nine.toml", $strategyText, (New-Object Text.UTF8Encoding $false))
    [IO.File]::WriteAllText("$stage\strategies\autolist.toml", $autolistText, (New-Object Text.UTF8Encoding $false))
    [IO.File]::WriteAllText("$stage\rabz.toml", $settingsText, (New-Object Text.UTF8Encoding $false))
    # The probe sender for Compare-Probes.ps1 and the request measurer for every
    # check of the stand (the guest's curl may not know --write-out).
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Send-Probe.ps1') -Destination "$stage\send-probe.ps1" -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'WebProbe.ps1') -Destination "$stage\WebProbe.ps1" -Force
    $targets = Join-Path $Bundle 'utils\targets.txt'
    if (Test-Path -LiteralPath $targets) { Copy-Item -LiteralPath $targets -Destination "$stage\targets.txt" -Force }
    # Test datagrams (QUIC Initial with a ClientHello): every file of the folder.
    if ($FixturesDir) {
        $fixtureCount = @(Get-ChildItem -LiteralPath $FixturesDir -File).Count
        Get-ChildItem -LiteralPath $FixturesDir -File | Copy-Item -Destination "$stage\fixtures\" -Force
    }
} finally {
    net use $remote /delete | Out-Null
}
"copied: engine $((Get-Item -LiteralPath $EngineExe).Length) bytes, $($blobs.Count) blobs, $($lists.Count) lists, strategy $(Split-Path -Leaf $Strategy) (+ autolist copy), $fixtureCount fixtures"

# 2. Inside the guest: put the files in place, check the driver, switch on timestamps.
$place = {
    param($a)
    $ErrorActionPreference = 'Stop'
    $dir = 'C:\rabz'
    New-Item -ItemType Directory -Force -Path "$dir\lists", "$dir\bin", "$dir\strategies", "$dir\fixtures" | Out-Null
    $stage = 'C:\Share\rabz'
    Move-Item -LiteralPath "$stage\rabz.exe" -Destination "$dir\rabz.exe" -Force
    Move-Item -LiteralPath "$stage\rabz.toml" -Destination "$dir\rabz.toml" -Force
    Move-Item -LiteralPath "$stage\send-probe.ps1" -Destination "$dir\send-probe.ps1" -Force
    Move-Item -LiteralPath "$stage\WebProbe.ps1" -Destination "$dir\WebProbe.ps1" -Force
    # The driver file is locked while the WinDivert driver stays loaded after a run.
    & sc.exe stop WinDivert | Out-Null
    foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
        $same = (Test-Path -LiteralPath "$dir\$name") -and
            ((Get-FileHash -LiteralPath "$dir\$name").Hash -eq (Get-FileHash -LiteralPath "$stage\$name").Hash)
        if ($same) {
            Remove-Item -LiteralPath "$stage\$name" -Force
        } else {
            Move-Item -LiteralPath "$stage\$name" -Destination "$dir\$name" -Force
        }
    }
    foreach ($sub in 'bin', 'lists', 'strategies', 'fixtures') {
        Get-ChildItem -LiteralPath "$stage\$sub" -File | ForEach-Object {
            Move-Item -LiteralPath $_.FullName -Destination "$dir\$sub\$($_.Name)" -Force
        }
    }
    if (Test-Path -LiteralPath "$stage\targets.txt") {
        Move-Item -LiteralPath "$stage\targets.txt" -Destination "$dir\targets.txt" -Force
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
    # An empty hostlist: nothing matches, every packet is passed through untouched.
    Set-Content -LiteralPath "$dir\lists\empty.txt" -Value '' -Encoding ASCII

    # Fooling by timestamp needs TCP timestamps, as on the host where the original runs.
    netsh interface tcp set global timestamps=enabled | Out-Null
    $timestamps = (netsh interface tcp show global | Select-String -Pattern 'Timestamps').Line.Trim()

    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Driver       = (Get-FileHash -LiteralPath "$dir\WinDivert64.sys" -Algorithm SHA256).Hash.ToLower()
        Library      = (Get-FileHash -LiteralPath "$dir\WinDivert.dll" -Algorithm SHA256).Hash.ToLower()
        DriverOk     = ((Get-FileHash -LiteralPath "$dir\WinDivert64.sys" -Algorithm SHA256).Hash.ToLower() -eq $a.driver)
        LibraryOk    = ((Get-FileHash -LiteralPath "$dir\WinDivert.dll" -Algorithm SHA256).Hash.ToLower() -eq $a.library)
        Timestamps   = $timestamps
        Defender     = if ($defender) { "enabled=$($defender.RealTimeProtectionEnabled)" } else { 'not available' }
        Detections   = @((Get-MpThreatDetection -ErrorAction SilentlyContinue).Resources | ForEach-Object { $_ }) -join '; '
        Files        = @(Get-ChildItem -LiteralPath $dir -Recurse -File |
            ForEach-Object { "{0}  {1}" -f $_.FullName.Substring($dir.Length + 1), $_.Length }) -join "`n"
        Autolist     = (Select-String -LiteralPath "$dir\strategies\autolist.toml" -Pattern 'autolist').Line -join ' | '
    }
}
$report = Invoke-Command -VMName $VmName -Credential $GuestCredential -ScriptBlock $place `
    -ArgumentList (, @{ driver = $DriverSha256; library = $LibrarySha256 })

$report.Files -split "`n" | ForEach-Object { "  guest file: $_" }
"driver SHA-256   : $($report.Driver)  match: $($report.DriverOk)"
"library SHA-256  : $($report.Library)  match: $($report.LibraryOk)"
"TCP timestamps   : $($report.Timestamps)"
"autolist in copy : $($report.Autolist)"
"Defender in guest: $($report.Defender)  detections: [$($report.Detections)]"
if (-not $report.DriverOk) {
    'STOP: the driver differs from the one recorded in docs/plan.md - nothing is started.'
    exit 1
}
if (-not $report.LibraryOk) {
    'note: the library differs from the hash in docs/plan.md. It is the one the original runs with.'
}
exit 0
