# Get-Report.ps1 - collect what the engine does on this machine, so that a
# problem can be looked into without the machine: the tester's table and the
# engine's log for two minutes under load. Run as administrator, next to
# rabz.exe:
#
#   powershell -ExecutionPolicy Bypass -File .\Get-Report.ps1
#
# The report is one file next to the folder: rabz-report-<date>.zip
#   system.txt   Windows, processor, memory, adapters, services, rabz.exe
#   tester.txt   rabz test: targets without the engine and with the strategy
#   engine.log   rabz run for two minutes with the debug log, and its totals
#   load.txt     what the machine was doing while the engine ran
#   rabz.toml, rabz.log   the settings and the service log, if there is one
# While the engine runs the script makes requests and downloads up to 300 MB:
# the download is what costs the engine most (the Youtube WS mode).
# Nothing is installed: the service is not touched, the WinDivert driver is
# loaded only while rabz.exe runs.
# Plain ASCII: PowerShell 5.1 reads BOM-less files in the ANSI code page.

param(
    [int]$Seconds = 120,
    # The download stops at 30 s or at this much; the last answer of 50 MB may
    # overshoot, so 250 keeps the total within 300 MB.
    [int]$DownloadMb = 250,
    [string]$DownloadUrl = 'https://speed.cloudflare.com/__down?bytes=50000000'
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open the terminal as administrator and run the script again.'
}
Set-Location -LiteralPath $PSScriptRoot
if (-not (Test-Path -LiteralPath '.\rabz.exe')) {
    throw 'Put Get-Report.ps1 next to rabz.exe and run it from there.'
}
# Two interceptors interfere with each other; so do two copies of this one.
foreach ($name in 'zapret', 'winws', 'winws2', 'rabz') {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($service -and $service.Status -eq 'Running') {
        throw "The service '$name' is running. Stop it first: the report runs the engine in the console."
    }
}

$stamp = Get-Date -Format 'yyyy-MM-dd-HHmm'
$report = Join-Path $PSScriptRoot "report-$stamp"
New-Item -ItemType Directory -Path $report | Out-Null
$utf8 = New-Object Text.UTF8Encoding $false

# --- The machine -----------------------------------------------------------------
$system = @()
$os = Get-CimInstance Win32_OperatingSystem
$system += "Windows: $($os.Caption) $($os.Version), build $($os.BuildNumber), $($os.OSArchitecture)"
foreach ($cpu in @(Get-CimInstance Win32_Processor)) {
    $system += "Processor: $($cpu.Name.Trim()) - $($cpu.NumberOfCores) cores, $($cpu.NumberOfLogicalProcessors) logical"
}
$system += 'Memory: {0:N1} GB' -f ($os.TotalVisibleMemorySize / 1MB)
$system += 'Adapters:'
$system += @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
    "  $($_.Name) - $($_.InterfaceDescription) - $($_.LinkSpeed)"
})
$system += 'Services:'
foreach ($name in 'zapret', 'rabz', 'WinDivert') {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    $state = if ($service) { "$($service.Status)" } else { 'not installed' }
    $system += '  {0,-10} {1}' -f $name, $state
}
$exe = Get-Item -LiteralPath '.\rabz.exe'
$system += "rabz.exe: $($exe.Length) bytes, sha256 $((Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash)"
$system += "PowerShell $($PSVersionTable.PSVersion); " + ((& curl.exe --version | Select-Object -First 1) -join '')
[IO.File]::WriteAllLines((Join-Path $report 'system.txt'), [string[]]$system, $utf8)

# The engine writes UTF-8: a redirect made by cmd keeps the bytes as they are.
function Save-Command([string]$Command, [string]$File) {
    & cmd.exe /c "$Command > `"$File`" 2>&1"
    $LASTEXITCODE
}

# --- The tester ------------------------------------------------------------------
"1 of 3. the tester: every target without the engine and with the strategy (up to three minutes) ..."
$code = Save-Command '.\rabz.exe test --timeout 8' (Join-Path $report 'tester.txt')
"      exit $code"

# --- The engine under load -------------------------------------------------------
"2 of 3. the engine for $Seconds seconds: requests for 30 s, then a download of up to $DownloadMb MB ..."
$engineLog = Join-Path $report 'engine.log'
$engine = Start-Process -FilePath 'cmd.exe' -WindowStyle Hidden -PassThru -ArgumentList `
    "/c `"`"$($exe.FullName)`" run --duration $Seconds --log-level debug > `"$engineLog`" 2>&1`""
Start-Sleep -Seconds 5
$ErrorActionPreference = 'Continue'
$load = @()
$watch = [Diagnostics.Stopwatch]::StartNew()
$requests = 0
$opened = 0
while ($watch.Elapsed.TotalSeconds -lt 30) {
    foreach ($url in 'https://www.youtube.com', 'https://discord.com', 'https://www.google.com') {
        & curl.exe -s -o NUL -m 5 $url
        $requests++
        if ($LASTEXITCODE -eq 0) { $opened++ }
    }
}
$load += "requests for {0:N0} s: {1} made, {2} answered (www.youtube.com, discord.com, www.google.com)" -f `
    $watch.Elapsed.TotalSeconds, $requests, $opened
$file = [IO.Path]::GetTempFileName()
$watch.Restart()
$bytes = 0
$answers = 0
while ($watch.Elapsed.TotalSeconds -lt 30 -and $bytes -lt $DownloadMb * 1MB) {
    Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
    & curl.exe -s -o $file -m 20 $DownloadUrl
    if (Test-Path -LiteralPath $file) {
        $bytes += (Get-Item -LiteralPath $file).Length
        $answers++
    }
}
$seconds = $watch.Elapsed.TotalSeconds
Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
$load += 'download for {0:N0} s: {1:N0} MB in {2} answers, {3:N0} Mbit/s on average ({4})' -f `
    $seconds, ($bytes / 1MB), $answers, ($bytes * 8 / 1e6 / [Math]::Max($seconds, 0.001)), $DownloadUrl
$ErrorActionPreference = 'Stop'
$engine.WaitForExit()
$load += "engine exit code: $($engine.ExitCode)"
[IO.File]::WriteAllLines((Join-Path $report 'load.txt'), [string[]]$load, $utf8)
"      done"

# --- The archive -----------------------------------------------------------------
"3 of 3. packing the report ..."
foreach ($name in 'rabz.toml', 'rabz.log') {
    if (Test-Path -LiteralPath $name) { Copy-Item -LiteralPath $name -Destination $report }
}
$zip = Join-Path $PSScriptRoot "rabz-report-$stamp.zip"
Compress-Archive -Path (Join-Path $report '*') -DestinationPath $zip -Force
Remove-Item -LiteralPath $report -Recurse -Force
"Report: $zip"
