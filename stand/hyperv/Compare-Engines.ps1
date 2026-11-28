# Compare-Engines.ps1 - the original on the host against the Rust engine in the guest.
#
# Both systems sit in the same LAN (the guest is on the bridge), so both meet the
# same provider. The provider is not constant: the same request succeeds and
# fails at different minutes. Therefore the columns are measured in turns, round
# after round, so that in every round all of them see the provider as it is:
#   original  - from the host, where the zapret service runs;
#   guest off - from the guest with the engine stopped: what the provider does alone;
#   rust      - from the guest with the engine running, once per setting.
# Every attempt records the server's address: a name resolves to several of
# them, and the result is counted per address.
#
# With -Full the script also fetches the page of every listed host and downloads
# a file from a host outside the lists, once per column.
#
# The original on the host is not touched: it runs as installed.
#
# Needs the administrator's PowerShell on the host; the files must already be in
# C:\rabz of the guest (Install-EngineInGuest.ps1).

param(
    [string]$VmName = 'WinDivert-Test',
    [string[]]$Listed = @('https://www.youtube.com', 'https://discord.com'),
    [string[]]$Unlisted = @('https://example.com', 'https://www.wikipedia.org'),
    # Engine settings, one per column of the table.
    [string[]]$Settings = @(
        '--hostlist C:\rabz\lists\list-google.txt --fake C:\rabz\blobs\tls_clienthello_www_google_com.bin --repeats 8 --fake-ttl 0 --fooling ts --split-pos 1 --seqovl 681 --seqovl-pattern C:\rabz\blobs\tls_clienthello_www_google_com.bin --ip-id zero',
        '--hostlist C:\rabz\lists\list-general.txt --hostlist C:\rabz\lists\list-general-user.txt --fake C:\rabz\blobs\stun2.bin --fake C:\rabz\blobs\tls_clienthello_www_sferum_ru.bin --repeats 8 --fake-ttl 0 --fooling ts --split-pos 1 --seqovl 664 --seqovl-pattern C:\rabz\blobs\tls_clienthello_www_sferum_ru.bin'
    ),
    [string[]]$SettingNames = @('rust: youtube', 'rust: domain'),
    [int]$Rounds = 5,
    # Attempts per target and round: with the engine, and on the host.
    [int]$Attempts = 3,
    # The same without the engine - a blocked request waits for the whole timeout.
    [int]$OffAttempts = 1,
    # A working handshake takes under a second; a blocked one hangs.
    [int]$TimeoutSec = 5,
    [switch]$Full,
    [string]$DownloadUrl = 'https://speed.cloudflare.com/__down?bytes=25000000'
)

. (Join-Path $PSScriptRoot 'Guest.ps1')

$all = @($Listed) + @($Unlisted)
$columns = @('original', 'guest off') + @($SettingNames)
if ($Settings.Count -ne $SettingNames.Count) { throw 'Settings and SettingNames must have the same length' }
if (Test-EngineAlive) { Stop-Engine | Out-Null }
Write-RunCmd

# Every attempt ends in a record: success, TLS time, the server's address.
$measure = {
    param($a)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    foreach ($url in $a.urls) {
        $attempts = @()
        for ($i = 0; $i -lt $a.attempts; $i++) {
            $out = & curl.exe -s -o NUL -m $a.timeout `
                -w '%{http_code} %{time_appconnect} %{remote_ip} %{size_download} %{speed_download}' $url 2>&1
            $exit = $LASTEXITCODE
            $p = "$out" -split ' '
            $attempts += [pscustomobject]@{
                Ok      = ($exit -eq 0 -and $p[0] -match '^[23]')
                Code    = $p[0]
                Tls     = [double]::Parse($p[1], $culture)
                Ip      = $p[2]
                MBytes  = [double]::Parse($p[3], $culture) / 1MB
                MbitS   = ([double]::Parse($p[4], $culture) * 8) / 1e6
            }
        }
        [pscustomobject]@{ Url = $url; Host = ([uri]$url).Host; Attempts = $attempts }
    }
}

function Measure-Here([string[]]$Urls, [int]$Attempts, [int]$Timeout) {
    @(& $measure @{ urls = $Urls; attempts = $Attempts; timeout = $Timeout })
}

function Measure-Guest([string[]]$Urls, [int]$Attempts, [int]$Timeout) {
    @(Invoke-Command -VMName $VmName -Credential $GuestCredential -ScriptBlock $measure `
        -ArgumentList (,@{ urls = $Urls; attempts = $Attempts; timeout = $Timeout }))
}

# One measurement of a column: the host as is, the guest without the engine,
# or the guest with the engine started for a setting and stopped afterwards.
function Measure-Column([string]$Name) {
    if ($Name -eq 'original') { return @(Measure-Here $all $Attempts $TimeoutSec) }
    if ($Name -eq 'guest off') { return @(Measure-Guest $all $OffAttempts $TimeoutSec) }
    $setting = $Settings[[array]::IndexOf([string[]]$SettingNames, $Name)]
    Start-And-Check $setting 600
    $r = @(Measure-Guest $all $Attempts $TimeoutSec)
    Stop-Engine | Out-Null
    $r
}

function Cell($records) {
    @($records | ForEach-Object { '{0} {1}/{2}' -f $_.Host, @($_.Attempts | Where-Object Ok).Count, $_.Attempts.Count }) -join '  '
}

$rows = @{}
foreach ($name in $columns) { $rows[$name] = New-Object System.Collections.ArrayList }

for ($round = 1; $round -le $Rounds; $round++) {
    "=== round $round of $Rounds at $([DateTime]::Now.ToString('HH:mm:ss'))"
    foreach ($name in $columns) {
        $r = Measure-Column $name
        foreach ($rec in $r) {
            [void]$rows[$name].Add([pscustomobject]@{ Round = $round; Host = $rec.Host; Attempts = $rec.Attempts })
        }
        '  {0,-16} {1}' -f $name, (Cell $r)
    }
}

# Sum of successes and TLS times of a column over one host.
function Stat([string]$Name, [string]$HostName) {
    $attempts = @(@($rows[$Name] | Where-Object Host -eq $HostName) | ForEach-Object { $_.Attempts })
    $ok = @($attempts | Where-Object Ok)
    $tls = @($ok | ForEach-Object Tls | Sort-Object)
    [pscustomobject]@{
        Ok       = $ok.Count
        Total    = $attempts.Count
        TlsMs    = if ($tls.Count) { [math]::Round(1000 * $tls[[int][math]::Floor(($tls.Count - 1) / 2)]) } else { $null }
        Attempts = $attempts
    }
}

''
'=== HTTPS to the targets: successes/attempts over all rounds, median TLS of the successful ==='
$line = '{0,-18}' -f 'target'
foreach ($name in $columns) { $line += '{0,-24}' -f $name }
$line
foreach ($url in $all) {
    $line = '{0,-18}' -f ([uri]$url).Host
    foreach ($name in $columns) {
        $s = Stat $name ([uri]$url).Host
        $text = if ($s.Ok -eq 0) { "$($s.Ok)/$($s.Total)" } else { "$($s.Ok)/$($s.Total)  tls $($s.TlsMs) ms" }
        $line += '{0,-24}' -f $text
    }
    $line
}

''
'=== the same by the server address: successes/attempts ==='
foreach ($url in $Listed) {
    $hostName = ([uri]$url).Host
    $line = '{0,-18}' -f $hostName
    foreach ($name in $columns) { $line += '{0,-24}' -f $name }
    $line
    $addresses = @(@($columns | ForEach-Object { (Stat $_ $hostName).Attempts }) | ForEach-Object Ip | Sort-Object -Unique)
    foreach ($address in $addresses) {
        $line = '  {0,-16}' -f $address
        foreach ($name in $columns) {
            $mine = @((Stat $name $hostName).Attempts | Where-Object Ip -eq $address)
            $good = @($mine | Where-Object Ok).Count
            $line += '{0,-24}' -f "$good/$($mine.Count)"
        }
        $line
    }
}

if ($Full) {
    $pages = @{}
    $downloads = @{}
    foreach ($name in $columns) {
        if ($name -eq 'original') {
            $pages[$name] = Measure-Here $Listed 1 30
            $downloads[$name] = Measure-Here @($DownloadUrl) 1 120
            continue
        }
        if ($name -ne 'guest off') {
            $setting = $Settings[[array]::IndexOf([string[]]$SettingNames, $name)]
            Start-And-Check $setting 600
        }
        $pages[$name] = Measure-Guest $Listed 1 30
        $downloads[$name] = Measure-Guest @($DownloadUrl) 1 120
        if ($name -ne 'guest off') { Stop-Engine | Out-Null }
    }

    ''
    '=== content: the page of a listed host, one download each ==='
    $line = '{0,-18}' -f 'page'
    foreach ($name in $columns) { $line += '{0,-24}' -f $name }
    $line
    foreach ($url in $Listed) {
        $line = '{0,-18}' -f ([uri]$url).Host
        foreach ($name in $columns) {
            $a = @(@($pages[$name] | Where-Object Host -eq ([uri]$url).Host) | ForEach-Object Attempts)[0]
            $text = if ($a.Ok) { '{0:N1} MB, {1:N1} Mbit/s' -f $a.MBytes, $a.MbitS } else { "FAILED (HTTP $($a.Code))" }
            $line += '{0,-24}' -f $text
        }
        $line
    }

    ''
    "=== 25 MB download from a host outside the lists ($(([uri]$DownloadUrl).Host)) ==="
    $line = '{0,-18}' -f 'speed'
    foreach ($name in $columns) {
        $a = @(@($downloads[$name]) | ForEach-Object Attempts)[0]
        $text = if ($a.Ok) { '{0:N1} Mbit/s ({1:N1} MB)' -f $a.MbitS, $a.MBytes } else { "FAILED (HTTP $($a.Code))" }
        $line += '{0,-24}' -f $text
    }
    $line
}
