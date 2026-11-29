# Test-Guest.ps1 - look inside the guest over the Hyper-V bus (PowerShell Direct) and from the host.
#
# PowerShell Direct goes with the blank password of Admin - that is the first
# thing checked: on Windows Server the answer file must turn the password
# complexity off before the first-logon command blanks the password, otherwise
# the guest keeps the temporary password and the stand cannot get in.
#
# The same with the share: the host reaches \\<guest>\Share with the blank password.
#
# Read-only. Usage: powershell -File Test-Guest.ps1 [-VmName WinDivert-New]

param(
    [string]$VmName = 'WinDivert-Test'
)

$ErrorActionPreference = 'Continue'
$adapter = Get-VMNetworkAdapter -VMName $VmName
$ip = @($adapter.IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0]
"guest IPv4: $ip"

$empty = New-Object System.Security.SecureString
$credential = New-Object System.Management.Automation.PSCredential('Admin', $empty)

"--- inside the guest (PowerShell Direct) ---"
try {
    $report = Invoke-Command -VMName $VmName -Credential $credential -ErrorAction Stop -ScriptBlock {
        $user = Get-LocalUser -Name 'Admin'
        $share = Get-SmbShare -Name 'Share' -ErrorAction SilentlyContinue
        $blank = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LimitBlankPasswordUse
        $rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
        $web = try { (Invoke-WebRequest -Uri 'https://www.microsoft.com' -UseBasicParsing -TimeoutSec 20).StatusCode } catch { "failed: $($_.Exception.Message)" }
        $winlogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        # The evaluation license of Windows: status 1 is licensed, 2 is the initial
        # grace period (10 days, before the activation), the grace period is in minutes.
        $lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey is not null" |
            Select-Object -First 1
        $expiry = @(cscript.exe //nologo C:\Windows\System32\slmgr.vbs /xpr 2>&1 | Where-Object { $_.Trim() }) -join ' '
        secedit /export /cfg "$env:TEMP\secpol-guest-check.cfg" | Out-Null
        $complexity = (Select-String -Path "$env:TEMP\secpol-guest-check.cfg" -Pattern '^PasswordComplexity').Line
        Remove-Item -LiteralPath "$env:TEMP\secpol-guest-check.cfg" -Force
        [pscustomobject]@{
            ComputerName   = $env:COMPUTERNAME
            Windows        = (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version
            License        = if ($lic) { "status $($lic.LicenseStatus), $([int]($lic.GracePeriodRemaining / 1440)) days left; rearms left $((Get-CimInstance SoftwareLicensingService).RemainingWindowsReArmCount); $expiry" } else { 'not found' }
            AdminEnabled   = $user.Enabled
            PasswordReq    = $user.PasswordRequired
            PwdLastSet     = $user.PasswordLastSet
            PwdExpires     = $user.PasswordExpires
            PasswordPolicy = $complexity
            LimitBlankPwd  = $blank
            RdpAllowed     = ($rdp -eq 0)
            Share          = if ($share) { $share.Path } else { 'MISSING' }
            Network        = ((Get-NetConnectionProfile).NetworkCategory -join ',')
            Internet       = $web
            AutoLogon      = "$($winlogon.AutoAdminLogon) as $($winlogon.DefaultUserName)"
            GpuRam         = "$([math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)) GB, $((Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors) CPUs"
        }
    }
    "PowerShell Direct with the blank password: OK"
    $report | Format-List | Out-String
} catch {
    "PowerShell Direct FAILED: $($_.Exception.Message)"
}

"--- from the host ---"
foreach ($port in 3389, 445) {
    $client = New-Object Net.Sockets.TcpClient
    $async = $client.BeginConnect($ip, $port, $null, $null)
    $open = $async.AsyncWaitHandle.WaitOne(2000) -and $client.Connected
    $client.Close()
    "port $port : $(if ($open) { 'open' } else { 'closed' })"
}
"ping: $(Test-Connection -ComputerName $ip -Count 2 -Quiet)"
# The share takes only the guest's Admin with the blank password: the host's own account is refused.
$remote = "\\$ip\Share"
net use $remote '' /user:Admin 2>&1 | Out-Null
try {
    Get-ChildItem -LiteralPath $remote -ErrorAction Stop | Out-Null
    "share $remote : accessible with the blank password"
} catch {
    "share $remote : $($_.Exception.Message)"
}
net use $remote /delete 2>&1 | Out-Null
"DVD drives: " + ((Get-VMDvdDrive -VMName $VmName | ForEach-Object { if ($_.Path) { $_.Path } else { '<empty>' } }) -join ', ')
