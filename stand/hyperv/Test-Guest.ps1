# Test-Guest.ps1 - look inside the guest over the Hyper-V bus (PowerShell Direct) and from the host.
#
# PowerShell Direct needs the guest's credentials; Admin has a blank password by design.

$ErrorActionPreference = 'Continue'

$vmName = 'WinDivert-Test'
$adapter = Get-VMNetworkAdapter -VMName $vmName
$ip = @($adapter.IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0]
"guest IPv4: $ip"

$empty = New-Object System.Security.SecureString
$credential = New-Object System.Management.Automation.PSCredential('Admin', $empty)

"--- inside the guest (PowerShell Direct) ---"
try {
    $report = Invoke-Command -VMName $vmName -Credential $credential -ErrorAction Stop -ScriptBlock {
        $user = Get-LocalUser -Name 'Admin'
        $share = Get-SmbShare -Name 'Share' -ErrorAction SilentlyContinue
        $blank = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LimitBlankPasswordUse
        $rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
        $web = try { (Invoke-WebRequest -Uri 'https://www.microsoft.com' -UseBasicParsing -TimeoutSec 20).StatusCode } catch { "failed: $($_.Exception.Message)" }
        $winlogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        [pscustomobject]@{
            ComputerName   = $env:COMPUTERNAME
            Windows        = (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version
            AdminEnabled   = $user.Enabled
            PasswordReq    = $user.PasswordRequired
            PwdLastSet     = $user.PasswordLastSet
            PwdExpires     = $user.PasswordExpires
            LimitBlankPwd  = $blank
            RdpAllowed     = ($rdp -eq 0)
            Share          = if ($share) { $share.Path } else { 'MISSING' }
            Network        = ((Get-NetConnectionProfile).NetworkCategory -join ',')
            Internet       = $web
            AutoLogon      = "$($winlogon.AutoAdminLogon) as $($winlogon.DefaultUserName)"
            GpuRam         = "$([math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)) GB, $((Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors) CPUs"
        }
    }
    $report | Format-List | Out-String
} catch {
    "PowerShell Direct failed: $($_.Exception.Message)"
}

"--- from the host ---"
foreach ($port in 3389, 445) {
    $open = Test-NetConnection -ComputerName $ip -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
    "port $port : $(if ($open) { 'open' } else { 'closed' })"
}
"ping: $(Test-Connection -ComputerName $ip -Count 2 -Quiet)"
try {
    Get-ChildItem -LiteralPath "\\$ip\Share" -ErrorAction Stop | Out-Null
    "share \\$ip\Share : accessible with the blank password"
} catch {
    "share \\$ip\Share : $($_.Exception.Message)"
}
