# Wait-Install.ps1 - watch the unattended installation and write install-log.txt.
#
# * After the first reboot the installation DVD is ejected: Windows is already on
#   the disk, and from the DVD the VM would boot into Setup again and again.
# * The installation is done when the RDP port answers in the guest.
# * The first-logon commands are done when the SMB port answers too (the shared
#   folder is created by them); after that the answer-file DVD is ejected.
# * Finally the evaluation edition is activated (slmgr /ato): its 180 days are
#   counted from the activation, not from the installation.
# * Started after a reboot it did not see, the monitor still finishes: the
#   installation DVD is ejected as soon as the RDP port answers - Windows is on
#   the disk by then.
#
# On the development machine the image installs for about 6 minutes (29.11.2026):
# 3 minutes in WinPE, two reboots, 3 minutes of the first boot.
#
# Exit code: 0 - finished, 1 - timed out, 2 - installed but not activated.
# ASCII only: Windows PowerShell 5.1 reads BOM-less files in the ANSI code page.

param(
    [string]$VmName = 'WinDivert-Test',
    [string]$Iso = 'E:\VMs\ISO\26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso',
    [string]$Answer = 'E:\VMs\ISO\unattend\unattend.iso',
    # The limit is far above the measured 8 minutes: a slower disk or a cold image cache.
    [int]$Minutes = 90
)
$vmName = $VmName
$log    = 'E:\VMs\scratch\install-log.txt'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $log) | Out-Null

function Log([string]$message) {
    "$(Get-Date -Format 'HH:mm:ss')  $message" | Tee-Object -FilePath $log -Append
}

function Test-Port([string]$address, [int]$port) {
    Test-NetConnection -ComputerName $address -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
}

$deadline   = (Get-Date).AddMinutes($Minutes)
$previous   = $null
$reboots    = 0
$ip         = $null
$rdpAt      = $null

"--- monitor started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ---" | Set-Content -LiteralPath $log -Encoding ASCII

while ((Get-Date) -lt $deadline) {
    $vm = Get-VM -Name $vmName
    $uptime = $vm.Uptime.TotalSeconds

    if ($null -ne $previous -and $uptime -lt $previous - 30) {
        $reboots++
        Log "reboot #$reboots (uptime reset)"
        $drive = Get-VMDvdDrive -VMName $vmName | Where-Object { $_.Path -eq $Iso }
        if ($drive) {
            Set-VMDvdDrive -VMDvdDrive $drive -Path $null
            Log "installation DVD ejected"
        }
    }
    $previous = $uptime

    $addresses = @((Get-VMNetworkAdapter -VMName $vmName).IPAddresses |
        Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
    if ($addresses.Count -gt 0 -and $addresses[0] -ne $ip) {
        $ip = $addresses[0]
        Log "guest IPv4: $ip"
    }

    if ($ip -and $uptime -gt 90) {
        if ($null -eq $rdpAt -and (Test-Port $ip 3389)) {
            $rdpAt = Get-Date
            # The same ejection as at a reboot: done here too when the reboot
            # happened before the monitor started.
            $drive = Get-VMDvdDrive -VMName $vmName | Where-Object { $_.Path -eq $Iso }
            if ($drive) {
                Set-VMDvdDrive -VMDvdDrive $drive -Path $null
                Log "installation DVD ejected"
            }
            Log "RDP port 3389 open on $ip - Windows is installed; waiting for the first-logon commands"
        }
        if ($null -ne $rdpAt -and (Test-Port $ip 445)) {
            $drive = Get-VMDvdDrive -VMName $vmName | Where-Object { $_.Path -eq $Answer }
            if ($drive) {
                Set-VMDvdDrive -VMDvdDrive $drive -Path $null
                Log "answer-file DVD ejected"
            }
            Log "SMB port 445 open - shared folder is ready. Guest address: $ip"

            # The evaluation edition counts its 180 days from the activation. Until
            # then the guest is in a 10-day initial grace period and shuts down every
            # hour once it is over - like the expired LTSC image did. The key is in
            # the image; the activation goes to Microsoft over the guest's network.
            $empty = New-Object System.Security.SecureString
            $credential = New-Object System.Management.Automation.PSCredential('Admin', $empty)
            $text = ''
            foreach ($attempt in 1..3) {
                $text = Invoke-Command -VMName $vmName -Credential $credential -ErrorAction SilentlyContinue -ScriptBlock {
                    cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato 2>&1 | ForEach-Object { "$_" }
                }
                if ("$text" -match 'activated successfully') { break }
                Start-Sleep -Seconds 20
            }
            $expiry = Invoke-Command -VMName $vmName -Credential $credential -ErrorAction SilentlyContinue -ScriptBlock {
                cscript.exe //nologo C:\Windows\System32\slmgr.vbs /xpr 2>&1 | ForEach-Object { "$_" }
            }
            Log ('license: ' + ((@($expiry) -join ' ') -replace '\s+', ' '))
            if ("$text" -notmatch 'activated successfully') {
                Log 'WARNING: the evaluation edition is not activated - only the 10 days of the initial grace period'
                exit 2
            }
            exit 0
        }
        if ($null -ne $rdpAt -and ((Get-Date) - $rdpAt).TotalMinutes -gt 15) {
            Log "RDP is up but the shared folder did not appear within 15 minutes"
            exit 1
        }
    }
    Start-Sleep -Seconds 15
}

Log "timeout: reboots $reboots, ip $ip, rdp seen: $($null -ne $rdpAt)"
exit 1
