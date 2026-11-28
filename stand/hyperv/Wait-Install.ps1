# Wait-Install.ps1 - watch the unattended installation and write install-log.txt.
#
# * After the first reboot the installation DVD is ejected: Windows is already on
#   the disk, and from the DVD the VM would boot into Setup again and again.
# * The installation is done when the RDP port answers in the guest.
# * The first-logon commands are done when the SMB port answers too (the shared
#   folder is created by them); after that the answer-file DVD is ejected.
#
# Exit code: 0 - finished, 1 - timed out. ASCII only: Windows PowerShell 5.1
# reads BOM-less files in the ANSI code page.

$vmName = 'WinDivert-Test'
$iso    = 'E:\VMs\ISO\19044.1288.211006-0501.21h2_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso'
$answer = 'E:\VMs\ISO\unattend\unattend.iso'
$log    = 'E:\VMs\scripts\install-log.txt'

function Log([string]$message) {
    "$(Get-Date -Format 'HH:mm:ss')  $message" | Tee-Object -FilePath $log -Append
}

function Test-Port([string]$address, [int]$port) {
    Test-NetConnection -ComputerName $address -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
}

$deadline   = (Get-Date).AddMinutes(60)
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
        $drive = Get-VMDvdDrive -VMName $vmName | Where-Object { $_.Path -eq $iso }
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

    if ($reboots -ge 1 -and $ip -and $uptime -gt 90) {
        if ($null -eq $rdpAt -and (Test-Port $ip 3389)) {
            $rdpAt = Get-Date
            Log "RDP port 3389 open on $ip - Windows is installed; waiting for the first-logon commands"
        }
        if ($null -ne $rdpAt -and (Test-Port $ip 445)) {
            $drive = Get-VMDvdDrive -VMName $vmName | Where-Object { $_.Path -eq $answer }
            if ($drive) {
                Set-VMDvdDrive -VMDvdDrive $drive -Path $null
                Log "answer-file DVD ejected"
            }
            Log "SMB port 445 open - shared folder is ready. Guest address: $ip"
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
