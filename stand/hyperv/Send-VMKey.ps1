# Send-VMKey.ps1 - send key presses to a running VM's virtual keyboard through Hyper-V WMI.
#
# With Secure Boot off, a generation 2 VM asks "Press any key to boot from CD or
# DVD" before it boots the installation disc. Nobody sits at the console, so the
# key is sent from here.
#
# In the first seconds after power-on the keyboard is not ready yet and the call
# is refused, so attempts are repeated until the time is up.
#
# Usage: powershell -File Send-VMKey.ps1 -VmName WinDivert-Test -KeyCode 32 -Seconds 90
param(
    [string]$VmName = 'WinDivert-Test',
    [int]$KeyCode = 32,
    [int]$Seconds = 90,
    [int]$EveryMs = 300
)

$ErrorActionPreference = 'Stop'

$namespace = 'root\virtualization\v2'
$deadline = (Get-Date).AddSeconds($Seconds)
$system = $null
$keyboard = $null
$sent = 0
$refused = 0
$firstSent = $null

while ((Get-Date) -lt $deadline) {
    if (-not $keyboard) {
        if (-not $system) {
            $system = Get-CimInstance -Namespace $namespace -ClassName Msvm_ComputerSystem -Filter "ElementName='$VmName'" -ErrorAction SilentlyContinue
        }
        if ($system) {
            $keyboard = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_Keyboard -ErrorAction SilentlyContinue
        }
    }
    if ($keyboard) {
        try {
            $result = Invoke-CimMethod -InputObject $keyboard -MethodName TypeKey -Arguments @{ keyCode = [uint32]$KeyCode } -ErrorAction Stop
            if ($result.ReturnValue -eq 0) {
                $sent++
                if ($null -eq $firstSent) { $firstSent = Get-Date -Format 'HH:mm:ss' }
            } else {
                $refused++
            }
        } catch {
            $refused++
            $keyboard = $null
        }
    }
    Start-Sleep -Milliseconds $EveryMs
}

if (-not $keyboard) { throw "No keyboard device reachable on '$VmName'" }
"key presses delivered: $sent (first at $firstSent), refused while not ready: $refused, key code $KeyCode, VM '$VmName'"
