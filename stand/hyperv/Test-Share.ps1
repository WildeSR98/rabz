# Test-Share.ps1 - can the host reach the guest's shared folder with the blank password?

$ErrorActionPreference = 'Continue'

$ip = @(Get-VMNetworkAdapter -VMName 'WinDivert-Test').IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
$remote = "\\$ip\Share"
"remote: $remote"

# Explicit credentials: user Admin, empty password.
net use $remote '' /user:Admin 2>&1 | Out-String | ForEach-Object { "net use: $($_.Trim())" }
try {
    Get-ChildItem -LiteralPath $remote -ErrorAction Stop | Out-Null
    "listing: OK"
    Set-Content -LiteralPath "$remote\from-host.txt" -Value "written from the host at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ErrorAction Stop
    "write:  OK ($remote\from-host.txt)"
    Remove-Item -LiteralPath "$remote\from-host.txt" -ErrorAction SilentlyContinue
    "delete: OK"
} catch {
    "listing failed: $($_.Exception.Message)"
}
net use $remote /delete 2>&1 | Out-Null
