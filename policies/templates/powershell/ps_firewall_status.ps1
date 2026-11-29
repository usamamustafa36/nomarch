# Windows Firewall profile status check
# Template: ps_firewall_status
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) Enabled: $($p.Enabled)"
    }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
exit 0
