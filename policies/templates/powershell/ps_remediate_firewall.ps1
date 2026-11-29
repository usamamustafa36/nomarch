# Remediation: enable Windows Firewall on all profiles (requires admin)
# Template: ps_remediate_firewall
try {
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction Stop
    $profiles = Get-NetFirewallProfile
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) Enabled: $($p.Enabled)"
    }
    Write-Output "Firewall remediation applied"
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
exit 0
