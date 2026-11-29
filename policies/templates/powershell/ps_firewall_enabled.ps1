# firewall_enabled
# Template: ps_firewall_enabled
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    $allOn = $true
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) Enabled: $($p.Enabled)"
        if (-not $p.Enabled) { $allOn = $false }
    }
    Write-Output "all_profiles_enabled: $allOn"
} catch {
    Write-Output "all_profiles_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
