# firewall_logging
# Template: ps_firewall_logging
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    $loggingOn = $true
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) LogBlocked: $($p.LogBlocked)"
        if ($p.LogBlocked -ne 'True' -and $p.LogBlocked -ne $true) { $loggingOn = $false }
    }
    Write-Output "firewall_logging_enabled: $loggingOn"
} catch {
    Write-Output "firewall_logging_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
