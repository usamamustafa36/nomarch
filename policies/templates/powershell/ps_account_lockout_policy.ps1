# account_lockout_policy
# Template: ps_account_lockout_policy
try {
    $out = net accounts 2>&1 | Out-String
    Write-Output $out
    if ($out -match "Lockout threshold[:\s]+(\S+)") { Write-Output "lockout_threshold: $($Matches[1])" }
    if ($out -match "Lockout duration \(minutes\)[:\s]+(\S+)") { Write-Output "lockout_duration_minutes: $($Matches[1])" }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
