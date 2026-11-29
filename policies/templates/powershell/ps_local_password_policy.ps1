# local_password_policy
# Template: ps_local_password_policy
try {
    $out = net accounts 2>&1 | Out-String
    Write-Output $out
    if ($out -match "Minimum password length[:\s]+(\S+)") { Write-Output "min_password_length: $($Matches[1])" }
    if ($out -match "Maximum password age \(days\)[:\s]+(\S+)") { Write-Output "max_password_age_days: $($Matches[1])" }
    if ($out -match "Length of password history maintained[:\s]+(\S+)") { Write-Output "password_history: $($Matches[1])" }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
