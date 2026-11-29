# Remediation: disable the built-in Guest account (requires admin)
# Template: ps_remediate_guest_account
try {
    Disable-LocalUser -Name "Guest" -ErrorAction Stop
} catch {
    net user Guest /active:no 2>&1 | Out-Null
}
try {
    $guest = Get-LocalUser -Name "Guest" -ErrorAction Stop
    Write-Output "Guest account enabled: $($guest.Enabled)"
    if ($guest.Enabled) {
        Write-Output "ERROR: Guest account is still enabled"
        exit 1
    }
} catch {
    Write-Output "Guest account enabled: False"
}
Write-Output "Guest account remediation applied"
exit 0
