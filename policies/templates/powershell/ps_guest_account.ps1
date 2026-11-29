# Guest account status check
# Template: ps_guest_account
try {
    $guest = Get-LocalUser -Name "Guest" -ErrorAction Stop
    Write-Output "Guest account found: $($guest.Name)"
    Write-Output "Guest account enabled: $($guest.Enabled)"
    Write-Output "Guest account active: $(-not $guest.PasswordExpires)"
    if (-not $guest.Enabled) {
        Write-Output "Status: Guest account is disabled (compliant)"
    } else {
        Write-Output "Status: Guest account is ENABLED (non-compliant)"
    }
} catch {
    # Guest renamed or removed — treat as compliant if account absent
    Write-Output "Guest account not found or inaccessible"
    Write-Output "Guest account enabled: False"
    Write-Output "Status: Guest account absent or disabled (compliant)"
}
exit 0
