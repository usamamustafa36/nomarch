# guest_account_disabled
# Template: ps_guest_account_disabled
try {
    $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop
    Write-Output "guest_enabled: $($guest.Enabled)"
    Write-Output "guest_account_disabled: $(-not $guest.Enabled)"
} catch {
    Write-Output "guest_account_disabled: True"
    Write-Output "note: Guest account not present"
}
exit 0
