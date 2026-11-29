# screen_lock_timeout
# Template: ps_screen_lock_timeout
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs' -ErrorAction Stop).'InactivityTimeoutSecs'
    Write-Output "inactivity_timeout_secs: $v"
    Write-Output "Compliant: $($v -gt 0 -and $v -le 900)"
} catch {
    Write-Output "inactivity_timeout_secs: not_configured"
    Write-Output "Compliant: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
