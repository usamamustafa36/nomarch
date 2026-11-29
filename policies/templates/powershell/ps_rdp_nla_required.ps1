# rdp_nla_required
# Template: ps_rdp_nla_required
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -ErrorAction Stop).'UserAuthentication'
    Write-Output "user_authentication: $v"
    Write-Output "Compliant: $($v -eq 1)"
} catch {
    Write-Output "user_authentication: not_configured"
    Write-Output "Compliant: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
