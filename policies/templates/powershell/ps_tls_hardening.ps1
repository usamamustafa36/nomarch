# tls_hardening
# Template: ps_tls_hardening
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -Name 'Enabled' -ErrorAction Stop).'Enabled'
    Write-Output "tls10_server_enabled: $v"
    Write-Output "Compliant: $($v -eq 0)"
} catch {
    Write-Output "tls10_server_enabled: not_configured"
    Write-Output "Compliant: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
