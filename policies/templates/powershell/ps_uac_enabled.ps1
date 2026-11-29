# uac_enabled
# Template: ps_uac_enabled
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction Stop).'EnableLUA'
    Write-Output "enable_lua: $v"
    Write-Output "Compliant: $($v -eq 1)"
} catch {
    Write-Output "enable_lua: not_configured"
    Write-Output "Compliant: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
