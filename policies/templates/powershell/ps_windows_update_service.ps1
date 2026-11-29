# windows_update_service
# Template: ps_windows_update_service
try {
    $svc = Get-Service -Name 'wuauserv' -ErrorAction Stop
    Write-Output "wuauserv_status: $($svc.Status)"
    Write-Output "wuauserv_start: $($svc.StartType)"
    Write-Output "windows_update_service_enabled: $($svc.StartType -ne 'Disabled')"
} catch {
    Write-Output "windows_update_service_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
