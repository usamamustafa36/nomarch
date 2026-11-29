# time_sync_service
# Template: ps_time_sync_service
try {
    $svc = Get-Service -Name 'W32Time' -ErrorAction Stop
    Write-Output "w32time_status: $($svc.Status)"
    Write-Output "time_service_running: $($svc.Status -eq 'Running')"
} catch {
    Write-Output "time_service_running: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
