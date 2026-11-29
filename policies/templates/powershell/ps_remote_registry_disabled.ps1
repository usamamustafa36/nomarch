# remote_registry_disabled
# Template: ps_remote_registry_disabled
try {
    $svc = Get-Service -Name 'RemoteRegistry' -ErrorAction Stop
    Write-Output "remote_registry_status: $($svc.Status)"
    Write-Output "remote_registry_start: $($svc.StartType)"
    Write-Output "remote_registry_disabled: $($svc.Status -ne 'Running')"
} catch {
    Write-Output "remote_registry_disabled: True"
    Write-Output "note: RemoteRegistry service not found"
}
exit 0
