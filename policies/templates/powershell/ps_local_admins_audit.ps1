# local_admins_audit
# Template: ps_local_admins_audit
try {
    $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
    $count = 0
    foreach ($m in $members) { Write-Output "member: $($m.Name)"; $count++ }
    Write-Output "local_admin_count: $count"
} catch {
    Write-Output "local_admin_count: unknown"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
