# audit_logon_events
# Template: ps_audit_logon_events
try {
    $out = auditpol /get /category:'Logon/Logoff' 2>&1 | Out-String
    Write-Output $out
    $enabled = ($out -match 'Success and Failure' -or $out -match 'Success')
    Write-Output "audit_logon_enabled: $enabled"
} catch {
    Write-Output "audit_logon_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
