# Remediation: enable basic audit policies (requires admin)
# Template: ps_remediate_event_logging
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable 2>&1
auditpol /set /category:"Policy Change" /success:enable /failure:enable 2>&1
Write-Output "Audit policy remediation applied"
exit 0
