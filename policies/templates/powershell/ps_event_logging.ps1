# Event logging / audit policy check
# Template: ps_event_logging
try {
    $audit = auditpol /get /category:* 2>&1 | Out-String
    Write-Output "=== Audit Policy ==="
    Write-Output $audit

    $logConfig = wevtutil gl Security 2>&1 | Out-String
    Write-Output "=== Security Log Config ==="
    Write-Output $logConfig
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
exit 0
