# autorun_disabled
# Template: ps_autorun_disabled
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -ErrorAction Stop).'NoDriveTypeAutoRun'
    Write-Output "no_drive_type_autorun: $v"
    Write-Output "Compliant: $($v -eq 255)"
} catch {
    Write-Output "no_drive_type_autorun: not_configured"
    Write-Output "Compliant: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
