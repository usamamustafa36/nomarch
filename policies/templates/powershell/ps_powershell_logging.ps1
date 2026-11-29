# powershell_logging
# Template: ps_powershell_logging
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -ErrorAction Stop).'EnableScriptBlockLogging'
    Write-Output "enable_script_block_logging: $v"
    Write-Output "Compliant: $($v -eq 1)"
} catch {
    Write-Output "enable_script_block_logging: not_configured"
    Write-Output "Compliant: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
