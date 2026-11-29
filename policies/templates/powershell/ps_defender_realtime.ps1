# defender_realtime
# Template: ps_defender_realtime
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "real_time_protection_enabled: $($s.RealTimeProtectionEnabled)"
    Write-Output "behavior_monitor_enabled: $($s.BehaviorMonitorEnabled)"
    Write-Output "ioav_protection_enabled: $($s.IoavProtectionEnabled)"
} catch {
    Write-Output "real_time_protection_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
