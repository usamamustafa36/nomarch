# Template: ps_selfheal_demo
$allEnabled = $false
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    $allEnabled = @($profiles | Where-Object { $_.Enabled -ne $true }).Count -eq 0
} catch {
    $out = & netsh advfirewall show allprofiles state 2>$null | Out-String
    $onCount = ([regex]::Matches($out, '(?im)^\s*State\s+ON\s*$')).Count
    $allEnabled = $onCount -ge 3
}
Write-Output "all_profiles_enabled: $($allEnabled.ToString().ToLower())"
exit 0
