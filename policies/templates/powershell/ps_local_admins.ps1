# Local administrators audit — lists Administrators group members
# Template: ps_local_admins
$group = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
if ($group) {
    $group | ForEach-Object { Write-Output $_.Name }
    Write-Output "---"
    Write-Output "$($group.Count) member(s) in local Administrators group"
} else {
    # Fallback for older systems without Get-LocalGroupMember
    $result = net localgroup Administrators 2>&1 | Out-String
    Write-Output $result
}
exit 0
