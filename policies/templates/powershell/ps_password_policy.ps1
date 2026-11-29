# Password policy check — reads local account policy via net accounts
# Template: ps_password_policy
$output = net accounts 2>&1 | Out-String
Write-Output $output
exit $LASTEXITCODE
