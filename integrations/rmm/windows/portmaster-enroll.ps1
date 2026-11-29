# Enroll this computer at a portmanagster management server, unless it is
# enrolled already. Exit: 0 enrolled (now or before), 1 failed, 2 missing
# values or enrolled at another server. The values come from
# `portmanagster-server token create`; a token with --uses N enrolls a group
# of computers. The token is passed in the environment, not on the command line.
param(
    [string]$Server = $env:PORTMASTER_SERVER,
    [string]$Token = $env:PORTMASTER_TOKEN,
    [string]$ServerFp = $env:PORTMASTER_SERVER_FP,
    [string]$PolicyKeyFp = $env:PORTMASTER_POLICY_KEY_FP,
    [string]$OfflineKeyFp = $env:PORTMASTER_OFFLINE_KEY_FP,
    [string]$CorePath = "$env:ProgramFiles\Portmaster\portmaster-core.exe"
)

if (-not $Server -or -not $Token -or -not $ServerFp -or -not $PolicyKeyFp) {
    Write-Output "set -Server, -Token, -ServerFp and -PolicyKeyFp (or PORTMASTER_SERVER, PORTMASTER_TOKEN, PORTMASTER_SERVER_FP, PORTMASTER_POLICY_KEY_FP)"
    exit 2
}
if (-not (Test-Path -LiteralPath $CorePath)) {
    Write-Output "portmaster-core not found at $CorePath"
    exit 1
}

$raw = & "$CorePath" manage status
if ($LASTEXITCODE -ne 0) {
    Write-Output "cannot read the management status: $raw"
    exit 1
}
$status = ($raw -join "`n") | ConvertFrom-Json
if ($status.enrolled) {
    if ($status.server -eq $Server) {
        Write-Output "already enrolled at $Server"
        exit 0
    }
    Write-Output "enrolled at $($status.server); run 'portmaster-core manage leave' first"
    exit 2
}

$arguments = @('manage', 'enroll', '--server', $Server, '--server-fp', $ServerFp, '--policy-key-fp', $PolicyKeyFp)
if ($OfflineKeyFp) {
    $arguments += @('--offline-key-fp', $OfflineKeyFp)
}
$env:PORTMASTER_ENROLL_TOKEN = $Token
try {
    & "$CorePath" @arguments
    $rc = $LASTEXITCODE
} finally {
    Remove-Item Env:PORTMASTER_ENROLL_TOKEN -ErrorAction SilentlyContinue
}
if ($rc -ne 0) {
    Write-Output "enrollment failed (exit $rc)"
    exit 1
}
Write-Output "enrolled at $Server"
exit 0
