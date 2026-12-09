$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$project = 'sentinel-soc-it-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$oldPassword = $env:SOC_IT_PASSWORD
$oldKey = $env:SOC_IT_MFA_KEY
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$env:SOC_IT_PASSWORD = [BitConverter]::ToString($bytes).Replace('-','')
$rng.GetBytes($bytes)
$env:SOC_IT_MFA_KEY = [Convert]::ToBase64String($bytes).Replace('+','-').Replace('/','_')
$rng.Dispose()
$code = 1
try {
    docker compose -p $project -f compose.integration.yml up --build --abort-on-container-exit --exit-code-from integration
    $code = $LASTEXITCODE
} finally {
    # Cleanup only this randomly named disposable project, never sentinel-soc.
    docker compose -p $project -f compose.integration.yml down -v --remove-orphans
    $env:SOC_IT_PASSWORD = $oldPassword
    $env:SOC_IT_MFA_KEY = $oldKey
}
if ($code -ne 0) { throw "Integration tests failed (exit $code)." }
Write-Host 'PASS: isolated integration suite' -ForegroundColor Green
