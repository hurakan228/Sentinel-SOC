$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Test-Path '.env')) { throw 'Existing .env required.' }
git check-ignore --quiet .env
if ($LASTEXITCODE -ne 0) { throw '.env must be ignored by Git.' }
$path = (Resolve-Path '.env').Path
$content = [IO.File]::ReadAllText($path)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    foreach ($key in @('MONITORING_DB_PASSWORD','GRAFANA_ADMIN_PASSWORD')) {
        if ($content -notmatch "(?m)^$key=") {
            $bytes = New-Object byte[] 24
            $rng.GetBytes($bytes)
            $value = [BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
            [IO.File]::AppendAllText($path, "`r`n$key=$value`r`n", (New-Object Text.UTF8Encoding($false)))
        }
    }
} finally { $rng.Dispose() }
$content = [IO.File]::ReadAllText($path)
$m = [regex]::Match($content, '(?m)^MONITORING_DB_PASSWORD=([a-f0-9]{48})\r?$')
if (-not $m.Success) { throw 'Expected generated monitoring credential in .env.' }
# Send password over stdin, never as a command argument or console output.
$sql = "\set monitor_password " + $m.Groups[1].Value + "`n" + (Get-Content scripts/init-monitoring-reader.sql -Raw)
$sql | docker compose exec -T database sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' 2>$null
if ($LASTEXITCODE -ne 0) { throw 'Monitoring reader initialization failed. Verify database/backend are running.' }
Remove-Variable sql,content,m -ErrorAction SilentlyContinue
Write-Host 'Monitoring reader configured. Credentials stored locally in .env.' -ForegroundColor Green
