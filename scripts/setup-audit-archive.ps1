# Generate independent archive credentials without displaying them or overwriting existing values.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Test-Path -LiteralPath '.env')) { throw 'Existing project .env is required.' }
$envPath = (Resolve-Path '.env').Path
$content = [IO.File]::ReadAllText($envPath)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    foreach ($key in @('AUDIT_READER_PASSWORD','AUDIT_WRITER_PASSWORD','AUDIT_ADMIN_PASSWORD')) {
        if ($content -notmatch "(?m)^$key=") {
            $bytes = New-Object byte[] 32
            $rng.GetBytes($bytes)
            $value = [BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
            [IO.File]::AppendAllText($envPath, "`r`n$key=$value`r`n", (New-Object Text.UTF8Encoding($false)))
        }
    }
} finally { $rng.Dispose() }
function Docker-Checked {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed ($LASTEXITCODE)." }
}
Docker-Checked compose up -d --build database backend gateway audit-db
# Both the existing source schema and the newly created database must be ready.
$ready = $false
for ($i=0; $i -lt 60; $i++) {
    & docker compose exec -T database psql -U sentinel -d sentinel_soc -X -tAc "SELECT to_regclass('public.soc_audit') IS NOT NULL" 2>$null | ForEach-Object { if ($_ -eq 't') { $ready = $true } }
    if ($ready -and $LASTEXITCODE -eq 0) { break }
    Start-Sleep -Seconds 1
}
if (-not $ready) { throw 'Operational audit table unavailable.' }
Get-Content '.\scripts\init-audit-reader.sql' -Raw | docker compose exec -T database psql -U sentinel -d sentinel_soc -X -v ON_ERROR_STOP=1
if ($LASTEXITCODE -ne 0) { throw 'Source audit-reader role setup failed.' }
Docker-Checked compose up -d --build audit-worker
Write-Host 'Audit archive services started. Run verify-audit-archive.ps1.'
