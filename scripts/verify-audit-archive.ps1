$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
docker compose ps
if ($LASTEXITCODE -ne 0) { throw 'Compose status failed.' }
# Run without signing in/out or changing records during the check to avoid snapshot races.
docker compose exec -T audit-worker python -m app.audit_archive verify
if ($LASTEXITCODE -ne 0) { throw 'Audit archive verification failed. Do not delete or modify records to make the check pass.' }
Write-Host 'PASS: archive matches operational audit snapshot; read-only and append-only privileges verified.' -ForegroundColor Green
