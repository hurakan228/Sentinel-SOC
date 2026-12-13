# Windows PowerShell 5.1; local audit archive backup and isolated restore drill.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Security
Set-Location (Join-Path $PSScriptRoot '..')
function Docker-Checked {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed (exit $LASTEXITCODE)." }
}
$id = [guid]::NewGuid().ToString('N')
$dir = Join-Path $env:LOCALAPPDATA 'SentinelSOC\backups'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$work = Join-Path $dir "tmp-audit-$id"
New-Item -ItemType Directory -Path $work | Out-Null
$plain = Join-Path $work 'audit.dump'
$encrypted = Join-Path $dir "audit-$id.dump.dpapi"
$remote = "/tmp/audit-$id.dump"
$scratch = "sentinel-audit-restore-$id"
$created = $false
$started = [DateTime]::UtcNow.ToString('o')
$backupClock = [Diagnostics.Stopwatch]::StartNew()
$restoreClock = New-Object Diagnostics.Stopwatch
# Fixed SQL; no user data emitted, only row count and digest of ordered JSON rows.
$sql = "SET TIME ZONE 'UTC'; SELECT count(*)::text || ':' || encode(sha256(convert_to(coalesce(string_agg(row_to_json(a)::text, E'\n' ORDER BY a.id),''),'UTF8')),'hex') FROM public.audit_archive a;"
function Source-Snapshot {
    $out = Docker-Checked compose exec -T audit-db psql -U sentinel_archive_admin -d sentinel_archive -X -qAt -v ON_ERROR_STOP=1 -c $sql
    $value = [string]($out | Select-Object -Last 1)
    if ($value -notmatch '^\d+:[a-f0-9]{64}$') { throw 'Invalid archive snapshot response.' }
    return $value
}
try {
    $before = Source-Snapshot
    Docker-Checked compose exec -T audit-db pg_dump -U sentinel_archive_admin -d sentinel_archive -Fc --no-owner --no-privileges -f $remote
    Docker-Checked compose cp "audit-db:$remote" $plain
    $after = Source-Snapshot
    $plainHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $plain).Hash
    $cipher = [Security.Cryptography.ProtectedData]::Protect([IO.File]::ReadAllBytes($plain), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllBytes($encrypted, $cipher)
    Remove-Item -LiteralPath $plain -Force
    $backupClock.Stop()
    $restoreClock.Start()
    [IO.File]::WriteAllBytes($plain, [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($encrypted), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser))
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $plain).Hash -ne $plainHash) { throw 'Decrypted archive checksum mismatch.' }
    Docker-Checked run -d --rm --network none --name $scratch -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=sentinel_restore postgres:16-alpine | Out-Null
    $created = $true
    $ready = $false
    for ($i=0; $i -lt 60; $i++) {
        & docker exec $scratch pg_isready -h 127.0.0.1 -U postgres -d sentinel_restore | Out-Null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw 'Scratch PostgreSQL not ready.' }
    Docker-Checked cp $plain "${scratch}:/tmp/audit.dump"
    Docker-Checked exec $scratch pg_restore -U postgres -d sentinel_restore --exit-on-error --no-owner --no-privileges /tmp/audit.dump
    $restored = [string]((Docker-Checked exec $scratch psql -U postgres -d sentinel_restore -X -qAt -v ON_ERROR_STOP=1 -c $sql) | Select-Object -Last 1)
    $restoreClock.Stop()
    if ($before -ne $after) { throw 'Archive changed during dump. Backup retained, but comparison is inconclusive. Retry during a quiet interval.' }
    if ($restored -ne $before) { throw 'Restored archive does not match source snapshot.' }
    $count = [long]($restored.Split(':')[0])
    $report = [ordered]@{backup_id=$id;started_at=$started;archive_rows=$count;restore_status='passed';snapshot_sha256=$restored.Split(':')[1];encrypted_sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $encrypted).Hash;encrypted_bytes=(Get-Item -LiteralPath $encrypted).Length;backup_seconds=[math]::Round($backupClock.Elapsed.TotalSeconds,2);restore_seconds=[math]::Round($restoreClock.Elapsed.TotalSeconds,2)}
    $report | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $dir "audit-$id.json")
    Write-Host "PASS: audit archive restored; $count rows and snapshot SHA-256 match." -ForegroundColor Green
    Write-Host "Encrypted backup: $encrypted"
    $report | ConvertTo-Json
} finally {
    if ($created) { & docker stop $scratch | Out-Null }
    & docker compose exec -T audit-db rm -f $remote | Out-Null
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
