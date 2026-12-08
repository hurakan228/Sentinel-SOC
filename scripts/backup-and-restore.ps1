# Local Windows-only backup and non-destructive isolated restore drill.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Security
Set-Location (Join-Path $PSScriptRoot '..')
function Docker-Checked {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed (exit $LASTEXITCODE)." }
}
$id = [guid]::NewGuid().ToString()
$started = [DateTime]::UtcNow.ToString('o')
$dir = Join-Path $env:LOCALAPPDATA 'SentinelSOC\backups'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$work = Join-Path $dir "tmp-$id"
New-Item -ItemType Directory -Path $work | Out-Null
$plain = Join-Path $work 'database.dump'
$encrypted = Join-Path $dir "$id.dump.dpapi"
$remote = "/tmp/sentinel-$id.dump"
$scratch = "sentinel-restore-$id"
$containerCreated = $false
$backupClock = [Diagnostics.Stopwatch]::StartNew()
$counts = @{}
$status = 'failed'
$restoreClock = New-Object Diagnostics.Stopwatch
try {
    Write-Host 'Creating PostgreSQL custom-format backup (session data excluded)...'
    Docker-Checked compose exec -T database pg_dump -U sentinel -d sentinel_soc -Fc --no-owner --no-privileges --exclude-table-data=public.soc_sessions -f $remote
    Docker-Checked compose cp "database:$remote" $plain
    $originalHash = (Get-FileHash -Algorithm SHA256 -Path $plain).Hash
    $ciphertext = [Security.Cryptography.ProtectedData]::Protect([IO.File]::ReadAllBytes($plain), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllBytes($encrypted, $ciphertext)
    Remove-Item -LiteralPath $plain -Force
    $backupClock.Stop()
    $size = (Get-Item -LiteralPath $encrypted).Length
    $hash = (Get-FileHash -Algorithm SHA256 -Path $encrypted).Hash.ToLowerInvariant()
    Write-Host "Encrypted backup: $encrypted"
    $restoreClock.Start()
    try {
        [IO.File]::WriteAllBytes($plain, [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($encrypted), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser))
        if ((Get-FileHash -Algorithm SHA256 -Path $plain).Hash -ne $originalHash) { throw 'Decrypted archive checksum mismatch.' }
        Write-Host 'Starting a disposable PostgreSQL 16 instance with no network...'
        Docker-Checked run -d --rm --network none --name $scratch -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=sentinel_restore postgres:16-alpine | Out-Null
        $containerCreated = $true
        $ready = $false
        for ($i=0; $i -lt 60; $i++) {
            & docker exec $scratch pg_isready -h 127.0.0.1 -U postgres -d sentinel_restore | Out-Null
            if ($LASTEXITCODE -eq 0) { $ready = $true; break }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) { throw 'Scratch PostgreSQL did not become ready.' }
        Docker-Checked cp $plain "${scratch}:/tmp/sentinel.dump"
        Docker-Checked exec $scratch pg_restore -U postgres --exit-on-error --no-owner --no-privileges -d sentinel_restore /tmp/sentinel.dump
        foreach ($table in @('soc_users','soc_sessions','soc_assets','soc_threats','soc_risks','soc_controls','soc_alerts','soc_incidents','soc_audit')) {
            $value = Docker-Checked exec $scratch psql -U postgres -d sentinel_restore -X -A -t -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM public.$table"
            $counts[$table] = [long]($value | Select-Object -Last 1)
            Write-Host "$table : $($counts[$table])"
        }
        if ($counts['soc_sessions'] -ne 0) { throw 'Session data must not be restored.' }
        $status = 'passed'
    } catch {
        Write-Warning "Restore drill failed: $($_.Exception.Message)"
    } finally {
        $restoreClock.Stop()
        if ($containerCreated) { & docker stop $scratch | Out-Null }
        if (Test-Path -LiteralPath $plain) { Remove-Item -LiteralPath $plain -Force }
    }
    $report = @{backup_id=$id;started_at=$started;backup_seconds=[math]::Round($backupClock.Elapsed.TotalSeconds,2);encrypted_bytes=$size;sha256=$hash;restore_status=$status;restore_seconds=[math]::Round($restoreClock.Elapsed.TotalSeconds,2);counts=$counts} | ConvertTo-Json -Depth 4 -Compress
    $report | docker compose exec -T backend python -m app.record_recovery
    if ($LASTEXITCODE -ne 0) { throw 'Backup exists, but recording evidence failed.' }
    Write-Host "Restore result: $status"
    if ($status -ne 'passed') { throw 'Restore test failed; inspect terminal output.' }
} finally {
    & docker compose exec -T database rm -f $remote | Out-Null
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
