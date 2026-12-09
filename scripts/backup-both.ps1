# Run from the same Windows account that owns the DPAPI backups.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$dir = Join-Path $env:LOCALAPPDATA 'SentinelSOC\backups'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$log = Join-Path $dir ('backup-run-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N') + '.log')
$mutex = New-Object Threading.Mutex($false, 'Local\SentinelSOCBackup')
$locked = $false
$transcript = $false
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another dual backup is running.' }
    Start-Transcript -Path $log | Out-Null
    $transcript = $true
    foreach ($script in @('backup-and-restore.ps1','verify-audit-archive.ps1','backup-audit-archive.ps1')) {
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $script)
        if ($LASTEXITCODE -ne 0) { throw "$script failed (exit $LASTEXITCODE)." }
    }
    Write-Host 'PASS: both database backup and restore drills completed.' -ForegroundColor Green
} finally {
    if ($transcript) { Stop-Transcript | Out-Null }
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
