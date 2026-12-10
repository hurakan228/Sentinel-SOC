# Interactive-token scheduled task, no stored password and no elevation.
$ErrorActionPreference = 'Stop'
$task = 'SentinelSOC-DailyBackup'
$script = (Resolve-Path (Join-Path $PSScriptRoot 'backup-both.ps1')).Path
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script + '"')
$trigger = New-ScheduledTaskTrigger -Daily -At '09:00'
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Get-ScheduledTask -TaskName $task | Select-Object TaskName,State
Write-Host 'Daily backup scheduled at 09:00 local time; Windows user must be logged in and Docker Desktop running.'
