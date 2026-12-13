$ErrorActionPreference = 'Stop'
$envPath = Join-Path (Split-Path $PSScriptRoot -Parent) '.env'
if (-not (Test-Path $envPath)) { throw 'Project .env not found.' }
$secure = Read-Host 'Telegram bot token (hidden)' -AsSecureString
$token = [System.Net.NetworkCredential]::new('', $secure).Password
try {
    if ($token -notmatch '^\d+:[A-Za-z0-9_-]+$') { throw 'Invalid token format.' }
    try {
        $reply = Invoke-RestMethod -Uri "https://api.telegram.org/bot$token/getUpdates" -Method Post -TimeoutSec 15
    } catch { throw 'Telegram API unavailable or token invalid. No credential was printed.' }
    if (-not $reply.ok) { throw 'Telegram rejected getUpdates.' }
    $chats = @($reply.result | Where-Object { $_.message.chat.type -eq 'private' -and $_.message.text -eq '/start' } | ForEach-Object { $_.message.chat } | Sort-Object id -Unique)
    if ($chats.Count -eq 0) { throw 'Open your bot and send /start, then run this script again.' }
    $chats | Select-Object id, first_name, username | Format-Table | Out-Host
    $chat = Read-Host 'Enter YOUR private chat ID from the list'
    if ($chat -notmatch '^[1-9][0-9]*$' -or $chat -notin @($chats | ForEach-Object { [string]$_.id })) { throw 'Chat ID not in private /start list.' }
    $lines = @(Get-Content -LiteralPath $envPath | Where-Object { $_ -notmatch '^\s*TELEGRAM_(BOT_TOKEN|CHAT_ID)\s*=' })
    $lines += "TELEGRAM_BOT_TOKEN=$token", "TELEGRAM_CHAT_ID=$chat"
    [System.IO.File]::WriteAllLines($envPath, [string[]]$lines, [System.Text.UTF8Encoding]::new($false))
    Write-Host 'Telegram configuration saved to ignored local .env. No token printed.'
} finally {
    Remove-Variable token, secure -ErrorAction SilentlyContinue
}
