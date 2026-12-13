$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
function Docker-Checked {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed ($LASTEXITCODE)" }
}
Docker-Checked compose ps
foreach ($service in @('gateway','waf','origin','backend','database')) {
    $id = (Docker-Checked compose ps -q $service | Select-Object -First 1).Trim()
    if (-not $id) { throw "Service not running: $service" }
    $inspect = (Docker-Checked inspect $id | Out-String | ConvertFrom-Json)[0]
    $actual = @($inspect.NetworkSettings.Networks.PSObject.Properties.Name | Sort-Object)
    $expected = switch ($service) {
        'gateway' { @('sentinel-soc_edge','sentinel-soc_waf_ingress') }
        'waf' { @('sentinel-soc_waf_ingress','sentinel-soc_waf_origin') }
        'origin' { @('sentinel-soc_application','sentinel-soc_waf_origin') }
        'backend' { @('sentinel-soc_application','sentinel-soc_data') }
        'database' { @('sentinel-soc_data') }
    }
    if (($actual -join ',') -ne ($expected -join ',')) { throw "Unexpected networks for $service" }
    $published = @($inspect.NetworkSettings.Ports.PSObject.Properties | Where-Object {$null -ne $_.Value})
    if ($service -eq 'gateway') {
        if ($published.Count -ne 1 -or $published[0].Name -ne '8443/tcp' -or $published[0].Value.Count -ne 1 -or $published[0].Value[0].HostIp -ne '127.0.0.1' -or $published[0].Value[0].HostPort -ne '8443') { throw 'Unexpected gateway published port' }
    } elseif ($published.Count -ne 0) { throw "Unexpected published port on $service" }
    Write-Host "PASS $service networks: $($actual -join ', ')"
}
foreach ($network in @('sentinel-soc_application','sentinel-soc_data','sentinel-soc_waf_ingress','sentinel-soc_waf_origin')) {
    $internal = Docker-Checked network inspect $network --format '{{.Internal}}'
    if ($internal -ne 'true') { throw "Not internal: $network" }
    Write-Host "PASS $network internal"
}
$cert = Join-Path $env:LOCALAPPDATA 'SentinelSOC\tls\sentinel-local-root.crt'
if (-not (Test-Path $cert)) { throw 'Run setup-local-https.ps1 first.' }
$health = & curl.exe --fail --silent --show-error --ssl-revoke-best-effort --cacert $cert 'https://localhost:8443/api/health'
if ($LASTEXITCODE -ne 0) { throw 'HTTPS health failed.' }
$health = $health | ConvertFrom-Json
if ($health.api -ne 'healthy' -or $health.database -ne 'connected') { throw 'Unhealthy API or database.' }
Write-Host 'PASS HTTPS certificate validation and API/database health'
Docker-Checked compose exec -T backend id
Write-Host 'Configuration checks passed. Real browser login and negative network tests remain separate.'

