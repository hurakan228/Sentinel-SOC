$ErrorActionPreference = 'Stop'
$base = 'https://localhost:8443/api'
$headers = @{ Origin = 'https://localhost:8443' }
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
function Call-Api($method, $path, $body=$null) {
    $params = @{Method=$method; Uri=($base+$path); Headers=$headers; WebSession=$session; ErrorAction='Stop'}
    if ($null -ne $body) { $params.ContentType='application/json'; $params.Body=($body | ConvertTo-Json -Depth 20 -Compress) }
    Invoke-RestMethod @params
}
function Fields($obj, [string[]]$exclude) {
    $result=@{}
    foreach ($prop in $obj.PSObject.Properties) { if ($prop.Name -notin $exclude) { $result[$prop.Name]=$prop.Value } }
    return $result
}
function Named($label) {
    $v=(Read-Host "Confirmed accountable person for $label (full name)").Trim()
    if ($v.Length -lt 2 -or $v -in @('team','admin','unknown','tbd','none')) { throw 'Provide a real named person.' }
    return $v
}
$raw=Get-Content (Join-Path $PSScriptRoot 'course-baseline.json') -Raw -Encoding UTF8
$owners=@{'@PRODUCT'=(Named 'Product / BA');'@FRONTEND'=(Named 'Frontend / QA');'@BACKEND'=(Named 'Backend / Data');'@PLATFORM'=(Named 'Platform / Security')}
$review=(Read-Host 'Agreed review date and proposed task deadline (YYYY-MM-DD)').Trim()
$parsed=[datetime]::ParseExact($review,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture)
if ($parsed.Date -lt (Get-Date).Date) { throw 'Choose today or a future date.' }
$owners['@REVIEW']=$review
foreach($key in $owners.Keys) { $encoded=ConvertTo-Json ([string]$owners[$key]) -Compress; $raw=$raw.Replace($key,$encoded.Substring(1,$encoded.Length-2)) }
$data=$raw | ConvertFrom-Json
$teams=(Read-Host 'Does Sentinel SOC actually use MS Teams for coursework or coordination? (yes/no)') -eq 'yes'
Write-Host 'This import creates draft inventory, risk assessments, control plans, KPI definitions, and owned work cards. It does not execute controls, create measurements or change existing records. Review course-baseline.json before importing.'
if ((Read-Host 'Confirm owners, draft scope and proposed assignments; type IMPORT to proceed') -cne 'IMPORT') { return }
$secure=Read-Host 'Admin password' -AsSecureString
$ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
$otp=Read-Host 'Fresh six-digit MFA code (no spaces)'
$loggedIn=$false
try {
    $null=Call-Api 'POST' '/auth/login' @{username='admin';password=$password;otp=$otp}
    $loggedIn=$true
    $password=$null; $otp=$null; $secure.Dispose()
    $assets=@(Call-Api 'GET' '/assets'); $zones=@(Call-Api 'GET' '/architecture/assignments')
    $assetIds=@{}
    foreach($a in $data.assets) {
        if ($a.name -eq 'MS Teams course workspace' -and -not $teams) { continue }
        $existing=$assets | Where-Object {$_.name -eq $a.name} | Select-Object -First 1
        if ($existing -and $existing.archived) { throw "Archived asset conflicts: $($a.name). Review manually." }
        if (-not $existing) { $existing=Call-Api 'POST' '/assets' (Fields $a @('zone')); Write-Host "Added asset: $($a.name)" }
        $assetIds[$a.name]=$existing.id
        if (-not ($zones | Where-Object {$_.asset_id -eq $existing.id})) { $null=Call-Api 'PUT' "/architecture/assignments/$($existing.id)" @{zone=$a.zone} }
    }
    $threats=@(Call-Api 'GET' '/threats'); $risks=@(Call-Api 'GET' '/risks'); $riskIds=@{}
    foreach($t in $data.threats) {
        $existing=$threats | Where-Object {$_.name -eq $t.name -and $_.asset_id -eq $assetIds[$t.asset]} | Select-Object -First 1
        if ($existing -and $existing.archived) { throw "Archived threat conflicts: $($t.name). Review manually." }
        if (-not $existing) { $body=Fields $t @('key','asset','risk'); $body.asset_id=$assetIds[$t.asset]; $existing=Call-Api 'POST' '/threats' $body; Write-Host "Added threat: $($t.name)" }
        $r=$risks | Where-Object {$_.threat_id -eq $existing.id -and -not $_.archived} | Select-Object -First 1
        if (-not $r) { $body=Fields $t.risk @(); $body.threat_id=$existing.id; $r=Call-Api 'POST' '/risks' $body; Write-Host "Added draft risk: $($t.name)" }
        $riskIds[$t.key]=$r.id
    }
    $controls=@(Call-Api 'GET' '/controls'); $controlIds=@{}
    foreach($c in $data.controls) {
        $r=$riskIds[$c.key]
        $existing=$controls | Where-Object {$_.risk_id -eq $r -and $_.family -eq $c.family -and -not $_.archived} | Select-Object -First 1
        if (-not $existing) {
            if ($c.primary -and ($controls | Where-Object {$_.primary -and $_.family -eq $c.family -and -not $_.archived})) { Write-Warning "Primary $($c.family) already exists; skipping proposed primary."; continue }
            $body=Fields $c @('key'); $body.risk_id=$r; $body.objective=('Reduce R-{0:D3} by applying {1}.' -f [int]$r,$c.name)
            $existing=Call-Api 'POST' '/controls' $body; Write-Host "Added control: $($c.name)"
            $controls+=@($existing)
        }
        if ($existing.primary) { $controlIds[$c.key]=$existing.id }
    }
    $plans=Call-Api 'GET' '/plans'
    foreach($p in $data.plans) {
        if (-not $controlIds.ContainsKey($p.key)) { continue }
        $id=$controlIds[$p.key]
        if (-not ($plans.plans | Where-Object {$_.control_id -eq $id})) { $body=Fields $p @('key'); $body.control_id=$id; $null=Call-Api 'PUT' '/plans' $body; Write-Host "Added plan for control $id" }
    }
    $plans=Call-Api 'GET' '/plans'
    $count=@($plans.kpis | Where-Object {$_}).Count
    foreach($k in $data.kpis) {
        if (-not $controlIds.ContainsKey($k.key)) { continue }
        $id=$controlIds[$k.key]
        if ($plans.kpis | Where-Object {$_.control_id -eq $id -and $_.name -eq $k.name}) { continue }
        if ($count -ge 5) { Write-Warning 'KPI limit reached; remaining proposals skipped.'; break }
        $body=Fields $k @('key'); $body.control_id=$id; $null=Call-Api 'POST' '/plans/kpis' $body; $count++; Write-Host "Added KPI definition: $($k.name)"
    }
    $eng=Call-Api 'GET' '/engineering'
    foreach($c in $data.cards) { if (-not ($eng.cards | Where-Object {$_.title -eq $c.title})) { $null=Call-Api 'POST' '/engineering/cards' (Fields $c @()); Write-Host "Added card: $($c.title)" } }
    foreach($a in $data.assignments) { if (-not ($eng.assignments | Where-Object {$_.key -eq $a.key})) { $null=Call-Api 'PUT' "/engineering/assignments/$($a.key)" (Fields $a @('key')); Write-Host "Assigned: $($a.key)" } }
    Write-Host 'Import completed. Review every draft record in the UI; no risk reduction or KPI measurement is claimed.'
} finally {
    $password=$null; $otp=$null
    if ($loggedIn) { try { $null=Call-Api 'POST' '/auth/logout' } catch { Write-Warning 'CLI logout failed; session expires automatically.' } }
}
