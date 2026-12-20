# avd-swarm S1a spike: token counts per model deployment. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
<#
.SYNOPSIS
Q6 evidence: token totals per Claude deployment from the Foundry resource's Azure Monitor metrics.
Uses every metric whose name mentions tokens, so a renamed metric shows up instead of reading zero.
Metrics lag a few minutes behind the calls.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $FoundryName,
    [int] $Hours = 8
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Spike.psm1') -Force

$id = Invoke-SpikeAz -Step 'foundry-id' -Arguments @('cognitiveservices', 'account', 'show', '-g', $SpikeResourceGroup, '-n', $FoundryName, '--query', 'id')
Write-SpikeStep 'Listing token metrics on the Foundry resource'
$defs = @(Invoke-SpikeAz -Step 'metric-definitions' -Arguments @('monitor', 'metrics', 'list-definitions', '--resource', $id,
        '--query', "[?contains(name.value, 'Token')].{name: name.value, dims: dimensions[].value}"))
$names = @(
    $defs |
    Where-Object {
        $_.name -and (@($_.dims | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() }) -contains 'modeldeploymentname')
    } |
    ForEach-Object { $_.name }
)
if (@($names | Where-Object { $_ }).Count -eq 0) { throw 'No token metrics supporting ModelDeploymentName on the Foundry resource.' }
Write-Host "Metrics: $($names -join ', ')"

$start = [datetime]::UtcNow.AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
$rows = [System.Collections.Generic.List[object]]::new()
$skipped = [System.Collections.Generic.List[string]]::new()
$succeeded = 0
foreach ($name in $names) {
    try {
        $result = Invoke-SpikeAz -Step "metric-$name" -Arguments @('monitor', 'metrics', 'list', '--resource', $id, '--metric', $name,
            '--dimension', 'ModelDeploymentName', '--aggregation', 'Total', '--interval', 'PT1H', '--start-time', $start)
    }
    catch {
        if ($_.Exception.Message -match '\b501\b|NotImplemented|Not Implemented') {
            Write-Warning "Skipping unsupported token metric '$name' (501 Not Implemented)."
            $skipped.Add($name)
            continue
        }
        throw
    }
    $succeeded++
    foreach ($series in @($result.value[0].timeseries)) {
        $deployment = @($series.metadatavalues | Where-Object { $_.name.value -eq 'modeldeploymentname' })[0].value
        $rows.Add([pscustomobject]@{
            metric     = $name
            deployment = $deployment
            total      = ($series.data | Measure-Object -Property total -Sum).Sum
        })
    }
}
if ($succeeded -eq 0) {
    throw "All token metrics failed or returned 501 Not Implemented ($($names -join ', '))."
}
$rows | Format-Table -AutoSize | Out-String | Write-Host
[pscustomobject]@{ step = 'spike-tokens'; since = $start; rows = @($rows); skipped = @($skipped) } | ConvertTo-Json -Depth 5 -Compress
