# avd-swarm S1a spike: price the Azure lines. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
<#
.SYNOPSIS
Prices the spike's Azure lines from the retail prices API and prints the amount and note for
the spend guard's open command (spend/spend_guard.py).

.DESCRIPTION
Each line must match exactly one meter (avd-landing-zone decision 0010). A line that matches none
or several is reported with the meters it saw and left unpriced; the run then needs a decision,
never a guess. Tokens are priced from Anthropic's list prices, which Claude on Foundry bills at.
#>
[CmdletBinding()]
param(
    [string] $Region = 'eastus2',
    [double] $Hours = 6,
    [double] $TokenUpperBound = 13.00,
    # One hosted agent per model the Hosts agent is compared on (e.g. gpt-4.1-nano, gpt-4.1-mini; or Opus, Sonnet, Haiku).
    [int] $Agents = 2,
    # AzureOpenAI: keyless Azure AI Foundry OpenAI models (gpt-4.1-nano -> gpt-4.1-mini -> gpt-4o-mini).
    # Anthropic: the fallback. No hosted agents; one more Container App (the agents), and tokens billed by Anthropic.
    [ValidateSet('Foundry', 'Anthropic', 'AzureOpenAI')][string] $Provider = 'Foundry',
    [ValidateSet('OpenAI', 'Claude')][string] $ModelFamily = 'OpenAI',
    # Scan the question and every tool result with Prompt Shields (gateway/avd_gateway/shield.py, red team R26) on a free-tier Content Safety resource.
    [switch] $PromptShields,
    [switch] $EnableKqlLogs,
    [ValidateSet('service-endpoint', 'private-endpoint')][string] $StorageNetworkMode = 'service-endpoint'
)
$ErrorActionPreference = 'Stop'

if (($Provider -eq 'AzureOpenAI' -or ($Provider -eq 'Foundry' -and $ModelFamily -eq 'OpenAI')) -and -not $PSBoundParameters.ContainsKey('TokenUpperBound')) {
    $TokenUpperBound = 1.00
}
if ($Provider -eq 'Foundry' -and $ModelFamily -eq 'Claude' -and -not $PSBoundParameters.ContainsKey('Agents')) {
    $Agents = 3
}

$script:RetailMeterCache = @{}

function Invoke-RetailPricesPage {
    param([string] $Uri)
    $delay = 2
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            return Invoke-RestMethod -Uri $Uri -Method Get
        }
        catch {
            $status = $null
            if ($_.Exception.Response) {
                $status = [int]$_.Exception.Response.StatusCode
            }
            $retryable = ($status -eq 429 -or ($status -ge 500 -and $status -lt 600) -or $_.Exception.Message -match 'Too many requests')
            if (-not $retryable -or $attempt -eq 5) { throw }
            $wait = $delay
            if ($_.Exception.Response -and $_.Exception.Response.Headers -and $_.Exception.Response.Headers.RetryAfter -and $_.Exception.Response.Headers.RetryAfter.Delta) {
                $wait = [math]::Max(1, [int][math]::Ceiling($_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds))
            }
            Start-Sleep -Seconds $wait
            $delay = [math]::Min(32, $delay * 2)
        }
    }
}

function Get-RetailMeter {
    param([string] $Filter)
    if ($script:RetailMeterCache.ContainsKey($Filter)) {
        return $script:RetailMeterCache[$Filter]
    }
    $uri = "https://prices.azure.com/api/retail/prices?`$filter=$([uri]::EscapeDataString($Filter))"
    $items = [System.Collections.Generic.List[object]]::new()
    while ($uri) {
        $page = Invoke-RetailPricesPage -Uri $uri
        $page.Items | ForEach-Object { $items.Add($_) }
        $uri = if ($page.Items.Count -gt 0) { $page.NextPageLink } else { $null }  # end on empty pages (lesson 0008)
    }
    $filtered = @($items | Where-Object { $_.type -eq 'Consumption' -and $_.unitPrice -gt 0 })
    $script:RetailMeterCache[$Filter] = $filtered
    $filtered
}

$lines = @(
    @{ Name = 'Container Apps vCPU (MCP server)'; Quantity = 0.5 * $Hours * 3600; Unit = 'vCPU-seconds'
       Filter = "serviceName eq 'Azure Container Apps' and armRegionName eq '$Region'"; Match = { $_.meterName -match 'vCPU' -and $_.meterName -match 'Active' -and $_.skuName -match 'Consumption|Standard' } }
    @{ Name = 'Container Apps memory (MCP server)'; Quantity = 1 * $Hours * 3600; Unit = 'GiB-seconds'
       Filter = "serviceName eq 'Azure Container Apps' and armRegionName eq '$Region'"; Match = { $_.meterName -match 'Memory' -and $_.meterName -match 'Active' -and $_.skuName -match 'Consumption|Standard' } }
    # Hosted agents bill vCPU and memory separately, like Container Apps (seen 2026-10-18: 'Hosted vCPU Usage' and
    # 'Hosted Memory Usage', per hour). The agent runs at 0.5 vCPU / 1 GiB (tools/deploy_agent.py).
    @{ Name = 'Foundry hosted agent vCPU'; Quantity = 0.5 * $Hours * $Agents; Unit = 'vCPU-hours'
       Filter = "armRegionName eq '$Region' and contains(productName, 'Foundry')"; Match = { $_.meterName -match 'Hosted' -and $_.meterName -match 'vCPU' } }
    @{ Name = 'Foundry hosted agent memory'; Quantity = 1 * $Hours * $Agents; Unit = 'GiB-hours'
       Filter = "armRegionName eq '$Region' and contains(productName, 'Foundry')"; Match = { $_.meterName -match 'Hosted' -and $_.meterName -match 'Memory' } }
)

if ($EnableKqlLogs) {
    $lines += @(
        @{ Name = 'Log Analytics ingestion'; Quantity = 0.5; Unit = 'GB'
           Filter = "serviceName eq 'Log Analytics' and armRegionName eq '$Region'"; Match = { $_.meterName -match 'Data Ingestion' -and $_.meterName -notmatch 'Basic|Auxiliary|Commitment' } }
    )
}

if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
    $lines = @($lines | Where-Object { $_.Name -notmatch 'Foundry hosted agent' }) + @(
        @{ Name = 'Container Apps vCPU (agents)'; Quantity = 0.5 * $Hours * 3600; Unit = 'vCPU-seconds'
           Filter = "serviceName eq 'Azure Container Apps' and armRegionName eq '$Region'"; Match = { $_.meterName -match 'vCPU' -and $_.meterName -match 'Active' -and $_.skuName -match 'Consumption|Standard' } }
        @{ Name = 'Container Apps memory (agents)'; Quantity = 1 * $Hours * 3600; Unit = 'GiB-seconds'
           Filter = "serviceName eq 'Azure Container Apps' and armRegionName eq '$Region'"; Match = { $_.meterName -match 'Memory' -and $_.meterName -match 'Active' -and $_.skuName -match 'Consumption|Standard' } }
        @{ Name = 'Storage Blob Hot LRS (missions)'; Quantity = 1.0; Unit = 'GB-month'
           Filter = "serviceName eq 'Storage' and productName eq 'Blob Storage' and skuName eq 'Hot LRS' and armRegionName eq '$Region'"; Match = { $_.meterName -eq 'Hot LRS Data Stored' -and $_.tierMinimumUnits -eq 0 } }
        @{ Name = 'Storage Tables Standard LRS'; Quantity = 1.0; Unit = 'GB-month'
           Filter = "serviceName eq 'Storage' and productName eq 'Tables' and skuName eq 'Standard LRS' and armRegionName eq '$Region'"; Match = { $_.meterName -eq 'LRS Data Stored' } }
    )
    if ($StorageNetworkMode -eq 'private-endpoint') {
        $lines += @(
            @{ Name = 'Private Endpoints (blob + table)'; Quantity = 2 * $Hours; Unit = 'endpoint-hours'
               Filter = "serviceName eq 'Virtual Network' and productName eq 'Virtual Network Private Link' and location eq 'Global'"; Match = { $_.meterName -eq 'Standard Private Endpoint' -and $_.skuName -eq 'Standard' } }
            @{ Name = 'Azure DNS Private Zones (blob + table)'; Quantity = 2; Unit = 'zones'
               Filter = "serviceName eq 'Azure DNS' and skuName eq 'Private'"; Match = { $_.meterName -eq 'Private Zone' -and $_.tierMinimumUnits -eq 0 } }
        )
    }
}

$total = $TokenUpperBound
$note = [System.Collections.Generic.List[string]]::new()
if ($Provider -eq 'AzureOpenAI' -or ($Provider -eq 'Foundry' -and $ModelFamily -eq 'OpenAI')) {
    $note.Add("Tokens upper bound $('{0:N2}' -f $TokenUpperBound) (billed through Foundry OpenAI Global Standard; gpt-4.1-nano 0.10/0.40, gpt-4.1-mini 0.40/1.60 per 1M)")
}
else {
    $billedBy = if ($Provider -eq 'Anthropic') { 'billed by Anthropic, not Azure' } else { 'billed through Azure' }
    $note.Add("Tokens upper bound $('{0:N2}' -f $TokenUpperBound) ($billedBy; Opus 5.5 4/20, Sonnet 5.5 2/10, Haiku 5.5 0.10/0.50 per 1M; docs/spikes/s1a.md section 3)")
}
$unpriced = 0
if ($PromptShields) {
    # F0 has no meter: past its monthly quota calls are refused, never billed, and the scan counts them as unscanned.
    $note.Add('Content Safety F0 (Prompt Shields): 0.00 (free tier, 5,000 text records a month, 3,500 workbench / 1,500 SecOps reserved; one F0 resource of a kind per subscription)')
}
if (-not $EnableKqlLogs) {
    $note.Add('Log Analytics (EnableKqlLogs=false): 0.00 (workspace and diagnostic settings omitted)')
}
if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
    if ($StorageNetworkMode -eq 'service-endpoint') {
        $note.Add('Storage Service Endpoint meter: 0.00 (NOTE: custom-VNet ACA Workload Profiles environments also create a managed ME_* RG with billable Standard Static Public IP(s) at 0.005/hr each and a Standard Load Balancer + data processed; verify Microsoft.Storage Service Endpoint routing in live lab)')
    }
    else {
        $note.Add('Storage Private Link data processing: 0.01/GB ingress and 0.01/GB egress (plus 0.40/1M Private DNS queries)')
    }
    $note.Add('Storage transaction meters: Blob Hot LRS 0.05/10K writes, 0.004/10K reads, 0.05/10K list; Tables 0.00036/10K ops')
}
foreach ($line in $lines) {
    Write-Host "Pricing $($line.Name) in $Region..."
    $seen = @(Get-RetailMeter -Filter $line.Filter)
    $matched = @($seen | Where-Object $line.Match)
    if ($matched.Count -ne 1) {
        $unpriced++
        Write-Warning "$($line.Name): $($matched.Count) meters matched (of $($seen.Count) seen); left unpriced. Matched:"
        $matched | Select-Object productName, skuName, meterName, unitOfMeasure, unitPrice | Format-Table -AutoSize | Out-String | Write-Host
        $note.Add("$($line.Name): UNPRICED ($($matched.Count) meters matched)")
        continue
    }
    $meter = $matched[0]
    # Convert the quantity to the meter's unit: per-second meters, hourly meters, or per-GB.
    $perUnit = switch -Regex ($meter.unitOfMeasure) {
        'Second' { 1; break }
        'Hour'   { if ($line.Unit -match 'seconds') { 1 / 3600 } else { 1 }; break }
        default  { 1 }
    }
    $scale = if ($meter.unitOfMeasure -match '^(\d+)') { [double]$Matches[1] } else { 1 }
    $amount = [math]::Round($line.Quantity * $perUnit / $scale * $meter.unitPrice, 2)
    $total += $amount
    Write-Host ("  {0}: {1} {2} at {3} per {4} = {5:N2}" -f $line.Name, $line.Quantity, $line.Unit, $meter.unitPrice, $meter.unitOfMeasure, $amount)
    $note.Add("$($line.Name): $('{0:N2}' -f $amount) ($($meter.meterName), $($meter.unitPrice) per $($meter.unitOfMeasure))")
}

[pscustomobject]@{
    step          = 'spike-estimate'
    manualAmount  = [math]::Round($total, 2)
    unpricedLines = $unpriced
    manualNote    = ($note -join '; ')
} | ConvertTo-Json -Compress
if ($unpriced -gt 0) {
    Write-Warning "$unpriced line(s) unpriced. Decide before opening the run: price them by hand with a note, or open the run with --allow-unpriced (Invoke-Spike.ps1 -AllowUnpriced)."
}
