# avd-swarm S1a spike: tear everything down and prove it. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
<#
.SYNOPSIS
Deletes the spike resource group, purges the soft-deleted Foundry resource, deletes the MCP
server's Entra app, and checks that nothing is left, including the policy exemption, which a
resource group cost check can't see. Its last line is the teardown evidence for the spend guard's
close command (spend/spend_guard.py).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string] $RunId,
    [string] $Location = 'eastus2',
    [string] $McpAppId,
    # Anthropic / AzureOpenAI: also delete the agent identity and blueprint (found by name, through Graph PowerShell).
    [ValidateSet('Foundry', 'Anthropic', 'AzureOpenAI')][string] $Provider = 'Foundry'
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Spike.psm1') -Force

$context = Get-SpikeContext
$rgId = "/subscriptions/$($context.SubscriptionId)/resourceGroups/$SpikeResourceGroup"
$leftovers = [System.Collections.Generic.List[string]]::new()

$group = Invoke-SpikeAz -Step 'get-rg' -AllowNotFound -Arguments @('group', 'show', '-n', $SpikeResourceGroup)
$foundryNames = @()
if ($group) {
    $foundryNames = @(Invoke-SpikeAz -Step 'list-foundry' -Arguments @('cognitiveservices', 'account', 'list', '-g', $SpikeResourceGroup, '--query', '[].name'))
    if (-not $McpAppId) {
        $last = @(Invoke-SpikeAz -Step 'list-deployments' -Arguments @('deployment', 'group', 'list', '-g', $SpikeResourceGroup,
                '--query', "[?name=='avdswarm-spike-$RunId'].properties.outputs.mcpAppId.value"))
        $McpAppId = @($last | Where-Object { $_ })[0]
    }
    Write-SpikeStep "Deleting resource group $SpikeResourceGroup; polling every 15s so Cloud Shell stays alive"
    if ($PSCmdlet.ShouldProcess($SpikeResourceGroup, 'delete resource group')) {
        Remove-SpikeResourceGroup -ResourceGroup $SpikeResourceGroup
    }
}
else {
    Write-Host "Resource group $SpikeResourceGroup is already gone."
}

foreach ($name in @($foundryNames | Where-Object { $_ })) {
    Write-SpikeStep "Purging soft-deleted Foundry resource $name"
    if ($PSCmdlet.ShouldProcess($name, 'purge Foundry resource')) {
        for ($try = 1; $try -le 5; $try++) {
            try {
                $null = Invoke-SpikeAz -Step 'purge-foundry' -AllowNotFound -Arguments @('cognitiveservices', 'account', 'purge',
                    '-l', $Location, '-g', $SpikeResourceGroup, '-n', $name)
                break
            }
            catch {
                if ($try -lt 5 -and $_.Exception.Message -match 'RequestConflict|not terminal') {
                    Write-Host "  Waiting 15s for $name delete to reach terminal state before purge ($try/4)..."
                    Start-Sleep -Seconds 15
                    continue
                }
                throw
            }
        }
    }
}

if (-not $McpAppId) {
    # Registered by Start-Spike.ps1 with a uniqueName per run, so it can be found after the group is gone.
    $McpAppId = @((Invoke-SpikeGraph -Step 'find-app' -Method get -Path "/applications?`$filter=uniqueName eq 'avdswarm-spike-mcp-$RunId'").value)[0].appId
}
if ($McpAppId) {
    Write-SpikeStep "Deleting the MCP server's Entra app $McpAppId"
    if ($PSCmdlet.ShouldProcess($McpAppId, 'delete Entra app')) {
        $null = Invoke-SpikeAz -Step 'delete-app' -AllowNotFound -Arguments @('ad', 'app', 'delete', '--id', $McpAppId)
    }
    if (Invoke-SpikeAz -Step 'check-app' -AllowNotFound -Arguments @('ad', 'app', 'show', '--id', $McpAppId)) { $leftovers.Add("Entra app $McpAppId") }
}
else {
    Write-Host "No MCP server app is registered for run $RunId."
}

if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
    if ($Provider -eq 'Anthropic') {
        $claudeAppId = @((Invoke-SpikeGraph -Step 'find-claude-app' -Method get -Path "/applications?`$filter=uniqueName eq 'avdswarm-spike-claude-$RunId'").value | Where-Object { $_ })[0].appId
        if ($claudeAppId) {
            Write-SpikeStep "Deleting the Claude API audience app $claudeAppId"
            if ($PSCmdlet.ShouldProcess($claudeAppId, 'delete Entra app')) {
                $null = Invoke-SpikeAz -Step 'delete-claude-app' -AllowNotFound -Arguments @('ad', 'app', 'delete', '--id', $claudeAppId)
            }
            if (Invoke-SpikeAz -Step 'check-claude-app' -AllowNotFound -Arguments @('ad', 'app', 'show', '--id', $claudeAppId)) { $leftovers.Add("Entra app $claudeAppId") }
        }
    }
    $identityName = "avdswarm-spike-hosts-$RunId"
    $blueprintName = "avdswarm-spike-agents-$RunId"
    $existingIdentities = @((Invoke-SpikeGraph -Step 'find-agent-identity-az' -Method get -Path "/servicePrincipals?`$filter=displayName eq '$identityName'").value | Where-Object { $_ })
    $existingBlueprints = @((Invoke-SpikeGraph -Step 'find-blueprint-az' -Method get -Path "/applications?`$filter=displayName eq '$blueprintName'").value | Where-Object { $_ })
    if ($existingIdentities.Count -gt 0 -or $existingBlueprints.Count -gt 0) {
        Connect-SpikeAgentGraph -TenantId $context.TenantId
        foreach ($identity in @((Invoke-SpikeAgentGraph -Step 'find-agent-identity' -Method GET -Path "/v1.0/servicePrincipals?`$filter=displayName eq '$identityName'").value | Where-Object { $_ })) {
            Write-SpikeStep "Deleting the agent identity $($identity.appId)"
            if ($PSCmdlet.ShouldProcess($identity.id, 'delete agent identity')) {
                $null = Invoke-SpikeAgentGraph -Step 'delete-agent-identity' -Method DELETE -Path "/beta/serviceprincipals/$($identity.id)" -AllowNotFound
            }
        }
        foreach ($blueprint in @((Invoke-SpikeAgentGraph -Step 'find-blueprint' -Method GET -Path "/v1.0/applications?`$filter=displayName eq '$blueprintName'").value | Where-Object { $_ })) {
            Write-SpikeStep "Deleting the agent identity blueprint $($blueprint.appId) (its principal goes with it)"
            if ($PSCmdlet.ShouldProcess($blueprint.id, 'delete blueprint')) {
                $null = Invoke-SpikeAgentGraph -Step 'delete-blueprint' -Method DELETE -Path "/v1.0/applications/$($blueprint.id)" -AllowNotFound
            }
        }
        if (@((Invoke-SpikeAgentGraph -Step 'check-agent-identity' -Method GET -Path "/v1.0/servicePrincipals?`$filter=displayName eq '$identityName'").value | Where-Object { $_ }).Count) {
            $leftovers.Add("agent identity $identityName")
        }
        if (@((Invoke-SpikeAgentGraph -Step 'check-blueprint' -Method GET -Path "/v1.0/applications?`$filter=displayName eq '$blueprintName'").value | Where-Object { $_ }).Count) {
            $leftovers.Add("agent identity blueprint $blueprintName")
        }
    }
}

Write-SpikeStep 'Checking what is left'
if (Invoke-SpikeAz -Step 'check-rg' -AllowNotFound -Arguments @('group', 'show', '-n', $SpikeResourceGroup)) {
    $leftovers.Add("resource group $SpikeResourceGroup")
    # Detect stuck ACA serviceAssociationLinks blocking subnet/VNet/RG deletion.
    $vnets = @(Invoke-SpikeAz -Step 'check-vnets' -AllowNotFound -Arguments @('network', 'vnet', 'list', '-g', $SpikeResourceGroup, '--query', '[].name'))
    foreach ($vnetName in @($vnets | Where-Object { $_ })) {
        $sals = @(Invoke-SpikeAz -Step 'check-sal' -AllowNotFound -Arguments @('network', 'vnet', 'subnet', 'show', '-g', $SpikeResourceGroup, '--vnet-name', $vnetName, '-n', 'snet-aca', '--query', 'serviceAssociationLinks[].{name:name, link:link}'))
        foreach ($sal in @($sals | Where-Object { $_ })) {
            $leftovers.Add("stuck serviceAssociationLinks $($sal.name) on $vnetName/snet-aca")
        }
    }
    $pes = @(Invoke-SpikeAz -Step 'check-private-endpoints' -AllowNotFound -Arguments @('network', 'private-endpoint', 'list', '-g', $SpikeResourceGroup, '--query', '[].name'))
    foreach ($peName in @($pes | Where-Object { $_ })) {
        $leftovers.Add("private endpoint $peName")
    }
    $dnsZones = @(Invoke-SpikeAz -Step 'check-private-dns-zones' -AllowNotFound -Arguments @('network', 'private-dns', 'zone', 'list', '-g', $SpikeResourceGroup, '--query', '[].name'))
    foreach ($zoneName in @($dnsZones | Where-Object { $_ })) {
        $leftovers.Add("private DNS zone $zoneName")
    }
}
$exemption = Invoke-SpikeAz -Step 'check-exemption' -AllowNotFound -Arguments @('rest', '--method', 'get', '--url',
    "https://management.azure.com$rgId/providers/Microsoft.Authorization/policyExemptions/avdswarm-spike-$($RunId)?api-version=2022-07-01-preview")
if ($exemption) { $leftovers.Add("policy exemption avdswarm-spike-$RunId") }
$deleted = @(Invoke-SpikeAz -Step 'check-soft-deleted' -Arguments @('cognitiveservices', 'account', 'list-deleted', '--query', "[?contains(name, 'avdswarm-spike')].name"))
foreach ($name in @($deleted | Where-Object { $_ })) { $leftovers.Add("soft-deleted Foundry resource $name") }

[pscustomobject]@{ step = 'remove-spike'; runId = $RunId; leftovers = @($leftovers) } | ConvertTo-Json -Compress
if ($leftovers.Count -gt 0) {
    Write-Host "RESULT teardown FAIL: $($leftovers -join '; ')"
    exit 1
}
Write-Host 'RESULT teardown PASS. Also delete the report-only Conditional Access policy from step 6 if you made one. Next: close the run with spend_guard.py close.'
if ($Provider -eq 'Anthropic') {
    Write-Host "Claude Console > Settings > Workload identity: delete (or disable) the federation rule for run $RunId. Its managed identity and audience app are gone, so it can't match anything, but it shouldn't linger."
}
