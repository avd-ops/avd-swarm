# avd-swarm S1a spike: create the resource group, deploy, and deploy the models. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
<#
.SYNOPSIS
Steps 2 to 4 of the spike runbook: resource group and same-day policy exemption, the Bicep
deployment, your Foundry roles, and the Claude deployments (coordinator, Hosts, and the extra
models the Hosts agent is compared on). Prints one JSON line with
everything the later steps need.

.DESCRIPTION
Run it after spend/spend_guard.py open has opened the run, with that run's ID. Every write is to the
spike's own resource group, except the policy exemption (scoped to that group), the MCP server's
Entra app registration, and your own role assignments on the Foundry resource.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9._-]+$')][string] $RunId,
    [string] $ResourceGroupLocation = 'northcentralus',
    [string] $Location = 'eastus2',
    [string] $CoordinatorModel = 'claude-haiku-5-5',
    [string] $HostsModel = 'claude-opus-5-5',
    [string] $CoordinatorVersion,
    [string] $HostsVersion,
    # Also deployed so Q6 can run the Hosts agent on each model. The coordinator's model is reused, not deployed twice.
    [string[]] $CompareModels = @('claude-sonnet-5-5'),
    # Foundry sends these to Anthropic with every Claude deployment (modelProviderData). Empty means the tenant's
    # own organization name and country from Graph.
    [string] $OrganizationName,
    [ValidatePattern('^([A-Z]{2})?$')][string] $CountryCode,
    [ValidateSet('technology', 'finance', 'healthcare', 'education', 'retail', 'manufacturing', 'government', 'media', 'other')]
    [string] $Industry = 'technology',
    # Thousands of tokens per minute per deployment. 1 is too small: one agent call with tool results exceeds it.
    [ValidateRange(1, 1000)][int] $Capacity = 50,
    # AzureOpenAI: keyless Azure AI Foundry OpenAI models (gpt-4.1-nano -> gpt-4.1-mini -> gpt-4o-mini) from the Container App.
    # Anthropic: the fallback without Foundry (Anthropic's API from a Container App, Entra Agent ID through Graph).
    [ValidateSet('Foundry', 'Anthropic', 'AzureOpenAI')][string] $Provider = 'Foundry',
    [ValidateSet('OpenAI', 'Claude')][string] $ModelFamily = 'OpenAI',
    # Scan the question and every tool result with Prompt Shields (gateway/avd_gateway/shield.py, red team R26),
    # on a free-tier Content Safety resource with local auth disabled. Observe mode counts hits and changes nothing.
    [switch] $PromptShields,
    [ValidateSet('observe', 'enforce')][string] $PromptShieldsMode = 'enforce',
    [bool] $ScaleToZero = $true,
    [switch] $EnableKqlLogs,
    [ValidateSet('service-endpoint', 'private-endpoint')][string] $StorageNetworkMode = 'service-endpoint',
    [string] $AgentsImage = '',
    [string] $InternalSigningKey = '',
    [string] $McpInternalSigningKey = '',
    [string] $McpCallerObjectId = '',
    [string[]] $BudgetActionGroupIds = @(),
    [string] $BudgetAlertEmail = '',
    [ValidateSet('0', '1')][string] $WorkbenchFanout = '0',
    [string] $BrainCommit = '',
    [string] $BuddyCallerObjectId = ''
)
function Assert-SpikeAgentsImageDigest {
    param([string] $Image)
    if ($Image -match ':latest\b') {
        throw "AgentsImage must be digest-pinned (@sha256:...), never :latest."
    }
    if ($Image -notmatch '^ghcr\.io/[a-z0-9._-]+/avd-swarm-agents@sha256:[0-9a-f]{64}$') {
        throw "AgentsImage must match ^ghcr.io/<owner>/avd-swarm-agents@sha256:<64 hex>."
    }
    if ($Image -match '@sha256:0{64}$') {
        throw "AgentsImage cannot use the placeholder zero digest; pin to a published GHCR @sha256 digest."
    }
}

function Assert-SpikeSigningKey {
    param(
        [Parameter(Mandatory)][string] $Name,
        [string] $Value
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "$Name must be generated with a CSPRNG and stored in your password manager (at least 32 UTF-8 bytes)."
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    if ($bytes.Length -lt 32) {
        throw "$Name must be at least 32 UTF-8 bytes (got $($bytes.Length)). Generate with a CSPRNG and store in your password manager."
    }
    $distinct = @($Value.ToCharArray() | Select-Object -Unique).Count
    if ($distinct -lt 12) {
        throw "$Name has low entropy ($distinct distinct characters; require >= 12). Generate with a CSPRNG and store in your password manager."
    }
}

function New-SpikeTempParameterFile {
    param([Parameter(Mandatory)][hashtable] $Values)
    $paramsObj = @{}
    foreach ($key in $Values.Keys) {
        $paramsObj[$key] = @{ value = $Values[$key] }
    }
    $armDoc = @{
        '$schema'      = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
        contentVersion = '1.0.0.0'
        parameters     = $paramsObj
    }
    $tempPath = Join-Path ([System.IO.Path]::GetTempPath()) ("avdswarm-params-" + [guid]::NewGuid().ToString('N') + ".json")
    $json = $armDoc | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($tempPath, $json, [System.Text.UTF8Encoding]::new($false))
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        & icacls $tempPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
    }
    else {
        & chmod 600 $tempPath
    }
    return $tempPath
}

function Assert-SpikeTpmQuota {
    param(
        [Parameter(Mandatory)][string] $Region,
        [Parameter(Mandatory)][int] $RequiredPerDeployment,
        [Parameter(Mandatory)][string[]] $ModelNames
    )
    $usage = @(Invoke-SpikeAz -Step 'check-tpm-quota' -AllowNotFound -Arguments @('cognitiveservices', 'usage', 'list', '-l', $Region))
    if ($usage.Count -eq 0) {
        Write-Warning "Could not read Cognitive Services usage quotas in $Region; verify TPM headroom manually before proceeding."
        return
    }
    $needTotal = $RequiredPerDeployment * $ModelNames.Count
    $matching = @($usage | Where-Object { $_.name.value -match 'GlobalStandard|Standard\.gpt-4|TokensPerMinute' -and $_.limit -gt 0 })
    foreach ($entry in $matching) {
        $remaining = [double]$entry.limit - [double]$entry.currentValue
        if ($remaining -lt $RequiredPerDeployment) {
            throw "Insufficient TPM quota for $($entry.name.value) in ${Region}: remaining=$remaining < required=$RequiredPerDeployment (total requested across $($ModelNames.Count) model(s)=$needTotal)."
        }
    }
}

# Fail-closed offline preflights before any Azure resource write.
if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
    if ([string]::IsNullOrWhiteSpace($AgentsImage)) {
        throw "AgentsImage is required when Provider is $Provider. Pass a digest-pinned ghcr.io/<owner>/avd-swarm-agents@sha256:... image."
    }
    Assert-SpikeAgentsImageDigest -Image $AgentsImage
    Assert-SpikeSigningKey -Name 'InternalSigningKey' -Value $InternalSigningKey
    if (-not [string]::IsNullOrEmpty($McpInternalSigningKey)) {
        Assert-SpikeSigningKey -Name 'McpInternalSigningKey' -Value $McpInternalSigningKey
    }
    if ($BudgetActionGroupIds.Count -eq 0) {
        throw "BudgetActionGroupIds is required for unattended hosted operation when Provider is $Provider."
    }
}
else {
    if (-not [string]::IsNullOrEmpty($AgentsImage)) {
        Assert-SpikeAgentsImageDigest -Image $AgentsImage
    }
    if ($BudgetActionGroupIds.Count -eq 0 -and [string]::IsNullOrWhiteSpace($BudgetAlertEmail)) {
        throw "Provide BudgetActionGroupIds (recommended) or BudgetAlertEmail so RG budget alerts are never silently skipped."
    }
}

if ($Provider -eq 'AzureOpenAI' -or ($Provider -eq 'Foundry' -and $ModelFamily -eq 'OpenAI')) {
    if (-not $PSBoundParameters.ContainsKey('CoordinatorModel')) { $CoordinatorModel = 'gpt-4.1-nano' }
    if (-not $PSBoundParameters.ContainsKey('HostsModel')) { $HostsModel = 'gpt-4.1-nano' }
    if (-not $PSBoundParameters.ContainsKey('CompareModels')) { $CompareModels = @('gpt-4.1-mini') }
}
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Spike.psm1') -Force

if ($Provider -in @('AzureOpenAI', 'Foundry')) {
    $preflightModels = @(@($HostsModel) + $CompareModels + @($CoordinatorModel) | Select-Object -Unique)
    Assert-SpikeTpmQuota -Region $Location -RequiredPerDeployment $Capacity -ModelNames $preflightModels
}

$context = Get-SpikeContext
Write-Host "Subscription: $($context.SubscriptionName) ($($context.SubscriptionId)); you: $($context.UserPrincipal)"
$rgId = "/subscriptions/$($context.SubscriptionId)/resourceGroups/$SpikeResourceGroup"

# ---- Step 2: resource group and exemption ----
Write-SpikeStep "Creating resource group $SpikeResourceGroup in $ResourceGroupLocation"
if ($PSCmdlet.ShouldProcess($SpikeResourceGroup, 'create resource group')) {
    $null = Invoke-SpikeAz -Step 'create-rg' -Arguments @('group', 'create', '-n', $SpikeResourceGroup, '-l', $ResourceGroupLocation,
        '--tags', 'workload=avdswarm-spike', "spend-run=$RunId")
}

Write-SpikeStep "Looking for the landing zone's location policy ($ExemptedAssignment)"
$assignment = Invoke-SpikeAz -Step 'get-assignment' -AllowNotFound -Arguments @('rest', '--method', 'get', '--url',
    "https://management.azure.com/subscriptions/$($context.SubscriptionId)/providers/Microsoft.Authorization/policyAssignments/$($ExemptedAssignment)?api-version=2023-04-01")
if ($assignment -and (Test-SpikeLocationAllowed -Assignment $assignment -Location $Location)) {
    Write-Host "Everything deploys in $Location, which $ExemptedAssignment allows; no exemption needed."
}
elseif ($assignment) {
    $expires = [datetime]::UtcNow.Date.AddDays(1).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $exemptionName = "avdswarm-spike-$RunId"
    Write-SpikeStep "Exempting $SpikeResourceGroup only from $ExemptedAssignment until $expires"
    $body = @{ properties = @{
            policyAssignmentId = $assignment.id
            exemptionCategory  = 'Waiver'
            expiresOn          = $expires
            displayName        = "avd-swarm S1a spike ($RunId)"
            description        = "Spike resources in $Location for Claude in Foundry. Deleted at teardown; spend run $RunId."
        } } | ConvertTo-Json -Depth 5 -Compress
    $bodyFile = New-TemporaryFile
    Set-Content -LiteralPath $bodyFile.FullName -Value $body
    if ($PSCmdlet.ShouldProcess($exemptionName, 'create policy exemption')) {
        $null = Invoke-SpikeAz -Step 'create-exemption' -Arguments @('rest', '--method', 'put', '--url',
            "https://management.azure.com$rgId/providers/Microsoft.Authorization/policyExemptions/$($exemptionName)?api-version=2022-07-01-preview",
            '--body', "@$($bodyFile.FullName)")
    }
    Remove-Item -LiteralPath $bodyFile.FullName
}
else {
    Write-Host 'No landing zone location policy here; no exemption needed.'
}

# ---- MCP server's Entra app (Graph, through the Azure CLI) ----
# Registered here rather than with the Bicep Graph extension, which a real run denied in Cloud Shell
# (Authorization_RequestDenied for a Global Administrator, 2026-10-18).
$appUniqueName = "avdswarm-spike-mcp-$RunId"
$azureCliAppId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'  # Microsoft Azure CLI (first-party): lets you list tools as yourself
Write-SpikeStep "Registering the MCP server's Entra app $appUniqueName"
$app = @((Invoke-SpikeGraph -Step 'find-app' -Method get -Path "/applications?`$filter=uniqueName eq '$appUniqueName'").value)[0]
if (-not $app) {
    $roleId = [guid]::NewGuid().Guid
    $scopeId = [guid]::NewGuid().Guid
    if ($PSCmdlet.ShouldProcess($appUniqueName, 'create Entra app')) {
        $app = Invoke-SpikeGraph -Step 'create-app' -Method post -Path '/applications' -Body @{
            uniqueName     = $appUniqueName
            displayName    = "avdswarm spike Azure MCP Server ($RunId)"
            signInAudience = 'AzureADMyOrg'
            appRoles       = @(@{
                    id = $roleId; value = 'Mcp.Tools.ReadWrite.All'; displayName = 'Azure MCP tools'; isEnabled = $true
                    description = 'Call the spike Azure MCP Server (read-only tools only)'; allowedMemberTypes = @('Application')
                })
            api            = @{
                requestedAccessTokenVersion = 2
                oauth2PermissionScopes      = @(@{
                        id = $scopeId; value = 'Mcp.Tools.ReadWrite'; type = 'User'; isEnabled = $true
                        adminConsentDisplayName = 'Azure MCP tools'; adminConsentDescription = 'Call the spike Azure MCP Server as the signed-in user'
                        userConsentDisplayName = 'Azure MCP tools'; userConsentDescription = 'Call the spike Azure MCP Server as you'
                    })
            }
        }
    }
}
$appRoleId = @($app.appRoles | Where-Object { $_.value -eq 'Mcp.Tools.ReadWrite.All' })[0].id
$scope = @($app.api.oauth2PermissionScopes | Where-Object { $_.value -eq 'Mcp.Tools.ReadWrite' })[0]
if ($PSCmdlet.ShouldProcess($appUniqueName, 'set identifier URI and pre-authorize the Azure CLI')) {
    $null = Invoke-SpikeGraph -Step 'update-app' -Method patch -Path "/applications/$($app.id)" -Body @{
        identifierUris = @("api://$($app.appId)")
        api            = @{
            requestedAccessTokenVersion = 2
            oauth2PermissionScopes      = @($app.api.oauth2PermissionScopes)
            preAuthorizedApplications   = @(@{ appId = $azureCliAppId; delegatedPermissionIds = @($scope.id) })
        }
    }
}
$appSp = @((Invoke-SpikeGraph -Step 'find-sp' -Method get -Path "/servicePrincipals?`$filter=appId eq '$($app.appId)'").value)[0]
if (-not $appSp -and $PSCmdlet.ShouldProcess($app.appId, 'create service principal')) {
    $appSp = Invoke-SpikeGraph -Step 'create-sp' -Method post -Path '/servicePrincipals' -Body @{ appId = $app.appId }
}
Write-Host "MCP app $($app.appId), service principal $($appSp.id)"

# ---- Container App agent API path: AzureOpenAI (Tier 1/2 keyless) or Anthropic (Tier 3 fallback) ----
if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
    $claudeAppId = ''
    if ($Provider -eq 'Anthropic') {
        # The audience Entra issues Claude API tokens for (Anthropic workload identity federation, no API key).
        # v2.0 tokens, identifier URI api://<appId>, and a service principal so the audience resolves in the tenant.
        $claudeUniqueName = "avdswarm-spike-claude-$RunId"
        Write-SpikeStep "Registering the Claude API audience app $claudeUniqueName (workload identity federation)"
        $claudeApp = @((Invoke-SpikeGraph -Step 'find-claude-app' -Method get -Path "/applications?`$filter=uniqueName eq '$claudeUniqueName'").value | Where-Object { $_ })[0]
        if (-not $claudeApp -and $PSCmdlet.ShouldProcess($claudeUniqueName, 'create Entra app')) {
            $claudeApp = Invoke-SpikeGraph -Step 'create-claude-app' -Method post -Path '/applications' -Body @{
                uniqueName = $claudeUniqueName; displayName = "avdswarm spike Claude API audience ($RunId)"; signInAudience = 'AzureADMyOrg'
                api = @{ requestedAccessTokenVersion = 2 }
            }
        }
        if ($PSCmdlet.ShouldProcess($claudeUniqueName, 'set identifier URI')) {
            $null = Invoke-SpikeGraph -Step 'update-claude-app' -Method patch -Path "/applications/$($claudeApp.id)" -Body @{ identifierUris = @("api://$($claudeApp.appId)") }
        }
        $claudeSp = @((Invoke-SpikeGraph -Step 'find-claude-sp' -Method get -Path "/servicePrincipals?`$filter=appId eq '$($claudeApp.appId)'").value | Where-Object { $_ })[0]
        if (-not $claudeSp -and $PSCmdlet.ShouldProcess($claudeApp.appId, 'create service principal')) {
            $null = Invoke-SpikeGraph -Step 'create-claude-sp' -Method post -Path '/servicePrincipals' -Body @{ appId = $claudeApp.appId }
        }
        $claudeAppId = $claudeApp.appId
        Write-Host "Claude API audience app $claudeAppId"
    }

    Connect-SpikeAgentGraph -TenantId $context.TenantId

    # The blueprint: an app registration of the agent identity blueprint type, with you as sponsor and owner.
    $blueprintName = "avdswarm-spike-agents-$RunId"
    Write-SpikeStep "Creating the agent identity blueprint $blueprintName"
    $blueprint = @((Invoke-SpikeAgentGraph -Step 'find-blueprint' -Method GET -Path "/v1.0/applications?`$filter=displayName eq '$blueprintName'").value)[0]
    if (-not $blueprint -and $PSCmdlet.ShouldProcess($blueprintName, 'create agent identity blueprint')) {
        $me = "https://graph.microsoft.com/v1.0/users/$($context.UserId)"
        $blueprint = Invoke-SpikeAgentGraph -Step 'create-blueprint' -Method POST -Path '/v1.0/applications/' -Body @{
            '@odata.type' = 'Microsoft.Graph.AgentIdentityBlueprint'; displayName = $blueprintName
            'sponsors@odata.bind' = @($me); 'owners@odata.bind' = @($me)
        }
    }
    $blueprintSp = @((Invoke-SpikeAgentGraph -Step 'find-blueprint-principal' -Method GET -Path "/v1.0/servicePrincipals?`$filter=appId eq '$($blueprint.appId)'").value)[0]
    if (-not $blueprintSp -and $PSCmdlet.ShouldProcess($blueprint.appId, 'create blueprint principal')) {
        $blueprintSp = Invoke-SpikeAgentGraph -Step 'create-blueprint-principal' -Method POST `
            -Path '/v1.0/serviceprincipals/microsoft.graph.agentIdentityBlueprintPrincipal' -Body @{ appId = $blueprint.appId }
    }
    Write-Host "Blueprint $($blueprint.appId), principal $($blueprintSp.id)"

    # Blueprints create agent identities with AgentIdentity.CreateAsManager. Entra stops granting it automatically in
    # November 2026 (message center MC1506728), so grant it explicitly; until then a failure here only warns.
    Write-SpikeStep 'Granting the blueprint AgentIdentity.CreateAsManager on Microsoft Graph'
    $graphSp = @((Invoke-SpikeAgentGraph -Step 'find-graph' -Method GET -Path "/v1.0/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles").value)[0]
    $createRole = @($graphSp.appRoles | Where-Object { $_.value -eq 'AgentIdentity.CreateAsManager' })[0]
    if (-not $createRole) { Write-Warning 'Microsoft Graph has no AgentIdentity.CreateAsManager app role here yet; relying on the automatic grant.' }
    elseif ($PSCmdlet.ShouldProcess($blueprintSp.id, 'grant AgentIdentity.CreateAsManager')) {
        try {
            $null = Invoke-SpikeAgentGraph -Step 'grant-create-as-manager' -Method POST -Path "/v1.0/servicePrincipals/$($blueprintSp.id)/appRoleAssignments" `
                -Body @{ principalId = $blueprintSp.id; resourceId = $graphSp.id; appRoleId = $createRole.id }
        }
        catch { Write-Warning "Grant failed; relying on the automatic grant until November 2026. $($_.Exception.Message)" }
    }

    # The agent code comes from the pushed commit; the container installs and runs it.
    $commit = git -C $PSScriptRoot rev-parse HEAD
    $bicepProvider = if ($Provider -eq 'AzureOpenAI') { 'azure-openai' } else { 'anthropic' }
    $scan = if ($PromptShields) { ", Prompt Shields in $PromptShieldsMode mode" } else { "" }
    Write-SpikeStep "Deploying infra/main.bicep ($bicepProvider, MCP server, agents Container App, logs, empty host pool$scan) with agent code at $commit; this takes several minutes"
    $bicepParams = @(
        "location=$Location", "runId=$RunId", "mcpAppId=$($app.appId)", "provider=$bicepProvider",
        "blueprintAppId=$($blueprint.appId)", "operatorObjectId=$($context.UserId)",
        "repoCommit=$commit", "claudeAudienceAppId=$claudeAppId",
        "agentsImage=$AgentsImage",
        "storageNetworkMode=$StorageNetworkMode",
        "enableKqlLogs=$($EnableKqlLogs.IsPresent.ToString().ToLowerInvariant())",
        "workbenchFanout=$WorkbenchFanout",
        "promptShields=$($PromptShields.IsPresent.ToString().ToLowerInvariant())",
        "promptShieldsMode=$PromptShieldsMode",
        "scaleToZero=$($ScaleToZero.ToString().ToLowerInvariant())"
    )
    if ($BrainCommit) { $bicepParams += "brainCommit=$BrainCommit" }
    if ($BuddyCallerObjectId) { $bicepParams += "buddyCallerObjectId=$BuddyCallerObjectId" }
    if ($McpCallerObjectId) { $bicepParams += "mcpCallerObjectId=$McpCallerObjectId" }
    if ($BudgetAlertEmail) { $bicepParams += "budgetAlertEmail=$BudgetAlertEmail" }
    $secretParamMap = @{
        internalSigningKey   = $InternalSigningKey
        budgetActionGroupIds = @($BudgetActionGroupIds)
    }
    if (-not [string]::IsNullOrEmpty($McpInternalSigningKey)) {
        $secretParamMap['mcpInternalSigningKey'] = $McpInternalSigningKey
    }
    $paramFile = New-SpikeTempParameterFile -Values $secretParamMap
    try {
        $deployment = Invoke-SpikeDeployment -ResourceGroup $SpikeResourceGroup -Name "avdswarm-spike-$RunId" `
            -TemplateFile (Join-Path $PSScriptRoot '..' 'infra' 'main.bicep') -Parameters $bicepParams -ParameterFile $paramFile
    }
    finally {
        Remove-Item -LiteralPath $paramFile -Force -ErrorAction SilentlyContinue
    }
    $out = $deployment.properties.outputs

    $deployedModels = @(@($HostsModel) + $CompareModels + @($CoordinatorModel) | Select-Object -Unique)
    if ($Provider -eq 'AzureOpenAI') {
        $foundryName = $out.foundryName.value
        Write-SpikeStep "Listing the OpenAI models the Foundry resource $foundryName offers"
        $models = @(Invoke-SpikeAz -Step 'list-models' -Arguments @('cognitiveservices', 'account', 'list-models', '-g', $SpikeResourceGroup, '-n', $foundryName))
        $okModels = [System.Collections.Generic.List[string]]::new()
        foreach ($want in $deployedModels) {
            $candidates = @($models | Where-Object { $_.name -eq $want } | Sort-Object { $_.version } -Descending)
            if ($candidates.Count -eq 0) {
                Write-Warning "Model $want is not offered in $Location; skipping it in the fallback ladder."
                continue
            }
            $m = $candidates[0]
            $skuNames = @($m.skus | ForEach-Object name)
            $sku = if ('GlobalStandard' -in $skuNames) { 'GlobalStandard' } elseif ('Standard' -in $skuNames) { 'Standard' } else { $skuNames[0] }
            if (-not $sku) { $sku = 'GlobalStandard' }
            Write-SpikeStep "Deploying $($m.name) $($m.version) ($($m.format)), $sku"
            try {
                $null = Invoke-SpikeAz -Step "deploy-$($m.name)" -Arguments @(
                    'cognitiveservices', 'account', 'deployment', 'create',
                    '-g', $SpikeResourceGroup, '-n', $foundryName,
                    '--deployment-name', $m.name, '--model-name', $m.name,
                    '--model-version', $m.version, '--model-format', $m.format,
                    '--sku-capacity', [string]$Capacity, '--sku-name', $sku
                )
                $okModels.Add($m.name)
            }
            catch {
                Write-Warning "Deployment of $($m.name) failed ($($_.Exception.Message)); continuing with remaining fallback ladder models."
            }
        }
        if ($okModels.Count -eq 0) {
            throw "None of the Azure OpenAI fallback ladder models ($($deployedModels -join ', ')) could be deployed in $Location."
        }
        $deployedModels = @($okModels)
        if ($CoordinatorModel -notin $deployedModels) { $CoordinatorModel = $deployedModels[0] }
        if ($HostsModel -notin $deployedModels) { $HostsModel = $deployedModels[0] }
    }

    Write-SpikeStep "Making the agents' managed identity the blueprint's credential (federated identity credential)"
    $fics = @((Invoke-SpikeAgentGraph -Step 'list-fic' -Method GET -Path "/v1.0/applications/$($blueprint.id)/federatedIdentityCredentials").value)
    if (-not ($fics | Where-Object { $_.subject -eq $out.agentsIdentityPrincipalId.value }) -and $PSCmdlet.ShouldProcess($blueprint.appId, 'add federated identity credential')) {
        $null = Invoke-SpikeAgentGraph -Step 'add-fic' -Method POST -Path "/v1.0/applications/$($blueprint.id)/federatedIdentityCredentials" -Body @{
            name = 'agents-managed-identity'; issuer = "https://login.microsoftonline.com/$($context.TenantId)/v2.0"
            subject = $out.agentsIdentityPrincipalId.value; audiences = @('api://AzureADTokenExchange')
        }
    }

    $agentsUrl = $out.agentsUrl.value
    Write-SpikeStep "Waiting for the agents app to install and start at $agentsUrl (up to 10 minutes)"
    $healthy = $false
    $waitStarted = [datetime]::UtcNow
    for ($i = 0; $i -lt 60 -and -not $healthy; $i++) {
        try { $healthy = (Invoke-RestMethod -Uri "$agentsUrl/healthz" -TimeoutSec 10).ok -eq $true }
        catch {
            if (($i + 1) % 2 -eq 0) {
                $elapsed = ([datetime]::UtcNow - $waitStarted).ToString('mm\m\ ss\s')
                Write-Host "  [$elapsed] Still waiting for agents app to finish pip install and answer /healthz..."
            }
            Start-Sleep -Seconds 10
        }
    }
    if (-not $healthy) {
        $agentsAppName = $out.agentsAppName.value
        Write-Warning "The agents app didn't answer $agentsUrl/healthz in 10 minutes. Dumping recent container logs:"
        try { & az containerapp logs show -g $SpikeResourceGroup -n $agentsAppName --tail 80 --only-show-errors }
        catch { Write-Warning "Could not read containerapp logs: $_" }
        throw "The agents app didn't answer $agentsUrl/healthz in 10 minutes. Its logs: az containerapp logs show -g $SpikeResourceGroup -n $agentsAppName --tail 100"
    }

    # The blueprint creates the agent identity itself (its own token, from the managed identity); a new FIC can take a minute to work.
    $identityName = "avdswarm-spike-hosts-$RunId"
    Write-SpikeStep "Asking the blueprint to create the agent identity $identityName"
    $operatorToken = Get-SpikeOperatorToken -AppId $app.appId -TenantId $context.TenantId -SubscriptionId $context.SubscriptionId
    $identity = @((Invoke-SpikeAgentGraph -Step 'find-agent-identity' -Method GET -Path "/v1.0/servicePrincipals?`$filter=displayName eq '$identityName'").value)[0]
    for ($i = 0; $i -lt 6 -and -not $identity; $i++) {
        $response = Invoke-WebRequest -Uri "$agentsUrl/setup" -Method Post -SkipHttpErrorCheck -ContentType 'application/json' `
            -Headers @{ Authorization = "Bearer $operatorToken" } -Body (@{ displayName = $identityName } | ConvertTo-Json -Compress)
        if ($response.StatusCode -eq 200) { $identity = $response.Content | ConvertFrom-Json; break }
        Write-Host "  /setup returned $($response.StatusCode): $($response.Content)"
        Start-Sleep -Seconds 20
    }
    if (-not $identity) { throw 'The blueprint could not create the agent identity (errors above). This is a Q2 finding; the spike tears down next.' }
    Write-Host "Agent identity $($identity.appId), object $($identity.id)"
    if ($identity.blueprintTokenClaims) { Write-Host "Blueprint token claims: $($identity.blueprintTokenClaims | ConvertTo-Json -Compress)" }

    [pscustomobject]@{
        step                      = 'start-spike'
        provider                  = $bicepProvider
        runId                     = $RunId
        resourceGroup             = $SpikeResourceGroup
        foundryName               = $out.foundryName.value
        managedEnvironmentId      = $out.managedEnvironmentId.value
        mcpUrl                    = $out.mcpUrl.value
        mcpAppId                  = $out.mcpAppId.value
        mcpAppSpId                = $appSp.id
        mcpAppRoleId              = $appRoleId
        agentsUrl                 = $agentsUrl
        agentsAppName             = $out.agentsAppName.value
        agentsIdentityPrincipalId = $out.agentsIdentityPrincipalId.value
        logWorkspaceId            = $out.logWorkspaceId.value
        claudeAudienceAppId       = $claudeAppId
        tenantId                  = $context.TenantId
        blueprintAppId            = $blueprint.appId
        agentIdentityId           = $identity.id
        agentIdentityAppId        = $identity.appId
        coordinatorDeployment     = $CoordinatorModel
        hostsDeployment           = $HostsModel
        compareDeployments        = $deployedModels
    } | ConvertTo-Json -Compress
    return
}

# ---- Step 3: deploy ----
Write-SpikeStep 'Deploying infra/main.bicep (Foundry, MCP server, logs, empty host pool); this takes several minutes'
$foundryBicepParams = @(
    "location=$Location", "runId=$RunId", "mcpAppId=$($app.appId)",
    "storageNetworkMode=$StorageNetworkMode",
    "enableKqlLogs=$($EnableKqlLogs.IsPresent.ToString().ToLowerInvariant())",
    "workbenchFanout=$WorkbenchFanout",
    "promptShields=$($PromptShields.IsPresent.ToString().ToLowerInvariant())",
    "promptShieldsMode=$PromptShieldsMode"
)
if ($AgentsImage) { $foundryBicepParams += "agentsImage=$AgentsImage" }
if ($BudgetAlertEmail) { $foundryBicepParams += "budgetAlertEmail=$BudgetAlertEmail" }
$foundryParamFile = New-SpikeTempParameterFile -Values @{ budgetActionGroupIds = @($BudgetActionGroupIds) }
try {
    $deployment = Invoke-SpikeDeployment -ResourceGroup $SpikeResourceGroup -Name "avdswarm-spike-$RunId" `
        -TemplateFile (Join-Path $PSScriptRoot '..' 'infra' 'main.bicep') `
        -Parameters $foundryBicepParams -ParameterFile $foundryParamFile
}
finally {
    Remove-Item -LiteralPath $foundryParamFile -Force -ErrorAction SilentlyContinue
}
$out = $deployment.properties.outputs
$foundryName = $out.foundryName.value
$foundryId = "$rgId/providers/Microsoft.CognitiveServices/accounts/$foundryName"

Write-SpikeStep 'Giving you Foundry User and Foundry Project Manager on the Foundry resource (data plane: call models, create agents)'
foreach ($names in @(@('Foundry User', 'Azure AI User'), @('Foundry Project Manager', 'Azure AI Project Manager'))) {
    $roleId = Get-SpikeRoleId -Names $names
    $null = Invoke-SpikeAz -Step "assign-$($names[0])" -Arguments @('role', 'assignment', 'create', '--assignee-object-id', $context.UserId,
        '--assignee-principal-type', 'User', '--role', $roleId, '--scope', $foundryId)
}

# ---- Step 4: models ----
Write-SpikeStep "Listing the models the Foundry resource offers"
$models = @(Invoke-SpikeAz -Step 'list-models' -Arguments @('cognitiveservices', 'account', 'list-models', '-g', $SpikeResourceGroup, '-n', $foundryName))
$deployed = @{}
if ($ModelFamily -eq 'OpenAI') {
    $wantedModels = @(@($HostsModel) + $CompareModels + @($CoordinatorModel) | Select-Object -Unique)
    foreach ($want in $wantedModels) {
        $candidates = @($models | Where-Object { $_.name -eq $want } | Sort-Object { $_.version } -Descending)
        if ($candidates.Count -eq 0) {
            Write-Warning "Model $want is not offered in $Location; skipping it."
            continue
        }
        $m = $candidates[0]
        $skuNames = @($m.skus | ForEach-Object name)
        $sku = if ('GlobalStandard' -in $skuNames) { 'GlobalStandard' } elseif ('Standard' -in $skuNames) { 'Standard' } else { $skuNames[0] }
        if (-not $sku) { $sku = 'GlobalStandard' }
        Write-SpikeStep "Deploying $($m.name) $($m.version) ($($m.format)), $sku"
        try {
            $null = Invoke-SpikeAz -Step "deploy-$($m.name)" -Arguments @(
                'cognitiveservices', 'account', 'deployment', 'create',
                '-g', $SpikeResourceGroup, '-n', $foundryName,
                '--deployment-name', $m.name, '--model-name', $m.name,
                '--model-version', $m.version, '--model-format', $m.format,
                '--sku-capacity', [string]$Capacity, '--sku-name', $sku
            )
            $deployed[$want] = $m.name
        }
        catch {
            Write-Warning "Deployment of $($m.name) failed ($($_.Exception.Message)); continuing with remaining candidates."
        }
    }
    if ($deployed.Count -eq 0) {
        throw "None of the Foundry OpenAI models ($($wantedModels -join ', ')) could be deployed in $Location."
    }
    if (-not $deployed.ContainsKey($CoordinatorModel)) { $CoordinatorModel = @($deployed.Keys)[0] }
    if (-not $deployed.ContainsKey($HostsModel)) { $HostsModel = @($deployed.Keys)[0] }
    $CompareModels = @($CompareModels | Where-Object { $deployed.ContainsKey($_) })
}
else {
    if (-not $OrganizationName -or -not $CountryCode) {
        $org = @((Invoke-SpikeGraph -Step 'read-organization' -Method get -Path '/organization?$select=displayName,countryLetterCode').value)[0]
        if (-not $OrganizationName) { $OrganizationName = $org.displayName }
        if (-not $CountryCode) { $CountryCode = $org.countryLetterCode }
    }
    if (-not $OrganizationName -or -not $CountryCode) { throw 'Claude deployments need an organization name and country; pass -OrganizationName and -CountryCode.' }
    Write-Host "Claude deployments register organization '$OrganizationName', country $CountryCode, industry $Industry (Foundry passes these to Anthropic)"
    $picks = @(@{ Model = $CoordinatorModel; Version = $CoordinatorVersion }, @{ Model = $HostsModel; Version = $HostsVersion }) +
        @($CompareModels | Where-Object { $_ -notin @($CoordinatorModel, $HostsModel) } | ForEach-Object { @{ Model = $_; Version = $null } })
    foreach ($pick in $picks) {
        $candidates = @($models | Where-Object { $_.name -eq $pick.Model -and (-not $pick.Version -or $_.version -eq $pick.Version) })
        if (-not $pick.Version -and $candidates.Count -gt 1) {
            # Foundry offers several versions of one model (for example 1 and 2); without a pinned version take the newest.
            $candidates = @($candidates | Sort-Object { [long]($_.version -replace '\D', '') } -Descending | Select-Object -First 1)
            Write-Host "$($pick.Model): several versions offered, using the newest ($($candidates[0].version))"
        }
        if ($candidates.Count -ne 1) {
            $similar = $models | Where-Object { $_.name -match 'claude' } | ForEach-Object { "$($_.name) $($_.version) ($($_.format))" }
            throw "Model $($pick.Model): $($candidates.Count) matches. Claude models offered here: $(@($similar) -join '; ')`nIf none are offered, Q1 is answered: this subscription can't deploy Claude in Foundry (README, 'If Q1 fails')."
        }
        $model = $candidates[0]
        Write-SpikeStep "Deploying $($model.name) $($model.version) ($($model.format)), Global Standard"
        # REST, because az cognitiveservices account deployment create can't pass modelProviderData.
        $deploymentUrl = "https://management.azure.com$rgId/providers/Microsoft.CognitiveServices/accounts/$foundryName/deployments/$($model.name)?api-version=2025-10-01-preview"
        $bodyFile = New-TemporaryFile
        try {
            Set-Content -LiteralPath $bodyFile.FullName -Value (@{
                sku        = @{ name = 'GlobalStandard'; capacity = $Capacity }
                properties = @{
                    model             = @{ format = $model.format; name = $model.name; version = $model.version }
                    modelProviderData = @{ organizationName = $OrganizationName; countryCode = $CountryCode; industry = $Industry }
                }
            } | ConvertTo-Json -Depth 10 -Compress)
            $null = Invoke-SpikeAz -Step "deploy-$($model.name)" -Arguments @('rest', '--method', 'put', '--url', $deploymentUrl,
                '--body', "@$($bodyFile.FullName)", '--headers', 'Content-Type=application/json')
        }
        finally { Remove-Item -LiteralPath $bodyFile.FullName -ErrorAction SilentlyContinue }
        # The PUT returns while the deployment is still Creating; wait for it, at most 10 minutes.
        $state = $null
        for ($i = 0; $i -lt 60; $i++) {
            $state = (Invoke-SpikeAz -Step "check-$($model.name)" -Arguments @('rest', '--method', 'get', '--url', $deploymentUrl)).properties.provisioningState
            if ($state -in @('Succeeded', 'Failed', 'Canceled')) { break }
            Start-Sleep -Seconds 10
        }
        if ($state -ne 'Succeeded') { throw "Deployment $($model.name) ended in state '$state'. Check it in the Foundry portal; the spike tears down next." }
        $deployed[$pick.Model] = $model.name
    }
}

[pscustomobject]@{
    step                  = 'start-spike'
    runId                 = $RunId
    modelFamily           = $ModelFamily
    resourceGroup         = $SpikeResourceGroup
    foundryName           = $foundryName
    foundryId             = $foundryId
    projectEndpoint       = $out.projectEndpoint.value
    contentSafetyId       = $out.contentSafetyId.value
    contentSafetyEndpoint = $out.contentSafetyEndpoint.value
    promptShieldsMode     = $PromptShieldsMode
    mcpUrl                = $out.mcpUrl.value
    mcpAppId              = $out.mcpAppId.value
    mcpAppSpId            = $appSp.id
    mcpAppRoleId          = $appRoleId
    coordinatorDeployment = $deployed[$CoordinatorModel]
    hostsDeployment       = $deployed[$HostsModel]
    # Every model the Hosts agent runs on in Q6: the main one first, then the comparisons and the coordinator's model.
    compareDeployments    = @(@($HostsModel) + $CompareModels + @($CoordinatorModel) | Select-Object -Unique | ForEach-Object { $deployed[$_] })
} | ConvertTo-Json -Compress
