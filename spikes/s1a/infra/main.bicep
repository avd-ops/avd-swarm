// avd-swarm S1a spike. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
//
// Everything the spike needs except the model deployments (deployed by name from what the region
// offers, README step 4) and the hosted agent (deployed from code, README step 6).
// provider 'anthropic' is the fallback without Foundry: no Foundry resource; the agents run in a
// Container App that calls Anthropic's API, with a user-assigned managed identity as the credential
// of an Entra agent identity blueprint (Start-Spike.ps1 creates the blueprint through Graph).
// The Azure MCP Server part follows the setup in Azure-Samples/azmcp-foundry-aca-mi, with the
// virtualdesktop namespace and scale to zero.

targetScope = 'resourceGroup'

@description('Region for the Foundry resource and the Container App: one where Claude in Foundry is offered.')
param location string = 'eastus2'

@description('Region for the AVD objects. The landing zone region, so they need no policy exemption.')
param avdLocation string = resourceGroup().location

@description('Spend run ID from spend/spend_guard.py, tagged on every resource (docs/spend.md).')
param runId string

@description('foundry: Claude in Foundry and hosted agents. azure-openai: keyless Foundry OpenAI models (gpt-4.1-nano / gpt-4.1-mini / gpt-4o-mini) from a Container App. anthropic: Anthropic\'s API from a Container App.')
@allowed(['foundry', 'azure-openai', 'anthropic'])
param provider string = 'foundry'

@description('Short unique suffix for globally unique names.')
param suffix string = take(uniqueString(resourceGroup().id, runId), 6)

var tags = {
  workload: 'avdswarm-spike'
  'spend-run': runId
}
var desktopVirtualizationReaderRoleId = '49a72310-ab8d-41df-bbb0-79b649203868'
var cognitiveServicesUserRoleId = 'a97b65f3-24c7-4388-baec-2e87135dc908'
var cognitiveServicesOpenAiUserRoleId = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
var useContainerAppAgents = provider == 'anthropic' || provider == 'azure-openai'
var deployFoundryAccount = provider == 'foundry' || provider == 'azure-openai'

// ---------- Foundry ----------
resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = if (deployFoundryAccount) {
  name: 'avdswarm-spike-${suffix}'
  location: location
  tags: tags
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  properties: {
    customSubDomainName: 'avdswarm-spike-${suffix}'
    allowProjectManagement: true
    disableLocalAuth: true // Entra only: no keys to leak or remember
    publicNetworkAccess: 'Enabled'
  }
}

resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = if (provider == 'foundry') {
  parent: foundry
  name: 'spike'
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {}
}

// ---------- Logs (Container Apps and MCP server) ----------
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-avdswarm-spike-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: json('0.5') } // a hard stop on ingestion cost
  }
}

// ---------- Azure MCP Server ----------
// The server's Entra app is registered by Start-Spike.ps1 through the Azure CLI, not the Bicep Graph extension:
// a real run (2026-10-18) got Authorization_RequestDenied from the extension in Cloud Shell for a Global Administrator.
@description('Client ID of the MCP server\'s Entra app (Start-Spike.ps1 registers it).')
param mcpAppId string

resource mcpEnvironment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-avdswarm-spike-${suffix}'
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

resource mcpServer 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-avdswarm-mcp-${suffix}'
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    managedEnvironmentId: mcpEnvironment.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        allowInsecure: false
        transport: 'http'
      }
    }
    template: {
      containers: [
        {
          name: 'azure-mcp'
          image: 'mcr.microsoft.com/azure-sdk/azure-mcp:latest'
          args: [
            '--transport', 'http'
            '--outgoing-auth-strategy', 'UseHostingEnvironmentIdentity'
            '--mode', 'all'
            '--read-only' // never remove: without it the server offers write tools
            '--namespace', 'virtualdesktop'
          ]
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'ASPNETCORE_ENVIRONMENT', value: 'Production' }
            { name: 'ASPNETCORE_URLS', value: 'http://+:8080' }
            { name: 'AZURE_TOKEN_CREDENTIALS', value: 'managedidentitycredential' }
            { name: 'AZURE_MCP_INCLUDE_PRODUCTION_CREDENTIALS', value: 'true' }
            { name: 'AZURE_MCP_COLLECT_TELEMETRY', value: 'false' }
            { name: 'AZURE_SUBSCRIPTION_ID', value: subscription().subscriptionId }
            { name: 'AzureAd__Instance', value: environment().authentication.loginEndpoint }
            { name: 'AzureAd__TenantId', value: tenant().tenantId }
            { name: 'AzureAd__ClientId', value: mcpAppId }
            // HTTPS ends at the Container Apps ingress; inside the pod it's HTTP (same as the sample).
            { name: 'AZURE_MCP_DANGEROUSLY_DISABLE_HTTPS_REDIRECTION', value: 'true' }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

// The MCP server reads AVD objects in this resource group only.
resource mcpReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, mcpServer.id, desktopVirtualizationReaderRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', desktopVirtualizationReaderRoleId)
    principalId: mcpServer.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------- Something for virtualdesktop to read: no session hosts, so nothing that bills ----------
resource hostPool 'Microsoft.DesktopVirtualization/hostPools@2024-04-03' = {
  name: 'hp-avdswarm-spike'
  location: avdLocation
  tags: tags
  properties: {
    hostPoolType: 'Pooled'
    loadBalancerType: 'BreadthFirst'
    maxSessionLimit: 4
    preferredAppGroupType: 'Desktop'
    validationEnvironment: true
  }
}

// The host pool's logs go to the spike's workspace, so the runbook's KQL reads have tables to query. With no
// session hosts nothing reports, and the workspace's daily cap bounds ingestion anyway.
resource hostPoolLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-spike-logs'
  scope: hostPool
  properties: {
    workspaceId: logs.id
    logs: [for category in ['Connection', 'Error', 'AgentHealthStatus']: { category: category, enabled: true }]
  }
}

resource desktopGroup 'Microsoft.DesktopVirtualization/applicationGroups@2024-04-03' = {
  name: 'dag-avdswarm-spike'
  location: avdLocation
  tags: tags
  properties: {
    applicationGroupType: 'Desktop'
    hostPoolArmPath: hostPool.id
  }
}

resource workspace 'Microsoft.DesktopVirtualization/workspaces@2024-04-03' = {
  name: 'ws-avdswarm-spike'
  location: avdLocation
  tags: tags
  properties: {
    applicationGroupReferences: [desktopGroup.id]
  }
}

// ---------- Fallback: the agents in a Container App, calling Anthropic's API ----------
@description('anthropic only: client ID of the agent identity blueprint (Start-Spike.ps1 creates it).')
param blueprintAppId string = ''

@description('anthropic only: object ID of the person running the spike; the only caller the agent service accepts.')
param operatorObjectId string = ''

@description('anthropic/azure-openai only: optional object ID (principalId) of avd-buddy\'s user-assigned managed identity allowed to call /ask, /ask/{id}, /stop and /runbook/findings.')
param buddyCallerObjectId string = ''

@description('anthropic only: the repository (owner/name) the agents app runs from.')
param repo string = 'avd-ops/avd-swarm'

@description('anthropic only: the pushed commit the agents app runs (its tarball: agent_api, the gateway, the runner, runbooks, the KQL catalog, model prices).')
param repoCommit string = ''

@description('anthropic only: the second-brain repository (owner/name) bundled for the in-process deterministic Concierge when brainCommit is set.')
param brainRepo string = 'avd-ops/avd-second-brain'

@description('anthropic only: optional pushed commit of avd-second-brain to unpack into /tmp/brain so concierge_search and concierge_facts run in-process with zero extra containers.')
param brainCommit string = ''

@description('anthropic only: scale agentsApp to zero when idle (minReplicas: 0) for the <$1/month standing sandbox RAG mode.')
param scaleToZero bool = true

@description('anthropic only: the run\'s cap on Claude spend in USD, metered from each response before the next call (gateway/avd_gateway/meter.py).')
param tokenSpendCapUsd string = '15'

@description('anthropic only: client ID of the app registration Entra issues Claude API tokens for (workload identity federation, Start-Spike.ps1 creates it).')
param claudeAudienceAppId string = ''

@description('anthropic only: scan the question and every tool result with Prompt Shields (gateway/avd_gateway/shield.py, red team R26). Off by default; the free tier allows one Content Safety F0 resource per subscription.')
param promptShields bool = false

@description('anthropic only: observe counts hits and passes text through; enforce withholds flagged documents.')
@allowed(['observe', 'enforce'])
param promptShieldsMode string = 'observe'

var scanOn = promptShields

// Two jobs, both without a secret: the blueprint's federated credential (FIC subject), and the identity
// that calls Azure OpenAI (Cognitive Services OpenAI User) or Anthropic's workload identity federation rule (oid).
resource agentsIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (useContainerAppAgents) {
  name: 'id-avdswarm-agents-${suffix}'
  location: location
  tags: tags
}

resource agentsFoundryOpenAiUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (provider == 'azure-openai') {
  name: guid(foundry.id, agentsIdentity.id, cognitiveServicesOpenAiUserRoleId)
  scope: foundry
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', cognitiveServicesOpenAiUserRoleId)
    principalId: agentsIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource agentsApp 'Microsoft.App/containerApps@2024-03-01' = if (useContainerAppAgents) {
  name: 'ca-avdswarm-agents-${suffix}'
  location: location
  tags: tags
  // The scan's and Foundry's role assignments exist before the app starts (they can still take minutes to apply; scan errors are counted).
  dependsOn: [contentSafetyUser, agentsFoundryOpenAiUser]
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${agentsIdentity.id}': {} }
  }
  properties: {
    managedEnvironmentId: mcpEnvironment.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        allowInsecure: false
        transport: 'http'
      }
    }
    template: {
      containers: [
        {
          name: 'agents'
          image: 'docker.io/library/python:3.13-slim'
          command: ['sh', '-c']
          // No image build: fetch the pushed commit's tarball (agent_api, the gateway's meter and Prompt Shields scan, the runner,
          // the runbooks and KQL catalog the runbook endpoint loads, the pinned model prices), optionally unpack avd-second-brain for
          // the in-process deterministic Concierge, install the pinned requirements, and run it.
          args: [
            'python -c "import io, os, tarfile, urllib.request as u; tarfile.open(fileobj=io.BytesIO(u.urlopen(\'https://codeload.github.com/${repo}/tar.gz/${repoCommit}\').read())).extractall(\'/tmp/src\', filter=\'data\'); bc = os.environ.get(\'BRAIN_COMMIT\', \'\'); bc and tarfile.open(fileobj=io.BytesIO(u.urlopen(f\'https://codeload.github.com/${brainRepo}/tar.gz/{bc}\').read())).extractall(\'/tmp/brain-src\', filter=\'data\')" && if [ -d /tmp/brain-src ]; then mv /tmp/brain-src/* /tmp/brain; fi && cd /tmp/src/* && pip install --no-cache-dir -q -r spikes/s1a/agent_api/requirements.txt && MODEL_PRICES_FILE=governance/model-prices.yml PYTHONPATH=gateway:runner:scripts:spikes/s1a/agent_api:/tmp/brain/concierge exec python spikes/s1a/agent_api/main.py'
          ]
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'MODEL_PROVIDER', value: provider == 'azure-openai' ? 'azure-openai' : 'anthropic' }
            { name: 'AZURE_OPENAI_ENDPOINT', value: provider == 'azure-openai' ? 'https://${foundry!.properties.customSubDomainName}.openai.azure.com' : '' }
            { name: 'CLAUDE_AUDIENCE_APP_ID', value: claudeAudienceAppId }
            // Anthropic federation IDs (organization, service account, rule, workspace): not secrets, set by Invoke-Spike.ps1 once the rule exists
            { name: 'AZURE_TENANT_ID', value: tenant().tenantId }
            { name: 'BLUEPRINT_APP_ID', value: blueprintAppId }
            { name: 'UAMI_CLIENT_ID', value: useContainerAppAgents ? agentsIdentity!.properties.clientId : '' }
            { name: 'MCP_APP_ID', value: mcpAppId }
            { name: 'MCP_URL', value: 'https://${mcpServer.properties.configuration.ingress.fqdn}' }
            { name: 'OPERATOR_OID', value: operatorObjectId }
            { name: 'BUDDY_CALLER_OID', value: buddyCallerObjectId }
            { name: 'HOSTS_ALLOWED_TOOLS', value: '' } // set after Q3
            { name: 'HOSTS_EFFORT', value: 'medium' }
            { name: 'COORDINATOR_EFFORT', value: 'low' }
            { name: 'TOKEN_SPEND_CAP_USD', value: tokenSpendCapUsd }
            { name: 'CONTENT_SAFETY_ENDPOINT', value: scanOn ? contentSafety!.properties.endpoint : '' }
            { name: 'PROMPT_SHIELDS_MODE', value: promptShieldsMode }
            // The runbook endpoint: the deployment's scope for a tool read's ${placeholders}, the workspace its KQL reads,
            // the agent identity it reads as (set after /setup) and the app callers it accepts (empty: the operator only).
            { name: 'SCOPE_SUBSCRIPTION', value: subscription().subscriptionId }
            { name: 'SCOPE_RESOURCEGROUP', value: resourceGroup().name }
            { name: 'SCOPE_HOSTPOOLID', value: hostPool.id }
            { name: 'SCOPE_WORKSPACEID', value: logs.id }
            { name: 'LOG_WORKSPACE_ID', value: logs.properties.customerId }
            { name: 'RUNBOOK_IDENTITY_APP_ID', value: '' }
            { name: 'RUNBOOK_CALLERS', value: '' }
            { name: 'BRAIN_COMMIT', value: brainCommit }
            { name: 'CONCIERGE_BRAIN_ROOT', value: empty(brainCommit) ? '' : '/tmp/brain' }
          ]
        }
      ]
      // One replica that stays up for the S1a spike run (minReplicas: 1), or scales to zero (scaleToZero: true) for the <$1/month standing sandbox RAG mode.
      scale: {
        minReplicas: scaleToZero ? 0 : 1
        maxReplicas: 1
      }
    }
  }
}

// ---------- Prompt Shields for the Container App path (red team R26), off by default ----------
// Foundry's hosted-agent guardrails never see calls from the Container App, so the agent service scans untrusted text itself.
// Entra only: local auth is disabled, so no key exists, and the agents' identity calls it with its own token.
resource contentSafety 'Microsoft.CognitiveServices/accounts@2025-06-01' = if (scanOn) {
  name: 'cs-avdswarm-spike-${suffix}'
  location: location
  tags: tags
  kind: 'ContentSafety'
  sku: { name: 'F0' } // 5,000 text records a month free; the S1a run needs a few hundred
  properties: {
    customSubDomainName: 'cs-avdswarm-spike-${suffix}' // Entra tokens need a custom subdomain endpoint
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}

// Cognitive Services User on this one resource only. Its listKeys action is moot: local auth is off.
resource contentSafetyUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (useContainerAppAgents && promptShields) {
  name: guid(contentSafety.id, agentsIdentity.id, cognitiveServicesUserRoleId)
  scope: contentSafety
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', cognitiveServicesUserRoleId)
    principalId: agentsIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

output foundryName string = deployFoundryAccount ? foundry!.name : ''
output projectEndpoint string = provider == 'foundry' ? 'https://${foundry!.properties.customSubDomainName}.services.ai.azure.com/api/projects/${project!.name}' : ''
output azureOpenAiEndpoint string = provider == 'azure-openai' ? 'https://${foundry!.properties.customSubDomainName}.openai.azure.com' : ''
output contentSafetyId string = scanOn ? contentSafety!.id : ''
output contentSafetyEndpoint string = scanOn ? contentSafety!.properties.endpoint : ''
output managedEnvironmentId string = mcpEnvironment.id
output agentsUrl string = useContainerAppAgents ? 'https://${agentsApp!.properties.configuration.ingress.fqdn}' : ''
output agentsAppName string = useContainerAppAgents ? agentsApp!.name : ''
output agentsIdentityPrincipalId string = useContainerAppAgents ? agentsIdentity!.properties.principalId : ''
output mcpUrl string = 'https://${mcpServer.properties.configuration.ingress.fqdn}'
output mcpAppId string = mcpAppId
output logWorkspaceId string = logs.id
output promptShields string = scanOn ? promptShieldsMode : 'off'
