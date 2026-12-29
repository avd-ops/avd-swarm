// avd-swarm S1a spike. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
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
param provider string = 'azure-openai'

@description('Default Azure OpenAI / model deployment name passed to agent_api.')
param agentModel string = 'gpt-4.1-nano'

@description('Storage networking mode for stateStorage. service-endpoint (default, $0/mo) uses a VNet-delegated ACA subnet with Microsoft.Storage Service Endpoint and defaultAction Deny; private-endpoint opts into publicNetworkAccess Disabled with blob/table Private Endpoints and Private DNS Zones.')
@allowed(['service-endpoint', 'private-endpoint'])
param storageNetworkMode string = 'service-endpoint'

@description('Expose the spike Azure MCP Server ingress externally. Keep false so MCP is reachable only over internal Container Apps environment ingress.')
param mcpExternalIngress bool = false

@description('Deploy Log Analytics workspace and host pool diagnostic settings for KQL runbook reads. Disabled by default to avoid ingestion charges.')
param enableKqlLogs bool = false

@description('Short unique suffix for globally unique names.')
param suffix string = take(uniqueString(resourceGroup().id, runId), 6)

var tags = {
  workload: 'avdswarm-spike'
  'spend-run': runId
}
var desktopVirtualizationReaderRoleId = '49a72310-ab8d-41df-bbb0-79b649203868'
var cognitiveServicesUserRoleId = 'a97b65f3-24c7-4388-baec-2e87135dc908'
var cognitiveServicesOpenAiUserRoleId = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
var storageTableDataContributorRoleId = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
var storageBlobDataContributorRoleId = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
var readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var stateTableNames = [
  'ledger'
  'reservations'
  'f0budget'
  'nonces'
  'jobs'
  'state'
]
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

// ---------- Logs (Container Apps and MCP server, gated on enableKqlLogs) ----------
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (enableKqlLogs) {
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

// Greenfield environment/RG note: adding vnetConfiguration and workloadProfiles to an existing
// Container Apps managed environment is immutable in Azure; migrate by recreating in a new RG/environment
// with a rollback plan before switching traffic.
// Cost & routing note: binding a Workload Profiles environment to a custom VNet creates a managed ME_* RG
// with billable Standard Static Public IP(s) and a Standard Load Balancer (see docs/standing-cost-ledger.json).
// Verify Microsoft.Storage Service Endpoint behavior on the Microsoft.App/environments-delegated subnet in a live lab run.
resource vnet 'Microsoft.Network/virtualNetworks@2024-01-01' = {
  name: 'vnet-avdswarm-${suffix}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.200.0.0/24'
      ]
    }
    subnets: concat([
      {
        name: 'snet-aca'
        properties: {
          addressPrefix: '10.200.0.0/27'
          delegations: [
            {
              name: 'aca-delegation'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
          serviceEndpoints: storageNetworkMode == 'service-endpoint' ? [
            {
              service: 'Microsoft.Storage'
            }
          ] : []
        }
      }
    ], storageNetworkMode == 'private-endpoint' ? [
      {
        name: 'snet-pe'
        properties: {
          addressPrefix: '10.200.0.32/27'
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ] : [])
  }
}

resource mcpEnvironment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-avdswarm-spike-${suffix}'
  location: location
  tags: tags
  properties: {
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    vnetConfiguration: {
      infrastructureSubnetId: vnet.properties.subnets[0].id
    }
    // Omit appLogsConfiguration (null) when enableKqlLogs is false: Microsoft.App/managedEnvironments@2024-03-01
    // rejects destination: 'none' at ARM preflight (use null in Bicep; --logs-destination none in Azure CLI).
    appLogsConfiguration: enableKqlLogs ? {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs!.properties.customerId
        sharedKey: logs!.listKeys().primarySharedKey
      }
    } : null
  }
}

resource mcpServer 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-avdswarm-mcp-${suffix}'
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    managedEnvironmentId: mcpEnvironment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: mcpExternalIngress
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

// The host pool's logs go to the spike's workspace when enableKqlLogs is true, so the runbook's KQL reads have tables to query.
// With no session hosts nothing reports, and the workspace's daily cap bounds ingestion anyway.
resource hostPoolLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (enableKqlLogs) {
  name: 'to-spike-logs'
  scope: hostPool
  properties: {
    workspaceId: logs!.id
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

@description('anthropic/azure-openai only: optional Entra agent identity application (client) ID passed to agent_api as AGENT_IDENTITY_APP_ID.')
param agentIdentityAppId string = ''

@description('anthropic only: object ID of the person running the spike; the only caller the agent service accepts.')
param operatorObjectId string = ''

@description('anthropic/azure-openai only: optional object ID (principalId) of avd-buddy\'s user-assigned managed identity allowed to call /ask, /ask/{id}, /stop and /runbook/findings.')
param buddyCallerObjectId string = ''

@description('anthropic/azure-openai only: optional object ID (principalId) of ca-avdswarm-mcp\'s user-assigned managed identity allowed to read /missions/latest and /missions/{mission_id} via dedicated v2 HMAC key.')
param mcpCallerObjectId string = ''

@description('Deprecated: retained for Start-Spike.ps1 parameter compatibility. Production agents use digest-pinned agentsImage instead of runtime tarball downloads.')
param repo string = 'avd-ops/avd-swarm'

@description('Deprecated: retained for Start-Spike.ps1 parameter compatibility. Production agents use digest-pinned agentsImage instead of runtime tarball downloads.')
param repoCommit string = ''

@description('Digest-pinned GHCR container image for agentsApp. Placeholder zero digest MUST be pinned to a real published image @sha256 digest before deploy.')
@minLength(1)
param agentsImage string = 'ghcr.io/avd-ops/avd-swarm-agents@sha256:0000000000000000000000000000000000000000000000000000000000000000'

@description('Internal HMAC signing key shared with avd-buddy via direct ACA secretRef (never hardcoded, never Key Vault). Leave empty to omit secretRef during offline compilation.')
@secure()
param internalSigningKey string = ''

@description('Dedicated internal HMAC signing key shared with ca-avdswarm-mcp via direct ACA secretRef (read-only mission routes only; never hardcoded, never Key Vault).')
@secure()
param mcpInternalSigningKey string = ''

@description('Enable concurrent 3-specialist POST /fanout endpoint (default off: 0).')
@allowed(['0', '1'])
param workbenchFanout string = '0'

@description('anthropic only: the second-brain repository (owner/name) bundled for the in-process deterministic Concierge when brainCommit is set.')
param brainRepo string = 'avd-ops/avd-second-brain'

@description('anthropic only: optional pushed commit of avd-second-brain to unpack into /tmp/brain so concierge_search and concierge_facts run in-process with zero extra containers.')
param brainCommit string = ''

@description('anthropic only: scale agentsApp to zero when idle (minReplicas: 0) for the <$1/month standing sandbox RAG mode.')
param scaleToZero bool = true

@description('The run\'s cap on model spend in USD, metered from each response before the next call (gateway/avd_gateway/meter.py).')
param tokenSpendCapUsd string = '5.00'

@description('anthropic only: client ID of the app registration Entra issues Claude API tokens for (workload identity federation, Start-Spike.ps1 creates it).')
param claudeAudienceAppId string = ''

@description('Scan the question and every tool result with Prompt Shields (gateway/avd_gateway/shield.py, red team R26). On by default; the free tier allows one Content Safety F0 resource per subscription (5 RPS throttle, zero overage).')
param promptShields bool = true

@description('observe counts hits and passes text through; enforce withholds flagged documents.')
@allowed(['observe', 'enforce'])
param promptShieldsMode string = 'enforce'

@description('Monthly Azure resource group budget cap in USD for the S1a spike (above combined TOKEN_SPEND_CAP_USD and ACA worst case).')
param monthlyBudgetUsd int = 50

@description('Optional email address for S1a resource group budget notifications (forecasted80, actual80, actual100). Leave empty when using action groups only.')
param budgetAlertEmail string = ''

@description('Optional owner-provisioned out-of-band Action Group resource IDs invoked on actual100 for automated halt.')
param budgetActionGroupIds array = []

@description('Start date (YYYY-MM-01) for the monthly budget resource.')
param budgetStartDate string = utcNow('yyyy-MM-01')

var scanOn = promptShields
var wireSigningKey = useContainerAppAgents && !empty(internalSigningKey)
var wireMcpSigningKey = useContainerAppAgents && !empty(mcpInternalSigningKey)
var deployPrivateEndpoints = useContainerAppAgents && storageNetworkMode == 'private-endpoint'
var hasBudgetNotification = !empty(budgetAlertEmail) || !empty(budgetActionGroupIds)

// Two jobs, both without a secret: the blueprint's federated credential (FIC subject), and the identity
// that calls Azure OpenAI (Cognitive Services OpenAI User) or Anthropic's workload identity federation rule (oid).
resource agentsIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (useContainerAppAgents) {
  name: 'id-avdswarm-agents-${suffix}'
  location: location
  tags: tags
}

// Authoritative kill-switch RG tag reads (avd-swarm-switch) require read-only Reader at RG scope.
resource agentsRgReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (useContainerAppAgents) {
  name: guid(resourceGroup().id, agentsIdentity.id, readerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', readerRoleId)
    principalId: agentsIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Durable hosted state, ledger, and missions Blob storage (StorageV2, Standard_LRS, Entra-only).
// Default storageNetworkMode='service-endpoint' ($0/mo) locks access to the delegated ACA subnet;
// opt-in storageNetworkMode='private-endpoint' disables publicNetworkAccess and deploys blob/table PEs + Private DNS Zones.
resource stateStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = if (useContainerAppAgents) {
  name: 'stswarm${suffix}'
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: storageNetworkMode == 'private-endpoint' ? 'Disabled' : 'Enabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
      virtualNetworkRules: storageNetworkMode == 'service-endpoint' ? [
        {
          id: vnet.properties.subnets[0].id
          action: 'Allow'
        }
      ] : []
    }
  }
}

resource stateBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = if (useContainerAppAgents) {
  parent: stateStorage
  name: 'default'
  properties: {
    isVersioningEnabled: false
    deleteRetentionPolicy: {
      enabled: false
    }
    containerDeleteRetentionPolicy: {
      enabled: false
    }
  }
}

resource missionsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = if (useContainerAppAgents) {
  parent: stateBlobService
  name: 'missions'
  properties: {
    publicAccess: 'None'
  }
}

resource missionsLifecyclePolicy 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01' = if (useContainerAppAgents) {
  parent: stateStorage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          name: 'delete-missions-after-90-days'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: {
              blobTypes: [
                'blockBlob'
              ]
              prefixMatch: [
                'missions/'
              ]
            }
            actions: {
              baseBlob: {
                delete: {
                  daysAfterCreationGreaterThan: 90
                }
              }
            }
          }
        }
      ]
    }
  }
}

// Container-scoped Storage Blob Data Contributor on missions container ONLY (never account-level).
resource agentsMissionsBlobContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (useContainerAppAgents) {
  name: guid(missionsContainer.id, agentsIdentity.id, storageBlobDataContributorRoleId)
  scope: missionsContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: agentsIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Opt-in Private Endpoints + Private DNS Zones when storageNetworkMode == 'private-endpoint'.
resource blobPrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (deployPrivateEndpoints) {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}

resource tablePrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (deployPrivateEndpoints) {
  name: 'privatelink.table.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}

resource blobPrivateDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (deployPrivateEndpoints) {
  parent: blobPrivateDnsZone
  name: 'link-blob-${suffix}'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource tablePrivateDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (deployPrivateEndpoints) {
  parent: tablePrivateDnsZone
  name: 'link-table-${suffix}'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource blobPrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-01-01' = if (deployPrivateEndpoints) {
  name: 'pe-stswarm-blob-${suffix}'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: vnet.properties.subnets[1].id
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-blob-${suffix}'
        properties: {
          privateLinkServiceId: stateStorage.id
          groupIds: [
            'blob'
          ]
        }
      }
    ]
  }
}

resource tablePrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-01-01' = if (deployPrivateEndpoints) {
  name: 'pe-stswarm-table-${suffix}'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: vnet.properties.subnets[1].id
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-table-${suffix}'
        properties: {
          privateLinkServiceId: stateStorage.id
          groupIds: [
            'table'
          ]
        }
      }
    ]
  }
}

resource blobPrivateDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-01-01' = if (deployPrivateEndpoints) {
  parent: blobPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-blob'
        properties: {
          privateDnsZoneId: blobPrivateDnsZone.id
        }
      }
    ]
  }
}

resource tablePrivateDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-01-01' = if (deployPrivateEndpoints) {
  parent: tablePrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-table'
        properties: {
          privateDnsZoneId: tablePrivateDnsZone.id
        }
      }
    ]
  }
}

resource stateTableService 'Microsoft.Storage/storageAccounts/tableServices@2023-05-01' = if (useContainerAppAgents) {
  parent: stateStorage
  name: 'default'
}

resource stateTables 'Microsoft.Storage/storageAccounts/tableServices/tables@2023-05-01' = [for tableName in stateTableNames: if (useContainerAppAgents) {
  parent: stateTableService
  name: tableName
}]

// Table-scoped Storage Table Data Contributor on each explicit table (never account-wide).
resource agentsTableContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (tableName, i) in stateTableNames: if (useContainerAppAgents) {
  name: guid(stateTables[i].id, agentsIdentity.id, storageTableDataContributorRoleId)
  scope: stateTables[i]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageTableDataContributorRoleId)
    principalId: agentsIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}]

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
  // The scan's, Foundry's, RG Reader, table-scoped, and missions container-scoped role assignments exist before the app starts.
  dependsOn: [contentSafetyUser, agentsFoundryOpenAiUser, agentsRgReader, agentsTableContributor, agentsMissionsBlobContributor]
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${agentsIdentity.id}': {} }
  }
  properties: {
    managedEnvironmentId: mcpEnvironment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      secrets: concat(wireSigningKey ? [
        {
          name: 'internal-signing-key'
          value: internalSigningKey
        }
      ] : [], wireMcpSigningKey ? [
        {
          name: 'mcp-internal-signing-key'
          value: mcpInternalSigningKey
        }
      ] : [])
      ingress: {
        external: false
        targetPort: 8080
        allowInsecure: false
        transport: 'http'
      }
    }
    template: {
      containers: [
        {
          name: 'agents'
          image: agentsImage
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: concat([
            { name: 'AVD_HOSTED', value: '1' }
            { name: 'MODEL_PROVIDER', value: provider == 'azure-openai' ? 'azure-openai' : 'anthropic' }
            { name: 'AGENT_MODEL', value: agentModel }
            { name: 'AZURE_OPENAI_ENDPOINT', value: provider == 'azure-openai' ? 'https://${foundry!.properties.customSubDomainName}.openai.azure.com' : '' }
            { name: 'LEDGER_TABLE_ENDPOINT', value: useContainerAppAgents ? 'https://${stateStorage!.name}.table.${environment().suffixes.storage}' : '' }
            { name: 'LEDGER_TABLE_NAME', value: 'ledger' }
            { name: 'RESERVATIONS_TABLE_NAME', value: 'reservations' }
            { name: 'F0_TABLE_NAME', value: 'f0budget' }
            { name: 'NONCE_TABLE_NAME', value: 'nonces' }
            { name: 'JOBS_TABLE_NAME', value: 'jobs' }
            { name: 'STATE_TABLE_NAME', value: 'state' }
            { name: 'MISSIONS_BLOB_ENDPOINT', value: useContainerAppAgents ? 'https://${stateStorage!.name}.blob.${environment().suffixes.storage}' : '' }
            { name: 'MISSIONS_BLOB_CONTAINER', value: 'missions' }
            { name: 'AVD_WORKBENCH_FANOUT', value: workbenchFanout }
            { name: 'CLAUDE_AUDIENCE_APP_ID', value: claudeAudienceAppId }
            // Anthropic federation IDs (organization, service account, rule, workspace): not secrets, set by Invoke-Spike.ps1 once the rule exists
            { name: 'AZURE_TENANT_ID', value: tenant().tenantId }
            { name: 'BLUEPRINT_APP_ID', value: blueprintAppId }
            { name: 'UAMI_CLIENT_ID', value: useContainerAppAgents ? agentsIdentity!.properties.clientId : '' }
            { name: 'MCP_APP_ID', value: mcpAppId }
            { name: 'MCP_URL', value: 'https://${mcpServer.properties.configuration.ingress.fqdn}' }
            { name: 'OPERATOR_OID', value: operatorObjectId }
            { name: 'BUDDY_CALLER_OID', value: buddyCallerObjectId }
            { name: 'MCP_CALLER_OID', value: mcpCallerObjectId }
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
            { name: 'SCOPE_WORKSPACEID', value: enableKqlLogs ? logs!.id : '' }
            { name: 'LOG_WORKSPACE_ID', value: enableKqlLogs ? logs!.properties.customerId : '' }
            { name: 'RUNBOOK_IDENTITY_APP_ID', value: '' }
            { name: 'AGENT_IDENTITY_APP_ID', value: agentIdentityAppId }
            { name: 'RUNBOOK_CALLERS', value: '' }
            { name: 'BRAIN_REPO', value: brainRepo }
            { name: 'BRAIN_COMMIT', value: brainCommit }
            { name: 'CONCIERGE_BRAIN_ROOT', value: empty(brainCommit) ? '' : '/tmp/brain' }
            { name: 'SOURCE_REPO', value: repo }
            { name: 'SOURCE_COMMIT', value: repoCommit }
          ], wireSigningKey ? [
            { name: 'AVD_INTERNAL_SIGNING_KEY', secretRef: 'internal-signing-key' }
          ] : [], wireMcpSigningKey ? [
            { name: 'AVD_MCP_INTERNAL_SIGNING_KEY', secretRef: 'mcp-internal-signing-key' }
          ] : [])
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

// ---------- Budget alert (fail-closed notice) ----------
// Fail-closed metadata: omitting both budgetAlertEmail and budgetActionGroupIds skips budget provisioning.
// Operators MUST supply owner-provisioned out-of-band auto-halt budgetActionGroupIds before unattended hosted operation.
// Size monthlyBudgetUsd for shared RGs (agents + buddy + mcp + storage) or deploy separate RGs per workload.
resource s1aBudget 'Microsoft.Consumption/budgets@2023-11-01' = if (hasBudgetNotification) {
  name: 'budget-avdswarm-s1a-${suffix}'
  properties: {
    category: 'Cost'
    amount: monthlyBudgetUsd
    timeGrain: 'Monthly'
    timePeriod: {
      startDate: budgetStartDate
    }
    notifications: {
      forecasted80: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        contactEmails: empty(budgetAlertEmail) ? [] : [
          budgetAlertEmail
        ]
        contactGroups: budgetActionGroupIds
        thresholdType: 'Forecasted'
      }
      actual80: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        contactEmails: empty(budgetAlertEmail) ? [] : [
          budgetAlertEmail
        ]
        contactGroups: budgetActionGroupIds
        thresholdType: 'Actual'
      }
      actual100: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        contactEmails: empty(budgetAlertEmail) ? [] : [
          budgetAlertEmail
        ]
        contactGroups: budgetActionGroupIds
        thresholdType: 'Actual'
      }
    }
  }
}

// ---------- Prompt Shields for the Container App path (red team R26), on by default ----------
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
output logWorkspaceId string = enableKqlLogs ? logs!.id : ''
output ledgerTableEndpoint string = useContainerAppAgents ? 'https://${stateStorage!.name}.table.${environment().suffixes.storage}' : ''
output missionsBlobEndpoint string = useContainerAppAgents ? 'https://${stateStorage!.name}.blob.${environment().suffixes.storage}' : ''
output stateStorageAccountName string = useContainerAppAgents ? stateStorage!.name : ''
output vnetId string = vnet.id
output promptShields string = scanOn ? promptShieldsMode : 'off'
