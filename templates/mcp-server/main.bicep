// Hosted Streamable HTTP avd-swarm-mcp Mode B Container App (docs/mcp-server-spec.md sections 7 & 9).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.

targetScope = 'resourceGroup'

@description('Azure region for avd-swarm-mcp Container App.')
param location string = resourceGroup().location

@description('Existing Container Apps Consumption managed environment resource ID.')
param managedEnvironmentId string

@description('Digest-pinned GHCR image (ghcr.io/avd-ops/avd-swarm-mcp@sha256:...). Required.')
@minLength(1)
param mcpImage string

@description('Distinct RFC 8707 Entra App Registration client ID for avd-swarm-mcp.')
@minLength(1)
param swarmMcpAppId string

@description('Entra tenant ID (<tenant-id>).')
param tenantId string = tenant().tenantId

@description('Public ASCII DNS hostname of avd-swarm-mcp (<= 253 chars, lowercase [a-z0-9-] labels, no leading/trailing hyphens or dots; used to compute exact M365 widget origin and RFC 9728 WWW-Authenticate metadata).')
param mcpHostname string = 'mcp.contoso.example'

@description('Comma-separated Entra client app IDs treated as interactive-harness (isPerson: false).')
param harnessAppIds string = ''

@description('Comma-separated exact allowed CORS origins in addition to the computed M365 widget origin.')
param allowedOrigins string = ''

@description('Exact non-wildcard HTTPS CORS origins for ACA ingress.corsPolicy (e.g. computed 16-hex M365 widget origin https://<sha256(mcpHostname)[:16]>.widget-renderer.usercontent.microsoft plus explicit allowedOrigins). Empty array leaves ingress corsPolicy unset; never pass wildcard * (runtime and CI enforce non-wildcard origins).')
param corsAllowedOrigins array = []

@description('Kill-switch position (run, halt-actions, halt-agents, halt-all).')
@allowed(['run', 'halt-actions', 'halt-agents', 'halt-all'])
param switchPosition string = 'run'

@description('Optional internal HTTPS URL of agent_api inside the Container Apps environment for Mode B mission reads (must start with https://).')
param agentApiInternalUrl string = ''

@description('Optional client ID of the MCP / agent_api Entra app registration (UAMI token target api://<mcpAppId>).')
param mcpAppId string = ''

@description('Optional dedicated internal HMAC signing key shared with agent_api via direct ACA secretRef (read-only mission routes only; never hardcoded, never Key Vault).')
@secure()
param internalSigningKey string = ''

@description('Monthly Azure resource group budget alert in USD (default $1).')
param monthlyBudgetUsd int = 1

@description('Optional email for the $1 resource group budget alert; leave empty when using action groups only.')
param budgetAlertEmail string = ''

@description('Optional owner-provisioned out-of-band Action Group resource IDs invoked on actual100 for automated halt.')
param budgetActionGroupIds array = []

@description('Start date (YYYY-MM-01) for the monthly budget resource when budget notifications are configured.')
param budgetStartDate string = utcNow('yyyy-MM-01')

@description('Short unique suffix.')
param suffix string = take(uniqueString(resourceGroup().id), 6)

var openIdIssuer = '${environment().authentication.loginEndpoint}${tenantId}/v2.0'
var wireAgentApi = !empty(agentApiInternalUrl) && startsWith(agentApiInternalUrl, 'https://')
var wireSigningKey = wireAgentApi && !empty(internalSigningKey)
var hasBudgetNotification = !empty(budgetAlertEmail) || !empty(budgetActionGroupIds)

// Zero Azure RBAC write roles and zero Plan Store write permissions.
resource mcpIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-avdswarm-mcp-${suffix}'
  location: location
}

resource mcpApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-avdswarm-mcp-${suffix}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${mcpIdentity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: managedEnvironmentId
    configuration: {
      activeRevisionsMode: 'Single'
      secrets: wireSigningKey ? [
        {
          name: 'mcp-internal-signing-key'
          value: internalSigningKey
        }
      ] : []
      ingress: {
        external: true
        targetPort: 8080
        allowInsecure: false
        transport: 'auto'
        corsPolicy: empty(corsAllowedOrigins) ? null : {
          allowedOrigins: corsAllowedOrigins
          allowedMethods: [
            'POST'
            'OPTIONS'
          ]
          allowedHeaders: [
            'Authorization'
            'Content-Type'
            'MCP-Protocol-Version'
            'Mcp-Method'
            'Mcp-Name'
            'Mcp-Session-Id'
            'Accept'
          ]
          exposeHeaders: [
            'WWW-Authenticate'
            'Mcp-Session-Id'
          ]
          maxAge: 600
          allowCredentials: false
        }
      }
    }
    template: {
      containers: [
        {
          name: 'avd-swarm-mcp'
          image: mcpImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: concat([
            { name: 'PORT', value: '8080' }
            { name: 'MCP_EGRESS_MODE', value: 'redacted' }
            { name: 'SWARM_MCP_AUD', value: 'api://${swarmMcpAppId}' }
            { name: 'SWARM_MCP_ISS', value: openIdIssuer }
            { name: 'SWARM_MCP_TID', value: tenantId }
            { name: 'SWARM_MCP_HOSTNAME', value: mcpHostname }
            { name: 'SWARM_MCP_TRUST_EASY_AUTH', value: 'true' }
            { name: 'SWARM_MCP_HARNESS_APP_IDS', value: harnessAppIds }
            { name: 'SWARM_MCP_ALLOWED_ORIGINS', value: allowedOrigins }
            { name: 'KILL_SWITCH_POSITION', value: switchPosition }
            // Application Insights disabled; APPINSIGHTS_DISABLED='true' alone does not stop ACA
            // platform Log Analytics billing unless the Consumption managed environment omits
            // appLogsConfiguration (null in Bicep; --logs-destination none in Azure CLI).
            { name: 'APPINSIGHTS_DISABLED', value: 'true' }
          ], wireAgentApi ? [
            { name: 'AVD_HOSTED', value: '1' }
            { name: 'AGENT_API_URL', value: agentApiInternalUrl }
            { name: 'MCP_APP_ID', value: mcpAppId }
            { name: 'UAMI_CLIENT_ID', value: mcpIdentity.properties.clientId }
          ] : [], wireSigningKey ? [
            { name: 'AVD_MCP_INTERNAL_SIGNING_KEY', secretRef: 'mcp-internal-signing-key' }
          ] : [])
          probes: [
            {
              type: 'Liveness'
              httpGet: { path: '/healthz', port: 8080 }
              initialDelaySeconds: 5
              periodSeconds: 30
              timeoutSeconds: 3
              failureThreshold: 3
            }
            {
              type: 'Readiness'
              httpGet: { path: '/healthz', port: 8080 }
              initialDelaySeconds: 3
              periodSeconds: 10
              timeoutSeconds: 3
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
        rules: [
          {
            name: 'http-scale'
            http: {
              metadata: {
                concurrentRequests: '10'
              }
            }
          }
        ]
      }
    }
  }
}

// Built-in authentication ("Easy Auth"): AllowAnonymous permits unauthenticated RFC 9728 PRM
// discovery (/.well-known/oauth-protected-resource*) and server-emitted 401 + WWW-Authenticate
// challenges, while Easy Auth strips untrusted external X-MS-CLIENT-PRINCIPAL* headers and
// cryptographically validates Entra Bearer JWTs when present. http_server.py fails closed on
// missing/invalid principals and enforces per-tool OAuth scopes.
// Live ACA smoke-test gate: verify invalid Bearer tokens never populate X-MS-CLIENT-PRINCIPAL.
resource mcpAuth 'Microsoft.App/containerApps/authConfigs@2024-03-01' = {
  parent: mcpApp
  name: 'current'
  properties: {
    platform: {
      enabled: true
    }
    globalValidation: {
      unauthenticatedClientAction: 'AllowAnonymous'
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          openIdIssuer: openIdIssuer
          clientId: swarmMcpAppId
        }
        validation: {
          allowedAudiences: [
            'api://${swarmMcpAppId}'
            swarmMcpAppId
          ]
        }
      }
    }
    login: {
      tokenStore: {
        enabled: false
      }
    }
  }
}

// Optional RG budget alert named distinctly from budget-avdswarm-assistant-${suffix} so both
// templates can deploy into the same resource group without colliding. Note: Consumption budgets
// apply at resourceGroup scope, so when co-deployed with Buddy both track shared RG spend.
// Fail-closed metadata: omitting both budgetAlertEmail and budgetActionGroupIds skips budget provisioning.
resource mcpBudget 'Microsoft.Consumption/budgets@2023-11-01' = if (hasBudgetNotification) {
  name: 'budget-avdswarm-mcp-${suffix}'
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

output mcpUrl string = 'https://${mcpApp.properties.configuration.ingress.fqdn}'
output mcpAppName string = mcpApp.name
output mcpIdentityClientId string = mcpIdentity.properties.clientId
output mcpIdentityPrincipalId string = mcpIdentity.properties.principalId
