// Hosted Streamable HTTP avd-swarm-mcp Mode B Container App (docs/mcp-server-spec.md sections 7 & 9).
// Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.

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

@description('Public hostname of avd-swarm-mcp (used to compute exact M365 widget origin).')
param mcpHostname string = 'mcp.contoso.example'

@description('Comma-separated Entra client app IDs treated as interactive-harness (isPerson: false).')
param harnessAppIds string = ''

@description('Comma-separated exact allowed CORS origins in addition to the computed M365 widget origin.')
param allowedOrigins string = ''

@description('Exact allowed CORS origins for ACA ingress.corsPolicy (e.g. computed 16-hex M365 widget origin https://<sha256(mcpHostname)[:16]>.widget-renderer.usercontent.microsoft plus explicit allowedOrigins). Empty array leaves ingress corsPolicy unset; never pass wildcard *.')
param corsAllowedOrigins array = []

@description('Kill-switch position (run, halt-actions, halt-agents, halt-all).')
@allowed(['run', 'halt-actions', 'halt-agents', 'halt-all'])
param switchPosition string = 'run'

@description('Short unique suffix.')
param suffix string = take(uniqueString(resourceGroup().id), 6)

var openIdIssuer = '${environment().authentication.loginEndpoint}${tenantId}/v2.0'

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
      ingress: {
        external: true
        targetPort: 8080
        allowInsecure: false
        transport: 'auto'
        corsPolicy: empty(corsAllowedOrigins) ? null : {
          allowedOrigins: corsAllowedOrigins
          allowedMethods: [
            'GET'
            'POST'
            'OPTIONS'
          ]
          allowedHeaders: [
            'Authorization'
            'Content-Type'
            'Mcp-Session-Id'
          ]
          exposeHeaders: [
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
          env: [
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
            { name: 'APPINSIGHTS_DISABLED', value: 'true' }
          ]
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

resource mcpAuth 'Microsoft.App/containerApps/authConfigs@2024-03-01' = {
  parent: mcpApp
  name: 'current'
  properties: {
    platform: {
      enabled: true
    }
    globalValidation: {
      unauthenticatedClientAction: 'Return401'
      excludedPaths: [
        '/healthz'
        '/.well-known/oauth-authorization-server'
      ]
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

output mcpUrl string = 'https://${mcpApp.properties.configuration.ingress.fqdn}'
output mcpAppName string = mcpApp.name
output mcpIdentityClientId string = mcpIdentity.properties.clientId
output mcpIdentityPrincipalId string = mcpIdentity.properties.principalId
