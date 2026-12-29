// avd-buddy scale-to-zero Container App with built-in Entra auth and GHCR image (docs/decisions/0010-avd-buddy-container-app-hosting.md, docs/buddy-app.md).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// Deploys into the adopter's swarm resource group and Container Apps Consumption environment:
// - Scales to zero (minReplicas: 0) inside the monthly Container Apps free grant ($0/month idle).
// - Uses Container Apps built-in authentication ("Easy Auth") in AllowAnonymous mode with a custom
//   single-tenant Entra ID app registration, trusting a user-assigned managed identity via
//   OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID so no client secret exists and no token enters browser
//   storage (HTTP-only session cookie only); app-side parse_client_principal() fails closed on
//   missing/invalid X-MS-CLIENT-PRINCIPAL claims (aud, iss, tid, exp, nbf).
// - Calls agent_api over internal Container Apps environment ingress using its managed identity.

targetScope = 'resourceGroup'

@description('Azure region for the avd-buddy Container App and its user-assigned managed identity.')
param location string = resourceGroup().location

@description('Resource ID of the existing Container Apps Consumption managed environment (cae-<prefix>-<env>-swarm).')
param managedEnvironmentId string

@description('Internal HTTPS URL of agent_api inside the Container Apps environment.')
param agentApiInternalUrl string

@description('Digest-pinned public container image on GHCR (for example ghcr.io/avd-ops/avd-buddy@sha256:...). Required so no mutable runtime tarball or package install runs.')
@minLength(1)
param buddyImage string

@description('Entra ID tenant ID (<tenant-id>) passed from the adopter\'s repository variable; never committed.')
param tenantId string = tenant().tenantId

@description('Client ID of the custom single-tenant Entra ID sign-in app registration (assignmentRequired = true).')
param entraSignInClientId string

@description('Client ID of the MCP / agent_api Entra app registration (audience api://<mcpAppId> for managed identity tokens).')
param mcpAppId string = ''

@description('Client ID of the Entra Agent ID identity passed to agent_api /ask.')
param agentIdentityAppId string = ''

@description('Default model deployment name passed to agent_api /ask.')
param agentModel string = 'claude-sonnet-5-5'

@description('Daily metered token spend cap in USD aligned with governance/gateway.yml dailyUsd.')
param tokenSpendCapUsd string = '5.00'

@description('Whether to start in deterministic simulation mode when agent_api is not yet connected.')
@allowed(['true', 'false'])
param simMode string = 'false'

@description('Internal HMAC signing key shared with agent_api via direct ACA secretRef (never hardcoded, never Key Vault). Wired only when agentApiInternalUrl and internalSigningKey are both non-empty.')
@secure()
param internalSigningKey string = ''

@description('Monthly Azure resource group budget alert in USD (F9: default $1).')
param monthlyBudgetUsd int = 1

@description('Optional email for the $1 resource group budget alert; leave empty when using action groups only.')
param budgetAlertEmail string = ''

@description('Optional owner-provisioned out-of-band Action Group resource IDs invoked on actual100 for automated halt.')
param budgetActionGroupIds array = []

@description('Start date (YYYY-MM-01) for the monthly budget resource when budget notifications are configured.')
param budgetStartDate string = utcNow('yyyy-MM-01')

@description('Whether to allow outbound Microsoft Learn queries (0 keeps strict egress choke point).')
@allowed(['0', '1'])
param enableLearnSearch string = '0'

@description('Enable concurrent 3-specialist fan-out proxy to agent_api POST /fanout (default off: 0).')
@allowed(['0', '1'])
param workbenchFanout string = '0'

@description('Short unique suffix for resource names.')
param suffix string = take(uniqueString(resourceGroup().id), 6)

var openIdIssuer = '${environment().authentication.loginEndpoint}${tenantId}/v2.0'
var wireSigningKey = !empty(agentApiInternalUrl) && !empty(internalSigningKey)
var hasBudgetNotification = !empty(budgetAlertEmail) || !empty(budgetActionGroupIds)

// User-assigned managed identity for avd-buddy (docs/identities.md):
// 1. Federated credential on the Entra sign-in app (OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID) so Easy Auth has no secret.
// 2. Caller identity accepted by agent_api over internal ingress (red team V1-16).
// Holds no Azure RBAC role and no Microsoft Graph permission.
resource buddyIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-avdswarm-buddy-${suffix}'
  location: location
}

resource buddyApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-avdswarm-buddy-${suffix}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${buddyIdentity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: managedEnvironmentId
    configuration: {
      activeRevisionsMode: 'Single'
      secrets: wireSigningKey ? [
        {
          name: 'internal-signing-key'
          value: internalSigningKey
        }
      ] : []
      ingress: {
        external: true
        targetPort: 8080
        allowInsecure: false
        transport: 'auto'
      }
    }
    template: {
      containers: [
        {
          name: 'avd-buddy'
          image: buddyImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: concat([
            { name: 'PORT', value: '8080' }
            { name: 'BUDDY_REQUIRE_EASY_AUTH', value: 'true' }
            { name: 'BUDDY_ENFORCE_CSRF', value: 'true' }
            { name: 'AVD_LEARN_SEARCH', value: enableLearnSearch }
            { name: 'AVD_WORKBENCH_FANOUT', value: workbenchFanout }
            { name: 'BUDDY_SIM_MODE', value: simMode }
            { name: 'AGENT_API_URL', value: agentApiInternalUrl }
            { name: 'BUDDY_UAMI_CLIENT_ID', value: buddyIdentity.properties.clientId }
            { name: 'BUDDY_EXPECTED_AUD', value: 'api://${entraSignInClientId}' }
            { name: 'BUDDY_EXPECTED_ISS', value: openIdIssuer }
            { name: 'BUDDY_EXPECTED_TID', value: tenantId }
            { name: 'MCP_APP_ID', value: mcpAppId }
            { name: 'AGENT_IDENTITY_APP_ID', value: agentIdentityAppId }
            { name: 'AGENT_MODEL', value: agentModel }
            { name: 'TOKEN_SPEND_CAP_USD', value: tokenSpendCapUsd }
            // F8: Application Insights disabled; APPINSIGHTS_DISABLED='true' alone does not stop ACA
            // platform Log Analytics billing unless the Consumption managed environment omits
            // appLogsConfiguration (null in Bicep; --logs-destination none in Azure CLI).
            { name: 'APPINSIGHTS_DISABLED', value: 'true' }
          ], wireSigningKey ? [
            { name: 'AVD_INTERNAL_SIGNING_KEY', secretRef: 'internal-signing-key' }
          ] : [])
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 8080
              }
              initialDelaySeconds: 5
              periodSeconds: 30
              timeoutSeconds: 3
              failureThreshold: 3
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/healthz'
                port: 8080
              }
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

// Built-in authentication ("Easy Auth"): AllowAnonymous lets Buddy serve the sign-in shell and
// health probes cleanly without '/' prefix bypasses; Easy Auth still strips untrusted external
// X-MS-CLIENT-PRINCIPAL* headers and validates Entra cookies/tokens when present, while
// buddy/server.py parse_client_principal() fails closed on missing/invalid aud/iss/tid/exp/nbf.
// Live ACA smoke-test gate: verify invalid Bearer tokens/cookies never populate X-MS-CLIENT-PRINCIPAL.
// Federated managed identity credential (no client secret); token store off so no token reaches the browser.
resource buddyAuth 'Microsoft.App/containerApps/authConfigs@2024-03-01' = {
  parent: buddyApp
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
          clientId: entraSignInClientId
        }
        validation: {
          allowedAudiences: [
            'api://${entraSignInClientId}'
            entraSignInClientId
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

// F9: $1 resource group budget alert when budgetAlertEmail or budgetActionGroupIds is provided.
// Fail-closed metadata: omitting both skips budget provisioning; operators must provision out-of-band auto-halt action groups before unattended use.
resource assistantBudget 'Microsoft.Consumption/budgets@2023-11-01' = if (hasBudgetNotification) {
  name: 'budget-avdswarm-assistant-${suffix}'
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

output buddyUrl string = 'https://${buddyApp.properties.configuration.ingress.fqdn}'
output buddyAppName string = buddyApp.name
output buddyIdentityClientId string = buddyIdentity.properties.clientId
output buddyIdentityPrincipalId string = buddyIdentity.properties.principalId
