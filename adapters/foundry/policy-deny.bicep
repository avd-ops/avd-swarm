// avd-swarm adapters/foundry: Azure Policy deny keeping Foundry identities read-only and scope-bounded (spec section 3.4, FR5).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// Denies Microsoft.Authorization/roleAssignments/write when an assignee principalId belongs to a
// Foundry hosted-agent, Cost specialist, or project managed identity and either:
//   1. roleDefinitionId is outside that identity class's section 3.4 allowlist, or
//   2. the assignment scope extracted from field('id') falls outside allowedScopeIds / projectAllowedScopeIds.
targetScope = 'subscription'

@description('Principal IDs (object IDs) of general Foundry hosted-agent Entra agent identities (never include project MI or Cost agent unless Cost Management Reader is disallowed).')
@minLength(1)
param foundryPrincipalIds array

@description('Principal IDs (object IDs) of the Foundry Cost hosted-agent Entra agent identity (only agent identity permitted Cost Management Reader).')
param costAgentPrincipalIds array = []

@description('Principal IDs (object IDs) of the Foundry project managed identity (permitted AcrPull and Monitoring Metrics Publisher only; never any AVD role).')
param projectPrincipalIds array = []

@description('Resource IDs of the AVD / Foundry / swarm resource groups or resources where agent read-only role assignments are permitted.')
@minLength(1)
param allowedScopeIds array

@description('Optional resource IDs (ACR, Application Insights) where project managed identity assignments are permitted. Defaults to allowedScopeIds when empty.')
param projectAllowedScopeIds array = []

@description('Optional policy assignment name.')
param assignmentName string = 'avdswarm-foundry-readonly-deny'

// Built-in role definition GUIDs (registered in scripts/public-ids.txt; matched lowercase by suffix GUID).
var readerRoleGuid = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var desktopVirtualizationReaderRoleGuid = '49a72310-ab8d-41df-bbb0-79b649203868'
var logAnalyticsReaderRoleGuid = '73c42c96-874c-492b-b04d-ab87d138a893'
var cognitiveServicesUserRoleGuid = 'a97b65f3-24c7-4388-baec-2e87135dc908'
var cognitiveServicesOpenAiUserRoleGuid = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
var costManagementReaderRoleGuid = '72fafb9e-0641-4937-9268-a91bfd8191a3'
var acrPullRoleGuid = '7f951dda-4ed3-4680-a7ca-43fe172d538d'
var monitoringMetricsPublisherRoleGuid = '3913510d-42f4-4e42-8a64-420c390055eb'

resource denyFoundryEscalation 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'avdswarm-foundry-readonly-role-deny'
  properties: {
    displayName: 'Deny out-of-allowlist or out-of-scope role assignments for avd-swarm Foundry identities'
    description: 'Enforces adapters/foundry writes: none and spec section 3.4 per-identity least privilege by denying roleAssignments/write outside each Foundry identity class role allowlist or outside allowedScopeIds/projectAllowedScopeIds.'
    policyType: 'Custom'
    mode: 'All'
    parameters: {
      foundryPrincipalIds: {
        type: 'Array'
        metadata: {
          displayName: 'Foundry General Hosted-Agent Principal IDs'
        }
      }
      costAgentPrincipalIds: {
        type: 'Array'
        metadata: {
          displayName: 'Foundry Cost Hosted-Agent Principal IDs'
        }
      }
      projectPrincipalIds: {
        type: 'Array'
        metadata: {
          displayName: 'Foundry Project Managed Identity Principal IDs'
        }
      }
      allowedScopeIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Agent Scope Resource IDs'
        }
      }
      projectAllowedScopeIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Project Managed Identity Scope Resource IDs'
        }
      }
      agentAllowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Role GUIDs for General Hosted Agents'
        }
      }
      costAgentAllowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Role GUIDs for Cost Hosted Agent'
        }
      }
      projectAllowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Role GUIDs for Foundry Project Managed Identity'
        }
      }
    }
    policyRule: {
      if: {
        allOf: [
          {
            field: 'type'
            equals: 'Microsoft.Authorization/roleAssignments'
          }
          {
            anyOf: [
              {
                allOf: [
                  {
                    field: 'Microsoft.Authorization/roleAssignments/principalId'
                    in: '[parameters(\'foundryPrincipalIds\')]'
                  }
                  {
                    anyOf: [
                      {
                        value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                        notIn: '[parameters(\'agentAllowedRoleDefinitionIds\')]'
                      }
                      {
                        count: {
                          value: '[parameters(\'allowedScopeIds\')]'
                          name: 'allowedScope'
                          where: {
                            allOf: [
                              {
                                value: '[empty(current(\'allowedScope\'))]'
                                equals: false
                              }
                              {
                                value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), concat(toLower(current(\'allowedScope\')), \'/\'))]'
                                equals: true
                              }
                            ]
                          }
                        }
                        equals: 0
                      }
                    ]
                  }
                ]
              }
              {
                allOf: [
                  {
                    field: 'Microsoft.Authorization/roleAssignments/principalId'
                    in: '[parameters(\'costAgentPrincipalIds\')]'
                  }
                  {
                    anyOf: [
                      {
                        value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                        notIn: '[parameters(\'costAgentAllowedRoleDefinitionIds\')]'
                      }
                      {
                        count: {
                          value: '[parameters(\'allowedScopeIds\')]'
                          name: 'costAllowedScope'
                          where: {
                            allOf: [
                              {
                                value: '[empty(current(\'costAllowedScope\'))]'
                                equals: false
                              }
                              {
                                value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), concat(toLower(current(\'costAllowedScope\')), \'/\'))]'
                                equals: true
                              }
                            ]
                          }
                        }
                        equals: 0
                      }
                    ]
                  }
                ]
              }
              {
                allOf: [
                  {
                    field: 'Microsoft.Authorization/roleAssignments/principalId'
                    in: '[parameters(\'projectPrincipalIds\')]'
                  }
                  {
                    anyOf: [
                      {
                        value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                        notIn: '[parameters(\'projectAllowedRoleDefinitionIds\')]'
                      }
                      {
                        count: {
                          value: '[parameters(\'projectAllowedScopeIds\')]'
                          name: 'projectAllowedScope'
                          where: {
                            allOf: [
                              {
                                value: '[empty(current(\'projectAllowedScope\'))]'
                                equals: false
                              }
                              {
                                value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), concat(toLower(current(\'projectAllowedScope\')), \'/\'))]'
                                equals: true
                              }
                            ]
                          }
                        }
                        equals: 0
                      }
                    ]
                  }
                ]
              }
            ]
          }
        ]
      }
      then: {
        effect: 'deny'
      }
    }
  }
}

resource assignment 'Microsoft.Authorization/policyAssignments@2023-04-01' = {
  name: assignmentName
  properties: {
    displayName: 'avd-swarm Foundry identities read-only and scope-bounded guardrail'
    policyDefinitionId: denyFoundryEscalation.id
    enforcementMode: 'Default'
    notScopes: []
    parameters: {
      foundryPrincipalIds: {
        value: foundryPrincipalIds
      }
      costAgentPrincipalIds: {
        value: costAgentPrincipalIds
      }
      projectPrincipalIds: {
        value: projectPrincipalIds
      }
      allowedScopeIds: {
        value: allowedScopeIds
      }
      projectAllowedScopeIds: {
        value: empty(projectAllowedScopeIds) ? allowedScopeIds : projectAllowedScopeIds
      }
      agentAllowedRoleDefinitionIds: {
        value: [
          readerRoleGuid
          desktopVirtualizationReaderRoleGuid
          logAnalyticsReaderRoleGuid
          cognitiveServicesUserRoleGuid
          cognitiveServicesOpenAiUserRoleGuid
        ]
      }
      costAgentAllowedRoleDefinitionIds: {
        value: [
          readerRoleGuid
          desktopVirtualizationReaderRoleGuid
          logAnalyticsReaderRoleGuid
          cognitiveServicesUserRoleGuid
          cognitiveServicesOpenAiUserRoleGuid
          costManagementReaderRoleGuid
        ]
      }
      projectAllowedRoleDefinitionIds: {
        value: [
          acrPullRoleGuid
          monitoringMetricsPublisherRoleGuid
        ]
      }
    }
  }
}

output policyDefinitionId string = denyFoundryEscalation.id
output policyAssignmentId string = assignment.id
