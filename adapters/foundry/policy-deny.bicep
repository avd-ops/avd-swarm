// avd-swarm adapters/foundry: Azure Policy deny keeping Foundry identities read-only and scope-bounded (spec section 3.4, FR5).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// Denies Microsoft.Authorization/roleAssignments/write when an assignee principalId belongs to a
// Foundry hosted-agent, Cost specialist, or project managed identity and the assignment does not match
// an exact (roleDefinitionId, scope-class) pair:
//   - AVD RG read roles (Reader, Desktop Virtualization Reader, Log Analytics Reader, plus
//     Cost Management Reader for costAgent only) -> allowedAvdScopeIds (must contain /resourcegroups/)
//   - Model/Content Safety roles (Cognitive Services User, Cognitive Services OpenAI User)
//     -> allowedModelScopeIds (must be Microsoft.CognitiveServices/accounts resource IDs)
//   - Project MI roles (AcrPull, Monitoring Metrics Publisher)
//     -> projectAllowedScopeIds (must contain /resourcegroups/; empty array fails closed and denies all)
targetScope = 'subscription'

@description('Principal IDs (object IDs) of general Foundry hosted-agent Entra agent identities (never include project MI or Cost agent unless Cost Management Reader is disallowed).')
@minLength(1)
param foundryPrincipalIds array

@description('Principal IDs (object IDs) of the Foundry Cost hosted-agent Entra agent identity (only agent identity permitted Cost Management Reader).')
param costAgentPrincipalIds array = []

@description('Principal IDs (object IDs) of the Foundry project managed identity (permitted AcrPull and Monitoring Metrics Publisher only; never any AVD role).')
param projectPrincipalIds array = []

@description('AVD resource group IDs where Reader, Desktop Virtualization Reader, Log Analytics Reader, and (for costAgent) Cost Management Reader are permitted.')
@minLength(1)
param allowedAvdScopeIds array

@description('Microsoft.CognitiveServices/accounts resource IDs where Cognitive Services User and Cognitive Services OpenAI User are permitted.')
@minLength(1)
param allowedModelScopeIds array

@description('Resource IDs (ACR, Application Insights) where project managed identity assignments are permitted. Empty array fails closed and denies project MI assignments.')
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
    description: 'Enforces adapters/foundry writes: none and spec section 3.4 per-identity least privilege by denying roleAssignments/write outside each Foundry identity class role/scope-class pair (allowedAvdScopeIds, allowedModelScopeIds, projectAllowedScopeIds).'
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
      allowedAvdScopeIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed AVD Resource Group Scope IDs'
        }
      }
      allowedModelScopeIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Cognitive Services Account Scope IDs'
        }
      }
      projectAllowedScopeIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Project Managed Identity Scope Resource IDs'
        }
      }
      agentAvdAllowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed AVD RG Role GUIDs for General Hosted Agents'
        }
      }
      costAgentAvdAllowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed AVD RG Role GUIDs for Cost Hosted Agent'
        }
      }
      modelAllowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Model Account Role GUIDs for Hosted Agents'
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
                    not: {
                      anyOf: [
                        {
                          allOf: [
                            {
                              value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                              in: '[parameters(\'agentAvdAllowedRoleDefinitionIds\')]'
                            }
                            {
                              count: {
                                value: '[parameters(\'allowedAvdScopeIds\')]'
                                name: 'agentAvdScope'
                                where: {
                                  allOf: [
                                    {
                                      value: '[empty(trim(current(\'agentAvdScope\')))]'
                                      equals: false
                                    }
                                    {
                                      value: '[contains(toLower(trim(current(\'agentAvdScope\'))), \'/resourcegroups/\')]'
                                      equals: true
                                    }
                                    {
                                      value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), if(endsWith(toLower(trim(current(\'agentAvdScope\'))), \'/\'), toLower(trim(current(\'agentAvdScope\'))), concat(toLower(trim(current(\'agentAvdScope\'))), \'/\')))]'
                                      equals: true
                                    }
                                  ]
                                }
                              }
                              greater: 0
                            }
                          ]
                        }
                        {
                          allOf: [
                            {
                              value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                              in: '[parameters(\'modelAllowedRoleDefinitionIds\')]'
                            }
                            {
                              count: {
                                value: '[parameters(\'allowedModelScopeIds\')]'
                                name: 'agentModelScope'
                                where: {
                                  allOf: [
                                    {
                                      value: '[empty(trim(current(\'agentModelScope\')))]'
                                      equals: false
                                    }
                                    {
                                      value: '[contains(toLower(trim(current(\'agentModelScope\'))), \'/resourcegroups/\')]'
                                      equals: true
                                    }
                                    {
                                      value: '[contains(toLower(trim(current(\'agentModelScope\'))), \'/providers/microsoft.cognitiveservices/accounts/\')]'
                                      equals: true
                                    }
                                    {
                                      value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), if(endsWith(toLower(trim(current(\'agentModelScope\'))), \'/\'), toLower(trim(current(\'agentModelScope\'))), concat(toLower(trim(current(\'agentModelScope\'))), \'/\')))]'
                                      equals: true
                                    }
                                  ]
                                }
                              }
                              greater: 0
                            }
                          ]
                        }
                      ]
                    }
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
                    not: {
                      anyOf: [
                        {
                          allOf: [
                            {
                              value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                              in: '[parameters(\'costAgentAvdAllowedRoleDefinitionIds\')]'
                            }
                            {
                              count: {
                                value: '[parameters(\'allowedAvdScopeIds\')]'
                                name: 'costAvdScope'
                                where: {
                                  allOf: [
                                    {
                                      value: '[empty(trim(current(\'costAvdScope\')))]'
                                      equals: false
                                    }
                                    {
                                      value: '[contains(toLower(trim(current(\'costAvdScope\'))), \'/resourcegroups/\')]'
                                      equals: true
                                    }
                                    {
                                      value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), if(endsWith(toLower(trim(current(\'costAvdScope\'))), \'/\'), toLower(trim(current(\'costAvdScope\'))), concat(toLower(trim(current(\'costAvdScope\'))), \'/\')))]'
                                      equals: true
                                    }
                                  ]
                                }
                              }
                              greater: 0
                            }
                          ]
                        }
                        {
                          allOf: [
                            {
                              value: '[toLower(last(split(field(\'Microsoft.Authorization/roleAssignments/roleDefinitionId\'), \'/\')))]'
                              in: '[parameters(\'modelAllowedRoleDefinitionIds\')]'
                            }
                            {
                              count: {
                                value: '[parameters(\'allowedModelScopeIds\')]'
                                name: 'costModelScope'
                                where: {
                                  allOf: [
                                    {
                                      value: '[empty(trim(current(\'costModelScope\')))]'
                                      equals: false
                                    }
                                    {
                                      value: '[contains(toLower(trim(current(\'costModelScope\'))), \'/resourcegroups/\')]'
                                      equals: true
                                    }
                                    {
                                      value: '[contains(toLower(trim(current(\'costModelScope\'))), \'/providers/microsoft.cognitiveservices/accounts/\')]'
                                      equals: true
                                    }
                                    {
                                      value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), if(endsWith(toLower(trim(current(\'costModelScope\'))), \'/\'), toLower(trim(current(\'costModelScope\'))), concat(toLower(trim(current(\'costModelScope\'))), \'/\')))]'
                                      equals: true
                                    }
                                  ]
                                }
                              }
                              greater: 0
                            }
                          ]
                        }
                      ]
                    }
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
                                value: '[empty(trim(current(\'projectAllowedScope\')))]'
                                equals: false
                              }
                              {
                                value: '[contains(toLower(trim(current(\'projectAllowedScope\'))), \'/resourcegroups/\')]'
                                equals: true
                              }
                              {
                                value: '[startsWith(concat(toLower(first(split(toLower(field(\'id\')), \'/providers/microsoft.authorization/roleassignments\'))), \'/\'), if(endsWith(toLower(trim(current(\'projectAllowedScope\'))), \'/\'), toLower(trim(current(\'projectAllowedScope\'))), concat(toLower(trim(current(\'projectAllowedScope\'))), \'/\')))]'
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
      allowedAvdScopeIds: {
        value: allowedAvdScopeIds
      }
      allowedModelScopeIds: {
        value: allowedModelScopeIds
      }
      projectAllowedScopeIds: {
        value: projectAllowedScopeIds
      }
      agentAvdAllowedRoleDefinitionIds: {
        value: [
          readerRoleGuid
          desktopVirtualizationReaderRoleGuid
          logAnalyticsReaderRoleGuid
        ]
      }
      costAgentAvdAllowedRoleDefinitionIds: {
        value: [
          readerRoleGuid
          desktopVirtualizationReaderRoleGuid
          logAnalyticsReaderRoleGuid
          costManagementReaderRoleGuid
        ]
      }
      modelAllowedRoleDefinitionIds: {
        value: [
          cognitiveServicesUserRoleGuid
          cognitiveServicesOpenAiUserRoleGuid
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
