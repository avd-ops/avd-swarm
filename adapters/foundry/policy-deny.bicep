// avd-swarm adapters/foundry: Azure Policy deny keeping Foundry identities read-only (adapters/foundry/adapter.yml; red team P-5).
// Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
//
// Denies Microsoft.Authorization/roleAssignments/write when the assignee principalId belongs to a
// Foundry project or hosted-agent identity and the roleDefinitionId is anything other than Reader,
// Desktop Virtualization Reader, or Log Analytics Reader.
targetScope = 'subscription'

@description('Principal IDs (object IDs) of the Foundry project managed identity and any hosted-agent identities.')
@minLength(1)
param foundryPrincipalIds array

@description('Resource IDs of the AVD resource groups where read-only role assignments are permitted.')
@minLength(1)
param allowedScopeIds array

@description('Optional policy assignment name.')
param assignmentName string = 'avdswarm-foundry-readonly-deny'

var readerRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'acdd72a7-3385-48ef-bd42-f606fba81ae7')
var desktopVirtualizationReaderRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '49a72310-ab8d-41df-bbb0-79b649203868')
var logAnalyticsReaderRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '73c42c96-874c-492b-b04d-ab87d138a893')

resource denyFoundryEscalation 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'avdswarm-foundry-readonly-role-deny'
  properties: {
    displayName: 'Deny non-reader role assignments for avd-swarm Foundry identities'
    description: 'Enforces adapters/foundry writes: none by denying roleAssignments/write for Foundry identities outside Reader, Desktop Virtualization Reader, and Log Analytics Reader.'
    policyType: 'Custom'
    mode: 'All'
    parameters: {
      foundryPrincipalIds: {
        type: 'Array'
        metadata: {
          displayName: 'Foundry Principal IDs'
        }
      }
      allowedRoleDefinitionIds: {
        type: 'Array'
        metadata: {
          displayName: 'Allowed Read-Only Role Definition IDs'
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
            field: 'Microsoft.Authorization/roleAssignments/principalId'
            in: '[parameters(\'foundryPrincipalIds\')]'
          }
          {
            field: 'Microsoft.Authorization/roleAssignments/roleDefinitionId'
            notIn: '[parameters(\'allowedRoleDefinitionIds\')]'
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
    displayName: 'avd-swarm Foundry identities read-only guardrail'
    policyDefinitionId: denyFoundryEscalation.id
    enforcementMode: 'Default'
    notScopes: []
    parameters: {
      foundryPrincipalIds: {
        value: foundryPrincipalIds
      }
      allowedRoleDefinitionIds: {
        value: [
          readerRoleId
          desktopVirtualizationReaderRoleId
          logAnalyticsReaderRoleId
        ]
      }
    }
    metadata: {
      allowedScopeIds: allowedScopeIds
    }
  }
}

output policyDefinitionId string = denyFoundryEscalation.id
output policyAssignmentId string = assignment.id
