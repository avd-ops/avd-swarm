// Least-privilege Resource Group RBAC template for Azure Arc Run Command (ADR 0069 Wave 2C).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// SECURITY NOTICE:
// - `Microsoft.HybridCompute/machines/runCommands/write` is SYSTEM/root-equivalent code execution on target
//   Azure Arc-enabled machines.
// - Azure RBAC CANNOT enforce the catalog YAML script allowlist, SHA-256 script pinning, parameterless
//   execution, or `forbidRunAsPassword`; those are enforced strictly at the avd-swarm governance gate layer.
// - This template MUST be scoped strictly to a dedicated Arc Resource Group (`targetScope = 'resourceGroup'`,
//   `assignableScopes: [resourceGroup().id]`), never to a subscription or Management Group.
// - A separate read-only identity (`arcReadPrincipalId`) is used for `Microsoft.HybridCompute/machines/read`
//   (preconditions and polling).
// - `Azure Connected Machine Resource Administrator`, `Microsoft.HybridCompute/machines/extensions/*`, and
//   `runAsPassword` in automated runs are strictly forbidden.
// - Local machine defense-in-depth (`azcmagent config set extensions.blocklist
//   "microsoft.cplat.core/runcommandhandlerwindows"`) overrides Azure RBAC locally; the gate fails closed.

targetScope = 'resourceGroup'

@description('Principal ID of the dedicated Arc RunCommand write User-Assigned Managed Identity (approve-arc-*).')
param arcWritePrincipalId string

@description('Optional principal ID of the separate read-only identity for Microsoft.HybridCompute/machines/read preconditions and polling.')
param arcReadPrincipalId string = ''

@description('Deterministic short suffix derived from the target resource group ID to avoid tenant-wide custom roleName collisions.')
param roleSuffix string = take(uniqueString(resourceGroup().id), 6)

resource arcRunCommandWriterRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'avd-swarm-arc-runcommand-writer')
  properties: {
    roleName: 'avd-swarm Arc RunCommand Writer (${roleSuffix})'
    description: 'Custom least-privilege role granting Microsoft.HybridCompute/machines/runCommands/{read,write,delete} at a single dedicated Arc resource group scope. WARNING: runCommands/write is SYSTEM/root-equivalent code execution; Azure RBAC cannot enforce the YAML script allowlist, SHA-256 pinning, or no-runAsPassword (gate-layer controls). Azure Connected Machine Resource Administrator and Microsoft.HybridCompute/machines/extensions/* are forbidden.'
    type: 'CustomRole'
    assignableScopes: [
      resourceGroup().id
    ]
    permissions: [
      {
        actions: [
          'Microsoft.HybridCompute/machines/runCommands/read'
          'Microsoft.HybridCompute/machines/runCommands/write'
          'Microsoft.HybridCompute/machines/runCommands/delete'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
  }
}

resource arcRunCommandWriterAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, arcWritePrincipalId, arcRunCommandWriterRole.id)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: arcRunCommandWriterRole.id
    principalId: arcWritePrincipalId
    principalType: 'ServicePrincipal'
  }
}

resource arcMachineReaderRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'avd-swarm-arc-machine-reader')
  properties: {
    roleName: 'avd-swarm Arc Machine Reader (${roleSuffix})'
    description: 'Separate read-only role granting only Microsoft.HybridCompute/machines/read at a single dedicated Arc resource group scope for preconditions and status polling.'
    type: 'CustomRole'
    assignableScopes: [
      resourceGroup().id
    ]
    permissions: [
      {
        actions: [
          'Microsoft.HybridCompute/machines/read'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
  }
}

resource arcMachineReaderAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(arcReadPrincipalId)) {
  name: guid(resourceGroup().id, arcReadPrincipalId, arcMachineReaderRole.id)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: arcMachineReaderRole.id
    principalId: arcReadPrincipalId
    principalType: 'ServicePrincipal'
  }
}

output arcRunCommandWriterRoleDefinitionId string = arcRunCommandWriterRole.id
output arcMachineReaderRoleDefinitionId string = arcMachineReaderRole.id
