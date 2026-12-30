// Least-privilege Resource Group RBAC template for AVD Threat Defense L2 C9 Playbooks (Wave 3: P1 and P2).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// SECURITY NOTICE & HONEST LIMITS:
// - P1 (`host.rdp-lockdown`, AVD-T06 / AVD-T08): Grants `Microsoft.DesktopVirtualization/hostPools/read` and
//   `Microsoft.DesktopVirtualization/hostPools/write` at a single host-pool resource group scope. Azure RBAC
//   CANNOT scope `hostPools/write` to `customRdpProperty` alone; allowlisted property enforcement, ARM ETag
//   `If-Match` concurrency checks, and post-write read-back diff auto-revert are enforced in application code
//   (`gate/avd_gate/apply.py` + `catalog/actions/scripts/Set-AvdRdpLockdown.ps1`), paired with
//   `templates/alert-path/p1-out-of-band-activity-alert.bicep` for out-of-band write detection.
// - P2 (`host.rotate-and-drain`, AVD-T04 / AVD-T05 / AVD-T09): Grants ONLY `hostPools/{read,write}` and
//   `hostPools/sessionHosts/{read,write}` at resource group scope. Zero VM delete, RBAC, Key Vault, or Storage rights.
// - P3 (`intune.hardening-revert`): PROPOSED ONLY — frozen pending Graph/Intune authorization feasibility proof.
//   App-only `DeviceManagementConfiguration.ReadWrite.All` is tenant-wide and is NOT scoped by Intune RBAC
//   Scope Tags, so no P3 role assignment is deployed here.

targetScope = 'resourceGroup'

@description('Optional principal ID of the dedicated P1 RDP Lockdown User-Assigned Managed Identity (approve-p1-rdp-lockdown).')
param p1PrincipalId string = ''

@description('Optional principal ID of the dedicated P2 RegToken Rotate and Drain User-Assigned Managed Identity (approve-p2-host-rotate-drain).')
param p2PrincipalId string = ''

@description('Deterministic short suffix derived from the target resource group ID to avoid custom roleName collisions.')
param roleSuffix string = take(uniqueString(resourceGroup().id), 6)

resource p1RdpLockdownRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'avd-swarm-p1-rdp-lockdown-writer')
  properties: {
    roleName: 'avd-swarm P1 RDP Lockdown Writer (${roleSuffix})'
    description: 'Least-privilege custom role for P1 Emergency RDP Lockdown granting Microsoft.DesktopVirtualization/hostPools/{read,write} at resource group scope. HONEST LIMIT: Azure RBAC cannot scope hostPools/write to customRdpProperty alone; property restriction is enforced in application code with post-write diff auto-revert and out-of-band Activity Log alerting. Zero delete, RBAC, Key Vault, or Storage rights.'
    type: 'CustomRole'
    assignableScopes: [
      resourceGroup().id
    ]
    permissions: [
      {
        actions: [
          'Microsoft.DesktopVirtualization/hostPools/read'
          'Microsoft.DesktopVirtualization/hostPools/write'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
  }
}

resource p1RdpLockdownAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(p1PrincipalId)) {
  name: guid(resourceGroup().id, p1PrincipalId, p1RdpLockdownRole.id)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: p1RdpLockdownRole.id
    principalId: p1PrincipalId
    principalType: 'ServicePrincipal'
  }
}

resource p2RotateDrainRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'avd-swarm-p2-rotate-drain-writer')
  properties: {
    roleName: 'avd-swarm P2 RegToken Rotate and Drain Writer (${roleSuffix})'
    description: 'Least-privilege custom role for P2 Reg-Token Rotate and Cohort Drain granting only Microsoft.DesktopVirtualization/hostPools/{read,write} and hostPools/sessionHosts/{read,write} at resource group scope. Zero VM delete, RBAC, Key Vault, or Storage rights.'
    type: 'CustomRole'
    assignableScopes: [
      resourceGroup().id
    ]
    permissions: [
      {
        actions: [
          'Microsoft.DesktopVirtualization/hostPools/read'
          'Microsoft.DesktopVirtualization/hostPools/write'
          'Microsoft.DesktopVirtualization/hostPools/sessionHosts/read'
          'Microsoft.DesktopVirtualization/hostPools/sessionHosts/write'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
  }
}

resource p2RotateDrainAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(p2PrincipalId)) {
  name: guid(resourceGroup().id, p2PrincipalId, p2RotateDrainRole.id)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: p2RotateDrainRole.id
    principalId: p2PrincipalId
    principalType: 'ServicePrincipal'
  }
}

output p1RdpLockdownRoleDefinitionId string = p1RdpLockdownRole.id
output p2RotateDrainRoleDefinitionId string = p2RotateDrainRole.id
