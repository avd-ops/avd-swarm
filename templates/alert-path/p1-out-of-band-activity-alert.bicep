// Activity Log alert hook for P1 Emergency RDP Lockdown out-of-band hostPools/write detection (Wave 3).
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// PURPOSE:
// Because Azure RBAC cannot restrict `Microsoft.DesktopVirtualization/hostPools/write` to `customRdpProperty`
// alone, this template emits an Activity Log Alert for `Microsoft.DesktopVirtualization/hostPools/write`
// in the target host-pool resource group. Downstream action-group / alert-job triage correlates the caller
// (`p1PrincipalId` or `p1IdentityHint`) against approved `planId` execution windows and escalates any
// `hostPools/write` occurring outside a correlated `planId` window as an out-of-band tamper/drift event.

targetScope = 'resourceGroup'

@description('Resource ID of the Action Group notified on hostPools/write activity (for example templates/alert-path/main.bicep actionGroupId).')
param actionGroupId string

@description('Optional object/principal ID or UPN hint of the P1 approve-p1-rdp-lockdown identity used for Activity Log caller matching when provided.')
param p1CallerHint string = ''

@description('Alert rule suffix derived from the target resource group.')
param suffix string = take(uniqueString(resourceGroup().id), 6)

@description('Optional tags applied to the Activity Log Alert resource.')
param tags object = {}

var baseConditions = [
  {
    field: 'category'
    equals: 'Administrative'
  }
  {
    field: 'operationName'
    equals: 'Microsoft.DesktopVirtualization/hostPools/write'
  }
  {
    field: 'resourceGroup'
    equals: resourceGroup().name
  }
]

var callerCondition = empty(p1CallerHint)
  ? []
  : [
      {
        field: 'caller'
        equals: p1CallerHint
      }
    ]

resource p1OutOfBandHostPoolWriteAlert 'Microsoft.Insights/activityLogAlerts@2020-10-01' = {
  name: 'avd-swarm-p1-oob-hostpool-write-${suffix}'
  location: 'global'
  tags: union(tags, {
    'avd-swarm-playbook': 'P1'
    'avd-swarm-control': 'out-of-band-hostpool-write'
  })
  properties: {
    description: 'Detects Microsoft.DesktopVirtualization/hostPools/write events in this resource group for correlation against approved P1 planId windows; escalates any write by the P1 identity outside a correlated planId window.'
    enabled: true
    scopes: [
      resourceGroup().id
    ]
    condition: {
      allOf: concat(baseConditions, callerCondition)
    }
    actions: {
      actionGroups: [
        {
          actionGroupId: actionGroupId
          webhookProperties: {
            playbook: 'P1'
            correlationRule: 'alert-outside-correlated-planId-window'
          }
        }
      ]
    }
  }
}

output alertId string = p1OutOfBandHostPoolWriteAlert.id
output alertName string = p1OutOfBandHostPoolWriteAlert.name
