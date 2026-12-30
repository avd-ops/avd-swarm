// AMBA-aligned Azure Virtual Desktop alert rules wired to the avd-swarm alert path Action Group.
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// Upstream pins:
// - Azure/azure-monitor-baseline-alerts@3c1180e84e0456ae5174a1147e4422c5502964e6
// - microsoft/Application-Insights-Workbooks@1f382f0a5138ab55be8b7cfb3d81c92ed10959df
// - microsoft/AzureMonitorCommunity@cd43026ede6e873754e747b5fead43d7e0370ed6
//
// Standing cost discipline (docs/standing-cost-ledger.json):
// - Activity Log & Service Health alerts ($0.00/mo) deploy enabled by default with location: 'global'.
// - Metric alerts (VM Percentage CPU & VmAvailabilityMetric, location: 'global', PT15M) are opt-in and
//   guarded on non-empty sessionHostVmResourceIds (first 10 metric time-series free per subscription).
// - Log Search scheduled query alerts default to disabled; when enabled they use PT15M ($0.50/mo per rule)
//   and disallow 5m ($1.50/mo) and 10m ($1.00/mo) frequencies to stay within the <= $1.00/mo ceiling.
// - Zero Azure RBAC roleAssignments or roleDefinitions and zero .tf/.hcl artifacts.

targetScope = 'resourceGroup'

@description('Azure region for scheduled query alert rules. Activity Log and Metric alerts deploy with location global.')
param location string = resourceGroup().location

@description('Resource ID of the Action Group notified when enabled alerts fire (templates/alert-path/main.bicep actionGroupId).')
@minLength(1)
param actionGroupId string

@description('Enable $0.00/mo Activity Log and Azure Service Health alerts.')
param enableActivityHealthAlerts bool = true

@description('Enable AMBA-aligned 15-minute VM Metric alerts when sessionHostVmResourceIds is non-empty.')
param enableMetricAlerts bool = false

@description('Enable AMBA-aligned 15-minute Log Search scheduled query alerts when workspaceResourceId is non-empty ($0.50/mo per rule).')
param enableLogSearchAlerts bool = false

@description('Log Search evaluation frequency (restricted to PT15M or PT30M so System Log Search rules remain <= $0.50/mo).')
@allowed([
  'PT15M'
  'PT30M'
])
param logSearchEvaluationFrequency string = 'PT15M'

@description('Optional array of AVD Host Pool resource IDs for Resource Health Activity Log alerts.')
param hostPoolResourceIds array = []

@description('Optional array of up to 5 AVD session host VM resource IDs for AMBA Metric alerts (Microsoft.Compute/virtualMachines; 2 rules x 5 VMs stays within the 10 free time-series per subscription).')
@maxLength(5)
param sessionHostVmResourceIds array = []

@description('Optional Log Analytics workspace resource ID for AMBA Scheduled Query rules.')
param workspaceResourceId string = ''

@description('Short unique suffix for alert rule names.')
param suffix string = take(uniqueString(resourceGroup().id), 6)

@description('Optional tags applied to deployed alert rules.')
param tags object = {}

var logLookback = logSearchEvaluationFrequency == 'PT30M' ? '30m' : '15m'
var baseTags = union(tags, {
  'avd-swarm-part': 'amba-avd-alerts'
  'upstream-amba-sha': '3c1180e84e0456ae5174a1147e4422c5502964e6'
})

// 1. Azure Service Health alert for Virtual Desktop / Compute advisories ($0.00/mo).
resource serviceHealthAlert 'Microsoft.Insights/activityLogAlerts@2020-10-01' = if (enableActivityHealthAlerts) {
  name: 'avd-amba-service-health-${suffix}'
  location: 'global'
  tags: baseTags
  properties: {
    description: 'AMBA-aligned Azure Service Health alert for subscription-level service incidents and advisories ($0.00/mo).'
    enabled: true
    scopes: [
      subscription().id
    ]
    condition: {
      allOf: [
        {
          field: 'category'
          equals: 'ServiceHealth'
        }
      ]
    }
    actions: {
      actionGroups: [
        {
          actionGroupId: actionGroupId
        }
      ]
    }
  }
}

// 2. Host Pool administrative Activity Log alert scoped to the target resource group ($0.00/mo).
resource hostPoolAdminActivityAlert 'Microsoft.Insights/activityLogAlerts@2020-10-01' = if (enableActivityHealthAlerts) {
  name: 'avd-amba-hostpool-admin-${suffix}'
  location: 'global'
  tags: baseTags
  properties: {
    description: 'AMBA-aligned Activity Log alert for Microsoft.DesktopVirtualization Administrative operations in this resource group ($0.00/mo).'
    enabled: true
    scopes: [
      resourceGroup().id
    ]
    condition: {
      allOf: [
        {
          field: 'category'
          equals: 'Administrative'
        }
        {
          field: 'resourceProvider'
          equals: 'Microsoft.DesktopVirtualization'
        }
        {
          field: 'status'
          equals: 'Failed'
        }
      ]
    }
    actions: {
      actionGroups: [
        {
          actionGroupId: actionGroupId
        }
      ]
    }
  }
}

// 3. Optional Resource Health alert on explicit AVD Host Pool resource IDs ($0.00/mo).
resource hostPoolResourceHealthAlert 'Microsoft.Insights/activityLogAlerts@2020-10-01' = if (enableActivityHealthAlerts && !empty(hostPoolResourceIds)) {
  name: 'avd-amba-hostpool-health-${suffix}'
  location: 'global'
  tags: baseTags
  properties: {
    description: 'AMBA-aligned Resource Health alert for explicit AVD Host Pool resource IDs ($0.00/mo).'
    enabled: true
    scopes: hostPoolResourceIds
    condition: {
      allOf: [
        {
          field: 'category'
          equals: 'ResourceHealth'
        }
        {
          field: 'properties.currentHealthStatus'
          equals: 'Unavailable'
        }
      ]
    }
    actions: {
      actionGroups: [
        {
          actionGroupId: actionGroupId
        }
      ]
    }
  }
}

// 4. Opt-in AMBA Metric Alerts on AVD session host VMs (Microsoft.Compute/virtualMachines, location: 'global').
// Microsoft.DesktopVirtualization/hostPools exposes no platform metrics; session host VMs emit Percentage CPU and VmAvailabilityMetric.
resource sessionHostCpuMetricAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = if (enableMetricAlerts && !empty(sessionHostVmResourceIds)) {
  name: 'avd-amba-vm-cpu-${suffix}'
  location: 'global'
  tags: baseTags
  properties: {
    description: 'AMBA-aligned Percentage CPU > 85% alert across AVD session host VMs (15m evaluation).'
    severity: 2
    enabled: true
    scopes: sessionHostVmResourceIds
    targetResourceType: 'Microsoft.Compute/virtualMachines'
    targetResourceRegion: location
    evaluationFrequency: 'PT15M'
    windowSize: 'PT15M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.MultipleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'HighCpu'
          metricName: 'Percentage CPU'
          dimensions: []
          operator: 'GreaterThan'
          threshold: 85
          timeAggregation: 'Average'
          criterionType: 'StaticThresholdCriterion'
        }
      ]
    }
    actions: [
      {
        actionGroupId: actionGroupId
      }
    ]
  }
}

resource sessionHostAvailabilityMetricAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = if (enableMetricAlerts && !empty(sessionHostVmResourceIds)) {
  name: 'avd-amba-vm-avail-${suffix}'
  location: 'global'
  tags: baseTags
  properties: {
    description: 'AMBA-aligned VmAvailabilityMetric < 1 alert across AVD session host VMs (15m evaluation).'
    severity: 1
    enabled: true
    scopes: sessionHostVmResourceIds
    targetResourceType: 'Microsoft.Compute/virtualMachines'
    targetResourceRegion: location
    evaluationFrequency: 'PT15M'
    windowSize: 'PT15M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.MultipleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'VmUnavailable'
          metricName: 'VmAvailabilityMetric'
          dimensions: []
          operator: 'LessThan'
          threshold: 1
          timeAggregation: 'Average'
          criterionType: 'StaticThresholdCriterion'
        }
      ]
    }
    actions: [
      {
        actionGroupId: actionGroupId
      }
    ]
  }
}

// 5. Opt-in AMBA Log Search alert (PT15M default, $0.50/mo) matching runbooks/hosts/agent-unhealthy-alert.md (`avd-*-agent-health*`).
resource avdAgentHealthLogAlert 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = if (enableLogSearchAlerts && !empty(workspaceResourceId)) {
  name: 'avd-amba-agent-health-${suffix}'
  location: location
  tags: baseTags
  properties: {
    description: 'AMBA-aligned 15-minute Log Search alert for unhealthy AVD session host agents in WVDAgentHealthStatus ($0.50/mo).'
    severity: 2
    enabled: true
    scopes: [
      workspaceResourceId
    ]
    evaluationFrequency: logSearchEvaluationFrequency
    windowSize: logSearchEvaluationFrequency
    criteria: {
      allOf: [
        {
          query: 'WVDAgentHealthStatus | where TimeGenerated > ago(${logLookback}) | where Status != "Available" | summarize UnhealthyReports = count() by _ResourceId'
          timeAggregation: 'Count'
          operator: 'GreaterThanOrEqual'
          threshold: 1
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: true
    actions: {
      actionGroups: [
        actionGroupId
      ]
    }
  }
}

output serviceHealthAlertId string = enableActivityHealthAlerts ? serviceHealthAlert.id : ''
output hostPoolAdminActivityAlertId string = enableActivityHealthAlerts ? hostPoolAdminActivityAlert.id : ''
output hostPoolResourceHealthAlertId string = (enableActivityHealthAlerts && !empty(hostPoolResourceIds)) ? hostPoolResourceHealthAlert.id : ''
output sessionHostCpuMetricAlertId string = (enableMetricAlerts && !empty(sessionHostVmResourceIds)) ? sessionHostCpuMetricAlert.id : ''
output sessionHostAvailabilityMetricAlertId string = (enableMetricAlerts && !empty(sessionHostVmResourceIds)) ? sessionHostAvailabilityMetricAlert.id : ''
output avdAgentHealthLogAlertId string = (enableLogSearchAlerts && !empty(workspaceResourceId)) ? avdAgentHealthLogAlert.id : ''
