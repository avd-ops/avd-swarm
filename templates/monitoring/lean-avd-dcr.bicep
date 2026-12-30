// Reference-only Lean AVD Data Collection Rule (DCR) for later avd-landing-zone adoption.
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
//
// Upstream SHA pins (adopted without inventing competing schemas):
// - microsoft/Application-Insights-Workbooks@1f382f0a5138ab55be8b7cfb3d81c92ed10959df
// - Azure/azure-monitor-baseline-alerts@3c1180e84e0456ae5174a1147e4422c5502964e6
// - microsoft/AzureMonitorCommunity@cd43026ede6e873754e747b5fead43d7e0370ed6
//
// Lean ingestion design:
// - Targets Analytics-tier Log Analytics tables (Microsoft-Perf, Microsoft-Event) only; zero Basic/Aux streams.
// - Collects only Perf counters consumed by catalog/kql/wvd-host-input-delay-24h.kql and
//   catalog/kql/wvd-host-perf-pressure-24h.kql at 60s sampling (per-process input delay opt-in only).
// - Collects only FSLogix and TerminalServices Warning/Error/Critical (Level 1/2/3) events, excluding
//   verbose Information (Level=4) and noisy System/Application wildcard streams.
// - Zero Azure RBAC roleAssignments or roleDefinitions and zero .tf/.hcl artifacts.

targetScope = 'resourceGroup'

@description('Azure region for the Data Collection Rule (must match the destination Log Analytics workspace region; associated VMs do not need to match unless a Data Collection Endpoint is used).')
param location string = resourceGroup().location

@description('Name of the Lean AVD Data Collection Rule.')
@minLength(1)
param dcrName string = 'dcr-avd-lean-${take(uniqueString(resourceGroup().id), 6)}'

@description('Resource ID of the Analytics-tier Log Analytics workspace destination.')
@minLength(1)
param workspaceResourceId string

@description('Performance counter sampling interval in seconds (minimum 60s to keep ingestion lean).')
@minValue(60)
@maxValue(300)
param samplingFrequencyInSeconds int = 60

@description('Opt-in flag for high-cardinality User Input Delay per Process counters (disabled by default).')
param enablePerProcessInputDelay bool = false

@description('Optional resource tags.')
param tags object = {}

var basePerfCounters = [
  '\\User Input Delay per Session(*)\\Max Input Delay'
  '\\Processor(_Total)\\% Processor Time'
  '\\System\\Processor Queue Length'
  '\\Memory\\Available MBytes'
  '\\LogicalDisk(*)\\Avg. Disk sec/Read'
  '\\LogicalDisk(*)\\Avg. Disk sec/Write'
]

var perProcessPerfCounters = [
  '\\User Input Delay per Process(*)\\Max Input Delay'
]

var perfCounterSpecifiers = enablePerProcessInputDelay
  ? concat(basePerfCounters, perProcessPerfCounters)
  : basePerfCounters

var leanEventXPathQueries = [
  'Microsoft-FSLogix-Apps/Operational!*[System[(Level=1 or Level=2 or Level=3)]]'
  'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational!*[System[(Level=1 or Level=2 or Level=3)]]'
  'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin!*[System[(Level=1 or Level=2 or Level=3)]]'
]

resource leanAvdDcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dcrName
  location: location
  kind: 'Windows'
  tags: union(tags, {
    'avd-swarm-part': 'lean-avd-dcr-reference'
    'upstream-workbooks-sha': '1f382f0a5138ab55be8b7cfb3d81c92ed10959df'
    'upstream-amba-sha': '3c1180e84e0456ae5174a1147e4422c5502964e6'
    'upstream-amc-sha': 'cd43026ede6e873754e747b5fead43d7e0370ed6'
  })
  properties: {
    description: 'Lean AVD Insights DCR reference template targeting Analytics-tier Perf and Event tables only.'
    dataSources: {
      performanceCounters: [
        {
          name: 'lean-avd-perf-60s'
          streams: [
            'Microsoft-Perf'
          ]
          samplingFrequencyInSeconds: samplingFrequencyInSeconds
          counterSpecifiers: perfCounterSpecifiers
        }
      ]
      windowsEventLogs: [
        {
          name: 'lean-avd-events-warn-err'
          streams: [
            'Microsoft-Event'
          ]
          xPathQueries: leanEventXPathQueries
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          workspaceResourceId: workspaceResourceId
          name: 'la-analytics-destination'
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-Perf'
          'Microsoft-Event'
        ]
        destinations: [
          'la-analytics-destination'
        ]
      }
    ]
  }
}

output dcrId string = leanAvdDcr.id
output dcrName string = leanAvdDcr.name
output dcrImmutableId string = leanAvdDcr.properties.immutableId
