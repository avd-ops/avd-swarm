/* Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else {
    var api = factory();
    if (typeof window !== 'undefined') window.AvdStatus = api;
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var STATUS_MAX_BYTES = 2097152;
  var MAX_JSON_DEPTH = 32;
  var PROTO_KEYS = ['__proto__', 'constructor', 'prototype'];
  var PLANES = ['azure', 'entra', 'intune', 'm365', 'power-platform'];
  var PLACEMENTS = ['azure', 'azure-local', 'avd-hybrid', 'mixed'];
  var BUNDLE_KEYS = ['$schema', 'schema', 'schemaVersion', 'estate', 'generatedUtc', 'facts', 'assessment', 'benchmark'];

  var SANDBOX_C11_FIXTURE = {
    schema: 'avd-current-state-facts/v1',
    estate: 'est-7f8a9b0c',
    generatedUtc: '2026-11-09T17:30:00Z',
    producer: { name: 'avd_current_state_facts.ps1', version: '1.2.0' },
    sources: [{ kind: 'collector', generatedUtc: '2026-11-09T17:25:00Z', manifestSha256: '0000000000000000000000000000000000000000000000000000000000000000' }],
    subscriptions: [
      {
        id: 'sub-0a1b2c3d',
        collectedUtc: '2026-11-09T17:25:00Z',
        regions: ['eastus2'],
        counts: { hostPools: 2, sessionHosts: 3 },
        hostPools: [
          {
            id: 'hp-a1b2c3d4',
            region: 'eastus2',
            type: 'Pooled',
            loadBalancer: 'BreadthFirst',
            maxSessionLimit: 8,
            startVmOnConnect: true,
            scalingPlan: { method: 'power-management' },
            sessionHosts: { total: 2, status: { Available: 2 }, sessions: 0, zones: 2, edrMissing: 0, backupProtected: 0 }
          },
          {
            id: 'hp-b2c3d4e5',
            region: 'eastus2',
            type: 'Personal',
            loadBalancer: 'Persistent',
            maxSessionLimit: 1,
            startVmOnConnect: true,
            scalingPlan: { method: 'power-management' },
            sessionHosts: { total: 1, status: { Available: 1 }, sessions: 0, zones: 1, edrMissing: 0, replicated: 1 }
          }
        ],
        virtualMachines: { total: 3 },
        storageAccounts: [],
        network: {},
        keyVaults: {},
        logAnalytics: {},
        policy: {},
        roleAssignments: {}
      }
    ],
    entra: {
      userGroupsAssigned: 2,
      dynamicHostGroups: 2,
      caPoliciesTargetingAvd: { avd: 3 },
      caAvdRequiresMfa: 'enforced',
      caAvdRequiresCompliantDevice: 'enforced',
      caAvdSignInFrequencyConfigured: true,
      caAvdBreakGlassExcluded: true
    },
    intune: {
      noPolicyMeansNoncompliant: true,
      mdmAutoEnrollmentScope: 'all',
      multiSessionCatalogProfiles: 5,
      fslogixProfileConfigured: true,
      rdpShortpathConfigured: true
    },
    m365: {
      oneDriveSilentConfigEnabled: true,
      oneDriveKfmState: 'enforced',
      m365AppsSharedComputerActivation: true,
      teamsMediaOptimizationState: 'enabled'
    },
    powerPlatform: {
      dedicatedEnvironments: 1,
      dlpPoliciesCoveringAvdEnv: 2,
      dlpDefaultGroupClassification: 'Blocked',
      avdDay2SolutionsDeployed: 1
    },
    validations: [],
    redactedValues: 0
  };

  var SANDBOX_C21_FIXTURE = {
    schema: 'avd-assessment/v2',
    estate: 'est-7f8a9b0c',
    generatedUtc: '2026-11-09T17:30:05Z',
    method: { version: 8, commit: 'cbbeca7f1040862582d91e96b51003ecbc5cab25', factRegister: 8 },
    results: [
      { check: 'asm-personal-start-vm-on-connect', plane: 'azure', outcome: 'pass', facts: ['c11.hostPool.type', 'c11.hostPool.startVmOnConnect'] },
      { check: 'asm-profile-storage-private-endpoint', plane: 'azure', outcome: 'pass', facts: ['c11.storage.privateEndpoint'] },
      { check: 'asm-hosts-no-public-rdp', plane: 'azure', outcome: 'pass', facts: ['c11.network.hostPublicRdp'] },
      { check: 'asm-hosts-edr-present', plane: 'intune', outcome: 'pass', facts: ['c11.hostPool.sessionHosts.edrMissing'] },
      { check: 'asm-hosts-zone-spread', plane: 'azure', outcome: 'warn', facts: ['c11.hostPool.sessionHosts.zones'] },
      { check: 'asm-entra-ca-mfa', plane: 'entra', outcome: 'pass', facts: ['c11.entra.conditionalAccess'] },
      { check: 'asm-intune-compliance', plane: 'intune', outcome: 'pass', facts: ['c11.intune.deviceCompliance'] },
      { check: 'asm-m365-fslogix-zrs', plane: 'm365', outcome: 'warn', facts: ['c11.m365.fslogixStorageSku'] },
      { check: 'asm-power-platform-dlp', plane: 'power-platform', outcome: 'pass', facts: ['c11.powerPlatform.dlpPolicies'] }
    ],
    pillars: [
      { pillar: 'reliability', checks: 4, assessed: 4, score: 0.86, coverage: 1 },
      { pillar: 'security', checks: 5, assessed: 5, score: 0.96, coverage: 1 },
      { pillar: 'cost', checks: 3, assessed: 3, score: 0.92, coverage: 1 },
      { pillar: 'operations', checks: 3, assessed: 3, score: 0.88, coverage: 1 },
      { pillar: 'performance', checks: 2, assessed: 2, score: 0.84, coverage: 1 }
    ]
  };

  var MIXED_C11_FIXTURE = {
    schema: 'avd-current-state-facts/v1',
    estate: 'est-a1b2c3d4',
    generatedUtc: '2026-12-27T12:00:00Z',
    producer: { name: 'avd_current_state_facts.ps1', version: '1.6.0' },
    sources: [{ kind: 'collector', generatedUtc: '2026-12-27T11:55:00Z', manifestSha256: '1111111111111111111111111111111111111111111111111111111111111111' }],
    subscriptions: [
      {
        id: 'sub-11aa22bb',
        collectedUtc: '2026-12-27T11:55:00Z',
        regions: ['eastus2'],
        counts: { hostPools: 2, sessionHosts: 6 },
        hostPools: [
          {
            id: 'hp-11aa22bb',
            region: 'eastus2',
            type: 'Pooled',
            loadBalancer: 'BreadthFirst',
            maxSessionLimit: 10,
            startVmOnConnect: true,
            scalingPlan: { method: 'power-management' },
            sessionHosts: { total: 4, status: { Available: 4 }, sessions: 12, zones: 2, edrMissing: 0, vmSkuMixed: false }
          },
          {
            id: 'hp-22bb33cc',
            region: 'eastus2',
            type: 'Pooled',
            loadBalancer: 'DepthFirst',
            maxSessionLimit: 8,
            startVmOnConnect: true,
            scalingPlan: { method: 'power-management' },
            sessionHosts: { total: 2, status: { Available: 2 }, sessions: 4, zones: 1, edrMissing: 0, vmSkuMixed: true }
          }
        ],
        virtualMachines: { total: 6 },
        storageAccounts: [],
        network: {},
        keyVaults: {},
        logAnalytics: {},
        policy: {},
        roleAssignments: {}
      },
      {
        id: 'sub-33cc44dd',
        collectedUtc: '2026-12-27T11:55:00Z',
        regions: ['centralus'],
        counts: { hostPools: 1, sessionHosts: 2 },
        hostPools: [
          {
            id: 'hp-33cc44dd',
            region: 'centralus',
            type: 'Personal',
            loadBalancer: 'Persistent',
            maxSessionLimit: 1,
            startVmOnConnect: true,
            scalingPlan: { method: 'power-management' },
            sessionHosts: { total: 2, status: { Available: 2 }, sessions: 1, zones: 2, edrMissing: 0, vmSkuMixed: false }
          }
        ],
        virtualMachines: { total: 2 },
        storageAccounts: [],
        network: {},
        keyVaults: {},
        logAnalytics: {},
        policy: {},
        roleAssignments: {}
      }
    ],
    entra: {
      userGroupsAssigned: 3,
      dynamicHostGroups: 3,
      caPoliciesTargetingAvd: { avd: 4 },
      caAvdRequiresMfa: 'enforced',
      caAvdRequiresCompliantDevice: 'enforced',
      caAvdSignInFrequencyConfigured: true,
      caAvdBreakGlassExcluded: true,
      subscribedSkus: { SPE_E5: 120, WIN_ENT_E5: 40 }
    },
    intune: {
      noPolicyMeansNoncompliant: true,
      mdmAutoEnrollmentScope: 'all',
      multiSessionCatalogProfiles: 6,
      fslogixProfileConfigured: true,
      rdpShortpathConfigured: true
    },
    m365: {
      oneDriveSilentConfigEnabled: true,
      oneDriveKfmState: 'enforced',
      m365AppsSharedComputerActivation: true,
      teamsMediaOptimizationState: 'enabled'
    },
    powerPlatform: {
      dedicatedEnvironments: 1,
      dlpPoliciesCoveringAvdEnv: 2,
      dlpDefaultGroupClassification: 'Blocked',
      avdDay2SolutionsDeployed: 1
    },
    governance: {
      requiredTagKeysChecked: 4,
      resourcesMissingRequiredTags: 2,
      resourcesTotalForTagging: 18,
      tagCompliancePercent: 88.9
    },
    isolationEdges: [
      { scopeId: 'sub-33cc44dd', sharedWithScopeId: 'sub-11aa22bb', surface: 'peering' },
      { scopeId: 'hp-33cc44dd', sharedWithScopeId: 'sub-11aa22bb', surface: 'private-dns' }
    ],
    validations: [],
    redactedValues: 0
  };

  var MIXED_C21_FIXTURE = {
    schema: 'avd-assessment/v2',
    estate: 'est-a1b2c3d4',
    generatedUtc: '2026-12-27T12:00:05Z',
    method: { version: 8, commit: '6dfdd6e100000000000000000000000000000000', factRegister: 8 },
    provisional: true,
    assessmentScopeDigest: 'sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
    designTrack: { preset: 'mixed', presetLabel: 'mixed' },
    interrogation: {
      ruleSetSha256: 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      designFingerprint: 'sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
      status: 'supported',
      costGuardOutcome: 'within-ceiling'
    },
    designScopes: [
      {
        scopeId: 'est-a1b2c3d4',
        scopeKind: 'est',
        presetLabel: 'mixed',
        isolationClass: 'standard',
        earE5: { score: 0.571, coverage: 0.667, active: 4, applicable: 6, notApplicable: 1, insufficient: false, provisional: true, standing: 'prior' }
      },
      {
        scopeId: 'sub-11aa22bb',
        scopeKind: 'sub',
        presetLabel: 'e5-standard',
        isolationClass: 'standard',
        availabilityClass: 'ha-zonal',
        fixedOverheadRatio: { ratio: 0.24, idleMonthlyUsd: 185, standing: 'prior' }
      },
      {
        scopeId: 'sub-33cc44dd',
        scopeKind: 'sub',
        presetLabel: 'e5-cleanroom',
        isolationClass: 'cleanroom',
        availabilityClass: 'single-region',
        fixedOverheadRatio: { ratio: 0.41, idleMonthlyUsd: 310, standing: 'prior' }
      },
      { scopeId: 'hp-11aa22bb', scopeKind: 'hp', isolationClass: 'standard', availabilityClass: 'ha-zonal' },
      { scopeId: 'hp-22bb33cc', scopeKind: 'hp', isolationClass: 'standard', availabilityClass: 'single-region' },
      { scopeId: 'hp-33cc44dd', scopeKind: 'hp', isolationClass: 'cleanroom', availabilityClass: 'single-region' }
    ],
    constraintResults: [
      { ruleId: 'cst-cleanroom-no-shared-boundary', scopeId: 'sub-33cc44dd', class: 'hard', outcome: 'blocked', waivable: false, resolutions: ['remove-peering', 'split-private-dns'] },
      { ruleId: 'cst-pooled-uniform-sku', scopeId: 'hp-22bb33cc', class: 'advisory', outcome: 'warn', waivable: true, resolutions: ['align-vm-sku'] },
      { ruleId: 'cst-personal-start-vm', scopeId: 'hp-33cc44dd', class: 'hard', outcome: 'allowed', waivable: false, resolutions: [] }
    ],
    results: [
      { check: 'asm-personal-start-vm-on-connect', plane: 'azure', outcome: 'pass', facts: ['c11.hostPool.type', 'c11.hostPool.startVmOnConnect'], inputProvenance: 'observed' },
      { check: 'asm-required-tags-present', plane: 'azure', outcome: 'warn', facts: ['c11.governance.resourcesMissingRequiredTags'], inputProvenance: 'observed' },
      { check: 'asm-hosts-zone-spread', plane: 'azure', outcome: 'warn', facts: ['c11.hostPool.sessionHosts.zones'], inputProvenance: 'observed' },
      { check: 'asm-entra-ca-mfa', plane: 'entra', outcome: 'pass', facts: ['c11.entra.caAvdRequiresMfa'], inputProvenance: 'observed' },
      { check: 'asm-hosts-edr-present', plane: 'intune', outcome: 'not-applicable', reason: 'substituted-third-party', facts: ['c11.hostPool.sessionHosts.edrMissing'], inputProvenance: 'declared-confirmed' },
      { check: 'asm-profile-backup-ran', plane: 'm365', outcome: 'not-applicable', reason: 'waived', facts: ['c11.m365.oneDriveKfmState'], inputProvenance: 'declared-confirmed' },
      { check: 'asm-power-platform-dlp', plane: 'power-platform', outcome: 'not-applicable', reason: 'not-applicable-declared', facts: ['c11.powerPlatform.dlpPoliciesCoveringAvdEnv'], inputProvenance: 'declared-confirmed' },
      { check: 'asm-azure-local-cluster-health', plane: 'azure', outcome: 'not-applicable', reason: 'not-applicable-structural', facts: ['c11.hostPool.hostPlacement'], inputProvenance: 'observed' }
    ],
    pillars: [
      { pillar: 'reliability', checks: 4, assessed: 4, score: 0.80, coverage: 1 },
      { pillar: 'security', checks: 5, assessed: 5, score: 0.84, coverage: 1 },
      { pillar: 'cost', checks: 3, assessed: 3, score: 0.72, coverage: 1 },
      { pillar: 'operations', checks: 3, assessed: 3, score: 0.78, coverage: 1 },
      { pillar: 'performance', checks: 2, assessed: 2, score: 0.86, coverage: 1 }
    ]
  };

  var PRESETS = {
    healthy: {
      env: 'env: prod-eastus2',
      collected: 'collected: 2026-11-09T14:00Z',
      method: 'method: v8 (v2.2.0)',
      pillarSummary: 'Overall: 89% PASS',
      benchSku: 'Standard_D8s_v5 / 26-100 samples',
      kpis: [
        { label: 'Overall Posture', badge: 'PASS', badgeClass: 'pass', val: '89%', sub: '38 pass / 3 warn / 0 fail' },
        { label: 'Session Hosts', badge: 'READY', badgeClass: 'pass', val: '24 / 24', sub: '3 pools (168 active sessions)' },
        { label: 'Config Drift', badge: 'CLEAN', badgeClass: 'pass', val: '0 drifted', sub: 'Matches pinned Bicep & Graph' },
        { label: 'Meter Audit', badge: 'SCALED', badgeClass: 'pass', val: '24 / 24', sub: 'Scaling plans active on all pools' }
      ],
      planes: [
        { name: 'Azure Infrastructure', repo: 'avd-azure', status: 'PASS', badgeClass: 'pass', score: '94%', rows: [['Host pools', '3 pools'], ['Zone redundancy', 'Zones 1, 2, 3'], ['Private Link', 'Enabled (storage + kv)']] },
        { name: 'Entra ID & Access', repo: 'avd-entra', status: 'PASS', badgeClass: 'pass', score: '91%', rows: [['Join mode', 'Entra joined + Intune'], ['CA MFA + Phish-res', 'Enforced'], ['RBAC assignments', 'Group-scoped only']] },
        { name: 'Intune & Cloud PC', repo: 'avd-intune', status: 'WARN', badgeClass: 'warn', score: '82%', rows: [['Enrolled hosts', '24 / 24 compliant'], ['EDR onboarding', '24 / 24 active'], ['Watermark policy', '1 pool pending']] },
        { name: 'M365 & FSLogix', repo: 'avd-m365', status: 'PASS', badgeClass: 'pass', score: '90%', rows: [['FSLogix storage', 'Azure Files Premium ZRS'], ['Cloud Cache / Backup', 'Daily backup < 12h'], ['Teams WebRTC SlimCore', 'Optimized']] },
        { name: 'Power Platform', repo: 'avd-power-platform', status: 'PASS', badgeClass: 'pass', score: '86%', rows: [['Day-2 drain flow', 'Healthy'], ['Approval webhook', 'Signed + gated'], ['Orphaned flows', '0 detected']] }
      ],
      pillars: [
        { name: 'Reliability', pct: '92%', widthClass: 'w-92', tone: 'good' },
        { name: 'Security', pct: '90%', widthClass: 'w-88', tone: 'good' },
        { name: 'Cost Optimization', pct: '96%', widthClass: 'w-96', tone: 'good' },
        { name: 'Operational Excellence', pct: '86%', widthClass: 'w-86', tone: 'good' },
        { name: 'Performance Efficiency', pct: '84%', widthClass: 'w-84', tone: 'good' }
      ],
      bench: [
        { metric: 'Sign-in Total Duration', p50: '11.4s', p90: '16.2s', p95: '18.9s', status: 'PASS', badgeClass: 'pass' },
        { metric: 'FSLogix Profile Mount', p50: '2.1s', p90: '3.4s', p95: '4.1s', status: 'PASS', badgeClass: 'pass' },
        { metric: 'GPO / Intune Policy Sync', p50: '3.8s', p90: '5.9s', p95: '6.8s', status: 'PASS', badgeClass: 'pass' },
        { metric: 'UDP Shortpath RTT (East US 2)', p50: '18ms', p90: '29ms', p95: '34ms', status: 'PASS', badgeClass: 'pass' }
      ],
      pools: [
        { id: 'pool-01', type: 'Pooled / BreadthFirst', hosts: '12 / 12 available', sessions: '96 / 144', posture: 'Zones 1-3, EDR active, Gallery v2026.11' },
        { id: 'pool-02', type: 'Pooled / DepthFirst', hosts: '8 / 8 available', sessions: '68 / 96', posture: 'Zones 1-2, EDR active, Gallery v2026.11' },
        { id: 'pool-03', type: 'Personal / Automatic', hosts: '4 / 4 available', sessions: '4 / 4', posture: 'ASR replicated, EDR active, Gallery v2026.11' }
      ],
      findings: [
        { sev: 'WARN', badgeClass: 'warn', check: 'avd-intune / asm-screen-capture', text: 'pool-02 session hosts do not enforce screen capture protection watermark yet.' },
        { sev: 'INFO', badgeClass: 'neutral', check: 'avd-m365 / asm-fslogix-quota', text: 'FSLogix share utilization at 68%; autoscale rule armed at 80%.' },
        { sev: 'PASS', badgeClass: 'pass', check: 'avd-azure / asm-hosts-no-public-rdp', text: 'Zero public IPs or open 3389 NSG rules across all session host subnets.' }
      ]
    },
    drift: {
      env: 'env: prod-centralus (drifted)',
      collected: 'collected: 2026-11-09T14:15Z',
      method: 'method: v8 (v2.2.0)',
      pillarSummary: 'Overall: 74% WARN',
      benchSku: 'Standard_D8s_v5 / 26-100 samples',
      kpis: [
        { label: 'Overall Posture', badge: 'WARN', badgeClass: 'warn', val: '74%', sub: '29 pass / 8 warn / 4 fail' },
        { label: 'Session Hosts', badge: 'DEGRADED', badgeClass: 'warn', val: '19 / 22', sub: '3 hosts unavailable or draining' },
        { label: 'Config Drift', badge: 'DRIFTED', badgeClass: 'fail', val: '4 resources', sub: 'RDP properties & NSG modified out-of-band' },
        { label: 'Meter Audit', badge: 'PASS', badgeClass: 'pass', val: '$0 unapproved', sub: 'Autoscale active' }
      ],
      planes: [
        { name: 'Azure Infrastructure', repo: 'avd-azure', status: 'WARN', badgeClass: 'warn', score: '76%', rows: [['Host pools', '3 pools (1 single-zone)'], ['Zone redundancy', 'pool-02 missing Zone 2'], ['Private Link', 'Enabled']] },
        { name: 'Entra ID & Access', repo: 'avd-entra', status: 'WARN', badgeClass: 'warn', score: '78%', rows: [['Join mode', 'Entra joined'], ['CA session timeout', 'Drifted (sign-in freq off)'], ['Direct user RBAC', '2 direct assignments']] },
        { name: 'Intune & Cloud PC', repo: 'avd-intune', status: 'FAIL', badgeClass: 'fail', score: '64%', rows: [['Enrolled hosts', '19 / 22 compliant'], ['EDR onboarding', '3 hosts missing sensor'], ['Vulnerability findings', '2 high CVEs pending patch']] },
        { name: 'M365 & FSLogix', repo: 'avd-m365', status: 'WARN', badgeClass: 'warn', score: '74%', rows: [['FSLogix storage', 'Azure Files Premium LRS'], ['Last backup job', '31h ago (exceeds 24h SLO)'], ['Teams SlimCore', 'Version mismatch on pool-02']] },
        { name: 'Power Platform', repo: 'avd-power-platform', status: 'PASS', badgeClass: 'pass', score: '84%', rows: [['Day-2 drain flow', 'Healthy'], ['Approval webhook', 'Signed + gated'], ['Orphaned flows', '0 detected']] }
      ],
      pillars: [
        { name: 'Reliability', pct: '70%', widthClass: 'w-70', tone: 'caution' },
        { name: 'Security', pct: '64%', widthClass: 'w-64', tone: 'bad' },
        { name: 'Cost Optimization', pct: '88%', widthClass: 'w-88', tone: 'good' },
        { name: 'Operational Excellence', pct: '74%', widthClass: 'w-74', tone: 'caution' },
        { name: 'Performance Efficiency', pct: '78%', widthClass: 'w-78', tone: 'caution' }
      ],
      bench: [
        { metric: 'Sign-in Total Duration', p50: '17.8s', p90: '28.4s', p95: '34.2s', status: 'WARN', badgeClass: 'warn' },
        { metric: 'FSLogix Profile Mount', p50: '4.6s', p90: '8.9s', p95: '11.3s', status: 'WARN', badgeClass: 'warn' },
        { metric: 'GPO / Intune Policy Sync', p50: '6.1s', p90: '10.2s', p95: '12.5s', status: 'WARN', badgeClass: 'warn' },
        { metric: 'UDP Shortpath RTT (Central US)', p50: '24ms', p90: '41ms', p95: '52ms', status: 'PASS', badgeClass: 'pass' }
      ],
      pools: [
        { id: 'pool-01', type: 'Pooled / BreadthFirst', hosts: '10 / 10 available', sessions: '82 / 120', posture: 'Zones 1-2, EDR active, Gallery v2026.11' },
        { id: 'pool-02', type: 'Pooled / DepthFirst', hosts: '5 / 8 available', sessions: '55 / 60', posture: 'Single zone, 3 hosts missing EDR, Gallery v2026.09' },
        { id: 'pool-03', type: 'Personal / Direct', hosts: '4 / 4 available', sessions: '4 / 4', posture: 'Not replicated, EDR active, Gallery v2026.10' }
      ],
      findings: [
        { sev: 'FAIL', badgeClass: 'fail', check: 'avd-intune / asm-hosts-edr-present', text: '3 session hosts in pool-02 are missing Microsoft Defender for Endpoint sensor telemetry.' },
        { sev: 'FAIL', badgeClass: 'fail', check: 'avd-m365 / asm-profile-backup-ran', text: 'Last FSLogix Azure Backup job completed 31 hours ago (target <= 24h).' },
        { sev: 'WARN', badgeClass: 'warn', check: 'avd-entra / asm-ca-signin-frequency', text: 'Conditional Access policy for AVD Web Client drifted from 8h sign-in frequency.' }
      ]
    },
    meter: {
      env: 'env: sandbox-batch-04',
      collected: 'collected: 2026-11-09T14:20Z',
      method: 'method: v8 (v2.2.0)',
      pillarSummary: 'Overall: 78% WARN (Meter Running)',
      benchSku: 'Standard_D4s_v5 / 3-9 samples',
      kpis: [
        { label: 'Overall Posture', badge: 'WARN', badgeClass: 'warn', val: '78%', sub: '31 pass / 5 warn / 2 fail' },
        { label: 'Session Hosts', badge: 'IDLE RUNNING', badgeClass: 'fail', val: '6 / 6 running', sub: '0 active sessions for 95 mins' },
        { label: 'Config Drift', badge: 'CLEAN', badgeClass: 'pass', val: '0 drifted', sub: 'Matches sandbox Bicep template' },
        { label: 'Meter Audit', badge: 'ALERT', badgeClass: 'fail', val: '$1.92 / hr live', sub: 'Batch expiry in 18m; Scaling Plan off' }
      ],
      planes: [
        { name: 'Azure Infrastructure', repo: 'avd-azure', status: 'FAIL', badgeClass: 'fail', score: '68%', rows: [['Host pools', '2 sandbox pools'], ['Scaling plan', 'Disabled on pool-01'], ['Running VMs', '6 D4s_v5 (0 sessions)']] },
        { name: 'Entra ID & Access', repo: 'avd-entra', status: 'PASS', badgeClass: 'pass', score: '92%', rows: [['Join mode', 'Entra joined'], ['OIDC reader', 'Scoped to sandbox RG'], ['Test accounts', '2 synthetic users']] },
        { name: 'Intune & Cloud PC', repo: 'avd-intune', status: 'PASS', badgeClass: 'pass', score: '88%', rows: [['Enrolled hosts', '6 / 6 compliant'], ['EDR onboarding', '6 / 6 active'], ['Baseline profile', 'v2026.11 applied']] },
        { name: 'M365 & FSLogix', repo: 'avd-m365', status: 'WARN', badgeClass: 'warn', score: '78%', rows: [['FSLogix storage', 'Premium Files (100 GiB min)'], ['Idle share meter', 'Billing $0.02/hr'], ['Teams SlimCore', 'Optimized']] },
        { name: 'Power Platform', repo: 'avd-power-platform', status: 'PASS', badgeClass: 'pass', score: '90%', rows: [['Teardown reminder', 'Armed (15m warning)'], ['Approval gate', 'Enforced'], ['Orphaned flows', '0 detected']] }
      ],
      pillars: [
        { name: 'Reliability', pct: '82%', widthClass: 'w-82', tone: 'good' },
        { name: 'Security', pct: '92%', widthClass: 'w-92', tone: 'good' },
        { name: 'Cost Optimization', pct: '48%', widthClass: 'w-48', tone: 'bad' },
        { name: 'Operational Excellence', pct: '84%', widthClass: 'w-84', tone: 'good' },
        { name: 'Performance Efficiency', pct: '86%', widthClass: 'w-86', tone: 'good' }
      ],
      bench: [
        { metric: 'Sign-in Total Duration', p50: '10.9s', p90: '14.8s', p95: '16.1s', status: 'PASS', badgeClass: 'pass' },
        { metric: 'FSLogix Profile Mount', p50: '1.9s', p90: '2.8s', p95: '3.2s', status: 'PASS', badgeClass: 'pass' },
        { metric: 'GPO / Intune Policy Sync', p50: '3.5s', p90: '5.1s', p95: '5.7s', status: 'PASS', badgeClass: 'pass' },
        { metric: 'UDP Shortpath RTT (East US 2)', p50: '16ms', p90: '25ms', p95: '29ms', status: 'PASS', badgeClass: 'pass' }
      ],
      pools: [
        { id: 'pool-01', type: 'Pooled / BreadthFirst', hosts: '4 / 4 running (0 sessions)', sessions: '0 / 32', posture: 'Scaling plan disabled; billing $1.28/hr' },
        { id: 'pool-02', type: 'Pooled / DepthFirst', hosts: '2 / 2 running (0 sessions)', sessions: '0 / 16', posture: 'Sandbox batch-04; teardown due in 18m' }
      ],
      findings: [
        { sev: 'FAIL', badgeClass: 'fail', check: 'avd-azure / asm-scaling-plan-assigned', text: 'pool-01 has 4 running Standard_D4s_v5 hosts with 0 active sessions and no active scaling plan.' },
        { sev: 'WARN', badgeClass: 'warn', check: 'avd-m365 / asm-fslogix-sandbox-meter', text: 'Provisioned Premium File Share (100 GiB) continues billing until teardown.' }
      ]
    }
  };

  function utf8ByteLength(text) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(text)).length;
    return unescape(encodeURIComponent(String(text))).length;
  }

  function assertSafeJsonStructure(value, maxDepth) {
    var limit = typeof maxDepth === 'number' && maxDepth > 0 ? maxDepth : MAX_JSON_DEPTH;
    var stack = [{ node: value, depth: 0 }];
    while (stack.length) {
      var cur = stack.pop();
      var node = cur.node;
      if (node === null || typeof node !== 'object') continue;
      if (cur.depth > limit) throw new Error('JSON nesting depth exceeds ' + limit + '.');
      if (Array.isArray(node)) {
        for (var i = 0; i < node.length; i += 1) stack.push({ node: node[i], depth: cur.depth + 1 });
        continue;
      }
      var keys = Object.getOwnPropertyNames(node);
      for (var j = 0; j < keys.length; j += 1) {
        var k = keys[j];
        if (PROTO_KEYS.indexOf(k) >= 0) throw new Error('Forbidden prototype key "' + k + '" in JSON.');
        stack.push({ node: node[k], depth: cur.depth + 1 });
      }
    }
    return value;
  }

  function parseSafeJson(text, maxBytes) {
    var raw = String(text === undefined || text === null ? '' : text);
    var limit = typeof maxBytes === 'number' && maxBytes > 0 ? maxBytes : STATUS_MAX_BYTES;
    if (utf8ByteLength(raw) > limit) throw new Error('JSON file exceeds the 2 MB limit.');
    var parsed = JSON.parse(raw);
    return assertSafeJsonStructure(parsed, MAX_JSON_DEPTH);
  }

  function widthBucket(pctNum) {
    var buckets = [100, 96, 92, 88, 86, 84, 82, 78, 74, 70, 64, 58, 48];
    for (var i = 0; i < buckets.length; i += 1) {
      if (pctNum >= buckets[i]) return 'w-' + buckets[i];
    }
    return 'w-48';
  }

  function numOrNull(v) {
    return typeof v === 'number' && isFinite(v) ? v : null;
  }

  function countMapSum(map) {
    if (!map || typeof map !== 'object' || Array.isArray(map)) return null;
    var sum = 0;
    var keys = Object.keys(map);
    for (var i = 0; i < keys.length; i += 1) {
      var val = map[keys[i]];
      if (typeof val === 'number' && isFinite(val)) sum += val;
    }
    return sum;
  }

  function classifyPlaneFromCheck(checkItem) {
    if (checkItem && typeof checkItem.plane === 'string' && PLANES.indexOf(checkItem.plane) >= 0) {
      return checkItem.plane;
    }
    var facts = Array.isArray(checkItem && checkItem.facts) ? checkItem.facts.join(' ') : '';
    var id = String((checkItem && (checkItem.check || checkItem.id)) || '').toLowerCase();
    if (facts.indexOf('c11.entra.') >= 0 || id.indexOf('entra') >= 0 || id.indexOf('-ca-') >= 0) return 'entra';
    if (facts.indexOf('c11.intune.') >= 0 || id.indexOf('intune') >= 0 || id.indexOf('edr') >= 0) return 'intune';
    if (facts.indexOf('c11.m365.') >= 0 || facts.indexOf('c11.storage.') >= 0 || id.indexOf('profile') >= 0 || id.indexOf('fslogix') >= 0) return 'm365';
    if (facts.indexOf('c11.powerPlatform.') >= 0 || id.indexOf('power-platform') >= 0) return 'power-platform';
    return 'azure';
  }

  function deriveMeterAudit(c11, pools, availHosts, totalHosts, activeSessions) {
    if (!c11) {
      return { label: 'Meter Audit', badge: 'NOT LOADED', badgeClass: 'neutral', val: 'Not loaded', sub: 'Load C11 facts JSON' };
    }
    if (!pools.length) {
      return { label: 'Meter Audit', badge: 'UNKNOWN', badgeClass: 'neutral', val: 'Not assessed', sub: 'No host pools in C11 snapshot' };
    }
    var hasScalingField = false;
    var unscaledCount = 0;
    var scaledCount = 0;
    for (var i = 0; i < pools.length; i += 1) {
      var sp = pools[i] && pools[i].scalingPlan;
      if (sp && typeof sp.method === 'string') {
        hasScalingField = true;
        if (sp.method === 'none') unscaledCount += 1;
        else if (sp.method === 'power-management' || sp.method === 'dynamic') scaledCount += 1;
      }
    }
    if (!hasScalingField) {
      return { label: 'Meter Audit', badge: 'UNKNOWN', badgeClass: 'neutral', val: 'Not assessed', sub: 'C11 scalingPlan field not present' };
    }
    if (unscaledCount > 0) {
      return {
        label: 'Meter Audit',
        badge: availHosts > 0 && activeSessions === 0 ? 'IDLE CHECK' : 'UNSCALED',
        badgeClass: 'warn',
        val: availHosts + ' / ' + totalHosts + ' running',
        sub: unscaledCount + ' pool(s) with scalingPlan none'
      };
    }
    if (availHosts > 0 && activeSessions === 0) {
      return {
        label: 'Meter Audit',
        badge: 'IDLE CHECK',
        badgeClass: 'warn',
        val: availHosts + ' / ' + totalHosts + ' running',
        sub: '0 active sessions; ' + scaledCount + ' pool(s) scaled'
      };
    }
    return {
      label: 'Meter Audit',
      badge: 'SCALED',
      badgeClass: 'pass',
      val: availHosts + ' / ' + totalHosts + ' hosts',
      sub: 'Scaling plans verified on ' + scaledCount + ' pool(s)'
    };
  }

  function buildDashboardFromContracts(c11, c21, c25, label) {
    var hasC11 = Boolean(c11 && typeof c11 === 'object');
    var hasC21 = Boolean(c21 && typeof c21 === 'object');
    var hasC25 = Boolean(c25 && typeof c25 === 'object');

    var estateId = (hasC11 && c11.estate) || (hasC21 && c21.estate) || 'Not loaded';
    var ts = (hasC21 && c21.generatedUtc) || (hasC11 && c11.generatedUtc) || 'Not loaded';
    var methodVer = (hasC21 && c21.method && c21.method.version !== undefined) ? ('v' + c21.method.version) : 'Not loaded';
    var loadedTags = [];
    if (hasC11) loadedTags.push('C11');
    if (hasC21) loadedTags.push('C21');
    if (hasC25) loadedTags.push('C25');

    var envText = 'estate: ' + estateId + (label ? ' (' + label + ')' : '');
    var collectedText = 'collected: ' + ts;
    var methodText = loadedTags.length ? ('method: ' + methodVer + ' (' + loadedTags.join('+') + ')') : 'method: Not loaded';

    var pools = [];
    if (hasC11 && Array.isArray(c11.subscriptions)) {
      c11.subscriptions.forEach(function (sub) {
        (sub.hostPools || []).forEach(function (hp) { pools.push(hp); });
      });
    } else if (hasC11 && Array.isArray(c11.hostPools)) {
      pools = c11.hostPools;
    }

    var totalHosts = 0;
    var availHosts = 0;
    var activeSessions = 0;
    var poolRows = [];
    if (!hasC11) {
      poolRows = [{ id: '-', type: 'Not loaded', hosts: 'Not loaded', sessions: 'Not loaded', posture: 'Load C11 facts JSON' }];
    } else if (pools.length === 0) {
      poolRows = [{ id: 'None', type: '0 host pools', hosts: '0 / 0 available', sessions: '0 active', posture: 'No host pools in C11' }];
    } else {
      poolRows = pools.map(function (hp, idx) {
        var sh = hp.sessionHosts || {};
        var shStatus = sh.status || sh.byStatus || {};
        var t = numOrNull(sh.total);
        if (t === null) t = 0;
        var a = numOrNull(shStatus.Available);
        if (a === null) a = numOrNull(sh.available);
        if (a === null) a = 0;
        var s = numOrNull(sh.sessions);
        if (s === null) s = numOrNull(hp.activeSessions);
        if (s === null) s = 0;
        totalHosts += t;
        availHosts += a;
        activeSessions += s;
        var zonesText = 'Unknown zones';
        if (typeof sh.zones === 'number' && isFinite(sh.zones)) {
          zonesText = sh.zones === 1 ? '1 zone' : (sh.zones + ' zones');
        } else if (Array.isArray(sh.zones) && sh.zones.length) {
          zonesText = 'Zones ' + sh.zones.join(',');
        }
        var edrVal = numOrNull(sh.edrMissing);
        var edrText = edrVal === null ? 'EDR unknown' : (edrVal === 0 ? 'EDR active' : (edrVal + ' missing EDR'));
        var skuText = sh.vmSkuMixed === true ? ', Mixed VM SKUs' : (sh.vmSkuMixed === false ? ', Uniform VM SKUs' : '');
        var lb = String(hp.loadBalancer || hp.loadBalancerType || 'Unknown');
        var rawPlacement = typeof hp.hostPlacement === 'string' ? hp.hostPlacement : '';
        var hostPlacement = PLACEMENTS.indexOf(rawPlacement) >= 0 ? rawPlacement : null;
        var placementBadgeClass = hostPlacement === 'mixed' ? 'fail' : 'neutral';
        return {
          id: String(hp.id || ('pool-0' + (idx + 1))),
          hostPlacement: hostPlacement,
          placementBadgeClass: placementBadgeClass,
          type: String(hp.type || 'Pooled') + ' / ' + lb,
          hosts: a + ' / ' + t + ' available',
          sessions: String(s) + ' active',
          posture: zonesText + ', ' + edrText + skuText
        };
      });
    }

    var results = (hasC21 && Array.isArray(c21.results)) ? c21.results : [];
    var passCount = 0;
    var warnCount = 0;
    var gapCount = 0;
    var unknownCount = 0;
    var naCount = 0;
    var planeBuckets = {
      azure: { pass: 0, warn: 0, gap: 0, unknown: 0, notApplicable: 0 },
      entra: { pass: 0, warn: 0, gap: 0, unknown: 0, notApplicable: 0 },
      intune: { pass: 0, warn: 0, gap: 0, unknown: 0, notApplicable: 0 },
      m365: { pass: 0, warn: 0, gap: 0, unknown: 0, notApplicable: 0 },
      'power-platform': { pass: 0, warn: 0, gap: 0, unknown: 0, notApplicable: 0 }
    };

    results.forEach(function (r) {
      var o = String((r && r.outcome) || 'unknown').toLowerCase();
      var pk = classifyPlaneFromCheck(r);
      if (o === 'pass') {
        passCount += 1;
        planeBuckets[pk].pass += 1;
      } else if (o === 'warn') {
        warnCount += 1;
        planeBuckets[pk].warn += 1;
      } else if (o === 'gap' || o === 'fail') {
        gapCount += 1;
        planeBuckets[pk].gap += 1;
      } else if (o === 'not-applicable') {
        naCount += 1;
        planeBuckets[pk].notApplicable += 1;
      } else {
        unknownCount += 1;
        planeBuckets[pk].unknown += 1;
      }
    });

    var totalAssessed = passCount + warnCount + gapCount;
    var overallVal = !hasC21 ? 'Not loaded' : (totalAssessed > 0 ? (Math.round((passCount / totalAssessed) * 100) + '%') : 'N/A');
    var overallStatus = !hasC21 ? 'NOT LOADED' : (totalAssessed === 0 ? 'N/A' : (gapCount > 0 ? 'FAIL' : (warnCount > 0 ? 'WARN' : 'PASS')));
    var overallBadge = !hasC21 ? 'neutral' : (totalAssessed === 0 ? 'neutral' : (gapCount > 0 ? 'fail' : (warnCount > 0 ? 'warn' : 'pass')));

    var hostsKpi = !hasC11
      ? { label: 'Session Hosts', badge: 'NOT LOADED', badgeClass: 'neutral', val: 'Not loaded', sub: 'Load C11 facts JSON' }
      : {
          label: 'Session Hosts',
          badge: totalHosts === 0 ? 'EMPTY' : (availHosts === totalHosts ? 'READY' : 'DEGRADED'),
          badgeClass: totalHosts === 0 ? 'neutral' : (availHosts === totalHosts ? 'pass' : 'warn'),
          val: availHosts + ' / ' + totalHosts,
          sub: pools.length + ' pool(s) (' + activeSessions + ' active sessions)'
        };

    var driftKpi = !hasC21
      ? { label: 'Config Drift', badge: 'NOT LOADED', badgeClass: 'neutral', val: 'Not loaded', sub: 'Load C21 assessment JSON' }
      : {
          label: 'Config Drift',
          badge: gapCount === 0 ? 'CLEAN' : 'DRIFT',
          badgeClass: gapCount === 0 ? 'pass' : 'warn',
          val: gapCount + ' gaps',
          sub: 'Evaluated against avd-assess ' + methodVer + (naCount ? (' (' + naCount + ' N/A)') : '')
        };

    var meterKpi = deriveMeterAudit(hasC11 ? c11 : null, pools, availHosts, totalHosts, activeSessions);

    var kpis = [
      {
        label: 'Overall Posture',
        badge: overallStatus,
        badgeClass: overallBadge,
        val: overallVal,
        sub: hasC21 ? (passCount + ' pass / ' + warnCount + ' warn / ' + gapCount + ' gap' + (unknownCount ? (' / ' + unknownCount + ' unknown') : '')) : 'Load C21 assessment JSON'
      },
      hostsKpi,
      driftKpi,
      meterKpi
    ];

    var startVmStr = 'Not assessed';
    if (hasC11 && pools.length > 0) {
      var svmSet = pools.filter(function (hp) { return typeof hp.startVmOnConnect === 'boolean'; });
      if (svmSet.length) {
        var svmOn = svmSet.filter(function (hp) { return hp.startVmOnConnect === true; }).length;
        startVmStr = svmOn + ' / ' + pools.length + ' enabled';
      }
    }
    var entraCaCount = hasC11 && c11.entra ? countMapSum(c11.entra.caPoliciesTargetingAvd) : null;
    var entraMfa = hasC11 && c11.entra && c11.entra.caAvdRequiresMfa ? String(c11.entra.caAvdRequiresMfa) : (hasC11 ? 'Not assessed' : 'Not loaded');
    var entraDyn = hasC11 && c11.entra && numOrNull(c11.entra.dynamicHostGroups) !== null ? String(c11.entra.dynamicHostGroups) : (hasC11 ? 'Not assessed' : 'Not loaded');

    var intuneProf = hasC11 && c11.intune && numOrNull(c11.intune.multiSessionCatalogProfiles) !== null ? String(c11.intune.multiSessionCatalogProfiles) : (hasC11 ? 'Not assessed' : 'Not loaded');
    var intuneEnroll = hasC11 && c11.intune && c11.intune.mdmAutoEnrollmentScope ? String(c11.intune.mdmAutoEnrollmentScope) : (hasC11 ? 'Not assessed' : 'Not loaded');
    var intuneFilters = hasC11 && c11.intune && numOrNull(c11.intune.assignmentFiltersCount) !== null ? String(c11.intune.assignmentFiltersCount) : (hasC11 ? 'Not assessed' : 'Not loaded');

    var m365Kfm = hasC11 && c11.m365 && c11.m365.oneDriveKfmState ? String(c11.m365.oneDriveKfmState) : (hasC11 ? 'Not assessed' : 'Not loaded');
    var m365Sca = hasC11 && c11.m365 && typeof c11.m365.m365AppsSharedComputerActivation === 'boolean' ? (c11.m365.m365AppsSharedComputerActivation ? 'Enabled' : 'Disabled') : (hasC11 ? 'Not assessed' : 'Not loaded');
    var m365Teams = hasC11 && c11.m365 && c11.m365.teamsMediaOptimizationState ? String(c11.m365.teamsMediaOptimizationState) : (hasC11 ? 'Not assessed' : 'Not loaded');

    var ppEnvs = hasC11 && c11.powerPlatform && numOrNull(c11.powerPlatform.dedicatedEnvironments) !== null ? String(c11.powerPlatform.dedicatedEnvironments) : (hasC11 ? 'Not assessed' : 'Not loaded');
    var ppDlp = hasC11 && c11.powerPlatform && numOrNull(c11.powerPlatform.dlpPoliciesCoveringAvdEnv) !== null ? String(c11.powerPlatform.dlpPoliciesCoveringAvdEnv) : (hasC11 ? 'Not assessed' : 'Not loaded');
    var ppSol = hasC11 && c11.powerPlatform && numOrNull(c11.powerPlatform.avdDay2SolutionsDeployed) !== null ? String(c11.powerPlatform.avdDay2SolutionsDeployed) : (hasC11 ? 'Not assessed' : 'Not loaded');

    var azureLocal = null;
    if (hasC11 && c11.azureLocal && typeof c11.azureLocal === 'object' && !Array.isArray(c11.azureLocal)) {
      azureLocal = {
        clusters: numOrNull(c11.azureLocal.clusters),
        clustersRegistered23h2Plus: numOrNull(c11.azureLocal.clustersRegistered23h2Plus),
        customLocations: numOrNull(c11.azureLocal.customLocations),
        vmInstances: numOrNull(c11.azureLocal.vmInstances),
        connectedMachineAgentConnected: numOrNull(c11.azureLocal.connectedMachineAgentConnected)
      };
    }

    var azureRows = hasC11 ? [['Host pools', pools.length + ' pool(s)'], ['Available hosts', availHosts + ' / ' + totalHosts], ['Start VM on connect', startVmStr]] : [['Host pools', 'Not loaded'], ['Available hosts', 'Not loaded'], ['Start VM on connect', 'Not loaded']];
    if (azureLocal) {
      var clStr = (azureLocal.clusters !== null ? azureLocal.clusters : 0) + ' cluster(s), ' + (azureLocal.vmInstances !== null ? azureLocal.vmInstances : 0) + ' VMI(s)';
      azureRows.push(['Azure Local', clStr]);
    }

    var planeMeta = [
      { key: 'azure', name: 'Azure Infrastructure', repo: 'avd-azure', rows: azureRows },
      { key: 'entra', name: 'Entra ID & Access', repo: 'avd-entra', rows: [['CA AVD policies', entraCaCount !== null ? String(entraCaCount) : (hasC11 ? 'Not assessed' : 'Not loaded')], ['MFA enforced', entraMfa], ['Dynamic host groups', entraDyn]] },
      { key: 'intune', name: 'Intune & Cloud PC', repo: 'avd-intune', rows: [['Catalog profiles', intuneProf], ['MDM auto-enroll', intuneEnroll], ['Assignment filters', intuneFilters]] },
      { key: 'm365', name: 'M365 & FSLogix', repo: 'avd-m365', rows: [['OneDrive KFM', m365Kfm], ['Shared comp. act.', m365Sca], ['Teams optimization', m365Teams]] },
      { key: 'power-platform', name: 'Power Platform', repo: 'avd-power-platform', rows: [['Dedicated envs', ppEnvs], ['DLP policies', ppDlp], ['Day-2 solutions', ppSol]] }
    ];

    var c21Planes = (hasC21 && c21.planes && typeof c21.planes === 'object' && !Array.isArray(c21.planes)) ? c21.planes : null;
    var planesOut = planeMeta.map(function (pm) {
      if (!hasC21) {
        return { name: pm.name, repo: pm.repo, status: 'NOT LOADED', badgeClass: 'neutral', score: 'Not loaded', rows: pm.rows };
      }
      var ps = c21Planes && c21Planes[pm.key] ? c21Planes[pm.key] : null;
      var b = planeBuckets[pm.key];
      var passN = ps && numOrNull(ps.pass) !== null ? ps.pass : b.pass;
      var warnN = ps && numOrNull(ps.warn) !== null ? ps.warn : b.warn;
      var gapN = ps && numOrNull(ps.gap) !== null ? ps.gap : b.gap;
      var tot = passN + warnN + gapN;
      var scoreText = 'N/A';
      if (ps) {
        scoreText = ps.score !== null && ps.score !== undefined ? (Math.round(Number(ps.score) * 100) + '%') : 'N/A';
      } else if (tot > 0) {
        scoreText = Math.round(((passN + 0.5 * warnN) / tot) * 100) + '%';
      }
      var st = gapN > 0 ? 'FAIL' : (warnN > 0 ? 'WARN' : (tot > 0 ? 'PASS' : 'N/A'));
      var bc = gapN > 0 ? 'fail' : (warnN > 0 ? 'warn' : (tot > 0 ? 'pass' : 'neutral'));
      return {
        name: pm.name,
        repo: pm.repo,
        status: st,
        badgeClass: bc,
        score: scoreText,
        rows: pm.rows
      };
    });

    var pillarLabels = {
      reliability: 'Reliability',
      security: 'Security',
      cost: 'Cost Optimization',
      operations: 'Operational Excellence',
      performance: 'Performance Efficiency'
    };
    var pillarsOut = [];
    var pillarSummary = 'Not loaded';
    if (hasC21 && Array.isArray(c21.pillars) && c21.pillars.length > 0) {
      pillarsOut = c21.pillars.map(function (pil) {
        var hasScore = pil.score !== null && pil.score !== undefined && isFinite(Number(pil.score));
        var sc = hasScore ? Math.round(Number(pil.score) * 100) : null;
        return {
          name: pillarLabels[pil.pillar] || String(pil.pillar),
          pct: hasScore ? (sc + '%') : 'N/A',
          widthClass: hasScore ? widthBucket(sc) : 'w-0',
          tone: !hasScore ? 'neutral' : (sc >= 80 ? 'good' : (sc >= 65 ? 'caution' : 'bad'))
        };
      });
      pillarSummary = 'Overall: ' + overallVal + ' ' + overallStatus;
    } else if (hasC21) {
      pillarSummary = 'Overall: ' + overallVal + ' ' + overallStatus;
    } else {
      pillarsOut = [{ name: 'Well-Architected Pillars', pct: 'Not loaded', widthClass: 'w-0', tone: 'neutral' }];
    }

    var findingsOut = [];
    if (!hasC21) {
      findingsOut = [{ sev: 'NOT LOADED', badgeClass: 'neutral', check: 'C21 assessment', text: 'Load C21 assessment JSON to view evaluated findings.' }];
    } else {
      var nonPass = results.filter(function (r) { return r && r.outcome !== 'pass' && r.outcome !== 'not-applicable'; });
      var listToRender = nonPass.length > 0 ? nonPass : results.filter(function (r) { return r && r.outcome !== 'not-applicable'; }).slice(0, 4);
      if (listToRender.length === 0) {
        findingsOut = [{ sev: 'N/A', badgeClass: 'neutral', check: 'C21 assessment', text: 'No applicable checks evaluated.' }];
      } else {
        findingsOut = listToRender.slice(0, 6).map(function (r) {
          var out = String(r.outcome || 'unknown').toUpperCase();
          var bc = (out === 'GAP' || out === 'FAIL') ? 'fail' : (out === 'WARN' ? 'warn' : (out === 'PASS' ? 'pass' : 'neutral'));
          var plane = classifyPlaneFromCheck(r);
          var details = ['Facts evaluated: ' + ((Array.isArray(r.facts) && r.facts.length) ? r.facts.join(', ') : 'method check')];
          if (r.inputProvenance) details.push('provenance: ' + r.inputProvenance);
          return {
            sev: out,
            badgeClass: bc,
            check: 'avd-' + plane + ' / ' + String(r.check || 'check'),
            text: details.join(' | ')
          };
        });
      }
      var surfacedNa = results.filter(function (r) {
        return r && r.outcome === 'not-applicable' && (r.reason === 'waived' || r.reason === 'not-applicable-declared');
      });
      surfacedNa.forEach(function (r) {
        var plane = classifyPlaneFromCheck(r);
        var isWaived = r.reason === 'waived';
        findingsOut.push({
          sev: isWaived ? 'WAIVED' : 'ATTESTED',
          badgeClass: isWaived ? 'warn' : 'neutral',
          check: 'avd-' + plane + ' / ' + String(r.check || 'check'),
          text: (isWaived ? 'Waived N/A' : 'Attested N/A') + (r.inputProvenance ? (' | provenance: ' + r.inputProvenance) : '')
        });
      });
    }

    var benchSku = 'Not loaded';
    var benchOut = [{ metric: 'Benchmark evidence (C25)', p50: '-', p90: '-', p95: '-', status: 'Not loaded', badgeClass: 'neutral' }];
    if (hasC25) {
      var envObj = c25.environment && typeof c25.environment === 'object' ? c25.environment : null;
      benchSku = envObj && envObj.vmSku ? (String(envObj.vmSku) + (envObj.sampleSessionsBand ? (' / ' + envObj.sampleSessionsBand + ' samples') : '')) : 'C25 benchmark';
      var gate = c25.verdict && c25.verdict.experienceGate ? String(c25.verdict.experienceGate).toUpperCase() : 'PASS';
      var gateClass = gate === 'PASS' ? 'pass' : (gate === 'FAIL' ? 'fail' : (gate === 'WARN' ? 'warn' : 'neutral'));
      if (Array.isArray(c25.metrics)) {
        benchOut = c25.metrics.map(function (m) {
          var st = String(m.status || gate);
          var bc = st === 'PASS' ? 'pass' : (st === 'FAIL' ? 'fail' : 'warn');
          return {
            metric: String(m.name || m.metric || 'Metric'),
            p50: String(m.p50 !== undefined ? m.p50 : '-'),
            p90: String(m.p90 !== undefined ? m.p90 : '-'),
            p95: String(m.p95 !== undefined ? m.p95 : '-'),
            status: st,
            badgeClass: bc
          };
        });
      } else if (c25.metrics && typeof c25.metrics === 'object') {
        benchOut = [];
        Object.keys(c25.metrics).forEach(function (mk) {
          var mv = c25.metrics[mk];
          if (mv && typeof mv === 'object' && !Array.isArray(mv)) {
            benchOut.push({
              metric: mk,
              p50: mv.p50 !== undefined ? String(mv.p50) : '-',
              p90: mv.p90 !== undefined ? String(mv.p90) : '-',
              p95: mv.p95 !== undefined ? String(mv.p95) : '-',
              status: gate,
              badgeClass: gateClass
            });
          } else {
            benchOut.push({
              metric: mk,
              p50: String(mv),
              p90: '-',
              p95: '-',
              status: gate,
              badgeClass: gateClass
            });
          }
        });
        if (!benchOut.length) {
          benchOut = [{ metric: 'No distributions', p50: '-', p90: '-', p95: '-', status: gate, badgeClass: gateClass }];
        }
      }
    }

    var designAnalysis = extractDesignAnalysis(hasC21 ? c21 : null, results);
    var governanceAndIsolation = extractGovernanceAndIsolation(hasC11 ? c11 : null, pools, azureLocal);

    return {
      env: envText,
      collected: collectedText,
      method: methodText,
      pillarSummary: pillarSummary,
      benchSku: benchSku,
      kpis: kpis,
      planes: planesOut,
      pillars: pillarsOut,
      bench: benchOut,
      pools: poolRows,
      azureLocal: azureLocal,
      findings: findingsOut,
      designAnalysis: designAnalysis,
      governanceAndIsolation: governanceAndIsolation
    };
  }

  function extractDesignAnalysis(c21, results) {
    var emptyNa = { total: 0, waived: 0, attested: 0, substituted: 0, structural: 0, other: 0 };
    if (!c21) {
      return { hasData: false, isMixed: false, presetLabel: '', presetDistribution: {}, provisional: false, scopeDigest: '', interrogation: null, scopes: [], constraintResults: [], naBreakdown: emptyNa };
    }
    var rawScopes = Array.isArray(c21.designScopes) ? c21.designScopes : [];
    var kindOrder = { est: 0, sub: 1, hp: 2 };
    var scopes = rawScopes.slice().sort(function (x, y) {
      var kx = kindOrder[x.scopeKind] !== undefined ? kindOrder[x.scopeKind] : 9;
      var ky = kindOrder[y.scopeKind] !== undefined ? kindOrder[y.scopeKind] : 9;
      if (kx !== ky) return kx - ky;
      return String(x.scopeId || '').localeCompare(String(y.scopeId || ''));
    }).map(function (s) {
      var item = {
        scopeId: String(s.scopeId || ''),
        scopeKind: String(s.scopeKind || ''),
        presetLabel: typeof s.presetLabel === 'string' ? s.presetLabel : (typeof s.preset === 'string' ? s.preset : ''),
        isolationClass: typeof s.isolationClass === 'string' ? s.isolationClass : '',
        availabilityClass: typeof s.availabilityClass === 'string' ? s.availabilityClass : '',
        provisional: Boolean(s.provisional || (s.earE5 && s.earE5.provisional))
      };
      if (s.fixedOverheadRatio && typeof s.fixedOverheadRatio === 'object' && !Array.isArray(s.fixedOverheadRatio)) {
        item.fixedOverheadRatio = {
          ratio: numOrNull(s.fixedOverheadRatio.ratio),
          idleMonthlyUsd: numOrNull(s.fixedOverheadRatio.idleMonthlyUsd),
          standing: typeof s.fixedOverheadRatio.standing === 'string' ? s.fixedOverheadRatio.standing : 'prior'
        };
      }
      if (s.earE5 && typeof s.earE5 === 'object' && !Array.isArray(s.earE5)) {
        item.earE5 = {
          score: numOrNull(s.earE5.score),
          coverage: numOrNull(s.earE5.coverage),
          active: numOrNull(s.earE5.active),
          applicable: numOrNull(s.earE5.applicable),
          notApplicable: numOrNull(s.earE5.notApplicable),
          insufficient: Boolean(s.earE5.insufficient),
          provisional: Boolean(s.earE5.provisional),
          standing: typeof s.earE5.standing === 'string' ? s.earE5.standing : 'prior'
        };
      }
      return item;
    });
    var dist = {};
    scopes.forEach(function (sc) {
      if (sc.scopeKind === 'sub' && sc.presetLabel) dist[sc.presetLabel] = (dist[sc.presetLabel] || 0) + 1;
    });
    var subPresets = Object.keys(dist);
    var track = c21.designTrack && typeof c21.designTrack === 'object' ? c21.designTrack : null;
    var estScope = scopes.filter(function (s) { return s.scopeKind === 'est'; })[0] || null;
    var trackPreset = track && typeof track.preset === 'string' ? track.preset : (track && typeof track.presetLabel === 'string' ? track.presetLabel : '');
    var isMixed = trackPreset === 'mixed' || (estScope && estScope.presetLabel === 'mixed') || subPresets.length > 1;
    var presetLabel = isMixed ? 'mixed' : (trackPreset || (estScope ? estScope.presetLabel : '') || (subPresets[0] || ''));
    var constraintResults = Array.isArray(c21.constraintResults) ? c21.constraintResults : [];
    var naBreakdown = { total: 0, waived: 0, attested: 0, substituted: 0, structural: 0, other: 0 };
    (Array.isArray(results) ? results : []).forEach(function (r) {
      if (!r || r.outcome !== 'not-applicable') return;
      naBreakdown.total += 1;
      if (r.reason === 'waived') naBreakdown.waived += 1;
      else if (r.reason === 'not-applicable-declared') naBreakdown.attested += 1;
      else if (r.reason === 'substituted-third-party' || r.reason === 'satisfied-by-alternate') naBreakdown.substituted += 1;
      else if (r.reason === 'not-applicable-structural') naBreakdown.structural += 1;
      else naBreakdown.other += 1;
    });
    var scopeDigest = typeof c21.assessmentScopeDigest === 'string' ? c21.assessmentScopeDigest : (typeof c21.trackFingerprint === 'string' ? c21.trackFingerprint : '');
    var interrogation = c21.interrogation && typeof c21.interrogation === 'object' && !Array.isArray(c21.interrogation) ? c21.interrogation : null;
    var provisional = Boolean(c21.provisional || scopes.some(function (s) { return s.provisional; }));
    var hasData = Boolean(scopes.length > 0 || constraintResults.length > 0 || track || scopeDigest || interrogation || naBreakdown.total > 0);
    return { hasData: hasData, isMixed: isMixed, presetLabel: presetLabel, presetDistribution: dist, provisional: provisional, scopeDigest: scopeDigest, interrogation: interrogation, scopes: scopes, constraintResults: constraintResults, naBreakdown: naBreakdown };
  }

  function extractGovernanceAndIsolation(c11, pools, azureLocal) {
    if (!c11) {
      return { hasData: false, governance: null, isolationEdges: [], vmSkuMixedPools: [], subscribedSkus: [], azureLocal: null };
    }
    var gov = c11.governance && typeof c11.governance === 'object' && !Array.isArray(c11.governance) ? {
      requiredTagKeysChecked: numOrNull(c11.governance.requiredTagKeysChecked),
      resourcesMissingRequiredTags: numOrNull(c11.governance.resourcesMissingRequiredTags),
      resourcesTotalForTagging: numOrNull(c11.governance.resourcesTotalForTagging),
      tagCompliancePercent: numOrNull(c11.governance.tagCompliancePercent)
    } : null;
    var edges = Array.isArray(c11.isolationEdges) ? c11.isolationEdges.filter(function (e) { return e && typeof e === 'object'; }).map(function (e) {
      return { scopeId: String(e.scopeId || ''), sharedWithScopeId: String(e.sharedWithScopeId || ''), surface: String(e.surface || '') };
    }) : [];
    var vmSkuMixedPools = (Array.isArray(pools) ? pools : []).filter(function (hp) {
      return hp && hp.sessionHosts && typeof hp.sessionHosts.vmSkuMixed === 'boolean';
    }).map(function (hp) {
      return { id: String(hp.id || 'pool'), mixed: hp.sessionHosts.vmSkuMixed };
    });
    var subscribedSkus = [];
    if (c11.entra && c11.entra.subscribedSkus && typeof c11.entra.subscribedSkus === 'object' && !Array.isArray(c11.entra.subscribedSkus)) {
      Object.keys(c11.entra.subscribedSkus).sort().forEach(function (k) {
        var cnt = numOrNull(c11.entra.subscribedSkus[k]);
        if (cnt !== null) subscribedSkus.push({ sku: k, count: cnt });
      });
    }
    var hasData = Boolean(gov || edges.length > 0 || vmSkuMixedPools.length > 0 || subscribedSkus.length > 0 || azureLocal);
    return { hasData: hasData, governance: gov, isolationEdges: edges, vmSkuMixedPools: vmSkuMixedPools, subscribedSkus: subscribedSkus, azureLocal: azureLocal || null };
  }

  PRESETS.sandbox = buildDashboardFromContracts(SANDBOX_C11_FIXTURE, SANDBOX_C21_FIXTURE, null, 'lab');
  PRESETS.mixed = buildDashboardFromContracts(MIXED_C11_FIXTURE, MIXED_C21_FIXTURE, null, 'mixed-estate');

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function renderPreset(data) {
    document.getElementById('chip-env').textContent = data.env;
    document.getElementById('chip-collected').textContent = data.collected;
    document.getElementById('chip-method').textContent = data.method;
    document.getElementById('pillar-summary').textContent = data.pillarSummary;
    document.getElementById('bench-sku').textContent = data.benchSku;

    var kpiGrid = document.getElementById('kpi-grid');
    clear(kpiGrid);
    data.kpis.forEach(function (k) {
      var card = el('div', 'kpi');
      var head = el('div', 'kpi-head');
      head.appendChild(el('span', 'kpi-label', k.label));
      head.appendChild(el('span', 'badge ' + k.badgeClass, k.badge));
      card.appendChild(head);
      card.appendChild(el('div', 'kpi-val', k.val));
      card.appendChild(el('div', 'kpi-sub', k.sub));
      kpiGrid.appendChild(card);
    });

    var planeGrid = document.getElementById('plane-grid');
    clear(planeGrid);
    data.planes.forEach(function (p) {
      var card = el('div', 'plane');
      var top = el('div', 'plane-top');
      var left = el('div', '');
      left.appendChild(el('h3', 'plane-title', p.name));
      left.appendChild(el('div', 'plane-repo', p.repo));
      top.appendChild(left);
      top.appendChild(el('span', 'badge ' + p.badgeClass, p.status));
      card.appendChild(top);
      card.appendChild(el('div', 'plane-score', p.score));
      var rows = el('div', 'plane-rows');
      p.rows.forEach(function (r) {
        var row = el('div', 'plane-row');
        row.appendChild(el('span', '', r[0]));
        row.appendChild(el('strong', '', r[1]));
        rows.appendChild(row);
      });
      card.appendChild(rows);
      planeGrid.appendChild(card);
    });

    var pillarList = document.getElementById('pillar-list');
    clear(pillarList);
    data.pillars.forEach(function (pil) {
      var wrap = el('div', '');
      var top = el('div', 'pillar-top');
      top.appendChild(el('strong', '', pil.name));
      top.appendChild(el('span', '', pil.pct));
      wrap.appendChild(top);
      var bar = el('div', 'meter-bar');
      bar.appendChild(el('div', 'meter-fill ' + pil.tone + ' ' + pil.widthClass));
      wrap.appendChild(bar);
      pillarList.appendChild(wrap);
    });

    var benchTbody = document.getElementById('bench-tbody');
    clear(benchTbody);
    data.bench.forEach(function (b) {
      var tr = el('tr', '');
      tr.appendChild(el('td', '', b.metric));
      tr.appendChild(el('td', 'mono', b.p50));
      tr.appendChild(el('td', 'mono', b.p90));
      tr.appendChild(el('td', 'mono', b.p95));
      var tdBadge = el('td', '');
      tdBadge.appendChild(el('span', 'badge ' + b.badgeClass, b.status));
      tr.appendChild(tdBadge);
      benchTbody.appendChild(tr);
    });

    var poolsTbody = document.getElementById('pools-tbody');
    clear(poolsTbody);
    data.pools.forEach(function (pool) {
      var tr = el('tr', '');
      var tdId = el('td', 'mono', pool.id);
      if (pool.hostPlacement) {
        tdId.appendChild(document.createTextNode(' '));
        tdId.appendChild(el('span', 'badge ' + (pool.placementBadgeClass || 'neutral'), pool.hostPlacement));
      }
      tr.appendChild(tdId);
      tr.appendChild(el('td', '', pool.type));
      tr.appendChild(el('td', 'mono', pool.hosts));
      tr.appendChild(el('td', 'mono', pool.sessions));
      tr.appendChild(el('td', '', pool.posture));
      poolsTbody.appendChild(tr);
    });

    var findingsTbody = document.getElementById('findings-tbody');
    clear(findingsTbody);
    data.findings.forEach(function (f) {
      var tr = el('tr', '');
      var tdSev = el('td', '');
      tdSev.appendChild(el('span', 'badge ' + f.badgeClass, f.sev));
      tr.appendChild(tdSev);
      tr.appendChild(el('td', 'mono', f.check));
      tr.appendChild(el('td', '', f.text));
      findingsTbody.appendChild(tr);
    });

    renderDesignSection(data.designAnalysis);
    renderGovernanceSection(data.governanceAndIsolation);
  }

  function renderDesignSection(da) {
    var sec = document.getElementById('design-section');
    if (!sec) return;
    if (!da || !da.hasData) {
      sec.classList.add('hidden');
      return;
    }
    sec.classList.remove('hidden');
    var chips = document.getElementById('design-chips');
    clear(chips);
    if (da.isMixed) {
      var distParts = Object.keys(da.presetDistribution).map(function (k) { return da.presetDistribution[k] + ' ' + k; });
      chips.appendChild(el('span', 'badge warn', distParts.length ? ('Mixed (' + distParts.join(', ') + ')') : 'Mixed estate'));
    } else if (da.presetLabel) {
      chips.appendChild(el('span', 'chip', 'track: ' + da.presetLabel));
    }
    if (da.provisional) chips.appendChild(el('span', 'badge warn', 'Provisional'));
    if (da.interrogation) {
      if (da.interrogation.status === 'unsupported-environment') chips.appendChild(el('span', 'badge fail', 'Unsupported environment'));
      else if (da.interrogation.status) chips.appendChild(el('span', 'chip', 'interrogation: ' + da.interrogation.status));
      if (da.interrogation.costGuardOutcome) chips.appendChild(el('span', 'chip', 'cost guard: ' + da.interrogation.costGuardOutcome));
    }
    if (da.scopeDigest) {
      var shortDigest = da.scopeDigest.length > 19 ? (da.scopeDigest.slice(0, 19) + '...') : da.scopeDigest;
      var dChip = el('span', 'chip mono', 'digest: ' + shortDigest);
      dChip.title = da.scopeDigest;
      chips.appendChild(dChip);
    }
    if (da.naBreakdown && da.naBreakdown.total > 0) {
      var naParts = [];
      if (da.naBreakdown.waived) naParts.push(da.naBreakdown.waived + ' waived');
      if (da.naBreakdown.attested) naParts.push(da.naBreakdown.attested + ' attested');
      if (da.naBreakdown.substituted) naParts.push(da.naBreakdown.substituted + ' substituted');
      if (da.naBreakdown.structural) naParts.push(da.naBreakdown.structural + ' structural');
      if (da.naBreakdown.other) naParts.push(da.naBreakdown.other + ' other');
      chips.appendChild(el('span', 'badge neutral', da.naBreakdown.total + ' N/A (' + naParts.join(', ') + ')'));
    }

    var scopeGrid = document.getElementById('scope-grid');
    clear(scopeGrid);
    da.scopes.forEach(function (sc) {
      var card = el('div', 'scope-card');
      var top = el('div', 'scope-top');
      top.appendChild(el('code', '', sc.scopeId));
      top.appendChild(el('span', 'badge neutral', sc.scopeKind));
      card.appendChild(top);
      var meta = [];
      if (sc.presetLabel) meta.push('preset: ' + sc.presetLabel);
      if (sc.isolationClass) meta.push('isolation: ' + sc.isolationClass);
      if (sc.availabilityClass) meta.push('availability: ' + sc.availabilityClass);
      if (meta.length) card.appendChild(el('div', 'scope-meta', meta.join(' | ')));
      if (sc.provisional) card.appendChild(el('span', 'badge warn', 'provisional'));
      if (sc.earE5) {
        var ed = el('details', 'prior-metrics');
        ed.appendChild(el('summary', '', 'Uncalibrated prior metrics (prior)'));
        var ePct = sc.earE5.insufficient ? 'Insufficient (<4 applicable)' : (sc.earE5.score !== null ? (Math.round(sc.earE5.score * 100) + '%') : 'N/A');
        var eCov = sc.earE5.coverage !== null ? (Math.round(sc.earE5.coverage * 100) + '%') : 'N/A';
        var eCnt = sc.earE5.active !== null && sc.earE5.applicable !== null ? (sc.earE5.active + '/' + sc.earE5.applicable) : 'n/a';
        ed.appendChild(el('div', 'prior-row', 'EAR_E5: ' + ePct + ' (' + eCnt + ', coverage ' + eCov + ')'));
        var eFlags = ['standing: ' + sc.earE5.standing + ' (uncalibrated)'];
        if (sc.earE5.provisional) eFlags.push('provisional');
        if (sc.earE5.insufficient) eFlags.push('insufficient');
        ed.appendChild(el('div', 'prior-note', eFlags.join(' | ')));
        card.appendChild(ed);
      }
      if (sc.fixedOverheadRatio) {
        var fd = el('details', 'prior-metrics');
        fd.appendChild(el('summary', '', 'Uncalibrated prior metrics (prior)'));
        var fPct = sc.fixedOverheadRatio.ratio !== null ? (Math.round(sc.fixedOverheadRatio.ratio * 100) + '%') : 'N/A';
        var fIdle = sc.fixedOverheadRatio.idleMonthlyUsd !== null ? ('$' + sc.fixedOverheadRatio.idleMonthlyUsd.toFixed(0) + '/mo') : 'N/A';
        fd.appendChild(el('div', 'prior-row', 'FOR: ' + fPct + ' (idle fixed: ' + fIdle + ')'));
        fd.appendChild(el('div', 'prior-note', 'standing: ' + sc.fixedOverheadRatio.standing + ' (uncalibrated)'));
        card.appendChild(fd);
      }
      scopeGrid.appendChild(card);
    });

    var cWrap = document.getElementById('constraints-wrap');
    var cTbody = document.getElementById('constraints-tbody');
    clear(cTbody);
    if (!da.constraintResults.length) {
      cWrap.classList.add('hidden');
      return;
    }
    cWrap.classList.remove('hidden');
    da.constraintResults.forEach(function (cr) {
      var tr = el('tr', '');
      tr.appendChild(el('td', 'mono', cr.ruleId || ''));
      tr.appendChild(el('td', 'mono', cr.scopeId || ''));
      var out = String(cr.outcome || 'unresolved');
      var bc = out === 'allowed' ? 'pass' : ((out === 'blocked' || out === 'violation') ? 'fail' : 'warn');
      var tdOut = el('td', '');
      tdOut.appendChild(el('span', 'badge ' + bc, out));
      tr.appendChild(tdOut);
      var detail = [cr.class || '', Array.isArray(cr.resolutions) && cr.resolutions.length ? cr.resolutions.join(', ') : ''].filter(Boolean).join(' - ');
      tr.appendChild(el('td', '', detail || (cr.waivable ? 'waivable' : '-')));
      cTbody.appendChild(tr);
    });
  }

  function renderGovernanceSection(gi) {
    var sec = document.getElementById('governance-section');
    if (!sec) return;
    if (!gi || !gi.hasData) {
      sec.classList.add('hidden');
      return;
    }
    sec.classList.remove('hidden');
    var govCard = document.getElementById('governance-card');
    clear(govCard);
    govCard.appendChild(el('h3', '', 'Presence-only Tag Governance'));
    if (gi.governance) {
      var g = gi.governance;
      var rows = [
        ['Required tag keys checked', g.requiredTagKeysChecked !== null ? String(g.requiredTagKeysChecked) : 'Not assessed'],
        ['Resources missing tags', g.resourcesMissingRequiredTags !== null ? String(g.resourcesMissingRequiredTags) : 'Not assessed'],
        ['Resources evaluated', g.resourcesTotalForTagging !== null ? String(g.resourcesTotalForTagging) : 'Not assessed'],
        ['Compliance', g.tagCompliancePercent !== null ? (g.tagCompliancePercent + '%') : 'Not assessed']
      ];
      var list = el('div', 'plane-rows');
      rows.forEach(function (r) {
        var row = el('div', 'plane-row');
        row.appendChild(el('span', '', r[0]));
        row.appendChild(el('strong', '', r[1]));
        list.appendChild(row);
      });
      govCard.appendChild(list);
      govCard.appendChild(el('p', 'gov-note', 'Presence-only counts; zero raw tag keys or values retained.'));
    } else {
      govCard.appendChild(el('p', 'gov-note', 'No C37 governance tag summary in this C11 snapshot.'));
    }

    var isoTbody = document.getElementById('isolation-tbody');
    clear(isoTbody);
    if (gi.isolationEdges.length) {
      gi.isolationEdges.forEach(function (edge) {
        var tr = el('tr', '');
        tr.appendChild(el('td', 'mono', edge.scopeId));
        tr.appendChild(el('td', 'mono', edge.sharedWithScopeId));
        tr.appendChild(el('td', 'mono', edge.surface));
        isoTbody.appendChild(tr);
      });
    } else {
      var trEmpty = el('tr', '');
      var tdEmpty = el('td', '', 'No cross-scope isolation edges reported.');
      tdEmpty.colSpan = 3;
      trEmpty.appendChild(tdEmpty);
      isoTbody.appendChild(trEmpty);
    }

    var sigCard = document.getElementById('signals-card');
    clear(sigCard);
    sigCard.appendChild(el('h3', '', 'Collector Signals'));
    var sigRows = el('div', 'plane-rows');
    if (gi.subscribedSkus.length) {
      gi.subscribedSkus.forEach(function (item) {
        var row = el('div', 'plane-row');
        row.appendChild(el('span', 'mono', item.sku));
        row.appendChild(el('strong', '', String(item.count)));
        sigRows.appendChild(row);
      });
    } else {
      var noSku = el('div', 'plane-row');
      noSku.appendChild(el('span', '', 'Subscribed SKUs'));
      noSku.appendChild(el('strong', '', 'Not reported'));
      sigRows.appendChild(noSku);
    }
    gi.vmSkuMixedPools.forEach(function (hp) {
      var row = el('div', 'plane-row');
      row.appendChild(el('span', 'mono', hp.id + ' VM SKUs'));
      row.appendChild(el('strong', '', hp.mixed ? 'Mixed' : 'Uniform'));
      sigRows.appendChild(row);
    });
    if (gi.azureLocal) {
      var azlItems = [
        ['Azure Local clusters', String(gi.azureLocal.clusters !== null ? gi.azureLocal.clusters : 0)],
        ['Clusters 23H2+', String(gi.azureLocal.clustersRegistered23h2Plus !== null ? gi.azureLocal.clustersRegistered23h2Plus : 0)],
        ['Custom locations', String(gi.azureLocal.customLocations !== null ? gi.azureLocal.customLocations : 0)],
        ['Azure Local VMIs', String(gi.azureLocal.vmInstances !== null ? gi.azureLocal.vmInstances : 0)],
        ['Arc agents connected', String(gi.azureLocal.connectedMachineAgentConnected !== null ? gi.azureLocal.connectedMachineAgentConnected : 0)]
      ];
      azlItems.forEach(function (item) {
        var row = el('div', 'plane-row');
        row.appendChild(el('span', '', item[0]));
        row.appendChild(el('strong', '', item[1]));
        sigRows.appendChild(row);
      });
    }
    sigCard.appendChild(sigRows);
  }

  var loadedContracts = { c11: null, c21: null, c25: null };

  function validateStatusBundle(bundle) {
    var keys = Object.getOwnPropertyNames(bundle);
    for (var i = 0; i < keys.length; i += 1) {
      if (BUNDLE_KEYS.indexOf(keys[i]) < 0) {
        throw new Error('Status bundle contains unsupported property "' + keys[i] + '".');
      }
    }
    if (bundle.facts !== undefined && bundle.facts !== null) {
      if (typeof bundle.facts !== 'object' || Array.isArray(bundle.facts) || bundle.facts.schema !== 'avd-current-state-facts/v1') {
        throw new Error('Status bundle facts must match avd-current-state-facts/v1.');
      }
    }
    if (bundle.assessment !== undefined && bundle.assessment !== null) {
      if (typeof bundle.assessment !== 'object' || Array.isArray(bundle.assessment) || (bundle.assessment.schema !== 'avd-assessment/v1' && bundle.assessment.schema !== 'avd-assessment/v2')) {
        throw new Error('Status bundle assessment must match avd-assessment/v1 or v2.');
      }
    }
    if (bundle.benchmark !== undefined && bundle.benchmark !== null) {
      if (typeof bundle.benchmark !== 'object' || Array.isArray(bundle.benchmark) || bundle.benchmark.schema !== 'avd-benchmark-result/v2') {
        throw new Error('Status bundle benchmark must match avd-benchmark-result/v2.');
      }
    }
  }

  function classifyAndAssignContract(json, targetState) {
    if (!json || typeof json !== 'object' || Array.isArray(json)) {
      throw new Error('Uploaded status JSON must be an object.');
    }
    assertSafeJsonStructure(json, MAX_JSON_DEPTH);
    var schema = String(json.schema || json.schemaVersion || '');
    if (schema === 'avd-current-state-facts/v1') {
      targetState.c11 = json;
      return;
    }
    if (schema === 'avd-assessment/v1' || schema === 'avd-assessment/v2') {
      targetState.c21 = json;
      return;
    }
    if (schema === 'avd-benchmark-result/v2') {
      targetState.c25 = json;
      return;
    }
    if (schema === 'avd-status-bundle/v1') {
      validateStatusBundle(json);
      targetState.c11 = json.facts || null;
      targetState.c21 = json.assessment || null;
      targetState.c25 = json.benchmark || null;
      return;
    }
    throw new Error('Unsupported schema "' + (schema || '(missing)') + '". Expected C11, C21, C25, or avd-status-bundle/v1.');
  }

  function ingestJsonObject(json, fileName, store) {
    var stateRef = store || loadedContracts;
    classifyAndAssignContract(json, stateRef);
    return buildDashboardFromContracts(stateRef.c11, stateRef.c21, stateRef.c25, fileName);
  }

  function ingestJsonText(text, fileName, store) {
    var parsed = parseSafeJson(text, STATUS_MAX_BYTES);
    return ingestJsonObject(parsed, fileName, store);
  }

  function selectElementText(node) {
    if (!node || typeof document === 'undefined' || typeof window === 'undefined') return;
    var range = document.createRange();
    range.selectNodeContents(node);
    var sel = window.getSelection();
    if (sel) {
      sel.removeAllRanges();
      sel.addRange(range);
    }
  }

  function initDom() {
    document.querySelectorAll('input[name="preset"]').forEach(function (radio) {
      radio.addEventListener('change', function (e) {
        var key = e.target.value;
        if (PRESETS[key]) renderPreset(PRESETS[key]);
      });
    });

    function setActiveView(v) {
      document.getElementById('tab-estate').classList.toggle('hidden', v !== 'estate');
      document.getElementById('tab-buddy').classList.toggle('hidden', v !== 'buddy');
      document.getElementById('tab-automation').classList.toggle('hidden', v !== 'automation');
      document.querySelectorAll('.wz-list button.step').forEach(function (btn) {
        if (btn.getAttribute('data-view') === v) btn.setAttribute('aria-current', 'step');
        else btn.removeAttribute('aria-current');
      });
      document.querySelectorAll('.wz-progress button.seg').forEach(function (seg) {
        var active = seg.getAttribute('data-view') === v;
        seg.classList.toggle('current', active);
        var phase = seg.closest('.phase');
        if (phase) phase.classList.toggle('now', active);
      });
    }

    document.querySelectorAll('.wz-list button.step, .wz-progress button.seg').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var v = btn.getAttribute('data-view');
        if (v) setActiveView(v);
      });
    });

    var copyAutoBtn = document.getElementById('copy-automation-btn');
    if (copyAutoBtn) {
      copyAutoBtn.addEventListener('click', function () {
        var cmd = document.getElementById('automation-cmd');
        if (!cmd) return;
        var orig = copyAutoBtn.textContent;
        var done = function () {
          copyAutoBtn.textContent = 'Copied';
          setTimeout(function () { copyAutoBtn.textContent = orig; }, 1500);
        };
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(cmd.textContent || '').then(done, function () { selectElementText(cmd); });
        } else {
          selectElementText(cmd);
        }
      });
    }

    document.querySelectorAll('input[name="buddy-ver"]').forEach(function (radio) {
      radio.addEventListener('change', function (e) {
        var isV2 = e.target.value === 'v2';
        document.getElementById('buddy-phase-d').classList.toggle('hidden', !isV2);
        var badge = document.getElementById('buddy-mode-badge');
        badge.textContent = isV2 ? 'Phase D (Post-v1)' : 'v1 (Phases A-B)';
      });
    });

    var testBtn = document.getElementById('load-sandbox-bundle-btn');
    if (testBtn) {
      testBtn.addEventListener('click', function () {
        loadedContracts.c11 = SANDBOX_C11_FIXTURE;
        loadedContracts.c21 = SANDBOX_C21_FIXTURE;
        loadedContracts.c25 = null;
        var built = buildDashboardFromContracts(SANDBOX_C11_FIXTURE, SANDBOX_C21_FIXTURE, null, 'lab C11+C21');
        renderPreset(built);
        var sbRadio = document.querySelector('input[name="preset"][value="sandbox"]');
        if (sbRadio) sbRadio.checked = true;
        document.getElementById('drop-status').textContent = 'Parsed live C11 (avd-current-state-facts/v1) + C21 (avd-assessment/v2) bundle in browser memory.';
      });
    }

    var fileInput = document.getElementById('json-file');
    if (fileInput) {
      fileInput.addEventListener('change', function (e) {
        var files = e.target.files ? Array.prototype.slice.call(e.target.files) : [];
        if (!files.length) return;
        loadedContracts = { c11: null, c21: null, c25: null };
        var names = [];
        files.forEach(function (f) {
          if (f.size > STATUS_MAX_BYTES) {
            document.getElementById('drop-status').textContent = 'Rejected ' + f.name + ': exceeds 2 MB limit.';
            return;
          }
          var reader = new FileReader();
          reader.onload = function () {
            try {
              var built = ingestJsonText(String(reader.result || ''), names.concat([f.name]).join(' + '), loadedContracts);
              names.push(f.name);
              renderPreset(built);
              document.getElementById('drop-status').textContent = 'Loaded ' + names.join(' + ') + ' in browser memory.';
            } catch (err) {
              document.getElementById('drop-status').textContent = 'Could not parse ' + f.name + ': ' + err.message;
            }
          };
          reader.readAsText(f);
        });
      });
    }

    renderPreset(PRESETS.healthy);
  }

  if (typeof document !== 'undefined') initDom();

  return {
    STATUS_MAX_BYTES: STATUS_MAX_BYTES,
    MAX_JSON_DEPTH: MAX_JSON_DEPTH,
    SANDBOX_C11_FIXTURE: SANDBOX_C11_FIXTURE,
    SANDBOX_C21_FIXTURE: SANDBOX_C21_FIXTURE,
    MIXED_C11_FIXTURE: MIXED_C11_FIXTURE,
    MIXED_C21_FIXTURE: MIXED_C21_FIXTURE,
    PRESETS: PRESETS,
    parseSafeJson: parseSafeJson,
    assertSafeJsonStructure: assertSafeJsonStructure,
    buildDashboardFromContracts: buildDashboardFromContracts,
    ingestJsonObject: ingestJsonObject,
    ingestJsonText: ingestJsonText
  };
});
