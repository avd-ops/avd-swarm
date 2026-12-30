---
id: hosts.connection-quality-baseline
version: 1
title: Connection quality and 28-day rolling baseline
trigger:
  schedule: "45 6 * * 1-5"  # 06:45 UTC on weekdays
  runMode: read-only
runMode: read-only
timeoutMinutes: 5
agent: hosts
reads:
  - id: ama
    kql: wvd-ama-heartbeat-coverage-24h
  - id: overquota
    kql: wvd-la-overquota-24h
  - id: canary
    kql: wvd-canary-ghost-trap-check-24h
  - id: transport
    kql: wvd-transport-summary-by-pool-24h
  - id: rtt
    kql: wvd-connection-transport-rtt-24h
  - id: baseline28d
    kql: wvd-connection-quality-28d
  - id: inputdelay
    kql: wvd-host-input-delay-24h
readiness:
  tier1Tables: [WVDConnections, WVDCheckpoints, WVDErrors, Perf, Event]
  tier2Tables: [WVDConnections, WVDCheckpoints, WVDErrors]
  degradedMode: wvd-only
baseline:
  minDays: 28
  binMinutes: 60
  anomalyThreshold: 3.0
  minSamples: 30
  fdrAlpha: 0.05
c25:
  enabled: true
  neverSoloInvestigate: true
  requiredMaturity: [measured, replicated]
layers:
  - layer: 1
    name: coverage-readiness-quota
    description: Verify AMA coverage, LA _LogOperation OverQuota, and Ghost Trap exclusion before scoring clear.
  - layer: 2
    name: self-baseline-and-fdr
    description: Evaluate >=28d series_decompose_anomalies bins with Type-7 quantiles and BH FDR control.
  - layer: 3
    name: corroborated-c25-triage
    description: Corroborate self-baseline anomalies against measured/replicated C25 envelopes; never solo-investigate on C25 alone.
expect:
  - fact: silentAmaHosts
    from: ama
    measure: sum:SilentAma
    op: eq
    value: 0
    onFail: report
  - fact: overQuotaEvents
    from: overquota
    measure: sum:OverQuotaEvents
    op: eq
    value: 0
    onFail: report
  - fact: baselineAnomalyHosts
    from: baseline28d
    measure: sum:AnomalyFlag
    op: eq
    value: 0
    onFail: investigate
  - fact: inputDelayP95Ms
    from: inputdelay
    measure: max:P95DelayMs
    op: le
    value: 200
    onFail: investigate
evidence:
  - c11.hostPool.sessionHosts.status
  - c11.hostPool.sessionHosts.staleHeartbeat
  - c11.insights.rttP95
  - c11.insights.inputDelayP95
  - c11.logAnalytics.quotaSaturatedEvents
  - c11.monitoring.ghostTrapCount
cites:
  - avd-ops/avd-second-brain@f59a1c5207f89ba71f4752fe2a52a091ca6fd376:docs/knowledge/operations/README.md#diagnosing
  - https://learn.microsoft.com/azure/virtual-desktop/troubleshoot-azure-monitor
budget: {tokensUsd: 0.50}
---
# Connection quality and 28-day rolling baseline

**What it checks.** Three-layer connection quality and input-delay triage across session host pools:

1. **Layer 1 (Coverage, readiness & quota).** Verifies AMA heartbeat coverage (`wvd-ama-heartbeat-coverage-24h`), Log Analytics `_LogOperation` `OverQuota` saturation (`wvd-la-overquota-24h`), and Ghost Trap canary exclusion (`wvd-canary-ghost-trap-check-24h`). Missing `Perf`/`Event` telemetry downgrades readiness to `wvd-only` (`degraded`) instead of scoring `clear`. Any `truncated: true` or `OverQuota` result blocks both `clear` and full RCA.
2. **Layer 2 (Statistical self-baseline & FDR).** Evaluates pre-aggregated `>= 28` day bins (`wvd-connection-quality-28d`) with Type-7 exact quantiles, censored-bin suppression, and Benjamini-Hochberg FDR control. Cold starts (`< 28` days) return `unknown`/`insufficient` and never fail.
3. **Layer 3 (`C25` corroboration & deterministic card).** Compares observed RTT/input-delay p50/p95 against `measured`/`replicated` `C25` benchmark envelopes sharing `vmSku`, `osImage`, `osDiskType`, `profileStorageSku`, `region`, `TransportType`, and `instrumentDelta`. `C25` alone never triggers `onFail: investigate`.

**Privacy & R17.** Output uses opaque handles and aggregate counts only. Job summaries and GitHub issues never print host, user, or resource names.
