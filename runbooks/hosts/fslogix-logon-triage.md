---
id: hosts.fslogix-logon-triage
version: 1
title: FSLogix container and logon phase triage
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
  - id: phases
    kql: wvd-logon-phases-24h
  - id: fslogixevents
    kql: wvd-fslogix-rds-events-24h
  - id: perf
    kql: wvd-host-perf-pressure-24h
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
    description: Verify AMA coverage, LA _LogOperation OverQuota, and 2-tier WVD/Perf/Event readiness.
  - layer: 2
    name: logon-phase-and-vhdx-triage
    description: Check WVDCheckpoints logon phases, FSLogix/RDS EventID lock/attach errors, and Perf disk pressure.
  - layer: 3
    name: corroborated-c25-triage
    description: Corroborate profile load and disk latency against C25 envelopes; never solo-investigate on C25 alone.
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
  - fact: fslogixAttachErrors
    from: fslogixevents
    measure: sum:EventCount
    op: eq
    value: 0
    onFail: investigate
  - fact: logonP95Ms
    from: phases
    measure: max:ElapsedP95Ms
    op: le
    value: 15000
    onFail: investigate
evidence:
  - c11.hostPool.sessionHosts.staleHeartbeat
  - c11.insights.timeToConnectP95
  - c11.insights.fslogixReadIopsP95
  - c11.intune.fslogixProfileConfigured
  - c11.hostPool.vmSizes
  - c11.hostPool.sessionHosts.osDiskTypes
cites:
  - avd-ops/avd-second-brain@f59a1c5207f89ba71f4752fe2a52a091ca6fd376:docs/knowledge/operations/README.md#diagnosing
  - https://learn.microsoft.com/fslogix/troubleshooting-events-logs-diagnostics
budget: {tokensUsd: 0.50}
---
# FSLogix container and logon phase triage

**What it checks.** Three-layer FSLogix VHDX attach, RDS diagnostic event, and logon phase latency triage:

1. **Layer 1 (Coverage, readiness & quota).** Checks AMA heartbeat coverage (`wvd-ama-heartbeat-coverage-24h`) and `_LogOperation` `OverQuota` (`wvd-la-overquota-24h`). If `Perf` or `Event` is missing while `WVD*` is available, readiness degrades to `wvd-only` so `WVDCheckpoints` logon phase triage still runs while host Perf/Event checks report `degraded`/`unknown`.
2. **Layer 2 (FSLogix & logon phases).** Inspects aggregate `WVDCheckpoints` logon phases (`wvd-logon-phases-24h`), structured FSLogix/RDS `Event` counts (`wvd-fslogix-rds-events-24h`, dropping raw `RenderedDescription` and `EventData` from LLM egress), and host CPU/disk pressure (`wvd-host-perf-pressure-24h`).
3. **Layer 3 (`C25` corroboration & deterministic card).** Corroborates profile-load and storage-latency anomalies against `measured`/`replicated` `C25` envelopes and renders a deterministic zero-LLM logon waterfall when offline or capped.

**Privacy & R17.** Runs strictly `read-only` (`schedule` provenance, `findingOnly: true`). Never writes host, user, or resource names into job summaries or GitHub issues.
