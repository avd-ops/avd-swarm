# Lean AVD Monitoring Reference Templates

> Personal research project, not for production, provided as is; not affiliated with the author's employer or Microsoft.

This folder ships the pinned, read-only reference **Lean AVD Data Collection Rule (DCR)** template ([`lean-avd-dcr.bicep`](lean-avd-dcr.bicep)) for later `avd-landing-zone` adoption alongside the AMBA-aligned AVD alert rules in [`../alert-path/amba-avd-alerts.bicep`](../alert-path/amba-avd-alerts.bicep).

`avd-swarm` remains strictly read-only and never deploys session hosts, host pools, or estate write RBAC.

## Upstream Commit Pins

- `microsoft/Application-Insights-Workbooks@1f382f0a5138ab55be8b7cfb3d81c92ed10959df` — AVD Insights DCR counter and KQL patterns (`Workbooks/Windows Virtual Desktop/`).
- `Azure/azure-monitor-baseline-alerts@3c1180e84e0456ae5174a1147e4422c5502964e6` — Azure Monitor Baseline Alerts (AMBA) rules for `Microsoft.DesktopVirtualization/hostPools` and session host VMs.
- `microsoft/AzureMonitorCommunity@cd43026ede6e873754e747b5fead43d7e0370ed6` — Log Analytics `Usage` ingestion audit detector pattern (`catalog/kql/wvd-la-ingestion-audit-7d.kql`).

## What `lean-avd-dcr.bicep` Collects (and Excludes)

1. **Analytics-tier streams only (`Microsoft-Perf`, `Microsoft-Event`):** Zero Basic or Auxiliary log streams are configured.
2. **Scoped `Perf` counters (default `60s`, configurable `60..300s`):**
   - `\\User Input Delay per Session(*)\\Max Input Delay`
   - `\\Processor(_Total)\\% Processor Time`
   - `\\System\\Processor Queue Length`
   - `\\Memory\\Available MBytes`
   - `\\LogicalDisk(*)\\Avg. Disk sec/Read` and `Avg. Disk sec/Write`
   - High-cardinality `\\User Input Delay per Process(*)\\Max Input Delay` stays disabled unless `enablePerProcessInputDelay = true`.
3. **Scoped `Event` XPath filters (Warning/Error/Critical only — `Level=1 or Level=2 or Level=3`):**
   - `Microsoft-FSLogix-Apps/Operational`
   - `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`
   - `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin`
   - Omits verbose Informational (`Level=4`) and wildcard `System!*` / `Application!*` streams.

## Cost Discipline (`<= $1.00/mo` Standing Target)

- Deploying `lean-avd-dcr.bicep` itself carries `$0.00/mo` standing charge; Log Analytics ingestion bills only when session hosts are associated with an active Log Analytics workspace (`PerGB2018` after the billing account's shared `5 GB/mo` free grant).
- In `../alert-path/amba-avd-alerts.bicep`, Activity Log and Service Health alerts are enabled by default (`$0.00/mo`), VM Metric alerts are opt-in on non-empty `sessionHostVmResourceIds`, and Log Search rules default to disabled with `PT15M` minimum evaluation frequency (`$0.50/mo` per rule; `PT5M` and `PT10M` are disallowed).
