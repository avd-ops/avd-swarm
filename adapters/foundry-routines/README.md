# foundry-routines: Microsoft Foundry routines (recurring and timer only)

**Off by default. Designed, P1 offline-hardened (preview SDK; Q3 precondition applies).** Manifest: [adapter.yml](adapter.yml).

**Q3 precondition (hard cut rule).** Per `avd-ops/docs/foundry-ops-agent-spec.md` section 8 Q3 and finding FR1, an out-of-process `halt-agents` stop is a precondition for P1. If live P1 verification finds Microsoft Foundry provides no disable-only out-of-process routine data action (so disabling routines would require granting `Foundry User`), **`scheduler: foundry-routines` is cut** rather than relaxing least privilege; scheduled checks fall back to the core check runner (Container Apps Job, Azure Automation, or optional GitHub Actions `schedule` per Decision 0032).

**What it adds.** Managed `recurring` and `timer` triggers in Microsoft Foundry that dispatch read-only runbook IDs to the `foundry` hosted-agent adapter. It does not replace the core check runner or WP6 alert-triggered runs (routines have no Azure Monitor alert trigger).

**What it costs.** No standalone routines meter exists in the Azure retail prices API (`standing: false`, `monthlyUsdIdle: 0`). Each trigger bills hosted-agent compute (`0.5 vCPU / 1 GiB` for active time plus up to `120s` idle unless reaped) and model tokens through `gateway/` (healthy `expect:` runbooks short-circuit at zero tokens).

**The controls (F4–F7, F13, FR3, FR7, FR9, FR11, FR15, FR17, FR24).**
- **Trigger and identity constraints (F4, F5, F6):** Only `recurring` and `timer` triggers are permitted (minimum interval `5` minutes, F13). Event triggers (GitHub issues, Teams channel messages; F5), `creator` dispatch identity (F4), agent self-scheduling via `reminder_preview` (F6), and toolboxes in P1 (FR24) are refused by `scripts/check_adapters.py` and the hourly Git-diff watchdog.
- **Finding-only gate rule (FR11):** Routine runs carry `threadStartedBy: schedule` and are accepted by `gate/` as **findings only**. An operator must open a plan in `avd-buddy` before any write path plan can be proposed or approved.
- **Run-text minimization (FR9, §3.7):** Routine run history persists after routine deletion, so routine inputs are strictly a `runbookId` and outputs are strictly a `findingId` (never estate text). Conversation/session reuse and trace content recording remain disabled.
- **Retries, reaper, and Git-diff watchdog (FR3, FR7, FR15):** Routine delivery can retry up to 5 times (`30s` acceptance timeout), so every run uses idempotency key `triggerTime+runbookId`. Active sessions are deleted (never stopped) by the out-of-process reaper after 5 minutes (`300s`), and an hourly Git-diff watchdog trips `halt-agents` if any portal-edited routine, toolbox, or agent version drifts from Git.

**Preview limits and exclusions (F13, FR17).** Routines are a preview SDK feature gated per subscription, have no customer-managed key support, and are unavailable in UK West, Switzerland West, Japan West, UAE North, and Norway East.

Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
