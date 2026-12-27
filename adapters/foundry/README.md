# foundry: Microsoft Foundry as the model host

**Off by default. Designed, P1 offline-hardened (S1a Q1–Q6 verified with OpenAI `gpt-4.1-mini`; live P1 proof gated on `go batch <id> $<total>`).** Manifest: [adapter.yml](adapter.yml). Policy deny template: [policy-deny.bicep](policy-deny.bicep).

**What it adds.** One Microsoft Foundry hosted agent per privileged specialist (P1: `hosts` and `cost`, per Q4/FR4) running the existing Agent Framework workflow with a dedicated Entra Agent ID per specialist, plus keyless `azure-openai` (`gpt-4.1-mini` proven `8/10` vs `gpt-4.1-nano` `1/10` in `docs/spikes/s1a.md` / `avd-swarm#200`) or Claude in Foundry (**Hosted on Azure version only**, never Anthropic-hosted infrastructure; F14/FR8). The default model host remains the agent API's Container App calling Anthropic's API through workload identity federation (spec section 6).

**What it costs.** Listed from the Azure retail prices API (2026-12-17):
- Foundry resource and project: no standing meter found in the retail prices API (`standing: false`, FR19).
- Azure Container Registry Basic: about `$5.07/month` (`$0.1666/day`, `standing: true`, F10).
- Hosted agent compute (`0.5 vCPU / 1 GiB`): `$0.0994/hr` vCPU + `$0.0118/GiB-hr` memory while a session runs plus up to `idleTimeoutSeconds: 120` unless reaped (`standing: false`, F7).
- Content Safety Prompt Shields `F0` (free up to 5,000 text records/month) and Application Insights trace ingestion.
- Model tokens: `azure-openai` (`gpt-4.1-mini` / `gpt-4.1-nano` / `gpt-4o-mini`) in `governance/model-prices.yml` for P1 proof behind a blocking resource-level cost control (Q2). The gateway's `foundry` Claude provider stays **fail-closed** with zero invented CCU price rows; any `foundry`-provider call is refused even with this adapter on until CCU billing and AI gateway token quota are verified in a live P1 run.

**The controls (Q1–Q8, F1–F14, §3.4–§3.7).**
- **One write path and advisory approvals (F1):** Every call goes through `gateway/` (kill switch flag, caps, meter, Prompt Shields). Foundry tool `require_approval` is advisory only and never acts as the write gate.
- **Guardrails and egress (F3, FR14):** Foundry tool-response guardrails do not cover MCP, so the gateway Prompt Shields scan on every message and tool result remains mandatory. Hosted-agent egress must be `Enforced` with default `Deny` (allowing only the tool layer and model endpoint); P1 forbids toolboxes (`toolboxEnabled: false`, FR24), session exec (`sessionExec: false`, FR7), and `reminder_preview` (F6).
- **Least-privilege Policy deny (FR5):** [policy-deny.bicep](policy-deny.bicep) enforces both the section 3.4 per-identity role allowlists (`agent`, `costAgent` with `Cost Management Reader`, `projectManagedIdentity` with `AcrPull` + `Monitoring Metrics Publisher` only) and `allowedScopeIds` / `projectAllowedScopeIds` inside `policyRule` using `field('id')` scope extraction.
- **Zero persistent run text (Q5, FR9, §3.7):** Hosted agents use the `invocations` protocol, never reuse a `conversation` or `session_id`, keep Application Insights content recording off, and never attach `@trace_function` to functions receiving estate text.
- **Reaper and data-plane watchdog (F7, FR3, FR7, FR15):** Out-of-process reaper deletes (never stops) any session older than 5 minutes (`300s`), with `idleTimeoutSeconds: 120` as backstop; an hourly Git-diff watchdog checks Foundry routines, toolboxes, and agent versions against Git and trips `halt-agents` on drift.
- **Commercial cloud & billing prerequisites (F11, F12):** Hosted agents are not available in Azure Government (Decision 0013 stays on the core path); Claude in Foundry requires a paid Azure Marketplace PAYG subscription.

**What the kill switch can't reach (F2, F8, Q2, Q3).**
- Foundry cost controls do not cover Claude or hosted-agent compute, fail open under latency, and expire at end dates (F2/FR16). For Claude, the gateway meter is the only spend cap and deployment TPM quota is the rate ceiling; therefore P1 proof uses `gpt-4.1-mini` behind a blocking resource-level cost control (Q2).
- Entra Agent ID disable and Conditional Access blocks (F8) are person-run steps requiring Agent ID Administrator / Entra ID P1 and do not revoke already-issued tokens mid-run.
- Per Q3/FR1, out-of-process `halt-agents` enforcement (session deletion, role removal, and disabling routines or cutting `foundry-routines` if no disable-only data action exists) is verified with the in-process flag check removed.

Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
