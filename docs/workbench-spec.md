# `AVD Workbench` — Single-Pane-of-Glass Operations Workbench Spec

> [!WARNING]
> **Community research project. Use at your own risk. No warranty.**
>
> - This is a personal project built on personal time **for research and learning**. It is **not affiliated with, endorsed by, or supported by the author's employer or Microsoft**, and it does not represent their views, products, or guidance.
> - Provided **"as is", without warranty of any kind**, under the [MIT License](../LICENSE). You are responsible for reviewing code before running it and for any Azure or model charges.
> - **Status:** Proposed (`2026-12-28`, aligned with Phase 0 upstream validation audit, ACA Easy Auth `AllowAnonymous` + `maxReplicas: 1`, zero-build SHA-384 SRI frontend, MCP `2026-07-28` dual-revision support, and `ext-apps` `2026-01-26` zero-JS `ui://` cards). Live Tier 2 hosting remains gated on §5 prerequisites and a live ACA `AllowAnonymous` smoke test; zero Azure spend is authorized.

---

## 1. Purpose, Identity & Relationship to Existing Specs

**AVD Workbench** evolves `avd-swarm/buddy/` (`avd-assistant`) from a mobile-first chat PWA into a **desktop-first, mobile-capable, 3-pane single-pane-of-glass operations workbench** inspired by Antigravity and Claude Desktop. Instead of copying Azure Portal's resource-blade CRUD model, AVD Workbench organizes the AVD closed loop around **operational missions, deterministic Layer 0 Artifacts, bounded multi-agent traces, spend-gated out-of-band L2 plans, and zero write path inside the UI**.

- **Platform ADRs:** [`avd-ops` Decision 0055](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0055-avd-workbench-single-pane-of-glass.md) (proposed) and [`avd-ops` Decision 0057](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0057-m365-copilot-tier1-integration.md) (proposed; Microsoft 365 Copilot Tier 1 integration across both planes).
- **Preserves core invariants:** `tokenStore: { enabled: false }` (`templates/buddy/main.bicep:175`), zero secrets (`avd-swarm/CLAUDE.md:14`), zero browser tokens (`assistant-spec.md` §6 `F7`), zero UI Azure/Graph/Plan-Store roles (`identities.md` §1), alert-only L1 (`avd-ops` Decision 0047), and uniform out-of-band L2 approval (`spec.md` §5, `avd-ops` Decision 0032).
- **Cross-repo alignment:** `avd-ops` Decisions `0003`, `0013`, `0018`, `0025`, `0026`, `0030` (`deprecated`), `0032`, `0034` (`avd-landing-zone/planes/intune/`), `0041`, `0043`, `0044`, `0047`, `0049`, `0051`, `0052`, `0053`, and `0054`.
- **Identity & branding:** **AVD Workbench** (PWA `name`: `"AVD Workbench"`, `short_name`: `"Workbench"`), retaining `avd-assistant` as package/router lineage and the Shield + `><` visor mark (`assets/assistant/avd-assistant-icon.svg`) with Design System 3.1.0 tokens. Public demo URL: `https://avd-ops.app/workbench/` (`?sim=1`, synthetic fixtures only; `/assistant/` -> `/workbench/` `301` in Phase 1).
- **Lifecycle scope:** **v1 (Phases 1–3):** Full AVD closed loop — Assess -> Deploy (`deployerContract: "federalavd-handoff/v1"`) -> Operate/Triage -> Benchmark & Optimize -> Second Brain. **Post-v1 Expansion:** Windows 365 Cloud PCs and Intune policy-as-code (`avd-landing-zone/planes/intune/` / `intune-policy`, per `avd-ops` Decision 0034).

---

## 2. 3-Pane Responsive Workbench UX (AG / Claude Desktop Pattern)

Device-independent viewport breakpoints: **`>= 1200 px`** full 3-pane Workbench; **`1024–1199 px`** compact 3-pane Workbench (collapsible Left Rail); **`768–1023 px`** 2-pane with Right Pane docked as toggleable sheet; **`< 768 px`** (including **`390 px`** and **`320 px`**) single-pane PWA with slide-over Left Rail and Artifact drawer. Boundary tests explicitly cover **`390`, `1023`, `1024`, `1199`, and `1200 px`**. **Every entry screen (sign-in, empty mission, Tier 0 demo, Settings) renders the mandatory `.warn` / `details.notice` research-only notice before its first section** (`avd-swarm/CLAUDE.md:20`, `buddy-app.md` §3).

```text
+---------------------------------------------------------------------------------------------------+
| [!] Research-only notice (details.notice)                                                         |
| [Shield ><] AVD Workbench | Env: prod-eus2 | [Run] | Binding cap: $0.18/$0.25 mode · AZ $20/$150  |
+------------------------+-----------------------------------------+--------------------------------+
| LEFT RAIL              | CENTER CANVAS (Command Thread)          | RIGHT PANE (Live Artifacts)    |
| (Missions & Signals)   |                                         | [Posture][Deploy][Plan][Bench] |
|                        |  > Why are logins spiking on pool-a?    | [Brain][Evidence]              |
| [Ctrl+K] Command bar   |                                         |                                |
|                        |  v Agent trace (Stage 2 retrieved)      | +----------------------------+ |
| Inbox (0-token live)   |    • Estate Facts: 4 rows (cited)       | | Artifact: Plan & Gate      | |
|  • 1 plan awaiting you |    • Retrieval match: yes (F5 pass)     | | Layer 0 · redacted: false  | |
|  • 2 drift gaps        |    • [Synthesize with AI / Dispatch]    | | Action: host.restart-agent | |
|  • 1 active L1 hold    |                                         | | Tier: L2 (out-of-band)     | |
|                        |  Bottom line: host-a-03 agent stalled   | | Target: host-a-03 (drained)| |
| Missions (Threads)     |  14m ago [kql-1]; 0 active sessions     | |                            | |
|  * Fix pool-a logins   |  [wvd-2].                               | | Preconditions (host: 9/9)  | |
|  - Q4 SKU right-sizing |                                         | |  [x] notDrainedByOthers    | |
|  - Deploy Finance pool |  +-----------------------------------+  | |  [x] noActiveSessions (30m)| |
|                        |  | Plan card: host.restart-agent     |  | |  [x] availabilityFloor >=2 | |
| Estate context         |  | Hash: 9a4f1c2e8b10… (full 64-hex  |  | |  [x] serviceHealthClear    | |
|  @pool-a  @facts-today |  | verified at dest) · L2 out-of-    |  | |                            | |
|  @bench-nov @dec-0047  |  | band · [Inspect in pane ->]       |  | | Rollback: restore drain    | |
|                        |  +-----------------------------------+  | | [Review and approve in     | |
|                        |                                         | |  ITSM / CLI / GitHub ->]   | |
|                        | [Chief of Staff v] [0-tok: ON] [@pool]  | |                            | |
|                        | [ Ask, /command, or @-mention...      ] | +----------------------------+ |
+------------------------+-----------------------------------------+--------------------------------+
```

### Core UX Primitives (Design System 3.1.0 + Explicit 3-Pane Exception)

1. **DS 3.1.0 exception, sentence case & Developer Mode:** The desktop 3-pane Workbench records an explicit Design System 3.1.0 exception overriding the portal "One screen at a time" default, with mandatory `390 px` single-pane reflow. All pills, headings, and controls use **sentence case** (no all-caps labels except the logo tagline). Public UI leads with friendly names (**Estate Facts**, **Target Topology**, **Fact Register**, **Assessment Report**, **Remediation Plan**, **Benchmark Evidence**); internal codes sit inside `<span class="dev-id"> (C11)</span>` hidden until Developer Mode (`.iconbtn.dev`, `avd-ops-devmode`) is toggled.
2. **Top Layer 0 Safety, Scope & Binding-Cap Bar:** Active environment/contract badge; kill-switch pill (`--good` `Run`, `--caution` `Halt actions`, `--bad` `Halt agents` / `Halt all`). **`trip` requires a server-verified Entra app role, Easy Auth "assignment required", rate limiting, `requestedBy` logging, and re-typed confirmation; zero reset control exists anywhere in the UI** (reset stays L3 Cloud Shell per `governance.md` §2.3). Displays the **currently binding remaining LLM allowance** (including pending atomic reservations), separated from **Azure `budgetGate` caps** (`governance/policy.yml:82-83`: `$20`/`$150`).
3. **Left Rail (Missions & Signals, 0 tokens):** `Ctrl+K` / `Cmd+K` Command bar; Inbox ranked deterministically by `governance/assistant-triage.yml`; Missions history (Tier 2: **90-day retention + `F18` cap**, `<= 100 MB`/operator, dedicated Table/Blob Storage, pseudonymized titles); opaque-ID `@`-mention chips resolved strictly server-side.
4. **Center Canvas & Composer:** Collapsible Agent Trace (`0 tokens · deterministic` vs. metered Stage 3 + Claim Check), Layer 0 cards, 4-mode selector (`Chief of Staff`, `Red Team`, `Guru`, `Buddy`), `0-token only` toggle, optional browser-native voice (`voice: off` default). **Kill-switch lockouts:** `halt-actions` revokes L2 banner; `halt-agents` disables Composer while keeping Layer 0 reads active; `halt-all` shows unreachable notice.
5. **Explicit CSRF & `POST`-only Mutations:** **All state changes are `POST`-only (`GET` strictly side-effect-free).** Every mutation (`POST /api/turns`, `trip(...)`, settings) enforces **exact `Origin` equality** (rejecting missing/`null`) plus a **server-issued, session-HMAC-bound `X-AVD-CSRF` header**. Document and test Easy Auth's actual cookie `SameSite` attribute (relying on custom header + exact `Origin` if `Strict` cannot be set).

---

## 3. Hybrid Interaction Model, Atomic Reservations, `F5` Gate & Prompt Shields

| Trigger | Stage | Model Tokens | Behavior |
| :--- | :--- | :--- | :--- |
| UI clicks, tab switches, Artifact refreshes, Inbox polling (`visibilitychange` / explicit refresh) | Deterministic API | **0** | Reads Plan Store, observer state, pinned FTS5 index, or cited records / local Tier 1 snapshots. |
| Slash commands: `/assess`, `/deploy`, `/triage`, `/benchmark`, `/optimize`, `/redteam`, `/cost`, `/why`, `/halt` | Stage 0–1 | **0** | Routes to deterministic handlers, updates matching Right-Pane Artifact, returns cited summary card. |
| Open-ended natural-language prompt (default: **`auto_synthesis: off`**) | Stage 0 -> Stage 1/2 | **0** | Scope gate + mode lookup + bounded retrieval (`<= 6 KB`). **Empty retrieval stops at 0 tokens (`F5`: no retrieval, no synthesis).** Non-empty retrieval renders cited facts + explicit **"Synthesize with AI / Dispatch Swarm"** button. |
| Operator clicks **"Synthesize with AI / Dispatch Swarm"** (or opt-in `workbench_auto_fanout: true` after non-empty Stage 2 retrieval) | Stage 3 -> Bounded Fan-Out | **Metered** | Coordinator -> Specialist fan-out (max 3 specialists, 1 round, bounded depth/retries, Claim Check) via `agent_api` -> `gateway/`. Requires `governance/answers.yml` + `governance/model-prices.yml` `workbench_fanout` & `foundry` rows + numeric price-freshness TTL. **GitHub Free caveat:** private repos lack branch protection on `governance/`, so Free-tier opt-in requires a signed/local runtime gate. |

### Simultaneous Caps, Atomic Reservations & Prompt Shields `enforce`

- **Simultaneous ceilings & atomic pre-dispatch reservations:** `governance/model-prices.yml:37-65` defines four **non-transferable per-mode caps summing to `$1.40`/operator/day** (`$0.25 + $0.50 + $0.50 + $0.15`), while `gateway/avd_gateway/ledger.py:122-136` currently charges shared `day-{day}` (`$5.00`) / `month-{month}` (`$50.00`) / `caller-agent-api-{day}` (`$5.00`) keys (which trip `halt-agents`) and `templates/buddy/main.bicep:47` / `spikes/s1a/infra/main.bicep:229` default `tokenSpendCapUsd` to `15.00`. Phase 2 adds **atomic pre-dispatch reservations** (idempotent reservation IDs, reconciled against actual charges, uncertain outcomes fail closed, pending reservations deducted from displayed balances) across simultaneous **operator-mode, operator-total, per-run, global-daily, and global-monthly** ceilings, aligning Bicep defaults with `gateway.yml` and displaying the **currently binding remaining allowance**.
- **Prompt Shields `enforce` mode & `F0` accounting:** Mandate **`enforce`** mode (never `observe`) on **Stage 3 and `workbench_fanout` calls only**. **Invariant: unscanned content must never be sent.** Chunk `6 KB` retrieval into `<= 4,000`-char chunks and scan **every** chunk (fail closed on budget exhaustion). Pass operator text as `userPrompt` separately from untrusted `documents`, and **rescan every coordinator→specialist payload mid-fan-out**. Separate provider-billed Content Safety records from application segmentation (`SEGMENT_CHARS=900`); track shared **monthly** `F0` (`1`/sub, `5,000` records/mo) consumption, reservations, rollover, and reconciliation across Workbench and `secops-triage`, **reserving a dedicated `F0` sub-budget for `secops-triage`** so Workbench cannot starve security triage. Make `S0` activation conditional on numeric unit price + `gateway.yml` USD cap; fail closed `403`/`429` -> Stage 0/1 deterministic fallback.
- **Ghost Trap exclusion (`0047`) & voice/code invariants:** Deterministically exclude `avd-security-canary=true` and Ghost Trap workspaces at the tool layer before Artifacts or Stage 2/3 context. Single model path (`F3`: zero model credentials/SDKs in UI); server-derived `hard_steady` (`F2`); **`F4` verdict-phrase filter (NFKC + case-fold normalized, explicitly framed as a UX guard—not a security boundary—since zero approve affordance exists)**; `F16` aside drop; `F10` server-pinned model/effort (HTTP `400`); `F6` idempotent `POST /api/turns` (`202` + `turnId` within `1 s`); `F9` 10-min idle poll stop.

---

## 4. Artifact Field Inventory, Executable Schemas & Source-Contract Matrix

This section defines the **field inventory** for six Artifacts. **Phase 2 (`deploy-blueprint/v1`, `benchmark-optimize/v1`, `plan-gate-inspector/v1` minimum contracts) and Phase 4 (all six)** require **six versioned machine-readable JSON Schemas plus one shared envelope schema** (defining required fields, nullability, enum values, `additionalProperties: false`, numeric ranges, and valid/invalid fixtures). Example concrete envelope (never union strings):

```json
{
  "schemaVersion": "plan-gate-inspector/v1",
  "artifactId": "art-plan-8f3c",
  "layer": 0,
  "runtimeTier": "hosted",
  "tokenCost": 0,
  "generatedAtUtc": "2026-12-22T16:00:00Z",
  "provenance": [
    { "source": "plan-store", "ref": "p-8f3c", "sha256Prefix": "9a4f1c2e8b10" }
  ],
  "meta": {
    "scrubberVersion": "1.0.0",
    "egressMode": "redacted",
    "untrusted": true
  },
  "redacted": true,
  "payload": {}
}
```

> **Enforced egress-chokepoint scrubbing:** Run the deterministic scrubber at the egress chokepoint **regardless of producer `redacted` flag** (treat `redacted` as advisory scrubber output, log `scrubberVersion` and `egressMode` in top-level `meta`). Explicitly define which fields may remain unredacted for an authenticated Tier 2 operator (never GUIDs/UPNs/secrets unless specifically permitted by view contract).

### Source-Contract Matrix (Hosted Tier 2 vs. Local Tier 1)

| Artifact (`schemaVersion`) | Accepted Record Types & Producers | Validation Authority | Hosted Tier 2 | Local Tier 1 |
| :--- | :--- | :--- | :--- | :--- |
| **`estate-posture/v1`** | Cited `C11`/`C12`/`C21` records (`avd-second-brain`) + redacted live ARM/AVD Graph reads (`avd-swarm.md` L38); never raw `avd-current-state` packages. | `avd-assess` `C15` Fact Register | Yes | Local `avd-private` vault |
| **`deploy-blueprint/v1`** | `federalavd-handoff/v1` contract + `pricing_get` / `quota_usage_check` + ARM `What-If` + Red Team checks + `C26` / `cloud-profiles.json`. | Strict per-contract JSON Schema | Yes | Yes |
| **`plan-gate-inspector/v1`** | Immutable Plan Store record (written solely by `agent_api` `propose_change`) + `gate/` + `observer/` verdict. | `governance.md` §2.1 & `spec.md` §5a | Yes | Read-only local preview |
| **`benchmark-optimize/v1`** | `C25` dual-ended records (`avd-benchmark`) + Cost Management/retail + fresh `C11`/`C21`/`C25` verification (`0030`/`C35` stays `deprecated`). | `C15` + `Decision 0041` schema | Yes | Yes |
| **`second-brain-lineage/v1`** | `C18` lifecycle, `C36` RAID, `C10` outcomes, pinned FTS5 index (`governance/assistant-index.yml`), `pin_graph.py` lag. | `avd-second-brain` pinned SHA | Yes | Local vault |
| **`evidence-console/v1`** | Parameterized `catalog/kql/` queries, `avd-remediate` probes, `catalog/snippets/` SHA-256 manifest. | `catalog/` protected paths | Yes (Analytics L0; Basic/Aux L2) | Local probes |

### Key Field Inventories

- **`estate-posture/v1`:** `planes[]`, `wafPillars[]`, `poolSummaries[]`, `driftItems[]`, `openGaps[]`, `activeL1Quarantines[]` (read-only Decision `0047` status, 15m revert countdown, hold expiry, Autoscale double-billing notice, L3 checklist), **separated LA meters** (`dailyQuotaGb` `0.05 GB/day`, `billingAccountPaygGb` or `unknown` if Billing Account Reader unavailable, `estimatedBillableIngestionGb`, `paidScanGb`, `retentionCost`, `exportCost`, `alertCost`, `overQuotaDetected`).
- **`deploy-blueprint/v1`:** `deployerContract`, `targetRepo`, `parameters{}`, `costBreakdown[]`, `writtenCostEstimate` (incl. max permitted cleanup overrun), `pricingBasis` (`retail-api-only` vs. EA/MCA/CSP/sovereign; Decision `0013` pinned-rate `usgov`), `pricedAtUtc`, `priceTtlMinutes` (max `60`), `dailyBurnUsd`, `perRunCapUsd`, `monthlyCapUsd`, `openRunId`/`requireSingleOpenRun`, `unpricedLines[]`, `standingMetersWarning[]` (NAT Gateway, Bastion, Azure Firewall, Hub-Spoke peering, deallocated `S10`/`E10` disks + Disk Mount, `100 GiB` Premium Files min, Private Endpoints, `Platform Logs Data Processed`/Hot append blobs, DCR `> 50%` transforms, 1m/5m Scheduled Query Alerts, ACA Dedicated Plan fee, Defender CSPM paid plans, `FederalAVD` ANF/CMK-HSM, Aux Logs, orphaned disks/NICs/PIPs), `recurringLicenseFlags[]` (`renewalDate`/`trialEndDate`/`cancelHow` + MCA/Marketplace 72h), **versioned per-cloud capability matrix** (`supported`/`unsupported`/`unverified` across `C26` commercial/`usgov` & `avd-benchmark` `cloud-profiles.json` for `USSEC`/`USNat`, covering ACA Easy Auth & Prompt Shields parity), `quotaChecks[]` (summed Activity Log Alerts `< 80`/`100`, `<= 5` Diag Settings/resource, regional vCPU/VM-family, public IP, storage accounts, Automation `5` on Free/Student/Open, Content Safety `F0` `1`/sub, `20`-workspace Sentinel), `approvalBatchHash`, `teardownDeadlineUtc`, `whatIfDiff[]`, `redTeamRisks[]`, `exportModes[]`.
- **`plan-gate-inspector/v1`:** `planId`, `fullPlanHash64` (verified at approval destination; 12-char UI shorthand only), `actionId`, `actionKind`, `autonomyTier` (`L0`\|`L2`\|`L3`), `targets[]`, `blastRadius`, **action-kind-typed** `preconditions[]` (`unknown == fail/blocking`), `writtenCostEstimate`, `pricedAtUtc`, `priceTtlMinutes`, `approvalBatchHash`, `teardownDeadlineUtc`, `rollback`, `expiresAtUtc`, `why`, `approvalRoute` (**constructed server-side from template** `https://{allowlistedHost}/{tenantPath}/...?plan={planId}`—never accepted from plan content; parsed URL path-segment equality rejecting userinfo/ports/IDNA/encoded `/`; `rel="noopener noreferrer"`; `github-env` disabled on GitHub Free private repos).
- **`benchmark-optimize/v1`:** `curveMode` (`ramp-to-knee` `>= 2` steady-state runs/step vs. `paired-ab`), `pairedAbGate` (`Decision 0041`: `3-run pilot + 2x6 confirmatory` as **floor**, requiring a **preregistered paired-difference sample-size calc targeting `>= 80%` power** using pilot variance, returning `inconclusive` when required `N` exceeds approved budget; single-AZ driver fleet + mTLS sidecar VM, AB/BA randomization, multiplicity-adjusted alpha, **explicit attempted-step & completion denominators per arm/workload**, censoring-aware analysis suppressing latency recommendations when `>= 1%` timeout assumptions fail, `taskCompletionRatePct >= 95%`, `source: estate` 7-QI `k >= 3`/`l >= 2` quarantine, ban on `-Mode ExistingHostPool` for prod, `T+3d` lag halt, `maxRetries <= 2`, `0052` Automated-pool limits, `go batch` + out-of-RG TTL sweeper), `skuCostCurves[]`, `idleHostHeatmap[]`, `scalingHeadroom`, `recommendations[]`, `postChangeVerification` (`C11`/`C21`/`C25`).
- **`evidence-console/v1`:** `queries[]` (`kqlId`, `tablePlan` `analytics`\|`basic`\|`aux`, `estimatedScanGb`, `maxTimespan`, `rowCap`, `columns[]`, `rows[]`, `truncated`), `logAnalyticsCap`, `probes[]`, `snippets[]` (`templateSha256`, `renderedSha256`, `verified`, `copyAllowed`, `command`).

> **Inert `.parameters.json` & allowlisted draft `pr` exports:** Emit **inert ARM JSON `.parameters.json`** validated against a strict per-`deployerContract` JSON Schema (`additionalProperties: false`, per-parameter `pattern`/`enum`/`maxLength`, rejecting `$schema` overrides, `reference.keyVault`, and **strings starting with `[` ARM expressions — or escaping to `[[`**; never `.bicepparam`). Pass parameters to `pwsh` strictly by file path (never string interpolation) with standalone Cloud Shell staging (`avd-ops` `CLAUDE.md:19`), wrapped with `spend_guard.py open` + `spend-run` tags. `pr` exports enforce a **strict writable path allowlist** (`parameters/**/*.parameters.json` only, case-folded + Unicode-normalized), re-check runtime `private` visibility (`spec.md` §5b rule 2) and non-default branch **immediately pre-push (TOCTOU guard)**, push using a **fine-grained single-repo GitHub App token (`contents:write` only)**, and open **draft PRs only** (never auto-merged).

---

## 5. Tiered L0–L3 Oversight (Zero Write Path in Workbench UI)

| Tier | Scope | Trigger & Approval | Workbench Role |
| :--- | :--- | :--- | :--- |
| **L0** | Autonomous `$0` **Analytics-table** KQL, control-plane/ARM/Graph reads, validated record reads | Automatic inside allowlists (`halt-actions` keeps reads ON) | Displays live Artifacts. **Basic/Auxiliary LA queries are NOT L0** — see L2 below. |
| **L1** | **Alert-only deterministic single-host containment (`avd-ops` Decision 0047)** | Dual correlated non-LLM signals in `avd-landing-zone/planes/security/` | **Read-only observer only:** quarantine state, 15m revert countdown, hold expiry, Autoscale double-billing warning, L3 checklist. |
| **L2** | **All human-initiated changes, metered Basic/Aux LA queries (prepaid default `0 GB` until configured with UTC reset & fail-closed exhaustion), `runCommand` probes, `FederalAVD` deploys, scaling/policy PRs, and metered `C25` benchmarks** | **Strictly out-of-band approval** (zero in-app approve button) | Renders `plan-gate-inspector/v1` with server-templated `approvalRoute`, full 64-hex hash verification at destination, `writtenCostEstimate` (incl. max overrun), `pricedAtUtc`/`priceTtlMinutes`, `approvalBatchHash` (`go batch`), `spend_guard.py open`, atomic reservations, and bounded `teardownDeadlineUtc` reaper (**`<= 15 min` delay, `3` retries over `30 min`, independent owner, residual reconciliation, timestamped terminal outcome**; scheduled Automation runbook or ACA Job—never Deployment Script ACI). Disables `github-env` on GitHub Free private repos, routing fail-closed to `cli` or `itsm` (with non-GitHub-Environment `stop-spend`). |
| **L3** | Multi-pool/tenant-wide mutations, group/RBAC/identity changes, governance/kill-switch reset, irreversible spend/data loss | **Person only** outside agent identities | `F1` checklists validate substituted values against canonical ARM ID regex, **reject** (not strip) `'`, newlines, C0/C1, bidi, Tag, and zero-width chars, and **hash/display the final rendered command** alongside `templateSha256`. |

### Prerequisite Gate Before Live Phase 2 Execution

1. Complete `spec.md` §9a Steps 1–3 (`S1a` spike, read-only evals, watchdog, 72h time-lock).
2. Add `governance/answers.yml`, atomic reservations + per-operator/mode keys in `gateway/avd_gateway/ledger.py`, `workbench_fanout` & `foundry` rows (plus numeric price-freshness TTL) in `governance/model-prices.yml`, and align Bicep `tokenSpendCapUsd` (`15.00`) to `gateway.yml`.
3. Deliver **minimum machine-readable JSON Schemas** for `deploy-blueprint/v1`, `benchmark-optimize/v1`, `plan-gate-inspector/v1`, and shared envelope so Phase 2's live closed-loop drill executes against real contracts.
4. Reconcile `avd-ops` Decision `0053` §4 (`C35` -> fresh `C11`/`C21`/`C25`), `avd-swarm/CLAUDE.md:10` (`C21` reads), `avd-ops/docs/knowledge/repos/avd-swarm.md` L38, Decision `0025` (if opting into auto-fan-out), and paired `avd-second-brain` PR when contracts change.

---

## 6. Three Runtime Tiers, Hosting & Cost Controls

| Tier | Role | Runtime & Auth | Cost Posture & Standing Controls |
| :--- | :--- | :--- | :--- |
| **Tier 2: Hosted Estate *(Primary)*** | Zero-install team/browser/iPad Workbench | Scale-to-zero ACA (`minReplicas: 0`, **`maxReplicas: 1`**, Consumption), Entra Easy Auth (**`unauthenticatedClientAction: 'AllowAnonymous'`** without `excludedPaths` + fail-closed `buddy/server.py` `parse_client_principal()` requiring `X-MS-CLIENT-PRINCIPAL` and verifying `aud`/`iss`/`tid`/`exp`/`nbf` — eliminating `/` prefix bypasses and per-process CSRF split-brain; live ACA smoke-test gate verifies invalid tokens never populate `X-MS-CLIENT-PRINCIPAL`), "assignment required", **`tokenStore: { enabled: false }`**, **`/.auth/me` blocked/proxy-denied from SPA**, ingress strips client `X-MS-*` headers, **zero secrets, zero Azure/Graph/Plan-Store roles**, `agent_api` `propose_change` sole Plan Store writer, public digest-pinned GHCR images (no cold-start `pip install`, no ACR Basic). | **Illustrative cooldown-only bound:** 300s active-rate cooldown at repo sizing (`375 vCPU-s` + `750 GiB-s` per 3-app combined wake ≈ `480` windows; adding Mode B `avd-swarm-mcp` `0.5/1Gi` shifts the 4-app bound to `525 vCPU-s` + `1,050 GiB-s` ≈ `342` windows vs. `180k`/`360k` free grants; validate actual billing in Phase 2/4 drill). `s1a` reconciled to `appLogsConfiguration.destination == 'none'` (`--logs-destination none`); **App Insights disabled (`F8`, noting `APPINSIGHTS_DISABLED='true'` alone does not stop ACA platform Log Analytics billing unless the managed environment sets `appLogsConfiguration.destination == 'none'`)**. **Fixed rejection-log schema** (excl. bodies, tokens, headers beyond `Origin` host, IPs beyond `/24`), aggregated counters + first-N exemplars promoted to observer store (`stobsrun*`). **Single lab WORM profile:** locked immutability **prohibited in `lab`** (`near-zero-siem-spec.md` §3.2); locked 1-yr WORM is **production-only** (outside lab acceptance scope). `$1` RG budget alert (`budget-avdswarm-assistant-${suffix}`) is an **indicative** lagged backstop (`contactGroups` -> `halt-agents`/`halt-all`, keeping `stop-spend` open); `F18` history cap (`<= 100 MB`/op, 90d, Table/Blob). Bounded reaper (`<= 15 min` delay, `3` retries / `30 min`, residual reconciliation, failed-cleanup drill), `-KeepRunning` / auto-shutdown (~24h window), Step 0 backup/`-DiscardLastCopy`, RBAC retry, KV 7-day purge. **Phase 2 exit blocker:** machine-readable `standing-cost-ledger.json` idle total **`<= $1.00/mo`**. |
| **Tier 1: Local Desktop *(Offline Fallback)*** | Air-gapped / workstation `$0` troubleshooting unifying `avd-remediate` | Loopback server + PWA on **`127.0.0.1:<random-high-port>`** (`connect-src 'self'`), **`>= 256`-bit single-use** token (60s TTL) via CLI `#fragment` exchanged once for `HttpOnly; SameSite=Strict` cookie (cleared via `history.replaceState`), exact **`Host: 127.0.0.1:<port>`**, rejects missing/`null`/cross-origin `Origin`, **CORS disabled**, refuses multi-session Windows unless per-user isolation confirmed (or per-request token; note RFC 6265bis `__Host-` requires `Secure`, not portable on `http://127.0.0.1`), Windows handle-based `GetFinalPathNameByHandle` (no-follow, rejects ADS/UNC/`\\?\`/device paths). | `$0` Azure. **BYO-LLM default OFF (opt-in per session)**; **allowlist egress** (`llmEgress: allowed` typed fields only), local per-session HMAC pseudonymization, untrusted-data framing, local injection screening (or operator-keyed Prompt Shields), keys in **OS keyring/env only** (never browser storage), `F1`/`F4` enforced on replies. |
| **Tier 0: Public Demo** | Try-before-deploy showcase | Static build at `https://avd-ops.app/workbench/` (`?sim=1`) **only behind a header-capable edge** (Cloudflare Static Assets `run_worker_first: false` or `wrangler.jsonc` exclusion behind Cloudflare Rules; no bare unproxied GitHub Pages) + Decision `0054` manifests. | `$0`. Synthetic fixtures only; WebMCP discovery. |

---

## 7. Frontend Stack, CSP Level 3, DS 3.1.0 Fonts & Budgets

- **Framework:** **Zero-build static ES modules + CSS with SHA-384 Subresource Integrity (SRI)** in `buddy/app/` (zero npm bundler/transpiler, zero CDNs/analytics; compiled bundles remain deferred unless interactive Artifact complexity outgrows zero-build modules within the JS budget). Includes pre-compressed gzip static asset serving and `ETag`/`304` validation in `buddy/server.py` (with explicit `404` for missing `/assets/*` and `/icons/*`).
- **Font subsetting & performance budgets:** Core subsets eagerly loaded (`Inter` regular/semibold, `Schibsted Grotesk` semibold, `IBM Plex Mono` regular; all 15 WOFF2s = `317,612 B`): **`<= 80 KB` gzip JS**; **`<= 350 KB` gzip total first load**; slow-4G (`1.6 Mbps` / `750 Kbps` / `150 ms` RTT / `4x` CPU): **`N = 5` smoke test** + **`N >= 30` (target `100`) independent release trials** using explicit nearest-rank p95 estimator (cache state & failed trials recorded): Cold LCP **`<= 2.5 s`**, Warm LCP **`<= 1.0 s`**, local echo **`<= 200 ms`**, backend `202` ack **`<= 1.0 s`** (`F6`).
- **CSP Level 3 HTTP headers, Markdown & Storage:** Served via HTTP headers on **Tier 0 (edge), Tier 1, and Tier 2**: `default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types default` (no `img-src data:`). `X-Content-Type-Options: nosniff`; `Referrer-Policy: no-referrer`; `Permissions-Policy: camera=(), microphone=(), geolocation=()` (`microphone=(self)` only when voice is explicitly enabled per deployment, with vendor-cloud speech disclosure); `Cache-Control: no-store` on `/api/*` & Artifacts; **`Clear-Site-Data: "cache", "storage"`** on logout. Raw-HTML-free Markdown renderer allows **`https:` links only** (visible full URL, `rel="noopener noreferrer nofollow"`) and **strips images** from LLM/Artifact Markdown. Strict `localStorage` UI-pref allowlist; SW precaches from **build manifest only**; IndexedDB empty; offline typing never queues.
- **Accessibility:** WCAG 2.2 AA (`axe-core` + manual keyboard run; `44 x 44 px` touch targets on mobile/tablet).

---

## 8. Outbound MCP & MCP Apps Parity (`mcp-server-spec.md`)

Full transport, caller, tool-catalog, Resource, Prompt, local `stdio`, and MCP Apps specification lives in **[`mcp-server-spec.md`](mcp-server-spec.md)** (companion spec extending `core-and-adapters.md` §3.5 `WP4`), publishing a **positive frozen allowlist of 11 coarse-grained tools** (splitting L0 Analytics `avd_evidence_query` from L2 proposal-only `avd_evidence_query_metered`) and executable §4 JSON Schemas across two modes:

- **MCP Phase A — Local `stdio` (`$0` Azure hosting, ships alongside Workbench Phase 1):** Python `avd-swarm-mcp` installed from a SHA-256 + `gh attestation verify`-checked GitHub Release wheel (`uv tool install` or `uv pip install --require-hashes` against a hashed lockfile), Reader-only `AZURE_CONFIG_DIR`, `stdio` kill-switch enforcement (`isPerson: false`), `--egress-mode redacted` default (allowlist egress + 256-bit session HMAC; external-env-only `raw-local` opt-in), `approvable: false` local bundles until CLI re-hash, cross-OS handle confinement, and strict `stdout`/`stderr` separation.
- **MCP Phase B — Hosted `Streamable HTTP` + MCP Apps + Copilot harnesses (Phase 4):** Distinct Entra App Registration / `aud: api://<swarm-mcp-app-id>` (RFC 8707), ACA Easy Auth `AllowAnonymous` + fail-closed principal validation (with live ACA smoke-test gate), dual-revision MCP **`2026-07-28` stateless primary** (`server/discover`, `resultType`/`cacheScope`/`ttlMs`, `128 KB` body cap, JSON-only `Accept` relaxation) + **legacy `2025-11-25`/`2025-06-18`** sessions (`404` unknown/expired), RFC 9728 dual PRM endpoints (`/.well-known/oauth-protected-resource*`, `404` on removed `oauth-authorization-server`), OAuth 2.1 + PKCE `S256`, per-tool OAuth scopes (`403 insufficient_scope`), **no token passthrough** (zero Plan Store write role on MCP server MI), **DCR disabled**, `azp`/`appid`-mapped **`interactive-harness` caller profile (`isPerson: false`)** covering **GitHub Copilot (VS Code / Copilot CLI)** and **Microsoft 365 Copilot** alongside the other MCP harnesses so harness client IDs presenting `Mcp.Tools.ReadWrite` receive `403` and `halt-agents` blocks external AI harnesses while browser Workbench Layer 0 reads remain open, `requestedBy := token.oid`, and v1 zero-JS static `ui://` `ext-apps` `2026-01-26` (`text/html;profile=mcp-app`, `_meta.ui.csp`) MCP Apps cards under `default-src 'none'; connect-src 'none'` (no dynamic `ui/initialize`/`postMessage` JS hydration yet).
  - **Microsoft 365 Copilot Tier 1 lanes (`avd-ops` Decision 0057):** Phase A1 connects a pro-code Declarative Agent (`adapters/m365-copilot/`, 11 pinned tools, zero tenant SharePoint/Graph knowledge sources, `$0` Copilot Chat no-PAYG baseline) with `{hashed-mcp-domain}.widget-renderer.usercontent.microsoft` widget-origin CORS allowlisting; Phase A2 adds an optional **Microsoft 365 Agents SDK** Custom Engine Agent adapter (off by default) for gateway-shielded Teams/Copilot turns. Low-code Copilot Studio generative orchestration and Foundry-portal publishing are excluded. All Decision `0055` zero-write and out-of-band L2 approval invariants stay unchanged.

---

## 9. Routing, GitHub Free Entitlements & Phased Exit Gates

- **Tier 0 routing & GitHub Free entitlements:** `https://avd-ops.app/workbench/` behind header-capable edge (`301` `/assistant/` -> `/workbench/` in Phase 1; Decision `0018` & `0054` updates). Legacy `/assess/`, `/status/`, `/benchmark/`, `/deploy/` (proxy), `/customizer/` stay live with banner until Phase 3 parity; **`/linecheck/` stays standalone**. Separate account entitlements for CI minutes (`2,000`/mo private), Actions artifact storage (`500 MB`), and public vs. private GHCR storage with explicit retention caps.

| Phase | Delivers | Exit Gate & Rollback Trigger |
| :--- | :--- | :--- |
| **Phase 1 — Shell + Posture, Plan & Evidence (Tier 0 & Tier 1, `$0`)** | Zero-build SHA-384 SRI 3-pane shell (DS 3.1.0 + `.warn`), Binding-Cap bar, Left Rail, 4-mode thread (`auto_synthesis: off`), `estate-posture/v1`, `plan-gate-inspector/v1`, `evidence-console/v1`. Tier 0 behind header-capable edge + hardened Tier 1 `127.0.0.1` bridge (BYO-LLM off/allowlist). | All **`P1`-tagged §10 cases** green; JS `<= 80 KB` gz / total `<= 350 KB` gz; `N = 5` smoke + `N >= 30` release slow-4G p95 (LCP `<= 2.5 s`, echo `<= 200 ms`, `axe-core` clean). *Rollback:* revert `/assistant/` -> `/workbench/` redirect. |
| **Phase 2 — Hosted Tier 2 + Min Deploy/Benchmark/Plan Contracts + Live Closed Loop** | Tier 2 ACA (`tokenStore: false`, `/.auth/me` blocked, zero roles/secrets), `governance/answers.yml`, atomic `ledger.py` reservations, `model-prices.yml` `workbench_fanout`/`foundry`, Bicep `tokenSpendCapUsd` alignment, **minimum executable JSON Schemas** for `deploy-blueprint/v1`, `benchmark-optimize/v1`, `plan-gate-inspector/v1`, L2 out-of-band handoff. | Gated on `spec.md` §9a Steps 1–3 & §5 prerequisites. All **`P2`-tagged §10 cases** green; **`standing-cost-ledger.json` idle total `<= $1.00/mo`** (zero unpriced lines); live `FederalAVD` drill (`go batch`) + **failed-cleanup reaper drill** + validated ACA billing classification. *Rollback:* trip `halt-all`, tear down Tier 2 lab RG (no locked immutability in `lab`). |
| **Phase 3 — Full Visual Blueprint + Benchmark/Optimize + Lineage + Eligible #2 Zone A Fold** | Zone A `/assess/` (`assess-catalog.js`, `assess-core.js`, `portal.js`, `avdcs-portal-state/v1`) and `/status/` (`status.js`, `avd-status-bundle/v1`) vendored commit-pinned into `buddy/app/{assess,status}/` with `assets/portal-theme.js`, SHA-384 SRI, and offline `.zip`s (`avd-assess-offline.zip`, `avd-status-offline.zip`); rich visual `deploy-blueprint/v1` & `benchmark-optimize/v1` editors/charts; `second-brain-lineage/v1`. *(Post-v1 Expansion follows separately.)* | All **`P3`-tagged §10 cases** green (incl. benchmark statistical fixtures, `vendor_sync.py --verify`, `workbench-a11y.yml` WCAG 2.2 AA) + versioned portal parity checklist (`Cloud Shell` standalone blocks, diagrams, `C21`/`C23`, `site.test.mjs`, `workers/app-router`; `/linecheck/` standalone). *PR 3 Draft gate:* stays Draft until `avd-current-state` PR 2 merges and `python3 buddy/vendor_sync.py --commit <MERGED_PR2_SHA>` re-pins both `vendor-manifest.json` files. *Rollback:* keep legacy portal tabs active. |
| **Phase 4 — Outbound MCP & MCP Apps** | Distinct RFC 8707 Entra App / `aud` MCP server (`spec.md` §3 WP4) with sandboxed MCP Apps. | All **`P4`-tagged §10 cases** + schema-validation equivalence suite (no passthrough, `requestedBy := token.oid`, disabled DCR, hard-excluded writes & L1). *Rollback:* disable MCP App Registration. |

---

## 10. Verification & Playwright Test Matrix (Phase-Tagged)

Each row specifies **`firstRequiredPhase` · Tier · Evidence Type** (cumulative at each phase exit; simulated hosted tests never count as live hosted evidence):

1. **`P1` · T0/T1/T2 · `fixture`:** Standalone PWA manifest, `.warn` notice, sentence-case pills, C-codes hidden until Developer Mode, zero horizontal scroll at **`320`, `390`, `768`, `1023`, `1024`, `1199`, `1200`, `1440 px`**.
2. **`P1` · T0/T1 · `fixture` (`P2` T2 `integration`):** SW precaches from **build manifest only**; `/api/*` & `/.auth/*` `Cache-Control: no-store`; IndexedDB empty; offline typing never queues; logout returns **`Clear-Site-Data: "cache", "storage"`** and removes any cached Artifact.
3. **`P1` · T0/T1 · `fixture` (`P2` T2 `live`):** Deployed Tier 0/1/2 HTTP headers match §7 CSP Level 3 (no `img-src data:`, Trusted Types, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `microphone=()`); injected inline script/HTML, `javascript:` / `data:` links, and LLM/Artifact images blocked; non-`https:` or mismatched segment/org `approvalRoute` rejected; zero non-self fetches.
4. **`P1` · T0/T1 · `fixture` (`P2` T2 `live`):** `localStorage` contains **only** §7 UI-pref keys; `sessionStorage`/IndexedDB hold zero estate records; Tier 2 `/.auth/me` **blocked/proxy-denied** (`P2`), client-supplied `X-MS-*` headers stripped (`P2`), `/api/*` returns `401` unauthenticated (`P2`).
5. **`P1` · T0/T1 · `fixture` (`P2` T2 `integration`/`live`):** UI/Inbox/Artifacts/slash commands make `0` Stage 3 calls; empty Stage 2 stops at `0` tokens (`F5`); `0-token only` ON blocks Stage 3; client `model`/`effort` returns `400` (`F10`); `6 KB` retrieval chunked & **all** chunks scanned (`P2`); coordinator→specialist rescan (`P2`); Prompt Shields `enforce` `403`/`429` fails closed + `secops-triage` `F0` sub-budget protected (`P2`); Ghost Trap excluded pre-Artifact/pre-LLM (`P2`); `F4` NFKC/case-folded UX guard; **`F1` rejects `'`, newlines, C0/C1, bidi, Tag, zero-width chars and hashes final rendered command**; `hard_steady` drops `aside`; `halt-actions`/`halt-agents`/`halt-all` lockouts; zero reset control.
6. **`P1` · T1 · `fixture` (`P2` T2 `integration`):** All state changes **`POST`-only (`GET` side-effect-free)**; missing/mismatched `Origin` or session-HMAC `X-AVD-CSRF` on `POST /api/turns`, `trip(...)`, settings returns `403`; `trip` enforces app role, rate limit, and re-typed confirm (`P2`).
7. **`P1` · T1 · `fixture`:** `127.0.0.1:<port>` rejects bad/reused/expired (`> 60s`) token, query-string `?token=`, `Host: localhost`, missing/`null`/cross-origin `Origin`, CORS preflight, and Windows ADS/UNC/`\\?\`/junction/symlink escapes via handle check; **BYO-LLM defaults OFF**, blocks non-`llmEgress: allowed` fields, planted injection string, and unknown-format secret (e.g., connection string); zero BYO-LLM keys in browser storage; `F1`/`F4` enforced on local BYO-LLM replies.
8. **`P2` · T2 · `integration`/`live` (`P1` schema fixtures):** Zero in-app L1/L2 trigger or approve buttons; action-kind-typed preconditions (`unknown == fail/blocking`); **`.parameters.json` rejects `"[concat(...)]"`, `"[[x"`, `$(...)`/backticks, `$schema` overrides, `reference.keyVault`, `additionalProperties`**; `pr` export allowlists `parameters/**/*.parameters.json` (case-folded/Unicode-normalized), checks `private` visibility pre-push, opens draft PR only; `approvalRoute` server-templated + full 64-hex hash; stale `priceTtlMinutes` blocks `go batch`; `C26`/cloud-capability matrix blocks unsupported services; **Basic/Aux LA query classified L2 (default `0 GB` prepaid)**; `github-env` disabled on GitHub Free private repos; atomic cap reservations reconcile & deduct pending balances.
9. **`P1` · T0/T1 · `fixture`:** Slow-4G (`1.6 Mbps`/`750 Kbps`/`150 ms` RTT/`4x` CPU), **`N = 5` smoke + `N >= 30` (target `100`) release trials** (nearest-rank p95, cache state & failures recorded): Cold LCP `<= 2.5 s`, Warm LCP `<= 1.0 s`, echo `<= 200 ms`, `202` ack `<= 1.0 s`, JS `<= 80 KB` gz, total `<= 350 KB` gz (core DS 3.1.0 subsets), zero `axe-core` WCAG 2.2 AA violations.
10. **`P3` · T2/T0 · `fixture`:** Deterministic benchmark statistical fixtures covering equivalence, `inconclusive` (unaffordable `N` for `>= 80%` power), missing pairs, completion `< 95%`, timeout `>= 1%` censoring (suppressing latency recommendations), insufficient confirmatory samples, retry exhaustion, `T+3d` unsettled costs, and ramp-vs-paired separation.
11. **`P3` · T0/T1/T2 · `fixture`:** Eligible #2 Zone A fold (`buddy/app/assess/`, `buddy/app/status/`, `buddy/app/assets/portal-theme.js`): commit-pinned `vendor-manifest.json` SHA-256 + deterministic transform parity (`buddy/vendor_sync.py --verify`), byte-identical `DEPLOY_CSP_HEADER` (`form-action 'none'`), `/.auth/me` & `/.auth/me/*` `403` before `/*`, SHA-384 SRI on hosted Zone A HTML, classic-script `file://` `.zip`s (`avd-assess-offline.zip`, `avd-status-offline.zip`, `federalavd-deploy-offline.zip`, 4 core `.woff2` `88,108 B` raw, `<= 256 KiB` raw each), Tier 2 ACA Zone B-only out-links when `runtime_tier === "hosted"`, and isolated `workbench-a11y.yml` WCAG 2.2 AA scan (`0` `critical`/`serious` across `390x844`, `1023x800`, `1024x800`, `1199x800`, `1200x900`).
12. **`P4` · MCP · `integration`:** Distinct RFC 8707 `aud`, no token passthrough, `aud`/`iss`/`tid`/`scp` checks, disabled DCR, `requestedBy := token.oid` (rejecting argument field), sandboxed MCP Apps CSP (zero outbound network), and hard-excluded writes & L1.

### 10.1 Eligible #2 Fold Byte-Budget & Offline Archive Inventory (§2.1 Baseline & Wave 2A/2B Sync)

| Scope / Artifact | Included Files | Measured Gzipped / Raw Bytes | Budget Ceiling |
| :--- | :--- | :--- | :--- |
| **Zone B Initial JS** (`/`) | `app.js` + `workbench.js` + `fixtures.js` + `assets/portal-theme.js` | `28,840 B` gz | `<= 81,920 B` gz (`80 KiB`) |
| **Zone A Deploy Initial JS** (`/deploy/`) | `deploy-{theme,data,core,page}.js` + `assets/engine/*.js` | `93,328 B` gz | `<= 98,304 B` gz (`96 KiB`; raised from `80 KiB` baseline for Wave 2A CAF C37 + BYO handoff) |
| **Zone A Assess Initial JS** (`/assess/`) | `portal-config.js` + `assess-catalog.js` + `assess-core.js` + `portal.js` + `assets/portal-theme.js` + `assets/engine/*.js` | `68,855 B` gz | `<= 81,920 B` gz (`80 KiB`) |
| **Zone A Status Initial JS** (`/status/`) | `status.js` + `assets/portal-theme.js` | `19,352 B` gz | `<= 81,920 B` gz (`80 KiB`) |
| **Combined SWA Bundle (`total_paths`)** | Zone B shell + DS CSS + 4 core `.woff2` + `deploy/` (18 files) + `assess/` + `status/` + `assets/engine/*.js` | `389,967 B` gz | `<= 409,600 B` gz (`400 KiB`; raised from `350 KiB` baseline for Wave 2A Deploy) |
| **`deploy/federalavd-deploy-offline.zip`** | Classic `file://` Deploy + engine + 4 core `.woff2` (`88,108 B`) + `fonts/LICENSE` | `254,737 B` raw | `<= 262,144 B` raw (`256 KiB`) |
| **`assess/avd-assess-offline.zip`** | Classic `file://` Assess + `portal-theme.js` + engine + 4 core `.woff2` (`88,108 B`) + `fonts/LICENSE` | `191,683 B` raw | `<= 262,144 B` raw (`256 KiB`) |
| **`status/avd-status-offline.zip`** | Classic `file://` Status + `portal-theme.js` + 4 core `.woff2` (`88,108 B`) + `fonts/LICENSE` | `136,824 B` raw | `<= 262,144 B` raw (`256 KiB`) |
| **Total `_dist/swa/` (Uncompressed)** | Full staged SWA output including all 3 offline `.zip` archives | `2,338,904 B` raw | `<= 2,621,440 B` (`2.5 MiB`) |
