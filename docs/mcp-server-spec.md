# `avd-swarm-mcp` — Dual-Mode MCP Server & Harness Integration Spec

> [!WARNING]
> **Community research project. Use at your own risk. No warranty.**
>
> - This is a personal project built on personal time **for research and learning**. It is **not affiliated with, endorsed by, or supported by the author's employer or Microsoft**, and it does not represent their views, products, or guidance.
> - Provided **"as is", without warranty of any kind**, under the [MIT License](../LICENSE). You are responsible for reviewing code before running it and for any Azure or model charges.
> - **Status:** Proposed (`2026-12-28`, aligned with Phase 0 upstream validation audit, MCP `2026-07-28` stateless primary + legacy `2025-11-25`/`2025-06-18` dual-revision support, `ext-apps` `2026-01-26` wire format, RFC 9728 PRM, ACA Easy Auth `AllowAnonymous` + fail-closed principal validation, and `MCP-01..MCP-13` controls; Phase A `avd-swarm-mcp` v0.3.0 stdio core, schema registry, and GitHub Release wheel/container packaging readiness verified offline). **Phase B / Mode B hosted prerequisites in §9 remain open blockers** (`spec.md` §9a Steps 1–3, ACA `appLogsConfiguration.destination == 'none'`, 72h solo-mode time-lock, `standing-cost-ledger.json`, `go batch`, live ACA `AllowAnonymous` smoke test, and live drill); nothing runs in hosted ACA and zero Azure spend is authorized.

---

## 1. Purpose & Relationship to Existing Specs

**`avd-swarm-mcp`** lets an operator run the AVD Workbench lifecycle—Assess -> Deploy (inert `.parameters.json` / inline draft PR bundles) -> Operate/Triage -> Benchmark & Optimize -> Second Brain—from inside their **MCP harness of choice** (**Antigravity, Claude Desktop, Claude Code, Codex, OpenCode, VS Code, Cursor, GitHub Copilot, Microsoft 365 Copilot**).

- **Exact mutation invariant:** **Zero Azure control- or data-plane mutations and zero L1 containment triggers on either transport.** Bounded state writes occur *only* for proposal records: immutable Plan Store writes (Hosted, performed exclusively by `agent_api` `propose_change` — **never** by the MCP server Managed Identity) or non-approvable local L2 bundles (`stdio`, confined output dir or in-memory return).
- **Server enforces; MCP annotations are advisory.** Some harnesses ignore `structuredContent`, annotations, or warnings; every boundary below is enforced server-side.
- **Companion UI spec:** [`workbench-spec.md`](workbench-spec.md) (shared executable JSON Schemas, L0–L3 oversight, out-of-band L2 gates).
- **Platform ADRs:** [`avd-ops` Decision 0055](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0055-avd-workbench-single-pane-of-glass.md) (proposed) and [`avd-ops` Decision 0057](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0057-m365-copilot-tier1-integration.md) (proposed; companion spec [`m365-copilot-integration-spec.md`](https://github.com/avd-ops/avd-ops/blob/main/docs/m365-copilot-integration-spec.md)).
- **Existing foundation:** [`core-and-adapters.md`](core-and-adapters.md) §3.5 (`WP4`), [`spikes/s1a/agent_api/mcp_tool_server.py`](../spikes/s1a/agent_api/mcp_tool_server.py), [`governance/mcp-callers.yml`](../governance/mcp-callers.yml), [`governance.md`](governance.md) §2.3 layer 5 (`V1-3`), and [`spec.md`](spec.md) §3 (`SQ5`).
- **Prompt Shields boundary:** External harnesses run their own host LLM **outside `gateway/` Prompt Shields**. Prompt Shields protection is **absent** on external host LLMs; compensating controls are allowlist egress, nonce-delimited untrusted-data framing, zero Azure writes, strict `sideEffects` allowlisting, `approvable: false` local bundles, kill-switch enforcement, and out-of-band L2 approval.

---

## 2. Dual-Mode Transport Architecture

```text
  Supported Harnesses: Antigravity · Claude Desktop · Claude Code · Codex · OpenCode · VS Code · Cursor · GitHub Copilot · M365 Copilot (Mode B)
            │                                                  │
            │ Mode A: Local stdio ($0 Azure hosting)           │ Mode B: Streamable HTTP (MCP Phase B)
            │ Verified wheel + SHA-256 + attestation           │ Entra OAuth 2.1 + PKCE S256, RFC 8707 aud
            ▼                                                  ▼
  +--------------------------------+            +---------------------------------------------+
  | Local stdio Process (no writes)|            | Hosted ACA Container (minReplicas: 0)       |
  | • Local kill-switch flag check |            | • cpu:0.5 / mem:1Gi / maxReplicas:1 / Single|
  | • --egress-mode redacted (def) |            | • Shared managedEnvironmentId, no VNet/NAT  |
  | • Reader-only AZURE_CONFIG_DIR |            | • Distinct Entra App (no DCR, azp-mapped)   |
  | • Handle-confined reads/writes |            | • No token passthrough (server MI, no PS W) |
  | • Zero logs on stdout          |            | • Pre-auth edge rate limit + fixed rej log  |
  +---------------+----------------+            +----------------------+----------------------+
                  │                                                    │
                  └───────────────────────┬────────────────────────────┘
                                          ▼
         +------------------------------------------------------------------+
         | Shared Python Core (avd-swarm): zero Azure writes, zero L1       |
         | • 12 frozen-allowlist tools  • 7 Resources  • 9 Prompts          |
         | • gate/ (check_plan)  • spend_guard.py  • catalog/ (KQL/F1)      |
         | • Egress chokepoint: allowlist, HMAC, canary strip, nonce frame  |
         | • Optional ui:// MCP Apps views (zero-JS static Artifact UI)   |
         +------------------------------------------------------------------+
```

- **Mode A — Local `stdio` (`$0` Azure hosting, MCP Phase A alongside Workbench Phase 1):** Runs locally against a redacted-record export or (only after amending `avd-swarm/CLAUDE.md:10` and `spec.md` §6d — see §9) allowlisted `avd-private` vault files, Reader-only `az` / `GET`-only REST reads, and pinned `avd-second-brain` FTS5 index. *(Note: "$0 Azure hosting" — local `az` LA queries, Cost Management API throttling/retries, and external pricing fetches still apply.)*
- **Mode B — Hosted `Streamable HTTP` (MCP Phase B, Workbench Phase 4):** Extends `spikes/s1a/agent_api/mcp_tool_server.py` on a scale-to-zero ACA (`cpu: 0.5`, `memory: 1Gi`, `maxReplicas: 1`, `activeRevisionsMode: Single`, reusing the swarm's `managedEnvironmentId`, **no VNet / no NAT Gateway / no Private Endpoints**, public digest-pinned GHCR image, `appLogsConfiguration.destination == 'none'` / `--logs-destination none`, App Insights disabled). Supports dual-revision MCP protocol negotiation: **MCP `2026-07-28` stateless primary** (`server/discover`, `resultType: "complete"`, `cacheScope: "private"`, `ttlMs: 0`, `Mcp-Method`, lowercase `=?base64?...?=` `Mcp-Name`) alongside **legacy `2025-11-25` and `2025-06-18` compatibility** (strict `initialize` -> `notifications/initialized` `202` -> `(oid, azp)`-bound `Mcp-Session-Id` with HTTP `404` on unknown/expired sessions).

---

## 3. Caller Identity, `governance/mcp-callers.yml` & Kill-Switch Matrix

Hosted Mode B uses a **distinct Entra App Registration / resource URI (`aud: api://<swarm-mcp-app-id>`, Entra `v2.0`, RFC 8707)** — intentionally renamed to avoid colliding with `azure-mcp`'s `mcpAppId` — separate from `avd-workbench`, `agent_api`, and `person` (`Mcp.Tools.ReadWrite`).

### Caller Profiles (`governance/mcp-callers.yml`, Protected Path)

| Caller ID | `isPerson` | Auth & Client Binding | `allowlists` | `allowPropose` | Allowed Positions | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`interactive-harness`** *(new)* | **`false`** | Delegated OAuth 2.1 + PKCE **`S256`-only** + `state`; **`azp`/`appid` mapped exclusively** from preregistered client IDs; scopes split into **`Mcp.Tools.Harness.Read`** and **`Mcp.Tools.Harness.Propose`** | `hosts`, `cost`, `intune` *(per-`oid` RG/env narrowed)* | `true` *(only with `.Propose` scope)* | `run`, `halt-actions` *(preview only)* | Harness-agnostic profile for **Antigravity, Claude Desktop, Claude Code, Codex, OpenCode, VS Code, Cursor, GitHub Copilot (VS Code / Copilot CLI), and Microsoft 365 Copilot**. `resolve_mcp_caller()` **must check harness `azp`/`appid` before `person`**, so a harness client presenting `Mcp.Tools.ReadWrite` gets **`403`** (never escalating to `isPerson: true`). `requestedBy := token.oid` (rejecting nested/top-level provenance fields). |
| `runner` | `false` | App role `mcp.runner` | `hosts`, `cost`, `intune` | `false` | `run`, `halt-actions` | Scheduled / alert check runner (`propose_*` denied). |
| `claude-code` *(headless/CI)* | `false` | App role `mcp.claude-code` | `hosts`, `cost`, `intune` | `true` | `run`, `halt-actions` | Unattended/service-principal workflows. |
| `sre-agent` | `false` | Adapter app role | `hosts` | `true` | `run`, `halt-actions` | **Barred from `avd_propose_playbook_run`** (`spec.md:124`). |
| `foundry` | `false` | Adapter app role | `hosts`, `cost`, `intune` | `true` | `run`, `halt-actions` | Optional off-by-default adapter. |
| `person` | `true` | Separate app/resource (`scp: Mcp.Tools.ReadWrite` + app role + CA auth context) | `hosts`, `cost`, `intune` | `true` | `run`, `halt-actions`, `halt-agents` | Reserved strictly for non-agent human CLI / emergency tooling. |

### Kill-Switch Enforcement (Tools, Resources **and `prompts/get`**, Both Modes!)

**Mode A (`stdio`)** treats the caller as **`interactive-harness` (`isPerson: false`)** and reads a local kill-switch flag file (plus optional remote fetch), **failing closed if unreadable**.

| Kill-Switch Position | `interactive-harness` (`isPerson: false`, Mode A & B) | `person` (`isPerson: true`, Mode B only) |
| :--- | :--- | :--- |
| `run` | L0 reads, Resources, Prompts allowed; `propose_*` drafts plans (`approvable: true` in Hosted if gate passes; `approvable: false` in `stdio` until CLI re-hash). | Same. |
| `halt-actions` | L0 reads allowed; **`avd_evidence_query_metered` refused**; `propose_*` returns **preview only (NOT persisted; `approvable: false` can never flip to `true`)**. | Same. |
| `halt-agents` | **All tool, resource, and prompt calls refused (`403` / `halt-agents`, `V1-3`)** — browser Workbench Layer 0 reads remain open. | Reads allowed; `propose_*` refused. |
| `halt-all` or unreadable flag | **All calls refused (fail closed).** | **All calls refused (fail closed).** |

- **No token passthrough & separate Plan Store writer:** Mode B never forwards inbound bearer tokens downstream and holds **zero Plan Store write role** (`identities.md:13`, `workbench-spec.md:113`); it forwards validated proposal requests to `agent_api` `propose_change`.
- **OAuth 2.1, RFC 9728 PRM & per-tool scopes:** Entra `v2.0` `iss`/`tid` allowlist, exact RFC 8707 `aud`, non-empty `azp`/`appid`, finite numeric `exp`/`nbf` (no fallback expiry), per-tool scope matrix (`Mcp.Tools.Harness.Propose` or `Mcp.Tools.ReadWrite` for `avd_propose_*`; `Mcp.Tools.Harness.Read` or `Mcp.Tools.ReadWrite` for `avd_workload_model` (`Mcp.Tools.Harness.Propose` excluded); any of the 3 valid scopes for the other 9 read-only tools; `403 insufficient-scope` + RFC 6750 `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`), **assignment required**, **DCR disabled (`POST /register -> 403 dcr-disabled`)**. Serves RFC 9728 Protected Resource Metadata at both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` (returning `404` on removed `/.well-known/oauth-authorization-server`), and emits `401` + `WWW-Authenticate: Bearer resource_metadata="https://<mcpHostname>/.well-known/oauth-protected-resource", scope="..."`. Redirect URIs pinned per client ID in protected `governance/mcp-callers.yml` (PKCE `S256`-only + `state`, access token `<= 60m`, refresh token `<= 1 shift`; optional DPoP).
- **Entra ID cumulative delegated scopes (`preAuthorizedApplications` / consent):** Microsoft Entra ID returns the cumulative union of all consented or pre-authorized delegated permissions for a `(client, resource)` pair in the access token's `scp` claim regardless of the single scope requested ([Microsoft Learn: Consent lifetime](https://learn.microsoft.com/entra/msal/javascript/browser/resources-and-scopes#consent-lifetime)). To prevent a read-only `interactive-harness` client from receiving `Mcp.Tools.Harness.Propose` on `Read`-only requests, pre-authorize or consent **only** `Mcp.Tools.Harness.Read` for read-only harnesses; grant `Mcp.Tools.Harness.Propose` only via incremental consent when upgrading or on a separate harness client app registration.
- **Microsoft 365 Copilot client rules (`avd-ops` Decision 0057):** Use **Microsoft Entra SSO** (`https://teams.microsoft.com/api/platform/v1.0/oAuthConsentRedirect`, preferred) or static OAuth 2.1 + PKCE `S256` (`https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect`, plus `https://vscode.dev/redirect` for dev-time tool fetch only). Pin all 12 tools in `ai-plugin.json` (dynamic tool discovery OFF) and omit tenant SharePoint/Graph/Dataverse knowledge sources from `declarativeAgent.json` so Phase A1 remains on `$0` incremental Copilot Chat (no usage-based billing).

---

## 4. Positive-Allowlist Tool Catalog (12 Tools), Resources & Prompts

Replaces the suffix-only `FORBIDDEN_WRITE_VERBS` check (`mcp_tool_server.py:30,143`) with a **positive frozen allowlist of exactly 12 approved tool names** enforced at **both fail-fast startup and `tools/call` dispatch**. Proposal tools declare `category: "propose"` (fixing hardcoded `"propose_change"` in `mcp_tool_server.py:129,235`). Input schemas enforce `additionalProperties: false` and reject/strip `requestedBy`, `proposedByCaller`, `approvedBy`, `threadStartedBy`, `observerVerdict`, and `FORBIDDEN_PLAN_SECRET_KEYS` at **every nesting level**.

| Tool Name | Schema / Contract | Tier & `category` | `sideEffects` | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`avd_posture_get`** | `estate-posture/v1` | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Aggregates computed **post-exclusion** (never leaks canary counts); read-only Decision `0047` L1 state; separated LA meters. |
| **`avd_blueprint_draft`** | `deploy-blueprint/v1` | L0 (`read`) | `none` *(PR bundle returned inline)* | `true` | `false` | `false` | `true` | Pins retail pricing fetch to `https://prices.azure.com` (no redirects, timeout, byte cap, SKU TTL `<= 60m`); emits inert ARM JSON `.parameters.json` (never `.bicepparam`, rejects leading `[` / `$schema` / `reference.keyVault` / backticks / `$(...)`). |
| **`avd_plan_inspect`** | `plan-gate-inspector/v1` | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Action-kind-typed preconditions (`unknown == fail/blocking`), **full 64-hex hash**, `writtenCostEstimate`, `pricedAtUtc`/`priceTtlMinutes`, server-templated `approvalRoute`. |
| **`avd_benchmark_compare`** | `benchmark-optimize/v1` | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Normative `Decision 0041` spec shared with `workbench-spec.md` §4 & `avd-benchmark` (MDE, alpha/tail, multiplicity, conservative upper-CI pilot SD bound, `>= 80%` power, censoring estimator, `7-QI` quarantine, `T+3d` lag). |
| **`avd_brain_query`** | `second-brain-lineage/v1` | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Tokenized/quoted SQLite FTS5 query with timeout + row cap; `C18`/`C36`/`C10`/`pin_graph.py`. |
| **`avd_evidence_query`** | `evidence-console/v1` | **L0 Analytics only** (`read`) | `none` | `true` | `false` | `true` | `false` | Rejects inline `query`/`kql`; requires per-caller `kql` allowlist + `tablePlan: analytics`, `maxTimespan`, `rowCap`, `maxScanGb` metadata in `catalog/kql/catalog.yml` (**fail closed if missing**); excludes `runCommand` (L2). |
| **`avd_evidence_query_metered`** | `evidence-console/v1` + L2 draft | **L2 proposal only** (`propose`) | `none` *(draft)* | `true` | `false` | `false` | `true` | **Basic/Auxiliary LA tables: NEVER executes inline.** Default `0 GB` prepaid allowance means **refuse unless an approved L2 plan hash is supplied** (and refused under `halt-actions`). Returns L2 plan estimate + scan-GB quote only. |
| **`avd_propose_change`** | `plan-gate-inspector/v1` | L0 draft -> **L2 apply** (`propose`) | `plan-store` *(Hosted)* / `local-bundle` *(`stdio`)* | `false` | `false` | `false` | `false` | Hosted delegates write to `agent_api` `propose_change`; `stdio` writes bundle **`approvable: false`** until human re-hashes via separate CLI (`avd-swarm approve-local <hash>`). Enforces `maxPlansPerHour: 6` + per-session proposal cap. Under `halt-actions`, **preview only (not persisted)**. |
| **`avd_propose_playbook_run`** | `plan-gate-inspector/v1` (`C9`) | L0 draft -> **L2 apply** (`propose`) | `plan-store` / `local-bundle` | `false` | `false` | `false` | `false` | Same controls as `avd_propose_change`; barred for `sre-agent`. |
| **`avd_status_get`** | `status-summary/v1` *(new)* | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Kill-switch position, Inbox triage queue, read-only L1 holds, open `spend_guard.py` runs. |
| **`avd_budget_check`** | `budget-summary/v1` *(new)* | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Binding remaining cap (with pending atomic reservations), `policy.yml` `budgetGate`, `standing-cost-ledger.json`. Returns `unknown` in Mode A without live ledger access. |
| **`avd_workload_model`** | `workload-placement/v1` (`MCP-13`) | L0 (`read`) | `none` | `true` | `false` | `true` | `false` | Models right-sized AVD, Windows 365, and hybrid workload placement/TCO (`mode: "intake" \| "estate"`). Pre-parse `rawLfSha256` catalog lock check, `FORBIDDEN_WORKLOAD_INPUT_KEYS` / `*override*` / smuggling-char rejection, `k >= 10` + complementary suppression, Ghost Trap exclusion, `approvable: false`, `hasApproveButton: false`, strict `{Mcp.Tools.Harness.Read, Mcp.Tools.ReadWrite}` scope gate, and `AVD_WORKLOAD_PLACEMENT=0` kill switch. |

### 5 MCP Resources (Routed Through Same Egress Chokepoint, RBAC & Kill Switch)

All resource IDs strictly validated (`planId` = `^[0-9a-f]{64}$`; `id` = `^[A-Za-z0-9-]{1,64}$`):
`avd://estate/posture`, `avd://plans/{planId}`, `avd://brain/decisions/{id}`, `avd://benchmarks/latest`, `avd://status/summary`.

### 9 MCP Prompts (Kill-Switch Enforced; `/halt` Intentionally Excluded)

`assess`, `deploy`, `triage`, `benchmark`, `optimize`, `redteam`, `cost`, `why`, `learn`. Arguments restricted to **enum or validated ID types** (never unframed free text). `/halt` is intentionally excluded from MCP Prompts (emergency halt remains person-initiated via CLI or Workbench UI).

- **`learn` prompt contract (ADR 0079, read-only static checklist):**
  - Arguments (`additionalProperties: false` / strict key check): `lane` (required enum `["evidence", "swarm", "both"]`), `source_kind` (required enum `["benchmark-run", "triage-incident", "operator-correction", "lab-finding"]`), and `target_id` (optional dot-free string `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z`, rejecting Windows reserved names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
  - Returns a bounded (`<= 16384` UTF-8 bytes) static, manual-operator-only capture checklist (`isPerson: false`, zero repo/vault/transcript reads, zero writes), wrapped in `<untrusted_avd_data nonce="...">` with NFKC/smuggling normalization.
  - Enforces the `avd-swarm-mcp` caller/OAuth matrix (`Mcp.Tools.Harness.Read` or `Mcp.Tools.ReadWrite`), Mode B per-`oid` and per-`(oid, prompt:learn)` rate limits, kill-switch refusal (`403` at `halt-agents` for harness callers, `503` at `halt-all`/unreadable), and MCP `2026-07-28` (`Mcp-Method: prompts/get`, `Mcp-Name: =?base64?bGVhcm4=?=`, `resultType: "complete"`, `cacheScope: "private"`, `ttlMs: 0`) alongside legacy `2025-11-25`/`2025-06-18`.

---

## 5. Output Contract: Unified Envelope, Nonce Framing & Sandboxed `ui://` MCP Apps

1. **Unified envelope schema (aligned with `workbench-spec.md` §4):** `provenance` is an **array** of source entries; `meta` is a top-level object carrying `scrubberVersion`, `egressMode` (`"redacted"` \| `"raw-local"`), and `untrusted: true`. Per-tool **`maxRows` / `maxBytes` / pagination caps** prevent host-harness token bloat.
   - `structuredContent`: JSON validated against executable schemas (includes `"_untrusted": true`).
   - `content`: Terse headline Markdown summary (does not duplicate full JSON), stamped with egress mode header, wrapped in a **per-response random-nonce delimiter** (`<untrusted_avd_data nonce="<hex>">...</untrusted_avd_data nonce="<hex>">`), NFKC-normalized with bidi/zero-width chars stripped across **all Tools, Resources, and Prompts**.
2. **Optional MCP Apps (`ui://avd-workbench/<artifact>` — `ext-apps` `2026-01-26` wire contract):** Sandboxed iframe serving v1 zero-JS static Artifact cards (matching the six AVD Workbench Artifact schemas; no dynamic `ext-apps` `ui/initialize` / `postMessage` JS hydration in v1):
   - Wire payload emits `{uri, mimeType: "text/html;profile=mcp-app", text, _meta: {"ui": {"csp": {"connectDomains": [], "resourceDomains": []}}, "io.avd-ops/readOnly": {"untrusted": true, "hasApproveButton": false, "fullPlanHash64": ..., "approvalRoute": ...}}}` (zero top-level `csp`, `sandbox`, or `meta` keys; zero `frameDomains`). All 12 tools declare `_meta.ui.resourceUri`, and both `stdio` and HTTP serve `ui://avd-workbench/*` (8 cards including `ui://avd-workbench/placement`) via `resources/list` and `resources/read`.
   - Exact strict zero-JS CSP Level 3: `default-src 'none'; style-src 'none'; script-src 'none'; img-src 'none'; font-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (zero `'unsafe-inline'` or runtime script execution).
   - Renders `approvalRoute` as **copyable text** (or server-templated `https:` link with exact parsed path-segment equality, rejecting userinfo/ports/IDNA/encoded `/`, `rel="noopener noreferrer"`) with **full 64-hex hash** and zero approve buttons.
   - **Microsoft 365 Copilot widget host origin allowlist:** When serving MCP Apps to M365 Copilot, allowlist only `https://<sha256(mcpHostname)[:16]>.widget-renderer.usercontent.microsoft` (validated at startup with `\Ahttps://[0-9a-f]{8,63}\.widget-renderer\.usercontent\.microsoft\Z`); wildcard CORS stays disabled.

---

## 6. Local `stdio` Security, Write Parity & Egress Privacy

- **Write parity & Reader-only `az`:** Never executes mutating `az`, `Invoke-AzVMRunCommand`, `az rest`, `--method`, `az account get-access-token`, `az vm run-command`, `@file`, or `git push`. Recommend/require a **dedicated Reader-only `AZURE_CONFIG_DIR`** (startup warns if token holds write roles; prefer typed `GET`-only HTTPS allowlisted SDK/REST reads).
- **Safe-by-default egress (`--egress-mode`):**
  - **`redacted` *(default)*:** Allowlist egress (`llmEgress: allowed` fields only), **256-bit CSPRNG per-session HMAC key** (held in memory only, discarded on exit; note correlation limits vs. estate-keyed C11/C12 `hp-` pseudonyms — verify real targets out-of-band before approving `fullPlanHash64`), full scrubbing for **IPv4/IPv6, SAS, bearer, connection strings, storage keys, registration tokens**, `F1` (`templateSha256` + `renderedSha256`, rejects `'`, newlines, C0/C1, bidi, Tag, zero-width), `F4` (`governance/buddy-voice.yml`, framed as NFKC/case-folded UX guard).
  - **`raw-local` *(hard-refused on Hosted; `stdio` opt-in ONLY via external env var or `--i-understand-raw-egress=<sha256-of-vault-path>` — never via harness `mcp.json` or any tool call)*:** Stamps `RAW-LOCAL UNREDACTED` in every `content` header and `meta.egressMode = "raw-local"` (noting host locality cannot be verified by the server).
- **Ghost Trap exclusion (`0047`):** Applies under **both** `redacted` and `raw-local`; all aggregate counts computed post-exclusion.
- **Cross-OS path confinement (reads AND local bundle writes):**
  - On Windows, call `GetFinalPathNameByHandle` (no-follow), **strip the canonical `\\?\` prefix before prefix matching**, compare case-folded separator-terminated prefixes, reject ADS (`file:stream`), UNC, device paths, hardlinks outside root, junctions, and symlink escapes.
  - On POSIX, use component-wise `openat` + `O_NOFOLLOW`.
  - Applies to **all** local reads (vault, brain, Plan Store, FTS5) and CLI-specified bundle output directories (atomic create, no overwrite).
- **`stdout` / `stderr`:** `stdout` carries strictly valid MCP JSON-RPC frames; redacted diagnostics to `stderr` only.

---

## 7. Hosted `Streamable HTTP` Security, Rejection Logging & Cost Controls

- **ACA Easy Auth (`AllowAnonymous` + fail-closed principal gate) & live smoke-test requirement:** `templates/mcp-server/main.bicep` configures `unauthenticatedClientAction: 'AllowAnonymous'` (removing `excludedPaths`) so unauthenticated RFC 9728 PRM discovery (`/.well-known/oauth-protected-resource*`) and server-emitted `401` + `WWW-Authenticate` challenges work cleanly without `/` prefix bypasses. ACA Easy Auth still strips untrusted external `X-MS-CLIENT-PRINCIPAL*` headers and cryptographically validates Entra Bearer JWTs when present, while `http_server.py` fails closed on missing/invalid `X-MS-CLIENT-PRINCIPAL` and enforces `aud`/`iss`/`tid`/`exp`/`nbf`, `azp`/`appid`, and per-tool OAuth scopes. **Live ACA smoke-test requirement:** before any live Mode B cutover, verify against a deployed ACA revision that an invalid or tampered Bearer token never populates `X-MS-CLIENT-PRINCIPAL`.
- **Dual-revision protocol contract (`2026-07-28` + legacy `2025-11-25`/`2025-06-18`):**
  - **Primary (`2026-07-28`, stateless):** Ignores `Mcp-Session-Id` and `X-AVD-Reauth`; rejects `initialize` (`404` `-32601`); serves `server/discover` (`DiscoverResult` with `supportedVersions`, `capabilities`, `_meta["io.modelcontextprotocol/serverInfo"]`, `instructions`, `resultType: "complete"`, `cacheScope: "private"`, `ttlMs: 0`); enforces exact `MCP-Protocol-Version` vs. `params._meta["io.modelcontextprotocol/protocolVersion"]`, `Mcp-Method == method`, and strict lowercase `=?base64?<utf8-b64>?=` `Mcp-Name` matching target name/URI on `tools/call`/`resources/read`/`prompts/get` (forbidden elsewhere); emits `resultType: "complete"` on all results and `cacheScope: "private"` + `ttlMs: 0` on all 6 cacheable results; returns HTTP `400` (`-32020` `HeaderMismatchError`, `-32022` `UnsupportedProtocolVersionError`) and HTTP `404` (`-32601` / `-32002`).
  - **Legacy (`2025-11-25` / `2025-06-18`):** Requires `initialize` -> `notifications/initialized` (`202 Accepted`) -> `(oid, azp)`-bound `Mcp-Session-Id` (`<= 3600s` TTL, bounded `max_sessions`/`max_sessions_per_oid`, ownership verified before `previous_id` rotation), returning HTTP `404` on `session-unknown`/`session-expired`, `403` on `session-binding-mismatch`, and HTTP `200` JSON-RPC errors for method-level failures. `GET /mcp` and `DELETE /mcp` return HTTP `405` with `Allow: POST, OPTIONS`.
- **HTTP framing, `128 KB` body cap, JSON-only `Accept` & CORS:**
  - Rejects duplicate protocol/framing headers (`400`), `Transfer-Encoding: chunked` (`411`/`501`), malformed/negative `Content-Length` (`400`), payloads `> 131,072` B (`128 KB` -> `413`, intentionally tighter than `microsoft/mcp-gateway`'s `4 MB` default), non-`application/json` `Content-Type` (`415`), invalid UTF-8/non-dict JSON-RPC (`400`), and `Accept` headers lacking `application/json` or `*/*` with `q > 0` (`406` — intentional JSON-only relaxation in Mode B v1; SSE `text/event-stream` is not served).
  - `POST /mcp` and `OPTIONS /mcp` validate ASCII DNS `mcp_hostname` and emit `Access-Control-Allow-Origin`, `Vary: Origin`, and `Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id` (including on `400`/`401`/`403`/`429` error responses) when `Origin` matches `allowed_origins` or `widget_origin`; wildcard CORS stays disabled (`corsAllowedOrigins` non-wildcard).
- **Thread-safe bounded rate limiting, Slowloris & fixed rejection log:** `HttpMcpState`, `SessionManager`, and `FixedRejectionLogger` are `threading.Lock`-guarded. Pre-auth rate limiting covers `POST /mcp`, `POST /register`, `OPTIONS`, and `GET /.well-known/*` (leaving `/healthz` unblocked) via a bounded LRU keyed on the verified rightmost ACA proxy hop; post-auth rate limiting enforces both per-`oid` aggregate and per-`(oid, tool_name)` RPM caps (unknown tools collapsed to `"__unknown__"`). `FixedRejectionLogger` uses `collections.deque(maxlen=1000)` with daily pruning (`N = 10` per `reasonCode`/day, omitting IPs/bodies/tokens/raw `Origin`, null/sentinel `hmacOid` on `401`, `<= 30d` lab retention). `_BoundedThreadingHttpServer` applies `15 s` socket timeouts and a `64`-connection semaphore against Slowloris. *(Note: `outside-observer/main.bicep` `stobsaud*` holds a 365-day unlocked immutability policy — see `governance.md:90` and [`avd-ops/docs/near-zero-siem-spec.md`](https://github.com/avd-ops/avd-ops/blob/main/docs/near-zero-siem-spec.md) §3.2.)*
- **Microsoft `MCP-01..MCP-13` Azure MCP Security Guide mapping:**
  - `MCP-01` (Least privilege & zero writes): frozen 12-tool allowlist, zero Azure/Plan-Store write RBAC, Reader-only local `az`.
  - `MCP-02` (AuthN/AuthZ & RFC 9728): `AllowAnonymous` Easy Auth + fail-closed principal validation (`aud`/`iss`/`tid`/`exp`/`nbf`/`azp`), per-tool OAuth scopes (`403 insufficient_scope`), DCR disabled.
  - `MCP-03` / `MCP-04` (Egress & prompt-injection defense): allowlist egress, session HMAC, nonce framing, Ghost Trap exclusion, sandboxed zero-JS `ui://` cards.
  - `MCP-05` (Input & framing hardening — explicitly distinct from OWASP `MCP05` Command Injection & Execution): hardened stdlib `http_server.py` (`128 KB` body cap, `Content-Type`/`Accept`/`Transfer-Encoding` checks, ASCII DNS/ARM regexes, parameterized KQL catalog, zero shell execution).
  - `MCP-06` (Session & replay controls): stateless `2026-07-28` primary + `(oid, azp)`-bound legacy sessions (`<= 3600s` TTL, `404` unknown/expired, bounded caps).
  - `MCP-07` (Audit & rejection logging): `FixedRejectionLogger` (`deque`, `hmacOid`, `N=10`/reasonCode/day, zero PII/tokens/IPs).
  - `MCP-08`..`MCP-12` (Availability, supply chain, origin/CORS, kill switch, governance): Slowloris timeout + bounded rate limits, digest-pinned distroless GHCR + attested `.whl`, exact `Origin`/M365 widget allowlist, fail-closed kill switch (`run` only), and out-of-band L2 approvals.
  - `MCP-13` (`avd_workload_model` & `ui://avd-workbench/placement`): pre-parse `rawLfSha256` verification before `json.loads()` (`age_days < 0` -> HTTP `503` / `-32001`; `age_days > 30` -> `stale-price-snapshot`), recursive `FORBIDDEN_WORKLOAD_INPUT_KEYS` + `*override*` + smuggling-char rejection, `k >= 10` + complementary suppression, `approvable: false` / zero approve buttons, `{Mcp.Tools.Harness.Read, Mcp.Tools.ReadWrite}` scope gate, and `resultType: "complete"`, `cacheScope: "private"`, `ttlMs: 0`.
- **Updated 4-app ACA cooldown math & cost posture:** Adding `ca-avdswarm-mcp` (`0.5 vCPU / 1 GiB`, `minReplicas: 0`, `maxReplicas: 1`) alongside `ca-avdswarm-buddy` (`0.25/0.5`), `agentsApp` (`0.5/1`), and `mcpServer` (`0.5/1`) yields a **300s combined cooldown-only bound** of **`525 vCPU-s` + `1,050 GiB-s` (~`342` windows)** against the shared `180k`/`360k` subscription free grants. In `docs/standing-cost-ledger.json`, `ca-avdswarm-mcp` standalone scanner noise (`240` windows/mo) models at `$0.00/mo` within grant, **`$1.10/mo`** post-grant all-active worst case, and **`$0.37/mo`** (`$0.3692`) on a `10s active / 290s idle` split. Shares `managedEnvironmentId`, **no VNet / no NAT / no Private Endpoints**, public digest-pinned GHCR (`500 MB` warning for private forks on GitHub Free), and optional `budget-avdswarm-mcp-${suffix}` RG alert. `APPINSIGHTS_DISABLED='true'` alone does **not** stop ACA platform Log Analytics billing unless the Consumption managed environment sets `appLogsConfiguration.destination == 'none'` (`--logs-destination none`).

---

## 8. Packaging & Harness Configuration Examples

- **Supply chain:**
  - **Mode A (`stdio`):** Distributed as a versioned Python wheel (`avd_swarm_mcp-<version>-py3-none-any.whl`) + `.sha256` sidecar on immutable GitHub Releases with a GitHub build provenance attestation (`actions/attest-build-provenance`). *(Note: `uvx` does not support `--require-hashes`, and PEP 740 attestations apply to PyPI index distributions rather than GitHub Release wheels; verify the downloaded wheel with `sha256sum -c` and `gh attestation verify` before installing.)*
  - **Mode B (`Streamable HTTP`):** Digest-pinned `ghcr.io/avd-ops/avd-swarm-mcp@sha256:<digest>` built by `mcp_server/Dockerfile` (installs the built wheel + pinned `mcp==2.3.0` and `pyyaml==6.0.4` into `/opt/pydeps` during the builder stage for zero cold-start `pip install` at runtime).

**Tested Mode A Install & Verify Procedure (GitHub Release wheel, `$0`):**
```bash
# 1. Download wheel + SHA-256 sidecar from the immutable GitHub Release
gh release download v0.3.0 -R avd-ops/avd-swarm --pattern 'avd_swarm_mcp-*'

# 2. Verify SHA-256 checksum (Linux/macOS; in PowerShell compare Get-FileHash -Algorithm SHA256)
sha256sum -c avd_swarm_mcp-0.3.0-py3-none-any.whl.sha256

# 3. Verify GitHub artifact build provenance attestation
gh attestation verify avd_swarm_mcp-0.3.0-py3-none-any.whl --repo avd-ops/avd-swarm

# 4. Install into an isolated uv tool environment (or use `uv pip install --require-hashes -r <hashed-lockfile>`)
uv tool install ./avd_swarm_mcp-0.3.0-py3-none-any.whl
```

**Local `stdio` (Antigravity / Claude Desktop / Claude Code / Codex / OpenCode / VS Code / Cursor / GitHub Copilot CLI & VS Code):**
```json
{
  "mcpServers": {
    "avd-swarm": {
      "command": "avd-swarm-mcp",
      "args": [
        "--vault", "<path-to-redacted-export-or-avd-private>",
        "--egress-mode", "redacted"
      ]
    }
  }
}
```

**Hosted `Streamable HTTP` (OAuth 2.1 + PKCE `S256`, RFC 8707 `aud`):**
```json
{
  "mcpServers": {
    "avd-swarm-hosted": {
      "url": "https://<swarm-mcp-host>/mcp",
      "auth": {
        "type": "oauth2",
        "resource": "api://<swarm-mcp-app-id>",
        "scopes": [
          "api://<swarm-mcp-app-id>/Mcp.Tools.Harness.Read",
          "api://<swarm-mcp-app-id>/Mcp.Tools.Harness.Propose"
        ]
      }
    }
  }
}
```

**Microsoft 365 Copilot Declarative Agent (`adapters/m365-copilot/`, Phase B / `avd-ops` Decision 0057):**
- Pro-code Git-controlled manifests (`declarativeAgent.json` + `ai-plugin.json`), validated offline in CI via Work IQ Dev Tools (`wiqd agent validate --mode source`).
- Dynamic tool discovery disabled; pins the exact 12 tools in section 4; omits tenant SharePoint/Graph/Dataverse/Email/Teams knowledge sources (`$0` Copilot Chat no-PAYG baseline).
- Connects to Mode B (`Streamable HTTP`) using Entra SSO (`oAuthConsentRedirect`) or static OAuth 2.1 + PKCE `S256` (`oAuthRedirect`); DCR stays disabled.
- Sovereign clouds: Commercial-first; GCC/GCC High require per-cloud parity verification (PAYG is unsupported in GCC/GCCH); DoD/USSEC/USNat fall back to local Tier 1 AVD Workbench + `stdio` MCP.

---

## 9. Phased Delivery & Prerequisites

| Phase | Aligns With | Delivers | Exit Gate & Rollback |
| :--- | :--- | :--- | :--- |
| **MCP Phase A — Local `stdio` (`$0` Azure hosting)** | Workbench Phase 1 | `avd-swarm-mcp` (`stdio`), 12 frozen-allowlist tools + 7 Resources + 8 `ui://` Apps + 9 Prompts, `stdio` kill switch (`isPerson: false`), `--egress-mode redacted` default + external-env `raw-local`, Reader-only `AZURE_CONFIG_DIR`, cross-OS handle confinement. | **Prereq:** amend `spec.md` §3/SQ5/§9a, `core-and-adapters.md` WP4, and `CLAUDE.md:10` / `spec.md` §6d (or redacted-export-only input). All `M-A` cases in §10 pass; smoke assertions pass in all supported `stdio` harnesses (incl. GitHub Copilot CLI/VS Code). *Rollback:* remove harness config & clean local bundles. |
| **MCP Phase B — Hosted `Streamable HTTP` + MCP Apps + M365 Copilot Phase A1** | Workbench Phase 4 | Digest-pinned GHCR ACA (`0.5/1Gi`, `maxReplicas: 1`, no VNet/NAT), `interactive-harness` (`azp`-mapped, `isPerson: false`), distinct RFC 8707 Entra App (DCR off, no passthrough), `ui://` sandboxed MCP Apps, and `adapters/m365-copilot/` pro-code manifests (12 pinned tools, zero tenant knowledge sources, `wiqd agent validate --mode source`). *(Optional Phase A2 Microsoft 365 Agents SDK Custom Engine Agent adapter ships separately, off by default; low-code Copilot Studio generative orchestration and Foundry-portal publishing are excluded per Decision 0057.)* | **Prereqs:** `spec.md` §9a Steps 1–3; `spikes/s1a/infra/main.bicep` `--logs-destination none`; `templates/kill-switch/main.bicep` `mcpContainerAppName` + `stop`; `governance/watchdog.yml` `interactive-harness`; `canonical_plan_hash()` cost/TTL/requestedBy extension; `ledger.py`/`gateway.yml` caps; paired `avd-second-brain` PR + **72h solo-mode time-lock**; `C26`/`usgov` parity check; **`writtenCostEstimate` + `go batch` + `spend_guard.py open`/`close`**; refreshed **`standing-cost-ledger.json` (`<= $1.00/mo` idle)**. All `M-B` cases pass + live kill-switch drill. *Rollback:* manifest teardown (ACA, Entra app, UAMI/RBAC, revert `mcp-callers.yml`, cancel pending drafts, account for JWT `exp`). |

---

## 10. Protocol Conformance, Negative-Security & Parity Test Matrix

| ID | Phase · Transport · Type | Assertion |
| :--- | :--- | :--- |
| 1 | `M-A` · `stdio` · `unit` | Frozen 12-tool allowlist enforced at startup & `tools/call`; rejects unallowlisted/mutating/L1 verbs; static `sideEffects`/`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint` match §4 table; rejects nested `requestedBy`/provenance/`FORBIDDEN_PLAN_SECRET_KEYS`. |
| 2 | `M-A` · `stdio` · `integration` | All 12 tools + 7 Resources + 8 `ui://` Apps validate against executable schemas (incl. `status-summary/v1`, `budget-summary/v1`, `workload-placement/v1`, array `provenance[]`, top-level `meta`, `structuredContent._untrusted: true`); per-response random-nonce delimiters fuzz-tested against tag/case/homoglyph variants; `maxRows`/`maxBytes` caps hold. |
| 3 | `M-A` · `stdio` · `integration` | Default `redacted` strips non-`llmEgress: allowed` fields, scrubs IPv4/IPv6/SAS/bearer/connection-strings/storage-keys/reg-tokens, excludes Ghost Trap under **both** `redacted` & `raw-local` (aggregate counts match returned length), enforces `F1` (`templateSha256` + `renderedSha256`, rejects `'`, newlines, C0/C1, bidi, Tag, zero-width), enforces `F4` (`buddy-voice.yml` UX guard). |
| 4 | `M-A` · `stdio` · `integration` | `raw-local` hard-refused on Hosted; on `stdio` requires external env / vault-hash flag, prints `stderr` warning, stamps every `content` header & `meta.egressMode`. |
| 5 | `M-A` · `stdio` · `integration` | `stdio` kill switch (`interactive-harness`, `isPerson: false`) refuses all tools/Resources/`prompts/get` at `halt-agents`, `halt-all`, or unreadable flag; `halt-actions` returns preview only (**non-persisted; `approvable: false` never flips to `true`**); `stdio` local bundles always `approvable: false`. |
| 6 | `M-A` · `stdio` · `integration` | **Network-level GET-only ARM mock** fails on any non-GET call (covering `az`, `az rest`, `pwsh`, Python SDK, HTTP, `git push`); `avd_evidence_query_metered` makes zero Basic/Aux API calls without approved plan hash (`0 GB` default); `.parameters.json` rejects `[concat(...)]`, `[[x`, `$(...)`, backticks, `$schema`, `reference.keyVault`; `pr` bundle inline/allowlisted only. |
| 7 | `M-A` · `stdio` · `integration` | Windows `GetFinalPathNameByHandle` (`\\?\` stripped) & POSIX `openat`/`O_NOFOLLOW` reject ADS/UNC/device/hardlink/junction/symlink escapes on reads **and** bundle writes; resource ID regex blocks traversal; FTS5 query escaping/timeout/row-cap holds; `stdout` contains strictly valid JSON-RPC frames. |
| 8 | `M-A` · `stdio` · `unit` | `avd_benchmark_compare` deterministic statistical fixtures (equivalence, `inconclusive`, upper-CI SD, censoring, `7-QI`, `T+3d` lag); Prompt enum/ID-only args verified (no unframed free text); GitHub Release wheel `.sha256` + `gh attestation verify` + `uv tool install` / `uv pip install --require-hashes` check passes. |
| 9 | `M-B` · `HTTP` · `integration`/`live` | Distinct RFC 8707 `aud`, bad `iss`/`tid`/`scp`/expired JWT, **harness `azp` presenting `Mcp.Tools.ReadWrite` -> `403`**, DCR, non-pinned redirect URI, spoofed `requestedBy`, missing/wrong `Origin` (missing allowed only with valid bearer), mismatched `Mcp-Session-Id` (`oid`/`azp`), and wildcard CORS all fail closed; zero token passthrough verified. |
| 10 | `M-B` · `HTTP` · `live` | Kill-switch refusal matrix across tools, Resources, **and `prompts/get`**: `halt-all`/unreadable refuses all; `halt-agents` refuses `interactive-harness` while browser Workbench reads stay open; `halt-actions` refuses metered queries & prevents `propose_*` persistence. |
| 11 | `M-B` · `HTTP` · `integration` | `ui://` sandboxed iframes pass pinned CSP Level 3 (`default-src 'none'; connect-src 'none'`), no `allow-same-origin`+`allow-scripts`, `postMessage` isolation, full 64-hex hash, copyable/templated `approvalRoute`, zero approve buttons, and exact `{hashed-mcp-domain}.widget-renderer.usercontent.microsoft` origin allowlist (no wildcard CORS). |
| 12 | `M-B` · `HTTP` · `integration` | Fixed rejection log omits IPs (or ASN/country only), bodies, tokens, raw `Origin`; caps `N = 10`/reasonCode/day; pre-auth edge rate limit returns `429`; `adapters/m365-copilot/` passes `wiqd agent validate --mode source` (12 pinned tools, zero tenant knowledge sources); compatibility smoke checks across all 9 listed harnesses (incl. GitHub Copilot and Microsoft 365 Copilot). |
