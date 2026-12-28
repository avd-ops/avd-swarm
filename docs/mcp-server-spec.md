# `avd-swarm-mcp` — Dual-Mode MCP Server & Harness Integration Spec

> [!WARNING]
> **Community research project. Use at your own risk. No warranty.**
>
> - This is a personal project built on personal time **for research and learning**. It is **not affiliated with, endorsed by, or supported by the author's employer or Microsoft**, and it does not represent their views, products, or guidance.
> - Provided **"as is", without warranty of any kind**, under the [MIT License](../LICENSE). You are responsible for reviewing code before running it and for any Azure or model charges.
> - **Status:** Proposed (`2026-12-27`, red-team fixes applied from `pro` 3-lens + `claude-opus-5.5`; Phase A `avd-swarm-mcp` v0.3.0 stdio core, schema registry, and GitHub Release wheel/container packaging readiness verified offline). **Phase B / Mode B hosted prerequisites in §9 remain open blockers** (`spec.md` §9a Steps 1–3, ACA `--logs-destination none`, 72h solo-mode time-lock, `standing-cost-ledger.json`, `go batch`, and live drill); nothing runs in hosted ACA and zero Azure spend is authorized.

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
         | • 11 frozen-allowlist tools  • 5 Resources  • 8 Prompts          |
         | • gate/ (check_plan)  • spend_guard.py  • catalog/ (KQL/F1)      |
         | • Egress chokepoint: allowlist, HMAC, canary strip, nonce frame  |
         | • Optional ui:// MCP Apps views (identical Preact Artifact UI)   |
         +------------------------------------------------------------------+
```

- **Mode A — Local `stdio` (`$0` Azure hosting, MCP Phase A alongside Workbench Phase 1):** Runs locally against a redacted-record export or (only after amending `avd-swarm/CLAUDE.md:10` and `spec.md` §6d — see §9) allowlisted `avd-private` vault files, Reader-only `az` / `GET`-only REST reads, and pinned `avd-second-brain` FTS5 index. *(Note: "$0 Azure hosting" — local `az` LA queries, Cost Management API throttling/retries, and external pricing fetches still apply.)*
- **Mode B — Hosted `Streamable HTTP` (MCP Phase B, Workbench Phase 4):** Extends `spikes/s1a/agent_api/mcp_tool_server.py` on a scale-to-zero ACA (`cpu: 0.5`, `memory: 1Gi`, `maxReplicas: 1`, `activeRevisionsMode: Single`, reusing the swarm's `managedEnvironmentId`, **no VNet / no NAT Gateway / no Private Endpoints**, public digest-pinned GHCR image, `--logs-destination none`, App Insights disabled).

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
- **OAuth 2.1 hardening:** Entra `v2.0` `iss`/`tid` allowlist, exact RFC 8707 `aud`, `azp`/`appid`, `exp`/`nbf`, `scp`/`roles`, **assignment required**. **DCR disabled.** Redirect URIs pinned per client ID in protected `governance/mcp-callers.yml` (PKCE `S256`-only + `state`, access token `<= 60m`, refresh token `<= 1 shift`; optional DPoP).
- **Microsoft 365 Copilot client rules (`avd-ops` Decision 0057):** Use **Microsoft Entra SSO** (`https://teams.microsoft.com/api/platform/v1.0/oAuthConsentRedirect`, preferred) or static OAuth 2.1 + PKCE `S256` (`https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect`, plus `https://vscode.dev/redirect` for dev-time tool fetch only). Pin all 11 tools in `ai-plugin.json` (dynamic tool discovery OFF) and omit tenant SharePoint/Graph/Dataverse knowledge sources from `declarativeAgent.json` so Phase A1 remains on `$0` incremental Copilot Chat (no usage-based billing).

---

## 4. Positive-Allowlist Tool Catalog (11 Tools), Resources & Prompts

Replaces the suffix-only `FORBIDDEN_WRITE_VERBS` check (`mcp_tool_server.py:30,143`) with a **positive frozen allowlist of exactly 11 approved tool names** enforced at **both fail-fast startup and `tools/call` dispatch**. Proposal tools declare `category: "propose"` (fixing hardcoded `"propose_change"` in `mcp_tool_server.py:129,235`). Input schemas enforce `additionalProperties: false` and reject/strip `requestedBy`, `proposedByCaller`, `approvedBy`, `threadStartedBy`, `observerVerdict`, and `FORBIDDEN_PLAN_SECRET_KEYS` at **every nesting level**.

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

### 5 MCP Resources (Routed Through Same Egress Chokepoint, RBAC & Kill Switch)

All resource IDs strictly validated (`planId` = `^[0-9a-f]{64}$`; `id` = `^[A-Za-z0-9-]{1,64}$`):
`avd://estate/posture`, `avd://plans/{planId}`, `avd://brain/decisions/{id}`, `avd://benchmarks/latest`, `avd://status/summary`.

### 8 MCP Prompts (Kill-Switch Enforced; `/halt` Intentionally Excluded)

`assess`, `deploy`, `triage`, `benchmark`, `optimize`, `redteam`, `cost`, `why`. Arguments restricted to **enum or validated ID types** (never unframed free text). `/halt` is intentionally excluded from MCP Prompts (emergency halt remains person-initiated via CLI or Workbench UI).

---

## 5. Output Contract: Unified Envelope, Nonce Framing & Sandboxed `ui://` MCP Apps

1. **Unified envelope schema (aligned with `workbench-spec.md` §4):** `provenance` is an **array** of source entries; `meta` is a top-level object carrying `scrubberVersion`, `egressMode` (`"redacted"` \| `"raw-local"`), and `untrusted: true`. Per-tool **`maxRows` / `maxBytes` / pagination caps** prevent host-harness token bloat.
   - `structuredContent`: JSON validated against executable schemas (includes `"_untrusted": true`).
   - `content`: Terse headline Markdown summary (does not duplicate full JSON), stamped with egress mode header, wrapped in a **per-response random-nonce delimiter** (`<untrusted_avd_data nonce="<hex>">...</untrusted_avd_data nonce="<hex>">`), NFKC-normalized with bidi/zero-width chars stripped across **all Tools, Resources, and Prompts**.
2. **Optional MCP Apps (`ui://avd-workbench/<artifact>`):** Sandboxed iframe reusing the six compiled Preact Artifact components:
   - Exact CSP Level 3: `default-src 'none'; connect-src 'none'; img-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types default` (inline-hashed assets if host iframe `'self'` varies).
   - Strict iframe `sandbox` (never `allow-same-origin` + `allow-scripts`), zero unprompted top navigation, `postMessage` isolation.
   - Renders `approvalRoute` as **copyable text** (or server-templated `https:` link with exact parsed path-segment equality, rejecting userinfo/ports/IDNA/encoded `/`, `rel="noopener noreferrer"`) with **full 64-hex hash** and zero approve buttons.
   - **Microsoft 365 Copilot widget host origin allowlist:** When serving MCP Apps to M365 Copilot, allowlist only `{hashed-mcp-domain}.widget-renderer.usercontent.microsoft` (SHA-256 of the `avd-swarm-mcp` hostname); wildcard CORS stays disabled.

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

- **Headers & session binding:** HTTPS-only, `requireAuthentication: true`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Host` validation, reject non-allowlisted `Origin` (allow exact `{hashed-mcp-domain}.widget-renderer.usercontent.microsoft` only for M365 Copilot MCP Apps widget fetches), allow missing `Origin` **only** with valid bearer token (CLI harnesses), wildcard CORS disabled. Bind **`Mcp-Session-Id` to `oid` + `azp`** (rotated on re-auth, `<= 1h` TTL).
- **Pre-auth rate limiting & fixed rejection log:** Pre-auth edge/ingress rate limiting (`maxReplicas: 1`), client timeout guidance `>= 30s` + idempotency keys (preventing cold-start retry storms). Rejection logs drop IP `/24` quasi-identifiers (omit IP or ASN/country only), log `Origin` as allowlist boolean/enum, use null/sentinel `hmacOid` on `401` (separate monthly-rotated Key Vault key), cap exemplars at **`N = 10` per `reasonCode`/day** using the same fixed schema `{timestamp, tool, status, reasonCode, hmacOid, count}`, durable SIGTERM flush buffer, **`<= 30d` lab retention**. *(Note: `outside-observer/main.bicep` `stobsaud*` holds a 365-day unlocked immutability policy — see `governance.md:90` and [`avd-ops/docs/near-zero-siem-spec.md`](https://github.com/avd-ops/avd-ops/blob/main/docs/near-zero-siem-spec.md) §3.2.)*
- **Updated 4-app ACA cooldown math & cost posture:** Adding `avd-swarm-mcp` (`0.5 vCPU / 1 GiB`) alongside `buddy` (`0.25/0.5`), `agentsApp` (`0.5/1`), and `mcpServer` (`0.5/1`) shifts the **illustrative 300s combined cooldown-only bound** to **`525 vCPU-s` + `1,050 GiB-s` (~`342` windows)** against `180k`/`360k` free grants before active execution, `alert-job`, or the `2M` request grant. Shares `managedEnvironmentId`, **no VNet / no NAT / no Private Endpoints**, public digest-pinned GHCR (`500 MB` warning for private forks on GitHub Free), `--logs-destination none`, App Insights disabled (`F8`).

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
- Dynamic tool discovery disabled; pins the exact 11 tools in section 4; omits tenant SharePoint/Graph/Dataverse/Email/Teams knowledge sources (`$0` Copilot Chat no-PAYG baseline).
- Connects to Mode B (`Streamable HTTP`) using Entra SSO (`oAuthConsentRedirect`) or static OAuth 2.1 + PKCE `S256` (`oAuthRedirect`); DCR stays disabled.
- Sovereign clouds: Commercial-first; GCC/GCC High require per-cloud parity verification (PAYG is unsupported in GCC/GCCH); DoD/USSEC/USNat fall back to local Tier 1 AVD Workbench + `stdio` MCP.

---

## 9. Phased Delivery & Prerequisites

| Phase | Aligns With | Delivers | Exit Gate & Rollback |
| :--- | :--- | :--- | :--- |
| **MCP Phase A — Local `stdio` (`$0` Azure hosting)** | Workbench Phase 1 | `avd-swarm-mcp` (`stdio`), 11 frozen-allowlist tools + 5 Resources + 8 Prompts, `stdio` kill switch (`isPerson: false`), `--egress-mode redacted` default + external-env `raw-local`, Reader-only `AZURE_CONFIG_DIR`, cross-OS handle confinement. | **Prereq:** amend `spec.md` §3/SQ5/§9a, `core-and-adapters.md` WP4, and `CLAUDE.md:10` / `spec.md` §6d (or redacted-export-only input). All `M-A` cases in §10 pass; smoke assertions pass in all supported `stdio` harnesses (incl. GitHub Copilot CLI/VS Code). *Rollback:* remove harness config & clean local bundles. |
| **MCP Phase B — Hosted `Streamable HTTP` + MCP Apps + M365 Copilot Phase A1** | Workbench Phase 4 | Digest-pinned GHCR ACA (`0.5/1Gi`, `maxReplicas: 1`, no VNet/NAT), `interactive-harness` (`azp`-mapped, `isPerson: false`), distinct RFC 8707 Entra App (DCR off, no passthrough), `ui://` sandboxed MCP Apps, and `adapters/m365-copilot/` pro-code manifests (11 pinned tools, zero tenant knowledge sources, `wiqd agent validate --mode source`). *(Optional Phase A2 Microsoft 365 Agents SDK Custom Engine Agent adapter ships separately, off by default; low-code Copilot Studio generative orchestration and Foundry-portal publishing are excluded per Decision 0057.)* | **Prereqs:** `spec.md` §9a Steps 1–3; `spikes/s1a/infra/main.bicep` `--logs-destination none`; `templates/kill-switch/main.bicep` `mcpContainerAppName` + `stop`; `governance/watchdog.yml` `interactive-harness`; `canonical_plan_hash()` cost/TTL/requestedBy extension; `ledger.py`/`gateway.yml` caps; paired `avd-second-brain` PR + **72h solo-mode time-lock**; `C26`/`usgov` parity check; **`writtenCostEstimate` + `go batch` + `spend_guard.py open`/`close`**; refreshed **`standing-cost-ledger.json` (`<= $1.00/mo` idle)**. All `M-B` cases pass + live kill-switch drill. *Rollback:* manifest teardown (ACA, Entra app, UAMI/RBAC, revert `mcp-callers.yml`, cancel pending drafts, account for JWT `exp`). |

---

## 10. Protocol Conformance, Negative-Security & Parity Test Matrix

| ID | Phase · Transport · Type | Assertion |
| :--- | :--- | :--- |
| 1 | `M-A` · `stdio` · `unit` | Frozen 11-tool allowlist enforced at startup & `tools/call`; rejects unallowlisted/mutating/L1 verbs; static `sideEffects`/`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint` match §4 table; rejects nested `requestedBy`/provenance/`FORBIDDEN_PLAN_SECRET_KEYS`. |
| 2 | `M-A` · `stdio` · `integration` | All 11 tools + 5 Resources validate against executable schemas (incl. `status-summary/v1`, `budget-summary/v1`, array `provenance[]`, top-level `meta`, `structuredContent._untrusted: true`); per-response random-nonce delimiters fuzz-tested against tag/case/homoglyph variants; `maxRows`/`maxBytes` caps hold. |
| 3 | `M-A` · `stdio` · `integration` | Default `redacted` strips non-`llmEgress: allowed` fields, scrubs IPv4/IPv6/SAS/bearer/connection-strings/storage-keys/reg-tokens, excludes Ghost Trap under **both** `redacted` & `raw-local` (aggregate counts match returned length), enforces `F1` (`templateSha256` + `renderedSha256`, rejects `'`, newlines, C0/C1, bidi, Tag, zero-width), enforces `F4` (`buddy-voice.yml` UX guard). |
| 4 | `M-A` · `stdio` · `integration` | `raw-local` hard-refused on Hosted; on `stdio` requires external env / vault-hash flag, prints `stderr` warning, stamps every `content` header & `meta.egressMode`. |
| 5 | `M-A` · `stdio` · `integration` | `stdio` kill switch (`interactive-harness`, `isPerson: false`) refuses all tools/Resources/`prompts/get` at `halt-agents`, `halt-all`, or unreadable flag; `halt-actions` returns preview only (**non-persisted; `approvable: false` never flips to `true`**); `stdio` local bundles always `approvable: false`. |
| 6 | `M-A` · `stdio` · `integration` | **Network-level GET-only ARM mock** fails on any non-GET call (covering `az`, `az rest`, `pwsh`, Python SDK, HTTP, `git push`); `avd_evidence_query_metered` makes zero Basic/Aux API calls without approved plan hash (`0 GB` default); `.parameters.json` rejects `[concat(...)]`, `[[x`, `$(...)`, backticks, `$schema`, `reference.keyVault`; `pr` bundle inline/allowlisted only. |
| 7 | `M-A` · `stdio` · `integration` | Windows `GetFinalPathNameByHandle` (`\\?\` stripped) & POSIX `openat`/`O_NOFOLLOW` reject ADS/UNC/device/hardlink/junction/symlink escapes on reads **and** bundle writes; resource ID regex blocks traversal; FTS5 query escaping/timeout/row-cap holds; `stdout` contains strictly valid JSON-RPC frames. |
| 8 | `M-A` · `stdio` · `unit` | `avd_benchmark_compare` deterministic statistical fixtures (equivalence, `inconclusive`, upper-CI SD, censoring, `7-QI`, `T+3d` lag); Prompt enum/ID-only args verified (no unframed free text); GitHub Release wheel `.sha256` + `gh attestation verify` + `uv tool install` / `uv pip install --require-hashes` check passes. |
| 9 | `M-B` · `HTTP` · `integration`/`live` | Distinct RFC 8707 `aud`, bad `iss`/`tid`/`scp`/expired JWT, **harness `azp` presenting `Mcp.Tools.ReadWrite` -> `403`**, DCR, non-pinned redirect URI, spoofed `requestedBy`, missing/wrong `Origin` (missing allowed only with valid bearer), mismatched `Mcp-Session-Id` (`oid`/`azp`), and wildcard CORS all fail closed; zero token passthrough verified. |
| 10 | `M-B` · `HTTP` · `live` | Kill-switch refusal matrix across tools, Resources, **and `prompts/get`**: `halt-all`/unreadable refuses all; `halt-agents` refuses `interactive-harness` while browser Workbench reads stay open; `halt-actions` refuses metered queries & prevents `propose_*` persistence. |
| 11 | `M-B` · `HTTP` · `integration` | `ui://` sandboxed iframes pass pinned CSP Level 3 (`default-src 'none'; connect-src 'none'`), no `allow-same-origin`+`allow-scripts`, `postMessage` isolation, full 64-hex hash, copyable/templated `approvalRoute`, zero approve buttons, and exact `{hashed-mcp-domain}.widget-renderer.usercontent.microsoft` origin allowlist (no wildcard CORS). |
| 12 | `M-B` · `HTTP` · `integration` | Fixed rejection log omits IPs (or ASN/country only), bodies, tokens, raw `Origin`; caps `N = 10`/reasonCode/day; pre-auth edge rate limit returns `429`; `adapters/m365-copilot/` passes `wiqd agent validate --mode source` (11 pinned tools, zero tenant knowledge sources); compatibility smoke checks across all 9 listed harnesses (incl. GitHub Copilot and Microsoft 365 Copilot). |
