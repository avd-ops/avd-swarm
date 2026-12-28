# AVD Workbench — Parity Checklist & Release Gates

> [!WARNING]
> **Personal research project — not for production. Use at your own risk. No warranty.**
>
> - This is a personal project built on personal time **for research and learning**. It is **not affiliated with, endorsed by, or supported by the author's employer or Microsoft**, and it does not represent their views, products, or guidance.
> - Provided **"as is", without warranty of any kind**, under the [MIT License](../LICENSE). You are responsible for reviewing code before running it and for any Azure or model charges.

This checklist is the release parity contract for **AVD Workbench** (`buddy/`) and the folded **Zone A** surfaces (`buddy/app/deploy/`, `buddy/app/assess/`, `buddy/app/status/`), implementing [`docs/workbench-spec.md`](workbench-spec.md) and `avd-ops` Decisions `0055` and `0064`.

---

## 1. Functional Parity (Zone B Workbench & Zone A Deploy)

### 1.1 Trust Zone B — AVD Workbench (`/`, `/index.html`, `/api/*`, `/plans/*`)
- [x] **3-pane responsive shell & breakpoints:** Renders full 3-pane layout at `>= 1200 px`, compact 3-pane at `1024–1199 px`, 2-pane + toggleable artifact sheet at `768–1023 px`, and single-pane PWA with slide-over Left Rail + Artifact drawer at `< 768 px` (tested via `scripts/workbench_browser_gate.mjs` at `320`, `390`, `768`, `1023`, `1024`, `1199`, `1200`, and `1440 px` with zero horizontal scroll).
- [x] **Mandatory notices & Design System 3.1.0:** `.warn` / `details.notice` personal-research-project notice renders before the first section on every entry view (sign-in, empty thread, Tier 0 demo, Settings); sentence-case pills/labels; C-codes (`C11`, `C15`, `C21`, `C25`) hidden inside `.dev-id` until Developer Mode (`avd-ops-devmode`) is toggled.
- [x] **Zero-token deterministic operations & 4-mode router:** UI clicks, artifact refreshes, Inbox signals, and slash commands (`/assess`, `/deploy`, `/triage`, `/benchmark`, `/optimize`, `/redteam`, `/cost`, `/why`, `/halt`) execute at `0` model tokens and switch to the matching Right-Pane Artifact tab.
- [x] **4 assistant modes & `F5` gate:** `Chief of Staff`, `Red Team`, `Guru`, and `Buddy` modes enforce `auto_synthesis: off` by default and stop at `0` tokens on empty Stage 2 retrieval (`F5`).
- [x] **Zero write path & trip-only kill switch:** Zero in-app approve, apply, or L1 trigger buttons anywhere in the UI. `POST /api/switch/trip` requires a server-verified identity, rate limiting, exact `Origin` + session-HMAC `X-AVD-CSRF` header, `requestedBy` audit log, and re-typed halt position confirmation; zero reset button exists in the UI (reset stays person-only Cloud Shell).
- [x] **Out-of-band L2 & read-only L1:** `plan-gate-inspector/v1` displays full 64-hex `fullPlanHash64` for destination verification and server-templated `approvalRoute` (`https://` allowlisted host, `rel="noopener noreferrer"`). Active L1 quarantines render read-only with 15-minute revert countdown and Autoscale double-billing warning.
- [x] **Bidirectional Zone A navigation & Tier 2 isolation (`H5`):** Zone B Deploy preview and Posture tab (`buddy/app/index.html` and `buddy/app/workbench.js`) link cleanly via relative `href="deploy/"`, `href="assess/"`, and `href="status/"` in Tier 0/1 without loosening Zone B's CSP, and link out to `https://avd-ops.app/workbench/assess/` and `https://avd-ops.app/workbench/status/` (or operator-configured static SWA URL) when `runtime_tier === "hosted"` so Tier 2 ACA serves Zone B only.

### 1.2 Trust Zone A — Folded Deploy Stepper (`/deploy/`, `Azure/FederalAVD`)
- [x] **8-step zero-network paste-back stepper:** All 18 `site/deploy/` files (including `byo-deployer-handoff.schema.json`, `caf-binding.{lock,schema}.json`, and `federalavd-naming-snapshot.json`) and 5 classic-script `site/assets/engine/{core,blocks,runin,statelines,redact}.js` dependencies are vendored in `buddy/app/deploy/` and `buddy/app/assets/engine/` with SHA-256 hashes matching `buddy/app/deploy/vendor-manifest.json`.
- [x] **Intentional exclusions preserved:** Zero references to `probe.js` or `assets/theme.js` in `buddy/app/deploy/` (uses `deploy-theme.js` instead).
- [x] **Zone A <-> Zone B navigation & offline link:** `buddy/app/deploy/index.html` links Workbench switcher to `href="../"`, Deploy to `href="./"` (`aria-current="true"`), Assess to `href="../assess/"`, Status to `href="../status/"`, carries SHA-384 SRI on all local stylesheets and scripts, exposes `<a href="federalavd-deploy-offline.zip" download="federalavd-deploy-offline.zip">` on web/SWA hosts, and keeps standalone external links (`Benchmark`, `Linecheck`).

### 1.3 Trust Zone A — Folded Assess (`/assess/`) & Status (`/status/`, `avd-current-state`)
- [x] **Commit-pinned vendoring & shared `portal-theme.js` (`M1`, `H12`):** `buddy/app/assess/` (7 files), `buddy/app/status/` (4 files), and byte-identical `buddy/app/assets/portal-theme.js` match `buddy/app/{assess,status}/vendor-manifest.json` (`upstreamRepo: "avd-ops/avd-current-state"`, 40-char `upstreamCommit`, separate `upstreamSha256`/`vendoredSha256`, `transform` mode `"copy"` / `"assess-html-sri-v1"` / `"status-html-workbench-links-v1"`), verified via `python3 buddy/vendor_sync.py --verify`.
- [x] **Zone B CSP-safe theme swap (`M1`):** `buddy/app/index.html` and `buddy/app/sw.js` load `assets/portal-theme.js` instead of legacy `assets/theme.js` (while leaving locked `assets/theme.js` and `assets/design-system.lock.json` untouched on disk).
- [x] **Hosted SHA-384 SRI & link transforms (`H2`, `H11`):** `buddy/app/assess/index.html` and `buddy/app/status/index.html` carry SHA-384 `integrity="sha384-..." crossorigin="anonymous"` on every local `<script>` (including `portal-config.js`) and `<link rel="stylesheet">`; `status/index.html` rewrites `../portal/` -> `../assess/` and `https://avd-ops.app/workbench/` -> `../`; both expose their respective `avd-{assess,status}-offline.zip` download links.

---

## 2. Per-Route HTTP Content Security Policy (CSP) & Security Headers

### 2.1 Exact HTTP Header Assertions
- **Zone A (`/deploy`, `/deploy/*`, `/assess`, `/assess/*`, `/status`, `/status/*`) `DEPLOY_CSP_HEADER`:**
  ```text
  default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'
  ```
- **Zone B (`/`, `/index.html`, `/api/*`, `/plans/*`, Workbench assets) `CSP_HEADER`:**
  ```text
  default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types default
  ```

### 2.2 Per-Route Enforcement Invariants
- [x] **Zero `'unsafe-inline'` & zero `data:` images:** Neither Zone A nor Zone B permits `'unsafe-inline'`, inline `<script>` bodies, inline `<style>` tags, `style="..."` attributes, `on*=` event handlers, or `img-src data:`.
- [x] **Clickjacking & framing protection:** Both zones enforce HTTP `frame-ancestors 'none'` (never relying solely on `<meta>` CSP tags, which ignore `frame-ancestors`).
- [x] **Trusted Types (Zone B) & SHA-384 SRI:** Zone B enforces `require-trusted-types-for 'script'; trusted-types default`; all client JS (`app.js`, `workbench.js`, `fixtures.js`, `sw.js`) has zero `innerHTML`, `outerHTML`, or `eval(` calls after comment stripping; `buddy/app/index.html` script and stylesheet tags enforce SHA-384 SRI `integrity` attributes verified by `scripts/tests/test_workbench_phase1.py`.
- [x] **Shared security & cache headers:** All responses emit `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `Permissions-Policy: camera=(), microphone=(), geolocation=()` (or `microphone=(self)` only when `BUDDY_ALLOW_VOICE=true`). `/api/*`, `/.auth/*`, and artifact endpoints emit `Cache-Control: no-store`.
- [x] **Session isolation & logout cleanup:** `GET /healthz` returns `200` even under `halt-all`; `/.auth/me` and `/.auth/me/*` fail closed with `403 auth-me-blocked`; `POST /api/logout` emits `Clear-Site-Data: "cache", "storage"`; `GET` on state-changing routes returns `405`.
- [x] **Strict Zone A routing & SWA route precedence (`H3`, `H10`):**
  - `GET /deploy`, `GET /assess`, and `GET /status` return `302` (`Location: /deploy/`, `/assess/`, `/status/`) with `Cache-Control: no-store` and `DEPLOY_CSP_HEADER`.
  - `GET /deploy/`, `GET /assess/`, and `GET /status/` return `200` with `DEPLOY_CSP_HEADER` (`connect-src 'none'`).
  - Missing files under `/deploy/*`, `/assess/*`, and `/status/*` return `404` JSON (`{"error": "not-found"}`) with `DEPLOY_CSP_HEADER` (never falling back to Zone B `index.html`).
  - In Azure Static Web Apps `staticwebapp.config.json`, `{"route": "/.auth/me", "statusCode": 403}` and `{"route": "/.auth/me/*", "statusCode": 403}` (integer `403`) plus `"/deploy"`, `"/deploy/*"`, `"/assess"`, `"/assess/*"`, `"/status"`, `"/status/*"` routes strictly precede `"/*"`, and `navigationFallback.exclude` excludes `/deploy`, `/deploy/*`, `/assess`, `/assess/*`, `/status`, `/status/*`, `/api/*`, `/assets/*`, `/icons/*`, `/sw.js`, and `/manifest.webmanifest`.
- [x] **No root-scoped Service Worker (`sw.js`):** `buddy/app/app.js` keeps `DISABLE_ROOT_SW_V1 = true` and runs `unregisterRootServiceWorkers()`; `/deploy/` never registers `sw.js`.

---

## 3. Byte-Budget & Performance Invariants

- [x] **Initial JS load (`<= 80 KB` gzipped = `81,920 B` per core route; Wave 2A Deploy ceiling `<= 96 KB` gzipped = `98,304 B`):**
  - Zone B initial JS (`buddy/app/app.js` + `workbench.js` + `fixtures.js` + `assets/portal-theme.js`): `28,840 B` <= `81,920 B` gzipped.
  - Zone A Deploy initial JS (`buddy/app/deploy/{deploy-theme,deploy-data,deploy-core,deploy-page}.js` + `buddy/app/assets/engine/{core,blocks,runin,statelines,redact}.js`): `93,328 B` <= `98,304 B` gzipped (raised from the `80 KB` baseline for Wave 2A CAF C37 + BYO handoff).
  - Zone A Assess initial JS (`buddy/app/assess/{portal-config,assess-catalog,assess-core,portal}.js` + `assets/portal-theme.js` + `assets/engine/*.js`): `68,855 B` <= `81,920 B` gzipped.
  - Zone A Status initial JS (`buddy/app/status/status.js` + `assets/portal-theme.js`): `19,352 B` <= `81,920 B` gzipped.
- [x] **Total transfer bundle (`<= 350 KB` gzipped = `358,400 B` Phase 1–3 baseline; Wave 2A Deploy ceiling `<= 400 KB` gzipped = `409,600 B`):** Sum of gzipped Zone B shell (`index.html`, `app.css`, `app.js`, `workbench.js`, `fixtures.js`, `manifest.webmanifest`, `assets/avd-ops*.css`, `assets/adopter-palettes.css`, `assets/portal-theme.js`, `assets/brand/{favicon,mark}.svg`) + Zone A files (`buddy/app/{deploy,assess,status}/*` + `buddy/app/assets/engine/*.js`) + 4 core DS 3.1.0 font subsets (`inter-latin-400-normal.woff2`, `inter-latin-600-normal.woff2`, `schibsted-grotesk-latin-600-normal.woff2`, `ibm-plex-mono-latin-400-normal.woff2`): `389,967 B` <= `409,600 B` gzipped.
- [x] **Offline `.zip` and `_dist/swa/` raw limits (`M3`):** Each offline `.zip` (`federalavd-deploy-offline.zip` `254,737 B`, `avd-assess-offline.zip` `191,683 B`, `avd-status-offline.zip` `136,824 B`) <= `262,144 B` (`256 KiB`) raw with strictly the 4 core `.woff2` subsets (`88,108 B` raw) + `fonts/LICENSE`; total uncompressed `_dist/swa/` (`2,338,904 B`) <= `2,621,440 B` (`2.5 MiB`).
- [ ] **Slow-4G latency targets (`1.6 Mbps` / `750 Kbps` / `150 ms` RTT / `4x` CPU):** Cold LCP `<= 2.5 s`, Warm LCP `<= 1.0 s`, local echo `<= 200 ms`, backend `202` acknowledgment `<= 1.0 s` (`N = 5` smoke verified green via `scripts/workbench_browser_gate.mjs`: Cold LCP p95 `2000 ms`, Warm LCP p95 `940 ms`, echo p95 `114.5 ms`; `N >= 30` release trials open for full release verification).

---

## 4. Classic-Script `file://` Offline `.zip` Verification

`buddy/build_artifacts.py --out <output_dir> --verify` emits `<output_dir>/federalavd-deploy-offline.zip`, `<output_dir>/avd-assess-offline.zip`, and `<output_dir>/avd-status-offline.zip` (also staged into `swa/{deploy,assess,status}/`) and verifies:
- [x] **Classic `<script src="...">` only:** Zero `type="module"` attributes in HTML or JS (prevents `file://` CORS failure when opened locally in Chromium/Edge/Firefox); `<script defer>` preserved on body scripts.
- [x] **SRI stripped for `file://` (`H2`):** `integrity="..."` and `crossorigin` attributes are stripped from offline `.zip` HTML so Chromium/Edge do not fail SRI checks on `file://` null origins, while hosted SWA HTML keeps verified SHA-384 SRI.
- [x] **Zero remote CDN dependencies & 4-font subsetting:** Zero external `<script src="http...">`, `<link href="http...">`, `unpkg`, `jsdelivr`, `cdnjs`, or `fonts.googleapis.com` URLs; all CSS, SVG brand marks, and strictly the 4 core `.woff2` fonts (`88,108 B` raw) + `fonts/LICENSE` are bundled inside each archive.
- [x] **Zero broken relative paths:** `../assets/` is rewritten to `assets/` in the archived `index.html`, self-referential `.zip` download links are stripped, relative inter-surface links (`../`, `../portal/`, `../assess/`, `../status/`, `../deploy/`, `../interrogate/`) are rewritten to canonical `https://avd-ops.app/...` URLs, and every remaining relative `href`/`src` resolves to a member inside the `.zip`.
- [x] **Encoding & hygiene:** All text/code assets use LF (`\n`, zero `\r\n`) and zero UTF-8 BOM.

---

## 5. Accessibility (`axe-core` WCAG 2.2 AA External / CI Hook)

- [x] **External / CI execution only (`.github/workflows/workbench-browser.yml` & `.github/workflows/workbench-a11y.yml`):** `axe-core` WCAG 2.2 AA scanning (`wcag2a`, `wcag2aa`, `wcag21aa`, `wcag22aa`) runs in isolated CI jobs (`scripts/workbench_browser_gate.mjs` + `.github/workflows/workbench-browser.yml` and `.github/workflows/workbench-a11y.yml` installing `playwright` + `@axe-core/playwright` into `$RUNNER_TEMP/a11y-tools`) against live `buddy/server.py` (`/`, `/deploy/`, `/assess/`, `/status/`) and unzipped `file://` `.zip`s (`federalavd-deploy-offline.zip`, `avd-assess-offline.zip`, `avd-status-offline.zip`) across `390x844`, `1023x800`, `1024x800`, `1199x800`, and `1200x900`, asserting `0` `critical` and `0` `serious` violations, `44 x 44 px` minimum touch targets on mobile/tablet, and full keyboard navigation (`Tab`, `Shift+Tab`, `Ctrl+K` / `Escape` on `<dialog id="command-palette">`).
- [x] **Explicitly excluded from offline `.zip` & `pages.yml`:** `axe-core` is **never** bundled into offline `.zip`s or `buddy/app/`, and `.github/workflows/pages.yml` stays completely npm-free and pip-free. `buddy/build_artifacts.py` (`verify_offline_zip`) and `scripts/tests/test_workbench_artifacts_csp.py` fail if any `axe-core` member or reference appears inside any generated offline archive.

---

## 6. Fail-Closed Schema & Tier 2 Posture Behavior

- [x] **Tier 2 Posture fail-closed (`HTTP 502`):** When `AGENT_API_URL` is configured and `BUDDY_SIM_MODE=false`, `GET /api/artifacts/posture` routes strictly through `agent_api` (`GET {AGENT_API_URL}/api/artifacts/posture`), validates `schemaVersion == "estate-posture/v1"` and the full executable envelope schema, and returns **`HTTP 502`** with JSON `{"error": "tier2-posture-unavailable", ...}` and `Cache-Control: no-store` on any transport error, non-200 response, or schema mismatch—never silently falling back to local `mcp_core` or demo pool `hp-pooled-01`.
- [x] **Executable artifact schemas:** All six artifacts (`estate-posture/v1`, `deploy-blueprint/v1`, `plan-gate-inspector/v1`, `benchmark-optimize/v1`, `second-brain-lineage/v1`, `evidence-console/v1`) enforce strict `schemaVersion` checks and `additionalProperties: false` via `mcp_server/avd_swarm_mcp/contracts.py` (`ArtifactSchemaRegistry`), rejecting unrecognized keys, unescaped `[` ARM expressions in `.parameters.json`, and forbidden provenance/secret input keys.
- [x] **Egress-chokepoint scrubbing:** Deterministic scrubbing runs at the egress chokepoint regardless of any producer `redacted` flag, recording `scrubberVersion` and `egressMode` in top-level `meta`.

---

## 7. 7-Point Workbench Fold Gate & Tool Separation

No external portal or tool folds into Workbench unless **all seven** criteria pass:

1. **Settled `accepted` ADR & proven maturity** (`proposed` ADRs are ineligible).
2. **Trust-Zone CSP fit** (zero `'unsafe-inline'`, zero inline `<script>`/`<style>`/`style=""`, zero `eval`, no `connect-src` loosening inside Zone B).
3. **Zero-write compliance** (L0 reads only; L1 read-only observer; all L2/L3 changes strictly out-of-band).
4. **Pinned hash-verified contracts & upstream ownership** (SHA-256 / SRI verified without eroding upstream repo ownership).
5. **Payload budget & Zone A `file://` compatibility** (`<= 80 KB` gz initial JS / `<= 350 KB` gz total; offline bundles run as classic-script `file://` `.zip`).
6. **Automated parity & fail-closed checks** (this checklist, per-route HTTP CSP CI check, external `axe-core` audit, fail-closed `schemaVersion` checks).
7. **Core operator-loop pull** (tightens *assess -> design/deploy -> triage -> optimize -> evidence*).

| Tool / Portal | Target / Route | Gate Status | Rationale |
| :--- | :--- | :--- | :--- |
| **Posture, Plan & Gate, Evidence** | Zone B (`/`) | **In Core** | Native Tier 0/1/2 Layer 0 artifacts via `avd-swarm-mcp`. |
| **Deploy** (`Azure/FederalAVD` stepper) | Zone A (`/deploy/`) | **Zone A Folded (ADR 0064 `accepted`)** | Ships inside `buddy/app/deploy/` under `connect-src 'none'` + classic-script `file://` `.zip`; full `deploy-blueprint/v1` visual fold gated at Phase 3. |
| **Assess** (`avd-current-state` 5-stage portal) | Zone A (`/assess/`) | **Zone A Folded (ADR 0055 §4–§5)** | Ships inside `buddy/app/assess/` under `connect-src 'none'` (`DEPLOY_CSP_HEADER`), SHA-384 SRI, in-memory `avdcs-portal-state/v1`, pure-JS SHA-256 fallback, and `avd-assess-offline.zip`. |
| **Status** (`avd-current-state` 5-plane explorer) | Zone A (`/status/`) | **Zone A Folded (ADR 0055 §4–§5)** | Ships inside `buddy/app/status/` under `connect-src 'none'` (`DEPLOY_CSP_HEADER`), SHA-384 SRI, strict `C11`/`C21 v2`/`avd-status-bundle/v1` parser, and `avd-status-offline.zip`; Zone B `Posture` handles live Tier 0/1/2 `estate-posture/v1`. |
| **Benchmark** (`avd-benchmark`) | `/benchmark/` (external) | **Separate (Permanent)** | Heavy empirical C#/.NET `FlaUI.UIA3` / `C25` corpus explorer; exceeds shell budget and lives outside core UI loop (preview card only in Workbench). |
| **Linecheck** (`site/linecheck/`) | `/linecheck/` (external) | **Separate (Permanent)** | Standalone browser RTT probe requiring distinct `connect-src` reachability incompatible with Zone A `connect-src 'none'` and Zone B `connect-src 'self'`. |
| **Customizer** (`/customizer/`) | `/customizer/` (external) | **Separate (Permanent)** | Generate-and-download-only theme/palette starter with zero in-app apply path; Workbench reads shared `adopter-palettes.css` presets directly. |
| **Interrogate** (`site/interrogate/`) | `/interrogate/` (external) | **Separate (Gate Blocked)** | Blocked on Point 1 (`avd-ops` ADR 0065 remains `proposed`) and Point 2 (inline `<style>` / `'unsafe-inline'` incompatible with Zone B CSP). |
| **Second Brain Lineage** (`second-brain-lineage/v1`) | Phase 3 tab | **Separate (Pending Gate)** | Held out of v1 active tabs until Phase 3 parity and Points 1–7 pass. |

---

## 8. Eligible #2 Draft PR Re-Pin & `P3` Parity Gate (`docs/workbench-spec.md` §10.10–§10.11)

- [x] **PR 2 SHA re-pin & Wave 2A sync (`H12`):** `buddy/app/{assess,status}/vendor-manifest.json` are pinned to `avd-current-state` `main` commit `8422b882a0a0dce2622d573d1560f180ec6912cd` and `buddy/app/deploy/vendor-manifest.json` is pinned to `avd-ops` `main` commit `b4c06b6a51063c2776915569877b462c142cc8fd` (`vendor_sync.py --verify` and `build_artifacts.py --verify` pass).
- [ ] **`P3` §10.10 (Benchmark statistical fixtures):** Deterministic `benchmark-optimize/v1` fixture parity verified across `avd-swarm` Phase 2/3 suites.
- [x] **`P3` §10.11 (Assess & Status Zone A fold parity):** `test_workbench_assess_status_fold.py`, `test_workbench_artifacts_csp.py`, `test_workbench_deploy_fold.py`, `vendor_sync.py --verify`, `build_artifacts.py --verify`, `scripts/check_workflows.py`, `scripts/check-no-ids.sh`, and `.github/workflows/workbench-a11y.yml` all pass cleanly.
