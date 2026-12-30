# Changelog

All notable changes, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). New lines come from the `Changelog:` line in each merged pull request's body; earlier history is in the merged pull requests.

## Unreleased

## [0.4.0] - 2026-12-30

### Added

- ADR `0079` Wave 3 security triage and playbooks (`#268`): `C38`/`C39` threat triage, `S2`-gated `P1`-`P3` containment/triage playbooks, Prompt Shields F0 `429`/`403` split, and 22 offline `agentops_eval.py` regression cases (zero new tools beyond the frozen 12-tool allowlist).
- ADR `0073` AVD Assistant adaptive stances (`#251`, `#253`, `#255`), ADR `0074` Wave 3 workload placement (`#259`), and ADR `0075` Phase A/B mission overview, runtime persistence, and deploy/networking (`#254`, `#256`, `#257`).
- MCP `2026-07-28` stateless primary and `AllowAnonymous` Easy Auth hardening (`#249`), read-only Win365 Graph handlers (`#250`, `#260`), `swarm-learn` skill and 9th MCP prompt (`#267`), and `mcp_server/**` + `spikes/**` protected-paths JSON sidecar guard (`#266`).

### Changed

- Synced `avd-assess@v5.12.0` contracts with fail-closed `win365FrontlineShared` gate (`#270`) and vendored sizing/pricing catalog (`#262`).

### Fixed

- Hardened Stage 3 `/synthesize` window serialization (`#269`), fanout pre-warm and timeouts (`#264`, `#265`), `appLogsConfiguration` omission when KQL logs are disabled (`#263`), Azure OpenAI tier/UAMI/ETag forwarding (`#261`), GHCR image source label (`#258`), and Entra cumulative delegated scope docs (`#252`).

## [0.3.0] - 2026-12-28

### Added

- Wave 2B Azure Local and AVD Hybrid BYO handoff (`#245`, ADR `0069`): `avd-assess@v5.8.0` pin sync (`contracts/PINS.json`), `byo-blueprint/v1` and `byo-deployer-handoff.schema.json` schemas, `hostPlacement` badges and warnings across Workbench Deploy/Assess/Status UI (`buddy/app/`), and canonicalized allowlist plan-gate guardrails (`gate/avd_gate/apply.py`, `mcp_server/avd_swarm_mcp/`).
- Wave 2C Arc `runCommands` diagnostics and RG-scoped RBAC (`#247`, ADR `0069`): `Microsoft.HybridCompute/machines/runCommands` (`standing: guarded`) transport (`gate/avd_gate/arc.py`), `catalog/actions/host.arc-diagnostics.yml` and `Get-AvdArcDiagnostics.ps1`, RG-scoped custom RBAC Bicep template (`templates/rbac/avd-arc-runcommand-rbac.bicep`), and redact-before-truncate egress hardening (`mcp_server/avd_swarm_mcp/egress.py`).
- Offline AgentOps evaluation and evidence-pack gates (`#246`): `scripts/agentops_eval.py` (`eval run`, `promote-traces`, `doctor --evidence-pack`), `evals/baselines/latest.json`, and `.github/workflows/guard.yml` regression gate integration.
- Foundry adapter runtime, egress, and RBAC bootstrap guards (`#242`): adopted `agent-landing-zone` runtime, egress, and RBAC bootstrap guards across `adapters/foundry/` with `scripts/check_adapters.py` coverage.

### Fixed

- Untracked non-ignored file scanning in `scripts/check-no-ids.sh` (`#243`) and unified Workbench header pill sizing / tablet wrap layout in `buddy/app/app.css` (`#244`).

## [0.2.1] - 2026-12-27

### Added

- ADR `0055 §5` Phase 1 Workbench exit-gate verification: SHA-384 SRI `integrity` attributes across `buddy/app/index.html` script/stylesheet tags, exact Zone A/B gzipped byte-budget + zero-write-affordance + `F1`/`F4` unit checks in `scripts/tests/test_workbench_phase1.py`, automated Playwright + `axe-core` WCAG 2.2 AA / responsive overflow (`320`–`1440 px`) / Slow-4G perf script (`scripts/workbench_browser_gate.mjs`), and `.github/workflows/workbench-browser.yml`.
- `avd-swarm-mcp` `0.2.1` release packaging readiness: aligned `pyproject.toml` (`0.2.1`, `mcp==2.3.0`, `pyyaml==6.0.4`, `contracts/cloud-environments.json` wheel `force-include` + `avd_gate.evidence` fallback), builder-stage wheel installation in `mcp_server/Dockerfile` (zero runtime `pip install`), immutable wheel + `.sha256` + `actions/attest-build-provenance` in `.github/workflows/release.yml`, release-tag support in `.github/workflows/mcp-image.yml`, and tested GitHub Release install/verify steps in `docs/mcp-server-spec.md` §8.

### Fixed

- Fixed WCAG 2.2 AA `axe-core` findings (`label-content-name-mismatch` on `#switch-pill`, `nested-interactive` and `target-size` on `.footer-notice summary`) and `320 px` header toolbar wrap overflow in `buddy/app/`; added `Accept-Encoding: gzip` support for static assets in `buddy/server.py`.

## [0.2.0] - 2026-12-23

### Added

- Opt-in exact-origin ACA `ingress.corsPolicy` for `avd-swarm-mcp` Mode B (`#231`), Workbench Milestone 0 routing / Tier 2 fail-closed Posture / v1 SW guard (`#235`), Zone A Deploy fold + `build_artifacts.py` (`#236`), and desktop header icon tools cluster (`#237`).

### Added

- A review and plan for an open-source core with paid Microsoft services as optional adapters (`docs/core-and-adapters.md`, decision 0009, accepted 2026-10-21): runbooks as code, a scheduled and alert-triggered check runner, the gateway package and a provider interface; spec section 3a and SQ11 note that the SRE Agent interim use was dropped on 2026-10-21.
- Recovery tests and failover as catalog actions that run the landing zone's recovery scripts, with a read-only Recovery agent (`docs/recovery.md`, decision 0006). Spec only.
- The second brain's docs consistency check on every PR (`.github/workflows/docs.yml`, pinned), reference pages for the spike's scripts in `docs/reference/`, and the README's entry point table.

### Fixed

- Decision 0004's Pair link points at the brain's decision where it now lives, in its family knowledge base.
