# Changelog

All notable changes, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). New lines come from the `Changelog:` line in each merged pull request's body; earlier history is in the merged pull requests.

## Unreleased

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
