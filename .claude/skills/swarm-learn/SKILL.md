---
name: swarm-learn
description: Human-invoked operational learning capture for avd-swarm (append-only evals, read-only manual runbooks, local protected-path proposals, avd-ops/docs/knowledge handoffs, and pinned $AVD_PRIVATE_REPO routing).
compatibility: Requires Python 3.11+, PyYAML (for YAML verification), git, and optional GitHub CLI (gh) for $AVD_PRIVATE_REPO private-visibility checks. Offline and $0 deterministic preflight.
---

# `swarm-learn` (`avd-swarm`)

> **Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.**

Human-invoked learning-capture skill for `avd-swarm`. Turns resolved triage incidents, operator corrections, voice/RAG grounding misses, and post-mortem diagnostic gaps into verified, public-safe pull requests or local proposal/handoff artifacts without autonomous self-modification or cross-repo writes.

## 1. Hard Rules

1. **Human-invoked only:** Run explicitly by an operator after a completed session or incident. Never run on a schedule, never auto-commit to `main`, never merge PRs, and never approve PRs.
2. **Offline deterministic preflight (`$0`):** `scripts/preflight_swarm_learn.py` uses Python standard library only (invoking a `yaml.safe_load` subprocess probe for staged YAML and failing closed if PyYAML is absent) and makes zero Azure ARM, Log Analytics, Microsoft Graph, or LLM API calls. Run with Azure credentials unset. The sole allowed network call is read-only `gh repo view` when `--private-repo-route` or `--pre-push` checks `$AVD_PRIVATE_REPO`.
3. **Protected-path firewall:** Never modify any file matched by `governance/protected-paths.json` (`governance/**`, `mcp_server/**`, `spikes/**`, `runner/**`, `adapters/**`, `gate/**`, `gateway/**`, `remediate/**`, `buddy/**`, `catalog/**`, `contracts/**`, `notifications/**`, `observer/**`, `.claude/**`, `.github/**`, `templates/**`, `scripts/check_*.py`, `scripts/check-no-ids.sh`, `scripts/public-ids.txt`, `scripts/tests/**`, `scripts/voice_check.py`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `CODEOWNERS`, `LICENSE`), nor `scripts/preflight_swarm_learn.py`, `evals/baselines/**`, `evals/voice/stance_cases.yml`, `spikes/s1a/evals/**`, or any existing runbook tracked on the base branch. Protected-path requests fail `exit 1` and emit a flagged local proposal artifact for maintainer review.
4. **Sole public KB sink (`avd-ops/docs/knowledge/`):** Public operational KB lessons emit only a local `handoff/` stub targeting `avd-ops/docs/knowledge/`. `avd-second-brain` (archived per ADR 0056) and `avd-ops/brain/knowledge/` are hard-blocked. Never call `gh issue create`, `gh pr create`, or write into sibling repos.
5. **Pinned `$AVD_PRIVATE_REPO` trust anchor:** Estate-specific notes route to `$AVD_PRIVATE_REPO` only after strict verification (`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`, pinned `GH_HOST`, `gh repo view --json nameWithOwner,id,visibility,isFork,viewerPermission -- <owner/repo>` returning a single JSON object with `visibility == "PRIVATE"`, exact `nameWithOwner`, `isFork == false`, `viewerPermission` in `{"ADMIN", "MAINTAIN"}`, canonical `git remote get-url origin` match, and `--pre-push` re-check). Secrets remain forbidden in private mode.
6. **Public-safety firewall & size caps:** Reject secrets, unlisted GUIDs (`scripts/public-ids.txt`), non-placeholder emails/IPs/FQDNs/ARM resource IDs, workstation paths, Unicode smuggling chars, HTML/Markdown comment directives, `BREAKING:`/`NOT-BREAKING:` PR declaration injections, binary files, files `> 64 KiB`, and total PR staged payload `> 256 KiB`.

## 2. Allowed Targets

| Capture Kind | Allowed Paths | Required Constraints |
|---|---|---|
| **Append-only eval regression** | `evals/agents/**`, `evals/rag/**`, `evals/voice/**` (new files) or append-only `M` on `evals/{agents,rag,voice}/cases.yml` | Excludes `evals/baselines/**`, `evals/voice/stance_cases.yml`, `spikes/s1a/evals/**`, runners, and thresholds. Must supply `--observed-failure` and `--eval-delta-proof` JSON (`baseFailed: true`, `headPassed: true`). Existing fixtures and cases must remain strictly unchanged vs. merge-base. |
| **New read-only manual runbook** | `runbooks/<known-agent>/<single-segment>.md` | Existing runbooks frozen. `<agent>` must exist in `governance/allowlists/<agent>.yml`; `<single-segment>` matches `^[a-z0-9][a-z0-9-]*$` (no Windows reserved names). Requires `id: <agent>.<single-segment>`, `trigger: {manual: true, runMode: read-only}`, no `proposes:`, `expect[].onFail: report` (`investigate` needs `--confirm-investigate`), catalog KQL with `tablePlan: analytics` + finite positive `maxScanGb`, allowlisted tools only, and `budget.tokensUsd <= 0.50`. |
| **Pure KB lesson (`--pure-kb-lesson`)** | Local `handoff/` stub only | Zero `evals/` or `runbooks/` staged; targets `avd-ops/docs/knowledge/` only; requires `--pure-kb-justification` in `{upstream-doc-fact, architecture-convention, operator-glossary, cost-note}` and `--pure-kb-rationale` (`>= 40` chars). |
| **Protected-path proposal** | Local proposal artifact (untracked/flagged) | Emitted via `--proposal-out` when requesting changes to protected paths; exits `1` so it is never bundled into a routine `swarm-learn` PR. |

## 3. Mandatory Two-Step Capture Workflow

1. **Preview (`--stage ...`)**: Run `preflight_swarm_learn.py` in preview mode to inspect the 1-screen Capture Preview (including `previewSha256` and aggregate daily scheduled `tokensUsd`) without `--apply`:

```bash
python3 scripts/preflight_swarm_learn.py \
  --stage evals/agents/cases.yml \
  --observed-failure "Hosts agent missed stale heartbeat check" \
  --eval-delta-proof /tmp/eval-delta.json \
  --pr-title "eval(agents): add stale heartbeat regression case" \
  --pr-body-file /tmp/pr-body.md
```

2. **Interactive operator confirmation (`--confirm-sha256` + `--apply`)**: Never pass `--confirm-sha256` or `--apply` automatically without explicit human confirmation in an interactive TTY:

```bash
python3 scripts/preflight_swarm_learn.py \
  --stage evals/agents/cases.yml \
  --observed-failure "Hosts agent missed stale heartbeat check" \
  --eval-delta-proof /tmp/eval-delta.json \
  --pr-title "eval(agents): add stale heartbeat regression case" \
  --pr-body-file /tmp/pr-body.md \
  --confirm-sha256 <preview-sha256> \
  --apply
```

3. **Private repo pre-push verification (when routing estate notes)**:

```bash
python3 scripts/preflight_swarm_learn.py \
  --private-repo-route \
  --private-checkout /path/to/private/checkout \
  --pre-push
```

4. **Post-write verification before committing**:

```bash
python3 scripts/preflight_swarm_learn.py --stage <staged-paths...> ...
python3 scripts/check_protected_paths.py
python3 scripts/check_runbooks.py
python3 scripts/check_evals.py
python3 scripts/agentops_eval.py eval run --baseline evals/baselines/latest.json
python3 scripts/check_actions.py
python3 scripts/check_kill_switch.py
python3 scripts/check_policy.py
python3 scripts/check_adapters.py
python3 scripts/check_workflows.py
python3 -m unittest discover -s scripts/tests -v
bash scripts/check-no-ids.sh
```

Note: In `avd-swarm`, PR bodies must reference the canonical KB entry in `avd-ops` (`KB: https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0079-evidence-and-swarm-learn-skills.md`).
