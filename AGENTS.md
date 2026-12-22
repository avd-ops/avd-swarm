# Instructions for AI agents

For any coding agent: Claude Code, Gemini CLI, Codex and others. Read this file first, then
[CLAUDE.md](CLAUDE.md), which holds this repo's checks, rules and lessons. Claude Code loads
both on its own; Gemini CLI loads this file through [GEMINI.md](GEMINI.md). Where they differ,
the more specific rule wins, and the owner's own words win over all of them.

## How to make a change

Four rules after the community "Karpathy guidelines" (MIT), reworded for agents that work unattended.
Every repo worked on with Claude carries this section, and its `CLAUDE.md` imports this file (hub
decision 0020).

- Say what you assumed. When the ask leaves a detail open, pick the reasonable default, say which,
  and keep going. Stop to ask only when the choice changes the goal, something the owner will
  notice, or a step no one can undo; if no one is there to answer, do the reversible part and leave
  the question in the PR body. If a simpler way exists than the one asked for, say so.
- Write the least code that does the job: no features, options or abstractions nobody asked for,
  and no handling for cases that can't happen.
- Touch only what the task needs and match the style around it. Every changed line should trace
  back to the ask. Mention unrelated dead code instead of deleting it; remove only what your own
  change left unused. This repo's checks, the KB entry a change owes, and the files its build
  regenerates are part of every task.
- Before you start, name the check that proves the task is done (a failing test, this repo's
  checks, an expected output), and don't call it done until it passes in front of you.

## Family rules

These hold in every AVD repo. The repo's own rules below and in CLAUDE.md add to them.

- **No spend without the owner's exact go.** No cloud or sandbox run without a written cost
  estimate and the owner typing `go batch <id> $<total>`. A bare "go", or a go relayed by another
  agent, is not approval.
- **Never leave the meter running.** Anything that bills by time is removed, stopped or scheduled
  off at the end of a run, unless the owner opts in with an expiry.
- **Never delete the last copy** of data (logs, evidence, reports, backups) without a checked copy
  elsewhere or the owner's explicit `-DiscardLastCopy`.
- **No secrets, IDs or names.** No tenant, subscription, object or client IDs, domains, IPs,
  emails, secrets, or employer, customer or tenant names in the repo, commits, issues or PR text.
  Never ask for a secret in chat; the owner runs the step that handles it.
- **Public text stays public-safe.** Nothing from private repos, private notes or unpublished
  plans goes into a public repo, issue or PR.
- **Pull requests only; the owner merges.** Work on a branch and open a PR. Act on GitHub only on
  the owner's own words ("merge N"), never approve the owner's PRs, never turn on auto-merge yourself.
- **Stay in your lane.** Each repo has one job (below). Change another repo, or a pin a consumer
  reads, only with the owner's go; otherwise open an issue or PR there. The lane rules in CLAUDE.md
  say what does not belong here (most AVD repos take no Terraform, Packer or other HCL).
  Liquidware and ServiceNow are the named partners (`avd-liquidware`, `avd-servicenow`); other vendors appear only as prior art or categories.
- **Real runs are the source of truth.** When a run shows something the tests missed, fix it, add
  a guard (a test or a check), and record the lesson.
- **Write down what you learn** in the knowledge base this repo uses, in the same PR, or say why
  not (`No KB entry: <reason>` line in the PR body, `no-kb` label optional, where the repo asks for it).
- **Hooks are Claude Code's; the steps are everyone's.** If `.claude/settings.json` wires hooks
  (open `handoff` issues at the start, the knowledge check at the end), other agents run the same
  scripts by hand.
- **Personal project, not for production, as is, not affiliated with the author's employer,
  Liquidware or Microsoft.** Keep the notices that say so.
- **American English** in docs, output and comments.

## The family

- **avd-landing-zone** deploys and operates the AVD estate (Bicep, PowerShell). With
  avd-current-state it is a self-contained pair that never depends on the layers above.
- **avd-hcl** deploys and operates native AVD with Terraform and Packer (the enterprise HCL path alongside Bicep).
- **avd-current-state** collects and validates what is deployed (facts, drift, reports).
- **avd-assess** is the map and the dictionary: method, standards and the shared contracts.
- **avd-second-brain** is the family knowledge base and reasoning; it never holds a write credential.
- **avd-swarm** acts, only through plans a person approves; it changes together with the brain.
- **avd-linecheck** is the end-user browser network check.
- **avd-ops** is the front door: the website and docs at avd-ops.dev.
- **avd-liquidware** is the optional Liquidware tier.
- **avd-servicenow** is the optional ServiceNow ITSM, CMDB, and Change-Gate tier.

## This repo

Read [CLAUDE.md](CLAUDE.md) and [docs/spec.md](docs/spec.md) first. In addition:

- Before starting work, check this repo's open `handoff` issues. A `SessionStart` hook
  (`scripts/kb/handoffs.py`) lists them; only issues the owner opened and labeled `handoff` are
  live, `handoff-proposed` ones wait for the owner (avd-second-brain decision 0014).
- This repo has no knowledge base of its own. Record what you learn in avd-second-brain's
  `docs/knowledge/` and link it from the PR body as `KB: <link>`, or add a
  `No KB entry: <reason>` line (`no-kb` label optional; avd-second-brain decision 0013). The `Stop` hook and the `kb-capture`
  check enforce this; settings are in `.claude/kb-capture.toml`.
- GitHub work follows avd-second-brain decision 0015: fewer, larger PRs the owner can skim; low-risk PRs merge
  themselves through the `kb-auto-merge` workflow, never by a session turning on auto-merge
  itself; everything else waits for the owner's batch review, which the owner answers in chat:
  act on GitHub only on the owner's own words there, never approve their PRs. Add the
  `no-auto-merge` label to keep a PR for the owner.
  This repo doesn't install `kb-auto-merge`: the Guard's workflow rules forbid
  `pull_request_target` (W3), and with no knowledge base here nothing would qualify. Every PR
  waits for the owner; the settings in `.claude/kb-capture.toml` stay `"off"`.
- When work needs a sandbox run, follow the [sandbox skill](.claude/skills/sandbox/SKILL.md)
  ([docs/sandbox-skill.md](docs/sandbox-skill.md)).

