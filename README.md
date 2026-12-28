# avd-swarm

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

> [!WARNING]
> **Community research project. Use at your own risk. No warranty.**
>
> - This is my own personal project, built on my own time **for research and learning**. It is **not affiliated with, endorsed by or supported by my employer or Microsoft**, and it does not represent their views, products or guidance.
> - Test components that pass their [readiness gates](docs/spec.md#9a-build-order-proposed-2026-10-19-after-the-second-red-team) first in a dedicated lab subscription and tenant before using them in production; you are responsible for reviewing and validating the code for your environment. Everything after Step 3 stays designed only until Step 3's exit gate is met.
> - It is provided **"as is", without warranty of any kind**, under the [MIT License](LICENSE). You use it at your own risk. You are responsible for what it changes, for any Azure or model charges, and for reviewing the code before you run it.
> - **Contributions and forks are welcome and encouraged.** See [Contributing](#contributing).

An agent-based Desktop DevOps platform for managing Azure Virtual Desktop (`avd`), Windows 365 (`win365`) and Microsoft Intune (`intune`) without the portals, starting with the [AVD landing zone](https://github.com/avd-ops/avd-landing-zone) and [avd-intune](https://github.com/avd-ops/avd-intune). Its front end, **[AVD Assistant](docs/assistant-spec.md)** inside **AVD Workbench** ([public demo](https://avd-ops.app/workbench/)), works as an installable web app from any browser, Android, iPhone and iPad included. A coordinator agent hands questions to specialist agents (readiness, deploy, hosts, intune, images, users, cost). They read freely and change nothing without a person approving the exact plan (or merging a policy-as-code pull request for Intune). It connects to the [second brain](https://github.com/avd-ops/avd-second-brain) where they overlap.

It covers AVD, Windows 365 Cloud PCs, endpoint management in Intune, and the users, groups and licenses they need. Unrelated tenant-wide administration (Exchange, Teams, SharePoint) is out of scope here.

**Build order** ([spec Â§9a](docs/spec.md#9a-build-order-proposed-2026-10-19-after-the-second-red-team)): 1. the S1a spike on Anthropic's API with its own token cap; 2. read-only Hosts and Cost agents beside the brain's Tier 1, with runbooks on a schedule; 3. the first two write actions from a private adopter repo, to ten verified changes. **Everything after step 3 (brain proposals through C9, Improve, the judge machinery, the compliance gate, standing exceptions) is designed, not scheduled.** Don't build it from the spec until step 3 is done and the owner says so.

The write path never runs in this public repo: adopters run it from a private repo synced from a release tag ([spec Â§5b](docs/spec.md#5b-where-the-write-path-runs-the-project-and-its-adopters)).

- Spec: [docs/spec.md](docs/spec.md)
- AVD Workbench spec (proposed): [docs/workbench-spec.md](docs/workbench-spec.md)
- AVD MCP server spec (proposed): [docs/mcp-server-spec.md](docs/mcp-server-spec.md)
- AVD Assistant & AVD Workbench demo: [docs/assistant-spec.md](docs/assistant-spec.md) ([avd-ops.app/workbench/](https://avd-ops.app/workbench/))
- Open-source core and optional adapters (accepted 2026-10-21): [docs/core-and-adapters.md](docs/core-and-adapters.md)
- Decisions: [docs/decisions](docs/decisions)
- Recovery tests and failover: [docs/recovery.md](docs/recovery.md)
- Rules: [CLAUDE.md](CLAUDE.md)
- Changes: [CHANGELOG.md](CHANGELOG.md)

## How it connects

| Direction | Repo | Relationship |
|---|---|---|
| Front door | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Overview, [repo page](https://avd-ops.dev/docs/repos/avd-swarm.html), and [buddy demo](https://avd-ops.app/assistant/) |
| Intelligence | [avd-second-brain](https://github.com/avd-ops/avd-second-brain#readme) | Memory layer: pinned KB (`C6`), proposals (`C9`), insights (`C8`), outcomes (`C10`) |
| Target | [avd-landing-zone](https://github.com/avd-ops/avd-landing-zone#readme) | Orchestrates AVD estate changes through approved plans |
| Target | [avd-intune](https://github.com/avd-ops/avd-intune#readme) | Policy-as-code pull requests for Intune and Windows 365 |
| Diagnostics | [`remediate/`](remediate/README.md) (folded from [avd-remediate](https://github.com/avd-ops/avd-remediate#readme), ADR 0056 Fold 3) | Read-only `C24`/Path C diagnosis probes, playbooks, and plan handoffs (distinct from gated `C9` execution) |
| Optional ITSM | [avd-servicenow](https://github.com/avd-ops/avd-servicenow#readme) | Optional inbound incident triggers and Change-Gate co-signing |

## Try it in a lab

The S1a spike runs from this repo alone, in Azure Cloud Shell (PowerShell), in a lab tenant and a sandbox subscription. It prices itself first and refuses to deploy anything if the estimate is over the run cap ($20 by default) or would take the month past your monthly cap ([spend/](spend/README.md)); then it deploys, asks its questions, tears down, checks nothing is left and records the run.

```powershell
if (Test-Path ~/avd-swarm) { git -C ~/avd-swarm pull -q } else { git clone -q https://github.com/avd-ops/avd-swarm ~/avd-swarm }
& ~/avd-swarm/spikes/s1a/Invoke-Spike.ps1 -Provider Anthropic
```

`-Provider Anthropic` is the default path ([decision 0009](docs/decisions/0009-open-source-core-optional-adapters.md)): a Container App calls Claude on Anthropic's API through workload identity federation, with no API key. Leave it off to run the same questions in a Foundry hosted agent instead (the `model-host: foundry` adapter), which needs Claude quota in Microsoft Foundry (East US 2). What you need first and what each path costs: the [runbook](spikes/s1a/README.md) and [docs/spikes/s1a.md](docs/spikes/s1a.md).

## Entry points

Only the S1a spike runs today, with the spend guard it runs on ([spend/](spend/README.md)). Each links its reference page, generated from the script's own help by the second brain's [Update-BrainDocs.ps1](https://github.com/avd-ops/avd-second-brain/blob/main/scripts/Update-BrainDocs.ps1).

<!-- generated:entry-points begin -->
<!-- Generated by scripts/Update-BrainDocs.ps1. Do not edit between the markers; edit the source and regenerate. -->
| Script | What it does |
|---|---|
| [`catalog/actions/scripts/Get-AvdArcDiagnostics.ps1`](docs/reference/catalog-actions-scripts-Get-AvdArcDiagnostics.md) | Collects read-only service status for core AVD and Azure Connected Machine agent services without emitting hostnames, IPs, GUIDs, or secrets through the guarded Arc Run Command action (`host.arc-diagnostics`). |
| [`catalog/actions/scripts/Restart-AvdAgent.ps1`](docs/reference/catalog-actions-scripts-Restart-AvdAgent.md) | Restarts the RDAgentBootLoader service on a drained, empty session host through the fixed Run Command action (host.restart-agent) and verifies that the service reaches the Running state. |
| [`spikes/s1a/Invoke-Spike.ps1`](docs/reference/spikes-s1a-Invoke-Spike.md) | Runs the whole S1a spike in one command: price, open the spend run, deploy, Q1-Q6, keep the evidence, tear down and close the run. |
| [`spikes/s1a/scripts/Connect-SpikeAgent.ps1`](docs/reference/spikes-s1a-scripts-Connect-SpikeAgent.md) | Gives the hosted agent's identity (deploy_agent.py's identityPrincipalId) the MCP server's app role, so it can get a token for the server. |
| [`spikes/s1a/scripts/Get-SpikeEstimate.ps1`](docs/reference/spikes-s1a-scripts-Get-SpikeEstimate.md) | Prices the spike's Azure lines from the retail prices API and prints the amount and note for the spend guard's open command (spend/spend_guard.py). |
| [`spikes/s1a/scripts/Get-SpikeToken.ps1`](docs/reference/spikes-s1a-scripts-Get-SpikeToken.md) | Q6 evidence: token totals per Claude deployment from the Foundry resource's Azure Monitor metrics. |
| [`spikes/s1a/scripts/Remove-Spike.ps1`](docs/reference/spikes-s1a-scripts-Remove-Spike.md) | Deletes the spike resource group, purges the soft-deleted Foundry resource, deletes the MCP server's Entra app, and checks that nothing is left, including the policy exemption, which a resource group cost check can't see. |
| [`spikes/s1a/scripts/Start-Spike.ps1`](docs/reference/spikes-s1a-scripts-Start-Spike.md) | Steps 2 to 4 of the spike runbook: resource group and same-day policy exemption, the Bicep deployment, your Foundry roles, and the Claude deployments (coordinator, Hosts, and the extra models the Hosts agent is compared on). |
<!-- generated:entry-points end -->

## Contributing

Contributions and forks are welcome and encouraged. Fork it and make it your own, or send back what you learn: open an issue for a bug, a question or an idea, or a pull request with a fix, a test, a doc or a lesson from a real run. Small pull requests are easiest to review.

Before you open one, run the checks the [CI workflows](.github/workflows) run and read [CLAUDE.md](CLAUDE.md) for the standing rules. Keep tenant data, IDs and secrets out of the repo, issues and pull requests. A change that touches a contract, an agent's role or governance comes with the matching [avd-second-brain](https://github.com/avd-ops/avd-second-brain) pull request. By contributing, you agree your contributions are licensed under the repo's [MIT License](LICENSE).

## License

[MIT](LICENSE). Provided "as is", without warranty of any kind.
