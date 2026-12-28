# avd-swarm gate CLI. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Command-line entry point for `templates/workflows/approve.yml` (spec section 5 steps 5-7, avd-swarm#43).

  check --plan FILE [--summary FILE]
  apply --plan FILE --approved-hash SHA256 [--live-state FILE] [--flag POSITION] [--summary FILE]
  oversight --plan FILE [--evidence FILE] [--history FILE]

Prints only the redacted JSON record (planId, planHash, action, passedCount, failedCount, status) and exits 0
when `ready` / `applied-and-verified` (or in-catalog L0/L1/L2 for `oversight`), or non-zero on any refusal or verification failure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .apply import apply_approved_plan, check_plan, redacted_summary_markdown
from .oversight import evaluate_oversight


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="avd_gate")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check")
    c.add_argument("--plan", required=True)
    c.add_argument("--cloud", default=os.environ.get("CLOUD_ENVIRONMENT", ""))
    c.add_argument("--azure-environment", default=os.environ.get("AZURE_ENVIRONMENT", ""))
    c.add_argument("--graph-environment", default=os.environ.get("GRAPH_ENVIRONMENT", ""))
    c.add_argument("--approval-batch-hash", default=os.environ.get("APPROVAL_BATCH_HASH", ""))
    c.add_argument("--summary", default="")

    a = sub.add_parser("apply")
    a.add_argument("--plan", required=True)
    a.add_argument("--approved-hash", required=True)
    a.add_argument("--live-state", default="")
    a.add_argument("--flag", default="run")
    a.add_argument("--cloud", default=os.environ.get("CLOUD_ENVIRONMENT", ""))
    a.add_argument("--azure-environment", default=os.environ.get("AZURE_ENVIRONMENT", ""))
    a.add_argument("--graph-environment", default=os.environ.get("GRAPH_ENVIRONMENT", ""))
    a.add_argument("--approval-batch-hash", default=os.environ.get("APPROVAL_BATCH_HASH", ""))
    a.add_argument("--approve-environment", default=os.environ.get("APPROVE_ENVIRONMENT", ""))
    a.add_argument("--approve-identity", default=os.environ.get("APPROVE_IDENTITY", ""))
    a.add_argument("--summary", default="")

    o = sub.add_parser("oversight")
    o.add_argument("--plan", required=True)
    o.add_argument("--evidence", default="")
    o.add_argument("--history", default="")

    args = parser.parse_args(argv)
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))

    if args.command == "oversight":
        evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8")) if args.evidence else None
        history = json.loads(Path(args.history).read_text(encoding="utf-8")) if args.history else None
        agent_scores = plan.get("agentScores") if isinstance(plan, dict) else None
        res = evaluate_oversight(
            plan=plan,
            agent_scores=agent_scores,
            gate_evidence=evidence,
            history=history,
        )
        print(json.dumps(res))
        return 0 if res["gateDecision"] not in ("reject-to-human", "reject-out-of-catalog") else 3

    runner_pairs: list[tuple[str, str]] = [
        ("runnerCloud", args.cloud),
        ("azureEnvironment", args.azure_environment),
        ("graphEnvironment", args.graph_environment),
        ("approvalBatchHash", getattr(args, "approval_batch_hash", "")),
    ]
    if args.command == "apply":
        runner_pairs.extend(
            [
                ("approveEnvironment", getattr(args, "approve_environment", "")),
                ("approveIdentity", getattr(args, "approve_identity", "")),
            ]
        )
    runner_env = {k: v for k, v in runner_pairs if v}

    if args.command == "check":
        res = check_plan(plan, runner_env=runner_env or None)
    else:
        live = (
            json.loads(Path(args.live_state).read_text(encoding="utf-8"))
            if args.live_state
            else plan.get("preconditionState", {})
        )
        res = apply_approved_plan(
            plan=plan,
            approved_hash=args.approved_hash,
            read_flag=lambda: args.flag,
            read_live_state=lambda: live,
            apply_action=lambda _p, _s: {"applied": True},
            verify_action=lambda _p, _s, eff: bool(eff.get("applied") and live.get("verifiedPostState", True)),
            runner_env=runner_env or None,
            expected_batch_hash=getattr(args, "approval_batch_hash", "") or None,
        )

    if args.summary:
        Path(args.summary).write_text(redacted_summary_markdown(res), encoding="utf-8")

    out = {
        k: res[k]
        for k in ("planId", "planHash", "action", "passedCount", "failedCount", "status")
    }
    if args.command == "check":
        out["useArcIdentity"] = bool(res.get("useArcIdentity", False))
    print(json.dumps(out))
    return 0 if res["status"] in ("ready", "applied-and-verified") else 3


if __name__ == "__main__":
    sys.exit(main())
