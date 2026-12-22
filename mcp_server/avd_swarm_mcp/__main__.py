# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""CLI entry point for `avd-swarm-mcp` (local stdio server + separate human `approve-local` CLI)."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import resolve_repo_root
from .confinement import read_confined_text, write_confined_exclusive
from .egress import RAW_LOCAL_ENV_VAR, EgressPolicyError, resolve_egress_mode
from .server import run_stdio_server
from .tools import AvdSwarmMcpCore, gate_apply

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def cmd_approve_local(argv: list[str]) -> int:
    """Separate human CLI command to re-hash and approve a local stdio proposal bundle (NOT an MCP tool)."""
    ap = argparse.ArgumentParser(prog="avd-swarm-mcp approve-local")
    ap.add_argument("plan_hash", help="Full 64-character lowercase SHA-256 hash of the bundle to approve.")
    ap.add_argument("--bundle-dir", type=Path, required=True, help="Directory holding *.bundle.json proposals.")
    ap.add_argument("--confirm-hash", default="", help="Re-typed full 64-hex hash required to write approval receipt.")
    args = ap.parse_args(argv)

    plan_hash = args.plan_hash.strip().lower()
    if not _HEX64_RE.match(plan_hash):
        print("Error: plan_hash must be exactly 64 lowercase hex characters.", file=sys.stderr)
        return 2

    bundle_dir = args.bundle_dir.resolve()
    rel = f"{plan_hash}.bundle.json"
    doc = json.loads(read_confined_text(bundle_dir, rel))
    plan = doc.get("plan")
    if not isinstance(plan, dict):
        print("Error: bundle is missing a valid plan object.", file=sys.stderr)
        return 2

    recomputed = gate_apply.canonical_plan_hash(plan)
    if not hmac.compare_digest(recomputed, plan_hash):
        print(f"Error: canonical plan hash mismatch (expected {plan_hash}, got {recomputed}).", file=sys.stderr)
        return 1

    print(f"Bundle verified: planId={plan.get('planId')} action={plan.get('action')} hash={recomputed}")
    confirm = args.confirm_hash.strip().lower()
    if not confirm:
        print("Dry-run check passed. Re-run with --confirm-hash <full-64-hex-hash> to write approval receipt.")
        return 0
    if not hmac.compare_digest(confirm, recomputed):
        print("Error: --confirm-hash does not match recomputed canonical plan hash.", file=sys.stderr)
        return 1

    receipt = {
        "schema": "avd-swarm-local-approval/v1",
        "planId": str(plan.get("planId") or "unknown"),
        "fullPlanHash64": recomputed,
        "approvable": True,
        "approvedByLocalCli": True,
        "approvedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    receipt_path = write_confined_exclusive(
        bundle_dir,
        f"{recomputed}.approved.json",
        (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    print(f"Approval receipt written: {receipt_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "approve-local":
        return cmd_approve_local(raw_argv[1:])

    ap = argparse.ArgumentParser(
        prog="avd-swarm-mcp",
        description="Local stdio MCP server for avd-swarm (Phase A, zero Azure writes, frozen 11-tool allowlist).",
    )
    ap.add_argument("--vault", type=Path, default=None, help="Path to redacted-export directory (no raw .zip or C14).")
    ap.add_argument("--bundle-dir", type=Path, default=None, help="Confined output dir for non-approvable local bundles.")
    ap.add_argument("--switch-file", type=Path, default=None, help="Path to local kill-switch position flag file.")
    ap.add_argument("--repo-root", type=Path, default=None, help="Override path to avd-swarm repo/data root.")
    ap.add_argument(
        "--egress-mode",
        choices=("redacted", "raw-local"),
        default="redacted",
        help="Egress scrubbing mode (default: redacted).",
    )
    ap.add_argument(
        "--i-understand-raw-egress",
        default="",
        help="SHA-256 of canonical --vault path required to opt into raw-local mode.",
    )
    ap.add_argument(
        "--prepaid-basic-aux-gb",
        type=float,
        default=0.0,
        help="Prepaid Basic/Aux LA scan allowance in GB (default: 0.0).",
    )
    ap.add_argument(
        "--pure-jsonrpc",
        action="store_true",
        help="Force the pure-Python JSON-RPC 2.0 stdio loop (testing/fallback).",
    )
    args = ap.parse_args(raw_argv)

    try:
        egress_mode = resolve_egress_mode(
            args.egress_mode,
            transport="stdio",
            vault_path=args.vault,
            env_hash=os.environ.get(RAW_LOCAL_ENV_VAR, ""),
            cli_ack_hash=args.i_understand_raw_egress,
        )
        repo_root = resolve_repo_root(args.repo_root)
        core = AvdSwarmMcpCore(
            repo_root=repo_root,
            vault_dir=args.vault,
            bundle_dir=args.bundle_dir,
            switch_file=args.switch_file,
            egress_mode=egress_mode,
            prepaid_basic_aux_gb=args.prepaid_basic_aux_gb,
        )
    except (EgressPolicyError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"avd-swarm-mcp startup refused: {exc}", file=sys.stderr)
        return 2

    return run_stdio_server(core, force_pure_jsonrpc=args.pure_jsonrpc)


if __name__ == "__main__":
    raise SystemExit(main())
