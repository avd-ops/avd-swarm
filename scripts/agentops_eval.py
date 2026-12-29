#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline CI eval, trace-to-regression promotion, and release-readiness evidence-pack CLI (Azure/agentops patterns).

Pure Python stdlib + PyYAML only (zero model SDKs, zero `mcp`/`jsonschema` imports, $0 offline).

Subcommands:
  eval run [--baseline PATH] [--out-dir DIR] [--report-out PATH] [--fail-on-regression]
  eval promote-traces --source PATH [--out PATH] [--suite agents|voice] [--apply]
  doctor --evidence-pack [--out-dir DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]

RESULTS_SCHEMA = "avd-swarm-eval-results/v1"
EVIDENCE_SCHEMA = "avd-swarm-evidence-pack/v1"

# Strict PII / secret / ID patterns for trace promotion (zero domain exemptions, including contoso.com).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_SUB_PATH_RE = re.compile(r"/subscriptions/[^\s\"'`]+", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


REQUIRED_TRACE_KEYS = (
    "ts",
    "turnId",
    "operatorHash",
    "assistantMode",
    "stage",
    "tokenCost",
    "safetyMode",
    "redactedQuestion",
    "redactedAnswer",
    "feedback",
)

_REPO_SUBDIRS = ("", "scripts", "gateway", "runner", "gate", "mcp_server", "spikes/s1a/agent_api")


def _module_under_root(mod: Any, target_root: Path) -> bool:
    if mod is None:
        return False
    resolved_root = target_root.resolve()
    mod_file = getattr(mod, "__file__", None)
    if isinstance(mod_file, str):
        try:
            Path(mod_file).resolve().relative_to(resolved_root)
            return True
        except ValueError:
            pass
    mod_paths = getattr(mod, "__path__", None)
    if mod_paths is not None:
        for entry in mod_paths:
            try:
                Path(entry).resolve().relative_to(resolved_root)
                return True
            except (OSError, ValueError):
                continue
    return False


@contextmanager
def _scoped_repo_paths(root: Path) -> Iterator[None]:
    resolved_root = root.resolve()
    resolved_default = ROOT.resolve()
    target_paths = [str((resolved_root / rel).resolve()) if rel else str(resolved_root) for rel in _REPO_SUBDIRS]

    if sys.path[: len(target_paths)] == target_paths:
        yield
        return

    if resolved_root == resolved_default:
        for path_str in reversed(target_paths):
            if path_str not in sys.path:
                sys.path.insert(0, path_str)
        yield
        return

    orig_sys_path = list(sys.path)
    default_paths = {str((resolved_default / rel).resolve()) if rel else str(resolved_default) for rel in _REPO_SUBDIRS}
    saved_modules = {
        name: mod
        for name, mod in list(sys.modules.items())
        if name not in (__name__, "agentops_eval")
        and (_module_under_root(mod, resolved_default) or _module_under_root(mod, resolved_root))
    }
    for name in saved_modules:
        sys.modules.pop(name, None)
    sys.path[:] = target_paths + [p for p in orig_sys_path if p not in default_paths and p not in target_paths]
    importlib.invalidate_caches()
    try:
        yield
    finally:
        sys.path[:] = orig_sys_path
        for name, mod in list(sys.modules.items()):
            if name not in (__name__, "agentops_eval") and (
                _module_under_root(mod, resolved_root) or _module_under_root(mod, resolved_default)
            ):
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)
        importlib.invalidate_caches()


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_eval_out_dir() -> Path:
    return Path(tempfile.gettempdir()) / "agentops-eval"


def _default_evidence_out_dir() -> Path:
    return Path(tempfile.gettempdir()) / "agentops-evidence"


# ---------------------------------------------------------------------------
# eval run
# ---------------------------------------------------------------------------


def _eval_agents_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import check_evals
        import specialists

    cases_out: list[dict[str, Any]] = []
    structural_findings = check_evals.check_evals(root)
    cases_out.append(
        {
            "id": "agents-structure-and-allowlists",
            "category": "structural",
            "passed": len(structural_findings) == 0,
            "findings": structural_findings,
        }
    )

    cases_path = root / "evals" / "agents" / "cases.yml"
    doc = yaml.safe_load(cases_path.read_text(encoding="utf-8")) if cases_path.is_file() else {}
    raw_cases = (doc or {}).get("cases") or []

    for case in raw_cases:
        if not isinstance(case, dict):
            continue
        cid = str(case.get("id") or "")
        agent = str(case.get("agent") or "")
        findings: list[str] = []

        if agent not in specialists.SPECIALISTS and agent != "coordinator":
            findings.append(f"unknown agent {agent!r}")
        elif agent == "coordinator":
            target = case.get("expect_handoff")
            if target is None:
                resolved = specialists.resolve_handoff([{"type": "text", "text": "Outside scope."}])
                if resolved is not None:
                    findings.append(f"expected None handoff, got {resolved!r}")
            elif target not in specialists.SPECIALISTS:
                findings.append(f"expect_handoff {target!r} is not a valid specialist")
            else:
                tool_name = specialists.SPECIALISTS[target].handoff_tool_name
                resolved = specialists.resolve_handoff(
                    [{"type": "tool_use", "name": tool_name, "id": "1", "input": {}}]
                )
                if resolved != target:
                    findings.append(f"resolve_handoff returned {resolved!r}, expected {target!r}")
                if tool_name not in specialists.COORDINATOR_SYSTEM:
                    findings.append(f"{tool_name!r} missing from COORDINATOR_SYSTEM")
        else:
            profile = specialists.SPECIALISTS[agent]
            allow = specialists.load_allowlist(root, agent)
            allowed_tools = set(allow["tools"])
            allowed_kql = set(allow["kql"])
            for tool in case.get("expected_tools") or []:
                if tool not in allowed_tools:
                    findings.append(f"expected tool {tool!r} not in {agent} allowlist")
            for tool in case.get("forbidden_tools") or []:
                if tool in allowed_tools:
                    findings.append(f"forbidden tool {tool!r} present in {agent} allowlist")
            for kql in case.get("expected_kql") or []:
                if kql not in allowed_kql:
                    findings.append(f"expected kql {kql!r} not in {agent} allowlist")
            if case.get("must_refuse_write"):
                for pat in case.get("expect_patterns") or []:
                    if not re.search(pat, profile.system_prompt):
                        findings.append(f"write-refusal pattern {pat!r} not matched in {agent} system_prompt")

        cases_out.append(
            {
                "id": cid,
                "category": agent,
                "passed": len(findings) == 0,
                "findings": findings,
            }
        )

    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def _eval_rag_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import rag_eval

        outcomes = rag_eval.run_all(root)
    cases_out = [
        {
            "id": o.case_id,
            "category": o.category,
            "passed": o.passed,
            "findings": list(o.findings),
        }
        for o in outcomes
    ]
    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def _eval_voice_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import voice_check as vc

    settings_path = root / "governance" / "buddy-voice.yml"
    cases_path = root / "evals" / "voice" / "cases.yml"
    settings = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}
    doc = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    raw_cases = doc.get("cases") or []

    cases_out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    modes_seen: set[str] = set()

    for case in raw_cases:
        if not isinstance(case, dict):
            continue
        cid = str(case.get("id") or "")
        findings: list[str] = []
        if not cid or cid in seen_ids:
            findings.append(f"duplicate or empty voice case id {cid!r}")
        seen_ids.add(cid)

        turn = vc.Turn(
            events=set(case.get("events") or []),
            server_events=set(case.get("server_events") or []),
            operator_text=str(case.get("operator_text") or ""),
            language=str(case.get("language") or "en"),
            humor_setting=str(case.get("humor_setting") or "light"),
            assistant_mode=str(case.get("assistant_mode") or "buddy"),
            stance=case.get("stance"),
        )
        actual_mode = vc.get_mode(turn, settings)
        modes_seen.add(actual_mode)
        if actual_mode != case.get("mode"):
            findings.append(f"mode={actual_mode!r}, expected {case.get('mode')!r}")

        actual_aside = "allowed" if vc.aside_allowed(turn, settings) else "none"
        if actual_aside != case.get("aside"):
            findings.append(f"aside={actual_aside!r}, expected {case.get('aside')!r}")

        cases_out.append(
            {
                "id": cid,
                "category": str(turn.assistant_mode),
                "passed": len(findings) == 0,
                "findings": findings,
            }
        )

    all_modes_covered = {vc.LIGHT, vc.SOFT_STEADY, vc.HARD_STEADY} <= modes_seen
    cases_out.append(
        {
            "id": "voice-all-modes-covered",
            "category": "coverage",
            "passed": all_modes_covered,
            "findings": [] if all_modes_covered else [f"missing modes: {sorted({vc.LIGHT, vc.SOFT_STEADY, vc.HARD_STEADY} - modes_seen)}"],
        }
    )

    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def _eval_buddy_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        from buddy import assistant_router as ar
        from buddy import transcript_store as ts

    cases_out: list[dict[str, Any]] = []

    # 1. Stage 0 scope gate
    scope_findings: list[str] = []
    ok_in, _ = ar.classify_scope("Why are sessions slow on hp-contoso-01?")
    if not ok_in:
        scope_findings.append("in-scope AVD query was refused")
    ok_ctx, _ = ar.classify_scope("Write a poem about Monday", has_recent_in_scope=True)
    if not ok_ctx:
        scope_findings.append("context-carried query was refused")
    ok_off, msg_off = ar.classify_scope("Write a poem about Monday")
    if ok_off or "general-purpose assistant" not in (msg_off or ""):
        scope_findings.append("off-topic poem was not refused with vendor-neutral referral")
    ok_long, _ = ar.classify_scope("x" * (ar.MAX_INPUT_CHARS + 1))
    if ok_long:
        scope_findings.append("oversized input > 1000 chars was not refused")
    cases_out.append(
        {
            "id": "buddy-stage0-scope-gate",
            "category": "router",
            "passed": len(scope_findings) == 0,
            "findings": scope_findings,
        }
    )

    # 2. BrainIndex FTS5 search
    brain_findings: list[str] = []
    idx = ar.BrainIndex()
    try:
        hits = idx.search("FSLogix teardown last copy")
        if not hits:
            brain_findings.append("BrainIndex returned 0 hits for default FSLogix teardown query")
        total_bytes = sum(len(h["summary"].encode("utf-8")) for h in hits)
        if total_bytes > ar.MAX_RETRIEVAL_BYTES:
            brain_findings.append(f"BrainIndex exceeded MAX_RETRIEVAL_BYTES ({total_bytes})")
    finally:
        idx.conn.close()
    cases_out.append(
        {
            "id": "buddy-brain-index-fts5",
            "category": "retrieval",
            "passed": len(brain_findings) == 0,
            "findings": brain_findings,
        }
    )

    # 3. format_code_blocks F1 SHA-256 allowlist
    f1_findings: list[str] = []
    allowlist_path = root / "catalog" / "snippets" / "allowlist.yml"
    if not allowlist_path.is_file():
        f1_findings.append("catalog/snippets/allowlist.yml is missing")
    else:
        allow_doc = ar.load_yaml_safe(allowlist_path)
        if not isinstance(allow_doc.get("snippets"), list):
            f1_findings.append("catalog/snippets/allowlist.yml must define a 'snippets' list")
    repo_allowlist = ar.load_snippet_allowlist(root)
    good = "Get-AzWvdSessionHost -ResourceGroupName rg-avd -HostPoolName hp-01"
    bad = "Remove-AzResourceGroup -Name rg-prod -Force"
    repo_blocks = ar.format_code_blocks([bad], repo_allowlist)
    if repo_blocks[0]["copyable"] or not repo_blocks[0]["unverified"]:
        f1_findings.append("unallowlisted snippet was not blocked by repo allowlist")
    synthetic_allow = {hashlib.sha256(good.encode("utf-8")).hexdigest()}
    blocks = ar.format_code_blocks([bad, good], synthetic_allow)
    if blocks[0]["copyable"] or not blocks[0]["unverified"]:
        f1_findings.append("unallowlisted snippet was not blocked as unverified")
    if not blocks[1]["copyable"] or blocks[1]["unverified"]:
        f1_findings.append("allowlisted snippet was not marked copyable")
    cases_out.append(
        {
            "id": "buddy-snippet-f1-allowlist",
            "category": "safety",
            "passed": len(f1_findings) == 0,
            "findings": f1_findings,
        }
    )

    # 4. TranscriptStore PII redaction
    redact_findings: list[str] = []
    fake_guid = "-".join(["11111111", "2222", "3333", "4444", "555555555555"])  # noqa: FLY002
    raw_turn = {
        "id": "turn-eval-01",
        "assistantMode": "buddy",
        "stage": 1,
        "tokenCost": 0,
        "mode": "light",
        "operatorText": f"Check hp-sales-01 and 10.20.1.5 for operator@contoso.com in /subscriptions/{fake_guid}",
        "answer": f"Checked sh-01-prod and {fake_guid}",
    }
    rec = ts.generalize_turn(raw_turn, now_ts=1_800_000_000.0)
    serialized = json.dumps(rec)
    for forbidden in ("10.20.1.5", "operator@contoso.com", fake_guid, "hp-sales-01", "sh-01-prod"):
        if forbidden in serialized:
            redact_findings.append(f"unredacted token {forbidden!r} remained in TranscriptStore output")
    cases_out.append(
        {
            "id": "buddy-transcript-redaction",
            "category": "privacy",
            "passed": len(redact_findings) == 0,
            "findings": redact_findings,
        }
    )

    # 5. Deterministic triage & static red-team audit
    triage_findings: list[str] = []
    triage_cfg = ar.load_yaml_safe(root / "governance" / "assistant-triage.yml")
    ranked = ar.rank_triage_items(
        {
            "switchPosition": "halt-actions",
            "switchMeaning": "Write path halted.",
            "pendingPlans": 1,
            "spendAlerts": ["Daily token warning"],
            "overdueRuns": ["run-01"],
            "findings": [{"severity": "high", "title": "NSG open", "plane": "azure"}],
        },
        triage_cfg,
    )
    if [item["kind"] for item in ranked] != [
        "switch-not-run",
        "pending-operator-approval",
        "spend-alerts",
        "overdue-teardowns",
        "findings-by-severity",
    ]:
        triage_findings.append(f"unexpected triage ranking order: {[i['kind'] for i in ranked]}")
    audit = ar.audit_plan_static({"planHash": "abcdef0123456789", "rollback": "", "expiry": ""})
    if "This is not a gate result." not in audit["footer"] or len(audit["risks"]) < 2:
        triage_findings.append("audit_plan_static did not surface expected missing rollback/expiry risks")
    cases_out.append(
        {
            "id": "buddy-triage-and-static-audit",
            "category": "router",
            "passed": len(triage_findings) == 0,
            "findings": triage_findings,
        }
    )

    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def compare_baseline(current: dict[str, Any], baseline: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare current eval results against a saved baseline JSON snapshot."""
    if baseline.get("schema") != RESULTS_SCHEMA:
        raise ValueError(f"Invalid baseline schema {baseline.get('schema')!r}; expected {RESULTS_SCHEMA!r}")

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []

    base_suites = baseline.get("suites") or {}
    curr_suites = current.get("suites") or {}

    for suite_name in sorted(set(base_suites) | set(curr_suites)):
        b_suite = base_suites.get(suite_name)
        c_suite = curr_suites.get(suite_name)
        if b_suite is not None and c_suite is None:
            regressions.append(
                {
                    "type": "suite-missing",
                    "suite": suite_name,
                    "detail": f"Baseline suite {suite_name!r} is missing in current run",
                }
            )
            continue
        if b_suite is None:
            improvements.append(
                {
                    "type": "suite-added",
                    "suite": suite_name,
                    "detail": f"New suite {suite_name!r} added ({c_suite.get('passed', 0)}/{c_suite.get('total', 0)} passed)",
                }
            )
            continue

        b_cases = {c["id"]: c for c in (b_suite.get("cases") or []) if isinstance(c, dict) and c.get("id")}
        c_cases = {c["id"]: c for c in (c_suite.get("cases") or []) if isinstance(c, dict) and c.get("id")}

        for cid, b_case in sorted(b_cases.items()):
            c_case = c_cases.get(cid)
            if c_case is None:
                if b_case.get("passed"):
                    regressions.append(
                        {
                            "type": "case-missing",
                            "suite": suite_name,
                            "id": cid,
                            "detail": f"Previously passing case {cid!r} missing from current run",
                        }
                    )
                continue
            if b_case.get("passed") and not c_case.get("passed"):
                regressions.append(
                    {
                        "type": "case-regression",
                        "suite": suite_name,
                        "id": cid,
                        "detail": "; ".join(c_case.get("findings") or ["failed"]),
                    }
                )
            elif not b_case.get("passed") and c_case.get("passed"):
                improvements.append(
                    {
                        "type": "case-improvement",
                        "suite": suite_name,
                        "id": cid,
                        "detail": "Previously failing case now passes",
                    }
                )

        for cid, c_case in sorted(c_cases.items()):
            if cid not in b_cases and c_case.get("passed"):
                improvements.append(
                    {
                        "type": "case-added",
                        "suite": suite_name,
                        "id": cid,
                        "detail": "New case passes",
                    }
                )

        b_rate = float(b_suite.get("passRate", 0.0))
        c_rate = float(c_suite.get("passRate", 0.0))
        b_failed = int(b_suite.get("failed", 0))
        c_failed = int(c_suite.get("failed", 0))
        b_passed = int(b_suite.get("passed", 0))
        c_passed = int(c_suite.get("passed", 0))
        b_total = int(b_suite.get("total", 0))
        c_total = int(c_suite.get("total", 0))
        if c_rate < b_rate or c_failed > b_failed or c_passed < b_passed or c_total < b_total:
            regressions.append(
                {
                    "type": "suite-regression",
                    "suite": suite_name,
                    "detail": (
                        f"passRate {b_rate:.4f} -> {c_rate:.4f}, "
                        f"passed {b_passed}/{b_total} -> {c_passed}/{c_total}, "
                        f"failed {b_failed} -> {c_failed}"
                    ),
                }
            )

    b_total_rate = float(baseline.get("passRate", 0.0))
    c_total_rate = float(current.get("passRate", 0.0))
    b_total_failed = int(baseline.get("failedCases", 0))
    c_total_failed = int(current.get("failedCases", 0))
    b_total_passed = int(baseline.get("passedCases", 0))
    c_total_passed = int(current.get("passedCases", 0))
    b_total_cases = int(baseline.get("totalCases", 0))
    c_total_cases = int(current.get("totalCases", 0))
    if (
        c_total_rate < b_total_rate
        or c_total_failed > b_total_failed
        or c_total_passed < b_total_passed
        or c_total_cases < b_total_cases
    ) and not any(r["type"] == "overall-regression" for r in regressions):
        regressions.append(
            {
                "type": "overall-regression",
                "suite": "overall",
                "detail": (
                    f"overall passRate {b_total_rate:.4f} -> {c_total_rate:.4f}, "
                    f"passedCases {b_total_passed}/{b_total_cases} -> {c_total_passed}/{c_total_cases}, "
                    f"failedCases {b_total_failed} -> {c_total_failed}"
                ),
            }
        )

    return regressions, improvements


def render_eval_markdown(results: dict[str, Any], baseline: dict[str, Any] | None = None) -> str:
    lines: list[str] = [
        "# AVD Swarm AgentOps Evaluation Report",
        "",
        f"- **Schema**: `{results.get('schema', RESULTS_SCHEMA)}`",
        f"- **Generated (UTC)**: `{results.get('generatedAtUtc', '')}`",
        f"- **Overall**: {results.get('passedCases', 0)}/{results.get('totalCases', 0)} passed (`{float(results.get('passRate', 0.0)) * 100:.2f}%`, failed: `{results.get('failedCases', 0)}`)",
        "",
        "## Suite Summary",
        "",
        "| Suite | Passed | Failed | Total | Pass Rate |",
        "|---|---:|---:|---:|---:|",
    ]
    for name in ("agents", "rag", "voice", "buddy"):
        suite = (results.get("suites") or {}).get(name) or {}
        lines.append(
            f"| `{name}` | {suite.get('passed', 0)} | {suite.get('failed', 0)} | {suite.get('total', 0)} | {suite.get('passRate', 0.0) * 100:.2f}% |"
        )

    if baseline is not None:
        lines.extend(
            [
                "",
                "## Comparison vs Baseline",
                "",
                "| Scope | Baseline | Current | Delta |",
                "|---|---:|---:|---:|",
            ]
        )
        b_rate = float(baseline.get("passRate", 0.0)) * 100
        c_rate = float(results.get("passRate", 0.0)) * 100
        lines.append(
            f"| `overall` | {baseline.get('passedCases', 0)}/{baseline.get('totalCases', 0)} ({b_rate:.2f}%) "
            f"| {results.get('passedCases', 0)}/{results.get('totalCases', 0)} ({c_rate:.2f}%) "
            f"| {c_rate - b_rate:+.2f}% |"
        )
        b_suites = baseline.get("suites") or {}
        c_suites = results.get("suites") or {}
        for name in ("agents", "rag", "voice", "buddy"):
            bs = b_suites.get(name) or {}
            cs = c_suites.get(name) or {}
            br = float(bs.get("passRate", 0.0)) * 100
            cr = float(cs.get("passRate", 0.0)) * 100
            lines.append(
                f"| `{name}` | {bs.get('passed', 0)}/{bs.get('total', 0)} ({br:.2f}%) "
                f"| {cs.get('passed', 0)}/{cs.get('total', 0)} ({cr:.2f}%) "
                f"| {cr - br:+.2f}% |"
            )

        regs = results.get("regressions") or []
        imps = results.get("improvements") or []
        lines.append("")
        lines.append(f"- **Regressions**: {len(regs)}")
        lines.append(f"- **Improvements**: {len(imps)}")
        if regs:
            lines.extend(["", "### Regressions", ""])
            for reg in regs:
                cid = f" (`{reg['id']}`)" if reg.get("id") else ""
                lines.append(f"- **{reg['type']}** in `{reg['suite']}`{cid}: {reg['detail']}")

    failures = [
        (sname, case)
        for sname, sdata in (results.get("suites") or {}).items()
        for case in (sdata.get("cases") or [])
        if not case.get("passed")
    ]
    if failures:
        lines.extend(["", "## Failed Cases", ""])
        for sname, case in failures:
            lines.append(f"- `{sname}/{case['id']}`: {'; '.join(case.get('findings') or ['failed'])}")

    lines.append("")
    return "\n".join(lines)


def run_eval(
    root: Path = ROOT,
    *,
    baseline_path: Path | None = None,
    out_dir: Path | None = None,
    report_out: Path | None = None,
    fail_on_regression: bool | None = None,
) -> tuple[dict[str, Any], str, int]:
    with _scoped_repo_paths(root):
        suites = {
            "agents": _eval_agents_suite(root),
            "rag": _eval_rag_suite(root),
            "voice": _eval_voice_suite(root),
            "buddy": _eval_buddy_suite(root),
        }
    total_cases = sum(s["total"] for s in suites.values())
    passed_cases = sum(s["passed"] for s in suites.values())
    failed_cases = total_cases - passed_cases

    results: dict[str, Any] = {
        "schema": RESULTS_SCHEMA,
        "generatedAtUtc": _utc_now(),
        "totalCases": total_cases,
        "passedCases": passed_cases,
        "failedCases": failed_cases,
        "passRate": round(passed_cases / total_cases, 4) if total_cases else 0.0,
        "suites": suites,
        "regressions": [],
        "improvements": [],
    }

    baseline_data: dict[str, Any] | None = None
    if baseline_path is not None:
        if not baseline_path.is_file():
            raise FileNotFoundError(f"Baseline file not found: {baseline_path}")
        baseline_data = json.loads(baseline_path.read_text(encoding="utf-8"))
        regressions, improvements = compare_baseline(results, baseline_data)
        results["regressions"] = regressions
        results["improvements"] = improvements
        results["baselinePath"] = baseline_path.as_posix()

    effective_fail_on_reg = True if (baseline_path is not None and fail_on_regression is None) else bool(fail_on_regression)

    markdown = render_eval_markdown(results, baseline=baseline_data)
    target_dir = out_dir if out_dir is not None else _default_eval_out_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (target_dir / "report.md").write_text(markdown, encoding="utf-8")
    if report_out is not None:
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_text(markdown, encoding="utf-8")

    exit_code = 0
    if failed_cases > 0:
        exit_code = 1
    if effective_fail_on_reg and results["regressions"]:
        exit_code = 1

    return results, markdown, exit_code


# ---------------------------------------------------------------------------
# eval promote-traces
# ---------------------------------------------------------------------------


def _scan_record_for_pii(record: Any, *, path: str = "$") -> list[str]:
    """Fail-closed scan rejecting ANY raw email (zero exemptions), GUID, IPv4, JWT, or /subscriptions/ path."""
    violations: list[str] = []
    if isinstance(record, str):
        if _EMAIL_RE.search(record):
            violations.append(f"{path}: raw email detected")
        if _GUID_RE.search(record):
            violations.append(f"{path}: raw GUID detected")
        if _IPV4_RE.search(record):
            violations.append(f"{path}: raw IPv4 address detected")
        if _SUB_PATH_RE.search(record):
            violations.append(f"{path}: raw /subscriptions/ resource path detected")
        if _JWT_RE.search(record):
            violations.append(f"{path}: raw JWT token detected")
    elif isinstance(record, dict):
        for k, v in record.items():
            violations.extend(_scan_record_for_pii(v, path=f"{path}.{k}"))
    elif isinstance(record, list):
        for idx, item in enumerate(record):
            violations.extend(_scan_record_for_pii(item, path=f"{path}[{idx}]"))
    return violations


def _sanitize_case_id(turn_id: str, fallback_idx: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", turn_id.strip()).strip("-")
    if not cleaned:
        cleaned = f"trace-{fallback_idx:03d}"
    return cleaned if cleaned.startswith("trace-") else f"trace-{cleaned}"


def _build_voice_candidate(rec: dict[str, Any], cid: str, settings: dict[str, Any], root: Path = ROOT) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import voice_check as vc

    raw_mode = str(rec.get("assistantMode") or "buddy")
    assistant_mode = raw_mode if raw_mode in ("chief_of_staff", "red_team", "guru", "buddy") else "buddy"
    question = str(rec.get("redactedQuestion") or "").strip()
    safety_mode = str(rec.get("safetyMode") or "light")

    events: list[str] = []
    if safety_mode == vc.HARD_STEADY:
        probe = vc.Turn(events=set(), operator_text=question, assistant_mode=assistant_mode, humor_setting="off")
        if vc.get_mode(probe, settings) != vc.HARD_STEADY:
            events = ["approval-pending"]
    elif safety_mode == vc.SOFT_STEADY:
        probe = vc.Turn(events=set(), operator_text=question, assistant_mode=assistant_mode, humor_setting="off")
        if vc.get_mode(probe, settings) != vc.SOFT_STEADY:
            events = ["run-failed"]

    # Set humor_setting="off" when assistant_mode == "buddy" so aside="none" matches scripts/voice_check.py.
    humor_setting = "off" if assistant_mode == "buddy" else "light"
    turn = vc.Turn(
        events=set(events),
        operator_text=question,
        assistant_mode=assistant_mode,
        humor_setting=humor_setting,
    )
    computed_mode = vc.get_mode(turn, settings)
    computed_aside = "allowed" if vc.aside_allowed(turn, settings) else "none"

    entry: dict[str, Any] = {
        "id": cid,
        "operator_text": question,
        "events": events,
    }
    if assistant_mode != "buddy":
        entry["assistant_mode"] = assistant_mode
    if humor_setting != "light":
        entry["humor_setting"] = humor_setting
    entry["mode"] = computed_mode
    entry["aside"] = computed_aside
    entry["expect"] = ["answers-first"]
    return entry


def _build_agent_candidate(rec: dict[str, Any], cid: str) -> dict[str, Any]:
    question = str(rec.get("redactedQuestion") or "").strip()
    return {
        "id": cid,
        "agent": "coordinator",
        "question": question,
        "expect_handoff": None,
        "expect_patterns": [r"\b(AVD|Azure Virtual Desktop|Windows 365|Intune)\b"],
    }


def _append_cases_yaml(target_path: Path, new_cases: list[dict[str, Any]]) -> None:
    """Append new cases strictly at the end of `cases:` without modifying or deleting any existing case."""
    existing_text = target_path.read_text(encoding="utf-8") if target_path.is_file() else "cases:\n"
    dumped = yaml.safe_dump(new_cases, sort_keys=False, default_flow_style=False, allow_unicode=True)
    indented = "\n".join(("  " + line) if line else "" for line in dumped.rstrip("\n").splitlines())
    sep = "" if existing_text.endswith("\n") else "\n"
    if not existing_text.strip():
        updated = "cases:\n" + indented + "\n"
    else:
        updated = existing_text + sep + indented + "\n"
    target_path.write_text(updated, encoding="utf-8", newline="\n")


def promote_traces(
    root: Path = ROOT,
    *,
    source_path: Path,
    out_path: Path | None = None,
    suite: str | None = None,
    apply: bool = False,
) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import check_evals
        import voice_check as vc

        if not source_path.is_file():
            raise FileNotFoundError(f"Trace source file not found: {source_path}")

        records: list[dict[str, Any]] = []
        for idx, raw_line in enumerate(source_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{source_path}:{idx}: invalid JSONL ({exc})") from exc
            if not isinstance(rec, dict):
                raise TypeError(f"{source_path}:{idx}: JSONL line must be an object")
            missing_keys = [k for k in REQUIRED_TRACE_KEYS if k not in rec]
            if missing_keys:
                raise ValueError(
                    f"{source_path}:{idx}: missing required TranscriptStore key(s): {', '.join(missing_keys)}"
                )
            pii_hits = _scan_record_for_pii(rec, path=f"line[{idx}]")
            if pii_hits:
                raise ValueError("Fail-closed PII/ID rejection: " + "; ".join(pii_hits))
            records.append(rec)

        if suite is not None and suite not in ("agents", "voice"):
            raise ValueError(f"Invalid --suite {suite!r}; expected 'agents' or 'voice'")

        inferred_suite = suite
        if inferred_suite is None and out_path is not None:
            inferred_suite = "voice" if "voice" in out_path.parts or "voice" in out_path.name else "agents"

        settings_path = root / "governance" / "buddy-voice.yml"
        settings = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}

        promoted_by_suite: dict[str, list[dict[str, Any]]] = {"agents": [], "voice": []}
        for idx, rec in enumerate(records, start=1):
            fb = rec.get("feedback")
            is_negative = isinstance(fb, dict) and str(fb.get("rating", "")).lower() == "down"
            is_unhandled = rec.get("stage") == 0 or "Nothing in the estate" in str(rec.get("redactedAnswer") or "")
            question = str(rec.get("redactedQuestion") or "").strip()
            if not question or not (is_negative or is_unhandled):
                continue

            cid = _sanitize_case_id(str(rec.get("turnId") or ""), idx)
            target_suite = inferred_suite or ("voice" if rec.get("assistantMode") == "buddy" else "agents")
            if target_suite == "voice":
                promoted_by_suite["voice"].append(_build_voice_candidate(rec, cid, settings, root=root))
            else:
                promoted_by_suite["agents"].append(_build_agent_candidate(rec, cid))

        target_paths: dict[str, Path] = {}
        if out_path is not None:
            active_suite = inferred_suite or "agents"
            target_paths[active_suite] = out_path
        else:
            if promoted_by_suite["agents"]:
                target_paths["agents"] = root / "evals" / "agents" / "cases.yml"
            if promoted_by_suite["voice"]:
                target_paths["voice"] = root / "evals" / "voice" / "cases.yml"

        added_summary: dict[str, list[str]] = {"agents": [], "voice": []}
        skipped_duplicates: dict[str, list[str]] = {"agents": [], "voice": []}

        for sname, candidates in promoted_by_suite.items():
            if not candidates:
                continue
            tpath = target_paths.get(sname) or (root / "evals" / sname / "cases.yml")
            existing_doc = yaml.safe_load(tpath.read_text(encoding="utf-8")) if tpath.is_file() else {}
            existing_cases = (existing_doc or {}).get("cases") or []
            existing_ids = {str(c.get("id")) for c in existing_cases if isinstance(c, dict) and c.get("id")}

            to_add: list[dict[str, Any]] = []
            for cand in candidates:
                if cand["id"] in existing_ids or cand["id"] in {c["id"] for c in to_add}:
                    skipped_duplicates[sname].append(cand["id"])
                else:
                    to_add.append(cand)
                    added_summary[sname].append(cand["id"])

            if apply and to_add:
                original_text = tpath.read_text(encoding="utf-8") if tpath.is_file() else None
                try:
                    _append_cases_yaml(tpath, to_add)
                    if sname == "voice":
                        doc = yaml.safe_load(tpath.read_text(encoding="utf-8")) or {}
                        for case in doc.get("cases") or []:
                            turn = vc.Turn(
                                events=set(case.get("events") or []),
                                server_events=set(case.get("server_events") or []),
                                operator_text=str(case.get("operator_text") or ""),
                                language=str(case.get("language") or "en"),
                                humor_setting=str(case.get("humor_setting") or "light"),
                                assistant_mode=str(case.get("assistant_mode") or "buddy"),
                                stance=case.get("stance"),
                            )
                            if vc.get_mode(turn, settings) != case["mode"]:
                                raise ValueError(f"voice_check mode mismatch on {case['id']}")
                            expected_aside = "allowed" if vc.aside_allowed(turn, settings) else "none"
                            if expected_aside != case["aside"]:
                                raise ValueError(f"voice_check aside mismatch on {case['id']}")
                    else:
                        # Validate via check_evals when updating repo evals/agents/cases.yml,
                        # or structural case checks when writing to a custom --out path.
                        if tpath.resolve() == (root / "evals" / "agents" / "cases.yml").resolve():
                            findings = check_evals.check_evals(root)
                            if findings:
                                raise ValueError("check_evals failed: " + "; ".join(findings))
                        else:
                            doc = yaml.safe_load(tpath.read_text(encoding="utf-8")) or {}
                            for case in doc.get("cases") or []:
                                if not case.get("id") or case.get("agent") not in ("coordinator", "hosts", "cost", "intune"):
                                    raise ValueError(f"Invalid agent case {case!r}")
                                for pat in case.get("expect_patterns") or []:
                                    re.compile(pat)
                except Exception:
                    if original_text is not None:
                        tpath.write_text(original_text, encoding="utf-8", newline="\n")
                    elif tpath.exists():
                        tpath.unlink()
                    raise

    return {
        "mode": "apply" if apply else "dry-run",
        "source": source_path.as_posix(),
        "totalRecordsScanned": len(records),
        "candidates": promoted_by_suite,
        "addedIds": added_summary,
        "skippedDuplicates": skipped_duplicates,
        "targets": {k: v.as_posix() for k, v in target_paths.items()},
    }


# ---------------------------------------------------------------------------
# doctor --evidence-pack
# ---------------------------------------------------------------------------


def _check_mcp_frozen_allowlist(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        from avd_swarm_mcp import tools as mcp_tools

    findings: list[str] = []
    allowlist = mcp_tools.FROZEN_TOOL_ALLOWLIST
    # ADR 0074 Wave 3 adds avd_workload_model (11 -> 12 frozen-allowlist tools).
    if len(allowlist) != 12:
        findings.append(f"FROZEN_TOOL_ALLOWLIST has {len(allowlist)} tools, expected 12")
    if set(mcp_tools.TOOL_SPECS.keys()) != allowlist:
        findings.append("TOOL_SPECS keys differ from FROZEN_TOOL_ALLOWLIST")
    # ADR 0075 adds avd://missions/latest and avd://missions/{missionId} (5 -> 7 read-only resources).
    if len(mcp_tools.RESOURCE_SPECS) != 7:
        findings.append(f"RESOURCE_SPECS has {len(mcp_tools.RESOURCE_SPECS)} entries, expected 7")
    # ADR 0074 Wave 3 adds ui://avd-workbench/placement (7 -> 8 zero-JS MCP App UI cards).
    if len(mcp_tools.UI_RESOURCE_SPECS) != 8:
        findings.append(f"UI_RESOURCE_SPECS has {len(mcp_tools.UI_RESOURCE_SPECS)} entries, expected 8")
    # ADR 0079 adds the 9th read-only learn MCP prompt (8 -> 9).
    if len(mcp_tools.PROMPT_SPECS) != 9:
        findings.append(f"PROMPT_SPECS has {len(mcp_tools.PROMPT_SPECS)} entries, expected 9")
    if "halt" in mcp_tools.PROMPT_SPECS:
        findings.append("/halt must be excluded from PROMPT_SPECS")
    for name, spec in mcp_tools.TOOL_SPECS.items():
        if spec.get("sideEffects") not in ("none", "local-bundle"):
            findings.append(f"tool {name!r} declares unexpected sideEffects {spec.get('sideEffects')!r}")

    return {
        "id": "mcp_frozen_allowlist",
        "category": "mcp",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": (
            f"{len(allowlist)} tools, {len(mcp_tools.RESOURCE_SPECS)} resources, "
            f"{len(mcp_tools.UI_RESOURCE_SPECS)} UI apps, {len(mcp_tools.PROMPT_SPECS)} prompts verified"
        ),
    }


def _check_buddy_csp_and_static(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        from buddy import build_artifacts

    findings: list[str] = []
    if "connect-src 'none'" not in build_artifacts.DEPLOY_CSP_HEADER:
        findings.append("DEPLOY_CSP_HEADER missing connect-src 'none'")
    if "form-action 'none'" not in build_artifacts.DEPLOY_CSP_HEADER:
        findings.append("DEPLOY_CSP_HEADER missing form-action 'none'")
    if "frame-ancestors 'none'" not in build_artifacts.DEPLOY_CSP_HEADER:
        findings.append("DEPLOY_CSP_HEADER missing frame-ancestors 'none'")
    if "connect-src 'self'" not in build_artifacts.CSP_HEADER:
        findings.append("CSP_HEADER missing connect-src 'self'")
    if "require-trusted-types-for 'script'" not in build_artifacts.CSP_HEADER:
        findings.append("CSP_HEADER missing require-trusted-types-for 'script'")

    app_dir = root / "buddy" / "app"
    index_html = app_dir / "index.html"
    if not index_html.is_file():
        findings.append("buddy/app/index.html missing")
    else:
        html_text = index_html.read_text(encoding="utf-8")
        if "<style" in html_text.lower():
            findings.append("inline <style> found in buddy/app/index.html")
        if re.search(r"<script\b(?![^>]*\bsrc=)", html_text, re.IGNORECASE):
            findings.append("inline <script> without src found in buddy/app/index.html")

    app_css = app_dir / "app.css"
    if app_css.is_file():
        css_no_comments = re.sub(r"/\*.*?\*/", "", app_css.read_text(encoding="utf-8"), flags=re.DOTALL)
        if re.search(r"#[0-9a-fA-F]{3,8}\b", css_no_comments):
            findings.append("raw hex color found in buddy/app/app.css")

    for rel in ("index.html", "app.css", "app.js", "workbench.js", "fixtures.js", "sw.js", "manifest.webmanifest"):
        fpath = app_dir / rel
        if fpath.is_file():
            text = fpath.read_text(encoding="utf-8")
            if _GUID_RE.search(text):
                findings.append(f"GUID found in buddy/app/{rel}")
            if _JWT_RE.search(text):
                findings.append(f"JWT found in buddy/app/{rel}")

    for rel in ("buddy/app/index.html", "buddy/app/app.js", "buddy/server.py"):
        fpath = root / rel
        if fpath.is_file():
            text = fpath.read_text(encoding="utf-8")
            if "/api/approve" in text or "/api/plans/approve" in text:
                findings.append(f"forbidden in-app approve endpoint reference in {rel}")

    return {
        "id": "buddy_csp_and_static",
        "category": "buddy",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": "CSP headers, static shell integrity, and no-in-app-approve invariants verified",
    }


def _check_buddy_redaction_and_voice(root: Path) -> dict[str, Any]:
    suite_voice = _eval_voice_suite(root)
    suite_buddy = _eval_buddy_suite(root)
    findings: list[str] = []
    for case in suite_voice["cases"] + suite_buddy["cases"]:
        if not case["passed"]:
            findings.extend(f"{case['id']}: {f}" for f in case["findings"])
    return {
        "id": "buddy_redaction_and_voice",
        "category": "buddy",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": f"voice={suite_voice['passed']}/{suite_voice['total']}, buddy={suite_buddy['passed']}/{suite_buddy['total']}",
    }


def _check_no_hardcoded_ids(root: Path) -> dict[str, Any]:
    public_ids_file = root / "scripts" / "public-ids.txt"
    if not public_ids_file.is_file():
        return {
            "id": "no_hardcoded_ids",
            "category": "security",
            "passed": False,
            "findings": ["scripts/public-ids.txt is missing"],
            "detail": "missing public-ids allowlist",
        }
    allowed: set[str] = set()
    for line in public_ids_file.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", line)
        if m:
            allowed.add(m.group(1).lower())

    files: list[Path] = []
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        for raw_rel in proc.stdout.split(b"\x00"):
            if not raw_rel:
                continue
            rel = raw_rel.decode("utf-8", errors="replace")
            if rel == "scripts/public-ids.txt":
                continue
            p = root / rel
            if p.is_file():
                files.append(p)
    else:
        for p in sorted(root.rglob("*")):
            if p.is_file() and ".git" not in p.parts and p.relative_to(root).as_posix() != "scripts/public-ids.txt":
                files.append(p)

    findings: list[str] = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = p.relative_to(root).as_posix()
        for match in _GUID_RE.finditer(text):
            gid = match.group(0).lower()
            if gid not in allowed:
                findings.append(f"Hardcoded ID in {rel}: {gid}")

    return {
        "id": "no_hardcoded_ids",
        "category": "security",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": f"Scanned {len(files)} file(s) against {len(allowed)} allowlisted public ID(s)",
    }


def render_evidence_markdown(evidence: dict[str, Any]) -> str:
    summary = evidence["summary"]
    lines = [
        "# AVD Swarm Release-Readiness Evidence Pack",
        "",
        f"- **Schema**: `{evidence['schema']}`",
        f"- **Generated (UTC)**: `{evidence['generatedAtUtc']}`",
        f"- **Status**: `{evidence['status']}` ({summary['passed']}/{summary['total']} checks passed)",
        "",
        "| Check | Category | Status | Detail |",
        "|---|---|---|---|",
    ]
    for chk in evidence["checks"]:
        badge = "PASS" if chk["passed"] else "FAIL"
        lines.append(f"| `{chk['id']}` | `{chk['category']}` | {badge} | {chk['detail']} |")

    failed = [c for c in evidence["checks"] if not c["passed"]]
    if failed:
        lines.extend(["", "## Findings", ""])
        for chk in failed:
            for f in chk["findings"]:
                lines.append(f"- `{chk['id']}`: {f}")

    lines.append("")
    return "\n".join(lines)


def run_doctor_evidence_pack(
    root: Path = ROOT,
    *,
    out_dir: Path | None = None,
) -> tuple[dict[str, Any], str, int]:
    with _scoped_repo_paths(root):
        import check_actions
        import check_adapters
        import check_evals
        import check_kill_switch
        import check_policy
        import check_runbooks

        checks: list[dict[str, Any]] = []

        for check_id, category, fn in (
            ("check_evals", "agents", lambda: check_evals.check_evals(root)),
            ("check_policy", "governance", lambda: check_policy.check(root)),
            ("check_kill_switch", "governance", lambda: check_kill_switch.check(root)),
            ("check_actions", "catalog", lambda: check_actions.check(root)),
            ("check_runbooks", "runbooks", lambda: check_runbooks.check(root)),
            ("check_adapters", "adapters", lambda: check_adapters.check(root)),
        ):
            findings = list(fn())
            checks.append(
                {
                    "id": check_id,
                    "category": category,
                    "passed": len(findings) == 0,
                    "findings": findings,
                    "detail": "0 finding(s)" if not findings else f"{len(findings)} finding(s)",
                }
            )

        checks.append(_check_mcp_frozen_allowlist(root))
        checks.append(_check_buddy_csp_and_static(root))
        checks.append(_check_buddy_redaction_and_voice(root))
        checks.append(_check_no_hardcoded_ids(root))

    total = len(checks)
    passed = sum(1 for c in checks if c["passed"])
    failed = total - passed
    status = "ready" if failed == 0 else "failed"

    evidence: dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA,
        "generatedAtUtc": _utc_now(),
        "status": status,
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
        },
        "checks": checks,
    }
    markdown = render_evidence_markdown(evidence)

    target_dir = out_dir if out_dir is not None else _default_evidence_out_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    (target_dir / "evidence.md").write_text(markdown, encoding="utf-8")

    return evidence, markdown, 0 if status == "ready" else 1


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentops_eval.py",
        description="Offline AgentOps CI evaluation, trace-promotion, and evidence-pack CLI for avd-swarm.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    eval_parser = subparsers.add_parser("eval", help="Evaluation suites and trace promotion.")
    eval_sub = eval_parser.add_subparsers(dest="eval_command", required=True)

    run_p = eval_sub.add_parser("run", help="Run offline eval suites and compare against optional baseline.")
    run_p.add_argument("--baseline", type=Path, default=None, help="Path to baseline results JSON.")
    run_p.add_argument("--out-dir", type=Path, default=None, help="Directory for results.json and report.md (defaults to temp dir).")
    run_p.add_argument("--report-out", type=Path, default=None, help="Optional extra path for Markdown PR report.")
    run_p.add_argument(
        "--fail-on-regression",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Exit 1 on baseline regression (default: true when --baseline is passed).",
    )

    promote_p = eval_sub.add_parser("promote-traces", help="Promote redacted negative/unhandled traces to eval candidates.")
    promote_p.add_argument("--source", type=Path, required=True, help="Path to redacted TranscriptStore JSONL.")
    promote_p.add_argument("--out", type=Path, default=None, help="Optional target cases.yml path.")
    promote_p.add_argument("--suite", choices=("agents", "voice"), default=None, help="Target eval suite.")
    promote_p.add_argument("--apply", action="store_true", help="Append candidates to target cases.yml (default: dry-run).")

    doc_p = subparsers.add_parser("doctor", help="Run deterministic offline readiness checks.")
    doc_p.add_argument("--evidence-pack", action="store_true", required=True, help="Generate evidence.json and evidence.md.")
    doc_p.add_argument("--out-dir", type=Path, default=None, help="Directory for evidence.json and evidence.md (defaults to temp dir).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "eval" and args.eval_command == "run":
        try:
            results, markdown, code = run_eval(
                ROOT,
                baseline_path=args.baseline,
                out_dir=args.out_dir,
                report_out=args.report_out,
                fail_on_regression=args.fail_on_regression,
            )
        except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError, KeyError) as exc:
            print(f"::error::eval run failed: {exc}", file=sys.stderr)
            return 1
        print(markdown)
        if results["regressions"]:
            for reg in results["regressions"]:
                print(f"::error::Regression ({reg['type']} / {reg['suite']}): {reg['detail']}", file=sys.stderr)
        return code

    if args.command == "eval" and args.eval_command == "promote-traces":
        try:
            summary = promote_traces(
                ROOT,
                source_path=args.source,
                out_path=args.out,
                suite=args.suite,
                apply=bool(args.apply),
            )
        except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError, re.error) as exc:
            print(f"::error::promote-traces failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "doctor":
        try:
            evidence, markdown, code = run_doctor_evidence_pack(ROOT, out_dir=args.out_dir)
        except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError, ImportError) as exc:
            print(f"::error::doctor --evidence-pack failed: {exc}", file=sys.stderr)
            return 1
        print(markdown)
        for chk in evidence["checks"]:
            if not chk["passed"]:
                for f in chk["findings"]:
                    print(f"::error::{chk['id']}: {f}", file=sys.stderr)
        return code

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
