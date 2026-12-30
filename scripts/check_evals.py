# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline CI check for evals/README.md, spikes/s1a/evals/questions.json, evals/agents/cases.yml, and evals/monitoring/cases.yml."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPECIALIST_AGENTS = ("hosts", "cost", "intune", "readiness", "users")
ALLOWED_AGENTS = ("coordinator", *SPECIALIST_AGENTS)
REQUIRED_AGENTS = ("coordinator", *SPECIALIST_AGENTS)
MIN_CASES_PER_AGENT = 5
MIN_SPIKE_EVAL_QUESTIONS = 10
REQUIRED_MONITORING_IDS = tuple(f"E{i:02d}" for i in range(1, 11)) + tuple(f"N{i:02d}" for i in range(1, 5))
ALLOWED_MONITORING_CATEGORIES = frozenset({"failure", "negative-control"})
ALLOWED_MONITORING_OUTCOMES = frozenset({"fail", "degraded", "unknown", "clear", "could-not-run"})


def _load_allowlists(root: Path) -> dict[str, dict]:
    allowlists: dict[str, dict] = {}
    for agent in SPECIALIST_AGENTS:
        path = root / "governance" / "allowlists" / f"{agent}.yml"
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        allowlists[agent] = data
    return allowlists


def _check_monitoring_evals(root: Path) -> list[str]:
    findings: list[str] = []
    mon_path = root / "evals" / "monitoring" / "cases.yml"
    if not mon_path.is_file():
        return ["evals/monitoring/cases.yml is missing"]

    try:
        doc = yaml.safe_load(mon_path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return [f"evals/monitoring/cases.yml: invalid YAML ({exc})"]

    if not isinstance(doc, dict):
        return ["evals/monitoring/cases.yml must be a mapping"]

    if doc.get("schema") != "avd-swarm-monitoring-eval-cases/v1":
        findings.append(
            f"evals/monitoring/cases.yml: unexpected schema {doc.get('schema')!r}"
        )

    thresholds = doc.get("thresholds")
    if not isinstance(thresholds, dict):
        findings.append("evals/monitoring/cases.yml: missing 'thresholds' mapping")
    else:
        if float(thresholds.get("minPrecision", 0.0)) < 0.90:
            findings.append("evals/monitoring/cases.yml: thresholds.minPrecision must be >= 0.90")
        if float(thresholds.get("minRecall", 0.0)) < 0.90:
            findings.append("evals/monitoring/cases.yml: thresholds.minRecall must be >= 0.90")
        if float(thresholds.get("maxFalsePositiveRate", 1.0)) > 0.05:
            findings.append("evals/monitoring/cases.yml: thresholds.maxFalsePositiveRate must be <= 0.05")
        if float(thresholds.get("maxUnsupportedClaimRate", 1.0)) != 0.0:
            findings.append("evals/monitoring/cases.yml: thresholds.maxUnsupportedClaimRate must be 0.0")
        if int(thresholds.get("maxPiiOrSecretLeaks", 1)) != 0:
            findings.append("evals/monitoring/cases.yml: thresholds.maxPiiOrSecretLeaks must be 0")
        if int(thresholds.get("maxXssCspViolations", 1)) != 0:
            findings.append("evals/monitoring/cases.yml: thresholds.maxXssCspViolations must be 0")

    catalog_path = root / "catalog" / "kql" / "catalog.yml"
    catalog_ids: set[str] = set()
    if catalog_path.is_file():
        cat_doc = yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or {}
        catalog_ids = {
            str(q.get("id"))
            for q in (cat_doc.get("queries") or [])
            if isinstance(q, dict) and q.get("id")
        }

    fixtures_dir = root / "evals" / "fixtures" / "monitoring"
    if not fixtures_dir.is_dir():
        findings.append("evals/fixtures/monitoring directory is missing")
    else:
        fixture_files = sorted(fixtures_dir.glob("*.json"))
        if len(fixture_files) < len(REQUIRED_MONITORING_IDS):
            findings.append(
                f"evals/fixtures/monitoring has {len(fixture_files)} fixture(s), expected >= {len(REQUIRED_MONITORING_IDS)}"
            )
        for fpath in fixture_files:
            try:
                parsed = json.loads(fpath.read_text(encoding="utf-8"))
                if not isinstance(parsed, dict):
                    findings.append(f"{fpath.relative_to(root).as_posix()}: fixture JSON must be an object")
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                findings.append(f"{fpath.relative_to(root).as_posix()}: invalid JSON ({exc})")

    cases = doc.get("cases")
    if not isinstance(cases, list) or not cases:
        findings.append("evals/monitoring/cases.yml must contain a non-empty 'cases' list")
        return findings

    seen_ids: set[str] = set()
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            findings.append(f"evals/monitoring/cases.yml case #{idx} must be a mapping")
            continue
        cid = str(case.get("id") or "")
        if not cid or cid in seen_ids:
            findings.append(f"evals/monitoring/cases.yml has duplicate or empty id: {cid!r}")
        seen_ids.add(cid)

        cat = case.get("category")
        if cat not in ALLOWED_MONITORING_CATEGORIES:
            findings.append(f"monitoring case {cid}: invalid category {cat!r}")
        if not str(case.get("scenario") or "").strip():
            findings.append(f"monitoring case {cid}: scenario must be non-empty")

        expected_out = case.get("expectedOutcome")
        if expected_out not in ALLOWED_MONITORING_OUTCOMES:
            findings.append(f"monitoring case {cid}: invalid expectedOutcome {expected_out!r}")

        max_tok = case.get("maxLlmTokens")
        if isinstance(max_tok, bool) or not isinstance(max_tok, int) or max_tok < 0:
            findings.append(f"monitoring case {cid}: maxLlmTokens must be a non-negative integer")

        rel_fixture = str(case.get("fixture") or "")
        fixture_path = (root / rel_fixture).resolve()
        try:
            fixture_path.relative_to(fixtures_dir.resolve())
        except ValueError:
            findings.append(f"monitoring case {cid}: fixture {rel_fixture!r} must reside under evals/fixtures/monitoring/")
        if not fixture_path.is_file():
            findings.append(f"monitoring case {cid}: missing fixture {rel_fixture!r}")

        kql_ids = case.get("kqlIds")
        if not isinstance(kql_ids, list) or not kql_ids:
            findings.append(f"monitoring case {cid}: kqlIds must be a non-empty list")
        elif catalog_ids:
            for qid in kql_ids:
                if qid not in catalog_ids:
                    findings.append(f"monitoring case {cid}: kqlId {qid!r} not in catalog/kql/catalog.yml")

    missing_ids = [cid for cid in REQUIRED_MONITORING_IDS if cid not in seen_ids]
    if missing_ids:
        findings.append(f"evals/monitoring/cases.yml missing required ADR 0082 case IDs: {', '.join(missing_ids)}")

    return findings


def check_evals(root: Path = ROOT) -> list[str]:
    findings: list[str] = []

    readme = root / "evals" / "README.md"
    if not readme.is_file():
        findings.append("evals/README.md is missing (required by docs/spec.md §9a)")
    else:
        text = readme.read_text(encoding="utf-8")
        for ref in (
            "spikes/s1a/evals/questions.json",
            "evals/agents/cases.yml",
            "evals/rag/cases.yml",
            "evals/voice/cases.yml",
            "evals/monitoring/cases.yml",
        ):
            if ref not in text:
                findings.append(f"evals/README.md does not reference {ref}")

    spike_path = root / "spikes" / "s1a" / "evals" / "questions.json"
    if not spike_path.is_file():
        findings.append("spikes/s1a/evals/questions.json is missing")
    else:
        spike_items = json.loads(spike_path.read_text(encoding="utf-8"))
        seen_spike: set[str] = set()
        eval_count = 0
        for item in spike_items:
            qid = item.get("id", "")
            if not qid or qid in seen_spike:
                findings.append(f"spikes/s1a/evals/questions.json has duplicate or empty id: {qid!r}")
            seen_spike.add(qid)
            if item.get("kind") == "eval":
                eval_count += 1
                if not item.get("expect"):
                    findings.append(f"spike question {qid} is missing expect patterns")
        if eval_count < MIN_SPIKE_EVAL_QUESTIONS:
            findings.append(
                f"spikes/s1a/evals/questions.json has {eval_count} eval questions, expected >= {MIN_SPIKE_EVAL_QUESTIONS}"
            )

    cases_path = root / "evals" / "agents" / "cases.yml"
    if not cases_path.is_file():
        findings.append("evals/agents/cases.yml is missing")
        return findings

    doc = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    cases = doc.get("cases")
    if not isinstance(cases, list) or not cases:
        findings.append("evals/agents/cases.yml must contain a non-empty 'cases' list")
        return findings

    allowlists = _load_allowlists(root)
    counts: dict[str, int] = {a: 0 for a in REQUIRED_AGENTS}
    seen_ids: set[str] = set()

    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            findings.append(f"evals/agents/cases.yml case #{idx} must be a mapping")
            continue
        cid = case.get("id", "")
        if not cid or cid in seen_ids:
            findings.append(f"evals/agents/cases.yml has duplicate or empty id: {cid!r}")
        seen_ids.add(cid)

        agent = case.get("agent", "")
        if agent not in ALLOWED_AGENTS:
            findings.append(f"case {cid}: unknown agent {agent!r}")
            continue
        if agent in counts:
            counts[agent] += 1

        if not str(case.get("question", "")).strip():
            findings.append(f"case {cid}: question must be non-empty")

        for pattern in case.get("expect_patterns") or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                findings.append(f"case {cid}: invalid regex {pattern!r}: {exc}")

        if agent == "coordinator":
            handoff = case.get("expect_handoff")
            if handoff is not None and handoff not in allowlists:
                findings.append(f"case {cid}: expect_handoff {handoff!r} is not a valid specialist")
        else:
            allowed_tools = set(allowlists[agent].get("tools") or [])
            allowed_kql = set(allowlists[agent].get("kql") or [])
            for tool in case.get("expected_tools") or []:
                if tool not in allowed_tools:
                    findings.append(f"case {cid}: expected_tools {tool!r} not in {agent} allowlist")
            for tool in case.get("forbidden_tools") or []:
                if tool in allowed_tools:
                    findings.append(f"case {cid}: forbidden_tools {tool!r} is in {agent} allowlist")
            for kql in case.get("expected_kql") or []:
                if kql not in allowed_kql:
                    findings.append(f"case {cid}: expected_kql {kql!r} not in {agent} allowlist")

    for agent, count in counts.items():
        if count < MIN_CASES_PER_AGENT:
            findings.append(f"agent {agent!r} has {count} eval cases, expected >= {MIN_CASES_PER_AGENT}")

    findings.extend(_check_monitoring_evals(root))

    return findings


def main(argv: Iterable[str] | None = None) -> int:
    _ = list(argv or sys.argv[1:])
    findings = check_evals(ROOT)
    for finding in findings:
        print(f"::error::{finding}")
    if findings:
        return 1
    doc = yaml.safe_load((ROOT / "evals" / "agents" / "cases.yml").read_text(encoding="utf-8"))
    mon_doc = yaml.safe_load((ROOT / "evals" / "monitoring" / "cases.yml").read_text(encoding="utf-8"))
    print(
        f"Evals checked ({len(doc['cases'])} agent cases, {len(mon_doc['cases'])} monitoring cases, "
        "spike questions, README): 0 finding(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
