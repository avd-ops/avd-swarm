# avd-swarm runner: what a run reports and where. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Issue on change, a summary with no estate data, and the counts for the brain (core-and-adapters.md section 3.3).

A standing problem makes one issue, not one a day: the runner opens an issue when a runbook stops being
clear, comments when the outcome changes while it is open, and closes it when the runbook is clear again.
An issue whose runbook was removed or renamed would never be run clear, so the runner closes it too.
Job summaries and issues carry the runbook ID, the outcome and fact values only: never a host, user or
resource name, even in the private repo (R17). The finding itself, with the agent's claims, goes to the
plan store and avd-buddy behind the operator's sign-in.
"""

from __future__ import annotations

import inspect
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "scripts", ROOT / "mcp_server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp.egress import scrub_telemetry_text  # noqa: E402
from scan_issue_leaks import RE_HTML_COMMENT, RE_STORAGE_ACCT_KV, scan_sink_text  # noqa: E402

OUTCOMES = ("clear", "finding", "could-not-run")
_RUNBOOK_ID_RE = re.compile(r"^[a-z][a-z0-9]*\.[a-z0-9][a-z0-9-]*$")
_HAS_PRESERVE_NEWLINES = "preserve_newlines" in inspect.signature(scrub_telemetry_text).parameters


def issue_action(open_issue_outcome: str | None, outcome: str) -> str:
    """open, comment, close or none. open_issue_outcome is the outcome recorded on the runbook's open issue, or None
    when there is no open issue. An open issue whose outcome can't be read (an edited body) passes "unknown": it is
    still an issue, so it is commented on or closed, never duplicated."""
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}")
    if open_issue_outcome is None:
        return "none" if outcome == "clear" else "open"
    if outcome == "clear":
        return "close"
    return "none" if outcome == open_issue_outcome else "comment"


def issue_title(runbook: str) -> str:
    return f"Runbook {runbook} is not clear"


TITLE = re.compile(r"Runbook (\S+) is not clear")


def orphan_issues(issues: list[dict], runbooks: set[str]) -> list[int]:
    """Open runbook issues (number, title) whose runbook isn't in this repo any more. Only titles the runner
    writes count: an issue a person opened under the label, with another title, is left alone."""
    orphans = []
    for issue in issues:
        match = TITLE.fullmatch(str(issue.get("title", "")))
        if match and match.group(1) not in runbooks:
            orphans.append(int(issue["number"]))
    return sorted(orphans)


def _scrub_sink_multiline(text: str) -> str:
    if _HAS_PRESERVE_NEWLINES:
        cleaned = scrub_telemetry_text(text, preserve_newlines=True)
    else:
        cleaned = "\n".join(scrub_telemetry_text(line) for line in text.split("\n"))
    cleaned = RE_HTML_COMMENT.sub("", cleaned)
    cleaned = RE_STORAGE_ACCT_KV.sub("<redacted-storage-account>", cleaned)
    return cleaned


def _safe_sink_field(value: object) -> str:
    text = str("" if value is None else value)
    if not text:
        return ""
    if scan_sink_text(text):
        return _scrub_sink_multiline(text)
    return text


def summary(finding: dict) -> str:
    """Markdown for the job summary and the issue: ID, outcome, each fact's value. Nothing from the rows."""
    raw_rb = str(finding["runbook"])
    runbook_id = raw_rb if _RUNBOOK_ID_RE.fullmatch(raw_rb) else _safe_sink_field(raw_rb)
    started_by = _safe_sink_field(finding["threadStartedBy"])
    outcome = _safe_sink_field(finding["outcome"])
    lines = [
        f"**{runbook_id}** v{finding['version']}: `{outcome}` (started by {started_by})",
        "",
        "| Fact | Value | Expected | Status |",
        "|---|---|---|---|",
    ]
    if any(k in finding for k in ("triageOutcome", "readinessTier", "baselineStatus", "c25Status", "truncated")):
        triage_out = _safe_sink_field(finding.get("triageOutcome", finding["outcome"]))
        readiness_tier = _safe_sink_field(finding.get("readinessTier", "full"))
        baseline_st = _safe_sink_field(finding.get("baselineStatus", "not-applicable"))
        c25_st = _safe_sink_field(finding.get("c25Status", "not-applicable"))
        truncated_flag = bool(finding.get("truncated", False))
        lines.insert(
            1,
            f"Triage: `{triage_out}` | Readiness: `{readiness_tier}` | "
            f"Baseline: `{baseline_st}` | C25: `{c25_st}` | Truncated: `{truncated_flag}`",
        )
    for fact in finding["facts"]:
        fact_name = _safe_sink_field(fact["fact"])
        value = _safe_sink_field(fact.get("value", ""))
        op = _safe_sink_field(fact["op"])
        expected = _safe_sink_field(fact["expected"])
        f_status = _safe_sink_field(fact["status"])
        lines.append(f"| {fact_name} | {value} | {op} {expected} | {f_status} |")
    if finding.get("failedReads"):
        read_errors = finding.get("readErrors") or {}
        lines += ["", "Reads that failed: " + ", ".join(
            f"{_safe_sink_field(r)} ({_safe_sink_field(read_errors.get(r, 'error'))})" for r in finding["failedReads"]
        )]
    investigation = finding.get("investigation") or {}
    status = _safe_sink_field(investigation.get("status", "not-needed"))
    if status == "answered":
        claims = investigation.get("claims") or []
        lines += ["", f"The agent answered with {len(claims)} claims; read them in avd-buddy."]
    elif status == "answered-by-brain":
        claims = investigation.get("claims") or []
        lines += ["", f"The second brain answered with {len(claims)} matches; read them in avd-buddy."]
    elif status != "not-needed":
        reason = investigation.get("reason") or finding.get("reason")
        if reason:
            lines += ["", f"Investigation: {status} ({_safe_sink_field(reason)})."]
        else:
            lines += ["", f"Investigation: {status}."]
    elif finding.get("status") == "monitoring-triage-disabled":
        lines += ["", "Status: monitoring-triage-disabled."]
    rendered = "\n".join(lines)
    check_text = rendered.replace(runbook_id, "runbook-id") if _RUNBOOK_ID_RE.fullmatch(raw_rb) else rendered
    if scan_sink_text(check_text):
        rendered = _scrub_sink_multiline(check_text).replace("runbook-id", runbook_id)
    return rendered


def checks_block(findings: list[dict]) -> dict:
    """Counts per runbook and outcome for the brain (proposed C8 `checks` block): no names, no free text."""
    counts = Counter((f["runbook"], f["outcome"]) for f in findings)
    started = Counter(f["threadStartedBy"] for f in findings)
    runbooks = sorted({r for r, _ in counts})
    return {"runs": len(findings), "startedBy": dict(sorted(started.items())),
            "runbooks": [{"id": r, **{o: counts.get((r, o), 0) for o in OUTCOMES}} for r in runbooks]}
