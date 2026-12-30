# avd-swarm runner: run one runbook. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Runs a runbook's fixed reads, checks its facts in code, and asks its agent only about what failed
(core-and-adapters.md section 3.3; spec section 3c).

This is what the agent API's runbook endpoint does. The reads go through the tool layer's allowlisted
functions (a tool by name, or a KQL catalog query by ID), never through a model. Only facts with
`onFail: investigate` that fail reach the agent, through the gateway with the runbook's own budget; a
refusal there (the kill switch, a cap) leaves the finding standing with the investigation marked refused.
The check runner never calls this with a model of its own: it asks the agent API, which holds the gateway.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "gateway", ROOT / "gate", ROOT / "mcp_server", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_gate.evidence import UNATTENDED  # noqa: E402
from avd_gateway.prices import SpendRefused  # noqa: E402
from avd_swarm_mcp.egress import scrub_telemetry_text  # noqa: E402
from avd_swarm_mcp.kql_validator import is_monitoring_triage_enabled  # noqa: E402
from scan_issue_leaks import scan_sink_text  # noqa: E402

from .readiness import STICKY_PROVENANCE_SOURCES, evaluate_readiness, stamp_sticky_provenance  # noqa: E402
from .runbook import MONITORING_ONLY_KEYS, Runbook, evaluate, resolve_args  # noqa: E402

# Who started a run: a schedule, a workflow dispatch or an alert (the alert job, WP6). None is an operator in
# avd-buddy, so the gate refuses a plan whose only evidence is such a run (gate/avd_gate/evidence.py, V1-4).
STARTED_BY = UNATTENDED
MONITORING_RUNBOOK_IDS = frozenset({"hosts.connection-quality-baseline", "hosts.fslogix-logon-triage"})
READ_ONLY_ALLOWED_SWITCH_POSITIONS = frozenset({"run", "halt-actions"})


class Reads(Protocol):
    scope: dict  # the deployment's values for ${placeholders} in a tool read's args (runbook.SCOPE_KEYS)

    def tool(self, name: str, args: dict) -> list[dict]:
        """Calls one allowlisted read tool with the runbook's resolved args; raises on any failure."""

    def kql(self, query_id: str) -> list[dict]:
        """Runs one KQL catalog query by ID; raises on any failure."""


# investigate(runbook, evaluation, results, budget_usd) -> {"claims": [...], "unanswered": [...], "shield": ""}
# (shield: '', 'flagged' or 'unscanned', the gateway shield's mark on the conversation)
Investigate = Callable[[Runbook, dict, dict, float], dict]

# brain_lookup(query) -> list of matching KB/known-error dicts (e.g. BrainIndex.search)
BrainLookup = Callable[[str], list[dict]]


# The gateway refuses with SpendRefused (the kill switch, a cap, an unpriced model, an unknown caller).
Refused = SpendRefused


@dataclass
class ReadFailure:
    read: str
    error: str  # the exception's type only: a message can carry a host or resource name


def run_reads(rb: Runbook, reads: Reads) -> tuple[dict, list[ReadFailure]]:
    results, failures = {}, []
    for read in rb.meta["reads"]:
        try:
            if "tool" in read:
                rows = reads.tool(read["tool"], resolve_args(read, getattr(reads, "scope", {}) or {}))
            else:
                rows = reads.kql(read["kql"])
            if not isinstance(rows, list):
                raise TypeError("a read returns a list of rows")
            results[read["id"]] = rows
        except Exception as error:  # a failed read is could-not-run, never clear
            results[read["id"]] = None
            failures.append(ReadFailure(read["id"], type(error).__name__))
    return results, failures


def _brain_query(rb: Runbook, evaluation: dict) -> str:
    """Privacy-safe search query from runbook metadata and failed fact names (never row data)."""
    parts = [rb.id.replace(".", " "), str(rb.meta.get("title", ""))]
    for item in evaluation.get("investigate", []):
        parts.append(item.get("fact", "") if isinstance(item, dict) else str(item))
    return " ".join(p for p in parts if p).strip()


def _brain_claims(hits: list[dict]) -> list[dict]:
    """Maps second-brain hits into finding claims with source citations."""
    claims = []
    for hit in hits:
        claim = {
            "claim": hit.get("summary") or hit.get("title", ""),
            "source": hit.get("source", "avd-second-brain"),
            "docId": hit.get("docId", ""),
            "title": hit.get("title", ""),
        }
        if hit.get("learnUrl"):
            claim["learnUrl"] = hit["learnUrl"]
        claims.append(claim)
    return claims


def is_monitoring_runbook(rb: Runbook) -> bool:
    return rb.id in MONITORING_RUNBOOK_IDS or any(k in rb.meta for k in MONITORING_ONLY_KEYS)


def check_kill_switch_position(position: str | None) -> tuple[bool, str]:
    """4-position fail-closed kill switch parity: read-only triage allowed on run / halt-actions only."""
    pos = str(position or "").strip().lower()
    if pos in READ_ONLY_ALLOWED_SWITCH_POSITIONS:
        return True, pos
    if pos in ("halt-agents", "halt-all"):
        return False, f"kill switch at {pos}: monitoring triage refused"
    return False, f"kill switch unreadable or invalid ({position!r}): fail-closed halt"


def _scrub_claim_dict(claim: Any) -> Any:
    if not isinstance(claim, dict):
        return claim
    out = dict(claim)
    if isinstance(out.get("claim"), str) and scan_sink_text(out["claim"]):
        out["claim"] = scrub_telemetry_text(out["claim"])
    return out


def _apply_provenance(payload: dict[str, Any], started_by: str) -> dict[str, Any]:
    if started_by in STICKY_PROVENANCE_SOURCES:
        return stamp_sticky_provenance(payload, started_by)
    out = dict(payload)
    out["runMode"] = "read-only"
    out["threadStartedBy"] = started_by
    out["provenance"] = started_by
    out["findingOnly"] = True
    return out


def _infer_monitoring_metadata(
    rb: Runbook,
    reads: Reads,
    results: dict[str, list[dict] | None],
    metadata: dict | None,
) -> dict | None:
    if not is_monitoring_runbook(rb):
        return metadata
    eff_meta = dict(metadata) if isinstance(metadata, dict) else {}
    if "readinessTier" in eff_meta:
        return eff_meta
    if isinstance(eff_meta.get("readiness"), dict) and "tier" in eff_meta["readiness"]:
        eff_meta["readinessTier"] = eff_meta["readiness"]["tier"]
        return eff_meta

    explicit_avail = getattr(reads, "table_availability", None)
    table_plans = getattr(reads, "table_plans", None)
    if table_plans is None and isinstance(eff_meta.get("tablePlans"), dict):
        table_plans = eff_meta.get("tablePlans")
    if isinstance(explicit_avail, dict):
        avail = dict(explicit_avail)
    else:
        wvd_keys = [k for k in ("transport", "rtt", "baseline28d", "phases", "errors") if k in results]
        wvd_ok = bool(wvd_keys) and all(results[k] is not None for k in wvd_keys)
        ama_rows = results.get("ama")
        ama_ok = True
        if "ama" in results:
            if not isinstance(ama_rows, list) or len(ama_rows) == 0:
                ama_ok = False
            else:
                for row in ama_rows:
                    if isinstance(row, dict) and (
                        row.get("SilentAma") is True
                        or (isinstance(row.get("SilentHosts"), (int, float)) and not isinstance(row.get("SilentHosts"), bool) and row["SilentHosts"] > 0)
                        or str(row.get("AmaStatus") or "").strip().lower() == "silentama"
                    ):
                        ama_ok = False
        perf_keys = [k for k in ("inputdelay", "perf", "hostperf") if k in results]
        perf_ok = ama_ok and all(isinstance(results[k], list) and len(results[k]) > 0 for k in perf_keys)
        event_ok = ama_ok and ("fslogixevents" not in results or results["fslogixevents"] is not None)
        avail = {
            "WVDConnections": wvd_ok,
            "WVDCheckpoints": wvd_ok,
            "WVDErrors": wvd_ok,
            "Perf": perf_ok,
            "Event": event_ok,
        }
    rd = evaluate_readiness(avail, table_plans=table_plans)
    eff_meta["readinessTier"] = rd["tier"]
    eff_meta["readiness"] = rd
    return eff_meta


def run(rb: Runbook, reads: Reads, investigate: Investigate | None, started_by: str,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        brain_lookup: BrainLookup | None = None,
        *,
        metadata: dict | None = None,
        switch_position: str | None = None) -> dict:
    """One run of one runbook. The finding carries facts and counts, never the rows the reads returned."""
    if started_by not in STARTED_BY:
        raise ValueError(f"started_by must be one of {STARTED_BY}")
    started = now()
    if is_monitoring_runbook(rb) and not is_monitoring_triage_enabled():
        payload = {
            "runbook": rb.id,
            "version": rb.meta["version"],
            "outcome": "could-not-run",
            "triageOutcome": "could-not-run",
            "status": "monitoring-triage-disabled",
            "reason": "monitoring-triage-disabled",
            "readinessTier": "unavailable",
            "baselineStatus": "not-applicable",
            "c25Status": "not-applicable",
            "truncated": False,
            "fullRcaBlocked": True,
            "investigateRequested": False,
            "llmTokensUsed": 0,
            "facts": [],
            "failedReads": [],
            "readErrors": {},
            "investigation": {"status": "not-needed", "reason": "monitoring-triage-disabled"},
            "startedAt": started.isoformat(),
            "finishedAt": now().isoformat(),
        }
        return _apply_provenance(payload, started_by)

    effective_pos = switch_position if switch_position is not None else os.environ.get("AVD_KILL_SWITCH_POSITION")
    if effective_pos is not None:
        allowed, sw_reason = check_kill_switch_position(effective_pos)
        if not allowed:
            payload = {
                "runbook": rb.id,
                "version": rb.meta["version"],
                "outcome": "could-not-run",
                "triageOutcome": "could-not-run",
                "status": "kill-switch-refused",
                "reason": sw_reason,
                "readinessTier": "unavailable",
                "baselineStatus": "not-applicable",
                "c25Status": "not-applicable",
                "truncated": False,
                "fullRcaBlocked": True,
                "investigateRequested": False,
                "llmTokensUsed": 0,
                "facts": [],
                "failedReads": [],
                "readErrors": {},
                "investigation": {"status": "refused", "reason": sw_reason[:200]},
                "startedAt": started.isoformat(),
                "finishedAt": now().isoformat(),
            }
            return _apply_provenance(payload, started_by)

    results, failures = run_reads(rb, reads)
    eff_metadata = _infer_monitoring_metadata(rb, reads, results, metadata)
    evaluation = evaluate(rb, results, metadata=eff_metadata)
    investigation: dict[str, Any] = {"status": "not-needed"}
    llm_tokens_used = 0
    if evaluation["investigate"] and not evaluation.get("fullRcaBlocked"):
        brain_hits: list[dict] = []
        if brain_lookup is not None:
            try:
                brain_hits = brain_lookup(_brain_query(rb, evaluation)) or []
            except Exception:
                brain_hits = []
        if brain_hits:
            investigation = {"status": "answered-by-brain", "claims": _brain_claims(brain_hits), "unanswered": []}
        elif investigate is None:
            investigation = {"status": "not-available"}
        else:
            try:
                answer = investigate(rb, evaluation, results, float(rb.meta["budget"]["tokensUsd"]))
                raw_claims = answer.get("claims", [])
                clean_claims = [_scrub_claim_dict(c) for c in raw_claims] if isinstance(raw_claims, list) else []
                investigation = {"status": "answered", "claims": clean_claims,
                                 "unanswered": answer.get("unanswered", [])}
                raw_tokens = answer.get("llmTokensUsed", 0)
                if isinstance(raw_tokens, int) and not isinstance(raw_tokens, bool) and raw_tokens > 0:
                    llm_tokens_used = raw_tokens
                if answer.get("shield"):  # flagged or unscanned: a plan citing this needs the observer (security-tooling.md)
                    investigation["shield"] = answer["shield"]
            except Refused as refused:
                investigation = {"status": "refused", "reason": scrub_telemetry_text(str(refused))[:200]}
            except Exception as error:
                investigation = {"status": "failed", "error": type(error).__name__}
    payload = {
        "runbook": evaluation["runbook"],
        "version": evaluation["version"],
        "outcome": evaluation["outcome"],
        "triageOutcome": evaluation["triageOutcome"],
        "readinessTier": evaluation["readinessTier"],
        "baselineStatus": evaluation["baselineStatus"],
        "c25Status": evaluation["c25Status"],
        "truncated": evaluation["truncated"],
        "fullRcaBlocked": evaluation["fullRcaBlocked"],
        "investigateRequested": evaluation["investigateRequested"],
        "llmTokensUsed": llm_tokens_used,
        "facts": evaluation["facts"],
        "failedReads": [f.read for f in failures],
        "readErrors": {f.read: f.error for f in failures},
        "investigation": investigation,
        # Provenance (spec section 3a, V1-4): the gate refuses a plan whose only evidence is a run like this.
        "startedAt": started.isoformat(),
        "finishedAt": now().isoformat(),
    }
    return _apply_provenance(payload, started_by)
