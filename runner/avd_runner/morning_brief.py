# avd-swarm runner: quota-bounded scheduled morning brief (ADR 0082 Phase 2).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Builds and validates `avd-morning-brief/v1` payloads from scheduled runbook findings.

Invariants (SPEC.md §3.4):
- Sticky `schedule` provenance (`runMode: "read-only"`, `findingOnly: True`, `sticky: True`); blocks
  laundering from `avd-buddy`, `user`, `manual`, or `alert`.
- Enforces `AVD_MONITORING_TRIAGE` kill flag and 4-position kill switch (`run` / `halt-actions` only).
- Enforces daily brief quota (`maxDailyBriefs`) and token budget bounds (`maxBriefTokensUsd`).
- R17-scrubs all runbook summaries and verifies strict external-sink cleanliness (`scan_sink_text`).
- Emits read-only `followUpCatalogQueries` strictly from allowlisted analytics non-singleUser KQL catalog IDs.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "mcp_server", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import contracts, mcp_apps  # noqa: E402
from avd_swarm_mcp.kql_validator import is_monitoring_triage_enabled  # noqa: E402
from scan_issue_leaks import scan_sink_text  # noqa: E402

from . import alert, report  # noqa: E402
from .execute import check_kill_switch_position  # noqa: E402
from .readiness import StickyProvenanceError, stamp_sticky_provenance  # noqa: E402

SCHEMA_VERSION = "avd-morning-brief/v1"
DEFAULT_MAX_DAILY_BRIEFS = 1
MAX_DAILY_BRIEFS_HARD_CAP = 10
DEFAULT_MAX_BRIEF_TOKENS_USD = 0.50
MAX_BRIEF_TOKENS_USD_HARD_CAP = 5.00
BRIEF_OUTCOMES: tuple[str, ...] = ("clear", "degraded", "finding", "could-not-run")
_DATE_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_UNSET = object()


class BriefQuotaStore(Protocol):
    def get_count(self, date_utc: str) -> int: ...

    def try_consume(self, date_utc: str, max_daily_briefs: int) -> tuple[bool, int]: ...


class MemoryBriefQuotaStore:
    """Thread-safe in-memory daily brief quota tracker for offline tests and single-shot runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}

    def get_count(self, date_utc: str) -> int:
        with self._lock:
            return self._counts.get(date_utc, 0)

    def try_consume(self, date_utc: str, max_daily_briefs: int) -> tuple[bool, int]:
        with self._lock:
            current = self._counts.get(date_utc, 0)
            if current >= max_daily_briefs:
                return False, current
            self._counts[date_utc] = current + 1
            return True, current + 1


class FileBriefQuotaStore:
    """Local JSON file daily brief quota tracker for scheduled workflow/CLI executions."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict[str, int]:
        if not self.path.is_file():
            return {}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        out: dict[str, int] = {}
        for k, v in data.items():
            if not _DATE_UTC_RE.fullmatch(str(k)) or isinstance(v, bool):
                continue
            try:
                parsed = int(v)
            except (TypeError, ValueError):
                continue
            if parsed >= 0:
                out[str(k)] = parsed
        return out

    def get_count(self, date_utc: str) -> int:
        with self._lock:
            return self._load().get(date_utc, 0)

    def try_consume(self, date_utc: str, max_daily_briefs: int) -> tuple[bool, int]:
        with self._lock:
            counts = self._load()
            current = counts.get(date_utc, 0)
            if current >= max_daily_briefs:
                return False, current
            counts[date_utc] = current + 1
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
            tmp_path.write_text(json.dumps(counts, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp_path, self.path)
            return True, current + 1


def _validate_quota_bounds(max_daily_briefs: int, max_brief_tokens_usd: float) -> tuple[int, float]:
    if isinstance(max_daily_briefs, bool) or not isinstance(max_daily_briefs, int):
        raise ValueError("maxDailyBriefs must be an integer")
    if not (1 <= max_daily_briefs <= MAX_DAILY_BRIEFS_HARD_CAP):
        raise ValueError(f"maxDailyBriefs must be in 1..{MAX_DAILY_BRIEFS_HARD_CAP}")
    if isinstance(max_brief_tokens_usd, bool) or not isinstance(max_brief_tokens_usd, (int, float)):
        raise ValueError("maxBriefTokensUsd must be numeric")
    usd = float(max_brief_tokens_usd)
    if not math.isfinite(usd) or not (0.0 <= usd <= MAX_BRIEF_TOKENS_USD_HARD_CAP):
        raise ValueError(f"maxBriefTokensUsd must be finite in [0.0, {MAX_BRIEF_TOKENS_USD_HARD_CAP}]")
    return max_daily_briefs, usd


def _resolve_now_and_date(
    now: Callable[[], datetime] | None,
    date_utc: str | None,
) -> tuple[datetime, str]:
    ts = (now() if now is not None else datetime.now(UTC)).astimezone(UTC)
    if date_utc is not None:
        if not isinstance(date_utc, str) or not _DATE_UTC_RE.fullmatch(date_utc):
            raise ValueError("date_utc must match YYYY-MM-DD")
        return ts, date_utc
    return ts, ts.strftime("%Y-%m-%d")


def _compute_overall_outcome(findings: Sequence[Mapping[str, Any]]) -> str:
    if not findings:
        return "could-not-run"
    if any(str(f.get("outcome") or "") == "finding" and str(f.get("triageOutcome") or "") == "fail" for f in findings):
        return "finding"
    if any(
        str(f.get("outcome") or "") == "could-not-run" or str(f.get("triageOutcome") or "") == "could-not-run"
        for f in findings
    ):
        return "could-not-run"
    if any(
        str(f.get("outcome") or "") not in ("clear", "finding", "could-not-run")
        or str(f.get("outcome") or "") == "finding"
        or str(f.get("triageOutcome") or "") not in ("", "clear", "pass", "ok", "fail", "could-not-run")
        or str(f.get("readinessTier") or "") == "wvd-only"
        or f.get("truncated") is True
        for f in findings
    ):
        return "degraded"
    return "clear"


def _collect_followup_queries(findings: Sequence[Mapping[str, Any]], root: Path) -> list[str]:
    ordered: list[str] = []
    saw_explicit_empty = False
    for f in findings:
        if "followUpCatalogQueries" in f and isinstance(f.get("followUpCatalogQueries"), list):
            raw_explicit = f["followUpCatalogQueries"]
            if not raw_explicit:
                saw_explicit_empty = True
                continue
            for qid in alert.filter_followup_queries(raw_explicit, root):
                if qid not in ordered:
                    ordered.append(qid)
            continue
        rb_id = str(f.get("runbook") or "").strip()
        if rb_id:
            for qid in alert.allowed_followup_queries(root, rb_id, limit=3):
                if qid not in ordered:
                    ordered.append(qid)
    if not ordered and not saw_explicit_empty:
        ordered = alert.allowed_followup_queries(root, None, limit=5)
    return ordered[:8]


def _assert_brief_r17_clean(payload: Mapping[str, Any]) -> None:
    serialized = json.dumps(payload, sort_keys=True)
    for row in payload.get("runbooks") or []:
        if isinstance(row, Mapping):
            raw_rb = str(row.get("runbook") or "")
            if report._RUNBOOK_ID_RE.fullmatch(raw_rb):
                serialized = serialized.replace(raw_rb, "runbook-id")
    leaks = scan_sink_text(serialized)
    if leaks:
        cats = ", ".join(str(item.get("id", "unknown")) for item in leaks)
        raise ValueError(f"morning brief failed R17 sink compliance ({cats})")


def _sticky_schedule_provenance() -> dict[str, Any]:
    return {
        "source": "schedule",
        "threadStartedBy": "schedule",
        "runMode": "read-only",
        "findingOnly": True,
        "sticky": True,
    }


def _fail_closed_brief(
    *,
    status: str,
    reason: str,
    date_utc: str,
    ts: datetime,
    max_daily_briefs: int,
    briefs_sent_today: int,
    max_brief_tokens_usd: float,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "briefId": f"brief-{date_utc.replace('-', '')}",
        "generatedAtUtc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dateUtc": date_utc,
        "status": status,
        "reason": report._safe_sink_field(reason),
        "provenance": _sticky_schedule_provenance(),
        "quota": {
            "maxDailyBriefs": max_daily_briefs,
            "briefsSentToday": briefs_sent_today,
            "maxBriefTokensUsd": max_brief_tokens_usd,
            "llmTokensUsed": 0,
        },
        "overallOutcome": "could-not-run",
        "runbooks": [],
        "followUpCatalogQueries": [],
    }
    _assert_brief_r17_clean(payload)
    return payload


def build_morning_brief(
    findings: Sequence[Mapping[str, Any]],
    *,
    timeline_card: Mapping[str, Any] | None = None,
    root: Path = ROOT,
    max_daily_briefs: int = DEFAULT_MAX_DAILY_BRIEFS,
    briefs_sent_today: int = 1,
    max_brief_tokens_usd: float = DEFAULT_MAX_BRIEF_TOKENS_USD,
    now: Callable[[], datetime] | None = None,
    date_utc: str | None = None,
) -> dict[str, Any]:
    """Builds and validates an `avd-morning-brief/v1` payload with sticky `schedule` provenance and R17 scrubbing."""
    max_briefs, max_usd = _validate_quota_bounds(max_daily_briefs, max_brief_tokens_usd)
    if isinstance(briefs_sent_today, bool) or not isinstance(briefs_sent_today, int) or briefs_sent_today < 0:
        raise ValueError("briefsSentToday must be a non-negative integer")
    if briefs_sent_today > max_briefs:
        raise ValueError(f"briefsSentToday ({briefs_sent_today}) exceeds maxDailyBriefs ({max_briefs})")

    ts, effective_date = _resolve_now_and_date(now, date_utc)

    stamped_findings: list[dict[str, Any]] = []
    llm_tokens_used = 0
    for item in findings:
        stamped = stamp_sticky_provenance(item, "schedule")
        stamped_findings.append(stamped)
        raw_tokens = stamped.get("llmTokensUsed", 0)
        if isinstance(raw_tokens, bool) or not isinstance(raw_tokens, int) or raw_tokens < 0:
            raise ValueError("finding llmTokensUsed must be a non-negative integer")
        llm_tokens_used += raw_tokens

    if max_usd == 0.0 and llm_tokens_used > 0:
        raise ValueError("llmTokensUsed must be 0 when maxBriefTokensUsd is 0.0")

    validated_card: dict[str, Any] | None = None
    if timeline_card is not None:
        card_copy = dict(timeline_card)
        contracts.validate_session_timeline_card(card_copy, root)
        validated_card = mcp_apps.validate_visual_card_payload(card_copy)
        card_prov = validated_card.get("provenance") or {}
        if (
            card_prov.get("source") != "schedule"
            or card_prov.get("threadStartedBy") != "schedule"
            or card_prov.get("runMode") != "read-only"
            or card_prov.get("findingOnly") is not True
        ):
            raise StickyProvenanceError("timelineCard inside morning brief must enforce sticky schedule provenance")

    runbook_summaries = [report.summarize_for_brief(f) for f in stamped_findings]
    overall_outcome = _compute_overall_outcome(stamped_findings)
    followups = _collect_followup_queries(stamped_findings, root)

    payload: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "briefId": f"brief-{effective_date.replace('-', '')}",
        "generatedAtUtc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dateUtc": effective_date,
        "provenance": _sticky_schedule_provenance(),
        "quota": {
            "maxDailyBriefs": max_briefs,
            "briefsSentToday": briefs_sent_today,
            "maxBriefTokensUsd": max_usd,
            "llmTokensUsed": llm_tokens_used,
        },
        "overallOutcome": overall_outcome,
        "runbooks": runbook_summaries,
        "followUpCatalogQueries": followups,
    }
    if validated_card is not None:
        payload["timelineCard"] = validated_card

    _assert_brief_r17_clean(payload)
    return payload


def generate_and_validate_brief(
    findings: Sequence[Mapping[str, Any]],
    *,
    timeline_card: Mapping[str, Any] | None = None,
    root: Path = ROOT,
    quota_store: BriefQuotaStore | None = None,
    max_daily_briefs: int = DEFAULT_MAX_DAILY_BRIEFS,
    max_brief_tokens_usd: float = DEFAULT_MAX_BRIEF_TOKENS_USD,
    switch_position: str | None | object = _UNSET,
    env: Mapping[str, str] | None = None,
    now: Callable[[], datetime] | None = None,
    date_utc: str | None = None,
) -> dict[str, Any]:
    """Enforces AVD_MONITORING_TRIAGE, kill switch, and daily brief quota before building the brief."""
    max_briefs, max_usd = _validate_quota_bounds(max_daily_briefs, max_brief_tokens_usd)
    ts, effective_date = _resolve_now_and_date(now, date_utc)
    source_env = env if env is not None else os.environ

    if not is_monitoring_triage_enabled(source_env):
        return _fail_closed_brief(
            status="monitoring-triage-disabled",
            reason="monitoring-triage-disabled",
            date_utc=effective_date,
            ts=ts,
            max_daily_briefs=max_briefs,
            briefs_sent_today=0,
            max_brief_tokens_usd=max_usd,
        )

    has_switch = switch_position is not _UNSET or "AVD_KILL_SWITCH_POSITION" in source_env
    if has_switch:
        eff_pos = (
            switch_position
            if switch_position is not _UNSET
            else source_env.get("AVD_KILL_SWITCH_POSITION")
        )
        allowed_sw, sw_reason = check_kill_switch_position(eff_pos if isinstance(eff_pos, str) or eff_pos is None else str(eff_pos))
        if not allowed_sw:
            return _fail_closed_brief(
                status="kill-switch-refused",
                reason=sw_reason,
                date_utc=effective_date,
                ts=ts,
                max_daily_briefs=max_briefs,
                briefs_sent_today=0,
                max_brief_tokens_usd=max_usd,
            )

    store = quota_store if quota_store is not None else MemoryBriefQuotaStore()
    current_count = store.get_count(effective_date)
    if current_count >= max_briefs:
        return _fail_closed_brief(
            status="quota-exceeded",
            reason="max-daily-briefs-reached",
            date_utc=effective_date,
            ts=ts,
            max_daily_briefs=max_briefs,
            briefs_sent_today=current_count,
            max_brief_tokens_usd=max_usd,
        )

    # Validate and build BEFORE consuming the daily quota slot so invalid inputs never burn quota.
    payload = build_morning_brief(
        findings,
        timeline_card=timeline_card,
        root=root,
        max_daily_briefs=max_briefs,
        briefs_sent_today=current_count + 1,
        max_brief_tokens_usd=max_usd,
        now=lambda: ts,
        date_utc=effective_date,
    )
    allowed_quota, sent_count = store.try_consume(effective_date, max_briefs)
    if not allowed_quota:
        return _fail_closed_brief(
            status="quota-exceeded",
            reason="max-daily-briefs-reached",
            date_utc=effective_date,
            ts=ts,
            max_daily_briefs=max_briefs,
            briefs_sent_today=sent_count,
            max_brief_tokens_usd=max_usd,
        )
    payload["quota"]["briefsSentToday"] = sent_count
    payload["status"] = "generated"
    return payload


generate_morning_brief = generate_and_validate_brief
