# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Mission Overview v1 (`mission-overview/v1`) contract builder and helpers (ADR 0075 Phase A, $0 offline)."""

from __future__ import annotations

import json
import os
import re
import secrets
import urllib.parse
from datetime import UTC, datetime
from typing import Any

from .contracts import ArtifactSchemaRegistry, SchemaValidationError
from .egress import (
    EgressChokepoint,
    apply_f4_guard,
    exclude_ghost_traps,
    is_ghost_trap_record,
    normalize_untrusted_text,
)

MISSION_OVERVIEW_SCHEMA = "mission-overview/v1"
MAX_SERIALIZED_BYTES = 32768
MAX_TRACE_ITEMS = 50
MAX_THREADS = 6
MAX_SPECIALISTS = 7
MAX_ATTENTION = 10
MAX_STATE_DIFF_ROWS = 32

CANONICAL_SPECIALISTS: tuple[str, ...] = (
    "readiness",
    "deploy",
    "hosts-and-cloudpcs",
    "intune-policy",
    "images-and-apps",
    "users-and-access",
    "cost-and-licensing",
)
CANONICAL_SPECIALIST_SET = frozenset(CANONICAL_SPECIALISTS)

CENTER_ATTENTION_CODES: frozenset[str] = frozenset(
    {
        "kill_switch_active",
        "needs_you_out_of_band",
        "stalled_specialist",
        "tool_timeout",
        "budget_cap_hit",
        "c26_cloud_blocked",
    }
)
MISSION_ONLY_ATTENTION_CODES: frozenset[str] = frozenset(
    {
        "f5_empty_retrieval",
        "unconfirmed_claims",
        "provider_failover",
        "replay_truncated",
    }
)
ALL_ATTENTION_CODES = CENTER_ATTENTION_CODES | MISSION_ONLY_ATTENTION_CODES

VALID_ACTOR_IDS = frozenset({"coordinator", "claim-check", "gate", "router", *CANONICAL_SPECIALISTS})
VALID_TRACE_KINDS = frozenset(
    {
        "tool_call",
        "catalog_query",
        "fact_ref",
        "brain_ref",
        "claim_check",
        "handoff",
        "gate_check",
        "closeout",
    }
)
VALID_CLAIM_STATUSES = frozenset({"supported", "citation_verified", "unsupported", "unchecked"})
VALID_SPECIALIST_STATUSES = frozenset({"queued", "running", "verifying", "done", "failed", "skipped"})
VALID_THREAD_STATUSES = frozenset({"blocked", "active", "verifying", "done"})
VALID_CLOSEOUT_STATUSES = frozenset({"completed", "partial", "blocked", "halted", "failed", "empty_retrieval"})
VALID_COST_STATUSES = frozenset({"zero_deterministic", "settled", "reserved_hold", "unavailable_stale_price"})
VALID_RUNTIME_TIERS = frozenset({"demo", "local", "hosted"})

MISSION_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{22,128}\Z")
WINDOWS_RESERVED_RE = re.compile(r"\A(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:$|[._-])", re.IGNORECASE)
REF_ID_RE = re.compile(r"\A(?:c\d{2}\.[A-Za-z0-9._@-]{1,88}|[a-z0-9][a-z0-9-]{1,63}|brain@[0-9a-f]{7,40})\Z")
THREAD_ID_RE = re.compile(r"\A[a-z0-9-]{3,40}\Z")
ARTIFACT_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{3,128}\Z")
ISO_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
PLAN_HASH64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

THREAD_STATUS_ORDER: dict[str, int] = {"blocked": 0, "active": 1, "verifying": 2, "done": 3}

_GOAL_CATEGORY_TITLES: dict[str, str] = {
    "overview": "Mission Overview",
    "posture": "Estate Posture Check",
    "readiness": "Readiness Assessment",
    "plan": "Plan Gate Inspection",
    "benchmark": "Benchmark Comparison",
    "evidence": "Evidence Review",
    "deploy": "Blueprint Preparation",
    "cost": "Cost and Licensing Check",
}

_STAGE_LABELS: dict[int, str] = {
    0: "Stage 0 deterministic snapshot",
    1: "Stage 1 local evidence pass",
    2: "Stage 2 single-specialist plan check",
    3: "Stage 3 coordinated multi-specialist review",
}

_STATUS_OUTCOMES: dict[str, str] = {
    "completed": "finished within Phase A read-only bounds",
    "partial": "completed with open follow-up items",
    "blocked": "halted pending operator or precondition checks",
    "halted": "stopped by kill switch position",
    "failed": "failed validation and returned a safe fallback",
    "empty_retrieval": "returned no matching records (F5)",
    "active": "currently running read-only checks",
}

_GHOST_TRAP_KEY_NAMES = frozenset({"ghosttrap", "canary", "avd-security-canary"})


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def mission_overview_enabled() -> bool:
    """Return True unless `AVD_MISSION_OVERVIEW` is explicitly disabled."""
    return os.environ.get("AVD_MISSION_OVERVIEW", "1").strip().lower() not in ("0", "false", "off", "no")


def validate_mission_id(raw_id: str) -> str:
    """Validate `missionId`: reject URL-encoded traversals, double-encoding, dots/slashes, and Windows reserved names."""
    if not isinstance(raw_id, str):
        raise ValueError("missionId must be a string.")  # noqa: TRY004
    decoded = urllib.parse.unquote(raw_id)
    if "%" in decoded:
        raise ValueError("missionId rejected: contains double-encoded percent sequence.")
    if any(ch in decoded for ch in (".", "/", "\\", "\x00")):
        raise ValueError("missionId rejected: contains path separator, dot, or NUL character.")
    if WINDOWS_RESERVED_RE.match(decoded):
        raise ValueError("missionId rejected: matches reserved Windows device name.")
    if not MISSION_ID_RE.match(decoded):
        raise ValueError("missionId rejected: must match ^[A-Za-z0-9_-]{22,128}$.")
    return decoded


def generate_mission_id(prefix: str = "msn") -> str:
    """Generate a CSPRNG-backed `missionId` guaranteed to pass `validate_mission_id`."""
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", str(prefix or "msn")) or "msn"
    candidate = f"{safe_prefix}-{secrets.token_hex(16)}"
    return validate_mission_id(candidate)


def _clamp_text(text: str, max_len: int, *, fallback: str = "[redacted]") -> str:
    cleaned = text.strip()
    if not cleaned:
        return fallback[:max_len]
    if len(cleaned) <= max_len:
        return cleaned
    if max_len <= 3:
        return cleaned[:max_len]
    return cleaned[: max_len - 3].rstrip() + "..."


def _scrub_prose(
    text: Any,
    egress: EgressChokepoint,
    max_len: int,
    *,
    verdict_phrases: list[str] | None = None,
    fallback: str = "[redacted]",
) -> str:
    raw = str("" if text is None else text)
    scrubbed = egress.scrub_string(raw)
    normalized = normalize_untrusted_text(scrubbed)
    phrases = egress.verdict_phrases if verdict_phrases is None else verdict_phrases
    guarded = apply_f4_guard(normalized, phrases)
    return _clamp_text(guarded, max_len, fallback=fallback)


def deterministic_goal_template(category: str, stage: int, *, status: str = "completed") -> dict[str, str]:
    """Return a deterministic code-only `{title, line}` goal template for Stages 0..3."""
    cat_key = str(category or "overview").strip().lower()
    if cat_key not in _GOAL_CATEGORY_TITLES:
        cat_key = "overview"
    if isinstance(stage, bool) or not isinstance(stage, int) or stage not in _STAGE_LABELS:
        stage_key = 0 if (not isinstance(stage, int) or isinstance(stage, bool) or stage < 0) else 3
    else:
        stage_key = stage
    status_key = str(status or "completed").strip().lower()
    if status_key not in _STATUS_OUTCOMES:
        status_key = "completed"
    title = _clamp_text(_GOAL_CATEGORY_TITLES[cat_key], 80, fallback="Mission Overview")
    line = _clamp_text(
        f"{_STAGE_LABELS[stage_key]}: {_STATUS_OUTCOMES[status_key]}.",
        140,
        fallback="Deterministic mission summary.",
    )
    return {"title": title, "line": line}


def _serialized_byte_length(obj: dict[str, Any]) -> int:
    return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _safe_artifact_id(artifact_id: str | None, mission_id: str) -> str:
    if isinstance(artifact_id, str) and ARTIFACT_ID_RE.match(artifact_id):
        return artifact_id
    return f"mission-{mission_id}"[:128]


def _default_provenance(mission_id: str) -> list[dict[str, str]]:
    import hashlib

    digest = hashlib.sha256(mission_id.encode("utf-8")).hexdigest()[:16]
    return [{"source": "mission-overview", "ref": mission_id[:128], "sha256Prefix": digest}]


def _ensure_replay_truncated(attention: list[dict[str, Any]], dropped_count: int) -> list[dict[str, Any]]:
    summary = _clamp_text(
        f"Trace replay truncated; {dropped_count} earlier event(s) evicted to stay within 32 KB.",
        160,
    )
    for item in attention:
        if item.get("reasonCode") == "replay_truncated":
            item["summary"] = summary
            item["surface"] = "mission"
            return attention
    entry = {"reasonCode": "replay_truncated", "summary": summary, "surface": "mission"}
    if len(attention) < MAX_ATTENTION:
        return [*attention, entry]
    # Preserve center-surface alerts when evicting an existing slot.
    out = list(attention)
    for idx in range(len(out) - 1, -1, -1):
        if out[idx].get("surface") == "mission":
            out[idx] = entry
            return out
    out[-1] = entry
    return out


def build_fail_closed_mission_envelope(
    *,
    mission_id: str | None = None,
    egress: EgressChokepoint | None = None,
    runtime_tier: str = "local",
    layer: int = 1,
    generated_at_utc: str | None = None,
    pending_plans_count: int = 0,
    reason: str = "Mission overview failed validation; returning static fail-closed snapshot.",
) -> dict[str, Any]:
    """Return a valid, static, redacted `mission-overview/v1` fallback envelope (< 2 KB)."""
    try:
        safe_mission_id = validate_mission_id(mission_id) if mission_id is not None else generate_mission_id()
    except ValueError:
        safe_mission_id = generate_mission_id()

    safe_tier = runtime_tier if runtime_tier in VALID_RUNTIME_TIERS else "local"
    safe_layer = layer if (isinstance(layer, int) and not isinstance(layer, bool) and layer in (0, 1, 2, 3)) else 1
    safe_ts = generated_at_utc if (isinstance(generated_at_utc, str) and ISO_UTC_RE.match(generated_at_utc)) else _utc_now_iso()
    safe_pending = (
        pending_plans_count
        if (isinstance(pending_plans_count, int) and not isinstance(pending_plans_count, bool) and pending_plans_count >= 0)
        else 0
    )
    meta = egress.envelope_meta() if egress is not None else {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True}
    safe_reason = (
        _scrub_prose(reason, egress, 160, fallback="Fail-closed mission snapshot.")
        if egress is not None
        else _clamp_text(normalize_untrusted_text(reason), 160, fallback="Fail-closed mission snapshot.")
    )
    return {
        "schemaVersion": MISSION_OVERVIEW_SCHEMA,
        "artifactId": _safe_artifact_id(None, safe_mission_id),
        "layer": safe_layer,
        "runtimeTier": safe_tier,
        "tokenCost": 0.0,
        "generatedAtUtc": safe_ts,
        "provenance": _default_provenance(safe_mission_id),
        "meta": meta,
        "redacted": True,
        "_untrusted": True,
        "payload": {
            "missionId": safe_mission_id,
            "goal": {
                "title": "Mission Overview",
                "line": "Static fail-closed snapshot returned after validation or size failure.",
            },
            "attention": [
                {
                    "reasonCode": "replay_truncated",
                    "summary": safe_reason,
                    "surface": "mission",
                }
            ],
            "threads": [],
            "specialists": [],
            "trace": [],
            "droppedCount": 0,
            "closeout": {
                "status": "failed",
                "costStatus": "zero_deterministic",
                "tokenCostUsd": 0.0,
                "bindingRemainingUsd": None,
                "claimCounts": {
                    "supported": 0,
                    "citationVerified": 0,
                    "unsupported": 0,
                    "unchecked": 0,
                },
                "pendingPlansCount": safe_pending,
            },
        },
    }


def _count_claims(records: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "supported": 0,
        "citationVerified": 0,
        "unsupported": 0,
        "unchecked": 0,
    }
    key_map = {
        "supported": "supported",
        "citation_verified": "citationVerified",
        "unsupported": "unsupported",
        "unchecked": "unchecked",
    }
    for rec in exclude_ghost_traps(records):
        status = rec.get("claimStatus")
        if status is None:
            status = rec.get("status")
        mapped = key_map.get(str(status or "").strip())
        if mapped is not None:
            counts[mapped] += 1
    return counts


def _validate_ref_id(raw_ref: Any) -> str | None:
    if raw_ref is None or not isinstance(raw_ref, str):
        return None
    if REF_ID_RE.match(raw_ref):
        return raw_ref
    return None


def build_mission_overview_envelope(
    *,
    egress: EgressChokepoint,
    schemas: ArtifactSchemaRegistry,
    mission_id: str | None = None,
    goal: dict[str, str] | None = None,
    goal_category: str = "overview",
    stage: int = 1,
    attention: list[dict[str, Any]] | None = None,
    threads: list[dict[str, Any]] | None = None,
    specialists: list[dict[str, Any]] | None = None,
    trace: list[dict[str, Any]] | None = None,
    claims: list[dict[str, Any]] | None = None,
    closeout_status: str = "completed",
    cost_status: str = "zero_deterministic",
    token_cost_usd: float | None = 0.0,
    binding_remaining_usd: float | None = None,
    pending_plans_count: int = 0,
    runtime_tier: str = "local",
    layer: int = 1,
    artifact_id: str | None = None,
    generated_at_utc: str | None = None,
    provenance: list[dict[str, str]] | None = None,
    redacted: bool = True,
    fail_closed_raise: bool = False,
) -> dict[str, Any]:
    """Build, scrub, bound (<= 32 KB), and validate a `mission-overview/v1` artifact envelope."""
    try:
        safe_mission_id = validate_mission_id(mission_id) if mission_id is not None else generate_mission_id()
        if isinstance(pending_plans_count, bool) or not isinstance(pending_plans_count, int) or pending_plans_count < 0:
            raise ValueError("pending_plans_count must be a non-negative integer.")
        if runtime_tier not in VALID_RUNTIME_TIERS:
            raise ValueError(f"Unsupported runtime_tier: {runtime_tier!r}")
        if isinstance(layer, bool) or not isinstance(layer, int) or layer not in (0, 1, 2, 3):
            raise ValueError(f"Unsupported layer: {layer!r}")
        if closeout_status not in VALID_CLOSEOUT_STATUSES:
            raise ValueError(f"Unsupported closeout_status: {closeout_status!r}")
        if cost_status not in VALID_COST_STATUSES:
            raise ValueError(f"Unsupported cost_status: {cost_status!r}")
        if token_cost_usd is not None and (isinstance(token_cost_usd, bool) or float(token_cost_usd) < 0):
            raise ValueError("token_cost_usd must be non-negative or None.")
        if binding_remaining_usd is not None and (
            isinstance(binding_remaining_usd, bool) or float(binding_remaining_usd) < 0
        ):
            raise ValueError("binding_remaining_usd must be non-negative or None.")

        gen_ts = (
            generated_at_utc
            if (isinstance(generated_at_utc, str) and ISO_UTC_RE.match(generated_at_utc))
            else _utc_now_iso()
        )

        # Always scrub prose unconditionally, even when caller passed redacted=True.
        _ = redacted
        if isinstance(goal, dict) and ("title" in goal or "line" in goal):
            tmpl = deterministic_goal_template(goal_category, stage, status=closeout_status)
            safe_goal = {
                "title": _scrub_prose(goal.get("title", tmpl["title"]), egress, 80, fallback=tmpl["title"]),
                "line": _scrub_prose(goal.get("line", tmpl["line"]), egress, 140, fallback=tmpl["line"]),
            }
        else:
            tmpl = deterministic_goal_template(goal_category, stage, status=closeout_status)
            safe_goal = {
                "title": _scrub_prose(tmpl["title"], egress, 80, fallback="Mission Overview"),
                "line": _scrub_prose(tmpl["line"], egress, 140, fallback="Deterministic mission summary."),
            }

        # Filter Ghost Traps BEFORE any counts, blocking rules, or closeout math.
        clean_attention: list[dict[str, Any]] = []
        for raw_att in exclude_ghost_traps(list(attention or [])):
            if not isinstance(raw_att, dict):
                continue
            reason_code = str(raw_att.get("reasonCode") or "").strip()
            if reason_code not in ALL_ATTENTION_CODES:
                continue
            surface = "center" if reason_code in CENTER_ATTENTION_CODES else "mission"
            summary = _scrub_prose(raw_att.get("summary", reason_code), egress, 160, fallback=reason_code)
            clean_attention.append({"reasonCode": reason_code, "summary": summary, "surface": surface})
            if len(clean_attention) >= MAX_ATTENTION:
                break

        clean_specialists: list[dict[str, Any]] = []
        failed_specialist_ids: set[str] = set()
        failed_thread_ids: set[str] = set()
        for raw_spec in exclude_ghost_traps(list(specialists or [])):
            if not isinstance(raw_spec, dict):
                continue
            spec_id = str(raw_spec.get("id") or "").strip()
            spec_status = str(raw_spec.get("status") or "").strip()
            thread_id = str(raw_spec.get("threadId") or "").strip()
            if spec_id not in CANONICAL_SPECIALIST_SET or spec_status not in VALID_SPECIALIST_STATUSES:
                continue
            if not THREAD_ID_RE.match(thread_id):
                continue
            item: dict[str, Any] = {"id": spec_id, "status": spec_status, "threadId": thread_id}
            if "stepsUsed" in raw_spec and raw_spec["stepsUsed"] is not None:
                steps = raw_spec["stepsUsed"]
                if not isinstance(steps, bool) and isinstance(steps, int) and 0 <= steps <= 8:
                    item["stepsUsed"] = steps
            clean_specialists.append(item)
            if spec_status == "failed":
                failed_specialist_ids.add(spec_id)
                failed_thread_ids.add(thread_id)
            if len(clean_specialists) >= MAX_SPECIALISTS:
                break

        stalled_active = any(item["reasonCode"] == "stalled_specialist" for item in clean_attention)

        raw_threads = exclude_ghost_traps(list(threads or []))
        indexed_threads: list[tuple[int, int, dict[str, Any]]] = []
        for idx, raw_thread in enumerate(raw_threads):
            if not isinstance(raw_thread, dict):
                continue
            tid = str(raw_thread.get("id") or "").strip()
            if not THREAD_ID_RE.match(tid):
                continue
            status = str(raw_thread.get("status") or "active").strip()
            if status not in VALID_THREAD_STATUSES:
                status = "active"
            assigned_specs = [
                str(s).strip()
                for s in (raw_thread.get("specialists") or [])
                if str(s).strip() in CANONICAL_SPECIALIST_SET
            ][:MAX_SPECIALISTS]
            has_failed_spec = tid in failed_thread_ids or any(s in failed_specialist_ids for s in assigned_specs)
            if has_failed_spec or (stalled_active and status != "done"):
                status = "blocked"
            title = _scrub_prose(raw_thread.get("title", tid), egress, 80, fallback=tid)
            outcome = _scrub_prose(raw_thread.get("outcome", "No outcome recorded."), egress, 160)
            thread_obj = {
                "id": tid,
                "title": title,
                "outcome": outcome,
                "status": status,
                "specialists": assigned_specs,
            }
            indexed_threads.append((THREAD_STATUS_ORDER[status], idx, thread_obj))
        indexed_threads.sort(key=lambda pair: (pair[0], pair[1]))
        clean_threads = [pair[2] for pair in indexed_threads[:MAX_THREADS]]

        # Normalize trace events (excluding Ghost Traps BEFORE counts/slicing).
        clean_trace: list[dict[str, Any]] = []
        for idx, raw_ev in enumerate(exclude_ghost_traps(list(trace or []))):
            if not isinstance(raw_ev, dict):
                continue
            raw_seq = raw_ev.get("seq")
            if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq >= 1:
                seq = raw_seq
            else:
                seq = idx + 1
            raw_ts = raw_ev.get("timestampUtc")
            ts = raw_ts if (isinstance(raw_ts, str) and ISO_UTC_RE.match(raw_ts)) else gen_ts
            actor = str(raw_ev.get("actor") or "coordinator").strip()
            if actor not in VALID_ACTOR_IDS:
                actor = "coordinator"
            kind = str(raw_ev.get("kind") or "tool_call").strip()
            if kind not in VALID_TRACE_KINDS:
                kind = "tool_call"
            summary = _scrub_prose(raw_ev.get("summary", kind), egress, 160, fallback=kind)
            # Never run F4 on refId; validate strictly and set None if invalid.
            ref_id = _validate_ref_id(raw_ev.get("refId"))
            raw_claim = raw_ev.get("claimStatus")
            claim_status = raw_claim if (isinstance(raw_claim, str) and raw_claim in VALID_CLAIM_STATUSES) else None
            clean_trace.append(
                {
                    "seq": seq,
                    "timestampUtc": ts,
                    "actor": actor,
                    "kind": kind,
                    "summary": summary,
                    "refId": ref_id,
                    "claimStatus": claim_status,
                }
            )

        claim_counts = _count_claims(claims) if claims is not None else _count_claims(clean_trace)

        dropped_count = max(0, len(clean_trace) - MAX_TRACE_ITEMS)
        retained_trace = clean_trace[-MAX_TRACE_ITEMS:] if clean_trace else []
        if dropped_count > 0:
            clean_attention = _ensure_replay_truncated(clean_attention, dropped_count)

        safe_token_cost = None if token_cost_usd is None else round(float(token_cost_usd), 6)
        safe_remaining = None if binding_remaining_usd is None else round(float(binding_remaining_usd), 6)

        payload: dict[str, Any] = {
            "missionId": safe_mission_id,
            "goal": safe_goal,
            "attention": clean_attention,
            "threads": clean_threads,
            "specialists": clean_specialists,
            "trace": retained_trace,
            "droppedCount": dropped_count,
            "closeout": {
                "status": closeout_status,
                "costStatus": cost_status,
                "tokenCostUsd": safe_token_cost,
                "bindingRemainingUsd": safe_remaining,
                "claimCounts": claim_counts,
                "pendingPlansCount": pending_plans_count,
            },
        }
        envelope: dict[str, Any] = {
            "schemaVersion": MISSION_OVERVIEW_SCHEMA,
            "artifactId": _safe_artifact_id(artifact_id, safe_mission_id),
            "layer": layer,
            "runtimeTier": runtime_tier,
            "tokenCost": 0.0 if safe_token_cost is None else safe_token_cost,
            "generatedAtUtc": gen_ts,
            "provenance": list(provenance) if provenance is not None else _default_provenance(safe_mission_id),
            "meta": egress.envelope_meta(),
            "redacted": bool(egress.egress_mode == "redacted"),
            "_untrusted": True,
            "payload": payload,
        }

        # Enforce hard <= 32,768 UTF-8 byte cap by evicting oldest trace items first.
        while _serialized_byte_length(envelope) > MAX_SERIALIZED_BYTES and retained_trace:
            retained_trace.pop(0)
            dropped_count += 1
            payload["droppedCount"] = dropped_count
            payload["attention"] = _ensure_replay_truncated(payload["attention"], dropped_count)

        if _serialized_byte_length(envelope) > MAX_SERIALIZED_BYTES:
            raise SchemaValidationError(
                f"mission-overview/v1 envelope exceeds {MAX_SERIALIZED_BYTES} bytes even with empty trace."
            )

        schemas.validate_envelope(envelope)
        return envelope
    except Exception as exc:
        if fail_closed_raise:
            raise
        return build_fail_closed_mission_envelope(
            mission_id=mission_id if isinstance(mission_id, str) else None,
            egress=egress,
            runtime_tier=runtime_tier,
            layer=layer,
            generated_at_utc=generated_at_utc,
            pending_plans_count=pending_plans_count if isinstance(pending_plans_count, int) and not isinstance(pending_plans_count, bool) else 0,
            reason=f"Fail-closed snapshot: {type(exc).__name__}.",
        )


def slice_trace_after(
    trace: list[dict[str, Any]],
    after_seq: int,
    dropped_count: int = 0,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Return `(events_after, next_after, truncated)` with gap detection against evicted trace entries."""
    cursor = max(0, int(after_seq))
    dropped = max(0, int(dropped_count))
    if not trace:
        return ([], cursor, dropped > 0)
    earliest_seq = int(trace[0]["seq"])
    latest_seq = int(trace[-1]["seq"])
    if (cursor > 0 and earliest_seq > cursor + 1) or (dropped > 0 and cursor < earliest_seq):
        return (list(trace), latest_seq, True)
    events_after = [ev for ev in trace if int(ev["seq"]) > cursor]
    return (events_after, latest_seq, False)


def build_demo_mission_overview(
    egress: EgressChokepoint,
    schemas: ArtifactSchemaRegistry,
    *,
    pending_plans_count: int = 1,
    switch_position: str = "run",
    runtime_tier: str = "demo",
) -> dict[str, Any]:
    """Return a deterministic `?sim=1` / Mode A `mission-overview/v1` fixture envelope."""
    norm_switch = str(switch_position or "run").strip().lower()
    is_halted = norm_switch != "run"
    attention: list[dict[str, Any]] = []
    if is_halted:
        attention.append(
            {
                "reasonCode": "kill_switch_active",
                "summary": f"Kill switch is set to {norm_switch}; new actions paused.",
                "surface": "center",
            }
        )
    if pending_plans_count > 0:
        attention.append(
            {
                "reasonCode": "needs_you_out_of_band",
                "summary": f"{pending_plans_count} pending plan bundle(s) await out-of-band operator review.",
                "surface": "center",
            }
        )
    attention.append(
        {
            "reasonCode": "unconfirmed_claims",
            "summary": "Demo trace includes one unsupported and one unchecked claim for inspection.",
            "surface": "mission",
        }
    )

    threads = [
        {
            "id": "th-posture",
            "title": "Host pool health check",
            "outcome": "Verified pool status and agent health telemetry in demo mode.",
            "status": "verifying",
            "specialists": ["hosts-and-cloudpcs", "readiness"],
        },
        {
            "id": "th-cost",
            "title": "Cost and licensing review",
            "outcome": "Confirmed deterministic zero-cost Phase A offline snapshot.",
            "status": "done",
            "specialists": ["cost-and-licensing"],
        },
    ]
    specialists = [
        {"id": "hosts-and-cloudpcs", "status": "verifying", "threadId": "th-posture", "stepsUsed": 3},
        {"id": "readiness", "status": "done", "threadId": "th-posture", "stepsUsed": 2},
        {"id": "cost-and-licensing", "status": "done", "threadId": "th-cost", "stepsUsed": 1},
    ]
    ts = "2026-12-28T12:00:00Z"
    trace = [
        {
            "seq": 1,
            "timestampUtc": ts,
            "actor": "coordinator",
            "kind": "tool_call",
            "summary": "Loaded deterministic offline posture snapshot.",
            "refId": None,
            "claimStatus": None,
        },
        {
            "seq": 2,
            "timestampUtc": ts,
            "actor": "hosts-and-cloudpcs",
            "kind": "fact_ref",
            "summary": "Inspected session host drain eligibility record.",
            "refId": "c11.sessionHosts.status@hp-3fa2c1d0",
            "claimStatus": "supported",
        },
        {
            "seq": 3,
            "timestampUtc": ts,
            "actor": "readiness",
            "kind": "catalog_query",
            "summary": "Checked latest 7-day WVD agent health query citation.",
            "refId": "wvd-agent-health-latest-7d",
            "claimStatus": "citation_verified",
        },
        {
            "seq": 4,
            "timestampUtc": ts,
            "actor": "claim-check",
            "kind": "brain_ref",
            "summary": "Flagged missing rollback note against pinned brain commit.",
            "refId": "brain@164e629",
            "claimStatus": "unsupported",
        },
        {
            "seq": 5,
            "timestampUtc": ts,
            "actor": "cost-and-licensing",
            "kind": "claim_check",
            "summary": "Pending live SKU retail price verification (offline demo).",
            "refId": None,
            "claimStatus": "unchecked",
        },
        {
            "seq": 6,
            "timestampUtc": ts,
            "actor": "gate",
            "kind": "gate_check",
            "summary": "Recorded read-only gate check with zero cloud writes.",
            "refId": None,
            "claimStatus": None,
        },
    ]

    return build_mission_overview_envelope(
        egress=egress,
        schemas=schemas,
        mission_id="msn-demo000000000000000000000001",
        goal_category="posture",
        stage=1,
        attention=attention,
        threads=threads,
        specialists=specialists,
        trace=trace,
        closeout_status="halted" if is_halted else "partial",
        cost_status="zero_deterministic",
        token_cost_usd=0.0,
        binding_remaining_usd=0.0,
        pending_plans_count=pending_plans_count,
        runtime_tier=runtime_tier,
        layer=1,
        artifact_id="mission-demo-0001",
        generated_at_utc=ts,
    )


def _is_ghost_trap_key(key: str) -> bool:
    return key.strip().lower() in _GHOST_TRAP_KEY_NAMES


def _scrub_diff_scalar(
    val: Any,
    egress: EgressChokepoint,
    verdict_phrases: list[str],
    *,
    is_prose: bool = False,
) -> tuple[str | int | float | bool | None, bool]:
    if val is None or isinstance(val, bool):
        return (val, False)
    if isinstance(val, (int, float)):
        return (val, False)
    if isinstance(val, str):
        scrubbed = egress.scrub_string(val)
        normalized = normalize_untrusted_text(scrubbed)
        guarded = apply_f4_guard(normalized, verdict_phrases)
        return (_clamp_text(guarded, 256, fallback=""), bool(is_prose))
    # Serialize nested dicts/lists safely after removing ghost trap items.
    if isinstance(val, dict):
        if is_ghost_trap_record(val):
            return (None, False)
        filtered = {k: v for k, v in val.items() if not _is_ghost_trap_key(str(k)) and not is_ghost_trap_record(v)}
        raw_text = json.dumps(filtered, sort_keys=True, ensure_ascii=False)
    elif isinstance(val, list):
        filtered_list = [item for item in val if not is_ghost_trap_record(item)]
        raw_text = json.dumps(filtered_list, ensure_ascii=False)
    else:
        raw_text = str(val)
    scrubbed = egress.scrub_string(raw_text)
    normalized = normalize_untrusted_text(scrubbed)
    guarded = apply_f4_guard(normalized, verdict_phrases)
    return (_clamp_text(guarded, 256, fallback=""), True)


def build_plan_state_diff(
    plan_doc: dict[str, Any],
    full_plan_hash64: str,
    egress: EgressChokepoint,
    verdict_phrases: list[str],
) -> dict[str, Any]:
    """Build a schema-valid `stateDiff` bound to `fullPlanHash64`, scrubbing C11 baseline and `expectedEffect`."""
    if not isinstance(full_plan_hash64, str) or not PLAN_HASH64_RE.match(full_plan_hash64):
        raise ValueError("full_plan_hash64 must be a 64-character lowercase hex digest.")

    doc = plan_doc if isinstance(plan_doc, dict) else {}
    raw_baseline = doc.get("preconditionState")
    baseline = raw_baseline if isinstance(raw_baseline, dict) else {}
    raw_effect = doc.get("expectedEffect")

    has_unknown_baseline = not bool(baseline)
    rows: list[dict[str, Any]] = []

    clean_baseline: dict[str, Any] = {}
    for k, v in baseline.items():
        key_str = str(k)
        if _is_ghost_trap_key(key_str) or is_ghost_trap_record(v):
            continue
        clean_baseline[key_str] = v

    if isinstance(raw_effect, dict) and not is_ghost_trap_record(raw_effect):
        clean_effect = {
            str(k): v
            for k, v in raw_effect.items()
            if not _is_ghost_trap_key(str(k)) and not is_ghost_trap_record(v)
        }
        all_keys = sorted(set(clean_baseline.keys()) | set(clean_effect.keys()))
        for key in all_keys:
            field = _clamp_text(normalize_untrusted_text(key), 128, fallback="field")
            in_base = key in clean_baseline
            in_eff = key in clean_effect
            raw_before = clean_baseline.get(key) if in_base else None
            before_unknown = (not in_base) or (raw_before is None) or (
                isinstance(raw_before, str) and raw_before.strip().lower() == "unknown"
            )
            before_val, _ = _scrub_diff_scalar(raw_before, egress, verdict_phrases, is_prose=False)
            if in_eff:
                raw_after = clean_effect[key]
                after_val, untrusted_preview = _scrub_diff_scalar(
                    raw_after,
                    egress,
                    verdict_phrases,
                    is_prose=isinstance(raw_after, str),
                )
                if before_unknown:
                    status = "unknown"
                    has_unknown_baseline = True
                elif before_val == after_val:
                    status = "unchanged"
                else:
                    status = "changed"
            else:
                after_val = before_val
                untrusted_preview = False
                if before_unknown:
                    status = "unknown"
                    has_unknown_baseline = True
                else:
                    status = "unchanged"
            rows.append(
                {
                    "field": field,
                    "before": before_val,
                    "after": after_val,
                    "status": status,
                    "untrustedPreview": untrusted_preview,
                }
            )
    else:
        for key in sorted(clean_baseline.keys()):
            field = _clamp_text(normalize_untrusted_text(key), 128, fallback="field")
            raw_before = clean_baseline[key]
            before_unknown = (raw_before is None) or (
                isinstance(raw_before, str) and raw_before.strip().lower() == "unknown"
            )
            before_val, _ = _scrub_diff_scalar(raw_before, egress, verdict_phrases, is_prose=False)
            if before_unknown:
                status = "unknown"
                has_unknown_baseline = True
            else:
                status = "unchanged"
            rows.append(
                {
                    "field": field,
                    "before": before_val,
                    "after": before_val,
                    "status": status,
                    "untrustedPreview": False,
                }
            )
        if raw_effect is not None and not is_ghost_trap_record(raw_effect):
            after_val, _ = _scrub_diff_scalar(raw_effect, egress, verdict_phrases, is_prose=True)
            rows.append(
                {
                    "field": "expectedEffect",
                    "before": None,
                    "after": after_val,
                    "status": "changed",
                    "untrustedPreview": True,
                }
            )

    # Prioritize changed and unknown rows so mutated fields stay visible within the 32-row cap.
    status_rank = {"changed": 0, "unknown": 1, "unchanged": 2, "omitted": 3}
    rows.sort(key=lambda r: (status_rank.get(r["status"], 9), r["field"]))

    truncated_fields: list[str] = []
    if len(rows) > MAX_STATE_DIFF_ROWS:
        truncated_fields = [r["field"] for r in rows[MAX_STATE_DIFF_ROWS:]]
        rows = rows[:MAX_STATE_DIFF_ROWS]

    return {
        "boundPlanHash64": full_plan_hash64,
        "rows": rows,
        "truncatedFields": truncated_fields,
        "hasUnknownBaseline": has_unknown_baseline,
    }
