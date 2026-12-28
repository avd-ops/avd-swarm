#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Cheap, redacted, 90-day-retained transcript store for avd-assistant (docs/assistant-spec.md, F17).

Stores generalized/redacted turns as compact JSONL (or gzipped JSONL / Blob in prod) with zero
GUIDs, emails, tenant domains, IPs, subscription paths, SAS tokens, API keys, UNC paths, or raw
estate names so transcripts can safely feed offline validation and the Improve workflow.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
_MCP_SERVER_DIR = _REPO_ROOT / "mcp_server"
if str(_MCP_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_MCP_SERVER_DIR))

from avd_swarm_mcp import mission_overview

RETENTION_DAYS = 90
RETENTION_SECONDS = RETENTION_DAYS * 86400
MAX_RECORDS_PER_OPERATOR = 500

_SAS_TOKEN_RE = re.compile(r"[?&](?:sig|sv)=[^&\s]+", re.IGNORECASE)
_API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b")
_SUB_PATH_RE = re.compile(r"/subscriptions/[^\s\"'`]+", re.IGNORECASE)
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9._-]+\\[^\s\"'`]*")
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TENANT_DOMAIN_RE = re.compile(r"\b[A-Za-z0-9-]+\.onmicrosoft\.com\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_ESTATE_PREFIX_RE = re.compile(r"\b(hp|sh|rg|vnet|snet|kv|st)-[A-Za-z0-9-]+\b", re.IGNORECASE)


def _pseudo_tag(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.lower().encode("utf-8")).hexdigest()[:4]
    return f"<{prefix.lower()}-{digest}>"


def redact_text(text: str) -> str:
    """Generalize and redact SAS tokens, API keys, resource paths, UNC paths, GUIDs, emails,
    tenant domains, IPs, and estate names at 0 tokens."""
    if not text:
        return ""
    out = _SAS_TOKEN_RE.sub("<sas-token>", text)
    out = _API_KEY_RE.sub("<api-key>", out)
    out = _SUB_PATH_RE.sub("<resource-id>", out)
    out = _UNC_PATH_RE.sub("<unc-path>", out)
    out = _GUID_RE.sub("<guid>", out)
    out = _EMAIL_RE.sub("<operator>", out)
    out = _TENANT_DOMAIN_RE.sub("<tenant-domain>", out)
    out = _IPV4_RE.sub("<ip>", out)
    out = _ESTATE_PREFIX_RE.sub(lambda m: _pseudo_tag(m.group(1), m.group(0)), out)
    return out


def generalize_turn(turn: dict[str, Any], *, operator_id: str = "operator", now_ts: float | None = None) -> dict[str, Any]:
    """Build a minimal, redacted transcript record safe for validation and Improve."""
    ts = float(now_ts if now_ts is not None else time.time())
    op_hash = hashlib.sha256(operator_id.encode("utf-8")).hexdigest()[:12]
    return {
        "ts": int(ts),
        "turnId": str(turn.get("id", "")),
        "operatorHash": op_hash,
        "stance": str(turn.get("stance", "brief")),
        "stanceSource": str(turn.get("stanceSource", "default")),
        "assistantMode": str(turn.get("assistantMode", "chief_of_staff")),
        "stage": int(turn.get("stage", 1)),
        "tokenCost": int(turn.get("tokenCost", 0)),
        "safetyMode": str(turn.get("mode", "light")),
        "redactedQuestion": redact_text(str(turn.get("operatorText", ""))),
        "redactedAnswer": redact_text(str(turn.get("answer", ""))),
        "feedback": turn.get("feedback"),
    }


def _operator_hash(operator_id: str) -> str:
    return hashlib.sha256(str(operator_id or "operator").encode("utf-8")).hexdigest()[:12]


def _redact_mission_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy and apply deterministic redaction to prose fields without altering IDs/hashes/refs."""
    cloned = copy.deepcopy(envelope)
    payload = cloned.get("payload")
    if not isinstance(payload, dict):
        return cloned
    goal = payload.get("goal")
    if isinstance(goal, dict):
        for key in ("title", "line"):
            if isinstance(goal.get(key), str):
                goal[key] = redact_text(goal[key])
    for item in payload.get("attention") or []:
        if isinstance(item, dict) and isinstance(item.get("summary"), str):
            item["summary"] = redact_text(item["summary"])
    for thread in payload.get("threads") or []:
        if isinstance(thread, dict):
            for key in ("title", "outcome"):
                if isinstance(thread.get(key), str):
                    thread[key] = redact_text(thread[key])
    for ev in payload.get("trace") or []:
        if isinstance(ev, dict) and isinstance(ev.get("summary"), str):
            ev["summary"] = redact_text(ev["summary"])
    return cloned


class TranscriptStore:
    """Append-only JSONL transcript store with 90-day retention and per-operator cap."""

    def __init__(self, path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.path = path
        self.records: list[dict[str, Any]] = []
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    try:
                        parsed = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(parsed, dict):
                        continue
                    if parsed.get("kind") == "mission":
                        try:
                            mission_overview.validate_mission_id(str(parsed.get("missionId", "")))
                        except ValueError:
                            continue
                    self.records.append(parsed)

    def append_turn(self, turn: dict[str, Any], *, operator_id: str = "operator", now_ts: float | None = None) -> dict[str, Any]:
        ts = float(now_ts if now_ts is not None else time.time())
        record = generalize_turn(turn, operator_id=operator_id, now_ts=ts)
        with self._lock:
            self.records.append(record)
            self.prune(now_ts=ts)
            self._flush()
        return record

    def save_mission(
        self,
        mission_envelope: dict[str, Any],
        *,
        operator_id: str = "operator",
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Validate `missionId`, redact prose fields, and store as a typed JSONL record inside `self.path`."""
        if not isinstance(mission_envelope, dict):
            raise ValueError("mission_envelope must be a dict.")  # noqa: TRY004
        payload = mission_envelope.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("mission_envelope.payload must be a dict.")  # noqa: TRY004
        mission_id = mission_overview.validate_mission_id(payload.get("missionId", ""))
        ts = float(now_ts if now_ts is not None else time.time())
        op_hash = _operator_hash(operator_id)
        safe_env = _redact_mission_envelope(mission_envelope)
        safe_env["payload"]["missionId"] = mission_id
        record: dict[str, Any] = {
            "kind": "mission",
            "ts": int(ts),
            "missionId": mission_id,
            "operatorHash": op_hash,
            "envelope": safe_env,
        }
        with self._lock:
            self.records = [
                r
                for r in self.records
                if not (
                    r.get("kind") == "mission"
                    and r.get("missionId") == mission_id
                    and r.get("operatorHash") == op_hash
                )
            ]
            self.records.append(record)
            self.prune(now_ts=ts)
            self._flush()
        return copy.deepcopy(record)

    def get_mission(self, mission_id: str, *, operator_id: str | None = None) -> dict[str, Any] | None:
        """Return the redacted mission envelope matching `mission_id` (validated strictly) or None."""
        valid_id = mission_overview.validate_mission_id(mission_id)
        op_hash = _operator_hash(operator_id) if operator_id is not None else None
        with self._lock:
            for rec in reversed(self.records):
                if rec.get("kind") != "mission" or rec.get("missionId") != valid_id:
                    continue
                if op_hash is not None and rec.get("operatorHash") != op_hash:
                    continue
                env = rec.get("envelope")
                return copy.deepcopy(env) if isinstance(env, dict) else None
        return None

    def get_latest_mission(self, *, operator_id: str | None = None) -> dict[str, Any] | None:
        """Return the newest redacted mission envelope (optionally scoped to `operator_id`) or None."""
        op_hash = _operator_hash(operator_id) if operator_id is not None else None
        with self._lock:
            for rec in reversed(self.records):
                if rec.get("kind") != "mission":
                    continue
                if op_hash is not None and rec.get("operatorHash") != op_hash:
                    continue
                env = rec.get("envelope")
                return copy.deepcopy(env) if isinstance(env, dict) else None
        return None

    def list_missions(self, *, operator_id: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """List up to `limit` newest redacted mission envelopes (optionally scoped to `operator_id`)."""
        max_items = max(0, int(limit))
        if max_items == 0:
            return []
        op_hash = _operator_hash(operator_id) if operator_id is not None else None
        results: list[dict[str, Any]] = []
        with self._lock:
            for rec in reversed(self.records):
                if rec.get("kind") != "mission":
                    continue
                if op_hash is not None and rec.get("operatorHash") != op_hash:
                    continue
                env = rec.get("envelope")
                if isinstance(env, dict):
                    results.append(copy.deepcopy(env))
                    if len(results) >= max_items:
                        break
        return results

    def record_feedback(self, turn_id: str, rating: str, reason: str = "") -> bool:
        with self._lock:
            for rec in reversed(self.records):
                if rec.get("turnId") == turn_id:
                    rec["feedback"] = {"rating": rating, "reason": redact_text(reason)[:120]}
                    self._flush()
                    return True
        return False

    def prune(self, *, now_ts: float | None = None) -> int:
        ts = float(now_ts if now_ts is not None else time.time())
        cutoff = ts - RETENTION_SECONDS
        with self._lock:
            before = len(self.records)
            kept = [r for r in self.records if float(r.get("ts", 0)) >= cutoff]

            # Enforce per-operator cap (keep newest)
            counts: dict[str, int] = {}
            capped: list[dict[str, Any]] = []
            for rec in reversed(kept):
                oh = str(rec.get("operatorHash", ""))
                counts[oh] = counts.get(oh, 0) + 1
                if counts[oh] <= MAX_RECORDS_PER_OPERATOR:
                    capped.append(rec)
            capped.reverse()
            self.records = capped
            return before - len(self.records)

    def export_jsonl(self) -> str:
        with self._lock:
            return "\n".join(json.dumps(r, separators=(",", ":")) for r in self.records)

    def _flush(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(self.export_jsonl() + ("\n" if self.records else ""), encoding="utf-8")
