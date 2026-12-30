#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Volatile in-memory single-user re-hydration store for AVD Workbench (ADR 0082 R3).

Pure standard library. Holds raw -> handle reverse mappings strictly in process memory with
bounded TTL, RBAC + (tid, oid, missionId) scoping, zero disk/SQLite/JSONL/env persistence,
and an isolated immutable audit log strictly outside LLM context, TranscriptStore, and GitHub briefs.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

REQUIRED_DELEGATED_SCOPE = "Mcp.Tools.Harness.Read"
ALLOWED_REHYDRATION_ROLES = frozenset({"Helpdesk", "Triage"})
DEFAULT_TTL_SECONDS = 900
DEFAULT_MAX_ENTRIES = 10_000
DEFAULT_MAX_AUDIT_ENTRIES = 2_000
MONITORING_TRIAGE_DISABLED_VALUES = frozenset({"0", "false", "off"})

_HANDLE_RE = re.compile(r"\A(?:user|ip|host|pool|corr)_[0-9a-f]{12}\Z")
_MISSION_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z")


def is_monitoring_triage_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return False when `AVD_MONITORING_TRIAGE` is explicitly disabled (`0`, `false`, `off`)."""
    source = env if env is not None else os.environ
    raw = source.get("AVD_MONITORING_TRIAGE")
    if raw is None:
        return True
    return str(raw).lstrip("\ufeff").strip().lower() not in MONITORING_TRIAGE_DISABLED_VALUES


def _hash_id(prefix: str, value: str) -> str:
    norm = str(value or "").strip().lower()
    if not norm:
        return f"{prefix}:none"
    return hashlib.sha256(f"avd-rehydrate-{prefix}-v1:{norm}".encode()).hexdigest()[:16]


def _split_claim_tokens(raw: Any) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if isinstance(raw, (set, frozenset, list, tuple)):
        tokens: list[str] = []
        for item in raw:
            tokens.extend(str(item).split())
        return frozenset(t for t in tokens if t)
    return frozenset(t for t in str(raw).split() if t)


@dataclass(frozen=True)
class CallerContext:
    """Verified delegated human caller context for interactive re-hydration."""

    tid: str
    oid: str
    is_person: bool
    scp: frozenset[str]
    roles: frozenset[str]
    idtyp: str = ""

    @classmethod
    def from_principal(cls, principal: Mapping[str, Any] | CallerContext | None) -> CallerContext:
        if isinstance(principal, CallerContext):
            return principal
        if not isinstance(principal, Mapping):
            return cls(tid="", oid="", is_person=False, scp=frozenset(), roles=frozenset(), idtyp="")
        return cls(
            tid=str(principal.get("tid") or "").strip(),
            oid=str(principal.get("oid") or "").strip(),
            is_person=principal.get("isPerson") is True,
            scp=_split_claim_tokens(principal.get("scp")),
            roles=_split_claim_tokens(principal.get("roles")),
            idtyp=str(principal.get("idtyp") or "").strip().lower(),
        )


@dataclass
class _VolatileEntry:
    raw_value: str
    expires_at: float


class VolatileRehydrationStore:
    """Thread-safe volatile process-memory reverse map scoped to `(tid, oid, missionId)`."""

    def __init__(
        self,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_audit_entries: int = DEFAULT_MAX_AUDIT_ENTRIES,
        now_fn: Callable[[], float] | None = None,
        audit_sink: Callable[[dict[str, str]], None] | None = None,
    ) -> None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        if isinstance(max_audit_entries, bool) or not isinstance(max_audit_entries, int) or max_audit_entries <= 0:
            raise ValueError("max_audit_entries must be a positive integer")
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._now_fn = now_fn or time.monotonic
        self._audit_sink = audit_sink
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, str, str, str], _VolatileEntry] = {}
        self._expired_keys: dict[tuple[str, str, str, str], float] = {}
        self._invalidated_sessions: dict[tuple[str, str], float] = {}
        self._audit_log: deque[dict[str, str]] = deque(maxlen=max_audit_entries)

    def _now(self) -> float:
        return float(self._now_fn())

    @staticmethod
    def _utc_iso() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _purge_expired_locked(self, now: float) -> int:
        expired = [k for k, entry in self._entries.items() if entry.expires_at <= now]
        for k in expired:
            del self._entries[k]
            self._expired_keys[k] = now + self.ttl_seconds
        stale_markers = [k for k, exp_until in self._expired_keys.items() if exp_until <= now]
        for k in stale_markers:
            del self._expired_keys[k]
        stale_sessions = [k for k, exp_until in self._invalidated_sessions.items() if exp_until <= now]
        for k in stale_sessions:
            del self._invalidated_sessions[k]
        return len(expired)

    def _append_audit_locked(
        self,
        *,
        tid: str,
        oid: str,
        mission_id: str,
        handle: str,
        outcome: str,
    ) -> dict[str, str]:
        entry = {
            "timestampUtc": self._utc_iso(),
            "tidHash": _hash_id("tid", tid),
            "oidHash": _hash_id("oid", oid),
            "missionId": str(mission_id or "")[:128],
            "handle": str(handle or "")[:64],
            "outcome": outcome,
        }
        self._audit_log.append(entry)
        if self._audit_sink is not None:
            try:
                self._audit_sink(dict(entry))
            except Exception as exc:  # noqa: BLE001 - audit callback failures never break security enforcement
                _ = exc
        return dict(entry)

    def audit_entries(self) -> list[dict[str, str]]:
        """Return shallow copies of immutable audit records (never contains raw UPNs/GUIDs)."""
        with self._lock:
            return [dict(item) for item in self._audit_log]

    def __len__(self) -> int:
        with self._lock:
            self._purge_expired_locked(self._now())
            return len(self._entries)

    def register(
        self,
        tid: str,
        oid: str,
        mission_id: str,
        handle: str,
        raw_value: str,
    ) -> None:
        """Register an opaque handle -> raw value mapping in volatile memory only (no-op when disabled)."""
        if not is_monitoring_triage_enabled():
            return
        tid_norm = str(tid or "").strip().lower()
        oid_norm = str(oid or "").strip().lower()
        mid_norm = str(mission_id or "").strip()
        handle_norm = str(handle or "").strip()
        raw_str = str(raw_value or "").strip()
        if not tid_norm or not oid_norm:
            raise ValueError("tid and oid are required for volatile re-hydration registration")
        if not _MISSION_ID_RE.fullmatch(mid_norm):
            raise ValueError(f"Invalid mission_id {mission_id!r}")
        if not _HANDLE_RE.fullmatch(handle_norm):
            raise ValueError(f"Invalid opaque handle {handle!r}")
        if not raw_str:
            raise ValueError("raw_value must be non-empty")

        now = self._now()
        key = (tid_norm, oid_norm, mid_norm, handle_norm)
        with self._lock:
            self._purge_expired_locked(now)
            self._expired_keys.pop(key, None)
            self._invalidated_sessions.pop((tid_norm, oid_norm), None)
            if key not in self._entries and len(self._entries) >= self.max_entries:
                oldest_key = min(self._entries.items(), key=lambda kv: kv[1].expires_at)[0]
                del self._entries[oldest_key]
            self._entries[key] = _VolatileEntry(raw_value=raw_str, expires_at=now + self.ttl_seconds)

    def resolve_with_status(
        self,
        caller_ctx: Mapping[str, Any] | CallerContext | None,
        mission_id: str,
        handle: str,
    ) -> tuple[str, str, bool]:
        """Resolve an opaque handle for a verified human caller.

        Returns `(value, outcome, clear_site_data)`:
        - `value`: raw identifier ONLY when authorized, unexpired, and matching `(tid, oid, missionId)`;
          otherwise returns opaque `handle`.
        - `outcome`: `"resolved" | "unauthorized" | "expired" | "miss"`
        - `clear_site_data`: `True` when the session/entry expired or was invalidated.
        """
        ctx = CallerContext.from_principal(caller_ctx)
        mid_norm = str(mission_id or "").strip()
        handle_norm = str(handle or "").strip()
        safe_fallback = handle_norm if handle_norm else str(handle or "")
        tid_norm = ctx.tid.strip().lower()
        oid_norm = ctx.oid.strip().lower()

        if not is_monitoring_triage_enabled():
            with self._lock:
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="monitoring-triage-disabled",
                )
            return safe_fallback, "monitoring-triage-disabled", False

        is_authorized = (
            ctx.is_person is True
            and ctx.idtyp != "app"
            and bool(tid_norm)
            and bool(oid_norm)
            and REQUIRED_DELEGATED_SCOPE in ctx.scp
            and bool(ctx.roles & ALLOWED_REHYDRATION_ROLES)
        )
        now = self._now()

        with self._lock:
            self._purge_expired_locked(now)
            session_invalidated = (tid_norm, oid_norm) in self._invalidated_sessions
            if not is_authorized:
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="unauthorized",
                )
                return safe_fallback, "unauthorized", session_invalidated

            if not _MISSION_ID_RE.fullmatch(mid_norm) or not _HANDLE_RE.fullmatch(handle_norm):
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="miss",
                )
                return safe_fallback, "miss", session_invalidated

            key = (tid_norm, oid_norm, mid_norm, handle_norm)
            entry = self._entries.get(key)
            if entry is not None:
                if entry.expires_at <= now:
                    del self._entries[key]
                    self._expired_keys[key] = now + self.ttl_seconds
                    self._append_audit_locked(
                        tid=tid_norm,
                        oid=oid_norm,
                        mission_id=mid_norm,
                        handle=handle_norm,
                        outcome="expired",
                    )
                    return safe_fallback, "expired", True
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="resolved",
                )
                return entry.raw_value, "resolved", False

            if key in self._expired_keys or session_invalidated:
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="expired",
                )
                return safe_fallback, "expired", True

            self._append_audit_locked(
                tid=tid_norm,
                oid=oid_norm,
                mission_id=mid_norm,
                handle=handle_norm,
                outcome="miss",
            )
            return safe_fallback, "miss", False

    def resolve(
        self,
        caller_ctx: Mapping[str, Any] | CallerContext | None,
        mission_id: str,
        handle: str,
    ) -> str:
        """Resolve an opaque handle to raw value if authorized & live, else return opaque `handle`."""
        value, _outcome, _clear = self.resolve_with_status(caller_ctx, mission_id, handle)
        return value

    def purge_session(self, tid: str, oid: str) -> int:
        """Immediately purge all volatile re-hydration mappings for `(tid, oid)` (logout / revocation)."""
        tid_norm = str(tid or "").strip().lower()
        oid_norm = str(oid or "").strip().lower()
        now = self._now()
        with self._lock:
            to_delete = [k for k in self._entries if k[0] == tid_norm and k[1] == oid_norm]
            for k in to_delete:
                del self._entries[k]
                self._expired_keys[k] = now + self.ttl_seconds
            if tid_norm or oid_norm:
                self._invalidated_sessions[(tid_norm, oid_norm)] = now + self.ttl_seconds
            return len(to_delete)

    def purge_all(self) -> int:
        """Immediately purge all volatile re-hydration mappings (e.g. `halt-all` or shutdown)."""
        now = self._now()
        with self._lock:
            count = len(self._entries)
            for k in list(self._entries.keys()):
                self._expired_keys[k] = now + self.ttl_seconds
                self._invalidated_sessions[(k[0], k[1])] = now + self.ttl_seconds
            self._entries.clear()
            return count


def make_rehydration_collector(
    store: VolatileRehydrationStore,
    *,
    tid: str,
    oid: str,
    mission_id: str,
    kinds: Iterable[str] = ("user",),
) -> Callable[[str, str, str], None]:
    """Build a server-side callback for `EgressChokepoint.filter_and_pseudonymize_rows`."""
    allowed_kinds = frozenset(str(k).strip().lower() for k in kinds)

    def _collect(kind: str, handle: str, raw_value: str) -> None:
        if str(kind).strip().lower() in allowed_kinds:
            store.register(tid, oid, mission_id, handle, raw_value)

    return _collect
