# avd-swarm S1a agent API: encrypted <= 24h async identity vault (ADR 0082 Phase 2).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Encrypted <= 24h TTL async identity vault for unattended monitoring runs (`schedule` / `alert`).

Stores AES-256-GCM AEAD encrypted handle -> raw identifier records in an `EntityStore`
(`state` table `asyncvault` partition in hosted Mode B, `MemoryEntityStore` offline) with
AAD bound strictly to `tidHash|missionId|handle|expiresAtEpoch` (no `oidHash` at write time,
because unattended runs have no human operator `oid` when registering handles).

Plaintext UPNs, GUIDs, IPs, and hostnames never touch Table Storage, disk, audit logs, LLM
context, or external sinks. Fails closed when the 32-byte key is missing, `AVD_MONITORING_TRIAGE`
is disabled, TTL > 86,400s, or caller lacks human delegated `Mcp.Tools.Harness.Read` +
`Helpdesk`/`Triage` role authorization.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from avd_gateway.ledger import Conflict, EntityStore, MemoryEntityStore

MAX_TTL_SECONDS = 86_400
DEFAULT_TTL_SECONDS = MAX_TTL_SECONDS
CLOCK_SKEW_TOLERANCE_SECONDS = 30
MAX_PLAINTEXT_BYTES = 1_024
MAX_CIPHERTEXT_BYTES = 4_096
DEFAULT_MAX_AUDIT_ENTRIES = 2_000
ASYNC_VAULT_PARTITION = "asyncvault"
REVOKED_SESSION_PARTITION = "asyncvault-revoked"
REQUIRED_DELEGATED_SCOPE = "Mcp.Tools.Harness.Read"
ALLOWED_REHYDRATION_ROLES = frozenset({"Helpdesk", "Triage"})
MONITORING_TRIAGE_DISABLED_VALUES = frozenset({"0", "false", "off", "no", "disabled", "none"})

_HANDLE_RE = re.compile(r"\A(?:user|ip|host|pool|corr)_[0-9a-f]{12}\Z")
_MISSION_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z")
_HEX_KEY_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_TOKEN_SPLIT_RE = re.compile(r"[\s,]+")


class VaultKeyError(ValueError):
    """Raised when the 32-byte AES-256-GCM vault key or cipher backend is missing or malformed."""


def _load_aesgcm():
    """Lazy-load `AESGCM` so module import succeeds when optional `cryptography` is absent; fail closed on use."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise VaultKeyError("cryptography AESGCM backend is unavailable") from exc
    return AESGCM


def is_monitoring_triage_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return False when `AVD_MONITORING_TRIAGE` is explicitly disabled (`0`, `false`, `off`)."""
    source = env if env is not None else os.environ
    raw = source.get("AVD_MONITORING_TRIAGE")
    if raw is None:
        return True
    return str(raw).lstrip("\ufeff").strip().lower() not in MONITORING_TRIAGE_DISABLED_VALUES


def parse_vault_key(raw_key: bytes | str | None = None) -> bytes:
    """Parse and validate a 32-byte AES-256 key from raw bytes, 64-hex, or strict 32-byte base64."""
    candidate = os.environ.get("AVD_ASYNC_VAULT_KEY", "").strip() if raw_key is None else raw_key
    if isinstance(candidate, (bytes, bytearray)):
        key_bytes = bytes(candidate)
        if len(key_bytes) != 32:
            raise VaultKeyError("AVD_ASYNC_VAULT_KEY bytes must be exactly 32 bytes")
        if key_bytes == b"\x00" * 32:
            raise VaultKeyError("AVD_ASYNC_VAULT_KEY must not be all-zero bytes")
        return key_bytes
    if not isinstance(candidate, str):
        raise VaultKeyError("AVD_ASYNC_VAULT_KEY must be bytes or string")
    text = candidate.strip()
    if not text:
        raise VaultKeyError("AVD_ASYNC_VAULT_KEY is required")
    if _HEX_KEY_RE.fullmatch(text):
        key_bytes = bytes.fromhex(text)
        if key_bytes == b"\x00" * 32:
            raise VaultKeyError("AVD_ASYNC_VAULT_KEY must not be all-zero bytes")
        return key_bytes
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultKeyError("AVD_ASYNC_VAULT_KEY must be 64-hex or base64 decoding to 32 bytes") from exc
    if len(decoded) != 32:
        raise VaultKeyError("AVD_ASYNC_VAULT_KEY must decode to exactly 32 bytes")
    if decoded == b"\x00" * 32:
        raise VaultKeyError("AVD_ASYNC_VAULT_KEY must not be all-zero bytes")
    return decoded


def _hash_id(prefix: str, value: str) -> str:
    norm = str(value or "").strip().lower()
    if not norm:
        return f"{prefix}:none"
    return hashlib.sha256(f"avd-async-vault-{prefix}-v1:{norm}".encode()).hexdigest()[:16]


def _row_key(tid_hash: str, mission_id: str, handle: str) -> str:
    payload = json.dumps(["row", tid_hash, mission_id, handle], separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:40]


def _session_revocation_key(tid_hash: str, oid_hash: str) -> str:
    payload = json.dumps(["revoked", tid_hash, oid_hash], separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:40]


def _split_claim_tokens(raw: Any) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if isinstance(raw, (set, frozenset, list, tuple)):
        tokens: list[str] = []
        for item in raw:
            tokens.extend(t for t in _TOKEN_SPLIT_RE.split(str(item)) if t)
        return frozenset(tokens)
    return frozenset(t for t in _TOKEN_SPLIT_RE.split(str(raw)) if t)


@dataclass(frozen=True)
class CallerContext:
    """Verified delegated human caller context for interactive async re-hydration."""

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


def is_authorized_caller(caller_ctx: Mapping[str, Any] | CallerContext | None) -> bool:
    """Return True iff caller is a verified human with `Mcp.Tools.Harness.Read` and `Helpdesk`/`Triage`."""
    ctx = CallerContext.from_principal(caller_ctx)
    return (
        ctx.is_person is True
        and ctx.idtyp in ("user", "")
        and bool(ctx.tid.strip())
        and bool(ctx.oid.strip())
        and REQUIRED_DELEGATED_SCOPE in ctx.scp
        and bool(ctx.roles & ALLOWED_REHYDRATION_ROLES)
    )


class AsyncIdentityVault:
    """AES-256-GCM AEAD encrypted <= 24h async identity vault backed by an `EntityStore`."""

    def __init__(
        self,
        *,
        key: bytes | str | None = None,
        entity_store: EntityStore | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_audit_entries: int = DEFAULT_MAX_AUDIT_ENTRIES,
        now_fn: Callable[[], float] | None = None,
        audit_sink: Callable[[dict[str, str]], None] | None = None,
        aead_cipher: Any = None,
    ) -> None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (1 <= ttl_seconds <= MAX_TTL_SECONDS):
            raise ValueError(f"ttl_seconds must be an integer in [1, {MAX_TTL_SECONDS}]")
        if isinstance(max_audit_entries, bool) or not isinstance(max_audit_entries, int) or max_audit_entries <= 0:
            raise ValueError("max_audit_entries must be a positive integer")

        if aead_cipher is not None:
            self._cipher = aead_cipher
        else:
            key_bytes = parse_vault_key(key)
            self._cipher = _load_aesgcm()(key_bytes)

        self.ttl_seconds = ttl_seconds
        self._store: EntityStore = entity_store if entity_store is not None else MemoryEntityStore()
        self._now_fn = now_fn or time.time
        self._audit_sink = audit_sink
        self._lock = threading.RLock()
        self._expired_keys: dict[str, int] = {}
        self._invalidated_sessions: dict[tuple[str, str], int] = {}
        self._global_purged = False
        self._audit_log: deque[dict[str, str]] = deque(maxlen=max_audit_entries)

    def _now(self) -> int:
        return int(self._now_fn())

    @staticmethod
    def _utc_iso() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _aad(tid_hash: str, mission_id: str, handle: str, expires_at: int) -> bytes:
        # No oidHash in AAD: unattended schedule/alert runs have no human oid at write time.
        return f"{tid_hash}|{mission_id}|{handle}|{expires_at}".encode()

    def _purge_local_markers_locked(self, now: int) -> None:
        for k in [k for k, exp in self._expired_keys.items() if exp <= now]:
            del self._expired_keys[k]
        for k in [k for k, exp in self._invalidated_sessions.items() if exp <= now]:
            del self._invalidated_sessions[k]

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
            "missionHash": _hash_id("mission", mission_id),
            "handleHash": _hash_id("handle", handle),
            "outcome": outcome,
        }
        self._audit_log.append(entry)
        if self._audit_sink is not None:
            try:
                self._audit_sink(dict(entry))
            except Exception as exc:  # noqa: BLE001 - audit callback failures never break security checks
                _ = exc
        return dict(entry)

    def audit_entries(self) -> list[dict[str, str]]:
        """Return shallow copies of immutable audit records (hashed IDs only, zero raw PII)."""
        with self._lock:
            return [dict(item) for item in self._audit_log]

    def _upsert_entity(self, partition: str, row_key: str, entity: dict[str, object]) -> None:
        for _ in range(3):
            existing, etag = self._store.get(partition, row_key)
            op = "update" if existing is not None else "create"
            try:
                self._store.batch(partition, [(op, row_key, entity, etag)])
                return
            except Conflict:
                continue
        raise RuntimeError("async identity vault conflict during upsert")

    def _delete_entity(self, partition: str, row_key: str, etag: str | None) -> None:
        if etag is None:
            return
        try:
            self._store.batch(partition, [("delete", row_key, {}, etag)])
        except Conflict:
            pass

    def _is_session_revoked(self, tid_hash: str, oid_hash: str, now: int) -> bool:
        if self._global_purged:
            return True
        exp = self._invalidated_sessions.get((tid_hash, oid_hash))
        if exp is not None and exp > now:
            return True
        rev_rk = _session_revocation_key(tid_hash, oid_hash)
        ent, etag = self._store.get(REVOKED_SESSION_PARTITION, rev_rk)
        if ent is not None:
            rev_exp = int(ent.get("expiresAt", 0) or 0)
            if rev_exp > now:
                return True
            self._delete_entity(REVOKED_SESSION_PARTITION, rev_rk, etag)
        return False

    def register(
        self,
        tid: str,
        mission_id: str,
        handle: str,
        raw_value: str,
        *,
        ttl_seconds: int | None = None,
        oid: str = "",
    ) -> None:
        """Encrypt and store handle -> raw_value under AES-256-GCM with TTL <= 86400s."""
        if not is_monitoring_triage_enabled():
            return
        _ = oid  # Explicitly ignored for write-time AAD (unattended runs have no operator oid).
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= MAX_TTL_SECONDS):
            raise ValueError(f"ttl_seconds must be an integer in [1, {MAX_TTL_SECONDS}]")

        tid_norm = str(tid or "").strip().lower()
        mid_norm = str(mission_id or "").strip()
        handle_norm = str(handle or "").strip()
        raw_str = str(raw_value or "").strip()
        if not tid_norm:
            raise ValueError("tid is required for async identity vault registration")
        if not _MISSION_ID_RE.fullmatch(mid_norm):
            raise ValueError(f"Invalid mission_id {mission_id!r}")
        if not _HANDLE_RE.fullmatch(handle_norm):
            raise ValueError(f"Invalid opaque handle {handle!r}")
        if not raw_str:
            raise ValueError("raw_value must be non-empty")
        if len(raw_str.encode("utf-8")) > MAX_PLAINTEXT_BYTES:
            raise ValueError(f"raw_value exceeds max length of {MAX_PLAINTEXT_BYTES} bytes")

        now = self._now()
        expires_at = now + ttl
        tid_hash = _hash_id("tid", tid_norm)
        rk = _row_key(tid_hash, mid_norm, handle_norm)

        nonce = os.urandom(12)
        aad = self._aad(tid_hash, mid_norm, handle_norm, expires_at)
        plaintext = json.dumps(
            {
                "v": 1,
                "tidHash": tid_hash,
                "missionId": mid_norm,
                "handle": handle_norm,
                "expiresAt": expires_at,
                "rawValue": raw_str,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        ciphertext = self._cipher.encrypt(nonce, plaintext, aad)

        entity: dict[str, object] = {
            "tidHash": tid_hash,
            "missionId": mid_norm,
            "handle": handle_norm,
            "expiresAt": expires_at,
            "nonceB64": base64.b64encode(nonce).decode("ascii"),
            "ciphertextB64": base64.b64encode(ciphertext).decode("ascii"),
            "aadVersion": 1,
        }
        with self._lock:
            self._purge_local_markers_locked(now)
            self._upsert_entity(ASYNC_VAULT_PARTITION, rk, entity)
            self._expired_keys.pop(rk, None)
            self._global_purged = False

    def resolve_with_status(
        self,
        caller_ctx: Mapping[str, Any] | CallerContext | None,
        mission_id: str,
        handle: str,
    ) -> tuple[str, str, bool]:
        """Decrypt and return raw value only for authorized, unexpired human callers matching `(tid, missionId)`."""
        ctx = CallerContext.from_principal(caller_ctx)
        mid_norm = str(mission_id or "").strip()
        handle_norm = str(handle or "").strip()
        safe_fallback = handle_norm if handle_norm else str(handle or "")
        tid_norm = ctx.tid.strip().lower()
        oid_norm = ctx.oid.strip().lower()
        tid_hash = _hash_id("tid", tid_norm)
        oid_hash = _hash_id("oid", oid_norm)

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

        authorized = is_authorized_caller(ctx)
        now = self._now()

        with self._lock:
            self._purge_local_markers_locked(now)
            session_revoked = self._is_session_revoked(tid_hash, oid_hash, now)
            if not authorized:
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="unauthorized",
                )
                return safe_fallback, "unauthorized", session_revoked

            if not _MISSION_ID_RE.fullmatch(mid_norm) or not _HANDLE_RE.fullmatch(handle_norm):
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="miss",
                )
                return safe_fallback, "miss", session_revoked

            if session_revoked:
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="expired",
                )
                return safe_fallback, "expired", True

            rk = _row_key(tid_hash, mid_norm, handle_norm)
            ent, etag = self._store.get(ASYNC_VAULT_PARTITION, rk)
            if ent is None:
                if rk in self._expired_keys:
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

            try:
                expires_at = int(ent.get("expiresAt", 0) or 0)
            except (TypeError, ValueError):
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="decrypt-failed",
                )
                return safe_fallback, "decrypt-failed", False
            if expires_at <= now or (expires_at - now) > (MAX_TTL_SECONDS + CLOCK_SKEW_TOLERANCE_SECONDS):
                self._delete_entity(ASYNC_VAULT_PARTITION, rk, etag)
                self._expired_keys[rk] = now + MAX_TTL_SECONDS
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="expired",
                )
                return safe_fallback, "expired", True

            if str(ent.get("tidHash") or "") != tid_hash:
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="miss",
                )
                return safe_fallback, "miss", False

            try:
                nonce_b64 = str(ent.get("nonceB64") or "")
                ct_b64 = str(ent.get("ciphertextB64") or "")
                if len(nonce_b64) > 32 or len(ct_b64) > MAX_CIPHERTEXT_BYTES:
                    raise ValueError("stored ciphertext exceeds size bounds")
                nonce = base64.b64decode(nonce_b64, validate=True)
                ciphertext = base64.b64decode(ct_b64, validate=True)
                if len(nonce) != 12 or len(ciphertext) < 16:
                    raise ValueError("invalid AEAD nonce or tag length")
                aad = self._aad(tid_hash, mid_norm, handle_norm, expires_at)
                plaintext = self._cipher.decrypt(nonce, ciphertext, aad)
                decoded = json.loads(plaintext.decode("utf-8"))
                if (
                    not isinstance(decoded, dict)
                    or decoded.get("tidHash") != tid_hash
                    or decoded.get("missionId") != mid_norm
                    or decoded.get("handle") != handle_norm
                    or int(decoded.get("expiresAt", 0)) != expires_at
                    or not isinstance(decoded.get("rawValue"), str)
                    or not decoded["rawValue"]
                ):
                    raise ValueError("decrypted payload mismatch")
                raw_val = decoded["rawValue"]
            except Exception as exc:  # noqa: BLE001 - fail closed on any AEAD/JSON integrity failure
                _ = exc
                self._append_audit_locked(
                    tid=tid_norm,
                    oid=oid_norm,
                    mission_id=mid_norm,
                    handle=handle_norm,
                    outcome="decrypt-failed",
                )
                return safe_fallback, "decrypt-failed", False

            self._append_audit_locked(
                tid=tid_norm,
                oid=oid_norm,
                mission_id=mid_norm,
                handle=handle_norm,
                outcome="resolved",
            )
            return raw_val, "resolved", False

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
        """Revoke caller session `(tid, oid)` and optionally purge tenant entries when `oid` is empty."""
        tid_norm = str(tid or "").strip().lower()
        oid_norm = str(oid or "").strip().lower()
        tid_hash = _hash_id("tid", tid_norm)
        oid_hash = _hash_id("oid", oid_norm)
        now = self._now()
        exp_until = now + MAX_TTL_SECONDS
        deleted = 0
        with self._lock:
            if tid_norm and oid_norm:
                self._invalidated_sessions[(tid_hash, oid_hash)] = exp_until
                rev_rk = _session_revocation_key(tid_hash, oid_hash)
                self._upsert_entity(
                    REVOKED_SESSION_PARTITION,
                    rev_rk,
                    {"tidHash": tid_hash, "oidHash": oid_hash, "expiresAt": exp_until},
                )
            elif tid_norm:
                rows = self._store.query(ASYNC_VAULT_PARTITION)
                to_del = [(rk, etag) for rk, ent, etag in rows if ent.get("tidHash") == tid_hash]
                for rk, etag in to_del:
                    self._delete_entity(ASYNC_VAULT_PARTITION, rk, etag)
                    self._expired_keys[rk] = exp_until
                    deleted += 1
        return deleted

    def purge_all(self) -> int:
        """Immediately purge all encrypted async identity vault records (e.g. `halt-all`)."""
        now = self._now()
        exp_until = now + MAX_TTL_SECONDS
        deleted = 0
        with self._lock:
            rows = self._store.query(ASYNC_VAULT_PARTITION)
            for idx in range(0, len(rows), 100):
                chunk = rows[idx : idx + 100]
                ops = [("delete", rk, {}, etag) for rk, _ent, etag in chunk]
                try:
                    self._store.batch(ASYNC_VAULT_PARTITION, ops)
                    deleted += len(chunk)
                except Conflict:
                    for rk, _ent, etag in chunk:
                        self._delete_entity(ASYNC_VAULT_PARTITION, rk, etag)
                        deleted += 1
                for rk, _ent, _etag in chunk:
                    self._expired_keys[rk] = exp_until
            self._global_purged = True
        return deleted


def make_rehydration_collector(
    vault: AsyncIdentityVault,
    *,
    tid: str,
    mission_id: str,
    ttl_seconds: int | None = None,
    kinds: Iterable[str] = ("user",),
) -> Callable[[str, str, str], None]:
    """Build a server-side callback for unattended runs to register handles in `AsyncIdentityVault`."""
    allowed_kinds = frozenset(str(k).strip().lower() for k in kinds)

    def _collect(kind: str, handle: str, raw_value: str) -> None:
        if str(kind).strip().lower() in allowed_kinds:
            vault.register(tid, mission_id, handle, raw_value, ttl_seconds=ttl_seconds)

    return _collect
