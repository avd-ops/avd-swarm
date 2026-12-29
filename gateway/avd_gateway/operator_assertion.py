# avd-swarm gateway: HMAC-SHA256 operator identity assertion and hashing. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Signed operator-assertion header and domain-separated operator hashing (ADR 0073 §3.3 Group B #3, #4).

Pure standard library (zero Azure/Table dependencies) so callers across gateway/, buddy/, and offline
unit tests can import it without extra packages.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from typing import Any

ASSERTION_HEADER = "X-Avd-Operator-Assertion"
MAX_HEADER_LEN = 512
MAX_SKEW_SECONDS = 60
MIN_KEY_BYTES = 32

_KID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_TS_RE = re.compile(r"^[0-9]+$")
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_SIG_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID_LOWER_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class OperatorAssertionError(ValueError):
    """Raised when an operator assertion or key material fails strict validation."""


def _validate_key(signing_key: str, *, label: str = "signing_key") -> bytes:
    if not isinstance(signing_key, str):
        raise OperatorAssertionError(f"{label} must be a string")
    raw = signing_key.encode("utf-8")
    if len(raw) < MIN_KEY_BYTES:
        raise OperatorAssertionError(f"{label} must be at least {MIN_KEY_BYTES} UTF-8 bytes")
    return raw


def _validate_uuid(value: str, *, label: str, require_lower: bool) -> str:
    if not isinstance(value, str) or not value:
        raise OperatorAssertionError(f"{label} must be a non-empty canonical UUID")
    candidate = value if require_lower else value.lower()
    if not _UUID_LOWER_RE.fullmatch(candidate):
        raise OperatorAssertionError(f"{label} must be a canonical lowercase UUID")
    return candidate


def _validate_field_no_crlf(value: str, *, label: str) -> str:
    if not isinstance(value, str):
        raise OperatorAssertionError(f"{label} must be a string")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise OperatorAssertionError(f"{label} must not contain CR, LF, or NUL characters")
    return value


def _canonical_payload(
    *,
    kid: str,
    ts: int,
    nonce: str,
    tid: str,
    oid: str,
    method: str,
    path: str,
    idempotency_key: str,
    body: bytes,
) -> bytes:
    if not isinstance(body, (bytes, bytearray)):
        raise OperatorAssertionError("body must be bytes")
    _validate_field_no_crlf(method, label="method")
    _validate_field_no_crlf(path, label="path")
    _validate_field_no_crlf(idempotency_key, label="idempotency_key")
    body_sha256 = hashlib.sha256(body).hexdigest()
    payload = (
        f"v1\n{kid}\n{ts}\n{nonce}\n{tid}\n{oid}\n"
        f"{method.upper()}\n{path}\n{idempotency_key}\n{body_sha256}"
    )
    return payload.encode("utf-8")


def derive_operator_hash(tid: str, oid: str, *, signing_key: str | None = None) -> str:
    """Derives a 32-hex (128-bit) domain-separated hash for a canonical UUID tenant/operator pair."""
    tid_norm = _validate_uuid(tid, label="tid", require_lower=False)
    oid_norm = _validate_uuid(oid, label="oid", require_lower=False)
    msg = f"avd-op-v1:{tid_norm}:{oid_norm}".encode("utf-8")
    if signing_key is not None:
        key_bytes = _validate_key(signing_key)
        return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()[:32]
    return hashlib.sha256(msg).hexdigest()[:32]


def sign_assertion(
    *,
    signing_key: str,
    kid: str,
    tid: str,
    oid: str,
    method: str,
    path: str,
    idempotency_key: str,
    body: bytes = b"",
    now_ts: int | None = None,
    nonce: str | None = None,
) -> str:
    """Signs a canonical v1 operator assertion header value."""
    key_bytes = _validate_key(signing_key)
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise OperatorAssertionError("kid must match ^[A-Za-z0-9_-]{1,32}$")
    tid_norm = _validate_uuid(tid, label="tid", require_lower=False)
    oid_norm = _validate_uuid(oid, label="oid", require_lower=False)
    if now_ts is None:
        ts = int(time.time())
    else:
        if isinstance(now_ts, bool) or not isinstance(now_ts, int) or now_ts < 0:
            raise OperatorAssertionError("now_ts must be a non-negative integer")
        ts = now_ts
    if nonce is None:
        nonce_val = secrets.token_hex(16)
    else:
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            raise OperatorAssertionError("nonce must be 32 lowercase hex characters")
        nonce_val = nonce

    payload = _canonical_payload(
        kid=kid,
        ts=ts,
        nonce=nonce_val,
        tid=tid_norm,
        oid=oid_norm,
        method=method,
        path=path,
        idempotency_key=idempotency_key,
        body=body,
    )
    sig_hex = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    header = f"v1:{kid}:{ts}:{nonce_val}:{tid_norm}:{oid_norm}:{sig_hex}"
    if len(header) > MAX_HEADER_LEN:
        raise OperatorAssertionError(f"assertion header exceeds {MAX_HEADER_LEN} characters")
    return header


class MemoryNonceStore:
    """Thread-safe bounded replay cache. Purges expired nonces and fails closed when full."""

    def __init__(self, max_entries: int = 10000, ttl_seconds: int = 180) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}

    def _purge_expired(self, now: int) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for k in expired:
            del self._seen[k]

    def check_and_record(self, nonce: str, *, now_ts: int | None = None) -> bool:
        """Records nonce if unseen and capacity allows; returns False on replay or when full."""
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            return False
        now = int(time.time()) if now_ts is None else int(now_ts)
        with self._lock:
            self._purge_expired(now)
            if nonce in self._seen:
                return False
            if len(self._seen) >= self.max_entries:
                return False
            self._seen[nonce] = now + self.ttl_seconds
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


def verify_assertion(
    header: str,
    *,
    key_ring: dict[str, str],
    method: str,
    path: str,
    idempotency_key: str,
    body: bytes = b"",
    now_ts: int | None = None,
    max_skew_s: int = MAX_SKEW_SECONDS,
    nonce_store: Any = None,
) -> dict[str, str]:
    """Verifies a v1 operator assertion header and returns {kid, tid, oid, nonce, ts}."""
    if not isinstance(header, str) or not header:
        raise OperatorAssertionError("missing assertion header")
    if len(header) > MAX_HEADER_LEN:
        raise OperatorAssertionError(f"assertion header exceeds {MAX_HEADER_LEN} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in header):
        raise OperatorAssertionError("assertion header contains forbidden whitespace or control characters")

    parts = header.split(":")
    if len(parts) != 7 or parts[0] != "v1":
        raise OperatorAssertionError("assertion header must be v1 with exact 7 colon-separated segments")
    _, kid, ts_str, nonce, tid, oid, sig_hex = parts

    if not _KID_RE.fullmatch(kid):
        raise OperatorAssertionError("invalid kid format")
    if not _TS_RE.fullmatch(ts_str):
        raise OperatorAssertionError("invalid timestamp format")
    ts = int(ts_str)
    if not _NONCE_RE.fullmatch(nonce):
        raise OperatorAssertionError("invalid nonce format")
    _validate_uuid(tid, label="tid", require_lower=True)
    _validate_uuid(oid, label="oid", require_lower=True)
    if not _SIG_RE.fullmatch(sig_hex):
        raise OperatorAssertionError("invalid signature format")

    if not isinstance(key_ring, dict) or kid not in key_ring:
        raise OperatorAssertionError("unknown assertion signing key id")
    key_bytes = _validate_key(key_ring[kid], label=f"key_ring[{kid!r}]")

    if isinstance(max_skew_s, bool) or not isinstance(max_skew_s, int) or max_skew_s < 0:
        raise OperatorAssertionError("max_skew_s must be a non-negative integer")
    if now_ts is None:
        now = int(time.time())
    else:
        if isinstance(now_ts, bool) or not isinstance(now_ts, int) or now_ts < 0:
            raise OperatorAssertionError("now_ts must be a non-negative integer")
        now = now_ts

    payload = _canonical_payload(
        kid=kid,
        ts=ts,
        nonce=nonce,
        tid=tid,
        oid=oid,
        method=method,
        path=path,
        idempotency_key=idempotency_key,
        body=body,
    )
    expected_digest = hmac.new(key_bytes, payload, hashlib.sha256).digest()
    supplied_digest = bytes.fromhex(sig_hex)
    if not hmac.compare_digest(expected_digest, supplied_digest):
        raise OperatorAssertionError("assertion signature mismatch")

    if abs(now - ts) > max_skew_s:
        raise OperatorAssertionError("assertion timestamp outside allowed skew")

    if nonce_store is not None:
        accepted = nonce_store.check_and_record(nonce, now_ts=now)
        if not accepted:
            raise OperatorAssertionError("assertion nonce replayed or nonce store full")

    return {"kid": kid, "tid": tid, "oid": oid, "nonce": nonce, "ts": str(ts)}
