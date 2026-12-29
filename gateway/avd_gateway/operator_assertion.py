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
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from typing import Any
from urllib.parse import parse_qsl, urlencode

ASSERTION_HEADER = "X-Avd-Operator-Assertion"
CALLER_CLASSES = frozenset({"person", "harness"})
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


def _canonicalize_query(query: str) -> str:
    """Canonicalizes a URL query string deterministically, rejecting CR/LF/NUL."""
    _validate_field_no_crlf(query, label="query")
    raw = query.removeprefix("?")
    if not raw:
        return ""
    pairs = parse_qsl(raw, keep_blank_values=True)
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    return urlencode(pairs, doseq=True)


def _canonical_payload(
    *,
    version: str = "v1",
    kid: str,
    ts: int,
    nonce: str,
    tid: str,
    oid: str,
    method: str,
    path: str,
    idempotency_key: str,
    body: bytes,
    caller_class: str | None = None,
    query: str = "",
) -> bytes:
    if not isinstance(body, (bytes, bytearray)):
        raise OperatorAssertionError("body must be bytes")
    _validate_field_no_crlf(kid, label="kid")
    _validate_field_no_crlf(nonce, label="nonce")
    _validate_field_no_crlf(tid, label="tid")
    _validate_field_no_crlf(oid, label="oid")
    _validate_field_no_crlf(method, label="method")
    _validate_field_no_crlf(path, label="path")
    _validate_field_no_crlf(idempotency_key, label="idempotency_key")
    body_sha256 = hashlib.sha256(body).hexdigest()
    if version == "v1":
        payload = (
            f"v1\n{kid}\n{ts}\n{nonce}\n{tid}\n{oid}\n"
            f"{method.upper()}\n{path}\n{idempotency_key}\n{body_sha256}"
        )
        return payload.encode("utf-8")
    if version == "v2":
        if caller_class not in CALLER_CLASSES:
            raise OperatorAssertionError(f"caller_class must be one of {sorted(CALLER_CLASSES)}")
        canon_query = _canonicalize_query(query)
        payload = (
            f"v2\n{kid}\n{ts}\n{nonce}\n{tid}\n{oid}\n{caller_class}\n"
            f"{method.upper()}\n{path}\n{canon_query}\n{idempotency_key}\n{body_sha256}"
        )
        return payload.encode("utf-8")
    raise OperatorAssertionError(f"unsupported assertion version: {version!r}")


def derive_operator_hash(tid: str, oid: str, *, signing_key: str | None = None) -> str:
    """Derives a 32-hex (128-bit) domain-separated hash for a canonical UUID tenant/operator pair."""
    tid_norm = _validate_uuid(tid, label="tid", require_lower=False)
    oid_norm = _validate_uuid(oid, label="oid", require_lower=False)
    msg = f"avd-op-v1:{tid_norm}:{oid_norm}".encode()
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
    caller_class: str | None = None,
    query: str = "",
) -> str:
    """Signs a canonical v1 (caller_class=None) or v2 (caller_class in person|harness) operator assertion."""
    key_bytes = _validate_key(signing_key)
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise OperatorAssertionError("kid must match ^[A-Za-z0-9_-]{1,32}$")
    tid_norm = _validate_uuid(tid, label="tid", require_lower=False)
    oid_norm = _validate_uuid(oid, label="oid", require_lower=False)
    if caller_class is not None and caller_class not in CALLER_CLASSES:
        raise OperatorAssertionError(f"caller_class must be one of {sorted(CALLER_CLASSES)}")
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

    version = "v1" if caller_class is None else "v2"
    payload = _canonical_payload(
        version=version,
        kid=kid,
        ts=ts,
        nonce=nonce_val,
        tid=tid_norm,
        oid=oid_norm,
        method=method,
        path=path,
        idempotency_key=idempotency_key,
        body=body,
        caller_class=caller_class,
        query=query,
    )
    sig_hex = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    if version == "v1":
        header = f"v1:{kid}:{ts}:{nonce_val}:{tid_norm}:{oid_norm}:{sig_hex}"
    else:
        header = f"v2:{kid}:{ts}:{nonce_val}:{tid_norm}:{oid_norm}:{caller_class}:{sig_hex}"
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
    query: str = "",
    require_v2: bool = False,
    allowed_caller_classes: Mapping[str, AbstractSet[str]] | None = None,
) -> dict[str, str]:
    """Verifies a v1 or v2 operator assertion header.

    When require_v2=True, v1 headers are rejected unconditionally. For v1 (only when
    require_v2=False), caller_class is omitted from the returned dict so callers never
    silently assume 'person'.
    """
    if not isinstance(header, str) or not header:
        raise OperatorAssertionError("missing assertion header")
    if len(header) > MAX_HEADER_LEN:
        raise OperatorAssertionError(f"assertion header exceeds {MAX_HEADER_LEN} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in header):
        raise OperatorAssertionError("assertion header contains forbidden whitespace or control characters")

    parts = header.split(":")
    version = parts[0]
    caller_class: str | None = None
    if version == "v1":
        if require_v2:
            raise OperatorAssertionError("v2 assertion required")
        if len(parts) != 7:
            raise OperatorAssertionError("assertion header must be v1 with exact 7 colon-separated segments")
        _, kid, ts_str, nonce, tid, oid, sig_hex = parts
    elif version == "v2":
        if len(parts) != 8:
            raise OperatorAssertionError("assertion header must be v2 with exact 8 colon-separated segments")
        _, kid, ts_str, nonce, tid, oid, caller_class, sig_hex = parts
        if caller_class not in CALLER_CLASSES:
            raise OperatorAssertionError(f"caller_class must be one of {sorted(CALLER_CLASSES)}")
    else:
        raise OperatorAssertionError("assertion header must start with v1 or v2")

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

    if version == "v2" and allowed_caller_classes is not None:
        permitted = allowed_caller_classes.get(kid)
        if not permitted or caller_class not in permitted:
            raise OperatorAssertionError("caller_class forbidden for kid")

    if isinstance(max_skew_s, bool) or not isinstance(max_skew_s, int) or max_skew_s < 0:
        raise OperatorAssertionError("max_skew_s must be a non-negative integer")
    if now_ts is None:
        now = int(time.time())
    else:
        if isinstance(now_ts, bool) or not isinstance(now_ts, int) or now_ts < 0:
            raise OperatorAssertionError("now_ts must be a non-negative integer")
        now = now_ts

    payload = _canonical_payload(
        version=version,
        kid=kid,
        ts=ts,
        nonce=nonce,
        tid=tid,
        oid=oid,
        method=method,
        path=path,
        idempotency_key=idempotency_key,
        body=body,
        caller_class=caller_class,
        query=query,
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

    result = {"version": version, "kid": kid, "tid": tid, "oid": oid, "nonce": nonce, "ts": str(ts)}
    if version == "v2" and caller_class is not None:
        result["caller_class"] = caller_class
    return result
