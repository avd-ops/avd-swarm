# avd-swarm S1a agent API: persistent Mode B mission store, job store, and rate limiter. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Persistent Mode B MissionStore (Azure Blob gzipped JSON via httpx REST + state Table) and
size-safe JobStore (Azure Tables <= 48 KiB trace window + persisted idempotency cache).

Zero new third-party dependencies: uses existing pinned httpx + azure-identity + stdlib gzip/xml.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import logging
import re
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from email.utils import formatdate
from pathlib import Path
from typing import Any

try:
    import httpx
except ImportError:  # pragma: no cover - optional for offline stdlib unit tests with mock client
    httpx = None  # type: ignore[assignment]

_MCP_SERVER_DIR = Path(__file__).resolve().parents[3] / "mcp_server"
if _MCP_SERVER_DIR.is_dir() and str(_MCP_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_MCP_SERVER_DIR))

from avd_gateway.ledger import Conflict
from avd_gateway.operator_assertion import OperatorAssertionError, derive_operator_hash
from avd_swarm_mcp.contracts import ArtifactSchemaRegistry
from avd_swarm_mcp.egress import EgressChokepoint
from avd_swarm_mcp.mission_overview import (
    MISSION_OVERVIEW_SCHEMA,
    WINDOWS_RESERVED_RE,
    build_mission_overview_envelope,
)

GLOBAL_MISSIONS_CAP_BYTES = 512 * 1024 * 1024
PER_OPERATOR_CAP_BYTES = 10 * 1024 * 1024
MISSION_TTL_DAYS = 90
MISSION_TTL_SECONDS = MISSION_TTL_DAYS * 86400
MAX_GZIP_DECOMPRESSED_BYTES = 128 * 1024
MAX_TRACE_JSON_BYTES = 48 * 1024
MAX_FEEDBACK_ITEMS = 50
MAX_FEEDBACK_REASON_CHARS = 500
MAX_EXPORT_BYTES = 2 * 1024 * 1024
STALE_RUNNING_JOB_S = 120
AZURE_STORAGE_SCOPE = "https://storage.azure.com/.default"
BLOB_API_VERSION = "2023-11-03"
MISSION_META_PARTITION = "missions-meta"
MISSION_INDEX_PARTITION = "missions-idx"
JOBS_PARTITION = "jobs"
IDEM_PARTITION = "idem"

MISSION_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{22,128}\Z")
BLOB_ENDPOINT_RE = re.compile(r"\Ahttps://[a-z0-9]{3,24}\.blob\.core\.windows\.net(?:/.*)?\Z")
CONTAINER_NAME_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])\Z")
_STRIP_PUBLIC_KEYS = frozenset({"tenantId", "operatorOid", "operatorHash"})
_VALID_RATINGS = frozenset({"up", "down"})


class MissionStoreError(RuntimeError):
    """Base error for persistent mission store failures."""


class MissionValidationError(ValueError):
    """Raised when a mission ID or feedback payload fails strict validation."""


class MissionStorageCapError(MissionStoreError):
    """Raised when the global 512 MiB mission store cap would be exceeded (maps to HTTP 507)."""


def utc_now_iso(now_ts: float | None = None) -> str:
    ts = time.time() if now_ts is None else now_ts
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(value: str) -> float:
    if not isinstance(value, str) or not value:
        return 0.0
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return 0.0


def validate_mission_id(raw_id: str) -> str:
    """Decode-before-validate missionId: rejects double encoding, traversal, and Windows device names."""
    if not isinstance(raw_id, str) or not raw_id:
        raise MissionValidationError("mission_id must be a non-empty string")
    if "\r" in raw_id or "\n" in raw_id or "\x00" in raw_id:
        raise MissionValidationError("mission_id contains forbidden control characters")
    decoded = urllib.parse.unquote(raw_id)
    if urllib.parse.unquote(decoded) != decoded:
        raise MissionValidationError("mission_id must not be double-encoded")
    if "/" in decoded or "\\" in decoded or ".." in decoded or "?" in decoded or "#" in decoded:
        raise MissionValidationError("mission_id contains forbidden path characters")
    if not MISSION_ID_RE.fullmatch(decoded):
        raise MissionValidationError("mission_id must match ^[A-Za-z0-9_-]{22,128}$")
    if WINDOWS_RESERVED_RE.match(decoded):
        raise MissionValidationError("mission_id must not be a Windows reserved device name")
    return decoded


def validate_blob_endpoint(endpoint: str) -> str:
    cleaned = (endpoint or "").strip().rstrip("/")
    if not BLOB_ENDPOINT_RE.fullmatch(cleaned):
        raise MissionStoreError("MISSIONS_BLOB_ENDPOINT must match https://<account>.blob.core.windows.net")
    return cleaned


def validate_container_name(name: str) -> str:
    cleaned = (name or "").strip()
    if not CONTAINER_NAME_RE.fullmatch(cleaned):
        raise MissionStoreError("MISSIONS_BLOB_CONTAINER is not a valid Azure Blob container name")
    return cleaned


def compute_etag(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return f'"sha256:{hashlib.sha256(raw).hexdigest()[:32]}"'


def etag_matches(if_none_match: str, etag: str) -> bool:
    if not if_none_match or not etag:
        return False
    if len(if_none_match) > 256 or "\r" in if_none_match or "\n" in if_none_match:
        return False
    candidates = [part.strip() for part in if_none_match.split(",") if part.strip()]
    return "*" in candidates or etag in candidates


def _default_egress(repo_root: Path | None = None) -> EgressChokepoint:
    return EgressChokepoint(egress_mode="redacted", repo_root=repo_root)


def _redact_nested(value: Any, egress: EgressChokepoint) -> Any:
    if isinstance(value, str):
        return egress.scrub_string(value)
    if isinstance(value, list):
        return [_redact_nested(item, egress) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_nested(v, egress) for k, v in value.items()}
    return value


def redact_mission_payload(
    envelope: dict[str, Any],
    feedback: list[dict[str, Any]] | None = None,
    *,
    egress: EgressChokepoint | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Redacts envelope and feedback[] strictly while leaving server-side ownership metadata untouched."""
    scrubber = egress or _default_egress()
    safe_env = _redact_nested(envelope, scrubber)
    safe_fb: list[dict[str, Any]] = []
    for item in (feedback or [])[:MAX_FEEDBACK_ITEMS]:
        if not isinstance(item, dict):
            continue
        rating = str(item.get("rating", "")).strip()
        if rating not in _VALID_RATINGS:
            continue
        reason_raw = str(item.get("reason", "") or "")[:MAX_FEEDBACK_REASON_CHARS]
        safe_fb.append({
            "rating": rating,
            "reason": scrubber.scrub_string(reason_raw),
            "createdUtc": str(item.get("createdUtc", "")),
        })
    return safe_env, safe_fb


def strip_public_record(record: dict[str, Any], *, egress: EgressChokepoint | None = None) -> dict[str, Any]:
    """Returns a client-safe mission payload with tenantId/operatorOid/operatorHash strictly stripped."""
    safe_env, safe_fb = redact_mission_payload(
        record.get("envelope") or {},
        record.get("feedback") or [],
        egress=egress,
    )
    out = {
        "missionId": str(record.get("missionId", "")),
        "createdUtc": str(record.get("createdUtc", "")),
        "updatedUtc": str(record.get("updatedUtc", "")),
        "envelope": safe_env,
        "feedback": safe_fb,
    }
    for forbidden in _STRIP_PUBLIC_KEYS:
        out.pop(forbidden, None)
    return out


def validate_feedback_input(body: dict[str, Any]) -> tuple[str, str]:
    if not isinstance(body, dict):
        raise MissionValidationError("feedback body must be a JSON object")
    unknown = sorted(set(body.keys()) - {"rating", "reason"})
    if unknown:
        raise MissionValidationError(f"unknown feedback field(s): {', '.join(unknown)}")
    rating = body.get("rating")
    if not isinstance(rating, str) or rating not in _VALID_RATINGS:
        raise MissionValidationError("rating must be 'up' or 'down'")
    reason = body.get("reason", "")
    if reason is None:
        reason = ""
    if not isinstance(reason, str):
        raise MissionValidationError("reason must be a string")
    if len(reason) > MAX_FEEDBACK_REASON_CHARS:
        raise MissionValidationError(f"reason exceeds {MAX_FEEDBACK_REASON_CHARS} characters")
    return rating, reason


def compress_record(record: dict[str, Any]) -> bytes:
    raw = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(raw)
    return buf.getvalue()


def decompress_record(data: bytes, *, max_bytes: int = MAX_GZIP_DECOMPRESSED_BYTES) -> dict[str, Any]:
    """Streaming gzip decompression with strict byte cap to reject gzip bombs."""
    chunks: list[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
            while True:
                piece = gz.read(8192)
                if not piece:
                    break
                total += len(piece)
                if total > max_bytes:
                    raise MissionStoreError(f"decompressed mission blob exceeds {max_bytes} bytes")
                chunks.append(piece)
        parsed = json.loads(b"".join(chunks).decode("utf-8"))
    except MissionStoreError:
        raise
    except Exception as exc:
        raise MissionStoreError(f"corrupt gzipped mission blob: {type(exc).__name__}") from exc
    if not isinstance(parsed, dict):
        raise MissionStoreError("mission blob root must be a JSON object")
    return parsed


def _ownership_matches(record: dict[str, Any], tid: str, oid: str) -> bool:
    """Strict (tid, oid) equality and legacy fail-closed check."""
    rec_tid = str(record.get("tenantId") or "").strip().lower()
    rec_oid = str(record.get("operatorOid") or "").strip().lower()
    rec_hash = str(record.get("operatorHash") or "").strip().lower()
    if not rec_tid or not rec_oid or not rec_hash:
        return False
    want_tid = (tid or "").strip().lower()
    want_oid = (oid or "").strip().lower()
    if not want_tid or not want_oid:
        return False
    try:
        want_hash = derive_operator_hash(want_tid, want_oid)
    except OperatorAssertionError:
        return False
    return rec_tid == want_tid and rec_oid == want_oid and rec_hash == want_hash


def format_jsonl_line(obj: dict[str, Any]) -> str:
    """Strict single-line JSONL escaping (escapes U+2028/U+2029/CR/LF safely)."""
    line = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return line.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").replace("\r", "\\r").replace("\n", "\\n")


def _extract_mission_id_from_envelope(envelope: dict[str, Any], fallback: str = "") -> str:
    if isinstance(envelope.get("missionId"), str) and envelope["missionId"]:
        return validate_mission_id(envelope["missionId"])
    payload = envelope.get("payload")
    if isinstance(payload, dict) and isinstance(payload.get("missionId"), str) and payload["missionId"]:
        return validate_mission_id(payload["missionId"])
    if fallback:
        return validate_mission_id(fallback)
    raise MissionValidationError("envelope missing missionId")


class SlidingWindowRateLimiter:
    """LRU-bounded per-key sliding-window rate limiter with optional global cap."""

    def __init__(
        self,
        *,
        max_requests: int,
        window_seconds: float = 60.0,
        max_keys: int = 4096,
        global_max_requests: int | None = None,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = float(window_seconds)
        self.max_keys = max(1, int(max_keys))
        self.global_max_requests = int(global_max_requests) if global_max_requests is not None else None
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._global: deque[float] = deque()

    def allow(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_seconds

        if self.global_max_requests is not None:
            while self._global and self._global[0] <= cutoff:
                self._global.popleft()
            if len(self._global) >= self.global_max_requests:
                retry = max(1, int(self.window_seconds - (ts - self._global[0])) + 1)
                return False, retry

        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= self.max_keys:
                self._buckets.popitem(last=False)
            bucket = deque()
            self._buckets[key] = bucket
        else:
            self._buckets.move_to_end(key)

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            retry = max(1, int(self.window_seconds - (ts - bucket[0])) + 1)
            return False, retry

        bucket.append(ts)
        if self.global_max_requests is not None:
            self._global.append(ts)
        return True, 0


def purge_expired_table_rows(
    store: Any,
    partition: str,
    *,
    ttl_seconds: int = MISSION_TTL_SECONDS,
    now_ts: float | None = None,
    expiry_field: str = "expiresAt",
) -> int:
    """Deletes expired rows in a TableEntityStore / MemoryEntityStore partition. Returns count removed."""
    now = time.time() if now_ts is None else float(now_ts)
    removed = 0
    for row_key, ent, etag in list(store.query(partition)):
        raw_exp = ent.get(expiry_field)
        expired = False
        if isinstance(raw_exp, (int, float)) and raw_exp > 0:
            expired = float(raw_exp) <= now
        elif isinstance(ent.get("updatedUtc"), str):
            created = parse_utc_iso(str(ent.get("updatedUtc")))
            expired = created > 0 and (now - created) > ttl_seconds
        if expired:
            try:
                store.batch(partition, [("delete", row_key, {}, etag)])
                removed += 1
            except Conflict:
                continue
    return removed


class MemoryMissionStore:
    """Offline in-memory MissionStore implementing full caps, TTL, redaction, and ownership rules."""

    def __init__(
        self,
        *,
        global_cap_bytes: int = GLOBAL_MISSIONS_CAP_BYTES,
        per_operator_cap_bytes: int = PER_OPERATOR_CAP_BYTES,
        ttl_seconds: int = MISSION_TTL_SECONDS,
        repo_root: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.global_cap_bytes = int(global_cap_bytes)
        self.per_operator_cap_bytes = int(per_operator_cap_bytes)
        self.ttl_seconds = int(ttl_seconds)
        self.egress = _default_egress(repo_root)
        self._clock = clock
        self._lock = asyncio.Lock()
        self._blobs: dict[str, bytes] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self.global_bytes: int = 0
        self.op_bytes: dict[str, int] = {}

    def _blob_path(self, op_hash: str, mission_id: str) -> str:
        return f"{op_hash}/{mission_id}.json.gz"

    def _reconcile_unlocked(self) -> None:
        total = 0
        per_op: dict[str, int] = {}
        for path, raw in list(self._blobs.items()):
            size = len(raw)
            total += size
            op_hash = path.split("/", 1)[0]
            per_op[op_hash] = per_op.get(op_hash, 0) + size
        self.global_bytes = total
        self.op_bytes = per_op

    async def reconcile_usage(self) -> tuple[int, dict[str, int]]:
        async with self._lock:
            self._reconcile_unlocked()
            return self.global_bytes, dict(self.op_bytes)

    def _delete_unlocked(self, path: str) -> None:
        raw = self._blobs.pop(path, None)
        self._meta.pop(path, None)
        if raw is not None:
            size = len(raw)
            op_hash = path.split("/", 1)[0]
            self.global_bytes = max(0, self.global_bytes - size)
            new_op = max(0, self.op_bytes.get(op_hash, 0) - size)
            if new_op == 0:
                self.op_bytes.pop(op_hash, None)
            else:
                self.op_bytes[op_hash] = new_op

    def _prune_operator_unlocked(self, op_hash: str, incoming_bytes: int) -> None:
        while self.op_bytes.get(op_hash, 0) + incoming_bytes > self.per_operator_cap_bytes:
            candidates = [
                (meta["updatedTs"], path)
                for path, meta in self._meta.items()
                if meta["opHash"] == op_hash
            ]
            if not candidates:
                break
            candidates.sort()
            self._delete_unlocked(candidates[0][1])

    async def save_mission(
        self,
        *,
        tid: str,
        oid: str,
        envelope: dict[str, Any],
        mission_id: str | None = None,
        feedback: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        mid = _extract_mission_id_from_envelope(envelope, fallback=mission_id or "")
        op_hash = derive_operator_hash(tid, oid)
        now = self._clock()
        now_iso = utc_now_iso(now)
        safe_env, safe_fb = redact_mission_payload(envelope, feedback, egress=self.egress)
        path = self._blob_path(op_hash, mid)

        async with self._lock:
            existing_raw = self._blobs.get(path)
            existing_created = now_iso
            existing_fb = safe_fb
            if existing_raw is not None:
                try:
                    existing_rec = decompress_record(existing_raw)
                    existing_created = str(existing_rec.get("createdUtc") or now_iso)
                    if feedback is None:
                        _, existing_fb = redact_mission_payload({}, existing_rec.get("feedback") or [], egress=self.egress)
                except MissionStoreError:
                    pass

            record = {
                "tenantId": tid.strip().lower(),
                "operatorOid": oid.strip().lower(),
                "operatorHash": op_hash,
                "missionId": mid,
                "createdUtc": existing_created,
                "updatedUtc": now_iso,
                "envelope": safe_env,
                "feedback": existing_fb,
            }
            compressed = compress_record(record)
            delta = len(compressed) - (len(existing_raw) if existing_raw is not None else 0)
            self._prune_operator_unlocked(op_hash, max(0, delta))
            if self.global_bytes + max(0, delta) > self.global_cap_bytes:
                self._reconcile_unlocked()
                if self.global_bytes + max(0, delta) > self.global_cap_bytes:
                    raise MissionStorageCapError("missions_storage_cap_reached")

            self._blobs[path] = compressed
            self._meta[path] = {
                "opHash": op_hash,
                "missionId": mid,
                "size": len(compressed),
                "updatedTs": now,
                "createdTs": parse_utc_iso(existing_created) or now,
            }
            self.global_bytes = max(0, self.global_bytes + delta)
            self.op_bytes[op_hash] = max(0, self.op_bytes.get(op_hash, 0) + delta)

        return strip_public_record(record, egress=self.egress)

    async def get_mission(self, mission_id: str, *, tid: str, oid: str) -> dict[str, Any] | None:
        mid = validate_mission_id(mission_id)
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return None
        path = self._blob_path(op_hash, mid)
        now = self._clock()
        async with self._lock:
            raw = self._blobs.get(path)
            if raw is None:
                return None
            record = decompress_record(raw)
            created_ts = parse_utc_iso(str(record.get("createdUtc") or ""))
            if created_ts <= 0 or (now - created_ts) > self.ttl_seconds:
                self._delete_unlocked(path)
                return None
            if not _ownership_matches(record, tid, oid):
                return None
            return strip_public_record(record, egress=self.egress)

    async def get_latest_mission(self, *, tid: str, oid: str) -> dict[str, Any] | None:
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return None
        now = self._clock()
        async with self._lock:
            candidates = [
                (meta["updatedTs"], path, meta["missionId"])
                for path, meta in self._meta.items()
                if meta["opHash"] == op_hash
            ]
            candidates.sort(reverse=True)
            for _, path, _ in candidates:
                raw = self._blobs.get(path)
                if raw is None:
                    continue
                record = decompress_record(raw)
                created_ts = parse_utc_iso(str(record.get("createdUtc") or ""))
                if created_ts <= 0 or (now - created_ts) > self.ttl_seconds:
                    self._delete_unlocked(path)
                    continue
                if _ownership_matches(record, tid, oid):
                    return strip_public_record(record, egress=self.egress)
        return None

    async def record_feedback(
        self,
        mission_id: str,
        *,
        tid: str,
        oid: str,
        rating: str,
        reason: str = "",
    ) -> dict[str, Any] | None:
        validate_feedback_input({"rating": rating, "reason": reason})
        mid = validate_mission_id(mission_id)
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return None
        path = self._blob_path(op_hash, mid)
        now = self._clock()
        async with self._lock:
            raw = self._blobs.get(path)
            if raw is None:
                return None
            record = decompress_record(raw)
            created_ts = parse_utc_iso(str(record.get("createdUtc") or ""))
            if created_ts <= 0 or (now - created_ts) > self.ttl_seconds:
                self._delete_unlocked(path)
                return None
            if not _ownership_matches(record, tid, oid):
                return None
            safe_reason = self.egress.scrub_string(reason[:MAX_FEEDBACK_REASON_CHARS])
            fb = list(record.get("feedback") or [])
            fb.append({"rating": rating, "reason": safe_reason, "createdUtc": utc_now_iso(now)})
            fb = fb[-MAX_FEEDBACK_ITEMS:]
            record["feedback"] = fb
            record["updatedUtc"] = utc_now_iso(now)
            compressed = compress_record(record)
            delta = len(compressed) - len(raw)
            self._prune_operator_unlocked(op_hash, max(0, delta))
            if self.global_bytes + max(0, delta) > self.global_cap_bytes:
                self._reconcile_unlocked()
                if self.global_bytes + max(0, delta) > self.global_cap_bytes:
                    raise MissionStorageCapError("missions_storage_cap_reached")
            self._blobs[path] = compressed
            self._meta[path]["size"] = len(compressed)
            self._meta[path]["updatedTs"] = now
            self.global_bytes = max(0, self.global_bytes + delta)
            self.op_bytes[op_hash] = max(0, self.op_bytes.get(op_hash, 0) + delta)
            return strip_public_record(record, egress=self.egress)

    async def export_jsonl(self, *, tid: str, oid: str, max_bytes: int = MAX_EXPORT_BYTES) -> str:
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return ""
        now = self._clock()
        lines: list[str] = []
        used_bytes = 0
        async with self._lock:
            candidates = [
                (meta["updatedTs"], path)
                for path, meta in self._meta.items()
                if meta["opHash"] == op_hash
            ]
            candidates.sort()
            for _, path in candidates:
                raw = self._blobs.get(path)
                if raw is None:
                    continue
                record = decompress_record(raw)
                created_ts = parse_utc_iso(str(record.get("createdUtc") or ""))
                if created_ts <= 0 or (now - created_ts) > self.ttl_seconds:
                    self._delete_unlocked(path)
                    continue
                if not _ownership_matches(record, tid, oid):
                    continue
                line = format_jsonl_line(strip_public_record(record, egress=self.egress))
                line_bytes = len(line.encode("utf-8")) + 1
                if used_bytes + line_bytes > max_bytes:
                    break
                lines.append(line)
                used_bytes += line_bytes
        return "\n".join(lines) + ("\n" if lines else "")

    def seed_raw_record(self, path: str, record: dict[str, Any]) -> None:
        """Test helper to inject legacy/corrupt records directly without redaction or checks."""
        compressed = compress_record(record)
        op_hash = path.split("/", 1)[0]
        self._blobs[path] = compressed
        self._meta[path] = {
            "opHash": op_hash,
            "missionId": str(record.get("missionId") or path.split("/", 1)[-1].removesuffix(".json.gz")),
            "size": len(compressed),
            "updatedTs": parse_utc_iso(str(record.get("updatedUtc") or "")) or self._clock(),
            "createdTs": parse_utc_iso(str(record.get("createdUtc") or "")) or self._clock(),
        }
        self._reconcile_unlocked()


class BlobMissionStore:
    """Hosted Mode B MissionStore using Azure Blob REST (httpx + managed identity) and state Table.

    Enforces https://*.blob.core.windows.net allowlist, follow_redirects=False, streaming gzip cap,
    compensating rollback on partial failures, 90-day expiry decrement, and Blob-list reconciliation
    before raising HTTP 507 MissionStorageCapError.
    """

    def __init__(
        self,
        *,
        blob_endpoint: str,
        container: str,
        state_store: Any,
        token_provider: Callable[[], Awaitable[str]],
        http_client: httpx.AsyncClient | None = None,
        global_cap_bytes: int = GLOBAL_MISSIONS_CAP_BYTES,
        per_operator_cap_bytes: int = PER_OPERATOR_CAP_BYTES,
        ttl_seconds: int = MISSION_TTL_SECONDS,
        repo_root: Path | None = None,
        clock: Callable[[], float] = time.time,
        retries: int = 5,
    ) -> None:
        self.blob_endpoint = validate_blob_endpoint(blob_endpoint)
        self.container = validate_container_name(container)
        self.state_store = state_store
        self.token_provider = token_provider
        self._http_client = http_client
        self.global_cap_bytes = int(global_cap_bytes)
        self.per_operator_cap_bytes = int(per_operator_cap_bytes)
        self.ttl_seconds = int(ttl_seconds)
        self.egress = _default_egress(repo_root)
        self._clock = clock
        self._retries = max(1, int(retries))

    def _blob_path(self, op_hash: str, mission_id: str) -> str:
        return f"{op_hash}/{mission_id}.json.gz"

    def _blob_url(self, blob_path: str) -> str:
        url = f"{self.blob_endpoint}/{self.container}/{blob_path}"
        if not url.startswith(f"{self.blob_endpoint}/{self.container}/"):
            raise MissionStoreError("constructed blob URL escapes container")
        return url

    async def _auth_headers(self, *, extra: dict[str, str] | None = None) -> dict[str, str]:
        token = await self.token_provider()
        headers = {
            "Authorization": f"Bearer {token}",
            "x-ms-date": formatdate(usegmt=True),
            "x-ms-version": BLOB_API_VERSION,
        }
        if extra:
            headers.update(extra)
        return headers

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        kwargs["follow_redirects"] = False
        if self._http_client is not None:
            return await self._http_client.request(method, url, **kwargs)
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            return await client.request(method, url, **kwargs)

    async def _put_blob(self, blob_path: str, content: bytes) -> None:
        headers = await self._auth_headers(
            extra={
                "x-ms-blob-type": "BlockBlob",
                "Content-Type": "application/gzip",
            }
        )
        resp = await self._request("PUT", self._blob_url(blob_path), headers=headers, content=content)
        if resp.status_code not in (200, 201):
            raise MissionStoreError(f"Blob PUT failed with HTTP {resp.status_code}")

    async def _get_blob(self, blob_path: str) -> bytes | None:
        headers = await self._auth_headers(extra={"Accept-Encoding": "identity"})
        resp = await self._request("GET", self._blob_url(blob_path), headers=headers)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise MissionStoreError(f"Blob GET failed with HTTP {resp.status_code}")
        return bytes(resp.content)

    async def _delete_blob(self, blob_path: str) -> bool:
        headers = await self._auth_headers()
        resp = await self._request("DELETE", self._blob_url(blob_path), headers=headers)
        if resp.status_code in (200, 202, 204, 404):
            return True
        raise MissionStoreError(f"Blob DELETE failed with HTTP {resp.status_code}")

    async def _list_blobs(self) -> list[tuple[str, int]]:
        headers = await self._auth_headers()
        marker = ""
        found: list[tuple[str, int]] = []
        while True:
            url = f"{self.blob_endpoint}/{self.container}?restype=container&comp=list"
            if marker:
                url += f"&marker={urllib.parse.quote(marker, safe='')}"
            resp = await self._request("GET", url, headers=headers)
            if resp.status_code != 200:
                raise MissionStoreError(f"Blob LIST failed with HTTP {resp.status_code}")
            root = ET.fromstring(resp.text)
            for blob_el in root.findall(".//Blob"):
                name = (blob_el.findtext("Name") or "").strip()
                length_raw = (blob_el.findtext("Properties/Content-Length") or "0").strip()
                if name:
                    found.append((name, int(length_raw or "0")))
            marker = (root.findtext("NextMarker") or "").strip()
            if not marker:
                break
        return found

    def _adjust_counters(self, op_hash: str, delta_bytes: int) -> None:
        for _ in range(self._retries):
            g_ent, g_etag = self.state_store.get(MISSION_META_PARTITION, "global")
            op_key = f"op-{op_hash}"
            o_ent, o_etag = self.state_store.get(MISSION_META_PARTITION, op_key)
            g_val = max(0, int((g_ent or {}).get("bytes", 0)) + delta_bytes)
            o_val = max(0, int((o_ent or {}).get("bytes", 0)) + delta_bytes)
            ops = [
                ("create" if g_etag is None else "update", "global", {"bytes": g_val, "updatedUtc": utc_now_iso()}, g_etag),
                ("create" if o_etag is None else "update", op_key, {"bytes": o_val, "updatedUtc": utc_now_iso()}, o_etag),
            ]
            try:
                self.state_store.batch(MISSION_META_PARTITION, ops)
                return
            except Conflict:
                continue
        raise MissionStoreError("state table counter update conflicted after retries")

    def _read_counters(self, op_hash: str) -> tuple[int, int]:
        g_ent, _ = self.state_store.get(MISSION_META_PARTITION, "global")
        o_ent, _ = self.state_store.get(MISSION_META_PARTITION, f"op-{op_hash}")
        return int((g_ent or {}).get("bytes", 0)), int((o_ent or {}).get("bytes", 0))

    async def reconcile_usage(self) -> tuple[int, dict[str, int]]:
        """Rebuilds authoritative byte counters from Blob listing to heal lifecycle/partial drift."""
        blobs = await self._list_blobs()
        total = 0
        per_op: dict[str, int] = {}
        for name, size in blobs:
            total += size
            op_hash = name.split("/", 1)[0]
            per_op[op_hash] = per_op.get(op_hash, 0) + size
        now_iso = utc_now_iso()
        _g_ent, g_etag = self.state_store.get(MISSION_META_PARTITION, "global")
        self.state_store.batch(
            MISSION_META_PARTITION,
            [("create" if g_etag is None else "update", "global", {"bytes": total, "updatedUtc": now_iso}, g_etag)],
        )
        seen_keys: set[str] = {"global"}
        for op_hash, val in per_op.items():
            rk = f"op-{op_hash}"
            seen_keys.add(rk)
            _, o_etag = self.state_store.get(MISSION_META_PARTITION, rk)
            self.state_store.batch(
                MISSION_META_PARTITION,
                [("create" if o_etag is None else "update", rk, {"bytes": val, "updatedUtc": now_iso}, o_etag)],
            )
        for row_key, _, etag in list(self.state_store.query(MISSION_META_PARTITION)):
            if row_key.startswith("op-") and row_key not in seen_keys:
                self.state_store.batch(MISSION_META_PARTITION, [("delete", row_key, {}, etag)])
        return total, per_op

    async def _delete_mission_entry(self, op_hash: str, mission_id: str, size: int) -> None:
        blob_path = self._blob_path(op_hash, mission_id)
        await self._delete_blob(blob_path)
        idx_key = f"{op_hash}-{mission_id}"
        _, idx_etag = self.state_store.get(MISSION_INDEX_PARTITION, idx_key)
        if idx_etag is not None:
            try:
                self.state_store.batch(MISSION_INDEX_PARTITION, [("delete", idx_key, {}, idx_etag)])
            except Conflict:
                pass
        if size > 0:
            self._adjust_counters(op_hash, -size)

    async def _prune_operator_if_needed(self, op_hash: str, incoming_bytes: int) -> None:
        _, op_bytes = self._read_counters(op_hash)
        if op_bytes + incoming_bytes <= self.per_operator_cap_bytes:
            return
        rows = [
            (str(ent.get("updatedUtc") or ""), str(ent.get("missionId") or ""), int(ent.get("size", 0)))
            for rk, ent, _ in self.state_store.query(MISSION_INDEX_PARTITION)
            if rk.startswith(f"{op_hash}-")
        ]
        rows.sort()
        for _, mid, sz in rows:
            if op_bytes + incoming_bytes <= self.per_operator_cap_bytes:
                break
            if mid:
                await self._delete_mission_entry(op_hash, mid, sz)
                op_bytes = max(0, op_bytes - sz)

    async def save_mission(
        self,
        *,
        tid: str,
        oid: str,
        envelope: dict[str, Any],
        mission_id: str | None = None,
        feedback: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        mid = _extract_mission_id_from_envelope(envelope, fallback=mission_id or "")
        op_hash = derive_operator_hash(tid, oid)
        now = self._clock()
        now_iso = utc_now_iso(now)
        safe_env, safe_fb = redact_mission_payload(envelope, feedback, egress=self.egress)
        blob_path = self._blob_path(op_hash, mid)
        idx_key = f"{op_hash}-{mid}"

        prev_ent, prev_etag = self.state_store.get(MISSION_INDEX_PARTITION, idx_key)
        prev_size = int((prev_ent or {}).get("size", 0))
        prev_created = str((prev_ent or {}).get("createdUtc") or now_iso)
        record = {
            "tenantId": tid.strip().lower(),
            "operatorOid": oid.strip().lower(),
            "operatorHash": op_hash,
            "missionId": mid,
            "createdUtc": prev_created,
            "updatedUtc": now_iso,
            "envelope": safe_env,
            "feedback": safe_fb,
        }
        compressed = compress_record(record)
        delta = len(compressed) - prev_size
        await self._prune_operator_if_needed(op_hash, max(0, delta))

        global_bytes, _ = self._read_counters(op_hash)
        if global_bytes + max(0, delta) > self.global_cap_bytes:
            global_bytes, _ = await self.reconcile_usage()
            if global_bytes + max(0, delta) > self.global_cap_bytes:
                raise MissionStorageCapError("missions_storage_cap_reached")

        await self._put_blob(blob_path, compressed)
        try:
            self.state_store.batch(
                MISSION_INDEX_PARTITION,
                [(
                    "create" if prev_etag is None else "update",
                    idx_key,
                    {
                        "opHash": op_hash,
                        "missionId": mid,
                        "blobPath": blob_path,
                        "size": len(compressed),
                        "createdUtc": prev_created,
                        "updatedUtc": now_iso,
                    },
                    prev_etag,
                )],
            )
            self._adjust_counters(op_hash, delta)
        except Exception:
            # Compensating rollback: remove newly uploaded blob so Table and Blob stay consistent.
            if prev_etag is None:
                try:
                    await self._delete_blob(blob_path)
                except MissionStoreError as rollback_err:
                    logging.getLogger(__name__).warning("rollback delete failed for %s: %s", blob_path, rollback_err)
            raise

        return strip_public_record(record, egress=self.egress)

    async def get_mission(self, mission_id: str, *, tid: str, oid: str) -> dict[str, Any] | None:
        mid = validate_mission_id(mission_id)
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return None
        blob_path = self._blob_path(op_hash, mid)
        raw = await self._get_blob(blob_path)
        if raw is None:
            return None
        record = decompress_record(raw)
        created_ts = parse_utc_iso(str(record.get("createdUtc") or ""))
        if created_ts <= 0 or (self._clock() - created_ts) > self.ttl_seconds:
            await self._delete_mission_entry(op_hash, mid, len(raw))
            return None
        if not _ownership_matches(record, tid, oid):
            return None
        return strip_public_record(record, egress=self.egress)

    async def get_latest_mission(self, *, tid: str, oid: str) -> dict[str, Any] | None:
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return None
        rows = [
            (str(ent.get("updatedUtc") or ""), str(ent.get("missionId") or ""), int(ent.get("size", 0)))
            for rk, ent, _ in self.state_store.query(MISSION_INDEX_PARTITION)
            if rk.startswith(f"{op_hash}-")
        ]
        rows.sort(reverse=True)
        for _, mid, _ in rows:
            found = await self.get_mission(mid, tid=tid, oid=oid)
            if found is not None:
                return found
        return None

    async def record_feedback(
        self,
        mission_id: str,
        *,
        tid: str,
        oid: str,
        rating: str,
        reason: str = "",
    ) -> dict[str, Any] | None:
        validate_feedback_input({"rating": rating, "reason": reason})
        mid = validate_mission_id(mission_id)
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return None
        raw = await self._get_blob(self._blob_path(op_hash, mid))
        if raw is None:
            return None
        record = decompress_record(raw)
        created_ts = parse_utc_iso(str(record.get("createdUtc") or ""))
        if created_ts <= 0 or (self._clock() - created_ts) > self.ttl_seconds:
            await self._delete_mission_entry(op_hash, mid, len(raw))
            return None
        if not _ownership_matches(record, tid, oid):
            return None
        fb = list(record.get("feedback") or [])
        fb.append({
            "rating": rating,
            "reason": self.egress.scrub_string(reason[:MAX_FEEDBACK_REASON_CHARS]),
            "createdUtc": utc_now_iso(self._clock()),
        })
        return await self.save_mission(
            tid=tid,
            oid=oid,
            mission_id=mid,
            envelope=record.get("envelope") or {},
            feedback=fb[-MAX_FEEDBACK_ITEMS:],
        )

    async def export_jsonl(self, *, tid: str, oid: str, max_bytes: int = MAX_EXPORT_BYTES) -> str:
        try:
            op_hash = derive_operator_hash(tid, oid)
        except OperatorAssertionError:
            return ""
        rows = [
            (str(ent.get("updatedUtc") or ""), str(ent.get("missionId") or ""))
            for rk, ent, _ in self.state_store.query(MISSION_INDEX_PARTITION)
            if rk.startswith(f"{op_hash}-")
        ]
        rows.sort()
        lines: list[str] = []
        used = 0
        for _, mid in rows:
            item = await self.get_mission(mid, tid=tid, oid=oid)
            if item is None:
                continue
            line = format_jsonl_line(item)
            n = len(line.encode("utf-8")) + 1
            if used + n > max_bytes:
                break
            lines.append(line)
            used += n
        return "\n".join(lines) + ("\n" if lines else "")


class JobStore:
    """Size-safe job metadata + persisted idempotency cache backed by Azure Tables or memory.

    Keeps traceEventsJson <= 48 KiB so Azure Table's 64 KiB string property limit is never breached.
    """

    def __init__(
        self,
        *,
        entity_store: Any | None = None,
        stale_running_s: int = STALE_RUNNING_JOB_S,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = entity_store
        self.stale_running_s = int(stale_running_s)
        self._clock = clock
        self._mem_jobs: dict[str, dict[str, Any]] = {}
        self._mem_idem: dict[str, tuple[str, dict[str, Any]]] = {}

    def _bound_trace_json(self, events: list[dict[str, Any]]) -> tuple[str, int, bool]:
        kept = list(events[-50:])
        dropped = max(0, len(events) - len(kept))
        truncated = dropped > 0
        encoded = json.dumps(kept, separators=(",", ":"), ensure_ascii=False)
        while kept and len(encoded.encode("utf-8")) > MAX_TRACE_JSON_BYTES:
            kept.pop(0)
            dropped += 1
            truncated = True
            encoded = json.dumps(kept, separators=(",", ":"), ensure_ascii=False)
        return encoded, dropped, truncated

    def put_job(self, job_id: str, data: dict[str, Any]) -> None:
        now = self._clock()
        record = dict(data)
        record.setdefault("updatedUtc", utc_now_iso(now))
        record["updatedTs"] = now
        self._mem_jobs[job_id] = record
        if self._store is None:
            return
        trace_events = record.get("traceEvents") or []
        trace_json, dropped, truncated = self._bound_trace_json(trace_events)
        entity = {
            "status": str(record.get("status", "running")),
            "missionId": str(record.get("missionId", "")),
            "operatorHash": str(record.get("operatorHash", "")),
            "tenantId": str(record.get("tenantId", "")).strip().lower(),
            "operatorOid": str(record.get("operatorOid", "")).strip().lower(),
            "idempotencyKey": str(record.get("idempotencyKey", "")),
            "reservationId": str(record.get("reservationId", "")),
            "blobPath": str(record.get("blobPath", "")),
            "updatedUtc": str(record["updatedUtc"]),
            "updatedTs": float(now),
            "droppedCount": int(record.get("droppedCount", dropped)),
            "replayTruncated": bool(record.get("replayTruncated", truncated)),
            "traceEventsJson": trace_json,
            "resultJson": json.dumps(record.get("result"), separators=(",", ":"), ensure_ascii=False)[:MAX_TRACE_JSON_BYTES]
            if record.get("result") is not None
            else "",
            "errorJson": json.dumps(record.get("error"), separators=(",", ":"), ensure_ascii=False)[:8192]
            if record.get("error") is not None
            else "",
        }
        _, etag = self._store.get(JOBS_PARTITION, job_id)
        self._store.batch(
            JOBS_PARTITION,
            [("create" if etag is None else "update", job_id, entity, etag)],
        )

    def get_job(self, job_id: str, *, active_tasks: set[str] | None = None) -> dict[str, Any] | None:
        record: dict[str, Any] | None = None
        if self._store is not None:
            ent, _ = self._store.get(JOBS_PARTITION, job_id)
            if ent is not None:
                trace_events = json.loads(ent.get("traceEventsJson") or "[]")
                result_raw = ent.get("resultJson") or ""
                error_raw = ent.get("errorJson") or ""
                record = {
                    "status": ent.get("status", "running"),
                    "missionId": ent.get("missionId", ""),
                    "operatorHash": ent.get("operatorHash", ""),
                    "tenantId": ent.get("tenantId", ""),
                    "operatorOid": ent.get("operatorOid", ""),
                    "idempotencyKey": ent.get("idempotencyKey", ""),
                    "reservationId": ent.get("reservationId", ""),
                    "blobPath": ent.get("blobPath", ""),
                    "updatedUtc": ent.get("updatedUtc", ""),
                    "updatedTs": float(ent.get("updatedTs") or parse_utc_iso(str(ent.get("updatedUtc") or ""))),
                    "traceEvents": trace_events,
                    "droppedCount": int(ent.get("droppedCount", 0)),
                    "replayTruncated": bool(ent.get("replayTruncated", False)),
                }
                if result_raw:
                    record["result"] = json.loads(result_raw)
                if error_raw:
                    record["error"] = json.loads(error_raw)
        if record is None:
            mem = self._mem_jobs.get(job_id)
            if mem is not None:
                record = dict(mem)
        if record is None:
            return None

        # Stale 'running' cold-restart recovery.
        is_active = active_tasks is not None and job_id in active_tasks
        updated_ts = float(record.get("updatedTs") or parse_utc_iso(str(record.get("updatedUtc") or "")) or 0.0)
        if (
            record.get("status") == "running"
            and not is_active
            and updated_ts > 0
            and (self._clock() - updated_ts) > self.stale_running_s
        ):
            record["status"] = "failed"
            record["error"] = {"step": "recovery", "reason": "worker_restarted"}
            record["updatedUtc"] = utc_now_iso(self._clock())
            self.put_job(job_id, record)
        return record

    def put_idempotency(self, idem_key: str, operator_hash: str, payload: dict[str, Any]) -> None:
        self._mem_idem[idem_key] = (operator_hash, dict(payload))
        if self._store is None:
            return
        row_key = hashlib.sha256(idem_key.encode("utf-8")).hexdigest()[:32]
        entity = {
            "operatorHash": operator_hash,
            "payloadJson": json.dumps(payload, separators=(",", ":"), ensure_ascii=False)[:MAX_TRACE_JSON_BYTES],
            "updatedUtc": utc_now_iso(self._clock()),
            "expiresAt": int(self._clock()) + MISSION_TTL_SECONDS,
        }
        _, etag = self._store.get(IDEM_PARTITION, row_key)
        self._store.batch(
            IDEM_PARTITION,
            [("create" if etag is None else "update", row_key, entity, etag)],
        )

    def get_idempotency(self, idem_key: str) -> tuple[str, dict[str, Any]] | None:
        if idem_key in self._mem_idem:
            return self._mem_idem[idem_key]
        if self._store is None:
            return None
        row_key = hashlib.sha256(idem_key.encode("utf-8")).hexdigest()[:32]
        ent, _ = self._store.get(IDEM_PARTITION, row_key)
        if ent is None:
            return None
        raw = ent.get("payloadJson") or ""
        if not raw:
            return None
        return str(ent.get("operatorHash", "")), json.loads(raw)


def load_mission_schemas(repo_root: Path) -> ArtifactSchemaRegistry:
    return ArtifactSchemaRegistry(repo_root)


__all__ = [
    "AZURE_STORAGE_SCOPE",
    "BLOB_API_VERSION",
    "GLOBAL_MISSIONS_CAP_BYTES",
    "MAX_EXPORT_BYTES",
    "MAX_FEEDBACK_ITEMS",
    "MAX_GZIP_DECOMPRESSED_BYTES",
    "MAX_TRACE_JSON_BYTES",
    "MISSION_ID_RE",
    "MISSION_OVERVIEW_SCHEMA",
    "MISSION_TTL_DAYS",
    "MISSION_TTL_SECONDS",
    "PER_OPERATOR_CAP_BYTES",
    "STALE_RUNNING_JOB_S",
    "BlobMissionStore",
    "JobStore",
    "MemoryMissionStore",
    "MissionStorageCapError",
    "MissionStoreError",
    "MissionValidationError",
    "SlidingWindowRateLimiter",
    "build_mission_overview_envelope",
    "compress_record",
    "compute_etag",
    "decompress_record",
    "etag_matches",
    "format_jsonl_line",
    "load_mission_schemas",
    "purge_expired_table_rows",
    "redact_mission_payload",
    "strip_public_record",
    "utc_now_iso",
    "validate_blob_endpoint",
    "validate_container_name",
    "validate_feedback_input",
    "validate_mission_id",
]
