# avd-swarm gateway: the spend counter outside the agents. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Day, month and per-caller caps across processes (spend.md section 3.7 item 3).

The counter is a table that only the gateway's identity writes. Each call reserves its worst case on
three rows at once (the UTC day, the UTC month and the caller's day) with optimistic concurrency, so two
processes can't both spend the last dollar; after the response it settles the row to the real cost. The
three rows share a partition (the month), so the write is one transaction. If the counter can't be read
or written, the call is refused. The watchdog reads the same rows on its own (governance section 2.4).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from .operator_assertion import derive_operator_hash
from .prices import SpendRefused

RETRIES = 3
DEFAULT_RESERVATION_TTL_SECONDS = 300
HELD_MAX_AGE_SECONDS = 72 * 3600
RESERVATIONS_PARTITION = "res"

LEGACY_MODE_TO_TIER: dict[str, str] = {
    "chief_of_staff": "fast",
    "buddy": "fast",
    "red_team": "deep",
    "guru": "deep",
}
TIER_LEGACY_MODES: dict[str, tuple[str, ...]] = {
    "fast": ("chief_of_staff", "buddy"),
    "deep": ("red_team", "guru"),
}
_LEGACY_OP_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_TABLE_FORBIDDEN_RE = re.compile(r"[/\\#?\x00-\x1f\x7f-\x9f]")


def hash_operator_id(operator_id: str, *, tenant_id: str = "", signing_key: str | None = None) -> str:
    """Returns a 32-hex operator hash safe for Azure Table RowKeys (zero raw GUIDs)."""
    if not isinstance(operator_id, str) or not operator_id.strip():
        raise ValueError("operator_id must be a non-empty string")
    if tenant_id:
        return derive_operator_hash(tenant_id, operator_id, signing_key=signing_key)
    msg = f"avd-op-legacy-v1:{operator_id.strip().lower()}".encode("utf-8")
    if signing_key is not None:
        import hmac
        key_bytes = signing_key.encode("utf-8")
        if len(key_bytes) < 32:
            raise ValueError("signing_key must be at least 32 UTF-8 bytes")
        return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()[:32]
    return hashlib.sha256(msg).hexdigest()[:32]


def normalize_tier(mode_or_tier: str) -> str:
    """Maps legacy assistant modes and canonical tier names to fast, deep, or workbench_fanout."""
    if not isinstance(mode_or_tier, str) or not mode_or_tier:
        raise SpendRefused("compute tier/mode must be a non-empty string")
    if mode_or_tier in ("fast", "deep", "workbench_fanout"):
        return mode_or_tier
    mapped = LEGACY_MODE_TO_TIER.get(mode_or_tier)
    if mapped is not None:
        return mapped
    raise SpendRefused(f"unknown compute tier/mode {mode_or_tier!r}")


def _validate_legacy_op_key(legacy_op_key: str | None) -> str | None:
    if legacy_op_key is None:
        return None
    if not isinstance(legacy_op_key, str) or not _LEGACY_OP_KEY_RE.fullmatch(legacy_op_key):
        raise SpendRefused("invalid legacy_op_key; must match ^[A-Za-z0-9_]{1,64}$")
    return legacy_op_key


def _validate_reservation_id(reservation_id: str) -> str:
    if not isinstance(reservation_id, str) or not reservation_id.strip():
        raise SpendRefused("reservation_id is required for atomic reservations")
    if _TABLE_FORBIDDEN_RE.search(reservation_id):
        raise SpendRefused("reservation_id contains forbidden Table Storage characters")
    if len(reservation_id) > 128:
        raise SpendRefused("reservation_id exceeds 128 characters")
    return reservation_id


def _parse_utc_iso(value: object) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("missing UTC ISO timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class Conflict(Exception):
    """Another writer changed a row since it was read."""


class CounterStore(Protocol):
    def read(self, partition: str, keys: list[str]) -> dict[str, tuple[float, str | None]]:
        """Each key's value and etag; a missing row is (0.0, None)."""

    def write(self, partition: str, rows: dict[str, tuple[float, str | None]]) -> None:
        """Writes every row or none. A row whose etag is None must not exist yet. Raises Conflict."""


class EntityStore(Protocol):
    """Structured entity store for separate tables (reservations, f0budget, nonces, jobs, state)."""

    def get(self, partition: str, row_key: str) -> tuple[dict[str, object] | None, str | None]:
        """Returns (entity_dict_or_None, etag_or_None)."""

    def query(self, partition: str) -> list[tuple[str, dict[str, object], str]]:
        """Returns [(row_key, entity_dict, etag), ...] for one partition."""

    def batch(self, partition: str, ops: list[tuple[str, str, dict[str, object], str | None]]) -> None:
        """Executes same-partition ops atomically.
        Each op is (action, row_key, entity_dict, etag) where action is 'create', 'update', or 'delete'.
        Raises Conflict on precondition mismatch.
        """


class MemoryStore:
    """For tests and a single process that has no table yet. Never the counter of a deployed gateway."""

    def __init__(self):
        self._lock = threading.Lock()
        self.rows: dict[tuple[str, str], tuple[float, int]] = {}
        self.fail: str | None = None  # set to make every call raise, as a broken table would

    def read(self, partition, keys):
        if self.fail:
            raise RuntimeError(self.fail)
        with self._lock:
            out = {}
            for key in keys:
                value, version = self.rows.get((partition, key), (0.0, None))
                out[key] = (value, None if version is None else str(version))
            return out

    def write(self, partition, rows):
        if self.fail:
            raise RuntimeError(self.fail)
        with self._lock:
            for key, (_, etag) in rows.items():
                current = self.rows.get((partition, key))
                if (current is None) != (etag is None) or (current and str(current[1]) != etag):
                    raise Conflict(key)
            for key, (value, _) in rows.items():
                version = self.rows.get((partition, key), (0.0, 0))[1]
                self.rows[(partition, key)] = (value, version + 1)


class MemoryEntityStore:
    """Thread-safe in-memory EntityStore for tests and single-process runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.entities: dict[tuple[str, str], tuple[dict[str, object], int]] = {}
        self.fail: str | None = None

    def get(self, partition: str, row_key: str) -> tuple[dict[str, object] | None, str | None]:
        if self.fail:
            raise RuntimeError(self.fail)
        with self._lock:
            found = self.entities.get((partition, row_key))
            if found is None:
                return None, None
            return dict(found[0]), str(found[1])

    def query(self, partition: str) -> list[tuple[str, dict[str, object], str]]:
        if self.fail:
            raise RuntimeError(self.fail)
        with self._lock:
            return [
                (rk, dict(data), str(version))
                for (part, rk), (data, version) in self.entities.items()
                if part == partition
            ]

    def batch(self, partition: str, ops: list[tuple[str, str, dict[str, object], str | None]]) -> None:
        if self.fail:
            raise RuntimeError(self.fail)
        with self._lock:
            seen_keys: set[str] = set()
            for action, row_key, _, etag in ops:
                if row_key in seen_keys:
                    raise Conflict(f"duplicate RowKey in batch: {row_key}")
                seen_keys.add(row_key)
                current = self.entities.get((partition, row_key))
                if action == "create":
                    if current is not None or etag is not None:
                        raise Conflict(row_key)
                elif action in ("update", "delete"):
                    if current is None or etag is None or str(current[1]) != etag:
                        raise Conflict(row_key)
                else:
                    raise ValueError(f"unknown batch action {action!r}")

            for action, row_key, entity, _ in ops:
                if action == "create":
                    self.entities[(partition, row_key)] = (dict(entity), 1)
                elif action == "update":
                    prev_version = self.entities[(partition, row_key)][1]
                    self.entities[(partition, row_key)] = (dict(entity), prev_version + 1)
                elif action == "delete":
                    del self.entities[(partition, row_key)]


class TableEntityStore:
    """Azure Table Storage EntityStore for structured tables (reservations, f0budget, nonces, jobs, state)."""

    def __init__(self, table_client):
        self.table = table_client

    def get(self, partition: str, row_key: str) -> tuple[dict[str, object] | None, str | None]:
        from azure.core.exceptions import ResourceNotFoundError
        try:
            entity = self.table.get_entity(partition_key=partition, row_key=row_key)
        except ResourceNotFoundError:
            return None, None
        return dict(entity), entity.metadata["etag"]

    def query(self, partition: str) -> list[tuple[str, dict[str, object], str]]:
        return [
            (e["RowKey"], dict(e), e.metadata["etag"])
            for e in self.table.query_entities("PartitionKey eq @p", parameters={"p": partition})
        ]

    def batch(self, partition: str, ops: list[tuple[str, str, dict[str, object], str | None]]) -> None:
        from azure.core import MatchConditions
        from azure.data.tables import TableTransactionError, UpdateMode
        operations = []
        for action, row_key, entity, etag in ops:
            body = {**entity, "PartitionKey": partition, "RowKey": row_key}
            if action == "create":
                operations.append(("create", body))
            elif action == "update":
                operations.append((
                    "update",
                    body,
                    {"mode": UpdateMode.REPLACE, "etag": etag, "match_condition": MatchConditions.IfNotModified},
                ))
            elif action == "delete":
                operations.append((
                    "delete",
                    {"PartitionKey": partition, "RowKey": row_key},
                    {"etag": etag, "match_condition": MatchConditions.IfNotModified},
                ))
            else:
                raise ValueError(f"unknown batch action {action!r}")
        try:
            self.table.submit_transaction(operations)
        except TableTransactionError as error:
            raise Conflict(str(error)[:200]) from error


class TableStore:
    """Azure Table Storage through azure-data-tables, signed in with the gateway's managed identity.
    One entity per row, PartitionKey the month, RowKey the key, `usd` the value; a batch is one
    entity group transaction, so all three rows change together or not at all."""

    def __init__(self, table_client):
        self.table = table_client

    def read(self, partition, keys):
        # One round trip: the month's partition holds a row per day and per caller-day, a few hundred at most.
        found = {e["RowKey"]: (float(e["usd"]), e.metadata["etag"])
                 for e in self.table.query_entities("PartitionKey eq @p", parameters={"p": partition})}
        return {key: found.get(key, (0.0, None)) for key in keys}

    def write(self, partition, rows):
        from azure.core import MatchConditions
        from azure.data.tables import TableTransactionError, UpdateMode
        operations = []
        for key, (value, etag) in rows.items():
            entity = {"PartitionKey": partition, "RowKey": key, "usd": float(value)}
            if etag is None:
                operations.append(("create", entity))
            else:
                operations.append(("update", entity, {"mode": UpdateMode.REPLACE, "etag": etag,
                                                      "match_condition": MatchConditions.IfNotModified}))
        try:
            self.table.submit_transaction(operations)
        except TableTransactionError as error:
            raise Conflict(str(error)[:200]) from error


@dataclass(frozen=True)
class Caps:
    per_run_usd: float
    daily_usd: float
    monthly_usd: float
    callers: dict[str, float]  # caller -> daily cap

    @classmethod
    def from_config(cls, config: dict) -> "Caps":
        caps = config.get("caps") or {}
        raw = {name: (c or {}).get("dailyUsd") for name, c in (config.get("callers") or {}).items()}
        values = (caps.get("perRunUsd"), caps.get("dailyUsd"), caps.get("monthlyUsd"), *raw.values())
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0 for v in values):
            raise ValueError("every cap in governance/gateway.yml must be a positive, finite number")
        return cls(float(caps["perRunUsd"]), float(caps["dailyUsd"]), float(caps["monthlyUsd"]),
                   {name: float(v) for name, v in raw.items()})


@dataclass(frozen=True)
class SimultaneousCaps:
    """Simultaneous ceilings enforced atomically on Stage 3 / workbench_fanout calls (ADR 0073 §3.3)."""
    operator_fast_usd: float = 1.40
    operator_deep_usd: float = 1.00
    operator_tier_usd: float | None = None
    workbench_fanout_usd: float = 0.50
    operator_mode_usd: float | None = None  # backward-compat alias; never silently raises deep above 1.00
    operator_total_usd: float = 1.40
    per_run_usd: float = 1.00
    daily_usd: float = 5.00
    monthly_usd: float = 50.00

    def __post_init__(self) -> None:
        required = (
            self.operator_fast_usd,
            self.operator_deep_usd,
            self.workbench_fanout_usd,
            self.operator_total_usd,
            self.per_run_usd,
            self.daily_usd,
            self.monthly_usd,
        )
        optional = tuple(v for v in (self.operator_tier_usd, self.operator_mode_usd) if v is not None)
        for v in (*required, *optional):
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
                raise ValueError("every SimultaneousCaps ceiling must be a positive, finite number")

    def cap_for_tier(self, tier: str) -> float:
        if tier == "workbench_fanout":
            return float(self.workbench_fanout_usd)
        if self.operator_tier_usd is not None:
            return float(self.operator_tier_usd)
        if self.operator_mode_usd is not None:
            return float(self.operator_mode_usd)
        if tier == "fast":
            return float(self.operator_fast_usd)
        if tier == "deep":
            return float(self.operator_deep_usd)
        raise SpendRefused(f"unknown tier {tier!r}")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _entity_to_record(ent: dict[str, object]) -> dict[str, object]:
    limits = json.loads(str(ent.get("limitsJson") or "{}"))
    status = str(ent.get("status") or "")
    created_utc = str(ent.get("createdUtc") or "")
    return {
        "reservationId": str(ent.get("reservationId") or ""),
        "caller": str(ent.get("caller") or ""),
        "operatorHash": str(ent.get("operatorHash") or ""),
        "operatorId": str(ent.get("operatorHash") or ""),
        "tier": str(ent.get("tier") or ""),
        "mode": str(ent.get("mode") or ""),
        "when": _parse_utc_iso(created_utc) if created_utc else None,
        "day": str(ent.get("day") or ""),
        "month": str(ent.get("month") or ""),
        "partition": str(ent.get("month") or ""),
        "keys": list(limits.keys()),
        "limits": limits,
        "reservedUsd": float(ent.get("usd") or 0.0),
        "usd": float(ent.get("usd") or 0.0),
        "actualUsd": float(ent.get("actualUsd") or 0.0),
        "status": status,
        "createdUtc": created_utc,
        "expiresUtc": str(ent.get("expiresUtc") or ""),
        "heldUtc": str(ent.get("heldUtc") or ""),
        "idempotencyKey": str(ent.get("idempotencyKey") or ""),
        "settled": status in ("settled", "released"),
    }


def _idem_row_key(op_hash: str, idempotency_key: str) -> str:
    digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:24]
    return f"idem-{op_hash}-{digest}"


class Ledger:
    def __init__(
        self,
        store: CounterStore,
        caps: Caps,
        clock: Callable[[], datetime] = utc_now,
        *,
        reservations_store: EntityStore | None = None,
        reservation_ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
        held_max_age_seconds: int = HELD_MAX_AGE_SECONDS,
        tenant_id: str = "",
        operator_hash_key: str | None = None,
    ):
        self.store, self.caps, self.clock = store, caps, clock
        self.reservations_store: EntityStore = (
            reservations_store if reservations_store is not None else MemoryEntityStore()
        )
        self.reservation_ttl_seconds = max(1, int(reservation_ttl_seconds))
        self.held_max_age_seconds = max(1, int(held_max_age_seconds))
        self.tenant_id = tenant_id
        self.operator_hash_key = operator_hash_key

    def _rows(self, caller: str, when: datetime) -> tuple[str, dict[str, float]]:
        day, month = when.strftime("%Y-%m-%d"), when.strftime("%Y-%m")
        return month, {f"day-{day}": self.caps.daily_usd, f"month-{month}": self.caps.monthly_usd,
                       f"caller-{caller}-{day}": self.caps.callers[caller]}

    def _resolve_op_hash(
        self,
        operator_id: str,
        *,
        tenant_id: str = "",
        operator_hash: str | None = None,
    ) -> str:
        if operator_hash is not None:
            if not isinstance(operator_hash, str) or not re.fullmatch(r"[0-9a-f]{32}", operator_hash):
                raise SpendRefused("operator_hash must be 32 lowercase hex characters")
            return operator_hash
        tid = tenant_id or self.tenant_id
        try:
            return hash_operator_id(operator_id, tenant_id=tid, signing_key=self.operator_hash_key)
        except ValueError as err:
            raise SpendRefused(str(err)) from err

    def _simultaneous_rows(
        self,
        caller: str,
        op_hash: str,
        tier: str,
        when: datetime,
        caps: SimultaneousCaps,
    ) -> tuple[str, str, str, str, dict[str, float]]:
        day, month = when.strftime("%Y-%m-%d"), when.strftime("%Y-%m")
        if tier == "workbench_fanout":
            tier_key = f"opfanout-{op_hash}-{day}"
        else:
            tier_key = f"optier-{op_hash}-{tier}-{day}"
        limits = {
            f"day-{day}": float(caps.daily_usd),
            f"month-{month}": float(caps.monthly_usd),
            f"caller-{caller}-{day}": float(self.caps.callers[caller]),
            f"op-{op_hash}-{day}": float(caps.operator_total_usd),
            tier_key: caps.cap_for_tier(tier),
        }
        return month, day, tier_key, f"op-{op_hash}-{day}", limits

    def _legacy_carryover_keys(
        self,
        op_hash: str,
        tier: str,
        day: str,
        legacy_op_key: str | None,
    ) -> tuple[list[str], list[tuple[str, str | None]]]:
        modes = TIER_LEGACY_MODES.get(tier)
        if not modes:
            return [], []
        keys: list[str] = []
        pairs: list[tuple[str, str | None]] = []
        for legacy_mode in modes:
            hashed_key = f"opmode-{op_hash}-{legacy_mode}-{day}"
            keys.append(hashed_key)
            unhashed_key = f"opmode-{legacy_op_key}-{legacy_mode}-{day}" if legacy_op_key else None
            if unhashed_key and unhashed_key != hashed_key:
                keys.append(unhashed_key)
            pairs.append((hashed_key, unhashed_key))
        return keys, pairs

    @staticmethod
    def _sum_legacy_carryover(
        current: dict[str, tuple[float, str | None]],
        pairs: list[tuple[str, str | None]],
    ) -> float:
        total = 0.0
        for hashed_key, unhashed_key in pairs:
            h_val, h_etag = current.get(hashed_key, (0.0, None))
            if h_etag is not None:
                total += h_val  # hash-preferred: never double-count unhashed alongside hashed
            elif unhashed_key is not None:
                u_val, _ = current.get(unhashed_key, (0.0, None))
                total += u_val
        return total

    def _apply_limits(
        self,
        partition: str,
        limits: dict[str, float],
        delta: float,
        enforce: bool,
        *,
        carryover_tier_key: str | None = None,
        carryover_pairs: list[tuple[str, str | None]] | None = None,
        carryover_keys: list[str] | None = None,
    ) -> None:
        read_keys = list(limits)
        if carryover_keys:
            read_keys.extend(k for k in carryover_keys if k not in limits)
        for _ in range(RETRIES):
            try:
                current = self.store.read(partition, read_keys)
            except Exception as error:
                raise SpendRefused(f"spend counter unreadable, refusing: {type(error).__name__}") from error
            if enforce:
                carryover = (
                    self._sum_legacy_carryover(current, carryover_pairs)
                    if carryover_pairs
                    else 0.0
                )
                for key, cap in limits.items():
                    effective = current[key][0] + (carryover if key == carryover_tier_key else 0.0)
                    if effective + delta > cap:
                        raise SpendRefused(
                            f"{key.split('-')[0]} cap: ${effective:.4f} committed + "
                            f"${delta:.4f} worst case > cap ${cap:.2f}"
                        )
            rows = {key: (max(0.0, current[key][0] + delta), current[key][1]) for key in limits}
            try:
                self.store.write(partition, rows)
                return
            except Conflict:
                continue
            except Exception as error:
                raise SpendRefused(f"spend counter unwritable, refusing: {type(error).__name__}") from error
        raise SpendRefused(f"spend counter busy after {RETRIES} tries, refusing")

    def _apply(self, caller: str, when: datetime, delta: float, enforce: bool) -> None:
        partition, limits = self._rows(caller, when)
        self._apply_limits(partition, limits, delta, enforce=enforce)

    def reserve(self, caller: str, worst_usd: float) -> datetime:
        """Commits the worst case on the day, month and caller rows; returns when, to settle against the same rows."""
        if caller not in self.caps.callers:
            raise SpendRefused(f"caller {caller!r} has no cap in governance/gateway.yml; refusing")
        when = self.clock()
        self._apply(caller, when, worst_usd, enforce=True)
        return when

    def settle(self, caller: str, when: datetime, reserved_usd: float, actual_usd: float) -> None:
        """Replaces the reservation with the real cost (0 for a call that failed before a response)."""
        self._apply(caller, when, actual_usd - reserved_usd, enforce=False)

    def _lookup_existing(
        self,
        res_key: str,
        idem_key: str | None,
    ) -> dict[str, object] | None:
        try:
            ent, _ = self.reservations_store.get(RESERVATIONS_PARTITION, res_key)
            if ent is not None:
                return ent
            if idem_key is not None:
                idem_ent, _ = self.reservations_store.get(RESERVATIONS_PARTITION, idem_key)
                if idem_ent is not None:
                    winner_id = str(idem_ent.get("reservationId") or "")
                    if winner_id:
                        winner, _ = self.reservations_store.get(RESERVATIONS_PARTITION, f"res-{winner_id}")
                        if winner is not None:
                            return winner
        except Exception as error:
            raise SpendRefused(f"reservation store unreadable, refusing: {type(error).__name__}") from error
        return None

    def _await_existing(self, res_key: str, idem_key: str | None) -> dict[str, object]:
        for _ in range(RETRIES * 2):
            existing = self._lookup_existing(res_key, idem_key)
            if existing is not None and existing.get("status") != "reserving":
                return _entity_to_record(existing)
            time.sleep(0.005)
        existing = self._lookup_existing(res_key, idem_key)
        if existing is not None and existing.get("status") != "reserving":
            return _entity_to_record(existing)
        raise SpendRefused("concurrent reservation still in progress; retry")

    def reserve_simultaneous(
        self,
        caller: str,
        operator_id: str,
        mode: str,
        reservation_id: str,
        worst_usd: float,
        caps: SimultaneousCaps,
        *,
        tenant_id: str = "",
        idempotency_key: str | None = None,
        legacy_op_key: str | None = None,
        operator_hash: str | None = None,
    ) -> dict[str, object]:
        """Idempotently reserves worst_usd atomically across all 5 simultaneous ceilings."""
        res_id = _validate_reservation_id(reservation_id)
        if caller not in self.caps.callers:
            raise SpendRefused(f"caller {caller!r} has no cap in governance/gateway.yml; refusing")
        if (
            isinstance(worst_usd, bool)
            or not isinstance(worst_usd, (int, float))
            or not math.isfinite(worst_usd)
            or worst_usd < 0
        ):
            raise SpendRefused("worst_usd must be a non-negative finite number")
        if worst_usd > caps.per_run_usd:
            raise SpendRefused(f"per-run cap: ${worst_usd:.4f} worst case > cap ${caps.per_run_usd:.2f}")

        tier = normalize_tier(mode)
        op_hash = self._resolve_op_hash(operator_id, tenant_id=tenant_id, operator_hash=operator_hash)
        valid_legacy = _validate_legacy_op_key(legacy_op_key)
        idem_str = str(idempotency_key).strip() if idempotency_key else ""
        res_key = f"res-{res_id}"
        idem_row = _idem_row_key(op_hash, idem_str) if idem_str else None

        existing = self._lookup_existing(res_key, idem_row)
        if existing is not None:
            if existing.get("status") == "reserving":
                return self._await_existing(res_key, idem_row)
            return _entity_to_record(existing)

        when = self.clock()
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        month, day, tier_key, _, limits = self._simultaneous_rows(caller, op_hash, tier, when, caps)
        carryover_keys, carryover_pairs = self._legacy_carryover_keys(op_hash, tier, day, valid_legacy)
        expires = when + timedelta(seconds=self.reservation_ttl_seconds)

        entity: dict[str, object] = {
            "reservationId": res_id,
            "status": "reserving",
            "operatorHash": op_hash,
            "caller": caller,
            "tier": tier,
            "mode": mode,
            "day": day,
            "month": month,
            "usd": float(worst_usd),
            "actualUsd": 0.0,
            "createdUtc": when.isoformat(),
            "expiresUtc": expires.isoformat(),
            "heldUtc": "",
            "idempotencyKey": idem_str,
            "limitsJson": json.dumps(limits, sort_keys=True),
        }
        create_ops: list[tuple[str, str, dict[str, object], str | None]] = [
            ("create", res_key, entity, None)
        ]
        if idem_row is not None:
            create_ops.append((
                "create",
                idem_row,
                {"reservationId": res_id, "operatorHash": op_hash, "idempotencyKey": idem_str},
                None,
            ))

        try:
            self.reservations_store.batch(RESERVATIONS_PARTITION, create_ops)
        except Conflict:
            return self._await_existing(res_key, idem_row)
        except Exception as error:
            raise SpendRefused(f"reservation store unwritable, refusing: {type(error).__name__}") from error

        # Counter increment happens strictly after winning the atomic reservation create.
        try:
            self._apply_limits(
                month,
                limits,
                float(worst_usd),
                enforce=True,
                carryover_tier_key=tier_key,
                carryover_pairs=carryover_pairs,
                carryover_keys=carryover_keys,
            )
        except Exception:
            self._cleanup_failed_reserving(res_key, idem_row)
            raise

        # Finalize reservation entity to status='open'.
        final_entity = dict(entity)
        final_entity["status"] = "open"
        for _ in range(RETRIES):
            try:
                cur, etag = self.reservations_store.get(RESERVATIONS_PARTITION, res_key)
                if cur is None or etag is None:
                    break
                if cur.get("status") != "reserving":
                    return _entity_to_record(cur)
                self.reservations_store.batch(
                    RESERVATIONS_PARTITION,
                    [("update", res_key, final_entity, etag)],
                )
                return _entity_to_record(final_entity)
            except Conflict:
                continue
            except Exception as error:
                raise SpendRefused(f"reservation finalize failed: {type(error).__name__}") from error
        raise SpendRefused("reservation finalize busy, refusing")

    def _cleanup_failed_reserving(self, res_key: str, idem_row: str | None) -> None:
        try:
            ops: list[tuple[str, str, dict[str, object], str | None]] = []
            cur, etag = self.reservations_store.get(RESERVATIONS_PARTITION, res_key)
            if cur is not None and etag is not None and cur.get("status") == "reserving":
                ops.append(("delete", res_key, {}, etag))
            if idem_row is not None:
                idem_cur, idem_etag = self.reservations_store.get(RESERVATIONS_PARTITION, idem_row)
                if idem_cur is not None and idem_etag is not None:
                    ops.append(("delete", idem_row, {}, idem_etag))
            if ops:
                self.reservations_store.batch(RESERVATIONS_PARTITION, ops)
        except Exception:
            # Never mask the original SpendRefused; status='reserving' rows are never reaped or double-counted.
            pass

    def hold_reservation(self, reservation_id: str) -> dict[str, object]:
        """Transitions an open reservation to 'held', surviving midnight rollover and auto-reaping."""
        res_id = _validate_reservation_id(reservation_id)
        res_key = f"res-{res_id}"
        for _ in range(RETRIES):
            try:
                ent, etag = self.reservations_store.get(RESERVATIONS_PARTITION, res_key)
            except Exception as error:
                raise SpendRefused(f"reservation store unreadable, refusing: {type(error).__name__}") from error
            if ent is None or etag is None:
                raise SpendRefused(f"unknown reservation_id {res_id!r}")
            status = str(ent.get("status") or "")
            if status == "held":
                return _entity_to_record(ent)
            if status != "open":
                raise SpendRefused(f"reservation {res_id!r} cannot be held from status {status!r}")
            updated = dict(ent)
            updated["status"] = "held"
            updated["heldUtc"] = self.clock().isoformat()
            try:
                self.reservations_store.batch(RESERVATIONS_PARTITION, [("update", res_key, updated, etag)])
                return _entity_to_record(updated)
            except Conflict:
                continue
            except Exception as error:
                raise SpendRefused(f"reservation store unwritable, refusing: {type(error).__name__}") from error
        raise SpendRefused(f"reservation {res_id!r} busy while holding")

    def _transition_and_settle(
        self,
        reservation_id: str,
        actual_usd: float,
        *,
        allowed_from: tuple[str, ...],
    ) -> dict[str, object]:
        res_id = _validate_reservation_id(reservation_id)
        if (
            isinstance(actual_usd, bool)
            or not isinstance(actual_usd, (int, float))
            or not math.isfinite(actual_usd)
        ):
            raise SpendRefused("actual_usd must be a finite number")
        actual = max(0.0, float(actual_usd))
        res_key = f"res-{res_id}"

        claimed: dict[str, object] | None = None
        prior_status = ""
        for _ in range(RETRIES):
            try:
                ent, etag = self.reservations_store.get(RESERVATIONS_PARTITION, res_key)
            except Exception as error:
                raise SpendRefused(f"reservation store unreadable, refusing: {type(error).__name__}") from error
            if ent is None or etag is None:
                raise SpendRefused(f"unknown reservation_id {res_id!r}")
            status = str(ent.get("status") or "")
            if status in ("settled", "released"):
                return _entity_to_record(ent)
            if status not in allowed_from:
                raise SpendRefused(f"reservation {res_id!r} cannot settle from status {status!r}")
            target_status = "settled" if actual > 0 else "released"
            updated = dict(ent)
            updated["status"] = target_status
            updated["actualUsd"] = actual
            try:
                self.reservations_store.batch(RESERVATIONS_PARTITION, [("update", res_key, updated, etag)])
                claimed = updated
                prior_status = status
                break
            except Conflict:
                continue
            except Exception as error:
                raise SpendRefused(f"reservation store unwritable, refusing: {type(error).__name__}") from error

        if claimed is None:
            raise SpendRefused(f"reservation {res_id!r} busy while settling")

        delta = actual - float(claimed.get("usd") or 0.0)
        limits = json.loads(str(claimed.get("limitsJson") or "{}"))
        partition = str(claimed.get("month") or "")
        try:
            self._apply_limits(partition, limits, delta, enforce=False)
        except Exception:
            # Revert status so held/open reservation is not lost when counter write fails.
            try:
                cur, cur_etag = self.reservations_store.get(RESERVATIONS_PARTITION, res_key)
                if cur is not None and cur_etag is not None:
                    reverted = dict(cur)
                    reverted["status"] = prior_status
                    reverted["actualUsd"] = 0.0
                    self.reservations_store.batch(RESERVATIONS_PARTITION, [("update", res_key, reverted, cur_etag)])
            except Exception:
                pass
            raise
        return _entity_to_record(claimed)

    def settle_reservation(self, reservation_id: str, actual_usd: float) -> dict[str, object]:
        """Reconciles an open or held reservation against actual cost (0 releases)."""
        return self._transition_and_settle(reservation_id, actual_usd, allowed_from=("open", "held"))

    def reconcile_held_reservation(self, reservation_id: str, actual_usd: float) -> dict[str, object]:
        """Reconciles a held reservation against actual cost in its original month partition."""
        return self._transition_and_settle(reservation_id, actual_usd, allowed_from=("held",))

    def reap_expired_open_reservations(self, now_utc: datetime | None = None) -> list[str]:
        """Releases ONLY expired 'open' reservations; never auto-releases 'held' or 'reserving' rows."""
        now = self.clock() if now_utc is None else now_utc
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now = now.astimezone(timezone.utc)
        try:
            entries = self.reservations_store.query(RESERVATIONS_PARTITION)
        except Exception as error:
            raise SpendRefused(f"reservation store unreadable, refusing: {type(error).__name__}") from error

        reaped: list[str] = []
        for row_key, ent, etag in entries:
            if not row_key.startswith("res-") or ent.get("status") != "open":
                continue
            try:
                expires = _parse_utc_iso(ent.get("expiresUtc"))
            except ValueError:
                continue
            if now < expires:
                continue
            res_id = str(ent.get("reservationId") or "")
            releasing = dict(ent)
            releasing["status"] = "releasing"
            try:
                self.reservations_store.batch(RESERVATIONS_PARTITION, [("update", row_key, releasing, etag)])
            except Conflict:
                continue
            limits = json.loads(str(ent.get("limitsJson") or "{}"))
            partition = str(ent.get("month") or "")
            delta = -float(ent.get("usd") or 0.0)
            try:
                self._apply_limits(partition, limits, delta, enforce=False)
            except Exception:
                cur, cur_etag = self.reservations_store.get(RESERVATIONS_PARTITION, row_key)
                if cur is not None and cur_etag is not None and cur.get("status") == "releasing":
                    reverted = dict(cur)
                    reverted["status"] = "open"
                    try:
                        self.reservations_store.batch(
                            RESERVATIONS_PARTITION, [("update", row_key, reverted, cur_etag)]
                        )
                    except Conflict:
                        pass
                raise
            cur, cur_etag = self.reservations_store.get(RESERVATIONS_PARTITION, row_key)
            if cur is not None and cur_etag is not None:
                done = dict(cur)
                done["status"] = "released"
                done["actualUsd"] = 0.0
                done["releasedUtc"] = now.isoformat()
                try:
                    self.reservations_store.batch(RESERVATIONS_PARTITION, [("update", row_key, done, cur_etag)])
                except Conflict:
                    pass
            reaped.append(res_id)
        return reaped

    def remaining_allowance(
        self,
        caller: str,
        operator_id: str,
        mode: str,
        caps: SimultaneousCaps,
        *,
        tenant_id: str = "",
        legacy_op_key: str | None = None,
        operator_hash: str | None = None,
    ) -> dict[str, object]:
        """Returns binding remaining USD and per-ceiling balances from already-incremented counters.
        Never subtracts res-* rows a second time; reports active pending reservations separately by scope.
        """
        if caller not in self.caps.callers:
            raise SpendRefused(f"caller {caller!r} has no cap in governance/gateway.yml; refusing")
        tier = normalize_tier(mode)
        op_hash = self._resolve_op_hash(operator_id, tenant_id=tenant_id, operator_hash=operator_hash)
        valid_legacy = _validate_legacy_op_key(legacy_op_key)
        when = self.clock()
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        month, day, tier_key, _, limits = self._simultaneous_rows(caller, op_hash, tier, when, caps)
        carryover_keys, carryover_pairs = self._legacy_carryover_keys(op_hash, tier, day, valid_legacy)
        read_keys = list(limits) + [k for k in carryover_keys if k not in limits]
        try:
            current = self.store.read(month, read_keys)
        except Exception as error:
            raise SpendRefused(f"spend counter unreadable, refusing: {type(error).__name__}") from error
        carryover = self._sum_legacy_carryover(current, carryover_pairs) if carryover_pairs else 0.0

        by_ceiling: dict[str, float] = {}
        for key, cap in limits.items():
            effective = current[key][0] + (carryover if key == tier_key else 0.0)
            by_ceiling[key] = round(max(0.0, cap - effective), 4)

        try:
            entries = self.reservations_store.query(RESERVATIONS_PARTITION)
        except Exception as error:
            raise SpendRefused(f"reservation store unreadable, refusing: {type(error).__name__}") from error

        tier_day_pending = 0.0
        op_day_pending = 0.0
        day_pending = 0.0
        month_pending = 0.0
        for row_key, ent, _ in entries:
            if not row_key.startswith("res-"):
                continue
            status = str(ent.get("status") or "")
            if status == "held":
                active = True
            elif status == "open":
                try:
                    active = when < _parse_utc_iso(ent.get("expiresUtc"))
                except ValueError:
                    active = False
            else:
                active = False
            if not active:
                continue
            usd = float(ent.get("usd") or 0.0)
            ent_op = str(ent.get("operatorHash") or "")
            ent_tier = str(ent.get("tier") or "")
            ent_day = str(ent.get("day") or "")
            ent_month = str(ent.get("month") or "")
            if ent_month == month:
                month_pending += usd
            if ent_day == day:
                day_pending += usd
                if ent_op == op_hash:
                    op_day_pending += usd
                    if ent_tier == tier:
                        tier_day_pending += usd

        binding_name, binding_val = min(
            [("per_run", float(caps.per_run_usd)), *by_ceiling.items()],
            key=lambda kv: kv[1],
        )
        return {
            "bindingRemainingUsd": round(binding_val, 4),
            "bindingCeilingName": binding_name,
            "pendingReservationsUsd": round(tier_day_pending, 4),
            "pendingReservationsByScope": {
                "tierDay": round(tier_day_pending, 4),
                "operatorDay": round(op_day_pending, 4),
                "day": round(day_pending, 4),
                "month": round(month_pending, 4),
            },
            "perRunCapUsd": float(caps.per_run_usd),
            "ceilings": by_ceiling,
        }
