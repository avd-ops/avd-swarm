# avd-swarm alert job: alert-triggered runbooks. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""The Container Apps Job behind alert-triggered runs (core-and-adapters.md WP6; spec section 3c; ADR 0082 Phase 2).

The path is alert rule, action group, Consumption Logic App, storage queue, this job. The queue message holds
an alert ID and nothing else; the job trusts nothing in it beyond that shape. It enforces receive-first
visibility (< replicaTimeout), drops poison messages (> MAX_DEQUEUE) before ARM/API calls, reads the kill
switch, enforces durable dedup/cooldown and daily wake/LLM ceilings via AlertGateStore, reads the alert back
from Azure Monitor with its own read-only managed identity, and asks the agent API to run at most MAX_RUNBOOKS
read-only runbooks whose `trigger.alert` pattern matches the alert rule's name, with sticky `alert`
provenance. Only a fired alert starts a run; a resolved one is dropped. Nothing here holds a GitHub
credential, a key or a model credential: every hop is a managed identity.

Each message is deleted once handled, including when suppressed by dedup/cooldown or daily wake ceilings, so
KEDA cannot re-wake every polling interval. Only an unreadable kill switch or unreachable configured
AlertGateStore keeps a message hidden up to MAX_DEQUEUE tries. Logs carry runbook IDs, outcomes and counts,
never a host, user or resource name (R17).
"""

from __future__ import annotations

import base64
import email.utils
import fnmatch
import hashlib
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar, Protocol, TypeVar

import yaml

from . import execute, report
from .api import load_all
from .readiness import stamp_sticky_provenance
from .runbook import Runbook

T = TypeVar("T")

ALERT_ID = re.compile(
    r"^/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"(/resourceGroups/[A-Za-z0-9._()-]{1,90})?"
    r"/providers/Microsoft\.AlertsManagement/alerts/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
ALERTS_API = "2019-05-05-preview"
QUEUE_API = "2021-12-02"
TABLE_API = "2021-12-02"
MAX_DEQUEUE = 5
MAX_RUNBOOKS = 2  # per alert, so visibility fits tightened replicaTimeoutSeconds (360..900s)
DEFAULT_REPLICA_TIMEOUT_SECONDS = 900
MIN_REPLICA_TIMEOUT_SECONDS = 360
DEFAULT_DEDUP_WINDOW_MINUTES = 15
DEFAULT_COOLDOWN_MINUTES = 15
DEFAULT_MAX_DAILY_WAKES = 24
DEFAULT_MAX_DAILY_LLM_CALLS = 10
DEFAULT_MAX_RUNBOOK_TOKENS_USD = 0.50
RETRY_STATUSES = (502, 503)  # strictly 502/503 once; never 500, 504, or 4xx
RETRY_SECONDS = 10
_TABLE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{2,62}$")

CLOUD_ENDPOINTS = {
    "commercial": {
        "arm": "https://management.azure.com",
        "queueSuffix": "queue.core.windows.net",
        "tableSuffix": "table.core.windows.net",
    },
    "usgov": {
        "arm": "https://management.usgovcloudapi.net",
        "queueSuffix": "queue.core.usgovcloudapi.net",
        "tableSuffix": "table.core.usgovcloudapi.net",
    },
}
ARM = CLOUD_ENDPOINTS["commercial"]["arm"]
STORAGE = "https://storage.azure.com"


def resolve_cloud_endpoints(cloud: str = "commercial") -> dict[str, str]:
    """Resolves the ARM, Queue, and Table Storage suffixes for 'commercial' or 'usgov', failing closed on unknown values."""
    if not isinstance(cloud, str) or cloud not in CLOUD_ENDPOINTS:
        raise ValueError(f"cloud {cloud!r} isn't in {tuple(CLOUD_ENDPOINTS)}")
    return CLOUD_ENDPOINTS[cloud]


def compute_visibility_timeout(
    replica_timeout_seconds: int = DEFAULT_REPLICA_TIMEOUT_SECONDS,
    *,
    max_runbooks: int = MAX_RUNBOOKS,
    timeout_seconds: int = 300,
) -> int:
    """Computes queue visibility timeout >= 300s and strictly < replica_timeout_seconds."""
    if isinstance(replica_timeout_seconds, bool) or not isinstance(replica_timeout_seconds, int):
        raise ValueError("replica_timeout_seconds must be an integer")
    if replica_timeout_seconds < MIN_REPLICA_TIMEOUT_SECONDS:
        raise ValueError(f"replica_timeout_seconds must be >= {MIN_REPLICA_TIMEOUT_SECONDS}")
    return max(300, min(max_runbooks * timeout_seconds + 120, replica_timeout_seconds - 60))


def http_retry(
    call: Callable[[], T],
    *,
    sleep: Callable[[float], None] = time.sleep,
    backoff_seconds: float = RETRY_SECONDS,
) -> T:
    """Retries ONLY HTTP 502 and 503 once after backoff; 500, 504, and 4xx are strictly non-retryable."""
    try:
        return call()
    except urllib.error.HTTPError as error:
        if error.code not in RETRY_STATUSES:
            raise
        error.close()
    sleep(backoff_seconds)
    return call()


class BadMessage(ValueError):
    pass


def alert_id(message_text: str) -> str:
    """The alert ID from a queue message: base64 of the ID, as the Logic App writes it, or the plain ID."""
    text = message_text.strip()
    if not ALERT_ID.match(text):
        try:
            text = base64.b64decode(text, validate=True).decode("ascii").strip()
        except (ValueError, UnicodeDecodeError) as error:
            raise BadMessage("not an alert ID") from error
    if not ALERT_ID.match(text):
        raise BadMessage("not an alert ID")
    return text


@dataclass
class Alert:
    rule: str       # the alert rule's name (the last segment of its resource ID)
    condition: str  # Fired or Resolved


def read_alert(get_json: Callable[[str], dict], alert: str, cloud: str = "commercial") -> Alert:
    """Reads the alert back from Azure Monitor (Alerts Management), never from the message."""
    arm_base = resolve_cloud_endpoints(cloud)["arm"]
    body = get_json(f"{arm_base}{alert}?api-version={ALERTS_API}")
    essentials = (body.get("properties") or {}).get("essentials") or {}
    rule, condition = essentials.get("alertRule"), essentials.get("monitorCondition")
    if not isinstance(rule, str) or not rule.strip() or not isinstance(condition, str):
        raise ValueError("the alert has no rule or condition")
    return Alert(rule.rstrip("/").rsplit("/", 1)[-1], condition)


def matching(runbooks: dict[str, Runbook], rule: str) -> list[str]:
    """Read-only runbooks whose trigger.alert pattern (a glob, case-insensitive) matches the rule's name."""
    return sorted(
        rid
        for rid, rb in runbooks.items()
        if rb.meta["trigger"].get("runMode") == "read-only"
        and rb.meta.get("runMode", "read-only") == "read-only"
        and "alert" in rb.meta["trigger"]
        and fnmatch.fnmatchcase(rule.lower(), str(rb.meta["trigger"]["alert"]).lower())
    )


def allowed_followup_queries(root: Path, runbook_id: str | None = None, *, limit: int = 5) -> list[str]:
    """Returns allowlisted read-only analytics KQL catalog IDs (non-singleUser, non-optIn; zero write/propose)."""
    catalog_path = root / "catalog" / "kql" / "catalog.yml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or {}
    readonly_analytics = {
        str(entry["id"])
        for entry in (catalog.get("queries") or [])
        if isinstance(entry, dict)
        and entry.get("id")
        and str(entry.get("tablePlan") or "").strip().lower() == "analytics"
        and not bool(entry.get("singleUser"))
        and not bool(entry.get("optIn"))
    }
    allowlists: dict[str, set[str]] = {}
    for path in sorted((root / "governance" / "allowlists").glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        agent = str(data.get("agent") or path.stem).strip()
        allowlists[agent] = {str(q) for q in (data.get("kql") or []) if str(q) in readonly_analytics}

    if not runbook_id:
        if limit <= 0:
            return []
        union_qids = sorted({qid for qids in allowlists.values() for qid in qids})
        return union_qids[:limit]

    runbooks = load_all(root)
    rb = runbooks.get(runbook_id)
    if rb is None:
        if limit <= 0:
            return []
        agent = runbook_id.split(".", 1)[0] if "." in runbook_id else ""
        pool = sorted(allowlists.get(agent, ()))
        return pool[:limit]

    if limit <= 0:
        return []
    agent = str(rb.meta.get("agent") or "")
    agent_allowed = allowlists.get(agent, set())
    ordered: list[str] = []
    for read in rb.meta.get("reads") or []:
        qid = read.get("kql") if isinstance(read, dict) else None
        if isinstance(qid, str) and qid in agent_allowed and qid not in ordered:
            ordered.append(qid)
    for qid in sorted(agent_allowed):
        if qid not in ordered:
            ordered.append(qid)
    return ordered[:limit]


_AGENT_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]*\Z")


def filter_followup_queries(query_ids: object, root: Path, agent: str | None = None) -> list[str]:
    """Filters candidate follow-up query IDs strictly to allowlisted read-only analytics non-singleUser non-optIn IDs."""
    if not isinstance(query_ids, list):
        return []
    catalog_path = root / "catalog" / "kql" / "catalog.yml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or {}
    readonly_analytics = {
        str(entry["id"])
        for entry in (catalog.get("queries") or [])
        if isinstance(entry, dict)
        and entry.get("id")
        and str(entry.get("tablePlan") or "").strip().lower() == "analytics"
        and not bool(entry.get("singleUser"))
        and not bool(entry.get("optIn"))
    }
    allowlists_dir = (root / "governance" / "allowlists").resolve()
    allowed_set: set[str] = set()
    if agent:
        agent_name = str(agent).strip()
        if not _AGENT_ID_RE.fullmatch(agent_name):
            return []
        for path in sorted(allowlists_dir.glob("*.yml")):
            if path.resolve().parent != allowlists_dir:
                continue
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            declared = str(data.get("agent") or path.stem).strip()
            if declared == agent_name or path.stem == agent_name:
                allowed_set |= {str(q) for q in (data.get("kql") or [])} & readonly_analytics
    else:
        for path in sorted(allowlists_dir.glob("*.yml")):
            if path.resolve().parent != allowlists_dir:
                continue
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            allowed_set |= {str(q) for q in (data.get("kql") or [])} & readonly_analytics
    out: list[str] = []
    for raw in query_ids:
        qid = str(raw or "").strip()
        if qid in allowed_set and qid not in out:
            out.append(qid)
    return out


@dataclass
class WakeDecision:
    allowed: bool
    reason: str
    wakes_today: int
    llm_calls_today: int


class AlertGateStore(Protocol):
    def check_and_record_wake(
        self,
        rule: str,
        condition: str,
        *,
        dedup_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES,
        cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
        max_daily_wakes: int = DEFAULT_MAX_DAILY_WAKES,
        record_dedup: bool = True,
        now: float | None = None,
    ) -> WakeDecision: ...

    def check_and_record_dedup(
        self,
        rule: str,
        condition: str,
        *,
        dedup_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES,
        cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
        now: float | None = None,
    ) -> tuple[bool, str]: ...

    def try_consume_llm_call(
        self,
        *,
        max_daily_llm_calls: int = DEFAULT_MAX_DAILY_LLM_CALLS,
        now: float | None = None,
    ) -> tuple[bool, int]: ...

    def record_run_completed(
        self,
        rule: str,
        condition: str,
        *,
        now: float | None = None,
    ) -> None: ...


def _dedup_row_key(rule: str, condition: str) -> str:
    digest = hashlib.sha256(f"{rule.strip().lower()}|{condition.strip().lower()}".encode()).hexdigest()
    return f"dedup_{digest[:32]}"


def _utc_day(now: float | None = None) -> tuple[float, str]:
    ts = float(time.time() if now is None else now)
    return ts, datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d")


class MemoryAlertGateStore:
    """In-memory AlertGateStore for offline tests and local non-Table execution."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._daily: dict[str, dict[str, int]] = {}
        self._dedup: dict[str, dict[str, float]] = {}

    def check_and_record_wake(
        self,
        rule: str,
        condition: str,
        *,
        dedup_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES,
        cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
        max_daily_wakes: int = DEFAULT_MAX_DAILY_WAKES,
        record_dedup: bool = True,
        now: float | None = None,
    ) -> WakeDecision:
        ts, day = _utc_day(now)
        if record_dedup:
            ok, reason = self.check_and_record_dedup(
                rule,
                condition,
                dedup_minutes=dedup_minutes,
                cooldown_minutes=cooldown_minutes,
                now=ts,
            )
            if not ok:
                with self._lock:
                    row = self._daily.get(day) or {"wakes": 0, "llmCalls": 0}
                    wakes_cur, llm_cur = row["wakes"], row["llmCalls"]
                return WakeDecision(
                    allowed=False,
                    reason=reason,
                    wakes_today=wakes_cur,
                    llm_calls_today=llm_cur,
                )
        with self._lock:
            row = self._daily.setdefault(day, {"wakes": 0, "llmCalls": 0})
            if row["wakes"] >= max_daily_wakes:
                return WakeDecision(
                    allowed=False,
                    reason="wake-ceiling-reached",
                    wakes_today=row["wakes"],
                    llm_calls_today=row["llmCalls"],
                )
            row["wakes"] += 1
            wakes_now = row["wakes"]
            llm_now = row["llmCalls"]
        return WakeDecision(
            allowed=True,
            reason="allowed",
            wakes_today=wakes_now,
            llm_calls_today=llm_now,
        )

    def check_and_record_dedup(
        self,
        rule: str,
        condition: str,
        *,
        dedup_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES,
        cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
        now: float | None = None,
    ) -> tuple[bool, str]:
        ts, _ = _utc_day(now)
        key = _dedup_row_key(rule, condition)
        with self._lock:
            entry = self._dedup.get(key)
            if entry is not None:
                last_seen = float(entry.get("lastSeenEpoch", 0.0))
                last_run = float(entry.get("lastRunEpoch", 0.0))
                if dedup_minutes > 0 and last_seen > 0.0 and (ts - last_seen) < dedup_minutes * 60.0:
                    return False, "dedup-suppressed"
                if cooldown_minutes > 0 and last_run > 0.0 and (ts - last_run) < cooldown_minutes * 60.0:
                    return False, "cooldown-suppressed"
            self._dedup[key] = {"lastSeenEpoch": ts, "lastRunEpoch": ts}
            return True, "allowed"

    def try_consume_llm_call(
        self,
        *,
        max_daily_llm_calls: int = DEFAULT_MAX_DAILY_LLM_CALLS,
        now: float | None = None,
    ) -> tuple[bool, int]:
        _, day = _utc_day(now)
        with self._lock:
            row = self._daily.setdefault(day, {"wakes": 0, "llmCalls": 0})
            if row["llmCalls"] >= max_daily_llm_calls:
                return False, row["llmCalls"]
            row["llmCalls"] += 1
            return True, row["llmCalls"]

    def record_run_completed(
        self,
        rule: str,
        condition: str,
        *,
        now: float | None = None,
    ) -> None:
        ts, _ = _utc_day(now)
        key = _dedup_row_key(rule, condition)
        with self._lock:
            entry = self._dedup.setdefault(key, {"lastSeenEpoch": ts, "lastRunEpoch": ts})
            entry["lastRunEpoch"] = ts


class _TableConflict(RuntimeError):
    pass


class TableAlertGateStore:
    """Pure stdlib Azure Table Storage REST + MSI token gate store against ALERT_GATE_TABLE_ENDPOINT / alertgate."""

    def __init__(
        self,
        endpoint: str,
        table_name: str = "alertgate",
        *,
        token: Callable[[str], str] | None = None,
        send: Callable[..., bytes] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        cloud: str = "commercial",
    ) -> None:
        resolve_cloud_endpoints(cloud)
        parsed = urllib.parse.urlsplit(str(endpoint or "").strip())
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("ALERT_GATE_TABLE_ENDPOINT must be an https:// URL")
        if not _TABLE_NAME_RE.fullmatch(table_name):
            raise ValueError("ALERT_GATE_TABLE_NAME must be a valid Azure Table name")
        self.base = endpoint.strip().rstrip("/")
        self.table = table_name
        self.token = token or msi_token
        self.send = send
        self.sleep = sleep

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        hdrs = {
            "Authorization": f"Bearer {self.token(STORAGE)}",
            "x-ms-version": TABLE_API,
            "x-ms-date": email.utils.formatdate(usegmt=True),
            "Accept": "application/json;odata=nometadata",
            "DataServiceVersion": "3.0;NetFx",
        }
        if extra:
            hdrs.update(extra)
        return hdrs

    def _request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        if self.send is not None:
            raw = http_retry(lambda: self.send(method, url, headers, body), sleep=self.sleep)
            return 200, {}, raw

        def _do() -> tuple[int, dict[str, str], bytes]:
            parsed = urllib.parse.urlsplit(url.strip())
            if "Authorization" in headers and (parsed.scheme != "https" or not parsed.netloc):
                raise ValueError("Bearer token requests must use https://")
            req = urllib.request.Request(url, method=method, data=body, headers=headers)
            if getattr(urllib.request.urlopen, "__module__", "") == "urllib.request":
                from .cli import _NoRedirectHandler
                opener = urllib.request.build_opener(_NoRedirectHandler())
                with opener.open(req, timeout=30) as resp:
                    resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status, resp_hdrs, resp.read()
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_hdrs, resp.read()

        return http_retry(_do, sleep=self.sleep)

    def _entity_url(self, partition: str, row_key: str) -> str:
        pk_q = urllib.parse.quote(partition, safe="")
        rk_q = urllib.parse.quote(row_key, safe="")
        return f"{self.base}/{self.table}(PartitionKey='{pk_q}',RowKey='{rk_q}')"

    def _get_entity(self, partition: str, row_key: str) -> tuple[dict | None, str | None]:
        url = self._entity_url(partition, row_key)
        try:
            _status, hdrs, raw = self._request("GET", url, self._headers())
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None, None
            raise
        data = json.loads(raw.decode("utf-8")) if raw else {}
        etag = hdrs.get("etag") or data.get("odata.etag")
        if not etag:
            if self.send is not None:
                etag = "*"
            else:
                raise RuntimeError("alertgate table GET response missing ETag")
        return data, str(etag)

    def _upsert_optimistic(self, partition: str, row_key: str, fields: dict, etag: str | None) -> None:
        payload = json.dumps({"PartitionKey": partition, "RowKey": row_key, **fields}).encode("utf-8")
        if etag is None:
            url = f"{self.base}/{self.table}"
            headers = self._headers({"Content-Type": "application/json"})
            try:
                self._request("POST", url, headers, body=payload)
            except urllib.error.HTTPError as error:
                if error.code in (409, 412):
                    raise _TableConflict("entity created concurrently") from error
                raise
            return

        url = self._entity_url(partition, row_key)
        headers = self._headers({"Content-Type": "application/json", "If-Match": etag})
        try:
            self._request("PUT", url, headers, body=payload)
        except urllib.error.HTTPError as error:
            if error.code in (409, 412):
                raise _TableConflict("entity modified concurrently") from error
            raise

    def _update_daily(self, day: str, mutator: Callable[[int, int], tuple[bool, int, int]]) -> tuple[bool, int, int]:
        for _ in range(4):
            ent, etag = self._get_entity("daily", day)
            wakes = int((ent or {}).get("wakes", 0) or 0)
            llm_calls = int((ent or {}).get("llmCalls", 0) or 0)
            should_write, new_wakes, new_llm = mutator(wakes, llm_calls)
            if not should_write:
                return False, wakes, llm_calls
            try:
                self._upsert_optimistic("daily", day, {"wakes": new_wakes, "llmCalls": new_llm}, etag)
                return True, new_wakes, new_llm
            except _TableConflict:
                continue
        raise RuntimeError("alertgate table optimistic concurrency exhausted")

    def check_and_record_wake(
        self,
        rule: str,
        condition: str,
        *,
        dedup_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES,
        cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
        max_daily_wakes: int = DEFAULT_MAX_DAILY_WAKES,
        record_dedup: bool = True,
        now: float | None = None,
    ) -> WakeDecision:
        ts, day = _utc_day(now)
        if record_dedup:
            ok, reason = self.check_and_record_dedup(
                rule,
                condition,
                dedup_minutes=dedup_minutes,
                cooldown_minutes=cooldown_minutes,
                now=ts,
            )
            if not ok:
                ent, _etag = self._get_entity("daily", day)
                return WakeDecision(
                    allowed=False,
                    reason=reason,
                    wakes_today=int((ent or {}).get("wakes", 0) or 0),
                    llm_calls_today=int((ent or {}).get("llmCalls", 0) or 0),
                )
        wrote, wakes_now, llm_now = self._update_daily(
            day,
            lambda wakes, llm_cnt: (False, wakes, llm_cnt) if wakes >= max_daily_wakes else (True, wakes + 1, llm_cnt),
        )
        if not wrote:
            return WakeDecision(
                allowed=False,
                reason="wake-ceiling-reached",
                wakes_today=wakes_now,
                llm_calls_today=llm_now,
            )
        return WakeDecision(
            allowed=True,
            reason="allowed",
            wakes_today=wakes_now,
            llm_calls_today=llm_now,
        )

    def check_and_record_dedup(
        self,
        rule: str,
        condition: str,
        *,
        dedup_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES,
        cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
        now: float | None = None,
    ) -> tuple[bool, str]:
        ts, _ = _utc_day(now)
        row_key = _dedup_row_key(rule, condition)
        for _ in range(4):
            ent, etag = self._get_entity("dedup", row_key)
            if ent is not None:
                last_seen = float(ent.get("lastSeenEpoch", 0.0) or 0.0)
                last_run = float(ent.get("lastRunEpoch", 0.0) or 0.0)
                if dedup_minutes > 0 and last_seen > 0.0 and (ts - last_seen) < dedup_minutes * 60.0:
                    return False, "dedup-suppressed"
                if cooldown_minutes > 0 and last_run > 0.0 and (ts - last_run) < cooldown_minutes * 60.0:
                    return False, "cooldown-suppressed"
            try:
                self._upsert_optimistic("dedup", row_key, {"lastSeenEpoch": ts, "lastRunEpoch": ts}, etag)
                return True, "allowed"
            except _TableConflict:
                continue
        raise RuntimeError("alertgate dedup optimistic concurrency exhausted")

    def try_consume_llm_call(
        self,
        *,
        max_daily_llm_calls: int = DEFAULT_MAX_DAILY_LLM_CALLS,
        now: float | None = None,
    ) -> tuple[bool, int]:
        _, day = _utc_day(now)
        wrote, _wakes, llm_now = self._update_daily(
            day,
            lambda wakes, llm_cnt: (False, wakes, llm_cnt) if llm_cnt >= max_daily_llm_calls else (True, wakes, llm_cnt + 1),
        )
        return wrote, llm_now

    def record_run_completed(
        self,
        rule: str,
        condition: str,
        *,
        now: float | None = None,
    ) -> None:
        ts, _ = _utc_day(now)
        row_key = _dedup_row_key(rule, condition)
        for _ in range(4):
            ent, etag = self._get_entity("dedup", row_key)
            last_seen = float((ent or {}).get("lastSeenEpoch", ts) or ts)
            try:
                self._upsert_optimistic("dedup", row_key, {"lastSeenEpoch": last_seen, "lastRunEpoch": ts}, etag)
                return
            except _TableConflict:
                continue
        raise RuntimeError("alertgate cooldown completion optimistic concurrency exhausted")


def default_gate_store(env: Mapping[str, str] | None = None, *, cloud: str = "commercial") -> AlertGateStore:
    """Selects TableAlertGateStore when ALERT_GATE_TABLE_ENDPOINT is set, else MemoryAlertGateStore."""
    source = env if env is not None else os.environ
    endpoint = str(source.get("ALERT_GATE_TABLE_ENDPOINT") or "").strip()
    if endpoint:
        table_name = str(source.get("ALERT_GATE_TABLE_NAME") or "alertgate").strip() or "alertgate"
        return TableAlertGateStore(endpoint, table_name, cloud=cloud)
    return MemoryAlertGateStore()


class _UnavailableReads:
    """Fail-closed placeholder Reads when LLM ceiling fallback executes without local LA/MCP reads."""

    def __init__(self) -> None:
        self.scope: dict[str, str] = {}

    def tool(self, name: str, args: dict) -> list[dict]:
        raise RuntimeError("deterministic-fallback-no-local-reads")

    def kql(self, query_id: str) -> list[dict]:
        raise RuntimeError("deterministic-fallback-no-local-reads")


def run_deterministic_fallback(
    rb: Runbook,
    *,
    reads: execute.Reads | None = None,
    root: Path | None = None,
    reason: str | None = None,
) -> dict:
    """Evaluates deterministic facts with investigate=None (0 LLM tokens) and sticky alert provenance."""
    from .cli import ROOT

    eff_root = root or ROOT
    finding = execute.run(rb, reads or _UnavailableReads(), None, "alert")
    finding["llmTokensUsed"] = 0
    if reason:
        finding["reason"] = reason
        finding["investigation"] = {"status": "refused", "reason": reason}
    finding["followUpCatalogQueries"] = allowed_followup_queries(eff_root, rb.id)
    return stamp_sticky_provenance(finding, "alert")


def handle(
    message_text: str,
    get_json: Callable[[str], dict],
    runbooks: dict[str, Runbook],
    run_one: Callable[[str], dict],
    cloud: str = "commercial",
    *,
    root: Path | None = None,
) -> list[str]:
    """One message: log lines with no names. Enforces sticky alert provenance, read-only runMode, and
    allowlisted read-only followUpCatalogQueries."""
    from .cli import ROOT

    eff_root = root or ROOT
    try:
        alert = read_alert(get_json, alert_id(message_text), cloud=cloud)
    except BadMessage:
        return ["dropped a message that isn't an alert ID"]
    except Exception as error:
        return [f"dropped an alert that couldn't be read back ({error_detail(error)})"]
    if alert.condition != "Fired":
        return [f"skipped an alert that is {alert.condition}, not Fired"]
    ids = matching(runbooks, alert.rule)
    if not ids:
        return ["no runbook answers this alert rule"]
    lines = []
    if len(ids) > MAX_RUNBOOKS:
        lines.append(f"{len(ids)} runbooks match; running the first {MAX_RUNBOOKS}")
    for rid in ids[:MAX_RUNBOOKS]:
        rb = runbooks[rid]
        if rb.meta["trigger"].get("runMode") != "read-only" or rb.meta.get("runMode", "read-only") != "read-only":
            lines.append(f"refused {rid}: non-read-only runbook forbidden on alert path")
            continue
        raw_finding = run_one(rid)
        stamped = stamp_sticky_provenance(raw_finding, "alert")
        raw_followups = stamped.get("followUpCatalogQueries")
        if isinstance(raw_followups, list):
            stamped["followUpCatalogQueries"] = filter_followup_queries(
                raw_followups, eff_root, agent=str(rb.meta.get("agent") or "")
            )
        else:
            stamped["followUpCatalogQueries"] = allowed_followup_queries(eff_root, rid)
        lines.append(report.summary(stamped))
    return lines


# --- Azure plumbing: the job's managed identity, Alerts Management and Queue Storage over REST -------------

def http(method: str, url: str, headers: dict, body: bytes | None = None, timeout: int = 60) -> bytes:
    parsed = urllib.parse.urlsplit(url.strip())
    if "Authorization" in headers and (parsed.scheme != "https" or not parsed.netloc):
        raise ValueError("Bearer token requests must use https://")
    request = urllib.request.Request(url, method=method, data=body, headers=headers)
    if getattr(urllib.request.urlopen, "__module__", "") == "urllib.request":
        from .cli import _NoRedirectHandler
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=timeout) as response:
            return response.read()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


_tokens: dict[str, tuple[str, float]] = {}


def msi_token(resource: str, env=os.environ, send=http, now=time.time) -> str:
    """A token from the Container Apps managed identity endpoint (user-assigned when AZURE_CLIENT_ID is set),
    kept until five minutes before it expires."""
    cached = _tokens.get(resource)
    if cached and cached[1] - 300 > now():
        return cached[0]
    query = {"resource": resource, "api-version": "2019-08-01"}
    if env.get("AZURE_CLIENT_ID"):
        query["client_id"] = env["AZURE_CLIENT_ID"]
    raw = json.loads(send("GET", f"{env['IDENTITY_ENDPOINT']}?{urllib.parse.urlencode(query)}",
                          {"X-IDENTITY-HEADER": env["IDENTITY_HEADER"]}))
    _tokens[resource] = (raw["access_token"], float(raw.get("expires_on") or 0))
    return raw["access_token"]


def arm_get_json(
    url: str,
    token=msi_token,
    send=http,
    cloud: str = "commercial",
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    arm_base = resolve_cloud_endpoints(cloud)["arm"]
    raw = http_retry(
        lambda: send("GET", url, {"Authorization": f"Bearer {token(arm_base)}"}),
        sleep=sleep,
    )
    return json.loads(raw)


@dataclass
class Message:
    id: str
    pop_receipt: str
    dequeue_count: int
    text: str


class Queue:
    def __init__(
        self,
        account: str,
        name: str,
        token=msi_token,
        send=http,
        cloud: str = "commercial",
        *,
        sleep: Callable[[float], None] = time.sleep,
    ):
        suffix = resolve_cloud_endpoints(cloud)["queueSuffix"]
        self.base = f"https://{account}.{suffix}/{name}/messages"
        self.token, self.send, self.sleep = token, send, sleep

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token(STORAGE)}", "x-ms-version": QUEUE_API}

    def receive(self, visibility_seconds: int) -> Message | None:
        raw = self.send(
            "GET",
            f"{self.base}?numofmessages=1&visibilitytimeout={visibility_seconds}",
            self._headers(),
        )
        node = ET.fromstring(raw).find("QueueMessage")
        if node is None:
            return None
        return Message(
            node.findtext("MessageId", ""),
            node.findtext("PopReceipt", ""),
            int(node.findtext("DequeueCount", "0") or 0),
            node.findtext("MessageText", ""),
        )

    def delete(self, message: Message) -> None:
        receipt = urllib.parse.quote(message.pop_receipt, safe="")
        self.send("DELETE", f"{self.base}/{message.id}?popreceipt={receipt}", self._headers())


def _parse_int_env(env: Mapping[str, str], key: str, default: int, *, minimum: int = 0) -> int:
    raw = env.get(key)
    if raw is None or not str(raw).strip():
        return default
    val = int(str(raw).strip())
    if val < minimum:
        raise ValueError(f"{key} must be >= {minimum}")
    return val


def _parse_float_env(env: Mapping[str, str], key: str, default: float, *, minimum: float = 0.0) -> float:
    raw = env.get(key)
    if raw is None or not str(raw).strip():
        return default
    val = float(str(raw).strip())
    if not math.isfinite(val) or val < minimum:
        raise ValueError(f"{key} must be a finite number >= {minimum}")
    return val


def _delete_queue_message(queue: Queue, message: Message, visibility: int, out: Callable[[str], None]) -> int:
    try:
        queue.delete(message)
    except Exception as error:
        out(f"error: the message couldn't be deleted ({error_detail(error)}); it comes back after {visibility} seconds")
        return 1
    return 0


def main(
    env: Mapping[str, str] = os.environ,
    out: Callable[[str], None] = print,
    *,
    gate_store: AlertGateStore | None = None,
    reads: execute.Reads | None = None,
    now: float | None = None,
) -> int:
    """The job's entry point: `python -m avd_runner alert-job`. One message per execution, receive-first
    visibility (< replicaTimeout), poison drop (> MAX_DEQUEUE) before ARM/API calls, entry-gate dedup/cooldown
    and daily wake/LLM ceilings, and explicit queue deletion on suppression."""
    from .cli import (
        ROOT,
        TIMEOUT_SECONDS,
        UNREADABLE,
        checked_finding,
        flag_position_with,
        flags,
        post_runbook,
        unreachable,
    )

    cloud = env.get("CLOUD_ENVIRONMENT", "commercial")
    replica_timeout = _parse_int_env(
        env,
        "ALERT_REPLICA_TIMEOUT_SECONDS",
        DEFAULT_REPLICA_TIMEOUT_SECONDS,
        minimum=MIN_REPLICA_TIMEOUT_SECONDS,
    )
    visibility = compute_visibility_timeout(
        replica_timeout,
        max_runbooks=MAX_RUNBOOKS,
        timeout_seconds=TIMEOUT_SECONDS,
    )
    dedup_minutes = _parse_int_env(env, "ALERT_DEDUP_WINDOW_MINUTES", DEFAULT_DEDUP_WINDOW_MINUTES, minimum=0)
    cooldown_primary = str(env.get("ALERT_COOLDOWN_MINUTES") or "").strip()
    cooldown_fallback = str(env.get("ALERT_COOLDOWN_WINDOW_MINUTES") or "").strip()
    cooldown_minutes = _parse_int_env(
        {"ALERT_COOLDOWN_MINUTES": cooldown_primary or cooldown_fallback},
        "ALERT_COOLDOWN_MINUTES",
        DEFAULT_COOLDOWN_MINUTES,
        minimum=0,
    )
    max_daily_wakes = _parse_int_env(env, "ALERT_MAX_DAILY_WAKES", DEFAULT_MAX_DAILY_WAKES, minimum=0)
    max_daily_llm_calls = _parse_int_env(env, "ALERT_MAX_DAILY_LLM_CALLS", DEFAULT_MAX_DAILY_LLM_CALLS, minimum=0)
    max_runbook_tokens_usd = _parse_float_env(
        env, "ALERT_MAX_RUNBOOK_TOKENS_USD", DEFAULT_MAX_RUNBOOK_TOKENS_USD, minimum=0.0
    )

    runbooks = load_all(ROOT)
    config = yaml.safe_load((ROOT / "governance/gateway.yml").read_text(encoding="utf-8"))
    queue = Queue(env["ALERT_QUEUE_ACCOUNT"], env["ALERT_QUEUE_NAME"], cloud=cloud)

    # 1. Receive-first with visibility < replicaTimeout
    try:
        message = queue.receive(visibility)
    except Exception as error:
        out(f"error: the queue couldn't be read ({error_detail(error)})")
        return 1
    if message is None:
        out("no message")
        return 0

    # 2. Poison drop BEFORE any ARM or Agent API calls
    if message.dequeue_count > MAX_DEQUEUE:
        out(f"dropped a message seen {message.dequeue_count} times")
        return _delete_queue_message(queue, message, visibility, out)

    # 3. Kill switch check
    code, detail = flag_position_with(
        lambda url: arm_get_json(url, cloud=cloud),
        env["AZURE_SUBSCRIPTION_ID"],
        env["AVD_SWARM_RESOURCE_GROUP"],
        env.get("AVD_SWARM_SWITCH_TAG", "avd-swarm-switch"),
        list(flags.refusals(config)),
        cloud=cloud,
    )
    if code == UNREADABLE:
        out(f"error: {detail}; the message waits ({message.dequeue_count} of {MAX_DEQUEUE} tries)")
        return 1
    if code != 0:
        out(f"dropped: {detail}")
        return _delete_queue_message(queue, message, visibility, out)

    # 4. Validate alert-ID-only message shape before ARM/gate calls
    try:
        aid = alert_id(message.text)
    except BadMessage:
        out("dropped a message that isn't an alert ID")
        return _delete_queue_message(queue, message, visibility, out)

    # 5. Alert-ID-only re-read from Azure Monitor; keep message on transient ARM errors, drop non-Fired
    try:
        alert_obj = read_alert(lambda url: arm_get_json(url, cloud=cloud), aid, cloud=cloud)
    except ValueError as error:
        out(f"dropped an alert that couldn't be read back ({error_detail(error)})")
        return _delete_queue_message(queue, message, visibility, out)
    except urllib.error.HTTPError as error:
        if error.code in (400, 404):
            out(f"dropped an alert that couldn't be read back ({error_detail(error)})")
            return _delete_queue_message(queue, message, visibility, out)
        out(
            f"error: Azure Monitor read failed ({error_detail(error)}); "
            f"the message waits ({message.dequeue_count} of {MAX_DEQUEUE} tries)"
        )
        return 1
    except Exception as error:
        out(
            f"error: Azure Monitor read failed ({error_detail(error)}); "
            f"the message waits ({message.dequeue_count} of {MAX_DEQUEUE} tries)"
        )
        return 1
    if alert_obj.condition != "Fired":
        out(f"skipped an alert that is {alert_obj.condition}, not Fired")
        return _delete_queue_message(queue, message, visibility, out)

    # 6. Match read-only alert runbooks BEFORE charging daily wake or dedup/cooldown quotas
    ids = matching(runbooks, alert_obj.rule)
    if not ids:
        out("no runbook answers this alert rule")
        return _delete_queue_message(queue, message, visibility, out)

    # 7. Entry gate store: dedup/cooldown check FIRST, then daily wake ceiling (duplicates never burn wake cap)
    try:
        store = gate_store if gate_store is not None else default_gate_store(env, cloud=cloud)
        dedup_ok, dedup_reason = store.check_and_record_dedup(
            alert_obj.rule,
            alert_obj.condition,
            dedup_minutes=dedup_minutes,
            cooldown_minutes=cooldown_minutes,
            now=now,
        )
        if not dedup_ok:
            out(f"suppressed: {dedup_reason}")
            return _delete_queue_message(queue, message, visibility, out)
        wake_decision = store.check_and_record_wake(
            aid,
            "wake",
            dedup_minutes=0,
            cooldown_minutes=0,
            max_daily_wakes=max_daily_wakes,
            record_dedup=False,
            now=now,
        )
    except Exception as error:
        out(
            f"error: alert gate store unavailable ({error_detail(error)}); "
            f"the message waits ({message.dequeue_count} of {MAX_DEQUEUE} tries)"
        )
        return 1
    if not wake_decision.allowed:
        out(f"suppressed: {wake_decision.reason} (wakesToday={wake_decision.wakes_today})")
        return _delete_queue_message(queue, message, visibility, out)

    # 8. Enforce per-runbook budget + daily LLM ceiling
    lines: list[str] = []
    if len(ids) > MAX_RUNBOOKS:
        lines.append(f"{len(ids)} runbooks match; running the first {MAX_RUNBOOKS}")

    for rid in ids[:MAX_RUNBOOKS]:
        rb = runbooks[rid]
        try:
            rb_budget = float((rb.meta.get("budget") or {}).get("tokensUsd", 0.0))
        except (TypeError, ValueError):
            rb_budget = max_runbook_tokens_usd + 1.0
        if not math.isfinite(rb_budget) or rb_budget > max_runbook_tokens_usd:
            finding = run_deterministic_fallback(
                rb,
                reads=reads,
                root=ROOT,
                reason="runbook-budget-exceeds-alert-cap",
            )
            lines.append(report.summary(finding))
            continue

        try:
            llm_allowed, _llm_count = store.try_consume_llm_call(
                max_daily_llm_calls=max_daily_llm_calls,
                now=now,
            )
        except Exception as error:
            out(
                f"error: alert gate store unavailable ({error_detail(error)}); "
                f"the message waits ({message.dequeue_count} of {MAX_DEQUEUE} tries)"
            )
            return 1

        if not llm_allowed:
            finding = run_deterministic_fallback(
                rb,
                reads=reads,
                root=ROOT,
                reason="daily-llm-ceiling-reached",
            )
            lines.append(report.summary(finding))
            continue

        failed_call = False
        try:
            out(f"Asking the agent API to run {rid} (up to {TIMEOUT_SECONDS} seconds)")
            raw_reply = post_runbook(
                env["AGENT_API_URL"],
                env["AGENT_API_RESOURCE"],
                rid,
                "alert",
                token=msi_token,
            )
            finding = checked_finding(raw_reply, rid, "alert")
        except Exception as error:
            failed_call = True
            finding = unreachable(rid, "alert", error)
        finding = stamp_sticky_provenance(finding, "alert")
        if failed_call:
            finding["followUpCatalogQueries"] = []
        elif isinstance(finding.get("followUpCatalogQueries"), list):
            finding["followUpCatalogQueries"] = filter_followup_queries(
                finding["followUpCatalogQueries"],
                ROOT,
                agent=str(rb.meta.get("agent") or ""),
            )
        else:
            finding["followUpCatalogQueries"] = allowed_followup_queries(ROOT, rid)
        lines.append(report.summary(finding))

    try:
        store.record_run_completed(alert_obj.rule, alert_obj.condition, now=now)
    except Exception:
        pass

    for line in lines:
        out(line)
    return _delete_queue_message(queue, message, visibility, out)


def error_detail(error: Exception) -> str:
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTPError {error.code}"
    return type(error).__name__
