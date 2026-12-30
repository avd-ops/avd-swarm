#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""avd-buddy Container App server (docs/buddy-app.md, docs/decisions/0010-avd-buddy-container-app-hosting.md).

Serves:
- The static PWA shell from buddy/app/ with strict CSP, Referrer-Policy and Permissions-Policy headers on every response.
- Deterministic zero-token status (`GET /api/status`) and server-side pseudonymized history (`GET /api/history`).
- Short-poll conversation turns (`POST /api/turns`, `GET /api/turns/{id}?after=n`), enforcing `scripts/voice_check.py`
  against `governance/buddy-voice.yml` before any reply or aside reaches the client.
- Kill switch trip (`POST /api/switch/trip`), requiring exact confirmation of the halt position and refusing any reset.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import itertools
import json
import math
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NamedTuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT, ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_buddy_icons
import scan_issue_leaks
import voice_check
from avd_gate import oversight as gate_oversight
from avd_swarm_mcp import contracts as mcp_contracts
from avd_swarm_mcp import kill_switch as mcp_kill_switch
from avd_swarm_mcp import mission_overview, workload_placement
from avd_swarm_mcp import tools as mcp_tools
from avd_swarm_mcp.egress import (
    apply_f4_guard,
    exclude_ghost_traps,
    normalize_untrusted_text,
)

from buddy import assistant_router, rehydration, transcript_store
from buddy.build_artifacts import (
    CSP_HEADER,
    DEPLOY_CSP_HEADER,
    REFERRER_POLICY,
)
from gateway.avd_gateway import operator_assertion

APP_DIR = ROOT / "buddy/app"
VOICE_SETTINGS_PATH = ROOT / "governance/buddy-voice.yml"

PERMISSIONS_POLICY = (
    "camera=(), microphone=(self), geolocation=()"
    if os.environ.get("BUDDY_ALLOW_VOICE", "false").lower() == "true"
    else "camera=(), microphone=(), geolocation=()"
)

SLASH_COMMAND_TABS = {
    "/assess": "posture",
    "/deploy": "deploy",
    "/triage": "posture",
    "/benchmark": "benchmark",
    "/optimize": "benchmark",
    "/redteam": "plan",
    "/budget": "posture",
    "/rightsize": "placement",
    "/cost": "placement",
    "/place": "placement",
    "/why": "evidence",
    "/halt": "plan",
}

VALID_HALT_POSITIONS = ("halt-actions", "halt-agents", "halt-all")
_ZONE_A_REDIRECTS = {
    "/deploy": "/deploy/",
    "/assess": "/assess/",
    "/status": "/status/",
}
SWITCH_MEANINGS = {
    "run": "Normal operation. Agents may read and propose plans; approved plans may run.",
    "halt-actions": "Write path halted. Agents may still answer read-only questions, but no plan can be approved or executed.",
    "halt-agents": "Agents and MCP tool layer halted. Chat composer is off; use the Cloud Shell blocks for read-only inspection or reset.",
    "halt-all": "AVD Assistant's API and the tool layer's Container App are stopped.",
}

MIME_OVERRIDES = {
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".zip": "application/zip",
}

DEFAULT_FIXTURE_PLAN = {
    "planId": "plan-20261108-01",
    "planHash": "a94f3c81e20b9d74c158a02e88b0194f7c3b2a19d4e6f80123456789abcdef01",
    "action": "hosts.drain-and-restart-agent",
    "targets": ["sh-pooled-03 (hp-contoso-prod)"],
    "expectedEffect": "New sessions stop routing to sh-pooled-03; 0 existing sessions affected; RDAgentBootLoader service restarts.",
    "blastRadius": "1 of 6 session hosts in hp-contoso-prod (0 active user sessions)",
    "why": "sh-pooled-03 missed 4 consecutive heartbeats in WVDAgentHealthStatus over the last 15 minutes while the VM power state is running and 0 sessions are active.",
    "gateResults": [
        {"gate": "Allowlist", "outcome": "pass", "text": "Pass: catalog action hosts.drain-and-restart-agent"},
        {
            "gate": "Says why",
            "outcome": "pass",
            "text": "Pass: cites WVDAgentHealthStatus heartbeat gap and Fact Register ID",
            "devText": "Pass: cites WVDAgentHealthStatus heartbeat gap and Fact Register (C15) ID",
        },
        {"gate": "Live re-read", "outcome": "pass", "text": "Pass: 0 active sessions verified before proposal"},
        {"gate": "Kill switch", "outcome": "pass", "text": "Pass: switch position is run"},
    ],
    "rollback": "az desktopvirtualization sessionhost update -g rg-contoso-prod-avd --host-pool-name hp-contoso-prod -n sh-pooled-03 --allow-new-session true",
    "expiry": "2026-11-08T21:30:00Z (expires in 30m)",
    "approveUrl": "https://github.com/avd-ops/avd-swarm/actions",
}


MAX_BODY_BYTES = 131072
MAX_TURNS = 1024
MAX_IDEMPOTENCY_KEYS = 2048
MAX_TRIP_AUDIT_LOG = 500
MAX_TRIP_RATE_KEYS = 4096
MAX_DAILY_SPEND_KEYS = 1024
SOCKET_TIMEOUT_S = 15.0
MAX_CONCURRENT_REQUESTS = 64
STATUS_CACHE_TTL_S = 30.0
MAX_POLL_RETRIES = 3
STEP_TIMEOUT_S = 30.0
FANOUT_TIMEOUT_S = 180.0
STALL_THRESHOLD_S = 25.0
_DIGITS_RE = re.compile(r"\A\d+\Z")
_UUID_CANONICAL_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
EPHEMERAL_STATE_DISCLOSURE = (
    "maxReplicas=1; in-memory transcripts and idempotency reset on cold restart."
)
_TRIAGE_ARTIFACT_TABS = {
    "switch-not-run": "plan",
    "pending-operator-approval": "plan",
    "spend-alerts": "posture",
    "overdue-teardowns": "posture",
    "findings-by-severity": "posture",
    "oldest-open-item": "evidence",
}
_TAB_TO_GOAL_CATEGORY = {
    "posture": "posture",
    "plan": "plan",
    "evidence": "evidence",
    "deploy": "deploy",
    "benchmark": "benchmark",
    "mission": "overview",
    "placement": "cost",
}
_ALLOWED_PLACEMENT_SCOPES_AND_ROLES = frozenset(
    {
        "Mcp.Tools.Harness.Read",
        "Mcp.Tools.ReadWrite",
        "Workbench.Read",
        "Workbench.Operator",
        "Reader",
        "Operator",
        "user_impersonation",
    }
)


class StaticAsset(NamedTuple):
    content_type: str
    data: bytes
    gzip_data: bytes | None
    etag: str
    compressible: bool


def _parse_finite_timestamp(raw_val: Any) -> float | None:
    if raw_val is None or isinstance(raw_val, bool):
        return None
    try:
        val = float(raw_val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val):
        return None
    return val


def parse_client_principal(
    headers: Mapping[str, str],
    *,
    expected_aud: str = "",
    expected_iss: str = "",
    expected_tid: str = "",
    require_uuid_identity: bool = False,
    require_delegated_scp: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any] | None:
    """Extracts and validates the verified operator identity from Container Apps Easy Auth headers.

    Rejects app-only tokens (`idtyp == "app"`, or `roles` present without delegated `scp`, or empty
    `scp` claims) while preserving compatibility with legacy human Easy Auth test fixtures.
    """
    lowered = {str(k).lower(): v for k, v in headers.items()}
    encoded = str(lowered.get("x-ms-client-principal") or "").strip()
    if not encoded:
        return None
    try:
        raw = base64.b64decode(encoded, validate=True).decode("utf-8")
        payload = json.loads(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    raw_claims = payload.get("claims")
    if not isinstance(raw_claims, list):
        return None
    claims: dict[str, Any] = {}
    scp_present = False
    scp_tokens: list[str] = []
    roles_present = False
    role_tokens: list[str] = []
    for item in raw_claims:
        if isinstance(item, dict) and item.get("typ") is not None:
            typ_str = str(item["typ"])
            val = item.get("val")
            claims[typ_str] = val
            if typ_str in ("scp", "http://schemas.microsoft.com/identity/claims/scope"):
                scp_present = True
                if isinstance(val, list):
                    for entry in val:
                        scp_tokens.extend(str(entry).split())
                elif val is not None:
                    scp_tokens.extend(str(val).split())
            elif typ_str in ("roles", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"):
                roles_present = True
                if isinstance(val, list):
                    for entry in val:
                        role_tokens.extend(str(entry).split())
                elif val is not None:
                    role_tokens.extend(str(val).split())

    idtyp = str(claims.get("idtyp") or "").strip().lower()
    if idtyp == "app":
        return None
    if scp_present and not scp_tokens:
        return None
    if roles_present and not scp_tokens:
        return None
    if require_delegated_scp and not scp_tokens:
        return None

    oid = str(
        claims.get("http://schemas.microsoft.com/identity/claims/objectidentifier")
        or claims.get("oid")
        or ""
    ).strip()
    if not oid:
        return None

    tid = str(
        claims.get("http://schemas.microsoft.com/identity/claims/tenantid")
        or claims.get("tid")
        or ""
    ).strip()

    if require_uuid_identity and not (_UUID_CANONICAL_RE.match(tid) and _UUID_CANONICAL_RE.match(oid)):
        return None

    now = time.time() if now_ts is None else float(now_ts)
    exp_val = _parse_finite_timestamp(claims.get("exp"))
    if exp_val is None or exp_val <= now:
        return None

    if "nbf" in claims and claims.get("nbf") is not None:
        nbf_val = _parse_finite_timestamp(claims.get("nbf"))
        if nbf_val is None or nbf_val > now:
            return None

    exp_aud = expected_aud.strip()
    if exp_aud:
        aud = str(claims.get("aud") or "").strip()
        bare_aud = exp_aud[len("api://") :] if exp_aud.startswith("api://") else ""
        if aud != exp_aud and (not bare_aud or aud != bare_aud):
            return None

    exp_iss = expected_iss.strip()
    if exp_iss:
        iss = str(claims.get("iss") or "").strip()
        if iss != exp_iss:
            return None

    exp_tid = expected_tid.strip()
    if exp_tid and tid != exp_tid:
        return None

    name = str(
        claims.get("preferred_username")
        or claims.get("name")
        or claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name")
        or oid
    ).strip()
    principal_out: dict[str, Any] = {
        "tid": tid,
        "oid": oid,
        "name": name or oid,
        "isPerson": bool(scp_present and scp_tokens and idtyp != "app"),
    }
    if idtyp:
        principal_out["idtyp"] = idtyp
    if scp_present:
        principal_out["scp"] = " ".join(dict.fromkeys(scp_tokens))
    if roles_present:
        principal_out["roles"] = " ".join(dict.fromkeys(role_tokens))
    return principal_out


def fetch_managed_identity_token(resource: str, client_id: str = "") -> str:
    """Fetches a Bearer token from the Container Apps managed identity endpoint when running in Azure."""
    endpoint = os.environ.get("IDENTITY_ENDPOINT", "").strip()
    header = os.environ.get("IDENTITY_HEADER", "").strip()
    if not endpoint or not header or not resource:
        return ""
    params = {"api-version": "2019-08-01", "resource": resource}
    if client_id:
        params["client_id"] = client_id
    url = f"{endpoint}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"X-IDENTITY-HEADER": header}, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return str(data.get("access_token", ""))


def load_static_files(app_dir: Path = APP_DIR) -> dict[str, StaticAsset]:
    """Pre-indexes static files under buddy/app/ with pre-computed ETags and gzip payloads."""
    table: dict[str, StaticAsset] = {}
    root = app_dir.resolve()
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        rel = "/" + file_path.relative_to(root).as_posix()
        ext = file_path.suffix.lower()
        content_type = MIME_OVERRIDES.get(ext, "application/octet-stream")
        data = file_path.read_bytes()
        etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
        compressible = content_type.startswith(
            ("text/", "application/javascript", "application/json", "application/manifest+json", "image/svg+xml")
        )
        gzip_data = gzip.compress(data, compresslevel=6, mtime=0) if (compressible and len(data) >= 256) else None
        table[rel] = StaticAsset(content_type, data, gzip_data, etag, compressible)
    if "/index.html" in table:
        table["/"] = table["/index.html"]
    return table


class Tier2PostureUnavailableError(RuntimeError):
    """Raised when Tier 2 Posture data cannot be fetched or schema-validated from agent_api."""


class Tier2PlacementUnavailableError(RuntimeError):
    """Raised when Tier 2 Workload Placement data cannot be fetched or schema-validated from agent_api."""


class BuddyState:
    """In-memory state for the avd-buddy server process."""

    def __init__(
        self,
        *,
        require_easy_auth: bool = False,
        sim_mode: bool = True,
        switch_position: str = "run",
        token_spend_usd: float = 1.42,
        token_cap_usd: float = 5.0,
        agent_api_url: str = "",
        agent_model: str = "claude-sonnet-5-5",
        agent_identity_app_id: str = "",
        mcp_app_id: str = "",
        buddy_uami_client_id: str = "",
        token_provider: Callable[[], str] | None = None,
        internal_signing_key: str | None = None,
        internal_signing_kid: str | None = None,
        second_brain_dir: Path | None = None,
        assess_dir: Path | None = None,
        remediate_dir: Path | None = None,
        learn_search: bool | None = None,
        learn_opener: Callable[..., Any] | None = None,
        enforce_csrf: bool = False,
        vault_dir: Path | None = None,
        switch_file: Path | None = None,
        runtime_tier: str = "demo",
        app_dir: Path | None = None,
        zone_a_base_url: str = "",
        expected_aud: str = "",
        expected_iss: str = "",
        expected_tid: str = "",
        adaptive_stances: bool | None = None,
        rehydration_ttl_seconds: int = rehydration.DEFAULT_TTL_SECONDS,
        rehydration_now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.require_easy_auth = require_easy_auth
        self.sim_mode = sim_mode
        self.enforce_csrf = enforce_csrf
        self.runtime_tier = runtime_tier
        self.zone_a_base_url = zone_a_base_url.strip()
        self.expected_aud = expected_aud.strip()
        self.expected_iss = expected_iss.strip()
        self.expected_tid = expected_tid.strip()
        self.adaptive_stances = (
            adaptive_stances
            if adaptive_stances is not None
            else (os.environ.get("AVD_ADAPTIVE_STANCES", "1").strip() != "0")
        )
        self.app_dir = (app_dir or APP_DIR).resolve()
        self._csrf_secret = secrets.token_bytes(32)
        self.switch_position = switch_position
        self.token_spend_usd = token_spend_usd
        self.token_cap_usd = token_cap_usd
        self.agent_api_url = agent_api_url.rstrip("/")
        self.agent_model = agent_model
        self.agent_identity_app_id = agent_identity_app_id
        self.mcp_app_id = mcp_app_id
        self.buddy_uami_client_id = buddy_uami_client_id
        self.token_provider = token_provider
        self.internal_signing_key = (
            internal_signing_key
            if internal_signing_key is not None
            else os.environ.get("AVD_INTERNAL_SIGNING_KEY", "")
        )
        self.internal_signing_kid = (
            internal_signing_kid
            if internal_signing_kid is not None
            else (os.environ.get("AVD_INTERNAL_SIGNING_KID", "k1").strip() or "k1")
        )
        self._live_cost_cache: dict[str, Any] | None = None
        self.voice_settings = yaml.safe_load(VOICE_SETTINGS_PATH.read_text(encoding="utf-8"))
        self.triage_cfg = assistant_router.load_yaml_safe(ROOT / "governance/assistant-triage.yml")
        self.prices_cfg = assistant_router.load_yaml_safe(ROOT / "governance/model-prices.yml")
        self.index_cfg = assistant_router.load_yaml_safe(ROOT / "governance/assistant-index.yml")
        self.policy_cfg = assistant_router.load_yaml_safe(ROOT / "governance/policy.yml")
        self.answers_cfg = assistant_router.load_yaml_safe(ROOT / "governance/answers.yml")
        self._trip_timestamps: OrderedDict[str, list[float]] = OrderedDict()
        self.pending_reservations_usd = 0.0
        self.trip_audit_log: deque[dict[str, str]] = deque(maxlen=MAX_TRIP_AUDIT_LOG)
        self.snippet_allowlist = assistant_router.load_snippet_allowlist(ROOT)
        self.mcp_core = mcp_tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=vault_dir,
            switch_file=switch_file,
            egress_mode="redacted",
        )
        brain_sha = str(
            (self.index_cfg.get("sources") or {}).get("avd-second-brain", {}).get("pinned_sha", "0000000")
        )
        sb_dir = second_brain_dir or Path(os.environ.get("AVD_SECOND_BRAIN_PATH") or (ROOT.parent / "avd-ops" / "brain"))
        as_dir = assess_dir or Path(os.environ.get("AVD_ASSESS_PATH") or (ROOT.parent / "avd-assess"))
        default_rem = ROOT / "remediate" if (ROOT / "remediate").is_dir() else (ROOT.parent / "avd-remediate")
        rem_dir = remediate_dir or Path(os.environ.get("AVD_REMEDIATE_PATH") or default_rem)
        indexed_docs = assistant_router.load_docs_from_sources(sb_dir, as_dir, rem_dir)
        baked_db = ROOT / "buddy" / "brain-index.sqlite"
        if indexed_docs:
            self.brain_index = assistant_router.BrainIndex(docs=indexed_docs, pinned_sha=brain_sha)
        elif baked_db.is_file():
            self.brain_index = assistant_router.BrainIndex(pinned_sha=brain_sha, db_path=baked_db)
        else:
            self.brain_index = assistant_router.BrainIndex(pinned_sha=brain_sha)
        self.learn_search = learn_search if learn_search is not None else (os.environ.get("AVD_LEARN_SEARCH", "0").strip() != "0")
        self.learn_opener = learn_opener
        self.static_files = load_static_files(self.app_dir)
        self.turns: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.idempotency_turns: OrderedDict[tuple[str, str], str] = OrderedDict()
        self.assistant_daily_spend_usd: OrderedDict[str, float] = OrderedDict()
        self.pending_plans_count = 0
        self._status_cache_ts: float | None = None
        self.status_cache_ttl_s = STATUS_CACHE_TTL_S
        self.transcript_store = transcript_store.TranscriptStore()
        self.rehydration_store = rehydration.VolatileRehydrationStore(
            ttl_seconds=rehydration_ttl_seconds,
            now_fn=rehydration_now_fn,
        )
        self.replies_since_aside = 99
        self.history: list[dict[str, str]] = [
            {"id": "thread-idle-hosts", "title": "Weekend idle hosts in Sales pool", "updatedAt": "Today, 09:14", "presetKey": "idle-hosts"},
            {"id": "thread-drain-host-03", "title": "Drain sh-pooled-03 and restart agent", "updatedAt": "Today, 08:42", "presetKey": "drain-host"},
            {"id": "thread-deploy-failed", "title": "Subnet overlap on first deployment", "updatedAt": "Yesterday", "presetKey": "deploy-failed"},
            {"id": "thread-max-sessions", "title": "Why maxSessionLimit is 8", "updatedAt": "2 days ago", "presetKey": "max-sessions"},
        ]
        self.estate_status: dict[str, Any] = {
            "estate": "estate-a1f9c204",
            "collectedAt": "2026-11-09T16:20:00Z",
            "overallStatus": "pass",
            "overallScorePct": 94,
            "planes": [
                {"id": "azure", "name": "Azure (avd-azure)", "status": "pass", "scorePct": 96, "pass": 27, "warn": 1, "fail": 0},
                {"id": "entra", "name": "Entra ID (avd-entra)", "status": "pass", "scorePct": 95, "pass": 18, "warn": 1, "fail": 0},
                {"id": "intune", "name": "Intune (avd-intune)", "status": "pass", "scorePct": 92, "pass": 14, "warn": 1, "fail": 0},
                {"id": "m365", "name": "Microsoft 365 (avd-m365)", "status": "pass", "scorePct": 94, "pass": 11, "warn": 1, "fail": 0},
                {"id": "power-platform", "name": "Power Platform (avd-power-platform)", "status": "pass", "scorePct": 91, "pass": 8, "warn": 1, "fail": 0},
            ],
            "hostPools": [
                {
                    "id": "hp-pooled-01",
                    "type": "Pooled",
                    "hostsTotal": 4,
                    "hostsAvailable": 4,
                    "activeSessions": 18,
                    "capacityPct": 56,
                    "autoscale": "enabled",
                }
            ],
            "meterAudit": {
                "runningSessionHosts": 4,
                "deallocatedSessionHosts": 0,
                "unattachedDisks": 0,
                "orphanedNics": 0,
                "publicIps": 0,
                "idleWarnings": [],
            },
            "topFindings": [
                {
                    "checkId": "asm-files-zone-redundant",
                    "plane": "azure",
                    "outcome": "warn",
                    "severity": "medium",
                    "title": "Profile storage account uses LRS instead of ZRS",
                    "askPrompt": "Why is asm-files-zone-redundant warning on our profile storage account and how do we remediate it?",
                }
            ],
        }

    def operator_hash_for(self, principal: dict[str, str]) -> str:
        """Derive a domain-separated 128-bit operatorHash without exposing raw GUIDs."""
        tid = str(principal.get("tid") or "").strip()
        oid = str(principal.get("oid") or "").strip()
        if _UUID_CANONICAL_RE.match(tid) and _UUID_CANONICAL_RE.match(oid):
            # Standardized unkeyed SHA-256 across buddy, agent_api, and mission_store.
            return operator_assertion.derive_operator_hash(tid, oid)
        fallback = f"{tid}:{oid}" if tid else (oid or principal.get("name") or "operator")
        return transcript_store._derive_local_operator_hash(fallback)

    def _signing_key_ready(self) -> bool:
        return bool(
            self.internal_signing_key
            and len(self.internal_signing_key.encode("utf-8")) >= operator_assertion.MIN_KEY_BYTES
        )

    def _store_turn(self, turn_id: str, turn_obj: dict[str, Any]) -> None:
        with self._lock:
            self.turns[turn_id] = turn_obj
            self.turns.move_to_end(turn_id)
            while len(self.turns) > MAX_TURNS:
                self.turns.popitem(last=False)

    def _store_idempotency(self, operator_hash: str, idempotency_key: str, turn_id: str) -> None:
        if not idempotency_key:
            return
        idem_key = (operator_hash, idempotency_key)
        with self._lock:
            self.idempotency_turns[idem_key] = turn_id
            self.idempotency_turns.move_to_end(idem_key)
            while len(self.idempotency_turns) > MAX_IDEMPOTENCY_KEYS:
                self.idempotency_turns.popitem(last=False)

    def _prune_daily_spend(self, today_utc: str | None = None) -> str:
        today = today_utc or datetime.now(UTC).strftime("%Y-%m-%d")
        today_prefix = f"{today}:"
        with self._lock:
            for key in list(self.assistant_daily_spend_usd.keys()):
                if len(key) >= 11 and key[4] == "-" and key[7] == "-" and key[10] == ":" and not key.startswith(today_prefix):
                    del self.assistant_daily_spend_usd[key]
            while len(self.assistant_daily_spend_usd) > MAX_DAILY_SPEND_KEYS:
                self.assistant_daily_spend_usd.popitem(last=False)
        return today

    def _prune_trip_timestamps(self, now_ts: float) -> None:
        with self._lock:
            for oid in list(self._trip_timestamps.keys()):
                fresh = [ts for ts in self._trip_timestamps[oid] if now_ts - ts < 60.0]
                if fresh:
                    self._trip_timestamps[oid] = fresh
                else:
                    del self._trip_timestamps[oid]
            while len(self._trip_timestamps) > MAX_TRIP_RATE_KEYS:
                self._trip_timestamps.popitem(last=False)

    def issue_csrf_token(self, principal_oid: str) -> str:
        msg = f"avd-csrf:{principal_oid or 'anonymous'}".encode()
        return hmac.new(self._csrf_secret, msg, hashlib.sha256).hexdigest()

    def verify_csrf_token(self, principal_oid: str, token: str) -> bool:
        if not token:
            return False
        expected = self.issue_csrf_token(principal_oid)
        return hmac.compare_digest(expected, str(token).strip())

    def binding_cap_summary(
        self,
        mode: str = "chief_of_staff",
        *,
        operator_claim: dict[str, str] | None = None,
        fetch_live: bool = False,
    ) -> dict[str, Any]:
        mode_cfg = assistant_router.resolve_mode_model_config(mode, self.prices_cfg) or {}
        mode_cap = float(mode_cfg.get("daily_cap_usd", 0.25))
        operator_total_cap = float((self.answers_cfg or {}).get("operator_daily_total_cap_usd", 1.40))
        daily_cap = float(self.token_cap_usd)
        budget_gate = self.policy_cfg.get("budgetGate") or {}

        live_cost: dict[str, Any] | None = None
        if self.agent_api_url and not self.sim_mode:
            if fetch_live:
                try:
                    c_status, c_payload = self._agent_api_request(
                        "/cost",
                        method="GET",
                        operator_claim=operator_claim,
                        timeout=2.5,
                    )
                    if c_status == 200 and isinstance(c_payload, dict) and (
                        "bindingRemainingUsd" in c_payload or "binding_remaining_usd" in c_payload
                    ):
                        with self._lock:
                            self._live_cost_cache = dict(c_payload)
                except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
                    pass
            with self._lock:
                live_cost = dict(self._live_cost_cache) if self._live_cost_cache else None

        if live_cost is not None:
            raw_rem = live_cost.get("bindingRemainingUsd", live_cost.get("binding_remaining_usd", 0.0))
            return {
                "mode": mode,
                "modeDailyCapUsd": float(live_cost.get("modeDailyCapUsd", mode_cap)),
                "operatorTotalCapUsd": float(live_cost.get("operatorTotalCapUsd", operator_total_cap)),
                "dailyCapUsd": float(live_cost.get("dailyCapUsd", daily_cap)),
                "modeSpentUsd": float(live_cost.get("modeSpentUsd", 0.0)),
                "pendingReservationsUsd": float(live_cost.get("pendingReservationsUsd", 0.0)),
                "bindingRemainingUsd": round(max(0.0, float(raw_rem)), 2),
                "azurePerRunCapUsd": float(budget_gate.get("perRunCapUsd", 20.0)),
                "azureMonthlyCapUsd": float(budget_gate.get("monthlyCapUsd", 150.0)),
                "source": "live",
            }

        with self._lock:
            self._prune_daily_spend()
            spent_mode = round(sum(v for k, v in self.assistant_daily_spend_usd.items() if k.endswith(f":{mode}")), 2)
        pending_res = round(max(0.0, float(self.pending_reservations_usd)), 4)
        remaining_mode = round(
            max(
                0.0,
                min(
                    mode_cap - spent_mode - pending_res,
                    operator_total_cap - spent_mode - pending_res,
                    daily_cap - spent_mode - pending_res,
                ),
            ),
            2,
        )
        return {
            "mode": mode,
            "modeDailyCapUsd": mode_cap,
            "operatorTotalCapUsd": operator_total_cap,
            "dailyCapUsd": daily_cap,
            "modeSpentUsd": spent_mode,
            "pendingReservationsUsd": pending_res,
            "bindingRemainingUsd": remaining_mode,
            "azurePerRunCapUsd": float(budget_gate.get("perRunCapUsd", 20.0)),
            "azureMonthlyCapUsd": float(budget_gate.get("monthlyCapUsd", 150.0)),
            "source": "offline",
        }

    def build_artifact(self, kind: str, *, operator_claim: dict[str, str] | None = None) -> dict[str, Any]:
        """Build a schema-validated, Ghost-Trap-excluded 0-token artifact via shared avd_swarm_mcp core."""
        if kind == "posture":
            if not self.sim_mode and (bool(self.agent_api_url) or self.runtime_tier == "hosted" or self.require_easy_auth):
                if not self.agent_api_url:
                    raise Tier2PostureUnavailableError("AGENT_API_URL is not configured")
                try:
                    status, env = self._agent_api_request(
                        "/api/artifacts/posture",
                        method="GET",
                        operator_claim=operator_claim,
                    )
                except Exception as exc:
                    raise Tier2PostureUnavailableError(f"agent_api posture request failed: {exc}") from exc
                if status != 200 or not isinstance(env, dict):
                    raise Tier2PostureUnavailableError(f"agent_api posture returned status {status}")
                if env.get("schemaVersion") != "estate-posture/v1":
                    raise Tier2PostureUnavailableError(
                        f"unexpected posture schemaVersion: {env.get('schemaVersion')!r}"
                    )
                try:
                    self.mcp_core.schemas.validate_envelope(env)
                except Exception as exc:
                    raise Tier2PostureUnavailableError(f"invalid estate-posture/v1 envelope: {exc}") from exc
                return env
            res = self.mcp_core.call_tool("avd_posture_get", {"maxRows": 200})
            env = res["structuredContent"]
            if self.mcp_core.vault_dir is None:
                # Populate demo posture rows using existing Contoso estate status when no vault is attached.
                payload = env["payload"]
                payload["planes"] = [
                    {
                        "id": str(p.get("id", "azure")),
                        "status": "ok" if p.get("status") == "pass" else "warn",
                        "gapCount": int(p.get("warn", 0)) + int(p.get("fail", 0)),
                    }
                    for p in (self.estate_status.get("planes") or [])
                ]
                pools_out = []
                for hp in (self.estate_status.get("hostPools") or []):
                    pool_entry: dict[str, Any] = {
                        "poolRef": str(hp.get("id", "hp-pooled-01")),
                        "hostCount": int(hp.get("hostsTotal", 0)),
                        "healthyCount": int(hp.get("hostsAvailable", 0)),
                        "activeSessions": int(hp.get("activeSessions", 0)),
                        "status": "healthy",
                    }
                    hp_placement = hp.get("hostPlacement")
                    if hp_placement in ("azure", "azure-local", "avd-hybrid", "mixed"):
                        pool_entry["hostPlacement"] = hp_placement
                    pools_out.append(pool_entry)
                payload["poolSummaries"] = pools_out
                payload["poolCount"] = len(payload["poolSummaries"])
                az_local = self.estate_status.get("azureLocal")
                if isinstance(az_local, dict):
                    payload["azureLocal"] = {
                        k: max(0, int(az_local.get(k, 0) or 0))
                        if not isinstance(az_local.get(k), bool)
                        else 0
                        for k in (
                            "clusters",
                            "clustersRegistered23h2Plus",
                            "customLocations",
                            "vmInstances",
                            "connectedMachineAgentConnected",
                        )
                    }
                has_hybrid_pool = any(p.get("hostPlacement") == "avd-hybrid" for p in pools_out)
                if self.estate_status.get("hybridIdleSpendWarning") is True or has_hybrid_pool:
                    payload["hybridIdleSpendWarning"] = True
                elif self.estate_status.get("hybridIdleSpendWarning") is False:
                    payload["hybridIdleSpendWarning"] = False
                payload["activeL1Quarantines"] = [
                    {
                        "hostRef": "sh-pooled-05",
                        "readOnly": True,
                        "revertCountdownSeconds": 720,
                        "autoscaleDoubleBillingRisk": True,
                        "l3ChecklistRef": "l3-sec-hold-01",
                    }
                ]
                payload["quarantineCount"] = 1
                self.mcp_core.schemas.validate_envelope(env)
            return env
        if kind == "plan":
            plan_doc = {
                "planId": DEFAULT_FIXTURE_PLAN["planId"],
                "action": "host.restart-agent",
                "cloud": "commercial",
                "targetSurface": "avd",
                "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
                "why": {"kind": "fix", "decision": "dec-0047"},
                "rollback": {"restoreAllowNewSession": True},
                "preconditionState": {
                    "targetDigest": "sh-pooled-03-digest",
                    "allowNewSession": True,
                    "heartbeatFresh": True,
                    "activeSessions": 0,
                    "recentConnectionsInWindow": False,
                    "powerLocked": False,
                    "scalingExcluded": False,
                    "powerState": "running",
                    "availableHostsAfterAction": 3,
                    "requiredAvailableHostsFloor": 2,
                    "inFlightPlanOnPool": None,
                    "serviceHealthClear": True,
                },
            }
            env = self.mcp_core.call_tool("avd_plan_inspect", {"plan": plan_doc})["structuredContent"]
            payload = env["payload"]
            if "oversight" not in payload:
                raw_ov = gate_oversight.evaluate_oversight(plan_doc, root=ROOT)
                payload["oversight"] = {
                    "level": raw_ov["level"],
                    "ceilingLevel": raw_ov["ceilingLevel"],
                    "promotionEligible": bool(raw_ov["promotionEligible"]),
                    "scores": {str(k): int(v) for k, v in (raw_ov.get("scores") or {}).items()},
                    "overriddenFactors": [
                        self.mcp_core.egress.scrub_string(str(f)) for f in (raw_ov.get("overriddenFactors") or [])
                    ],
                    "reasons": [
                        self.mcp_core.egress.scrub_string(str(r)) for r in (raw_ov.get("reasons") or [])
                    ],
                }
            if "stateDiff" not in payload:
                payload["stateDiff"] = mission_overview.build_plan_state_diff(
                    plan_doc,
                    payload["fullPlanHash64"],
                    self.mcp_core.egress,
                    self.mcp_core.egress.verdict_phrases,
                )
            self.mcp_core.schemas.validate_envelope(env)
            return env
        if kind == "mission":
            op_hash = self.operator_hash_for(operator_claim or {})
            stored = self.transcript_store.get_latest_mission(operator_hash=op_hash)
            if isinstance(stored, dict):
                try:
                    self.mcp_core.schemas.validate_envelope(stored)
                    return stored
                except Exception:  # noqa: BLE001 - fail closed on any corrupt stored mission envelope
                    return mission_overview.build_fail_closed_mission_envelope(
                        egress=self.mcp_core.egress,
                        runtime_tier="demo" if self.sim_mode else self.runtime_tier,
                        pending_plans_count=self.pending_plans_count,
                        reason="Stored mission overview failed validation; returning safe fallback.",
                    )
            return mission_overview.build_demo_mission_overview(
                self.mcp_core.egress,
                self.mcp_core.schemas,
                pending_plans_count=self.pending_plans_count,
                switch_position=self.switch_position,
                runtime_tier="demo" if self.sim_mode else self.runtime_tier,
            )
        if kind == "evidence":
            res = self.mcp_core.call_tool("avd_evidence_query", {"queryId": "wvd-agent-health-latest-7d"})
            env = res["structuredContent"]
            met = self.mcp_core.call_tool(
                "avd_evidence_query_metered",
                {"queryId": "wvd-session-diagnostics-basic-24h"},
            )["structuredContent"]["payload"]["queries"][0]
            env["payload"]["queries"].append(met)
            self.mcp_core.schemas.validate_envelope(env)
            return env
        if kind == "deploy":
            res = self.mcp_core.call_tool(
                "avd_blueprint_draft",
                {
                    "parametersFilePath": "parameters/demo-eus2.parameters.json",
                    "parameters": {
                        "location": {"value": "eastus2"},
                        "hostPoolName": {"value": "hp-demo-eus2"},
                        "vmCount": {"value": 2},
                    },
                    "cloudEnvironment": "commercial",
                    "skuName": "Standard_D4s_v5",
                    "region": "eastus2",
                    "hoursPerDay": 10,
                    "vmCount": 2,
                },
            )
            env = res["structuredContent"]
            if isinstance(env, dict) and env.get("schemaVersion") == "byo-blueprint/v1":
                self.mcp_core.schemas.validate_envelope(env)
            return env
        if kind == "benchmark":
            res = self.mcp_core.call_tool(
                "avd_benchmark_compare",
                {
                    "curveMode": "paired-ab",
                    "source": "synthetic",
                    "environment": "lab",
                    "attemptedSteps": 20,
                    "completedSteps": 20,
                    "timeoutCount": 0,
                    "maxRetries": 0,
                    "costSettled": True,
                    "pilotDiffs": [-120.0, -95.0, -110.0, -105.0, -115.0],
                    "confirmatoryDiffs": [-100.0, -108.0, -102.0, -98.0, -112.0],
                    "mde": 50.0,
                    "alpha": 0.05,
                    "comparisonCount": 1,
                    "budgetMaxPairs": 10,
                },
            )
            env = res["structuredContent"]
            if isinstance(env, dict) and env.get("schemaVersion") == "byo-blueprint/v1":
                self.mcp_core.schemas.validate_envelope(env)
            return env
        raise ValueError(f"Unknown artifact kind: {kind!r}")

    def _get_agent_token(self) -> str:
        if self.token_provider is not None:
            return self.token_provider()
        if self.mcp_app_id:
            try:
                return fetch_managed_identity_token(f"api://{self.mcp_app_id}", self.buddy_uami_client_id)
            except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
                return ""
        return ""

    def _validate_if_none_match(self, raw_value: str) -> str:
        cleaned = (raw_value or "").strip()
        if not cleaned or len(cleaned) > 128 or "\r" in cleaned or "\n" in cleaned or "\x00" in cleaned:
            return ""
        return cleaned

    def _validate_agent_api_url(self, base_url: str) -> bool:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False
        raw_allowed = os.environ.get("BUDDY_AGENT_API_ALLOWED_ORIGINS", "").strip()
        if parsed.scheme == "https" and bool(parsed.hostname):
            if raw_allowed and self.runtime_tier == "hosted":
                allowed = {o.strip().rstrip("/").lower() for o in raw_allowed.split(",") if o.strip()}
                origin = f"{parsed.scheme}://{parsed.netloc}".lower()
                return origin in allowed
            return True
        if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            return self.runtime_tier != "hosted"
        return False

    def _is_tier2_placement(self) -> bool:
        return (not self.sim_mode) and (
            bool(self.agent_api_url) or self.runtime_tier == "hosted" or self.require_easy_auth
        )

    @staticmethod
    def parse_workload_placement_query(raw_query: str) -> tuple[dict[str, Any], str]:
        """Parse and strictly validate query params for `GET /api/artifacts/workload-placement`."""
        pairs = urllib.parse.parse_qsl(raw_query or "", keep_blank_values=True)
        seen_lower: set[str] = set()
        focus = "all"
        requested_mode: str | None = None
        intake_params: dict[str, Any] = {}
        forbidden_lower = {k.lower() for k in workload_placement.FORBIDDEN_WORKLOAD_INPUT_KEYS}

        for raw_key, raw_val in pairs:
            workload_placement.reject_smuggling_chars(raw_key, path="queryKey")
            workload_placement.reject_smuggling_chars(raw_val, path=f"query[{raw_key!r}]")
            key_low = raw_key.lower()
            if key_low in seen_lower:
                raise mcp_contracts.InputValidationError(f"Duplicate query parameter {raw_key!r}.")
            seen_lower.add(key_low)
            if key_low in forbidden_lower or raw_key in workload_placement.FORBIDDEN_WORKLOAD_INPUT_KEYS:
                raise mcp_contracts.InputValidationError(f"Forbidden workload query parameter {raw_key!r}.")
            if raw_key == "focus":
                if raw_val not in workload_placement.VALID_TARGET_FOCUSES:
                    raise mcp_contracts.InputValidationError(f"Invalid targetFocus {raw_val!r}.")
                focus = raw_val
            elif raw_key == "mode":
                if raw_val not in ("estate", "intake"):
                    raise mcp_contracts.InputValidationError(f"Invalid mode {raw_val!r}.")
                requested_mode = raw_val
            elif raw_key in assistant_router.WORKLOAD_SLASH_ALLOWED_KEYS:
                intake_params[raw_key] = assistant_router._validate_workload_kv_value(raw_key, raw_val)
            else:
                raise mcp_contracts.InputValidationError(f"Unsupported workload query parameter {raw_key!r}.")

        tool_args = assistant_router.workload_args_from_params(
            intake_params,
            target_focus=focus,
            requested_mode=requested_mode,
        )
        canon_query = urllib.parse.urlencode(sorted(pairs, key=lambda kv: (kv[0], kv[1])))
        return tool_args, canon_query

    def fetch_tier2_workload_placement(
        self,
        *,
        query_string: str = "",
        operator_claim: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Proxy fail-closed to Tier 2 `agent_api` `GET /api/artifacts/workload-placement`."""
        if not self.agent_api_url:
            raise Tier2PlacementUnavailableError("AGENT_API_URL is not configured")
        if not self._signing_key_ready():
            raise Tier2PlacementUnavailableError("internal signing key is missing or too short")
        if not self._validate_agent_api_url(self.agent_api_url):
            raise Tier2PlacementUnavailableError("AGENT_API_URL failed HTTPS/origin validation")
        req_path = "/api/artifacts/workload-placement"
        if query_string:
            req_path = f"{req_path}?{query_string}"
        try:
            status, raw_bytes, _headers = self._agent_api_raw_request(
                req_path,
                method="GET",
                operator_claim=operator_claim,
                timeout=10.0,
                max_bytes=524288,
            )
        except Exception as exc:
            raise Tier2PlacementUnavailableError(f"agent_api workload-placement request failed: {exc}") from exc
        if status != 200:
            raise Tier2PlacementUnavailableError(f"agent_api workload-placement returned status {status}")
        if len(raw_bytes) > 524288:
            raise Tier2PlacementUnavailableError("agent_api workload-placement response exceeded 524288 bytes")
        try:
            env = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Tier2PlacementUnavailableError(f"invalid JSON from agent_api workload-placement: {exc}") from exc
        if not isinstance(env, dict) or env.get("schemaVersion") != workload_placement.WORKLOAD_PLACEMENT_SCHEMA:
            raise Tier2PlacementUnavailableError(
                f"unexpected workload-placement schemaVersion: {env.get('schemaVersion')!r}"
                if isinstance(env, dict)
                else "workload-placement response must be a JSON object"
            )
        try:
            self.mcp_core.schemas.validate_envelope(env)
        except Exception as exc:
            raise Tier2PlacementUnavailableError(f"invalid workload-placement/v1 envelope: {exc}") from exc
        return env

    def build_workload_placement(
        self,
        *,
        query_string: str = "",
        tool_args: dict[str, Any] | None = None,
        operator_claim: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Execute Tier 0 (demo), Tier 1 (local mcp_core), or Tier 2 (fail-closed agent_api proxy)."""
        effective_args = dict(tool_args or {"mode": "estate", "targetFocus": "all"})
        focus = str(effective_args.get("targetFocus") or "all")
        if self.sim_mode:
            if effective_args.get("mode") == "intake":
                return workload_placement.build_workload_placement_envelope(
                    effective_args,
                    egress=self.mcp_core.egress,
                    schemas=self.mcp_core.schemas,
                    vault_dir=None,
                    workload_clock=self.mcp_core.workload_clock,
                    runtime_tier="demo",
                )
            return workload_placement.build_demo_workload_placement(
                self.mcp_core.egress,
                self.mcp_core.schemas,
                target_focus=focus,
                runtime_tier="demo",
                workload_clock=self.mcp_core.workload_clock,
            )
        if self._is_tier2_placement():
            return self.fetch_tier2_workload_placement(
                query_string=query_string,
                operator_claim=operator_claim,
            )
        res = self.mcp_core.call_tool("avd_workload_model", effective_args)
        return res["structuredContent"]

    def _agent_api_raw_request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: dict[str, Any] | None = None,
        operator_claim: dict[str, str] | None = None,
        idempotency_key: str = "",
        timeout: float = 5.0,
        extra_headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        if self.agent_api_url and not self.sim_mode and not self._signing_key_ready():
            return 503, json.dumps({"error": "internal-signing-key-missing"}).encode("utf-8"), {}
        if self.agent_api_url and not self.sim_mode and not self._validate_agent_api_url(self.agent_api_url):
            return 503, json.dumps({"error": "invalid-agent-api-url"}).encode("utf-8"), {}
        parsed_req = urllib.parse.urlsplit(path)
        req_path = parsed_req.path or "/"
        req_query = parsed_req.query or ""
        url = f"{self.agent_api_url}{path}"
        headers = {"Accept": "application/json"}
        if extra_headers:
            for hk, hv in extra_headers.items():
                if hv and "\r" not in hk and "\n" not in hk and "\r" not in hv and "\n" not in hv:
                    headers[hk] = hv
        token = self._get_agent_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if operator_claim:
            headers["X-Avd-Operator-Oid"] = operator_claim.get("oid", "")
            headers["X-Avd-Operator-Name"] = operator_claim.get("name", "")
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        data = b""
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.agent_api_url and not self.sim_mode:
            tid = str((operator_claim or {}).get("tid") or "").strip()
            oid = str((operator_claim or {}).get("oid") or "").strip()
            if not (_UUID_CANONICAL_RE.match(tid) and _UUID_CANONICAL_RE.match(oid)):
                if self.require_easy_auth or self.runtime_tier == "hosted":
                    return 401, json.dumps({"error": "invalid-operator-identity"}).encode("utf-8"), {}
                tid = str(uuid.uuid5(uuid.NAMESPACE_OID, f"avd-local-tid:{tid or 'default'}"))
                oid = str(uuid.uuid5(uuid.NAMESPACE_OID, f"avd-local-oid:{oid or 'sim-operator'}"))
            assertion = operator_assertion.sign_assertion(
                signing_key=self.internal_signing_key,
                kid=self.internal_signing_kid,
                tid=tid,
                oid=oid,
                method=method,
                path=req_path,
                query=req_query,
                idempotency_key=idempotency_key,
                body=data,
                caller_class="person",
            )
            headers[operator_assertion.ASSERTION_HEADER] = assertion
        req = urllib.request.Request(
            url,
            data=(data if body is not None else None),
            headers=headers,
            method=method,
        )

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        else:
            opener = urllib.request.build_opener(_NoRedirect())
        eff_timeout = min(float(timeout), 10.0) if max_bytes is not None else float(timeout)
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                if max_bytes is not None:
                    raw_bytes = resp.read(max_bytes + 1)
                    if len(raw_bytes) > max_bytes:
                        raise ValueError(f"upstream response exceeded {max_bytes} bytes")
                else:
                    raw_bytes = resp.read()
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                return resp.status, raw_bytes, resp_headers
        except urllib.error.HTTPError as err:
            if max_bytes is not None:
                raw_bytes = err.read(max_bytes + 1)
                if len(raw_bytes) > max_bytes:
                    raise ValueError(f"upstream error response exceeded {max_bytes} bytes") from err
            else:
                raw_bytes = err.read()
            resp_headers = {str(k).lower(): str(v) for k, v in (err.headers.items() if err.headers else [])}
            return err.code, raw_bytes, resp_headers

    def _agent_api_request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: dict[str, Any] | None = None,
        operator_claim: dict[str, str] | None = None,
        idempotency_key: str = "",
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, Any]]:
        status, raw_bytes, _headers = self._agent_api_raw_request(
            path,
            method=method,
            body=body,
            operator_claim=operator_claim,
            idempotency_key=idempotency_key,
            timeout=timeout,
        )
        raw = raw_bytes.decode("utf-8", errors="replace")
        try:
            return status, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return status, {"error": raw}

    def _should_fanout(self, question: str, compute_tier: str) -> bool:
        if os.environ.get("AVD_WORKBENCH_FANOUT", "0").strip() != "1":
            return False
        if compute_tier == "deep":
            return True
        low = (question or "").lower()
        domains = 0
        if any(tok in low for tok in ("host", "pool", "session", "cloud pc", "wvd", "drain")):
            domains += 1
        if any(tok in low for tok in ("cost", "spend", "budget", "license", "sku", "idle", "savings")):
            domains += 1
        if any(tok in low for tok in ("intune", "policy", "filter", "compliance", "drift")):
            domains += 1
        return domains >= 2

    def sync_status_from_agent_api(
        self,
        operator_claim: dict[str, str],
        *,
        force_refresh: bool = False,
    ) -> None:
        if self.sim_mode or not self.agent_api_url or not force_refresh:
            return
        try:
            status, payload = self._agent_api_request("/healthz", method="GET", operator_claim=operator_claim, timeout=2.5)
            if status == 200 and isinstance(payload.get("meter"), dict):
                meter = payload["meter"]
                with self._lock:
                    if "spentUsd" in meter:
                        self.token_spend_usd = float(meter["spentUsd"])
                    if "capUsd" in meter:
                        self.token_cap_usd = float(meter["capUsd"])
                    if meter.get("stopped") and self.switch_position == "run":
                        self.switch_position = "halt-agents"
                    self._status_cache_ts = time.monotonic()
            c_status, c_payload = self._agent_api_request("/cost", method="GET", operator_claim=operator_claim, timeout=2.5)
            if c_status == 200 and isinstance(c_payload, dict) and (
                "bindingRemainingUsd" in c_payload or "binding_remaining_usd" in c_payload
            ):
                with self._lock:
                    self._live_cost_cache = dict(c_payload)
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
            return

    def build_inbox_items(self) -> tuple[list[dict[str, str]], str]:
        """Compute 0-token, redacted, Ghost-Trap-excluded `inboxItems` via `rank_triage_items` (fail-closed)."""
        try:
            spend_alerts: list[str] = []
            if self.token_cap_usd > 0 and self.token_spend_usd >= self.token_cap_usd:
                spend_alerts.append(
                    f"Token cap reached (${self.token_spend_usd:.2f} / ${self.token_cap_usd:.2f})"
                )
            elif self.token_cap_usd > 0 and self.token_spend_usd >= 0.8 * self.token_cap_usd:
                spend_alerts.append(
                    f"Token spend near cap (${self.token_spend_usd:.2f} / ${self.token_cap_usd:.2f})"
                )
            status_snapshot = {
                "switchPosition": self.switch_position,
                "switchMeaning": SWITCH_MEANINGS.get(self.switch_position, ""),
                "pendingPlans": self.pending_plans_count,
                "spendAlerts": exclude_ghost_traps(spend_alerts),
                "overdueRuns": exclude_ghost_traps(list(self.estate_status.get("overdueRuns") or [])),
                "findings": exclude_ghost_traps(list(self.estate_status.get("topFindings") or [])),
                "openItems": exclude_ghost_traps(list(self.estate_status.get("openItems") or [])),
            }
            ranked = assistant_router.rank_triage_items(status_snapshot, self.triage_cfg)
            cleaned: list[dict[str, str]] = []
            verdict_phrases = self.mcp_core.egress.verdict_phrases
            for item in exclude_ghost_traps(ranked):
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("kind") or "oldest-open-item").strip()
                raw_title = self.mcp_core.egress.scrub_string(str(item.get("title") or ""))
                raw_detail = self.mcp_core.egress.scrub_string(str(item.get("detail") or ""))
                safe_title = apply_f4_guard(raw_title, verdict_phrases)[:160]
                safe_detail = apply_f4_guard(raw_detail, verdict_phrases)[:240]
                cleaned.append(
                    {
                        "kind": kind,
                        "title": safe_title,
                        "detail": safe_detail,
                        "artifactTab": _TRIAGE_ARTIFACT_TABS.get(kind, "mission"),
                    }
                )
            return cleaned, "ok"
        except Exception:  # noqa: BLE001 - fail closed to empty inbox on any triage/scrub error
            return [], "unavailable"

    @staticmethod
    def _utc_now_iso() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _append_trace_event(
        self,
        turn_obj: dict[str, Any],
        *,
        actor: str = "coordinator",
        kind: str = "tool_call",
        summary: str = "",
        ref_id: str | None = None,
        claim_status: str | None = None,
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            trace = turn_obj.get("trace")
            if not isinstance(trace, list):
                trace = []
                turn_obj["trace"] = trace
            prev_max = max(
                (int(e["seq"]) for e in trace if isinstance(e, dict) and isinstance(e.get("seq"), int) and not isinstance(e.get("seq"), bool)),
                default=0,
            )
            ev: dict[str, Any] = {
                "seq": prev_max + 1,
                "timestampUtc": timestamp_utc or self._utc_now_iso(),
                "actor": actor if actor in mission_overview.VALID_ACTOR_IDS else "coordinator",
                "kind": kind if kind in mission_overview.VALID_TRACE_KINDS else "tool_call",
                "summary": str(summary or kind)[:160],
                "refId": ref_id,
                "claimStatus": claim_status if claim_status in mission_overview.VALID_CLAIM_STATUSES else None,
            }
            trace.append(ev)
            dropped = int(turn_obj.get("droppedCount", 0) or 0)
            while len(trace) > mission_overview.MAX_TRACE_ITEMS:
                trace.pop(0)
                dropped += 1
            turn_obj["droppedCount"] = dropped
            turn_obj["lastProgressMonotonic"] = time.monotonic()
            return ev

    def _add_turn_attention(self, turn_obj: dict[str, Any], reason_code: str, summary: str) -> bool:
        if reason_code not in mission_overview.ALL_ATTENTION_CODES:
            return False
        surface = "center" if reason_code in mission_overview.CENTER_ATTENTION_CODES else "mission"
        with self._lock:
            att = turn_obj.get("attention")
            if not isinstance(att, list):
                att = []
                turn_obj["attention"] = att
            for existing in att:
                if isinstance(existing, dict) and existing.get("reasonCode") == reason_code:
                    return False
            att.append({"reasonCode": reason_code, "summary": summary[:160], "surface": surface})
            return True

    def _goal_category_for_turn(self, turn_obj: dict[str, Any]) -> str:
        tab = str(turn_obj.get("artifactTab") or "").strip().lower()
        if tab in _TAB_TO_GOAL_CATEGORY:
            return _TAB_TO_GOAL_CATEGORY[tab]
        if turn_obj.get("plan") is not None:
            return "plan"
        stance = str(turn_obj.get("stance") or "brief").strip().lower()
        if stance == "challenge":
            return "plan"
        if stance == "explain":
            return "evidence"
        return "overview"

    def _save_mission_for_turn(
        self,
        turn_obj: dict[str, Any],
        operator_claim: dict[str, str],
        *,
        claims: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any] | None:
        if not mission_overview.mission_overview_enabled():
            return None
        raw_mid = turn_obj.get("missionId")
        try:
            mission_id = mission_overview.validate_mission_id(str(raw_mid)) if raw_mid else mission_overview.generate_mission_id("msn")
        except ValueError:
            mission_id = mission_overview.generate_mission_id("msn")
        turn_obj["missionId"] = mission_id

        stage_raw = turn_obj.get("stage", 1)
        stage_int = int(stage_raw) if isinstance(stage_raw, int) and not isinstance(stage_raw, bool) and 0 <= stage_raw <= 3 else 1
        status_str = str(turn_obj.get("status") or "completed")
        closeout_status = str(turn_obj.get("closeoutStatus") or "")
        if closeout_status not in mission_overview.VALID_CLOSEOUT_STATUSES:
            if self.switch_position != "run":
                closeout_status = "halted"
            elif status_str == "running":
                closeout_status = "partial"
            elif "run-failed" in (turn_obj.get("events") or []):
                closeout_status = "failed"
            else:
                closeout_status = "completed"

        att = list(turn_obj.get("attention") or [])
        if self.switch_position != "run" and not any(a.get("reasonCode") == "kill_switch_active" for a in att if isinstance(a, dict)):
            att.append(
                {
                    "reasonCode": "kill_switch_active",
                    "summary": f"Kill switch is set to {self.switch_position}; new actions paused.",
                    "surface": "center",
                }
            )
        if self.pending_plans_count > 0 and not any(a.get("reasonCode") == "needs_you_out_of_band" for a in att if isinstance(a, dict)):
            att.append(
                {
                    "reasonCode": "needs_you_out_of_band",
                    "summary": f"{self.pending_plans_count} pending plan bundle(s) await out-of-band operator review.",
                    "surface": "center",
                }
            )

        trace_list = [e for e in (turn_obj.get("trace") or []) if isinstance(e, dict)]
        thread_status = "done" if status_str == "completed" and closeout_status == "completed" else ("blocked" if closeout_status in ("failed", "halted", "blocked") else "active")
        goal_cat = self._goal_category_for_turn(turn_obj)
        threads = [
            {
                "id": f"th-{goal_cat}",
                "title": f"{goal_cat.title()} review",
                "outcome": str(turn_obj.get("answer") or "Turn in progress.")[:160],
                "status": thread_status,
                "specialists": ["readiness"] if goal_cat in ("overview", "posture", "readiness", "evidence") else ["deploy"],
            }
        ]
        token_cost = turn_obj.get("tokenCost", 0)
        is_zero = (not isinstance(token_cost, bool)) and float(token_cost or 0) == 0.0
        cost_status = "zero_deterministic" if (is_zero and stage_int < 3) else ("reserved_hold" if status_str == "running" else "settled")
        op_hash = self.operator_hash_for(operator_claim)
        cap_summary = self.binding_cap_summary(str(turn_obj.get("assistantMode") or "chief_of_staff"))

        env = mission_overview.build_mission_overview_envelope(
            egress=self.mcp_core.egress,
            schemas=self.mcp_core.schemas,
            mission_id=mission_id,
            goal_category=goal_cat,
            stage=stage_int,
            attention=att,
            threads=threads,
            specialists=[],
            trace=trace_list,
            claims=claims,
            closeout_status=closeout_status,
            cost_status=cost_status,
            token_cost_usd=0.0 if cost_status == "zero_deterministic" else (None if status_str == "running" else float(token_cost or 0.0)),
            binding_remaining_usd=float(cap_summary.get("bindingRemainingUsd", 0.0)),
            pending_plans_count=self.pending_plans_count,
            runtime_tier="demo" if self.sim_mode else self.runtime_tier,
            layer=stage_int,
        )
        self.transcript_store.save_mission(env, operator_hash=op_hash)
        return env

    def get_mission_for_turn(self, turn_obj: dict[str, Any], operator_claim: dict[str, str]) -> dict[str, Any] | None:
        if not mission_overview.mission_overview_enabled():
            return None
        raw_mid = turn_obj.get("missionId")
        if not raw_mid:
            return None
        op_hash = self.operator_hash_for(operator_claim)
        try:
            return self.transcript_store.get_mission(str(raw_mid), operator_hash=op_hash)
        except ValueError:
            return None

    def trip_agent_api_stop(self, position: str, operator_claim: dict[str, str]) -> None:
        if self.sim_mode or not self.agent_api_url or position not in ("halt-agents", "halt-all"):
            return
        try:
            self._agent_api_request(
                "/stop",
                method="POST",
                body={"reason": f"avd-buddy kill switch tripped to {position} by {operator_claim.get('name', 'operator')}"},
                operator_claim=operator_claim,
                timeout=3.0,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
            return

    def _estate_names(self) -> list[str]:
        """Extract estate/pool/host identifiers from loaded estate snapshot (no hardcoded Contoso list)."""
        names: set[str] = set()
        est = str(self.estate_status.get("estate", "")).strip()
        if est:
            names.add(est)
        for pool in self.estate_status.get("hostPools") or []:
            if isinstance(pool, dict):
                pid = str(pool.get("id", "")).strip()
                if pid:
                    names.add(pid)
                for h in pool.get("hosts") or []:
                    if isinstance(h, dict) and h.get("name"):
                        names.add(str(h["name"]).strip())
                    elif isinstance(h, str) and h.strip():
                        names.add(h.strip())
        return sorted(names)

    def _apply_voice_check(
        self,
        *,
        question: str,
        humor: str,
        events: set[str],
        server_events: set[str] | None = None,
        assistant_mode: str = "chief_of_staff",
        stance: str | None = None,
        answer: str,
        raw_aside: str | None,
    ) -> tuple[str, str | None, str, list[str]]:
        effective_stance = stance if stance in assistant_router.CANONICAL_STANCES else None
        turn_check = voice_check.Turn(
            events=events,
            server_events=server_events or set(),
            operator_text=question,
            language="en",
            humor_setting="off" if humor == "off" else "light",
            assistant_mode=assistant_mode,
            stance=effective_stance,
            replies_since_aside=self.replies_since_aside,
        )
        mode = voice_check.get_mode(turn_check, self.voice_settings)
        clean_answer, verdict_findings = voice_check.redact_verdicts(answer, self.voice_settings)
        final_aside: str | None = None
        estate_names = self._estate_names()
        # F16 / ADR 0073: allow aside on routine `light` brief/explain turns; drop on challenge/hard-steady.
        if raw_aside and voice_check.aside_allowed(turn_check, self.voice_settings):
            findings = voice_check.check_reply(
                turn_check,
                raw_aside,
                self.voice_settings,
                estate_names=estate_names,
            )
            if not findings:
                final_aside = raw_aside
                self.replies_since_aside = 0
            else:
                self.replies_since_aside += 1
        else:
            self.replies_since_aside += 1
        return mode, final_aside, clean_answer, verdict_findings

    def _record_history_item(self, turn_id: str, question: str) -> None:
        summary = transcript_store.redact_text(" ".join(question.strip().split()))
        if len(summary) > 52:
            summary = summary[:49].rstrip() + "..."
        with self._lock:
            self.history.insert(
                0,
                {
                    "id": f"thread-{turn_id}",
                    "title": summary or "Conversation turn",
                    "updatedAt": "Just now",
                    "presetKey": "",
                },
            )
            del self.history[20:]

    @staticmethod
    def _detect_sticky_unattended_provenance(
        question: str,
        context: Any = "",
        *,
        sticky_provenance: Any = None,
        sticky_finding_only: Any = False,
    ) -> str | None:
        """Detect pasted `schedule` or `alert` evidence so provenance cannot be laundered to `avd-buddy`.

        `sticky_provenance` / `sticky_finding_only` are unidirectional escalation-only hints: `"alert"`
        and `"schedule"` (or `sticky_finding_only is True`) escalate; values like `"avd-buddy"` or
        `False` never downgrade unattended provenance detected in `question` or `context`.
        """
        if isinstance(sticky_provenance, str):
            sp_low = sticky_provenance.strip().lower()
            if sp_low in ("alert", "schedule"):
                return sp_low

        def _origin_token(val: Any) -> str | None:
            if not isinstance(val, str):
                return None
            low = val.strip().lower()
            return low if low in ("alert", "schedule") else None

        def _inspect_mapping(node: Any, depth: int = 0) -> str | None:
            if depth > 8:
                return None
            if isinstance(node, Mapping):
                for key in ("stickyProvenance", "threadStartedBy", "source"):
                    hit = _origin_token(node.get(key))
                    if hit:
                        return hit
                prov_val = node.get("provenance")
                hit_prov = _origin_token(prov_val)
                if hit_prov:
                    return hit_prov
                if isinstance(prov_val, Mapping):
                    nested_hit = _inspect_mapping(prov_val, depth + 1)
                    if nested_hit:
                        return nested_hit
                if node.get("findingOnly") is True:
                    serialized = json.dumps(node, default=str).lower()
                    return "schedule" if "schedule" in serialized else "alert"
                for v in node.values():
                    if isinstance(v, (Mapping, list)):
                        nested_hit = _inspect_mapping(v, depth + 1)
                        if nested_hit:
                            return nested_hit
            elif isinstance(node, list):
                for item in node:
                    nested_hit = _inspect_mapping(item, depth + 1)
                    if nested_hit:
                        return nested_hit
            return None

        if isinstance(context, Mapping):
            hit = _inspect_mapping(context)
            if hit:
                return hit
            context_str = json.dumps(context, default=str)
        else:
            context_str = str(context or "")
            stripped_ctx = context_str.strip()
            if stripped_ctx.startswith(("{", "[")):
                try:
                    parsed_ctx = json.loads(stripped_ctx)
                except ValueError:
                    parsed_ctx = None
                if parsed_ctx is not None:
                    hit = _inspect_mapping(parsed_ctx)
                    if hit:
                        return hit

        combined = normalize_untrusted_text(f"{question or ''}\n{context_str}")
        if not combined.strip():
            return None

        m = re.search(
            r"""(?:stickyProvenance|threadStartedBy|provenance|source)\s*["']?\s*[:=]\s*["']?(alert|schedule)\b""",
            combined,
            re.IGNORECASE,
        )
        if m:
            return m.group(1).lower()

        m_nested = re.search(
            r"""provenance\s*["']?\s*[:=]\s*\{[^{}]*?(?:source|threadStartedBy)\s*["']?\s*[:=]\s*["']?(alert|schedule)\b""",
            combined,
            re.IGNORECASE,
        )
        if m_nested:
            return m_nested.group(1).lower()

        m_prose = re.search(r"""\(\s*started\s+by\s+(alert|schedule)\s*\)|\bstarted\s+by\s+(alert|schedule)\b""", combined, re.IGNORECASE)
        if m_prose:
            return (m_prose.group(1) or m_prose.group(2)).lower()

        if re.search(r"""findingOnly\s*["']?\s*[:=]\s*true\b""", combined, re.IGNORECASE):
            if re.search(r"\bschedule\b", combined, re.IGNORECASE):
                return "schedule"
            return "alert"
        if "avd-morning-brief/v1" in combined.lower():
            return "schedule"
        if sticky_finding_only is True:
            return "alert"
        return None

    def build_monitoring_timeline_card(
        self,
        *,
        query_string: str = "",
        operator_claim: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a deterministic, zero-LLM `avd-session-timeline-card/v1` payload."""
        pairs = urllib.parse.parse_qsl(query_string or "", keep_blank_values=True)
        allowed_params = frozenset(
            {
                "missionId",
                "userHandle",
                "hostHandle",
                "poolHandle",
                "correlationHandle",
                "readinessTier",
                "fallbackReason",
                "truncated",
                "threadStartedBy",
            }
        )
        params: dict[str, str] = {}
        for raw_k, raw_v in pairs:
            clean_k = normalize_untrusted_text(raw_k).strip()
            clean_v = normalize_untrusted_text(raw_v).strip()
            if clean_k not in allowed_params or len(clean_v) > 128 or clean_k in params:
                raise mcp_contracts.InputValidationError(f"Invalid timeline query parameter {raw_k!r}")
            params[clean_k] = clean_v

        mission_id = params.get("missionId") or "msn-demo000000000000000000000001"
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,127}", mission_id):
            raise mcp_contracts.InputValidationError("Invalid missionId")

        readiness_tier = params.get("readinessTier") or "full"
        if readiness_tier not in ("full", "wvd-only", "unavailable"):
            raise mcp_contracts.InputValidationError("Invalid readinessTier")

        truncated = False
        if "truncated" in params:
            raw_trunc = params["truncated"].lower()
            if raw_trunc not in ("true", "false", "1", "0"):
                raise mcp_contracts.InputValidationError("Invalid truncated flag")
            truncated = raw_trunc in ("true", "1")

        valid_fallback_reasons = ("none", "llm-disabled", "prompt-shields-fail-closed", "budget-capped", "offline")
        if "fallbackReason" in params:
            fallback_reason = params["fallbackReason"]
            if fallback_reason not in valid_fallback_reasons:
                raise mcp_contracts.InputValidationError("Invalid fallbackReason")
        elif self.switch_position == "halt-agents":
            fallback_reason = "llm-disabled"
        elif self.token_cap_usd <= 0 or self.token_spend_usd >= self.token_cap_usd:
            fallback_reason = "budget-capped"
        elif self.sim_mode:
            fallback_reason = "offline"
        else:
            fallback_reason = "llm-disabled"

        thread_started_by = params.get("threadStartedBy") or "avd-buddy"
        if thread_started_by not in ("avd-buddy", "schedule", "manual", "alert"):
            raise mcp_contracts.InputValidationError("Invalid threadStartedBy")
        finding_only = thread_started_by in ("schedule", "manual", "alert")
        sticky_prov = thread_started_by in ("schedule", "alert")
        prov_source = (
            thread_started_by
            if sticky_prov
            else ("offline-fallback" if fallback_reason != "none" else "interactive")
        )

        triage_outcome = (
            "unknown"
            if (truncated or readiness_tier == "unavailable")
            else ("degraded" if readiness_tier == "wvd-only" else "clear")
        )
        baseline_status = "matched" if (readiness_tier == "full" and not truncated) else "insufficient"
        c25_status = "within-envelope" if (readiness_tier == "full" and not truncated) else "insufficient"

        egress = self.mcp_core.egress
        user_handle = egress.pseudonymize_typed("user", params.get("userHandle") or "demo-user@contoso.com")
        host_handle = egress.pseudonymize_typed("host", params.get("hostHandle") or "sh-pooled-01")
        pool_handle = egress.pseudonymize_typed("pool", params.get("poolHandle") or "hp-pooled-01")
        corr_handle = egress.pseudonymize_typed(
            "corr", params.get("correlationHandle") or "00000000-0000-0000-0000-000000000000"
        )

        card_id = mission_id[:64]
        if not re.fullmatch(r"[a-zA-Z0-9._:-]{1,64}", card_id):
            card_id = "card-timeline-local"

        card: dict[str, Any] = {
            "schema": "avd-session-timeline-card/v1",
            "cardId": card_id,
            "generatedAtUtc": self._utc_now_iso(),
            "zeroLlmFallback": True,
            "provenance": {
                "source": prov_source,
                "threadStartedBy": thread_started_by,
                "runMode": "read-only",
                "findingOnly": finding_only,
                "sticky": sticky_prov,
            },
            "readinessTier": readiness_tier,
            "triageOutcome": triage_outcome,
            "baselineStatus": baseline_status,
            "c25Status": c25_status,
            "truncated": truncated,
            "subject": {
                "kind": "session",
                "handle": user_handle,
                "poolHandle": pool_handle,
                "hostHandle": host_handle,
                "correlationHandle": corr_handle,
                "rehydratable": bool((operator_claim or {}).get("isPerson") is True),
            },
            "sparklines": [
                {
                    "id": "logon-p95-ms",
                    "label": "Logon total p95",
                    "unit": "ms",
                    "binMinutes": 60,
                    "points": [3100, 3250, 3180, 3400, 3600],
                    "anomalyIndices": [],
                },
                {
                    "id": "rtt-p95-ms",
                    "label": "Gateway RTT p95",
                    "unit": "ms",
                    "binMinutes": 60,
                    "points": [24, 26, 25, 29, 27],
                    "anomalyIndices": [],
                },
            ],
            "c25Comparison": [
                {
                    "metric": "logon_total_ms",
                    "label": "Logon total p50/p95",
                    "unit": "ms",
                    "observedP50": 3250,
                    "observedP95": 3600,
                    "c25P50": 3400 if readiness_tier == "full" else None,
                    "c25P95": 4200 if readiness_tier == "full" else None,
                    "maturity": "replicated" if readiness_tier == "full" else "uncomparable",
                    "status": c25_status,
                }
            ],
            "waterfall": [
                {"phase": "client_connect", "checkpointName": "ClientConnect", "startMs": 0, "durationMs": 180, "status": "ok"},
                {"phase": "gateway_auth", "checkpointName": "GatewayAuth", "startMs": 180, "durationMs": 420, "status": "ok"},
                {"phase": "host_assigned", "checkpointName": "HostAssigned", "startMs": 600, "durationMs": 310, "status": "ok"},
                {
                    "phase": "fslogix_attach",
                    "checkpointName": "FSLogixAttach",
                    "startMs": 910,
                    "durationMs": 1450 if readiness_tier == "full" else 0,
                    "status": "ok" if readiness_tier == "full" else "unknown",
                },
                {"phase": "shell_ready", "checkpointName": "ShellReady", "startMs": 2360, "durationMs": 980, "status": "ok"},
                {"phase": "shortpath_negotiation", "checkpointName": "ShortpathNegotiation", "startMs": 3340, "durationMs": 260, "status": "ok"},
            ],
            "warnings": [f"fallback-reason:{fallback_reason}"],
        }
        if "session-timeline-card" in mcp_contracts.CONTRACT_SCHEMA_FILES:
            self.mcp_core.schemas.validate_contract("session-timeline-card", card)
        leak_findings = scan_issue_leaks.scan_sink_text(
            json.dumps(card, sort_keys=True),
            allowed_guids=scan_issue_leaks.load_public_ids(ROOT),
        )
        if leak_findings:
            raise RuntimeError(f"timeline card sink leak check failed: {leak_findings!r}")
        _ = operator_claim
        return card

    @staticmethod
    def _enforce_brief_sticky_readonly(brief: Mapping[str, Any]) -> dict[str, Any]:
        out = dict(brief)
        out["schema"] = "avd-morning-brief/v1"
        out["provenance"] = {
            "source": "schedule",
            "threadStartedBy": "schedule",
            "runMode": "read-only",
            "findingOnly": True,
            "sticky": True,
        }
        out["runMode"] = "read-only"
        out["findingOnly"] = True
        out["threadStartedBy"] = "schedule"
        out["source"] = "schedule"
        out["sticky"] = True
        out.pop("plan", None)
        if isinstance(out.get("timelineCard"), dict):
            tl = dict(out["timelineCard"])
            tl.pop("plan", None)
            out["timelineCard"] = tl
        return out

    def _check_brief_sink_safety(self, brief: Mapping[str, Any]) -> None:
        scrubbed = json.loads(json.dumps(brief, default=str))
        if isinstance(scrubbed, dict) and isinstance(scrubbed.get("runbooks"), list):
            for rb in scrubbed["runbooks"]:
                if (
                    isinstance(rb, dict)
                    and isinstance(rb.get("runbook"), str)
                    and re.fullmatch(r"(?:hosts|cost|intune|users|readiness|deploy)\.[a-z0-9][a-z0-9-]*", rb["runbook"])
                ):
                    rb["runbook"] = "runbook-id"
        leaks = scan_issue_leaks.scan_sink_text(
            json.dumps(scrubbed, sort_keys=True),
            allowed_guids=scan_issue_leaks.load_public_ids(ROOT),
        )
        if leaks:
            raise RuntimeError(f"morning brief sink leak check failed: {leaks!r}")

    def build_monitoring_brief(
        self,
        *,
        operator_claim: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a deterministic, zero-LLM `avd-morning-brief/v1` payload for offline/demo mode."""
        now_dt = datetime.now(UTC)
        date_utc = now_dt.strftime("%Y-%m-%d")
        timeline_card = self.build_monitoring_timeline_card(
            query_string="threadStartedBy=schedule",
            operator_claim=operator_claim,
        )
        brief: dict[str, Any] = {
            "schema": "avd-morning-brief/v1",
            "briefId": f"brief-{date_utc}",
            "generatedAtUtc": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "dateUtc": date_utc,
            "provenance": {
                "source": "schedule",
                "threadStartedBy": "schedule",
                "runMode": "read-only",
                "findingOnly": True,
                "sticky": True,
            },
            "quota": {
                "maxDailyBriefs": 1,
                "briefsSentToday": 0,
                "maxBriefTokensUsd": 0.0,
                "llmTokensUsed": 0,
            },
            "overallOutcome": str(timeline_card.get("triageOutcome") or "clear"),
            "runbooks": [],
            "followUpCatalogQueries": [
                "wvd-host-input-delay-24h",
                "wvd-connection-transport-rtt-24h",
            ],
            "timelineCard": timeline_card,
        }
        brief = self._enforce_brief_sticky_readonly(brief)
        self._check_brief_sink_safety(brief)
        return brief

    def _server_events(self) -> set[str]:
        """Server-derived events that client screen state can add to, never remove (F2)."""
        ev: set[str] = set()
        if self.switch_position != "run":
            ev.add("kill-switch")
        if self.pending_plans_count > 0:
            ev.add("approval-pending")
        return ev

    def start_turn(
        self,
        question: str,
        humor: str,
        operator_claim: dict[str, str],
        *,
        assistant_mode: str = "chief_of_staff",
        legacy_mode: str | None = None,
        chip_stance: str | None = None,
        active_artifact: str | None = None,
        deep_confirm: bool = False,
        context: str = "",
        idempotency_key: str = "",
        synthesize: bool = False,
        explicit_mode: bool = False,
        sticky_provenance: str | None = None,
        sticky_finding_only: bool = False,
    ) -> dict[str, Any]:
        op_hash = self.operator_hash_for(operator_claim)
        with self._lock:
            if idempotency_key and (op_hash, idempotency_key) in self.idempotency_turns:
                existing = self.turns.get(self.idempotency_turns[(op_hash, idempotency_key)])
                if existing is not None:
                    return existing
            recent_tail = list(reversed(list(itertools.islice(reversed(self.turns.values()), 3))))

        server_events = self._server_events()
        stance, stance_source, _slash_cmd = assistant_router.resolve_stance(
            question,
            server_events=server_events,
            chip_stance=chip_stance,
            legacy_mode=legacy_mode,
            active_artifact=active_artifact,
            adaptive_enabled=self.adaptive_stances,
        )
        effective_legacy_mode = (
            legacy_mode
            if legacy_mode in assistant_router.ALLOWED_MODES
            else assistant_router.STANCE_TO_LEGACY_MODE.get(stance, "chief_of_staff")
        )

        # Stage 0: deterministic scope gate (0 tokens, F12)
        recent_in_scope = any(t.get("stage", 1) >= 1 for t in recent_tail)
        ok_scope, refusal = assistant_router.classify_scope(
            question,
            has_recent_in_scope=recent_in_scope,
            has_open_plan_or_finding=self.pending_plans_count > 0,
        )
        op_display = operator_claim.get("name") or operator_claim.get("oid", "")
        if not ok_scope:
            turn_id = "turn-" + uuid.uuid4().hex[:10]
            mission_id = mission_overview.generate_mission_id("msn")
            now_mono = time.monotonic()
            turn_obj: dict[str, Any] = {
                "id": turn_id,
                "missionId": mission_id,
                "operatorHash": op_hash,
                "operatorText": question,
                "requestedBy": op_display,
                "stance": stance,
                "stanceSource": stance_source,
                "assistantMode": effective_legacy_mode,
                "computeTier": "none",
                "stage": 0,
                "tokenCost": 0,
                "sourceBadge": "0 tokens · scope-gate",
                "mode": "hard-steady" if stance == "challenge" else "light",
                "events": sorted(server_events),
                "answer": refusal or assistant_router.OFF_TOPIC_REFERRAL,
                "citations": [],
                "learnLinks": [],
                "aside": None,
                "plan": None,
                "trace": [],
                "attention": [],
                "droppedCount": 0,
                "startedAtMonotonic": now_mono,
                "lastProgressMonotonic": now_mono,
                "pollRetryCount": 0,
                "status": "completed",
                "closeoutStatus": "blocked",
            }
            self._append_trace_event(
                turn_obj,
                actor="router",
                kind="closeout",
                summary="Stage 0 scope gate declined request at 0 tokens.",
            )
            self._enforce_sticky_unattended_provenance(
                turn_obj,
                question=question,
                context=context,
                sticky_provenance=sticky_provenance,
                sticky_finding_only=sticky_finding_only,
            )
            self._store_turn(turn_id, turn_obj)
            self._store_idempotency(op_hash, idempotency_key, turn_id)
            self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        # F5 & ADR 0073 §3.1: gate Stage 3 unconditionally on synthesize=True regardless of "mode".
        if self.sim_mode or not self.agent_api_url or not synthesize:
            turn_obj = self.build_reply(
                question,
                humor,
                operator_claim,
                assistant_mode=effective_legacy_mode,
                legacy_mode=legacy_mode,
                chip_stance=chip_stance,
                active_artifact=active_artifact,
                deep_confirm=deep_confirm,
                context=context,
                sticky_provenance=sticky_provenance,
                sticky_finding_only=sticky_finding_only,
            )
            self._store_idempotency(op_hash, idempotency_key, turn_obj["id"])
            return turn_obj

        # F5: no retrieval, no synthesis — require non-empty Stage 2 hit (or verified server context) before Stage 3.
        fts_hits = self.brain_index.search(question)
        has_server_plan = self.pending_plans_count > 0
        if not fts_hits and not has_server_plan and not context.strip():
            turn_obj = self.build_reply(
                question,
                humor,
                operator_claim,
                assistant_mode=effective_legacy_mode,
                legacy_mode=legacy_mode,
                chip_stance=chip_stance,
                active_artifact=active_artifact,
                deep_confirm=deep_confirm,
                context=context,
                sticky_provenance=sticky_provenance,
                sticky_finding_only=sticky_finding_only,
            )
            self._store_idempotency(op_hash, idempotency_key, turn_obj["id"])
            return turn_obj

        # Fail closed (503) if AGENT_API_URL is configured (not sim_mode) and signing key is missing or < 32 bytes.
        if not self._signing_key_ready():
            return {
                "id": "turn-" + uuid.uuid4().hex[:10],
                "operatorHash": op_hash,
                "status": "completed",
                "httpStatus": 503,
                "error": "internal-signing-key-missing",
                "answer": "Internal signing key is missing or too short; Stage 3 synthesis is disabled.",
            }

        # Refresh live meter/switch from agent_api only when waking Stage 3.
        self.sync_status_from_agent_api(operator_claim, force_refresh=True)

        turn_id = "turn-" + uuid.uuid4().hex[:10]
        mission_id = mission_overview.generate_mission_id("msn")
        now_mono = time.monotonic()
        compute_tier, tier_cfg = assistant_router.resolve_compute_tier(
            stance,
            stance_source,
            self.prices_cfg,
            has_server_plan=has_server_plan,
            has_fts_hit=bool(fts_hits),
            deep_confirm=deep_confirm,
        )
        with self._lock:
            op_turns = [
                t
                for t in self.turns.values()
                if isinstance(t, dict) and t.get("operatorHash") == op_hash
            ]
            window_tail = op_turns[-assistant_router.MAX_WINDOW_TURNS :]
        # Local in-memory shadow daily cap is disabled when AGENT_API_URL is configured;
        # agent_api's live Ledger and GET /cost are authoritative.

        use_fanout = self._should_fanout(question, compute_tier)
        try:
            window = assistant_router.serialize_stage3_window(window_tail)
            synth_idem_key = str(uuid.uuid4())
            if use_fanout:
                req_body = {
                    "question": question,
                    "stance": stance,
                }
                status, payload = self._agent_api_request(
                    "/fanout",
                    method="POST",
                    body=req_body,
                    operator_claim=operator_claim,
                    idempotency_key=synth_idem_key,
                    timeout=10.0,
                )
            else:
                req_body = {
                    "question": question,
                    "tier": compute_tier,
                    "stance": stance,
                    "window": window,
                }
                if context.strip():
                    req_body["context"] = context.strip()[:6144]
                status, payload = self._agent_api_request(
                    "/synthesize",
                    method="POST",
                    body=req_body,
                    operator_claim=operator_claim,
                    idempotency_key=synth_idem_key,
                    timeout=35.0,
                )
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
            status, payload = 502, {"error": "agent-api-unreachable"}

        if status == 503 and payload.get("error") == "internal-signing-key-missing":
            return {
                "id": turn_id,
                "operatorHash": op_hash,
                "status": "completed",
                "httpStatus": 503,
                "error": "internal-signing-key-missing",
                "answer": "Internal signing key is missing or too short; Stage 3 synthesis is disabled.",
            }

        # Sync POST /synthesize returns 200 with direct answer (no async job id to poll).
        if not use_fanout and status == 200 and isinstance(payload.get("answer"), str):
            events: set[str] = set()
            if self.switch_position != "run":
                events.add("kill-switch")
            mode, _, clean_answer, _ = self._apply_voice_check(
                question=question,
                humor=humor,
                events=events,
                server_events=server_events,
                assistant_mode=effective_legacy_mode,
                stance=stance,
                answer=payload["answer"],
                raw_aside=None,
            )
            turn_obj = {
                "id": turn_id,
                "missionId": mission_id,
                "operatorHash": op_hash,
                "operatorText": question,
                "humor": humor,
                "requestedBy": op_display,
                "stance": stance,
                "stanceSource": stance_source,
                "assistantMode": effective_legacy_mode,
                "computeTier": compute_tier,
                "stage": 3,
                "tokenCost": float(payload.get("costUsd") or 0.0),
                "mode": mode,
                "events": sorted(events | server_events),
                "answer": clean_answer,
                "citations": [],
                "learnLinks": [],
                "aside": None,
                "plan": None,
                "trace": [],
                "attention": [],
                "droppedCount": 0,
                "startedAtMonotonic": now_mono,
                "lastProgressMonotonic": now_mono,
                "pollRetryCount": 0,
                "status": "completed",
                "closeoutStatus": "completed",
            }
            self._append_trace_event(
                turn_obj,
                actor="coordinator",
                kind="closeout",
                summary="Completed synchronous Stage 3 synthesis.",
            )
            self._enforce_sticky_unattended_provenance(
                turn_obj,
                question=question,
                context=context,
                sticky_provenance=sticky_provenance,
                sticky_finding_only=sticky_finding_only,
            )
            self._store_turn(turn_id, turn_obj)
            self._store_idempotency(op_hash, idempotency_key, turn_id)
            self.transcript_store.append_turn(turn_obj, operator_hash=op_hash)
            self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        if status not in (200, 202) or not payload.get("id"):
            events = {"run-failed"}
            if self.switch_position != "run":
                events.add("kill-switch")
            answer = (
                "Nothing has changed in your estate. AVD Assistant could not start a turn on the agent API "
                f"(status {status}). Safe next step: check the Container App logs or run the read-only Cloud Shell check."
            )
            mode, _, clean_answer, _ = self._apply_voice_check(
                question=question,
                humor=humor,
                events=events,
                server_events=server_events,
                assistant_mode=effective_legacy_mode,
                stance=stance,
                answer=answer,
                raw_aside=None,
            )
            turn_obj = {
                "id": turn_id,
                "missionId": mission_id,
                "operatorHash": op_hash,
                "operatorText": question,
                "requestedBy": op_display,
                "stance": stance,
                "stanceSource": stance_source,
                "assistantMode": effective_legacy_mode,
                "computeTier": compute_tier,
                "stage": 3,
                "tokenCost": 0,
                "mode": mode,
                "events": sorted(events | server_events),
                "answer": clean_answer,
                "citations": [],
                "learnLinks": [],
                "aside": None,
                "plan": None,
                "trace": [],
                "attention": [],
                "droppedCount": 0,
                "startedAtMonotonic": now_mono,
                "lastProgressMonotonic": now_mono,
                "pollRetryCount": 0,
                "status": "completed",
                "closeoutStatus": "failed",
            }
            self._add_turn_attention(turn_obj, "tool_timeout", f"Agent API failed to start turn (status {status}).")
            self._append_trace_event(
                turn_obj,
                actor="coordinator",
                kind="closeout",
                summary=f"Agent API unreachable or returned status {status}.",
            )
            self._enforce_sticky_unattended_provenance(
                turn_obj,
                question=question,
                context=context,
                sticky_provenance=sticky_provenance,
                sticky_finding_only=sticky_finding_only,
            )
            self._store_turn(turn_id, turn_obj)
            self._store_idempotency(op_hash, idempotency_key, turn_id)
            self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        raw_remote_mid = payload.get("missionId")
        if isinstance(raw_remote_mid, str) and raw_remote_mid.strip():
            try:
                mission_id = mission_overview.validate_mission_id(raw_remote_mid.strip())
            except ValueError:
                pass

        turn_obj = {
            "id": turn_id,
            "missionId": mission_id,
            "operatorHash": op_hash,
            "jobId": str(payload["id"]),
            "operatorText": question,
            "humor": humor,
            "requestedBy": op_display,
            "stance": stance,
            "stanceSource": stance_source,
            "assistantMode": effective_legacy_mode,
            "computeTier": compute_tier,
            "stage": 3,
            "tokenCost": 0,
            "mode": "hard-steady" if stance == "challenge" else "light",
            "events": sorted(server_events),
            "answer": "",
            "citations": [],
            "learnLinks": [],
            "aside": None,
            "plan": None,
            "trace": [],
            "attention": [],
            "droppedCount": 0,
            "startedAtMonotonic": now_mono,
            "lastProgressMonotonic": now_mono,
            "pollRetryCount": 0,
            "status": "running",
        }
        # Append exactly 1 initial trace event (seq=1) so first running poll yields nextAfter=1.
        self._append_trace_event(
            turn_obj,
            actor="coordinator",
            kind="handoff",
            summary="Started Stage 3 read-only agent turn.",
        )
        self._enforce_sticky_unattended_provenance(
            turn_obj,
            question=question,
            context=context,
            sticky_provenance=sticky_provenance,
            sticky_finding_only=sticky_finding_only,
        )
        self._store_turn(turn_id, turn_obj)
        self._store_idempotency(op_hash, idempotency_key, turn_id)
        self.transcript_store.append_turn(turn_obj, operator_hash=op_hash)
        self._save_mission_for_turn(turn_obj, operator_claim)
        return turn_obj

    def _fail_turn_timeout(
        self,
        turn_obj: dict[str, Any],
        operator_claim: dict[str, str],
        reason: str,
    ) -> dict[str, Any]:
        question = str(turn_obj.get("operatorText", ""))
        humor = str(turn_obj.get("humor", "light"))
        stored_stance = str(turn_obj.get("stance", "brief"))
        stored_mode = str(turn_obj.get("assistantMode", "chief_of_staff"))
        server_events = self._server_events()
        events: set[str] = {"run-failed"}
        if self.switch_position != "run":
            events.add("kill-switch")
        answer = f"Nothing has changed in your estate. Polling timed out: {reason}"
        mode, _, clean_answer, verdict_findings = self._apply_voice_check(
            question=question,
            humor=humor,
            events=events,
            server_events=server_events,
            assistant_mode=stored_mode,
            stance=stored_stance,
            answer=answer,
            raw_aside=None,
        )
        self._add_turn_attention(turn_obj, "tool_timeout", reason)
        self._append_trace_event(
            turn_obj,
            actor="coordinator",
            kind="closeout",
            summary=f"Turn closed with tool_timeout: {reason}",
        )
        turn_obj.update(
            {
                "mode": mode,
                "events": sorted(events | server_events),
                "answer": clean_answer,
                "verdictFindings": verdict_findings,
                "citations": [],
                "learnLinks": [],
                "aside": None,
                "plan": None,
                "status": "completed",
                "closeoutStatus": "failed",
            }
        )
        self._record_history_item(str(turn_obj.get("id", "")), question)
        self._save_mission_for_turn(turn_obj, operator_claim)
        return turn_obj

    def poll_turn(self, turn_id: str, operator_claim: dict[str, str]) -> dict[str, Any] | None:
        caller_hash = self.operator_hash_for(operator_claim)
        with self._lock:
            turn_obj = self.turns.get(turn_id)
        if not turn_obj:
            return None
        owner_hash = str(turn_obj.get("operatorHash") or "")
        if not owner_hash or not hmac.compare_digest(owner_hash, caller_hash):
            return None
        if turn_obj.get("status") != "running" or self.sim_mode or not self.agent_api_url:
            return turn_obj

        now_mono = time.monotonic()
        with self._lock:
            if not isinstance(turn_obj.get("trace"), list):
                turn_obj["trace"] = []
            turn_obj.setdefault("startedAtMonotonic", now_mono)
            turn_obj.setdefault("lastProgressMonotonic", now_mono)
            turn_obj.setdefault("pollRetryCount", 0)
            turn_obj.setdefault("droppedCount", 0)

        job_id = turn_obj.get("jobId", "")
        if not job_id:
            turn_obj["status"] = "completed"
            turn_obj.setdefault("closeoutStatus", "completed")
            self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        elapsed = now_mono - float(turn_obj["startedAtMonotonic"])
        if elapsed >= FANOUT_TIMEOUT_S:
            return self._fail_turn_timeout(
                turn_obj,
                operator_claim,
                f"Exceeded {int(FANOUT_TIMEOUT_S)}s fan-out wall-clock ceiling.",
            )

        poll_failed = False
        fail_reason = ""
        try:
            status, payload = self._agent_api_request(
                f"/ask/{urllib.parse.quote(job_id, safe='')}",
                method="GET",
                operator_claim=operator_claim,
                timeout=min(10.0, STEP_TIMEOUT_S),
            )
            if status != 200:
                poll_failed = True
                fail_reason = f"Upstream status {status} from agent API."
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError) as exc:
            poll_failed = True
            fail_reason = f"Upstream poll failed ({type(exc).__name__})."

        if poll_failed:
            with self._lock:
                retries = int(turn_obj.get("pollRetryCount", 0)) + 1
                turn_obj["pollRetryCount"] = retries
            now_after = time.monotonic()
            if retries > MAX_POLL_RETRIES or (now_after - float(turn_obj["startedAtMonotonic"])) >= FANOUT_TIMEOUT_S:
                return self._fail_turn_timeout(
                    turn_obj,
                    operator_claim,
                    f"{fail_reason} Exhausted {MAX_POLL_RETRIES} retries.",
                )
            if (now_after - float(turn_obj["lastProgressMonotonic"])) >= STALL_THRESHOLD_S and self._add_turn_attention(
                turn_obj,
                "stalled_specialist",
                f"No progress event for >= {int(STALL_THRESHOLD_S)}s while polling.",
            ):
                self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        raw_remote_mid = payload.get("missionId")
        if isinstance(raw_remote_mid, str) and raw_remote_mid.strip():
            try:
                remote_mid = mission_overview.validate_mission_id(raw_remote_mid.strip())
            except ValueError:
                remote_mid = ""
            if remote_mid:
                with self._lock:
                    if turn_obj.get("missionId") != remote_mid:
                        turn_obj["missionId"] = remote_mid

        job_status = payload.get("status")
        if job_status == "running":
            upstream_events = payload.get("traceEvents")
            if isinstance(upstream_events, list):
                current_max_seq = max(
                    (
                        int(e["seq"])
                        for e in (turn_obj.get("trace") or [])
                        if isinstance(e, dict) and isinstance(e.get("seq"), int) and not isinstance(e.get("seq"), bool)
                    ),
                    default=0,
                )
                for ev in upstream_events:
                    if not isinstance(ev, dict):
                        continue
                    ev_seq = ev.get("seq")
                    if isinstance(ev_seq, int) and not isinstance(ev_seq, bool) and ev_seq <= current_max_seq:
                        continue
                    appended = self._append_trace_event(
                        turn_obj,
                        actor=str(ev.get("actor") or "coordinator"),
                        kind=str(ev.get("kind") or "tool_call"),
                        summary=str(ev.get("summary") or "Progress update."),
                        ref_id=ev.get("refId") if isinstance(ev.get("refId"), str) else None,
                        claim_status=ev.get("claimStatus") if isinstance(ev.get("claimStatus"), str) else None,
                    )
                    current_max_seq = appended["seq"]
            now_after = time.monotonic()
            if (now_after - float(turn_obj["startedAtMonotonic"])) >= FANOUT_TIMEOUT_S:
                return self._fail_turn_timeout(
                    turn_obj,
                    operator_claim,
                    f"Exceeded {int(FANOUT_TIMEOUT_S)}s fan-out wall-clock ceiling.",
                )
            if (now_after - float(turn_obj["lastProgressMonotonic"])) >= STALL_THRESHOLD_S and self._add_turn_attention(
                turn_obj,
                "stalled_specialist",
                f"No progress event for >= {int(STALL_THRESHOLD_S)}s while running.",
            ):
                self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        question = str(turn_obj.get("operatorText", ""))
        humor = str(turn_obj.get("humor", "light"))
        stored_stance = str(turn_obj.get("stance", "brief"))
        stored_mode = str(turn_obj.get("assistantMode", "chief_of_staff"))
        server_events = self._server_events()
        events: set[str] = set()
        if self.switch_position != "run":
            events.add("kill-switch")

        if job_status == "failed":
            err = payload.get("error") or {}
            step = str(err.get("step", "agent"))
            msg = str(err.get("message", "The agent API reported a failure."))
            if step == "spend-meter":
                events.add("spend-alert")
                self._add_turn_attention(turn_obj, "budget_cap_hit", msg)
            else:
                events.add("run-failed")
                self._add_turn_attention(turn_obj, "tool_timeout", f"Step {step} failed.")
            answer = f"Nothing has changed in your estate. The agent step `{step}` stopped: {msg}"
            mode, _, clean_answer, verdict_findings = self._apply_voice_check(
                question=question,
                humor=humor,
                events=events,
                server_events=server_events,
                assistant_mode=stored_mode,
                stance=stored_stance,
                answer=answer,
                raw_aside=None,
            )
            self._append_trace_event(
                turn_obj,
                actor="coordinator",
                kind="closeout",
                summary=f"Agent step {step} failed.",
            )
            turn_obj.update(
                {
                    "mode": mode,
                    "events": sorted(events | server_events),
                    "answer": clean_answer,
                    "verdictFindings": verdict_findings,
                    "citations": [],
                    "learnLinks": [],
                    "aside": None,
                    "plan": None,
                    "status": "completed",
                    "closeoutStatus": "failed",
                }
            )
            self._record_history_item(turn_id, question)
            self._save_mission_for_turn(turn_obj, operator_claim)
            return turn_obj

        result = payload.get("result") or {}
        answer = str(result.get("answer", "")).strip() or "No findings returned."
        raw_aside = result.get("aside") if isinstance(result.get("aside"), str) else None
        plan = result.get("plan") if isinstance(result.get("plan"), dict) else None
        if plan is not None:
            events.update({"plan-shown", "approval-pending"})

        evidence = result.get("evidence") or {}
        citations: list[dict[str, str]] = []
        cite_block = evidence.get("citations") or {}
        verified_refs = cite_block.get("verified") if "verified" in cite_block else cite_block.get("cited")
        for idx, ref in enumerate(verified_refs or [], start=1):
            citations.append({"id": f"cite-{idx:02d}", "label": str(ref)})
        for idx, tool in enumerate(evidence.get("toolCalls") or [], start=1):
            if isinstance(tool, dict):
                name = str(tool.get("name", "tool"))
            else:
                name = str(tool)
            if name and not any(c["label"] == name for c in citations):
                citations.append({"id": f"call-{idx:02d}", "label": name})

        claim_check_info = evidence.get("claimCheck") if isinstance(evidence.get("claimCheck"), dict) else None
        claim_records: list[dict[str, str]] = []
        unsupported: list[Any] = []
        if claim_check_info:
            for item in claim_check_info.get("supported") or []:
                claim_records.append({"claimStatus": "supported"})
            unsupported = list(claim_check_info.get("unsupported") or [])
            for item in unsupported:
                claim_records.append({"claimStatus": "unsupported"})
            for item in claim_check_info.get("unchecked") or []:
                claim_records.append({"claimStatus": "unchecked"})
            if unsupported and "not confirmed" not in answer.lower():
                unconfirmed_labels = [str(u.get("claim", "")).strip() for u in unsupported if u.get("claim")]
                if unconfirmed_labels:
                    answer = f"{answer}\n\nNot confirmed: {'; '.join(unconfirmed_labels)}."
        if unsupported:
            self._add_turn_attention(
                turn_obj,
                "unconfirmed_claims",
                f"{len(unsupported)} claim(s) could not be confirmed against verified citations.",
            )

        mode, final_aside, clean_answer, verdict_findings = self._apply_voice_check(
            question=question,
            humor=humor,
            events=events,
            server_events=server_events,
            assistant_mode=stored_mode,
            stance=stored_stance,
            answer=answer,
            raw_aside=raw_aside,
        )
        self._append_trace_event(
            turn_obj,
            actor="claim-check" if claim_check_info else "coordinator",
            kind="closeout",
            summary="Completed read-only agent turn.",
        )
        turn_obj.update(
            {
                "mode": mode,
                "events": sorted(events | server_events),
                "answer": clean_answer,
                "verdictFindings": verdict_findings,
                "citations": citations,
                "claimCheck": claim_check_info,
                "learnLinks": result.get("learnLinks") if isinstance(result.get("learnLinks"), list) else [],
                "aside": final_aside,
                "plan": plan,
                "status": "completed",
                "closeoutStatus": "partial" if unsupported else "completed",
            }
        )
        self._enforce_sticky_unattended_provenance(turn_obj, question=question, context="")
        self._record_history_item(turn_id, question)
        self._save_mission_for_turn(turn_obj, operator_claim, claims=claim_records if claim_check_info else None)
        return turn_obj

    def build_reply(
        self,
        question: str,
        humor: str,
        operator_claim: dict[str, str],
        *,
        assistant_mode: str = "chief_of_staff",
        legacy_mode: str | None = None,
        chip_stance: str | None = None,
        active_artifact: str | None = None,
        deep_confirm: bool = False,
        context: str = "",
        sticky_provenance: str | None = None,
        sticky_finding_only: bool = False,
    ) -> dict[str, Any]:
        q_lower = question.lower().strip()
        server_events = self._server_events()
        stance, stance_source, cmd_token = assistant_router.resolve_stance(
            question,
            server_events=server_events,
            chip_stance=chip_stance,
            legacy_mode=legacy_mode,
            active_artifact=active_artifact,
            adaptive_enabled=self.adaptive_stances,
        )
        effective_legacy_mode = (
            legacy_mode
            if legacy_mode in assistant_router.ALLOWED_MODES
            else assistant_router.STANCE_TO_LEGACY_MODE.get(stance, "chief_of_staff")
        )
        artifact_tab = SLASH_COMMAND_TABS.get(cmd_token) if cmd_token else None
        events: set[str] = set()
        plan: dict[str, Any] | None = None
        placement_env: dict[str, Any] | None = None
        raw_aside: str | None = "Those two enjoyed a quieter weekend than most of us."
        mode_block: dict[str, Any] | None = None
        source_badge = "0 tokens · rule-based"

        # Step 1 server-lock cannot be downgraded by /triage or other non-challenge slash commands.
        if cmd_token in SLASH_COMMAND_TABS and not (stance_source == "server-lock" and cmd_token not in ("/halt", "/redteam")):
            trace = [
                "Stage 0: deterministic slash router (0 tokens)",
                f"Artifact pane: {artifact_tab}",
                "Prompt Shields: skipped (no Stage 3 call)",
            ]
            if cmd_token == "/halt":
                self.switch_position = "halt-agents"
                server_events = self._server_events()
                answer = (
                    "Emergency halt activated: switch position set to `halt-agents`. Agents are paused; "
                    "open Status & kill switch to escalate to `halt-all`. No reset button exists in the UI."
                )
                events.add("kill-switch")
            elif cmd_token == "/redteam":
                plan = DEFAULT_FIXTURE_PLAN
                events.update({"plan-shown", "approval-pending"})
                audit = assistant_router.audit_plan_static(plan)
                answer = audit["footer"]
                mode_block = {"kind": "challenge", "legacyKind": "red_team", **audit}
            elif cmd_token == "/budget":
                artifact_tab = "posture"
                cap = self.binding_cap_summary(
                    effective_legacy_mode,
                    operator_claim=operator_claim,
                    fetch_live=bool(self.agent_api_url and not self.sim_mode),
                )
                answer = (
                    f"Binding cap remaining: ${cap['bindingRemainingUsd']:.2f} of ${cap['modeDailyCapUsd']:.2f}/day "
                    f"(operator total cap: ${cap['operatorTotalCapUsd']:.2f}/day; daily cap: ${cap['dailyCapUsd']:.2f}/day; "
                    f"Azure budgetGate: ${cap['azurePerRunCapUsd']:.0f}/run, ${cap['azureMonthlyCapUsd']:.0f}/mo)."
                )
            elif cmd_token in ("/rightsize", "/cost", "/place"):
                if not workload_placement.workload_placement_enabled():
                    artifact_tab = "posture"
                    if cmd_token == "/cost":
                        cap = self.binding_cap_summary(
                            effective_legacy_mode,
                            operator_claim=operator_claim,
                            fetch_live=bool(self.agent_api_url and not self.sim_mode),
                        )
                        answer = (
                            f"Binding cap remaining: ${cap['bindingRemainingUsd']:.2f} of ${cap['modeDailyCapUsd']:.2f}/day "
                            f"(operator total cap: ${cap['operatorTotalCapUsd']:.2f}/day; daily cap: ${cap['dailyCapUsd']:.2f}/day; "
                            f"Azure budgetGate: ${cap['azurePerRunCapUsd']:.0f}/run, ${cap['azureMonthlyCapUsd']:.0f}/mo)."
                        )
                    else:
                        answer = "Workload placement is disabled (AVD_WORKLOAD_PLACEMENT=0)."
                else:
                    artifact_tab = "placement"
                    focus = cmd_token[1:]
                    try:
                        parsed_slash = assistant_router.parse_workload_slash_args(question)
                        tool_args = assistant_router.build_workload_model_args(cmd_token, question)
                        query_pairs = [("focus", focus)]
                        for k, v in parsed_slash.items():
                            query_pairs.append((k, str(v).lower() if isinstance(v, bool) else str(v)))
                        if tool_args.get("mode") == "intake":
                            query_pairs.append(("mode", "intake"))
                        canon_query = urllib.parse.urlencode(sorted(query_pairs, key=lambda kv: (kv[0], kv[1])))
                        placement_env = self.build_workload_placement(
                            query_string=canon_query,
                            tool_args=tool_args,
                            operator_claim=operator_claim,
                        )
                        pl_payload = placement_env.get("payload") if isinstance(placement_env.get("payload"), dict) else {}
                        pl_plan = pl_payload.get("plan") if isinstance(pl_payload.get("plan"), dict) else {}
                        pl_cohorts = pl_plan.get("cohorts") if isinstance(pl_plan.get("cohorts"), list) else []
                        pl_status = str(pl_payload.get("sourceStatus") or "ok")
                        pl_summary = pl_plan.get("estateSummary") if isinstance(pl_plan.get("estateSummary"), dict) else {}
                        pl_total = pl_summary.get("pricedCompleteTotalUsd")
                        if pl_status == "missing-estate-telemetry":
                            answer = (
                                f"Opened placement ({focus}) at 0 tokens: no confined estate telemetry found in vault. "
                                "Pass bounded key=value intake args (e.g. userCount=100 region=centralus) to model a workload."
                            )
                        else:
                            total_str = (
                                f"${pl_total:,.2f}/mo" if isinstance(pl_total, (int, float)) else "partial/quote-required"
                            )
                            answer = (
                                f"Opened placement ({focus}) at 0 tokens: {len(pl_cohorts)} cohort(s), "
                                f"primary total {total_str} (status: {pl_status})."
                            )
                        if cmd_token == "/cost":
                            note = pl_payload.get("aiBudgetNote") or workload_placement.AI_BUDGET_NOTE_TEXT
                            pl_payload["aiBudgetNote"] = note
                            if note not in answer:
                                answer = f"{answer}\n{note}"
                    except (ValueError, mcp_contracts.InputValidationError) as exc:
                        answer = f"Invalid {cmd_token} argument: {exc}"
                    except Tier2PlacementUnavailableError:
                        answer = "Workload placement is unavailable (tier2-placement-unavailable)."
                    except (workload_placement.CatalogIntegrityError, mcp_tools.ToolExecutionError) as exc:
                        answer = f"Workload placement unavailable: {exc}"
            elif cmd_token == "/why":
                hits = self.brain_index.search(q_lower[len("/why"):].strip() or "0047")
                top = hits[0] if hits else None
                answer = f"{top['title']}: {top['summary']}" if top else "Open the Evidence tab to inspect pinned decision lineage."
            else:
                answer = f"Opened {artifact_tab} artifact view for `{cmd_token}` at 0 tokens (deterministic Layer 0 read)."
            citations = [{"id": f"slash-{cmd_token[1:]}", "label": f"Deterministic handler {cmd_token} (0 tokens)"}]
            learn_links: list[dict[str, str]] = []
            raw_aside = None
        elif stance == "challenge":
            has_plan_kw = any(w in q_lower for w in ("drain", "restart", "approve", "plan", "delete", "wipe"))
            plan = DEFAULT_FIXTURE_PLAN if (has_plan_kw or self.pending_plans_count > 0 or stance_source == "server-lock") else None
            if plan:
                events.update({"plan-shown", "approval-pending"})
                audit = assistant_router.audit_plan_static(plan)
                answer = audit["footer"]
                citations = [{"id": "policy-01", "label": "Static plan & policy audit (Stage 1)"}]
                learn_links = []
                mode_block = {"kind": "challenge", "legacyKind": "red_team", **audit}
            else:
                # ADR 0073 §2 Axis A: FTS5 fallback when challenge has no open server-side plan.
                hits = self.brain_index.search(question)
                if hits:
                    top = hits[0]
                    source_badge = f"0 tokens · brain @{self.brain_index.pinned_sha}"
                    answer = f"No active plan attached. Relevant risk guidance — {top['title']}: {top['summary']}"
                    citations = [{"id": h["docId"], "label": f"{h['source']} ({h['docId']})"} for h in hits]
                    learn_links = [{"title": h["title"], "url": h["learnUrl"]} for h in hits if h.get("learnUrl")]
                    mode_block = {"kind": "challenge", "legacyKind": "red_team", "checksRun": 0, "docs": hits, "footer": "No plan attached. This is not a gate result."}
                else:
                    audit = assistant_router.audit_plan_static(None)
                    answer = audit["footer"]
                    citations = [{"id": "policy-01", "label": "Static plan & policy audit (Stage 1)"}]
                    learn_links = []
                    mode_block = {"kind": "challenge", "legacyKind": "red_team", **audit}
            raw_aside = None
        elif stance == "explain":
            hits = self.brain_index.search(question)
            learn_hits = (
                assistant_router.query_microsoft_learn(question, opener=self.learn_opener)
                if self.learn_search
                else []
            )
            source_badge = f"0 tokens · brain @{self.brain_index.pinned_sha}"
            seen_urls: set[str] = set()
            learn_links = []
            for h in hits:
                if h.get("learnUrl") and h["learnUrl"] not in seen_urls:
                    seen_urls.add(h["learnUrl"])
                    learn_links.append({"title": h["title"], "url": h["learnUrl"]})
            for lh in learn_hits:
                if lh.get("url") and lh["url"] not in seen_urls:
                    seen_urls.add(lh["url"])
                    learn_links.append({"title": lh["title"], "url": lh["url"]})

            if hits:
                top = hits[0]
                snippets = assistant_router.format_code_blocks(top.get("snippets", []), self.snippet_allowlist)
                answer = f"{top['title']}: {top['summary']}"
                citations = [{"id": h["docId"], "label": f"{h['source']} ({h['docId']})"} for h in hits]
                mode_block = {"kind": "explain", "legacyKind": "guru", "docs": hits, "learnHits": learn_hits, "snippets": snippets, "canSynthesize": True}
            elif learn_hits:
                top_learn = learn_hits[0]
                source_badge = "0 tokens · Microsoft Learn"
                desc = f" — {top_learn['description']}" if top_learn.get("description") else ""
                answer = f"Microsoft Learn: {top_learn['title']}{desc}"
                citations = [{"id": "microsoft-learn", "label": f"Microsoft Learn ({top_learn['url']})"}]
                mode_block = {"kind": "explain", "legacyKind": "guru", "docs": [], "learnHits": learn_hits, "snippets": [], "canSynthesize": False}
            else:
                answer = assistant_router.NO_MATCH_MESSAGE
                citations = []
                mode_block = {"kind": "explain", "legacyKind": "guru", "docs": [], "learnHits": [], "snippets": [], "canSynthesize": False}
                raw_aside = None
        elif any(w in q_lower for w in ("defender", "security", "breach")):
            events.add("security-finding")
            answer = (
                "Microsoft Defender for Cloud reported a High severity alert on `sh-pooled-05` (`Suspicious PowerShell command line`). "
                "Nothing has been modified by AVD Assistant. Safe first step: put `sh-pooled-05` in drain mode while you inspect the host's security event log."
            )
            citations = [{"id": "call-sec-01", "label": "SecurityAlert (High severity, sh-pooled-05)"}]
            learn_links = [{"title": "Microsoft Learn: Security alerts in Defender for Cloud", "url": "https://learn.microsoft.com/azure/defender-for-cloud/alerts-reference"}]
            raw_aside = None
        elif any(w in q_lower for w in ("fail", "error", "urgent", "down", "stuck")):
            events.add("run-failed")
            answer = (
                "Nothing has changed in your session host pools: the deployment stopped at the network validation step before any VM was created. "
                "The error states that subnet `snet-avd-hosts` (`10.20.1.0/24`) overlaps an existing subnet in `vnet-contoso-spoke`. "
                "Next step: run the preflight check with `-Fix` off in Cloud Shell and paste its last line here."
            )
            citations = [{"id": "call-deploy-01", "label": "ARM deployment operation: NetcfgInvalidSubnet"}]
            learn_links = [{"title": "Microsoft Learn: Troubleshoot subnet overlap errors", "url": "https://learn.microsoft.com/azure/virtual-network/virtual-networks-faq"}]
            raw_aside = None
        else:
            # `brief` stance discriminator: triage-oriented vs FTS5 lookup when not in sim demo fallback.
            is_triage_query = any(w in q_lower for w in ("priorit", "triage", "attention", "status", "summary", "morning"))
            if is_triage_query or self.sim_mode:
                status_snapshot = {
                    "switchPosition": self.switch_position,
                    "switchMeaning": SWITCH_MEANINGS.get(self.switch_position, ""),
                    "pendingPlans": self.pending_plans_count,
                    "spendAlerts": [],
                    "overdueRuns": [],
                    "findings": self.estate_status.get("topFindings", []),
                }
                ranked = assistant_router.rank_triage_items(status_snapshot, self.triage_cfg)
                next_step = ranked[0]["title"] if ranked else "No pending approvals or active alerts."
                answer = f"Bottom line: {next_step} ({len(ranked)} item(s) prioritized by triage rules)."
                citations = [{"id": "triage-01", "label": "governance/assistant-triage.yml (Stage 1)"}]
                learn_links = []
                mode_block = {"kind": "brief", "legacyKind": "triage", "items": ranked, "nextStep": next_step}
            else:
                hits = self.brain_index.search(question)
                learn_hits = (
                    assistant_router.query_microsoft_learn(question, opener=self.learn_opener)
                    if self.learn_search
                    else []
                )
                if hits:
                    top = hits[0]
                    source_badge = f"0 tokens · brain @{self.brain_index.pinned_sha}"
                    answer = f"{top['title']}: {top['summary']}"
                    citations = [{"id": h["docId"], "label": f"{h['source']} ({h['docId']})"} for h in hits]
                    learn_links = [{"title": lh["title"], "url": lh["url"]} for lh in learn_hits if lh.get("url")]
                    if top.get("learnUrl") and all(l["url"] != top["learnUrl"] for l in learn_links):
                        learn_links.insert(0, {"title": top["title"], "url": top["learnUrl"]})
                    mode_block = {"kind": "brief", "legacyKind": "guru", "docs": hits, "learnHits": learn_hits, "snippets": [], "canSynthesize": True}
                elif learn_hits:
                    top_learn = learn_hits[0]
                    source_badge = "0 tokens · Microsoft Learn"
                    desc = f" — {top_learn['description']}" if top_learn.get("description") else ""
                    answer = f"Microsoft Learn: {top_learn['title']}{desc}"
                    citations = [{"id": "microsoft-learn", "label": f"Microsoft Learn ({top_learn['url']})"}]
                    learn_links = [{"title": lh["title"], "url": lh["url"]} for lh in learn_hits if lh.get("url")]
                    mode_block = {"kind": "brief", "legacyKind": "guru", "docs": [], "learnHits": learn_hits, "snippets": [], "canSynthesize": False}
                else:
                    answer = assistant_router.NO_MATCH_MESSAGE
                    citations = []
                    learn_links = []
                    raw_aside = None

        mode, final_aside, clean_answer, verdict_findings = self._apply_voice_check(
            question=question,
            humor=humor,
            events=events,
            server_events=server_events,
            assistant_mode=effective_legacy_mode,
            stance=stance,
            answer=answer,
            raw_aside=raw_aside,
        )
        op_display = operator_claim.get("name") or operator_claim.get("oid", "")
        op_hash = self.operator_hash_for(operator_claim)
        compute_tier, _ = assistant_router.resolve_compute_tier(
            stance,
            stance_source,
            self.prices_cfg,
            has_server_plan=(plan is not None or self.pending_plans_count > 0),
            has_fts_hit=bool((mode_block or {}).get("docs")),
            deep_confirm=deep_confirm,
        )
        turn_id = "turn-" + uuid.uuid4().hex[:10]
        mission_id = mission_overview.generate_mission_id("msn")
        now_mono = time.monotonic()
        raw_trace_lines = locals().get("trace") or [
            "Stage 0: scope gate passed (0 tokens)",
            "Stage 1: deterministic handler (0 tokens)",
        ]
        turn_obj: dict[str, Any] = {
            "id": turn_id,
            "missionId": mission_id,
            "operatorHash": op_hash,
            "operatorText": question,
            "requestedBy": op_display,
            "stance": stance,
            "stanceSource": stance_source,
            "assistantMode": effective_legacy_mode,
            "computeTier": compute_tier,
            "stage": 1,
            "tokenCost": 0,
            "sourceBadge": source_badge,
            "mode": mode,
            "events": sorted(events | server_events),
            "answer": clean_answer,
            "verdictFindings": verdict_findings,
            "citations": citations,
            "learnLinks": learn_links,
            "aside": final_aside,
            "plan": plan,
            "modeBlock": mode_block,
            "artifactTab": artifact_tab,
            "trace": [],
            "attention": [],
            "droppedCount": 0,
            "startedAtMonotonic": now_mono,
            "lastProgressMonotonic": now_mono,
            "pollRetryCount": 0,
            "status": "completed",
            "closeoutStatus": "halted" if self.switch_position != "run" else ("failed" if "run-failed" in events else "completed"),
        }
        if placement_env is not None:
            turn_obj["placement"] = placement_env
        for idx, line in enumerate(raw_trace_lines):
            is_last = idx == len(raw_trace_lines) - 1
            self._append_trace_event(
                turn_obj,
                actor="router" if idx == 0 else "coordinator",
                kind="closeout" if is_last else "tool_call",
                summary=str(line),
            )
        self._enforce_sticky_unattended_provenance(
            turn_obj,
            question=question,
            context=context,
            sticky_provenance=sticky_provenance,
            sticky_finding_only=sticky_finding_only,
        )
        self._store_turn(turn_id, turn_obj)
        self.transcript_store.append_turn(turn_obj, operator_hash=op_hash)
        self._save_mission_for_turn(turn_obj, operator_claim)
        return turn_obj

    def _enforce_sticky_unattended_provenance(
        self,
        turn_obj: dict[str, Any],
        *,
        question: str,
        context: Any = "",
        sticky_provenance: Any = None,
        sticky_finding_only: Any = False,
    ) -> dict[str, Any]:
        existing = ""
        for _pkey in ("threadStartedBy", "provenance"):
            _pval = str(turn_obj.get(_pkey) or "").strip().lower()
            if _pval in ("alert", "schedule"):
                existing = _pval
                break
        sticky_origin = existing or self._detect_sticky_unattended_provenance(
            question,
            context,
            sticky_provenance=sticky_provenance,
            sticky_finding_only=sticky_finding_only,
        )
        if sticky_origin:
            turn_obj["threadStartedBy"] = sticky_origin
            turn_obj["provenance"] = sticky_origin
            turn_obj["findingOnly"] = True
            turn_obj["runMode"] = "read-only"
            turn_obj["plan"] = None
        return turn_obj


def make_handler(state: BuddyState) -> type[BaseHTTPRequestHandler]:
    class BuddyRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            try:
                self.request.settimeout(SOCKET_TIMEOUT_S)
            except OSError:
                pass
            super().setup()

        def log_message(self, fmt: str, *args: Any) -> None:
            # Quiet in tests unless BUDDY_VERBOSE is set
            if os.environ.get("BUDDY_VERBOSE") == "1":
                super().log_message(fmt, *args)

        @staticmethod
        def _is_zone_a_route(path: str) -> bool:
            return path in ("/deploy", "/assess", "/status") or path.startswith(("/deploy/", "/assess/", "/status/"))

        def _send_security_headers(self, *, csp: str = CSP_HEADER) -> None:
            self.send_header("Content-Security-Policy", csp)
            self.send_header("Referrer-Policy", REFERRER_POLICY)
            self.send_header("Permissions-Policy", PERMISSIONS_POLICY)
            self.send_header("X-Content-Type-Options", "nosniff")

        def _send_static(
            self,
            asset: StaticAsset,
            *,
            csp: str = CSP_HEADER,
            no_store: bool = False,
        ) -> None:
            cache_control = (
                "no-store"
                if no_store
                else ("public, max-age=300" if not asset.content_type.startswith("text/html") else "no-cache")
            )
            if not no_store:
                if_none_match = (self.headers.get("If-None-Match") or "").strip()
                if if_none_match:
                    tokens = [t.strip() for t in if_none_match.split(",") if t.strip()]
                    if if_none_match == "*" or asset.etag in tokens or f"W/{asset.etag}" in tokens:
                        self.send_response(304)
                        self._send_security_headers(csp=csp)
                        self.send_header("ETag", asset.etag)
                        self.send_header("Cache-Control", cache_control)
                        if asset.compressible:
                            self.send_header("Vary", "Accept-Encoding")
                        self.end_headers()
                        return

            accept_enc = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = asset.gzip_data is not None and "gzip" in accept_enc
            payload = asset.gzip_data if use_gzip and asset.gzip_data is not None else asset.data
            self.send_response(200)
            self._send_security_headers(csp=csp)
            self.send_header("Content-Type", asset.content_type)
            self.send_header("ETag", asset.etag)
            if asset.compressible:
                self.send_header("Vary", "Accept-Encoding")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", cache_control)
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(
            self,
            status_code: int,
            payload: dict[str, Any],
            *,
            no_store: bool = True,
            csp: str | None = None,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            if csp is None:
                req_path = urllib.parse.urlsplit(getattr(self, "path", "") or "").path
                csp = DEPLOY_CSP_HEADER if self._is_zone_a_route(req_path) else CSP_HEADER
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self._send_security_headers(csp=csp)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if no_store:
                self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for header_name, header_val in extra_headers.items():
                    if header_val:
                        self.send_header(header_name, header_val)
            self.end_headers()
            self.wfile.write(body)

        def _require_principal(self) -> dict[str, str] | None:
            if not state.require_easy_auth:
                # Ignore client-supplied X-MS-* headers when Easy Auth is not enforcing them.
                return {"oid": "sim-operator", "name": "operator@contoso.com"}
            principal = parse_client_principal(
                dict(self.headers),
                expected_aud=state.expected_aud,
                expected_iss=state.expected_iss,
                expected_tid=state.expected_tid,
                require_uuid_identity=True,
            )
            if principal:
                return principal
            if self.command == "POST":
                self._drain_small_body()
            self._send_json(401, {"error": "unauthenticated", "loginUrl": "/.auth/login/aad"})
            return None

        def _drain_small_body(self) -> None:
            if (self.headers.get("Transfer-Encoding") or "").strip():
                self.close_connection = True
                return
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                self.close_connection = True
                return
            if not cl_vals:
                return
            raw_len = cl_vals[0].strip()
            if not _DIGITS_RE.match(raw_len):
                self.close_connection = True
                return
            length = int(raw_len)
            if length > 65536:
                self.close_connection = True
                return
            if length > 0:
                self.rfile.read(length)

        def _check_origin_and_csrf(self, principal: dict[str, str], *, require_csrf: bool) -> bool:
            origin = self.headers.get("Origin")
            host = (self.headers.get("Host") or "").strip()
            if origin is not None:
                origin_val = origin.strip()
                if not origin_val or origin_val.lower() == "null":
                    self._drain_small_body()
                    self._send_json(403, {"error": "origin-rejected"})
                    return False
                parsed_orig = urllib.parse.urlsplit(origin_val)
                if parsed_orig.scheme not in ("http", "https") or not parsed_orig.netloc or parsed_orig.netloc.lower() != host.lower():
                    self._drain_small_body()
                    self._send_json(403, {"error": "origin-mismatch"})
                    return False
            elif require_csrf:
                self._drain_small_body()
                self._send_json(403, {"error": "origin-required"})
                return False

            if require_csrf:
                csrf_hdr = (self.headers.get("X-AVD-CSRF") or "").strip()
                if not state.verify_csrf_token(principal.get("oid", ""), csrf_hdr):
                    self._drain_small_body()
                    self._send_json(403, {"error": "csrf-invalid"})
                    return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/healthz":
                self._send_json(200, {"ok": True, "service": "avd-workbench"}, no_store=True)
                return

            # Explicitly block /.auth/me exposure (workbench-spec.md section 6, tokenStore: false).
            if path == "/.auth/me" or path.startswith("/.auth/me/"):
                self._send_json(403, {"error": "auth-me-blocked"})
                return

            if path == "/api/status":
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all", "message": "avd-buddy can't reach its service."})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                force_refresh = (qs.get("refresh") or ["0"])[0] == "1"
                state.sync_status_from_agent_api(principal, force_refresh=force_refresh)
                inbox_items, inbox_status = state.build_inbox_items()
                waiting_items = (
                    [
                        {
                            "id": "wait-plan-01",
                            "kind": "plan",
                            "title": f"{state.pending_plans_count} plan(s) waiting for GitHub approval",
                            "threadId": "thread-drain-host-03",
                        }
                    ]
                    if state.pending_plans_count > 0
                    else []
                )
                status_payload: dict[str, Any] = {
                    "switchPosition": state.switch_position,
                    "switchMeaning": SWITCH_MEANINGS.get(state.switch_position, ""),
                    "tokenSpendUsd": state.token_spend_usd,
                    "tokenCapUsd": state.token_cap_usd,
                    "bindingCap": state.binding_cap_summary(
                        "chief_of_staff",
                        operator_claim=principal,
                        fetch_live=force_refresh,
                    ),
                    "csrfToken": state.issue_csrf_token(principal.get("oid", "")),
                    "runtimeTier": state.runtime_tier,
                    "operator": principal["name"],
                    "simMode": state.sim_mode,
                    "maxReplicas": 1,
                    "ephemeralStateDisclosure": EPHEMERAL_STATE_DISCLOSURE,
                    "missionOverviewEnabled": mission_overview.mission_overview_enabled(),
                    "workloadPlacementEnabled": workload_placement.workload_placement_enabled(),
                    "inboxItems": inbox_items,
                    "inboxStatus": inbox_status,
                    "waitingItems": waiting_items,
                    "estate": state.estate_status,
                }
                if state.zone_a_base_url:
                    status_payload["zoneABaseUrl"] = state.zone_a_base_url
                self._send_json(200, status_payload)
                return

            if path == "/api/missions/latest":
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                if not mission_overview.mission_overview_enabled():
                    self._send_json(404, {"error": "mission-overview-disabled"}, no_store=True)
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                if state.agent_api_url and not state.sim_mode:
                    inm = state._validate_if_none_match(self.headers.get("If-None-Match", ""))
                    st, raw_b, rh = state._agent_api_raw_request(
                        "/missions/latest",
                        method="GET",
                        operator_claim=principal,
                        extra_headers=({"If-None-Match": inm} if inm else None),
                        timeout=10.0,
                    )
                    if st == 304:
                        self.send_response(304)
                        self._send_security_headers()
                        self.send_header("Cache-Control", "no-store")
                        if rh.get("etag"):
                            self.send_header("ETag", rh["etag"])
                        self.end_headers()
                        return
                    if st == 200:
                        data = json.loads(raw_b.decode("utf-8")) if raw_b else {}
                        env = data.get("envelope", data) if isinstance(data, dict) else {}
                        self._send_json(
                            200,
                            env,
                            no_store=True,
                            extra_headers=({"ETag": rh["etag"]} if rh.get("etag") else None),
                        )
                        return
                    if st in (403, 429, 503):
                        err_body = json.loads(raw_b.decode("utf-8", errors="replace")) if raw_b else {"error": f"status-{st}"}
                        self._send_json(st, err_body, no_store=True)
                        return
                    if st == 404:
                        err_body = json.loads(raw_b.decode("utf-8", errors="replace")) if raw_b else {"error": "mission-not-found"}
                        local_env = state.transcript_store.get_latest_mission(operator_hash=state.operator_hash_for(principal))
                        if local_env is not None:
                            self._send_json(200, local_env, no_store=True)
                            return
                        self._send_json(404, err_body, no_store=True)
                        return
                    self._send_json(502, {"error": "upstream-mission-error", "status": st}, no_store=True)
                    return
                artifact = state.build_artifact("mission", operator_claim=principal)
                self._send_json(200, artifact, no_store=True)
                return

            if path.startswith("/api/missions/"):
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                if not mission_overview.mission_overview_enabled():
                    self._send_json(404, {"error": "mission-overview-disabled"}, no_store=True)
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                raw_mid = urllib.parse.unquote(path.split("/api/missions/", 1)[1])
                try:
                    valid_mid = mission_overview.validate_mission_id(raw_mid)
                except ValueError:
                    self._send_json(400, {"error": "invalid-mission-id"}, no_store=True)
                    return
                if state.agent_api_url and not state.sim_mode:
                    inm = state._validate_if_none_match(self.headers.get("If-None-Match", ""))
                    st, raw_b, rh = state._agent_api_raw_request(
                        f"/missions/{valid_mid}",
                        method="GET",
                        operator_claim=principal,
                        extra_headers=({"If-None-Match": inm} if inm else None),
                        timeout=10.0,
                    )
                    if st == 304:
                        self.send_response(304)
                        self._send_security_headers()
                        self.send_header("Cache-Control", "no-store")
                        if rh.get("etag"):
                            self.send_header("ETag", rh["etag"])
                        self.end_headers()
                        return
                    if st == 200:
                        data = json.loads(raw_b.decode("utf-8")) if raw_b else {}
                        env = data.get("envelope", data) if isinstance(data, dict) else {}
                        self._send_json(
                            200,
                            env,
                            no_store=True,
                            extra_headers=({"ETag": rh["etag"]} if rh.get("etag") else None),
                        )
                        return
                    if st in (400, 403, 429, 503):
                        err_body = json.loads(raw_b.decode("utf-8", errors="replace")) if raw_b else {"error": f"status-{st}"}
                        self._send_json(st, err_body, no_store=True)
                        return
                    if st == 404:
                        err_body = json.loads(raw_b.decode("utf-8", errors="replace")) if raw_b else {"error": "mission-not-found"}
                        local_env = state.transcript_store.get_mission(valid_mid, operator_hash=state.operator_hash_for(principal))
                        if local_env is not None:
                            self._send_json(200, local_env, no_store=True)
                            return
                        self._send_json(404, err_body, no_store=True)
                        return
                    self._send_json(502, {"error": "upstream-mission-error", "status": st}, no_store=True)
                    return
                op_hash = state.operator_hash_for(principal)
                mission_env = state.transcript_store.get_mission(valid_mid, operator_hash=op_hash)
                if mission_env is None and state.sim_mode and valid_mid == "msn-demo000000000000000000000001":
                    mission_env = mission_overview.build_demo_mission_overview(
                        state.mcp_core.egress,
                        state.mcp_core.schemas,
                        pending_plans_count=state.pending_plans_count,
                        switch_position=state.switch_position,
                        runtime_tier="demo",
                    )
                if mission_env is None:
                    self._send_json(404, {"error": "mission-not-found"}, no_store=True)
                    return
                self._send_json(200, mission_env, no_store=True)
                return

            if path.startswith("/api/artifacts/"):
                art_kind = path.split("/api/artifacts/", 1)[1].strip("/")
                if art_kind == "workload-placement":
                    if not workload_placement.workload_placement_enabled():
                        self._send_json(404, {"error": "workload-placement-disabled"}, no_store=True)
                        return
                    local_sw = mcp_tools.read_local_switch_position(state.mcp_core.switch_file)
                    if state.switch_position == "halt-all" or local_sw in ("halt-all", "unreadable"):
                        self._send_json(503, {"error": "halt-all"}, no_store=True)
                        return
                    principal = self._require_principal()
                    if principal is None:
                        return
                    if "scp" in principal or "roles" in principal:
                        caller_tokens = set((principal.get("scp") or "").split()) | set(
                            (principal.get("roles") or "").split()
                        )
                        if not (caller_tokens & _ALLOWED_PLACEMENT_SCOPES_AND_ROLES):
                            self._send_json(403, {"error": "insufficient-scope"}, no_store=True)
                            return
                    try:
                        tool_args, canon_query = state.parse_workload_placement_query(parsed.query)
                    except (mcp_contracts.InputValidationError, ValueError) as exc:
                        self._send_json(
                            400,
                            {"error": "invalid-workload-input", "detail": str(exc)},
                            no_store=True,
                        )
                        return
                    try:
                        artifact = state.build_workload_placement(
                            query_string=canon_query,
                            tool_args=tool_args,
                            operator_claim=principal,
                        )
                    except Tier2PlacementUnavailableError as exc:
                        self._send_json(
                            502,
                            {"error": "tier2-placement-unavailable", "detail": str(exc)},
                            no_store=True,
                        )
                        return
                    except workload_placement.CatalogIntegrityError as exc:
                        self._send_json(
                            503,
                            {"error": "catalog-integrity-error", "detail": str(exc)},
                            no_store=True,
                        )
                        return
                    except mcp_tools.ToolExecutionError as exc:
                        status_code = 503 if exc.code == -32001 else (404 if exc.code == -32002 else 400)
                        self._send_json(
                            status_code,
                            {"error": "workload-placement-error", "detail": str(exc)},
                            no_store=True,
                        )
                        return
                    except (mcp_contracts.InputValidationError, ValueError) as exc:
                        self._send_json(
                            400,
                            {"error": "invalid-workload-input", "detail": str(exc)},
                            no_store=True,
                        )
                        return
                    self._send_json(200, artifact, no_store=True)
                    return

                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                if art_kind == "mission" and not mission_overview.mission_overview_enabled():
                    self._send_json(404, {"error": "mission-overview-disabled"}, no_store=True)
                    return
                if art_kind not in ("posture", "plan", "evidence", "deploy", "benchmark", "mission"):
                    self._send_json(404, {"error": "artifact-not-found"})
                    return
                if art_kind == "mission" and state.agent_api_url and not state.sim_mode:
                    inm = state._validate_if_none_match(self.headers.get("If-None-Match", ""))
                    st, raw_b, rh = state._agent_api_raw_request(
                        "/missions/latest",
                        method="GET",
                        operator_claim=principal,
                        extra_headers=({"If-None-Match": inm} if inm else None),
                        timeout=10.0,
                    )
                    if st == 304:
                        self.send_response(304)
                        self._send_security_headers()
                        self.send_header("Cache-Control", "no-store")
                        if rh.get("etag"):
                            self.send_header("ETag", rh["etag"])
                        self.end_headers()
                        return
                    if st == 200:
                        data = json.loads(raw_b.decode("utf-8")) if raw_b else {}
                        env = data.get("envelope", data) if isinstance(data, dict) else {}
                        self._send_json(200, env, no_store=True)
                        return
                try:
                    artifact = state.build_artifact(art_kind, operator_claim=principal)
                except Tier2PostureUnavailableError as exc:
                    self._send_json(
                        502,
                        {"error": "tier2-posture-unavailable", "detail": str(exc)},
                        no_store=True,
                    )
                    return
                self._send_json(200, artifact, no_store=True)
                return

            if path == "/api/monitoring/timeline":
                if not mcp_kill_switch.is_monitoring_triage_enabled():
                    self._send_json(
                        503,
                        {"error": "monitoring-triage-disabled"},
                        no_store=True,
                        extra_headers={"Pragma": "no-cache"},
                    )
                    return
                local_sw = mcp_tools.read_local_switch_position(state.mcp_core.switch_file)
                if state.switch_position == "halt-all" or local_sw in ("halt-all", "unreadable"):
                    self._send_json(
                        503,
                        {"error": "halt-all"},
                        no_store=True,
                        extra_headers={"Pragma": "no-cache"},
                    )
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                try:
                    card = state.build_monitoring_timeline_card(
                        query_string=parsed.query,
                        operator_claim=principal,
                    )
                except mcp_contracts.InputValidationError as exc:
                    self._send_json(
                        400,
                        {"error": "invalid-timeline-request", "detail": str(exc)},
                        no_store=True,
                        extra_headers={"Pragma": "no-cache"},
                    )
                    return
                except Exception as exc:  # noqa: BLE001 - fail closed if contract or sink leak check fails
                    self._send_json(
                        500,
                        {"error": "timeline-card-unavailable", "detail": str(exc)},
                        no_store=True,
                        extra_headers={"Pragma": "no-cache"},
                    )
                    return
                self._send_json(200, card, no_store=True, extra_headers={"Pragma": "no-cache"})
                return

            if path == "/api/monitoring/brief":
                brief_headers = {"Pragma": "no-cache"}
                if not mcp_kill_switch.is_monitoring_triage_enabled():
                    self._send_json(503, {"error": "monitoring-triage-disabled"}, no_store=True, extra_headers=brief_headers)
                    return
                local_sw = mcp_tools.read_local_switch_position(state.mcp_core.switch_file)
                if state.switch_position == "halt-all" or local_sw in ("halt-all", "unreadable"):
                    self._send_json(503, {"error": "halt-all"}, no_store=True, extra_headers=brief_headers)
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                if not state.sim_mode and state.agent_api_url:
                    try:
                        st, raw_b, _rh = state._agent_api_raw_request(
                            "/monitoring/brief",
                            method="GET",
                            operator_claim=principal,
                            timeout=5.0,
                            max_bytes=131072,
                        )
                        if st == 200 and raw_b:
                            brief_payload = json.loads(raw_b.decode("utf-8"))
                            if not isinstance(brief_payload, dict) or brief_payload.get("schema") != "avd-morning-brief/v1":
                                raise ValueError("invalid brief payload")
                            enforced = state._enforce_brief_sticky_readonly(brief_payload)
                            state._check_brief_sink_safety(enforced)
                            self._send_json(200, enforced, no_store=True, extra_headers=brief_headers)
                            return
                        if st == 403:
                            self._send_json(403, {"error": "forbidden"}, no_store=True, extra_headers=brief_headers)
                            return
                        if st == 503:
                            self._send_json(503, {"error": "monitoring-brief-unavailable"}, no_store=True, extra_headers=brief_headers)
                            return
                    except Exception:  # noqa: BLE001 - fail closed on upstream or sink-check errors
                        self._send_json(502, {"error": "monitoring-brief-unavailable"}, no_store=True, extra_headers=brief_headers)
                        return
                    self._send_json(502, {"error": "monitoring-brief-unavailable"}, no_store=True, extra_headers=brief_headers)
                    return
                try:
                    brief_data = state.build_monitoring_brief(operator_claim=principal)
                except Exception:  # noqa: BLE001 - fail closed without echoing internal leak details
                    self._send_json(500, {"error": "monitoring-brief-unavailable"}, no_store=True, extra_headers=brief_headers)
                    return
                self._send_json(200, brief_data, no_store=True, extra_headers=brief_headers)
                return

            if path == "/api/monitoring/rehydrate":
                self._handle_rehydrate(query=parsed.query, body=None)
                return

            if path == "/api/history":
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                with state._lock:
                    items = list(state.history)
                self._send_json(200, {"items": items, "retentionDays": transcript_store.RETENTION_DAYS})
                return

            if path == "/api/transcripts/export":
                principal = self._require_principal()
                if principal is None:
                    return
                if state.agent_api_url and not state.sim_mode:
                    st, raw_b, _rh = state._agent_api_raw_request(
                        "/missions/export",
                        method="GET",
                        operator_claim=principal,
                        timeout=15.0,
                    )
                    if st == 200:
                        self._send_json(
                            200,
                            {
                                "tenantOnly": True,
                                "retentionDays": transcript_store.RETENTION_DAYS,
                                "jsonl": raw_b.decode("utf-8", errors="replace"),
                            },
                            no_store=True,
                        )
                        return
                    if st in (403, 429, 503):
                        err_body = json.loads(raw_b.decode("utf-8", errors="replace")) if raw_b else {"error": f"status-{st}"}
                        self._send_json(st, err_body, no_store=True)
                        return
                op_hash = state.operator_hash_for(principal)
                self._send_json(
                    200,
                    {
                        "tenantOnly": True,
                        "retentionDays": transcript_store.RETENTION_DAYS,
                        "jsonl": state.transcript_store.export_jsonl(operator_hash=op_hash, require_owner=True),
                    },
                    no_store=True,
                )
                return

            if path.startswith("/api/turns/"):
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                raw_turn_id = urllib.parse.unquote(path.split("/api/turns/", 1)[1].strip("/"))
                if not re.fullmatch(r"[A-Za-z0-9_-]{4,128}", raw_turn_id) or ".." in raw_turn_id:
                    self._send_json(400, {"error": "invalid-turn-id"}, no_store=True)
                    return
                turn_id = raw_turn_id
                qs = urllib.parse.parse_qs(parsed.query)
                after_raw = (qs.get("after") or ["0"])[0].strip()
                if not after_raw.isdigit():
                    self._send_json(400, {"error": "invalid-after-cursor"}, no_store=True)
                    return
                after = int(after_raw)
                turn_obj = state.poll_turn(turn_id, principal)
                if not turn_obj:
                    self._send_json(404, {"error": "turn-not-found"})
                    return
                done = turn_obj.get("status") == "completed"
                raw_trace = [e for e in (turn_obj.get("trace") or []) if isinstance(e, dict) and isinstance(e.get("seq"), int) and not isinstance(e.get("seq"), bool)]
                dropped_count = max(0, int(turn_obj.get("droppedCount", 0) or 0))
                trace_events, next_after, replay_truncated = mission_overview.slice_trace_after(
                    raw_trace, after, dropped_count
                )
                turn_resp: dict[str, Any] = {
                    "turnId": turn_id,
                    "done": done,
                    "nextAfter": next_after,
                    "traceEvents": trace_events,
                    "replayTruncated": replay_truncated,
                    "droppedCount": dropped_count,
                    "turn": turn_obj,
                }
                if mission_overview.mission_overview_enabled():
                    mission_env = state.get_mission_for_turn(turn_obj, principal)
                    if mission_env is not None:
                        turn_resp["missionId"] = mission_env["payload"]["missionId"]
                        turn_resp["missionOverview"] = mission_env
                self._send_json(200, turn_resp, no_store=True)
                return

            if path in ("/api/switch/trip", "/trip", "/switch/trip", "/api/logout", "/api/feedback"):
                body = json.dumps({"error": "method-not-allowed", "allowed": ["POST"]}).encode("utf-8")
                self.send_response(405)
                self._send_security_headers()
                self.send_header("Allow", "POST")
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/plans" or path.startswith("/plans/"):
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all", "message": "avd-buddy can't reach its service."})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                entry = state.static_files.get("/index.html")
                if entry is None:
                    self._send_json(404, {"error": "not-found"})
                    return
                self._send_static(entry, csp=CSP_HEADER, no_store=True)
                return

            if path in _ZONE_A_REDIRECTS:
                self.send_response(302)
                self._send_security_headers(csp=DEPLOY_CSP_HEADER)
                self.send_header("Location", _ZONE_A_REDIRECTS[path])
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            if path.startswith(("/deploy/", "/assess/", "/status/")):
                lookup_path = path + "index.html" if path.endswith("/") else path
                entry = state.static_files.get(lookup_path)
                if entry is None:
                    self._send_json(404, {"error": "not-found"}, no_store=True, csp=DEPLOY_CSP_HEADER)
                    return
                self._send_static(entry, csp=DEPLOY_CSP_HEADER)
                return

            # Serve static files from the pre-indexed allowlist table only; missing /assets/* and /icons/* return 404.
            entry = state.static_files.get(path)
            if entry is None:
                if not path.startswith(("/api/", "/.auth/", "/assets/", "/icons/")):
                    entry = state.static_files.get("/index.html")
                if entry is None:
                    self._send_json(404, {"error": "not-found"})
                    return

            self._send_static(entry, csp=CSP_HEADER)

        def _handle_rehydrate(self, *, query: str = "", body: dict[str, Any] | None = None) -> None:
            rehydrate_headers = {"Pragma": "no-cache"}
            if not mcp_kill_switch.is_monitoring_triage_enabled():
                self._send_json(
                    503,
                    {"error": "monitoring-triage-disabled"},
                    no_store=True,
                    extra_headers=rehydrate_headers,
                )
                return
            local_sw = mcp_tools.read_local_switch_position(state.mcp_core.switch_file)
            if state.switch_position == "halt-all" or local_sw in ("halt-all", "unreadable"):
                state.rehydration_store.purge_all()
                rehydrate_headers["Clear-Site-Data"] = '"cache", "storage"'
                self._send_json(
                    503,
                    {"error": "halt-all"},
                    no_store=True,
                    extra_headers=rehydrate_headers,
                )
                return
            if state.switch_position == "halt-agents" or local_sw == "halt-agents":
                self._send_json(
                    503,
                    {"error": "halted", "switchPosition": "halt-agents"},
                    no_store=True,
                    extra_headers=rehydrate_headers,
                )
                return

            principal = self._require_principal()
            if principal is None:
                return

            if body is not None:
                mission_id = normalize_untrusted_text(str(body.get("missionId") or "")).strip()
                handle = normalize_untrusted_text(str(body.get("handle") or "")).strip()
            else:
                qs = urllib.parse.parse_qs(query or "")
                mission_id = normalize_untrusted_text(str((qs.get("missionId") or [""])[0])).strip()
                handle = normalize_untrusted_text(str((qs.get("handle") or [""])[0])).strip()

            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,127}", mission_id) or not re.fullmatch(
                r"(?:user|ip|host|pool|corr)_[0-9a-f]{12}", handle
            ):
                self._send_json(
                    400,
                    {"error": "invalid-rehydration-request"},
                    no_store=True,
                    extra_headers=rehydrate_headers,
                )
                return

            resolved_val, outcome, clear_site = state.rehydration_store.resolve_with_status(
                principal, mission_id, handle
            )
            if clear_site:
                rehydrate_headers["Clear-Site-Data"] = '"cache", "storage"'
            if outcome == "unauthorized":
                self._send_json(
                    403,
                    {
                        "error": "forbidden",
                        "missionId": mission_id,
                        "handle": handle,
                        "value": handle,
                        "rehydrated": False,
                        "outcome": outcome,
                    },
                    no_store=True,
                    extra_headers=rehydrate_headers,
                )
                return
            if outcome == "miss" and not state.sim_mode and state.agent_api_url:
                try:
                    def _hdr_tokens(val: object) -> str:
                        if isinstance(val, (list, tuple, set, frozenset)):
                            joined = " ".join(str(x) for x in val)
                        else:
                            joined = str(val or "")
                        return joined.replace("\r", " ").replace("\n", " ").strip()

                    idem_hdr = (self.headers.get("X-Idempotency-Key") or "").strip()
                    if idem_hdr and len(idem_hdr) <= 128 and not any(c in idem_hdr for c in "\r\n"):
                        rehydrate_idem = idem_hdr
                    else:
                        p_oid = str(principal.get("oid") or principal.get("sub") or "")
                        rehydrate_idem = hashlib.sha256(
                            f"rehydrate|{p_oid}|{mission_id}|{handle}".encode()
                        ).hexdigest()[:32]
                    st, raw_b, rh = state._agent_api_raw_request(
                        "/monitoring/rehydrate",
                        method="POST",
                        body={"missionId": mission_id, "handle": handle},
                        operator_claim=principal,
                        idempotency_key=rehydrate_idem,
                        extra_headers={
                            "X-Avd-Operator-Scopes": _hdr_tokens(principal.get("scp")),
                            "X-Avd-Operator-Roles": _hdr_tokens(principal.get("roles")),
                        },
                        timeout=5.0,
                        max_bytes=65536,
                    )
                    try:
                        data = json.loads(raw_b.decode("utf-8")) if raw_b else {}
                    except ValueError:
                        data = {}
                    if not isinstance(data, dict):
                        data = {}
                    if st in (200, 403, 503) and (
                        "clear-site-data" in rh
                        or data.get("clearSiteData") is True
                        or data.get("outcome") == "expired"
                    ):
                        rehydrate_headers["Clear-Site-Data"] = '"cache", "storage"'
                    if st == 403:
                        self._send_json(
                            403,
                            {
                                "error": "forbidden",
                                "missionId": mission_id,
                                "handle": handle,
                                "value": handle,
                                "rehydrated": False,
                                "outcome": "unauthorized",
                            },
                            no_store=True,
                            extra_headers=rehydrate_headers,
                        )
                        return
                    if st == 503:
                        self._send_json(
                            503,
                            {"error": "service-unavailable"},
                            no_store=True,
                            extra_headers=rehydrate_headers,
                        )
                        return
                    if st == 200:
                        remote_outcome = str(data.get("outcome") or "miss")
                        remote_ok = bool(data.get("rehydrated")) and remote_outcome == "resolved"
                        remote_val = str(data.get("value") or handle) if remote_ok else handle
                        self._send_json(
                            200,
                            {
                                "missionId": mission_id,
                                "handle": handle,
                                "value": remote_val,
                                "rehydrated": remote_ok,
                                "outcome": remote_outcome,
                            },
                            no_store=True,
                            extra_headers=rehydrate_headers,
                        )
                        return
                except Exception:  # noqa: BLE001 - fail closed returning opaque handle
                    pass
                self._send_json(
                    200,
                    {
                        "missionId": mission_id,
                        "handle": handle,
                        "value": handle,
                        "rehydrated": False,
                        "outcome": "miss",
                    },
                    no_store=True,
                    extra_headers=rehydrate_headers,
                )
                return
            self._send_json(
                200,
                {
                    "missionId": mission_id,
                    "handle": handle,
                    "value": resolved_val,
                    "rehydrated": outcome == "resolved",
                    "outcome": outcome,
                },
                no_store=True,
                extra_headers=rehydrate_headers,
            )

        def _read_post_json(self) -> dict[str, Any] | None:
            if len(self.headers.get_all("Content-Length") or []) > 1:
                self.close_connection = True
                self._send_json(400, {"error": "duplicate-content-length"})
                return None
            if len(self.headers.get_all("Content-Type") or []) > 1:
                self.close_connection = True
                self._send_json(400, {"error": "duplicate-content-type"})
                return None
            if (self.headers.get("Transfer-Encoding") or "").strip():
                self.close_connection = True
                self._send_json(411, {"error": "length-required"})
                return None
            cl_header = self.headers.get("Content-Length")
            length = 0
            if cl_header is not None:
                raw_len = cl_header.strip()
                if not _DIGITS_RE.match(raw_len):
                    self.close_connection = True
                    self._send_json(400, {"error": "invalid-content-length"})
                    return None
                length = int(raw_len)
                if length > MAX_BODY_BYTES:
                    self.close_connection = True
                    self._send_json(413, {"error": "payload-too-large"})
                    return None
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid-json"})
                return None
            if not isinstance(body, dict):
                self._send_json(400, {"error": "invalid-json-object"})
                return None
            return body

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/.auth/me" or path.startswith("/.auth/me/"):
                self._drain_small_body()
                self._send_json(403, {"error": "auth-me-blocked"})
                return

            if state.switch_position == "halt-all":
                self._drain_small_body()
                self._send_json(503, {"error": "halt-all", "message": "avd-buddy can't reach its service."})
                return

            principal = self._require_principal()
            if principal is None:
                return

            if not self._check_origin_and_csrf(principal, require_csrf=state.enforce_csrf):
                return

            if path == "/api/logout":
                self._drain_small_body()
                if principal.get("tid") and principal.get("oid"):
                    state.rehydration_store.purge_session(str(principal["tid"]), str(principal["oid"]))
                else:
                    state.rehydration_store.purge_all()
                body = json.dumps({"loggedOut": True}).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Clear-Site-Data", '"cache", "storage"')
                self.send_header("Set-Cookie", "avd_wb_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            body = self._read_post_json()
            if body is None:
                return

            if path == "/api/monitoring/rehydrate":
                self._handle_rehydrate(query=parsed.query, body=body)
                return

            if path == "/api/turns":
                if state.switch_position in ("halt-agents", "halt-all"):
                    self._send_json(409, {"error": "halted", "switchPosition": state.switch_position})
                    return
                if not isinstance(body, dict):
                    self._send_json(400, {"error": "invalid-json-object"})
                    return
                forbidden_keys = {"model", "effort", "compute_tier", "computetier", "maxtokens", "identity", "tools"}
                allowed_top_keys = {
                    "question", "mode", "stance", "activeartifact", "idempotencykey",
                    "humor", "synthesize", "deepconfirm", "context",
                    "stickyprovenance", "stickyfindingonly",
                }
                def _has_forbidden_key(obj: Any) -> str | None:
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            kl = str(k).lower()
                            if kl in forbidden_keys:
                                return str(k)
                            nested = _has_forbidden_key(v)
                            if nested:
                                return nested
                    elif isinstance(obj, list):
                        for item in obj:
                            nested = _has_forbidden_key(item)
                            if nested:
                                return nested
                    return None
                hit_key = _has_forbidden_key(body)
                if hit_key:
                    self._send_json(400, {"error": "client-model-override-forbidden", "key": hit_key})
                    return
                unknown_keys = [str(k) for k in body.keys() if str(k).lower() not in allowed_top_keys]
                if unknown_keys:
                    self._send_json(400, {"error": "unknown-request-key", "keys": sorted(unknown_keys)})
                    return
                question = str(body.get("question", "")).strip()
                if not question:
                    self._send_json(400, {"error": "empty-question"})
                    return
                idempotency_key = str(body.get("idempotencyKey", "")).strip()
                if not idempotency_key:
                    self._send_json(400, {"error": "missing-idempotency-key"})
                    return
                has_explicit_mode = "mode" in body
                legacy_mode: str | None = None
                if has_explicit_mode:
                    raw_mode = str(body.get("mode") or "").strip()
                    if raw_mode not in assistant_router.ALLOWED_MODES:
                        self._send_json(400, {"error": "invalid-mode"})
                        return
                    legacy_mode = raw_mode
                chip_stance: str | None = None
                if "stance" in body and body.get("stance") is not None:
                    raw_stance = str(body.get("stance")).strip().lower()
                    if raw_stance not in assistant_router.CANONICAL_STANCES:
                        self._send_json(400, {"error": "invalid-stance"})
                        return
                    chip_stance = raw_stance
                raw_context_val = body.get("context")
                if isinstance(raw_context_val, dict):
                    raw_context = json.dumps(raw_context_val, sort_keys=True)
                else:
                    raw_context = str(raw_context_val or "")
                if len(raw_context) > 6144:
                    self._send_json(400, {"error": "context-too-long"})
                    return
                if raw_context and transcript_store.redact_text(raw_context) != raw_context:
                    self._send_json(400, {"error": "unredacted-context-rejected"})
                    return
                active_artifact = str(body.get("activeArtifact", "") or "").strip() or None
                deep_confirm = bool(body.get("deepConfirm", False))
                assistant_mode = legacy_mode if legacy_mode else "chief_of_staff"
                humor = str(body.get("humor", "light"))
                synthesize = bool(body.get("synthesize", False))
                sticky_prov_raw = body.get("stickyProvenance")
                sticky_provenance = (
                    sticky_prov_raw if isinstance(sticky_prov_raw, str) else None
                )
                sticky_finding_only = body.get("stickyFindingOnly") is True
                turn_obj = state.start_turn(
                    question,
                    humor,
                    principal,
                    assistant_mode=assistant_mode,
                    legacy_mode=legacy_mode,
                    chip_stance=chip_stance,
                    active_artifact=active_artifact,
                    deep_confirm=deep_confirm,
                    context=raw_context,
                    idempotency_key=idempotency_key,
                    synthesize=synthesize,
                    explicit_mode=has_explicit_mode,
                    sticky_provenance=sticky_provenance,
                    sticky_finding_only=sticky_finding_only,
                )
                state._enforce_sticky_unattended_provenance(
                    turn_obj,
                    question=question,
                    context=raw_context,
                    sticky_provenance=sticky_provenance,
                    sticky_finding_only=sticky_finding_only,
                )
                if turn_obj.get("httpStatus") == 503:
                    self._send_json(503, {"error": turn_obj.get("error", "service-unavailable"), "message": turn_obj.get("answer", "")}, no_store=True)
                    return
                http_code = 202 if turn_obj.get("status") == "running" else 200
                post_resp: dict[str, Any] = {
                    "turnId": turn_obj["id"],
                    "status": turn_obj["status"],
                    "turn": turn_obj,
                }
                if turn_obj.get("placement") is not None:
                    post_resp["placement"] = turn_obj["placement"]
                if mission_overview.mission_overview_enabled():
                    mission_env = state.get_mission_for_turn(turn_obj, principal)
                    if mission_env is not None:
                        post_resp["missionId"] = mission_env["payload"]["missionId"]
                        post_resp["missionOverview"] = mission_env
                self._send_json(http_code, post_resp, no_store=True)
                return

            if path == "/api/feedback":
                turn_id = str(body.get("turnId", "")).strip()
                rating = str(body.get("rating", "")).strip().lower()
                reason = str(body.get("reason", "")).strip()
                if not turn_id or rating not in ("up", "down"):
                    self._send_json(400, {"error": "invalid-feedback"})
                    return
                if state.agent_api_url and not state.sim_mode:
                    # Decode-before-validate mission/turn id before upstream URL construction & signing.
                    decoded_id = urllib.parse.unquote(turn_id)
                    if not re.fullmatch(r"[A-Za-z0-9_-]{4,128}", decoded_id) or ".." in decoded_id:
                        self._send_json(400, {"error": "invalid-feedback-id"}, no_store=True)
                        return
                    mission_id_target = decoded_id
                    with state._lock:
                        t_obj = state.turns.get(decoded_id)
                        if isinstance(t_obj, dict) and t_obj.get("missionId"):
                            mission_id_target = str(t_obj["missionId"])
                    try:
                        valid_mid = mission_overview.validate_mission_id(mission_id_target)
                    except ValueError:
                        self._send_json(400, {"error": "invalid-mission-id"}, no_store=True)
                        return
                    st, raw_b, _rh = state._agent_api_raw_request(
                        f"/missions/{valid_mid}/feedback",
                        method="POST",
                        body={"rating": rating, "reason": reason},
                        operator_claim=principal,
                        timeout=10.0,
                    )
                    if st == 200:
                        self._send_json(200, {"recorded": True, "tenantOnly": True, "turnId": turn_id}, no_store=True)
                        return
                    if st in (400, 403, 404, 429, 503, 507):
                        err_body = json.loads(raw_b.decode("utf-8", errors="replace")) if raw_b else {"error": f"status-{st}"}
                        self._send_json(st, err_body, no_store=True)
                        return
                updated = state.transcript_store.record_feedback(
                    turn_id,
                    rating,
                    reason,
                    operator_hash=state.operator_hash_for(principal),
                )
                if not updated:
                    self._send_json(404, {"error": "turn-not-found"})
                    return
                self._send_json(200, {"recorded": True, "tenantOnly": True, "turnId": turn_id}, no_store=True)
                return

            if path == "/api/switch/trip":
                position = str(body.get("position", "")).strip()
                confirm = str(body.get("confirm", "")).strip()
                op_oid = principal.get("oid", "anonymous")
                now_ts = time.monotonic()
                with state._lock:
                    state._prune_trip_timestamps(now_ts)
                    recent = list(state._trip_timestamps.get(op_oid, []))
                    if len(recent) >= 5:
                        self._send_json(429, {"error": "trip-rate-limited"})
                        return
                    # Governance section 2.3 & buddy-app.md section 3: can trip to halt positions only, never reset to 'run'.
                    if position not in VALID_HALT_POSITIONS:
                        self._send_json(400, {"error": "invalid-halt-position", "allowed": list(VALID_HALT_POSITIONS)})
                        return
                    if confirm != position:
                        self._send_json(400, {"error": "confirmation-mismatch"})
                        return
                    recent.append(now_ts)
                    state._trip_timestamps[op_oid] = recent
                    state._trip_timestamps.move_to_end(op_oid)
                    state.switch_position = position
                    if position == "halt-all":
                        state.rehydration_store.purge_all()
                    state.trip_audit_log.append(
                        {"requestedBy": principal["name"], "oid": op_oid, "position": position}
                    )
                state.trip_agent_api_stop(position, principal)
                extra_trip_headers = {"Clear-Site-Data": '"cache", "storage"'} if position == "halt-all" else None
                self._send_json(
                    200,
                    {
                        "switchPosition": state.switch_position,
                        "switchMeaning": SWITCH_MEANINGS[position],
                        "trippedBy": principal["name"],
                        "requestedBy": principal["name"],
                    },
                    extra_headers=extra_trip_headers,
                )
                return

            self._send_json(404, {"error": "not-found"})

    return BuddyRequestHandler


class _BoundedThreadingHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONCURRENT_REQUESTS

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        max_concurrency: int = MAX_CONCURRENT_REQUESTS,
        socket_timeout: float = SOCKET_TIMEOUT_S,
    ) -> None:
        self._concurrency_sem = threading.BoundedSemaphore(value=max_concurrency)
        self._socket_timeout = socket_timeout
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._concurrency_sem.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            request.settimeout(self._socket_timeout)
        except OSError:
            pass
        try:
            super().process_request(request, client_address)
        except Exception:
            self._concurrency_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_sem.release()


def main(argv: list[str]) -> int:
    if not (APP_DIR / "icons" / "icon-512.png").is_file():
        build_buddy_icons.build_icons(ROOT)
    port = int(os.environ.get("PORT", "8080"))
    require_auth = os.environ.get("BUDDY_REQUIRE_EASY_AUTH", "false").lower() == "true"
    sim_mode = os.environ.get("BUDDY_SIM_MODE", "true").lower() == "true"
    switch_pos = os.environ.get("KILL_SWITCH_POSITION", "run")
    cap_usd = float(os.environ.get("TOKEN_SPEND_CAP_USD", "5.0"))
    default_enforce_csrf = "true" if require_auth else "false"
    state = BuddyState(
        require_easy_auth=require_auth,
        sim_mode=sim_mode,
        enforce_csrf=os.environ.get("BUDDY_ENFORCE_CSRF", default_enforce_csrf).lower() == "true",
        runtime_tier="hosted" if require_auth else "demo",
        switch_position=switch_pos,
        token_cap_usd=cap_usd,
        agent_api_url=os.environ.get("AGENT_API_URL", ""),
        agent_model=os.environ.get("AGENT_MODEL", "claude-sonnet-5-5"),
        agent_identity_app_id=os.environ.get("AGENT_IDENTITY_APP_ID", ""),
        mcp_app_id=os.environ.get("MCP_APP_ID", ""),
        buddy_uami_client_id=os.environ.get("BUDDY_UAMI_CLIENT_ID", ""),
        zone_a_base_url=os.environ.get("BUDDY_ZONE_A_BASE_URL", ""),
        expected_aud=os.environ.get("BUDDY_EXPECTED_AUD", ""),
        expected_iss=os.environ.get("BUDDY_EXPECTED_ISS", ""),
        expected_tid=os.environ.get("BUDDY_EXPECTED_TID", ""),
    )
    server = _BoundedThreadingHttpServer(("0.0.0.0", port), make_handler(state))
    print(f"avd-buddy listening on http://0.0.0.0:{port} (sim_mode={sim_mode}, require_easy_auth={require_auth})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
