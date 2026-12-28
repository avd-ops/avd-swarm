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
import voice_check
from avd_swarm_mcp import tools as mcp_tools

from buddy import assistant_router, transcript_store
from buddy.build_artifacts import (
    CSP_HEADER,
    DEPLOY_CSP_HEADER,
    REFERRER_POLICY,
)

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
    "/cost": "posture",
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
_DIGITS_RE = re.compile(r"\A\d+\Z")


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
    now_ts: float | None = None,
) -> dict[str, str] | None:
    """Extracts and validates the verified operator identity from Container Apps Easy Auth headers."""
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
    for item in raw_claims:
        if isinstance(item, dict) and item.get("typ") is not None:
            claims[str(item["typ"])] = item.get("val")

    oid = str(
        claims.get("http://schemas.microsoft.com/identity/claims/objectidentifier")
        or claims.get("oid")
        or ""
    ).strip()
    if not oid:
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
    if exp_tid:
        tid = str(
            claims.get("http://schemas.microsoft.com/identity/claims/tenantid")
            or claims.get("tid")
            or ""
        ).strip()
        if tid != exp_tid:
            return None

    name = str(
        claims.get("preferred_username")
        or claims.get("name")
        or claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name")
        or oid
    ).strip()
    return {"oid": oid, "name": name or oid}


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


class BuddyState:
    """In-memory state for the avd-buddy server process."""

    def __init__(
        self,
        *,
        require_easy_auth: bool = False,
        sim_mode: bool = True,
        switch_position: str = "run",
        token_spend_usd: float = 1.42,
        token_cap_usd: float = 15.0,
        agent_api_url: str = "",
        agent_model: str = "claude-sonnet-5-5",
        agent_identity_app_id: str = "",
        mcp_app_id: str = "",
        buddy_uami_client_id: str = "",
        token_provider: Callable[[], str] | None = None,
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
        self.learn_search = learn_search if learn_search is not None else (os.environ.get("AVD_LEARN_SEARCH", "1").strip() != "0")
        self.learn_opener = learn_opener
        self.static_files = load_static_files(self.app_dir)
        self.turns: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.idempotency_turns: OrderedDict[str, str] = OrderedDict()
        self.assistant_daily_spend_usd: OrderedDict[str, float] = OrderedDict()
        self.pending_plans_count = 0
        self.transcript_store = transcript_store.TranscriptStore()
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

    def _store_turn(self, turn_id: str, turn_obj: dict[str, Any]) -> None:
        with self._lock:
            self.turns[turn_id] = turn_obj
            self.turns.move_to_end(turn_id)
            while len(self.turns) > MAX_TURNS:
                self.turns.popitem(last=False)

    def _store_idempotency(self, idempotency_key: str, turn_id: str) -> None:
        if not idempotency_key:
            return
        with self._lock:
            self.idempotency_turns[idempotency_key] = turn_id
            self.idempotency_turns.move_to_end(idempotency_key)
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

    def binding_cap_summary(self, mode: str = "chief_of_staff") -> dict[str, Any]:
        mode_cfg = assistant_router.resolve_mode_model_config(mode, self.prices_cfg) or {}
        mode_cap = float(mode_cfg.get("daily_cap_usd", 0.25))
        with self._lock:
            self._prune_daily_spend()
            spent_mode = round(sum(v for k, v in self.assistant_daily_spend_usd.items() if k.endswith(f":{mode}")), 2)
        pending_res = round(max(0.0, float(self.pending_reservations_usd)), 4)
        operator_total_cap = float((self.answers_cfg or {}).get("operator_daily_total_cap_usd", 1.40))
        remaining_mode = round(max(0.0, mode_cap - spent_mode - pending_res), 2)
        budget_gate = self.policy_cfg.get("budgetGate") or {}
        return {
            "mode": mode,
            "modeDailyCapUsd": mode_cap,
            "operatorTotalCapUsd": operator_total_cap,
            "modeSpentUsd": spent_mode,
            "pendingReservationsUsd": pending_res,
            "bindingRemainingUsd": remaining_mode,
            "azurePerRunCapUsd": float(budget_gate.get("perRunCapUsd", 20.0)),
            "azureMonthlyCapUsd": float(budget_gate.get("monthlyCapUsd", 150.0)),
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
            return self.mcp_core.call_tool("avd_plan_inspect", {"plan": plan_doc})["structuredContent"]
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

    def _agent_api_request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: dict[str, Any] | None = None,
        operator_claim: dict[str, str] | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self.agent_api_url}{path}"
        headers = {"Accept": "application/json"}
        token = self._get_agent_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if operator_claim:
            headers["X-Avd-Operator-Oid"] = operator_claim.get("oid", "")
            headers["X-Avd-Operator-Name"] = operator_claim.get("name", "")
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        else:
            opener = urllib.request.build_opener()
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                payload = {"error": raw}
            return err.code, payload

    def sync_status_from_agent_api(self, operator_claim: dict[str, str]) -> None:
        if self.sim_mode or not self.agent_api_url:
            return
        try:
            status, payload = self._agent_api_request("/healthz", method="GET", operator_claim=operator_claim, timeout=2.5)
            if status == 200 and isinstance(payload.get("meter"), dict):
                meter = payload["meter"]
                if "spentUsd" in meter:
                    self.token_spend_usd = float(meter["spentUsd"])
                if "capUsd" in meter:
                    self.token_cap_usd = float(meter["capUsd"])
                if meter.get("stopped") and self.switch_position == "run":
                    self.switch_position = "halt-agents"
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
            return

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
        summary = " ".join(question.strip().split())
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
    ) -> dict[str, Any]:
        with self._lock:
            if idempotency_key and idempotency_key in self.idempotency_turns:
                existing = self.turns.get(self.idempotency_turns[idempotency_key])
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
            turn_obj: dict[str, Any] = {
                "id": turn_id,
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
                "status": "completed",
            }
            self._store_turn(turn_id, turn_obj)
            self._store_idempotency(idempotency_key, turn_id)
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
            )
            if idempotency_key:
                self.idempotency_turns[idempotency_key] = turn_obj["id"]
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
            )
            self._store_idempotency(idempotency_key, turn_obj["id"])
            return turn_obj

        turn_id = "turn-" + uuid.uuid4().hex[:10]
        compute_tier, tier_cfg = assistant_router.resolve_compute_tier(
            stance,
            stance_source,
            self.prices_cfg,
            has_server_plan=has_server_plan,
            has_fts_hit=bool(fts_hits),
            deep_confirm=deep_confirm,
        )
        daily_cap = float(tier_cfg.get("daily_cap_usd", 1.40))
        with self._lock:
            today = self._prune_daily_spend()
            op_id = operator_claim.get("oid") or op_display or "anonymous"
            op_key = f"{today}:{op_id}:{compute_tier}"
            legacy_op_key = f"{today}:{op_display}:{compute_tier}"
            spent_today = self.assistant_daily_spend_usd.get(op_key, self.assistant_daily_spend_usd.get(legacy_op_key, 0.0))
            window_tail = list(
                reversed(list(itertools.islice(reversed(self.turns.values()), assistant_router.MAX_WINDOW_TURNS)))
            )
        if spent_today >= daily_cap:
            turn_obj = {
                "id": turn_id,
                "operatorText": question,
                "requestedBy": op_display,
                "stance": stance,
                "stanceSource": stance_source,
                "assistantMode": effective_legacy_mode,
                "computeTier": compute_tier,
                "stage": 2,
                "tokenCost": 0,
                "sourceBadge": "0 tokens · sub-cap-paused",
                "mode": "hard-steady" if stance == "challenge" else "soft-steady",
                "events": sorted(server_events | {"spend-alert"}),
                "answer": "AI synthesis is paused until tomorrow for this tier's daily budget. Stage 1 deterministic lookups remain available.",
                "citations": [],
                "learnLinks": [],
                "aside": None,
                "plan": None,
                "status": "completed",
            }
            self._store_turn(turn_id, turn_obj)
            self._store_idempotency(idempotency_key, turn_id)
            return turn_obj

        try:
            window = assistant_router.build_stage3_window(window_tail)
            req_body: dict[str, Any] = {
                "question": question,
                "stance": stance,
                "mode": effective_legacy_mode,
                "computeTier": compute_tier,
                "tools": "none",
                "model": str(tier_cfg.get("model_id", self.agent_model)),
                "maxTokens": int(tier_cfg.get("max_tokens", 400)),
                "window": window,
                "identity": self.agent_identity_app_id or "assistant-live",
            }
            if context.strip():
                req_body["context"] = context.strip()[:6144]
            status, payload = self._agent_api_request(
                "/ask",
                method="POST",
                body=req_body,
                operator_claim=operator_claim,
                timeout=5.0,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
            status, payload = 502, {"error": "agent-api-unreachable"}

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
                "operatorText": question,
                "requestedBy": op_display,
                "stance": stance,
                "stanceSource": stance_source,
                "assistantMode": effective_legacy_mode,
                "computeTier": compute_tier,
                "mode": mode,
                "events": sorted(events | server_events),
                "answer": clean_answer,
                "citations": [],
                "learnLinks": [],
                "aside": None,
                "plan": None,
                "status": "completed",
            }
            self._store_turn(turn_id, turn_obj)
            self._store_idempotency(idempotency_key, turn_id)
            return turn_obj

        turn_obj = {
            "id": turn_id,
            "jobId": str(payload["id"]),
            "operatorText": question,
            "humor": humor,
            "requestedBy": op_display,
            "stance": stance,
            "stanceSource": stance_source,
            "assistantMode": effective_legacy_mode,
            "computeTier": compute_tier,
            "mode": "hard-steady" if stance == "challenge" else "light",
            "events": sorted(server_events),
            "answer": "",
            "citations": [],
            "learnLinks": [],
            "aside": None,
            "plan": None,
            "status": "running",
        }
        self._store_turn(turn_id, turn_obj)
        self._store_idempotency(idempotency_key, turn_id)
        self.transcript_store.append_turn(turn_obj, operator_id=op_display or "operator")
        return turn_obj

    def poll_turn(self, turn_id: str, operator_claim: dict[str, str]) -> dict[str, Any] | None:
        with self._lock:
            turn_obj = self.turns.get(turn_id)
        if not turn_obj:
            return None
        if turn_obj.get("status") != "running" or self.sim_mode or not self.agent_api_url:
            return turn_obj

        job_id = turn_obj.get("jobId", "")
        if not job_id:
            turn_obj["status"] = "completed"
            return turn_obj

        try:
            status, payload = self._agent_api_request(
                f"/ask/{urllib.parse.quote(job_id, safe='')}",
                method="GET",
                operator_claim=operator_claim,
                timeout=4.0,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
            return turn_obj

        if status != 200:
            return turn_obj

        job_status = payload.get("status")
        if job_status == "running":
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
            else:
                events.add("run-failed")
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
                }
            )
            self._record_history_item(turn_id, question)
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
        if claim_check_info:
            unsupported = claim_check_info.get("unsupported") or []
            if unsupported and "not confirmed" not in answer.lower():
                unconfirmed_labels = [str(u.get("claim", "")).strip() for u in unsupported if u.get("claim")]
                if unconfirmed_labels:
                    answer = f"{answer}\n\nNot confirmed: {'; '.join(unconfirmed_labels)}."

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
            }
        )
        self._record_history_item(turn_id, question)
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
            elif cmd_token == "/cost":
                cap = self.binding_cap_summary(effective_legacy_mode)
                answer = (
                    f"Binding mode cap remaining: ${cap['bindingRemainingUsd']:.2f} of ${cap['modeDailyCapUsd']:.2f}/day "
                    f"(operator total cap: ${cap['operatorTotalCapUsd']:.2f}/day; Azure budgetGate: ${cap['azurePerRunCapUsd']:.0f}/run, ${cap['azureMonthlyCapUsd']:.0f}/mo)."
                )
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
        compute_tier, _ = assistant_router.resolve_compute_tier(
            stance,
            stance_source,
            self.prices_cfg,
            has_server_plan=(plan is not None or self.pending_plans_count > 0),
            has_fts_hit=bool((mode_block or {}).get("docs")),
            deep_confirm=deep_confirm,
        )
        turn_id = "turn-" + uuid.uuid4().hex[:10]
        turn_obj: dict[str, Any] = {
            "id": turn_id,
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
            "trace": locals().get("trace") or ["Stage 0: scope gate passed (0 tokens)", "Stage 1: deterministic handler (0 tokens)"],
            "status": "completed",
        }
        self._store_turn(turn_id, turn_obj)
        self.transcript_store.append_turn(turn_obj, operator_id=op_display or "operator")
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
                state.sync_status_from_agent_api(principal)
                status_payload: dict[str, Any] = {
                    "switchPosition": state.switch_position,
                    "switchMeaning": SWITCH_MEANINGS.get(state.switch_position, ""),
                    "tokenSpendUsd": state.token_spend_usd,
                    "tokenCapUsd": state.token_cap_usd,
                    "bindingCap": state.binding_cap_summary("chief_of_staff"),
                    "csrfToken": state.issue_csrf_token(principal.get("oid", "")),
                    "runtimeTier": state.runtime_tier,
                    "operator": principal["name"],
                    "simMode": state.sim_mode,
                    "waitingItems": [
                        {
                            "id": "wait-plan-01",
                            "kind": "plan",
                            "title": "Plan plan-20261108-01 waiting for GitHub approval (hosts.drain-and-restart-agent)",
                            "threadId": "thread-drain-host-03",
                        }
                    ],
                    "estate": state.estate_status,
                }
                if state.zone_a_base_url:
                    status_payload["zoneABaseUrl"] = state.zone_a_base_url
                self._send_json(200, status_payload)
                return

            if path.startswith("/api/artifacts/"):
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                art_kind = path.split("/api/artifacts/", 1)[1].strip("/")
                if art_kind not in ("posture", "plan", "evidence", "deploy", "benchmark"):
                    self._send_json(404, {"error": "artifact-not-found"})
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
                self._send_json(
                    200,
                    {
                        "tenantOnly": True,
                        "retentionDays": transcript_store.RETENTION_DAYS,
                        "jsonl": state.transcript_store.export_jsonl(),
                    },
                )
                return

            if path.startswith("/api/turns/"):
                if state.switch_position == "halt-all":
                    self._send_json(503, {"error": "halt-all"})
                    return
                principal = self._require_principal()
                if principal is None:
                    return
                turn_id = path.split("/api/turns/", 1)[1].strip("/")
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    after = int((qs.get("after") or ["0"])[0])
                except ValueError:
                    after = 0
                turn_obj = state.poll_turn(turn_id, principal)
                if not turn_obj:
                    self._send_json(404, {"error": "turn-not-found"})
                    return
                done = turn_obj.get("status") == "completed"
                self._send_json(200, {"turnId": turn_id, "done": done, "nextAfter": after + 1, "turn": turn_obj})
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
                raw_context = str(body.get("context", "") or "")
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
                )
                http_code = 202 if turn_obj.get("status") == "running" else 200
                self._send_json(http_code, {"turnId": turn_obj["id"], "status": turn_obj["status"], "turn": turn_obj})
                return

            if path == "/api/feedback":
                turn_id = str(body.get("turnId", "")).strip()
                rating = str(body.get("rating", "")).strip().lower()
                reason = str(body.get("reason", "")).strip()
                if not turn_id or rating not in ("up", "down"):
                    self._send_json(400, {"error": "invalid-feedback"})
                    return
                updated = state.transcript_store.record_feedback(turn_id, rating, reason)
                if not updated:
                    self._send_json(404, {"error": "turn-not-found"})
                    return
                self._send_json(200, {"recorded": True, "tenantOnly": True, "turnId": turn_id})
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
                    state.trip_audit_log.append(
                        {"requestedBy": principal["name"], "oid": op_oid, "position": position}
                    )
                state.trip_agent_api_stop(position, principal)
                self._send_json(
                    200,
                    {
                        "switchPosition": state.switch_position,
                        "switchMeaning": SWITCH_MEANINGS[position],
                        "trippedBy": principal["name"],
                        "requestedBy": principal["name"],
                    },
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
    cap_usd = float(os.environ.get("TOKEN_SPEND_CAP_USD", "15.0"))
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
