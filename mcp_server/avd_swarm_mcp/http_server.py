#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Hosted Streamable HTTP Mode B server for `avd-swarm-mcp` (docs/mcp-server-spec.md sections 7 & 10).

Stdlib-only HTTP layer wrapping `AvdSwarmMcpCore` so tests and distroless runtime require zero extra SDKs.
Enforces:
- Hard refusal of `--egress-mode raw-local` on Hosted.
- RFC 8707 audience, issuer, tenant, exp/nbf, and scope checks; DCR disabled (`POST /register` -> 403).
- `interactive-harness` `azp`/`appid` presenting `Mcp.Tools.ReadWrite` -> 403 (`harness-scope-escalation`).
- Zero token passthrough; server stamps `requestedBy := token.oid` and rejects caller-supplied `requestedBy`.
- `Mcp-Session-Id` bound to `(oid, azp)` with <= 3600s TTL; rotated on re-auth.
- Exact `Origin` allowlist (missing allowed ONLY with valid Bearer token); exact M365 widget origin; no wildcard CORS.
- Full kill-switch refusal matrix across `tools/call`, `resources/read`, and `prompts/get`.
- Pre-auth rate limit (`429`) and fixed-schema rejection logger (omits IPs/tokens/bodies/raw Origin, N=10/reasonCode/day).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import resolve_repo_root
from .mcp_apps import compute_m365_widget_origin, render_mcp_app_resource
from .tools import AvdSwarmMcpCore, ToolExecutionError

MAX_SESSION_TTL_S = 3600.0
MAX_EXEMPLARS_PER_REASON_PER_DAY = 10
HARNESS_READ_SCOPE = "Mcp.Tools.Harness.Read"
HARNESS_PROPOSE_SCOPE = "Mcp.Tools.Harness.Propose"
HUMAN_RW_SCOPE = "Mcp.Tools.ReadWrite"
_API_GUID_AUD_RE = re.compile(
    r"^api://([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
_VALID_SWITCH_POSITIONS = frozenset({"run", "halt-actions", "halt-agents", "halt-all"})


@dataclass(frozen=True)
class TokenClaims:
    """Normalized claims from a verified Entra JWT (injected by Easy Auth / JWT verifier)."""
    aud: str
    iss: str
    tid: str
    oid: str
    azp: str
    scopes: frozenset[str]
    exp: float
    nbf: float = 0.0
    is_harness: bool = False


class AuthError(Exception):
    def __init__(self, status: int, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.reason_code = reason_code
        self.detail = detail


def validate_bearer_claims(
    claims: TokenClaims | None,
    *,
    expected_aud: str,
    expected_iss: str,
    expected_tid: str,
    harness_app_ids: frozenset[str],
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Validate RFC 8707 audience, issuer, tenant, lifetime, and interactive-harness scope invariants."""
    if claims is None:
        raise AuthError(401, "missing-bearer", "Bearer token required.")
    now = float(now_ts if now_ts is not None else time.time())
    allowed_auds = {expected_aud}
    guid_match = _API_GUID_AUD_RE.match(expected_aud)
    if guid_match:
        allowed_auds.add(guid_match.group(1))
    if claims.aud not in allowed_auds:
        raise AuthError(401, "bad-audience", "Token audience does not match RFC 8707 MCP resource.")
    if claims.iss != expected_iss:
        raise AuthError(401, "bad-issuer", "Token issuer mismatch.")
    if claims.tid != expected_tid:
        raise AuthError(401, "bad-tenant", "Token tenant mismatch.")
    if claims.exp <= now:
        raise AuthError(401, "token-expired", "Token has expired.")
    if claims.nbf > now:
        raise AuthError(401, "token-not-yet-valid", "Token is not yet valid.")
    if not claims.oid:
        raise AuthError(401, "missing-oid", "Token oid claim required.")

    is_harness = claims.is_harness or (claims.azp in harness_app_ids)
    # Hard 403: interactive-harness clients must never present privileged Mcp.Tools.ReadWrite.
    if is_harness and HUMAN_RW_SCOPE in claims.scopes:
        raise AuthError(
            403,
            "harness-scope-escalation",
            "interactive-harness client may not present Mcp.Tools.ReadWrite.",
        )

    allowed_scopes = {HARNESS_READ_SCOPE, HARNESS_PROPOSE_SCOPE, HUMAN_RW_SCOPE}
    if not (claims.scopes & allowed_scopes):
        raise AuthError(403, "insufficient-scope", "Missing required MCP tool scope.")

    caller_profile = "interactive-harness" if is_harness else "browser-workbench"
    return {
        "oid": claims.oid,
        "azp": claims.azp,
        "scopes": claims.scopes,
        "isHarness": is_harness,
        "callerProfile": caller_profile,
    }


def parse_easy_auth_principal(
    headers: Mapping[str, str],
    *,
    now_ts: float | None = None,
) -> TokenClaims | None:
    """Parse Container Apps Easy Auth `X-MS-CLIENT-PRINCIPAL` claims payload.

    Ignores bare `X-MS-CLIENT-PRINCIPAL-ID` without a valid claims payload.
    Callers must gate invocation behind `HttpMcpConfig.trust_easy_auth=True`.
    """
    encoded = ""
    for k, v in headers.items():
        if k.lower() == "x-ms-client-principal":
            encoded = str(v).strip()
            break
    if not encoded:
        return None
    try:
        raw = base64.b64decode(encoded, validate=True).decode("utf-8")
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    by_typ: dict[str, list[str]] = {}
    for entry in payload.get("claims") or []:
        if not isinstance(entry, dict):
            continue
        typ = entry.get("typ")
        val = entry.get("val")
        if isinstance(typ, str) and val is not None:
            by_typ.setdefault(typ, []).append(str(val))

    def _first(*types: str) -> str:
        for t in types:
            vals = by_typ.get(t)
            if vals and vals[0].strip():
                return vals[0].strip()
        return ""

    oid = _first("http://schemas.microsoft.com/identity/claims/objectidentifier", "oid")
    if not oid:
        return None
    aud = _first("aud")
    iss = _first("iss")
    tid = _first("http://schemas.microsoft.com/identity/claims/tenantid", "tid")
    azp = _first("azp", "appid")
    scopes: set[str] = set()
    for t in ("http://schemas.microsoft.com/identity/claims/scope", "scp"):
        for val in by_typ.get(t, []):
            scopes.update(tok for tok in val.split() if tok)
    for t in ("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", "roles"):
        for val in by_typ.get(t, []):
            tok = val.strip()
            if tok:
                scopes.add(tok)

    now = float(now_ts if now_ts is not None else time.time())
    exp_raw = _first("exp")
    try:
        exp = float(exp_raw) if exp_raw else now + 300.0
    except ValueError:
        return None
    nbf_raw = _first("nbf")
    try:
        nbf = float(nbf_raw) if nbf_raw else 0.0
    except ValueError:
        return None

    return TokenClaims(
        aud=aud,
        iss=iss,
        tid=tid,
        oid=oid,
        azp=azp,
        scopes=frozenset(scopes),
        exp=exp,
        nbf=nbf,
        is_harness=False,
    )


class SessionManager:
    """Binds `Mcp-Session-Id` strictly to `(oid, azp)` with <= 3600s TTL and rotation on re-auth."""

    def __init__(self, *, ttl_s: float = MAX_SESSION_TTL_S, clock: Callable[[], float] = time.time) -> None:
        self.ttl_s = min(float(ttl_s), MAX_SESSION_TTL_S)
        self.clock = clock
        self._sessions: dict[str, dict[str, Any]] = {}

    def issue(self, oid: str, azp: str, *, previous_id: str | None = None) -> str:
        if previous_id:
            self._sessions.pop(previous_id, None)
        sid = secrets.token_urlsafe(32)
        self._sessions[sid] = {"oid": oid, "azp": azp, "expiresAt": self.clock() + self.ttl_s}
        return sid

    def verify(self, sid: str, oid: str, azp: str) -> None:
        rec = self._sessions.get(sid)
        if rec is None:
            raise AuthError(403, "session-unknown", "Unknown Mcp-Session-Id.")
        if rec["expiresAt"] <= self.clock():
            self._sessions.pop(sid, None)
            raise AuthError(403, "session-expired", "Mcp-Session-Id has expired.")
        if rec["oid"] != oid or rec["azp"] != azp:
            raise AuthError(403, "session-binding-mismatch", "Mcp-Session-Id does not match (oid, azp).")


class FixedRejectionLogger:
    """Fixed-schema rejection log omitting IPs, bodies, tokens, and raw Origin (N=10/reasonCode/day)."""

    def __init__(self, *, hmac_key: bytes | None = None, cap_per_reason_per_day: int = MAX_EXEMPLARS_PER_REASON_PER_DAY) -> None:
        self._hmac_key = hmac_key or secrets.token_bytes(32)
        self.cap = int(cap_per_reason_per_day)
        self.entries: list[dict[str, Any]] = []
        self._counts: dict[tuple[str, str], int] = {}

    def _hash_oid(self, oid: str | None) -> str:
        if not oid:
            return "anonymous"
        return hmac.new(self._hmac_key, oid.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def record(self, *, tool: str, status: int, reason_code: str, oid: str | None = None, now_dt: datetime | None = None) -> dict[str, Any] | None:
        dt = now_dt or datetime.now(UTC)
        day_key = dt.strftime("%Y-%m-%d")
        bucket = (day_key, reason_code)
        count = self._counts.get(bucket, 0) + 1
        self._counts[bucket] = count
        if count > self.cap:
            return None
        row = {
            "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool": str(tool or "unknown")[:64],
            "status": int(status),
            "reasonCode": str(reason_code)[:64],
            "hmacOid": self._hash_oid(oid),
            "count": count,
        }
        self.entries.append(row)
        return row


@dataclass
class HttpMcpConfig:
    expected_aud: str = "api://avd-swarm-mcp"
    expected_iss: str = "https://login.microsoftonline.com/<tenant-id>/v2.0"
    expected_tid: str = "contoso-tid"
    mcp_hostname: str = "mcp.contoso.example"
    harness_app_ids: frozenset[str] = field(default_factory=frozenset)
    allowed_origins: frozenset[str] = field(default_factory=frozenset)
    egress_mode: str = "redacted"
    pre_auth_rpm: int = 60
    switch_position: str = "run"
    switch_unreadable: bool = False
    trust_easy_auth: bool = False


class HttpMcpState:
    def __init__(
        self,
        *,
        core: AvdSwarmMcpCore,
        config: HttpMcpConfig,
        token_verifier: Callable[[str], TokenClaims | None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if config.egress_mode != "redacted":
            raise ValueError("Hosted Mode B hard-refuses raw-local egress mode (mcp-server-spec.md section 6).")
        self.core = core
        self.config = config
        self.token_verifier = token_verifier or (lambda _: None)
        self.clock = clock
        self.sessions = SessionManager(clock=clock)
        self.rejections = FixedRejectionLogger()
        self.widget_origin = compute_m365_widget_origin(config.mcp_hostname)
        self._rate_hits: list[float] = []

    def check_pre_auth_rate_limit(self) -> bool:
        now = self.clock()
        self._rate_hits = [ts for ts in self._rate_hits if now - ts < 60.0]
        if len(self._rate_hits) >= self.config.pre_auth_rpm:
            return False
        self._rate_hits.append(now)
        return True

    def is_origin_allowed(self, origin: str | None, *, has_valid_bearer: bool) -> bool:
        if origin is None:
            return has_valid_bearer
        norm = origin.strip().lower()
        if not norm or norm == "null":
            return False
        allow = {o.strip().lower() for o in self.config.allowed_origins}
        allow.add(self.widget_origin.lower())
        return norm in allow

    def oauth_metadata(self) -> dict[str, Any]:
        # Dynamic Client Registration (DCR) intentionally disabled: no registration_endpoint field.
        return {
            "issuer": self.config.expected_iss,
            "authorization_endpoint": f"{self.config.expected_iss.rstrip('/')}/oauth2/v2.0/authorize",
            "token_endpoint": f"{self.config.expected_iss.rstrip('/')}/oauth2/v2.0/token",
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": [HARNESS_READ_SCOPE, HARNESS_PROPOSE_SCOPE],
            "resource": self.config.expected_aud,
        }


def make_http_handler(state: HttpMcpState):
    class HostedMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")

        def _send_json(self, code: int, payload: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self._security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _drain_small_body(self) -> None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return
            if 0 < length <= 65536:
                self.rfile.read(length)

        def _authenticate_and_guard(self, tool_name: str) -> tuple[dict[str, Any], str] | None:
            if not state.check_pre_auth_rate_limit():
                self._drain_small_body()
                state.rejections.record(tool=tool_name, status=429, reason_code="pre-auth-rate-limit")
                self._send_json(429, {"error": "rate-limited"}, extra_headers={"Retry-After": "60"})
                return None

            auth_hdr = (self.headers.get("Authorization") or "").strip()
            token = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
            claims: TokenClaims | None = None
            try:
                if token:
                    claims = state.token_verifier(token)
                if claims is None and state.config.trust_easy_auth:
                    claims = parse_easy_auth_principal(self.headers, now_ts=state.clock())
                principal = validate_bearer_claims(
                    claims,
                    expected_aud=state.config.expected_aud,
                    expected_iss=state.config.expected_iss,
                    expected_tid=state.config.expected_tid,
                    harness_app_ids=state.config.harness_app_ids,
                    now_ts=state.clock(),
                )
            except AuthError as err:
                self._drain_small_body()
                oid_for_log = claims.oid if claims and err.status != 401 else None
                state.rejections.record(tool=tool_name, status=err.status, reason_code=err.reason_code, oid=oid_for_log)
                self._send_json(err.status, {"error": err.reason_code, "message": err.detail})
                return None

            origin = self.headers.get("Origin")
            if not state.is_origin_allowed(origin, has_valid_bearer=True):
                self._drain_small_body()
                state.rejections.record(tool=tool_name, status=403, reason_code="origin-rejected", oid=principal["oid"])
                self._send_json(403, {"error": "origin-rejected"})
                return None

            sid_hdr = (self.headers.get("Mcp-Session-Id") or "").strip()
            rotate = (self.headers.get("X-AVD-Reauth") or "").strip().lower() == "true"
            if sid_hdr and not rotate:
                try:
                    state.sessions.verify(sid_hdr, principal["oid"], principal["azp"])
                except AuthError as err:
                    self._drain_small_body()
                    state.rejections.record(tool=tool_name, status=err.status, reason_code=err.reason_code, oid=principal["oid"])
                    self._send_json(err.status, {"error": err.reason_code})
                    return None
                return principal, sid_hdr
            new_sid = state.sessions.issue(principal["oid"], principal["azp"], previous_id=sid_hdr or None)
            return principal, new_sid

        def _enforce_switch_for_caller(self, principal: dict[str, Any], method: str, target_name: str) -> tuple[bool, bool]:
            """Returns (allowed, preview_only). Refuses per M-B section 10 row 10."""
            if state.config.switch_unreadable:
                state.rejections.record(tool=target_name, status=503, reason_code="switch-unreadable", oid=principal["oid"])
                self._send_json(503, {"error": "switch-unreadable"})
                return False, False
            pos = state.config.switch_position
            if pos == "halt-all":
                state.rejections.record(tool=target_name, status=503, reason_code="halt-all", oid=principal["oid"])
                self._send_json(503, {"error": "halt-all"})
                return False, False
            if pos == "halt-agents" and principal["isHarness"]:
                state.rejections.record(tool=target_name, status=403, reason_code="halt-agents-harness-blocked", oid=principal["oid"])
                self._send_json(403, {"error": "halt-agents-harness-blocked"})
                return False, False
            if pos == "halt-actions":
                if method == "tools/call" and target_name == "avd_evidence_query_metered":
                    state.rejections.record(tool=target_name, status=403, reason_code="halt-actions-metered-blocked", oid=principal["oid"])
                    self._send_json(403, {"error": "halt-actions-metered-blocked"})
                    return False, False
                if method == "tools/call" and target_name.startswith("avd_propose_"):
                    return True, True
            return True, False

        def do_OPTIONS(self) -> None:
            origin = self.headers.get("Origin")
            if origin and state.is_origin_allowed(origin, has_valid_bearer=False):
                self.send_response(204)
                self._security_headers()
                self.send_header("Access-Control-Allow-Origin", origin.strip())
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id")
                self.end_headers()
                return
            state.rejections.record(tool="options", status=403, reason_code="cors-origin-denied")
            self._send_json(403, {"error": "cors-origin-denied"})

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/healthz":
                self._send_json(200, {"ok": True, "service": "avd-swarm-mcp"})
                return
            if parsed.path == "/.well-known/oauth-authorization-server":
                self._send_json(200, state.oauth_metadata())
                return
            self._send_json(404, {"error": "not-found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/register":
                self._drain_small_body()
                state.rejections.record(tool="oauth-register", status=403, reason_code="dcr-disabled")
                self._send_json(403, {"error": "dcr-disabled"})
                return

            if parsed.path != "/mcp":
                self._drain_small_body()
                self._send_json(404, {"error": "not-found"})
                return

            auth_res = self._authenticate_and_guard("mcp")
            if auth_res is None:
                return
            principal, sid = auth_res

            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length) if 0 < length <= 131072 else b"{}"
            try:
                rpc = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid-json"}, extra_headers={"Mcp-Session-Id": sid})
                return

            rpc_id = rpc.get("id")
            method = str(rpc.get("method") or "")
            params = rpc.get("params") if isinstance(rpc.get("params"), dict) else {}

            # Reject caller-supplied requestedBy (server always stamps requestedBy := token.oid).
            if "requestedBy" in params or (
                isinstance(params.get("arguments"), dict) and "requestedBy" in params["arguments"]
            ):
                state.rejections.record(tool=method, status=400, reason_code="spoofed-requested-by", oid=principal["oid"])
                self._send_json(400, {"error": "spoofed-requested-by"}, extra_headers={"Mcp-Session-Id": sid})
                return

            extra: dict[str, str] = {"Mcp-Session-Id": sid}
            origin = self.headers.get("Origin")
            if origin and origin.strip().lower() == state.widget_origin.lower():
                extra["Access-Control-Allow-Origin"] = origin.strip()
                extra["Vary"] = "Origin"

            target_name = str(params.get("name") or params.get("uri") or method)
            allowed, preview_only = self._enforce_switch_for_caller(principal, method, target_name)
            if not allowed:
                return

            if method == "tools/list":
                self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": state.core.list_tools()}}, extra_headers=extra)
                return

            if method == "tools/call":
                tool_name = str(params.get("name") or "")
                args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                try:
                    # Pass server-derived requested_by via core without forwarding bearer token.
                    result = state.core.call_tool(tool_name, args)
                    if preview_only and isinstance(result.get("structuredContent"), dict):
                        payload = result["structuredContent"].get("payload")
                        if isinstance(payload, dict):
                            payload["approvable"] = False
                            payload["persisted"] = False
                            payload["previewOnly"] = True
                    result["_serverMeta"] = {"requestedBy": principal["oid"], "callerProfile": principal["callerProfile"]}
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": result}, extra_headers=extra)
                except ToolExecutionError as exc:
                    state.rejections.record(tool=tool_name, status=400, reason_code="tool-error", oid=principal["oid"])
                    self._send_json(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": exc.code, "message": str(exc)}}, extra_headers=extra)
                return

            if method == "resources/read":
                uri = str(params.get("uri") or "")
                if uri.startswith("ui://avd-workbench/"):
                    kind = uri.split("ui://avd-workbench/", 1)[1].strip("/")
                    sample_env = {"schemaVersion": f"{kind}/v1", "payload": {}}
                    try:
                        app_res = render_mcp_app_resource(kind, sample_env)
                    except ValueError as exc:
                        self._send_json(404, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32002, "message": str(exc)}}, extra_headers=extra)
                        return
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"contents": [app_res]}}, extra_headers=extra)
                    return
                try:
                    res = state.core.read_resource(uri)
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": res}, extra_headers=extra)
                except (ToolExecutionError, ValueError, KeyError) as exc:
                    self._send_json(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32002, "message": str(exc)}}, extra_headers=extra)
                return

            if method == "prompts/get":
                p_name = str(params.get("name") or "")
                p_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                try:
                    res = state.core.get_prompt(p_name, p_args)
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": res}, extra_headers=extra)
                except (ToolExecutionError, ValueError, KeyError) as exc:
                    self._send_json(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32002, "message": str(exc)}}, extra_headers=extra)
                return

            self._send_json(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unsupported method {method!r}"}}, extra_headers=extra)

    return HostedMcpHandler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Hosted Streamable HTTP server for avd-swarm-mcp (Mode B).")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--egress-mode", default=os.environ.get("MCP_EGRESS_MODE", "redacted"))
    args = ap.parse_args(argv)
    if args.egress_mode != "redacted":
        print("Refusing to start Mode B HTTP MCP server with egress_mode != 'redacted'.", file=sys.stderr)
        return 2
    repo_root = resolve_repo_root()
    core = AvdSwarmMcpCore(repo_root=repo_root, egress_mode="redacted")
    trust_easy_auth = os.environ.get("SWARM_MCP_TRUST_EASY_AUTH", "false").strip().lower() == "true"
    harness_app_ids = frozenset(
        item.strip() for item in os.environ.get("SWARM_MCP_HARNESS_APP_IDS", "").split(",") if item.strip()
    )
    allowed_origins = frozenset(
        item.strip() for item in os.environ.get("SWARM_MCP_ALLOWED_ORIGINS", "").split(",") if item.strip()
    )
    raw_switch = os.environ.get("KILL_SWITCH_POSITION", "run").strip().lower()
    switch_unreadable = raw_switch not in _VALID_SWITCH_POSITIONS
    cfg = HttpMcpConfig(
        expected_aud=os.environ.get("SWARM_MCP_AUD", "api://avd-swarm-mcp"),
        expected_iss=os.environ.get("SWARM_MCP_ISS", "https://login.microsoftonline.com/<tenant-id>/v2.0"),
        expected_tid=os.environ.get("SWARM_MCP_TID", "contoso-tid"),
        mcp_hostname=os.environ.get("SWARM_MCP_HOSTNAME", "mcp.contoso.example"),
        harness_app_ids=harness_app_ids,
        allowed_origins=allowed_origins,
        egress_mode="redacted",
        switch_position=raw_switch if not switch_unreadable else "halt-all",
        switch_unreadable=switch_unreadable,
        trust_easy_auth=trust_easy_auth,
    )
    state = HttpMcpState(core=core, config=cfg)
    httpd = ThreadingHTTPServer(("0.0.0.0", args.port), make_http_handler(state))
    print(f"avd-swarm-mcp (HTTP Mode B) listening on :{args.port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
