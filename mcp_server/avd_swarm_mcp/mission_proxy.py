# avd-swarm MCP server: Mode B internal mission proxy to agent_api. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Stdlib-only internal proxy allowing ca-avdswarm-mcp to read caller-scoped Mode B missions
from agent_api without any Storage RBAC, Key Vault, or Azure SDK dependencies.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

_GATEWAY_DIR = Path(__file__).resolve().parents[2] / "gateway"
if _GATEWAY_DIR.is_dir() and str(_GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(_GATEWAY_DIR))

from avd_gateway import operator_assertion

from .mission_overview import validate_mission_id


class MissionProxyError(Exception):
    """Structured error raised by MissionApiProxy with HTTP status and reason code."""

    def __init__(self, status_code: int, reason_code: str, detail: str = "") -> None:
        super().__init__(detail or reason_code)
        self.status_code = int(status_code)
        self.reason_code = reason_code
        self.detail = detail or reason_code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_if_none_match(raw_value: str) -> str:
    cleaned = (raw_value or "").strip()
    if not cleaned or len(cleaned) > 128 or "\r" in cleaned or "\n" in cleaned or "\x00" in cleaned:
        return ""
    return cleaned


def _validate_agent_api_url(base_url: str, *, avd_hosted: bool) -> str:
    cleaned = (base_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme == "https" and bool(parsed.hostname):
        return cleaned
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1") and not avd_hosted:
        return cleaned
    raise MissionProxyError(503, "mission_proxy_unconfigured", "AGENT_API_URL must use https:// in hosted mode.")


def fetch_uami_token(resource: str, client_id: str = "") -> str:
    """Fetches a Container Apps managed identity token via IDENTITY_ENDPOINT/IDENTITY_HEADER."""
    endpoint = os.environ.get("IDENTITY_ENDPOINT", "").strip()
    header = os.environ.get("IDENTITY_HEADER", "").strip()
    if not endpoint or not header or not resource:
        return ""
    params = {"resource": resource, "api-version": "2019-08-01"}
    if client_id:
        params["client_id"] = client_id
    url = f"{endpoint}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"X-IDENTITY-HEADER": header}, method="GET")
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(req, timeout=5.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return str(data.get("access_token") or "")


class MissionApiProxy:
    """Fetches redacted mission-overview/v1 envelopes from agent_api using v2 HMAC assertions."""

    def __init__(
        self,
        *,
        agent_api_url: str,
        signing_key: str,
        signing_kid: str = "mcp-k1",
        mcp_app_id: str = "",
        uami_client_id: str = "",
        avd_hosted: bool = False,
        token_provider: Callable[[], str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.agent_api_url = (agent_api_url or "").strip().rstrip("/")
        self.signing_key = signing_key or ""
        self.signing_kid = (signing_kid or "mcp-k1").strip() or "mcp-k1"
        self.mcp_app_id = (mcp_app_id or "").strip()
        self.uami_client_id = (uami_client_id or "").strip()
        self.avd_hosted = bool(avd_hosted)
        self.token_provider = token_provider
        self.timeout = float(timeout)

    def is_configured(self) -> bool:
        return bool(
            self.agent_api_url
            and self.signing_key
            and len(self.signing_key.encode("utf-8")) >= operator_assertion.MIN_KEY_BYTES
        )

    def _get_bearer(self) -> str:
        if self.token_provider is not None:
            return self.token_provider()
        if self.mcp_app_id:
            try:
                return fetch_uami_token(f"api://{self.mcp_app_id}", self.uami_client_id)
            except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
                return ""
        return ""

    def read_mission_resource(
        self,
        uri: str,
        *,
        tid: str,
        oid: str,
        is_harness: bool,
        if_none_match: str = "",
    ) -> tuple[int, dict[str, Any], str]:
        """Returns (status_code, payload_dict, etag) where status_code is 200 or 304.

        Raises MissionProxyError for misconfiguration, validation failure, 403/404/429/503,
        or upstream transport errors.
        """
        if not self.is_configured():
            raise MissionProxyError(
                503,
                "mission_proxy_unconfigured",
                "Mode B mission proxy requires AGENT_API_URL and a >=32-byte signing key.",
            )
        base_url = _validate_agent_api_url(self.agent_api_url, avd_hosted=self.avd_hosted)

        if uri in ("avd://missions/latest", "ui://avd-workbench/mission"):
            path = "/missions/latest"
        elif uri.startswith("avd://missions/"):
            raw_mid = uri[len("avd://missions/"):]
            decoded = urllib.parse.unquote(raw_mid)
            if urllib.parse.unquote(decoded) != decoded:
                raise MissionProxyError(400, "invalid-mission-id", "Double-encoded missionId rejected.")
            try:
                valid_mid = validate_mission_id(decoded)
            except ValueError as exc:
                raise MissionProxyError(400, "invalid-mission-id", str(exc)) from exc
            path = f"/missions/{valid_mid}"
        else:
            raise MissionProxyError(404, "unknown-mission-uri", f"Unsupported mission URI: {uri!r}")

        caller_class = "harness" if is_harness else "person"
        try:
            assertion = operator_assertion.sign_assertion(
                signing_key=self.signing_key,
                kid=self.signing_kid,
                tid=tid,
                oid=oid,
                method="GET",
                path=path,
                query="",
                idempotency_key="",
                body=b"",
                caller_class=caller_class,
            )
        except operator_assertion.OperatorAssertionError as exc:
            raise MissionProxyError(401, "invalid-operator-identity", str(exc)) from exc

        headers = {
            "Accept": "application/json",
            operator_assertion.ASSERTION_HEADER: assertion,
        }
        bearer = self._get_bearer()
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        safe_inm = _validate_if_none_match(if_none_match)
        if safe_inm:
            headers["If-None-Match"] = safe_inm

        url = f"{base_url}{path}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        else:
            opener = urllib.request.build_opener(_NoRedirect())

        try:
            with opener.open(req, timeout=self.timeout) as resp:
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                etag = resp_headers.get("etag", "")
                raw = resp.read().decode("utf-8")
                data = json.loads(raw) if raw else {}
                return int(resp.status), data if isinstance(data, dict) else {}, etag
        except urllib.error.HTTPError as err:
            resp_headers = {str(k).lower(): str(v) for k, v in (err.headers.items() if err.headers else [])}
            etag = resp_headers.get("etag", "")
            if err.code == 304:
                return 304, {"notModified": True, "etag": etag, "cacheScope": "private", "ttlMs": 0}, etag
            raw = err.read().decode("utf-8", errors="replace")
            try:
                err_data = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                err_data = {"error": raw}
            reason = str(err_data.get("error") or f"agent-api-http-{err.code}")
            raise MissionProxyError(err.code, reason, str(err_data.get("detail") or reason)) from err
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError) as exc:
            raise MissionProxyError(503, "mission_proxy_unreachable", type(exc).__name__) from exc
