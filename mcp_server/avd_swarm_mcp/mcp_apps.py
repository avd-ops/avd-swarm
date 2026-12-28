# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Sandboxed `ui://` MCP Apps rendering and M365 Copilot widget-origin allowlist (docs/mcp-server-spec.md section 5)."""

from __future__ import annotations

import hashlib
import html
import re
import urllib.parse
from typing import Any

MCP_APP_CSP = (
    "default-src 'none'; style-src 'none'; script-src 'none'; img-src 'none'; "
    "font-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
MCP_APP_MIME_TYPE = "text/html;profile=mcp-app"
MCP_HOSTNAME_RE = re.compile(
    r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
PLAN_HASH_64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

SAMPLE_APP_SCHEMA_VERSIONS: dict[str, str] = {
    "posture": "estate-posture/v1",
    "plan": "plan-gate-inspector/v1",
    "evidence": "evidence-console/v1",
    "deploy": "deploy-blueprint/v1",
    "benchmark": "benchmark-optimize/v1",
    "lineage": "second-brain-lineage/v1",
}


def validate_mcp_hostname(mcp_hostname: str) -> str:
    """Validate an ASCII DNS hostname (`<= 253` chars, `[a-z0-9-]`, no trailing dot/CRLF/quote)."""
    host = (mcp_hostname or "").strip().lower()
    if not host or len(host) > 253 or not MCP_HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid MCP hostname: {mcp_hostname!r}")
    return host


def compute_m365_widget_origin(mcp_hostname: str) -> str:
    """Compute the exact M365 Copilot widget renderer origin for a given MCP hostname."""
    host = validate_mcp_hostname(mcp_hostname)
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]
    return f"https://{digest}.widget-renderer.usercontent.microsoft"


def build_sample_mcp_app_envelope(artifact_kind: str) -> dict[str, Any]:
    """Return a minimal read-only envelope with the real artifact schemaVersion for `ui://` rendering."""
    kind = str(artifact_kind or "").strip().lower()
    if kind not in SAMPLE_APP_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported MCP App artifact kind: {artifact_kind!r}")
    return {
        "schemaVersion": SAMPLE_APP_SCHEMA_VERSIONS[kind],
        "payload": {},
    }


def validate_approval_route(raw_url: str | None) -> str | None:
    """Validate server-templated GitHub approvalRoute (https, github.com/avd-ops/*, no userinfo/port/encoded slash)."""
    if not raw_url:
        return None
    val = str(raw_url).strip()
    parsed = urllib.parse.urlsplit(val)
    if parsed.scheme != "https":
        return None
    if parsed.hostname != "github.com":
        return None
    if parsed.username or parsed.password or parsed.port is not None:
        return None
    if "%2f" in parsed.path.lower():
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2 or parts[0] != "avd-ops":
        return None
    return val


def render_mcp_app_resource(artifact_kind: str, envelope: dict[str, Any]) -> dict[str, Any]:
    """Build an `ext-apps` 2026-01-26 `ui://avd-workbench/<artifact>` descriptor with zero JS or approve buttons."""
    kind = str(artifact_kind or "").strip().lower()
    if kind not in SAMPLE_APP_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported MCP App artifact kind: {artifact_kind!r}")
    payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
    default_schema = SAMPLE_APP_SCHEMA_VERSIONS[kind]
    schema_ver = html.escape(str(envelope.get("schemaVersion") or default_schema))
    full_hash = str(payload.get("fullPlanHash64") or "")
    safe_hash = full_hash if PLAN_HASH_64_RE.match(full_hash) else ""
    safe_route = validate_approval_route(payload.get("approvalRoute"))

    hash_block = (
        f'<p>Plan hash: <code>{html.escape(safe_hash)}</code></p>'
        if safe_hash
        else ""
    )
    route_block = (
        f'<p>Approval route (copyable, out-of-band): '
        f'<a href="{html.escape(safe_route, quote=True)}" rel="noopener noreferrer">{html.escape(safe_route)}</a></p>'
        if safe_route
        else ""
    )
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>AVD Workbench {html.escape(kind)}</title></head>"
        "<body><main>"
        f"<h1>{html.escape(kind.title())}</h1>"
        f"<p>Schema: <code>{schema_ver}</code> (read-only, zero approve buttons)</p>"
        f"{hash_block}{route_block}"
        "</main></body></html>"
    )
    return {
        "uri": f"ui://avd-workbench/{kind}",
        "mimeType": MCP_APP_MIME_TYPE,
        "text": body,
        "_meta": {
            "ui": {
                "csp": {
                    "connectDomains": [],
                    "resourceDomains": [],
                }
            },
            "io.avd-ops/readOnly": {
                "untrusted": True,
                "hasApproveButton": False,
                "fullPlanHash64": safe_hash or None,
                "approvalRoute": safe_route,
            },
        },
    }
