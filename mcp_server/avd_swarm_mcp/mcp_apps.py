# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Sandboxed `ui://` MCP Apps rendering and M365 Copilot widget-origin allowlist (docs/mcp-server-spec.md section 5)."""

from __future__ import annotations

import hashlib
import html
import re
import urllib.parse
from typing import Any

MCP_APP_CSP = (
    "default-src 'none'; connect-src 'none'; img-src 'none'; script-src 'self'; "
    "style-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; "
    "trusted-types default"
)

# Never combine allow-same-origin with allow-scripts inside MCP App iframes.
MCP_APP_SANDBOX = "allow-scripts"
PLAN_HASH_64_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_m365_widget_origin(mcp_hostname: str) -> str:
    """Compute the exact M365 Copilot widget renderer origin for a given MCP hostname."""
    host = (mcp_hostname or "").strip().lower().rstrip(".")
    if not host or "/" in host or ":" in host or " " in host:
        raise ValueError(f"Invalid MCP hostname for widget origin: {mcp_hostname!r}")
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]
    return f"https://{digest}.widget-renderer.usercontent.microsoft"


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
    """Build a sandboxed `ui://avd-workbench/<artifact>` MCP App descriptor with zero approve buttons."""
    kind = str(artifact_kind or "").strip().lower()
    if kind not in ("posture", "plan", "evidence", "deploy", "benchmark", "lineage"):
        raise ValueError(f"Unsupported MCP App artifact kind: {artifact_kind!r}")
    payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
    schema_ver = html.escape(str(envelope.get("schemaVersion") or f"{kind}/v1"))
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
        "mimeType": "text/html+mcp",
        "csp": MCP_APP_CSP,
        "sandbox": MCP_APP_SANDBOX,
        "text": body,
        "meta": {
            "untrusted": True,
            "hasApproveButton": False,
            "fullPlanHash64": safe_hash or None,
            "approvalRoute": safe_route,
        },
    }
