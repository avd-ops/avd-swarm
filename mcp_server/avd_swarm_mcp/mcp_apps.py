# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Sandboxed `ui://` MCP Apps rendering and M365 Copilot widget-origin allowlist (docs/mcp-server-spec.md section 5)."""

from __future__ import annotations

import hashlib
import html
import re
import urllib.parse
from typing import Any

from .egress import normalize_untrusted_text
from .mission_overview import REF_ID_RE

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
_CTRL_STRIP_RE = re.compile(
    "["
    "\x00-\x1f"
    "\x7f-\x9f"
    "\u00ad"
    "\u034f"
    "\u061c"
    "\u180e"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)
_MISSION_CLAIM_BADGES: tuple[str, ...] = (
    "supported",
    "citation_verified",
    "unsupported",
    "unchecked",
)
_MISSION_THREAD_ORDER: tuple[str, ...] = ("blocked", "active", "verifying", "done")

SAMPLE_APP_SCHEMA_VERSIONS: dict[str, str] = {
    "posture": "estate-posture/v1",
    "plan": "plan-gate-inspector/v1",
    "evidence": "evidence-console/v1",
    "deploy": "deploy-blueprint/v1",
    "benchmark": "benchmark-optimize/v1",
    "lineage": "second-brain-lineage/v1",
    "mission": "mission-overview/v1",
}


def _sanitize_mcp_text(text: Any) -> str:
    """NFKC-normalize, strip C0/C1/bidi/zero-width/tag chars, and HTML-escape with quote=True."""
    cleaned = _CTRL_STRIP_RE.sub("", normalize_untrusted_text(str("" if text is None else text)))
    return html.escape(cleaned, quote=True)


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


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    return max(0, int(val))


def _format_usd(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return "n/a"
    if isinstance(val, (int, float)):
        return f"${float(val):.4f}"
    return _sanitize_mcp_text(val)


def _render_mission_html(schema_ver: str, payload: dict[str, Any]) -> str:
    """Render semantic zero-JS HTML for `ui://avd-workbench/mission` (no style/script/href-in-SVG/approve buttons)."""
    mission_id = _sanitize_mcp_text(payload.get("missionId") or "unknown")
    goal = payload.get("goal") if isinstance(payload.get("goal"), dict) else {}
    goal_title = _sanitize_mcp_text(goal.get("title") or "Mission Overview")
    goal_line = _sanitize_mcp_text(goal.get("line") or "Read-only mission snapshot.")

    attention_raw = payload.get("attention") if isinstance(payload.get("attention"), list) else []
    attention_items: list[str] = []
    for item in attention_raw:
        if not isinstance(item, dict):
            continue
        code = _sanitize_mcp_text(item.get("reasonCode") or "notice")
        surface = _sanitize_mcp_text(item.get("surface") or "mission")
        summary = _sanitize_mcp_text(item.get("summary") or "")
        attention_items.append(f"<li>[{surface}] <strong>{code}</strong>: {summary}</li>")
    attention_html = (
        "".join(attention_items)
        if attention_items
        else "<li>No active attention alerts.</li>"
    )

    threads_raw = payload.get("threads") if isinstance(payload.get("threads"), list) else []
    grouped: dict[str, list[str]] = {status: [] for status in _MISSION_THREAD_ORDER}
    for thr in threads_raw:
        if not isinstance(thr, dict):
            continue
        status = str(thr.get("status") or "active")
        if status not in grouped:
            status = "active"
        t_title = _sanitize_mcp_text(thr.get("title") or thr.get("id") or "thread")
        t_outcome = _sanitize_mcp_text(thr.get("outcome") or "")
        specs_raw = thr.get("specialists") if isinstance(thr.get("specialists"), list) else []
        specs_text = _sanitize_mcp_text(", ".join(str(s) for s in specs_raw) if specs_raw else "none")
        grouped[status].append(
            f"<li><strong>{t_title}</strong> ({_sanitize_mcp_text(status)}): "
            f"{t_outcome} — specialists: {specs_text}</li>"
        )
    thread_sections: list[str] = []
    for status in _MISSION_THREAD_ORDER:
        if grouped[status]:
            thread_sections.append(
                f"<h3>{_sanitize_mcp_text(status.title())}</h3><ul>{''.join(grouped[status])}</ul>"
            )
    threads_html = "".join(thread_sections) if thread_sections else "<p>No outcome threads recorded.</p>"

    specialists_raw = payload.get("specialists") if isinstance(payload.get("specialists"), list) else []
    trace_raw = payload.get("trace") if isinstance(payload.get("trace"), list) else []
    spec_count = _sanitize_mcp_text(str(len(specialists_raw)))
    trace_count = _sanitize_mcp_text(str(len(trace_raw)))
    thread_count = _sanitize_mcp_text(str(len(threads_raw)))

    svg_block = (
        '<svg role="img" viewBox="0 0 360 96" width="360" height="96" aria-label="Specialist flow">'
        "<title>Read-only specialist flow</title>"
        '<rect x="8" y="24" width="76" height="44" rx="4"></rect>'
        '<text x="46" y="43" text-anchor="middle">Coordinator</text>'
        '<text x="46" y="58" text-anchor="middle">Stage</text>'
        '<line x1="84" y1="46" x2="102" y2="46"></line>'
        '<rect x="102" y="24" width="78" height="44" rx="4"></rect>'
        '<text x="141" y="43" text-anchor="middle">Specialists</text>'
        f'<text x="141" y="58" text-anchor="middle">{spec_count}</text>'
        '<line x1="180" y1="46" x2="198" y2="46"></line>'
        '<rect x="198" y="24" width="76" height="44" rx="4"></rect>'
        '<text x="236" y="43" text-anchor="middle">Claim Check</text>'
        f'<text x="236" y="58" text-anchor="middle">{trace_count}</text>'
        '<line x1="274" y1="46" x2="292" y2="46"></line>'
        '<rect x="292" y="24" width="60" height="44" rx="4"></rect>'
        '<text x="322" y="43" text-anchor="middle">Closeout</text>'
        f'<text x="322" y="58" text-anchor="middle">{thread_count}</text>'
        "</svg>"
    )

    trace_rows: list[str] = []
    for ev in trace_raw:
        if not isinstance(ev, dict):
            continue
        seq = _sanitize_mcp_text(str(_safe_int(ev.get("seq"), 0)))
        actor = _sanitize_mcp_text(ev.get("actor") or "coordinator")
        ev_kind = _sanitize_mcp_text(ev.get("kind") or "tool_call")
        summary = _sanitize_mcp_text(ev.get("summary") or "")
        raw_ref = ev.get("refId")
        if isinstance(raw_ref, str) and REF_ID_RE.match(raw_ref):
            ref_html = f"<code>{_sanitize_mcp_text(raw_ref)}</code>"
        else:
            ref_html = "—"
        raw_claim = ev.get("claimStatus")
        claim_label = raw_claim if isinstance(raw_claim, str) and raw_claim in _MISSION_CLAIM_BADGES else "none"
        trace_rows.append(
            f"<tr><td>#{seq}</td><td>{actor}</td><td>{ev_kind}</td>"
            f"<td>{summary}</td><td>{ref_html}</td><td><span>{_sanitize_mcp_text(claim_label)}</span></td></tr>"
        )
    trace_tbody = (
        "".join(trace_rows)
        if trace_rows
        else '<tr><td colspan="6">No trace events recorded.</td></tr>'
    )
    badge_legend = " ".join(f"<span>[{_sanitize_mcp_text(b)}]</span>" for b in _MISSION_CLAIM_BADGES)

    closeout = payload.get("closeout") if isinstance(payload.get("closeout"), dict) else {}
    c_status = _sanitize_mcp_text(closeout.get("status") or "unknown")
    cost_status = _sanitize_mcp_text(closeout.get("costStatus") or "unknown")
    token_cost = _format_usd(closeout.get("tokenCostUsd"))
    remaining_usd = _format_usd(closeout.get("bindingRemainingUsd"))
    claim_counts = closeout.get("claimCounts") if isinstance(closeout.get("claimCounts"), dict) else {}
    cc_supported = _sanitize_mcp_text(str(_safe_int(claim_counts.get("supported"))))
    cc_verified = _sanitize_mcp_text(str(_safe_int(claim_counts.get("citationVerified"))))
    cc_unsupported = _sanitize_mcp_text(str(_safe_int(claim_counts.get("unsupported"))))
    cc_unchecked = _sanitize_mcp_text(str(_safe_int(claim_counts.get("unchecked"))))
    pending_plans = _sanitize_mcp_text(str(_safe_int(closeout.get("pendingPlansCount"))))
    dropped_count = _safe_int(payload.get("droppedCount"))
    dropped_html = (
        f'<dt>replay_truncated / droppedCount</dt><dd role="status">{_sanitize_mcp_text(str(dropped_count))} '
        "earlier trace event(s) evicted to keep envelope within 32 KB.</dd>"
        if dropped_count > 0
        else ""
    )
    dropped_banner = (
        f'<p role="status"><strong>replay_truncated:</strong> {_sanitize_mcp_text(str(dropped_count))} '
        "earlier trace event(s) were dropped.</p>"
        if dropped_count > 0
        else ""
    )

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>AVD Workbench mission</title></head>"
        "<body><main>"
        f"<h1>{goal_title}</h1>"
        f"<p>Schema: <code>{schema_ver}</code> (read-only, zero approve buttons)</p>"
        "<p><strong>Desktop retention notice:</strong> Desktop MCP hosts may persist tool and "
        "resource outputs locally on disk outside browser <code>no-store</code> controls.</p>"
        f'<section aria-label="Mission goal"><h2>Goal</h2><p>{goal_line}</p>'
        f"<p>Mission ID: <code>{mission_id}</code></p></section>"
        f'<section aria-label="Attention"><h2>Attention</h2><ul role="status">{attention_html}</ul></section>'
        f'<section aria-label="Outcome threads"><h2>Outcome Threads</h2>{threads_html}</section>'
        f'<section aria-label="Specialist flow"><h2>Specialist Flow</h2>{svg_block}</section>'
        f'<section aria-label="Trace"><h2>Trace</h2><p>Claim badges: {badge_legend}</p>'
        "<table><caption>Mission trace events</caption>"
        "<thead><tr><th>#seq</th><th>Actor</th><th>Kind</th><th>Summary</th><th>Ref</th><th>Claim</th></tr></thead>"
        f"<tbody>{trace_tbody}</tbody></table></section>"
        f'<section aria-label="Closeout"><h2>Closeout</h2>{dropped_banner}<dl>'
        f"<dt>status</dt><dd>{c_status}</dd>"
        f"<dt>costStatus</dt><dd>{cost_status}</dd>"
        f"<dt>tokenCostUsd</dt><dd>{token_cost}</dd>"
        f"<dt>bindingRemainingUsd</dt><dd>{remaining_usd}</dd>"
        f"<dt>claimCounts (supported)</dt><dd>{cc_supported}</dd>"
        f"<dt>claimCounts (citation_verified)</dt><dd>{cc_verified}</dd>"
        f"<dt>claimCounts (unsupported)</dt><dd>{cc_unsupported}</dd>"
        f"<dt>claimCounts (unchecked)</dt><dd>{cc_unchecked}</dd>"
        f"<dt>pendingPlansCount</dt><dd>{pending_plans}</dd>"
        f"{dropped_html}"
        "</dl></section>"
        "</main></body></html>"
    )


def render_mcp_app_resource(artifact_kind: str, envelope: dict[str, Any]) -> dict[str, Any]:
    """Build an `ext-apps` 2026-01-26 `ui://avd-workbench/<artifact>` descriptor with zero JS or approve buttons."""
    kind = str(artifact_kind or "").strip().lower()
    if kind not in SAMPLE_APP_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported MCP App artifact kind: {artifact_kind!r}")
    payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
    default_schema = SAMPLE_APP_SCHEMA_VERSIONS[kind]
    safe_kind = _sanitize_mcp_text(kind)
    schema_ver = _sanitize_mcp_text(envelope.get("schemaVersion") or default_schema)

    if kind == "mission":
        # approvalRoute is sourced ONLY from plan-gate-inspector/v1, never mission-overview/v1.
        safe_hash = ""
        safe_route = None
        body = _render_mission_html(schema_ver, payload)
    else:
        full_hash = str(payload.get("fullPlanHash64") or "")
        safe_hash = full_hash if PLAN_HASH_64_RE.match(full_hash) else ""
        safe_hash_html = _sanitize_mcp_text(safe_hash) if safe_hash else ""
        safe_route = validate_approval_route(payload.get("approvalRoute"))
        safe_route_html = _sanitize_mcp_text(safe_route) if safe_route else ""

        hash_block = (
            f"<p>Plan hash: <code>{safe_hash_html}</code></p>"
            if safe_hash_html
            else ""
        )
        route_block = (
            f"<p>Approval route (copyable, out-of-band): "
            f'<a href="{safe_route_html}" rel="noopener noreferrer nofollow">{safe_route_html}</a></p>'
            if safe_route_html
            else ""
        )
        body = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f"<title>AVD Workbench {safe_kind}</title></head>"
            "<body><main>"
            f"<h1>{_sanitize_mcp_text(kind.title())}</h1>"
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
