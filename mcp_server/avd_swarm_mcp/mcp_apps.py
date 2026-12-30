# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Sandboxed `ui://` MCP Apps rendering and M365 Copilot widget-origin allowlist (docs/mcp-server-spec.md section 5)."""

from __future__ import annotations

import hashlib
import html
import math
import re
import urllib.parse
from collections.abc import Mapping
from typing import Any

from .egress import TYPED_HANDLE_RE, normalize_untrusted_text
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

MAX_CARD_METRIC_MS = 86_400_000.0
_FORBIDDEN_FRAGMENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*(?:script|foreignobject|iframe|object|embed|style|link|meta|base|a)\b", re.IGNORECASE),
    re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE),
    re.compile(r"\b(?:xlink:)?href\s*=", re.IGNORECASE),
    re.compile(r"\b(?:src|formaction|action|style)\s*=", re.IGNORECASE),
    re.compile(r"(?:javascript|vbscript|data)\s*:", re.IGNORECASE),
    re.compile(r"\b(?:d|viewbox|fill|stroke|transform)\s*=", re.IGNORECASE),
)

SAMPLE_APP_SCHEMA_VERSIONS: dict[str, str] = {
    "posture": "estate-posture/v1",
    "plan": "plan-gate-inspector/v1",
    "evidence": "evidence-console/v1",
    "deploy": "deploy-blueprint/v1",
    "benchmark": "benchmark-optimize/v1",
    "lineage": "second-brain-lineage/v1",
    "mission": "mission-overview/v1",
    "placement": "workload-placement/v1",
}


def _sanitize_mcp_text(text: Any) -> str:
    """NFKC-normalize, strip C0/C1/bidi/zero-width/tag chars, and HTML-escape with quote=True."""
    cleaned = _CTRL_STRIP_RE.sub("", normalize_untrusted_text(str("" if text is None else text)))
    return html.escape(cleaned, quote=True)


def sanitize_svg_or_html_fragment(fragment: Any) -> str:
    """Strictly sanitize text/fragment for SVG/HTML cards (ADR 0082 R5).

    Strips C0/C1/bidi/zero-width/Tag characters after NFKC normalization, refuses forbidden tags/attributes
    (`<foreignObject>`, SVG `<a>`, `href`/`xlink:href`, `on*`, `javascript:`/`data:`, untrusted
    `d`/`viewBox`/`fill`/`stroke`/`transform`/`style`), and escapes with `html.escape(..., quote=True)`.
    """
    raw = _CTRL_STRIP_RE.sub("", normalize_untrusted_text(str("" if fragment is None else fragment)))
    unescaped = html.unescape(raw)
    for check_str in (raw, unescaped):
        for pat in _FORBIDDEN_FRAGMENT_PATTERNS:
            if pat.search(check_str):
                raise ValueError("Forbidden SVG/HTML vector detected in visual card fragment")
    return html.escape(raw, quote=True)


def clamp_finite_number(
    value: Any,
    *,
    minimum: float = 0.0,
    maximum: float = MAX_CARD_METRIC_MS,
) -> float:
    """Require finite numeric value (rejecting bool, NaN, Inf) and clamp to [minimum, maximum]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ValueError(f"Non-finite or non-numeric card metric value: {value!r}")
    num = float(value)
    return max(float(minimum), min(float(maximum), num))


def validate_visual_card_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and sanitize an `avd-session-timeline-card/v1` payload for zero-XSS/CSP-safe rendering."""
    if not isinstance(payload, Mapping):
        raise TypeError("Visual card payload must be a mapping")
    if payload.get("schema") != "avd-session-timeline-card/v1":
        raise ValueError(f"Unsupported visual card schema: {payload.get('schema')!r}")

    provenance = payload.get("provenance")
    if not isinstance(provenance, Mapping) or provenance.get("runMode") != "read-only":
        raise ValueError("Visual card provenance.runMode must be 'read-only'")

    subject = payload.get("subject")
    if not isinstance(subject, Mapping) or not TYPED_HANDLE_RE.fullmatch(str(subject.get("handle") or "")):
        raise ValueError("Visual card subject.handle must be an opaque pseudonymized handle")

    def _clean_text(val: Any) -> str:
        return sanitize_svg_or_html_fragment(val)

    provenance_out = {
        **provenance,
        "source": _clean_text(provenance.get("source")),
        "threadStartedBy": _clean_text(provenance.get("threadStartedBy")),
        "runMode": _clean_text(provenance.get("runMode")),
    }
    subject_out = {
        **subject,
        "kind": _clean_text(subject.get("kind")),
        "handle": _clean_text(subject.get("handle")),
    }
    for opt_handle in ("poolHandle", "hostHandle", "correlationHandle"):
        if subject.get(opt_handle) is not None:
            subject_out[opt_handle] = _clean_text(subject.get(opt_handle))

    sparklines_out: list[dict[str, Any]] = []
    for sp in payload.get("sparklines") or []:
        if not isinstance(sp, Mapping):
            raise TypeError("Sparkline entry must be a mapping")
        pts = [clamp_finite_number(x) for x in (sp.get("points") or [])]
        if not pts:
            raise ValueError("Sparkline points must not be empty")
        sparklines_out.append({
            **sp,
            "id": _clean_text(sp.get("id")),
            "label": _clean_text(sp.get("label")),
            "unit": _clean_text(sp.get("unit")),
            "points": pts,
        })

    c25_out: list[dict[str, Any]] = []
    for row in payload.get("c25Comparison") or []:
        if not isinstance(row, Mapping):
            raise TypeError("C25 comparison row must be a mapping")
        cleaned_row = dict(row)
        cleaned_row["metric"] = _clean_text(row.get("metric"))
        if row.get("label") is not None:
            cleaned_row["label"] = _clean_text(row.get("label"))
        cleaned_row["unit"] = _clean_text(row.get("unit"))
        cleaned_row["status"] = _clean_text(row.get("status"))
        if row.get("maturity") is not None:
            cleaned_row["maturity"] = _clean_text(row.get("maturity"))
        cleaned_row["observedP50"] = clamp_finite_number(row.get("observedP50"))
        cleaned_row["observedP95"] = clamp_finite_number(row.get("observedP95"))
        if row.get("c25P50") is not None:
            cleaned_row["c25P50"] = clamp_finite_number(row.get("c25P50"))
        if row.get("c25P95") is not None:
            cleaned_row["c25P95"] = clamp_finite_number(row.get("c25P95"))
        c25_out.append(cleaned_row)

    waterfall_out: list[dict[str, Any]] = []
    for phase in payload.get("waterfall") or []:
        if not isinstance(phase, Mapping):
            raise TypeError("Waterfall phase must be a mapping")
        cleaned_phase = dict(phase)
        cleaned_phase["phase"] = _clean_text(phase.get("phase"))
        if phase.get("checkpointName") is not None:
            cleaned_phase["checkpointName"] = _clean_text(phase.get("checkpointName"))
        cleaned_phase["status"] = _clean_text(phase.get("status"))
        cleaned_phase["startMs"] = clamp_finite_number(phase.get("startMs"))
        cleaned_phase["durationMs"] = clamp_finite_number(phase.get("durationMs"))
        waterfall_out.append(cleaned_phase)

    warnings_out = [_clean_text(w) for w in (payload.get("warnings") or [])]

    out = dict(payload)
    out["schema"] = _clean_text(payload.get("schema"))
    out["cardId"] = _clean_text(payload.get("cardId"))
    if payload.get("generatedAtUtc") is not None:
        out["generatedAtUtc"] = _clean_text(payload.get("generatedAtUtc"))
    out["provenance"] = provenance_out
    out["subject"] = subject_out
    for status_key in ("readinessTier", "triageOutcome", "baselineStatus", "c25Status"):
        if payload.get(status_key) is not None:
            out[status_key] = _clean_text(payload.get(status_key))
    out["sparklines"] = sparklines_out
    out["c25Comparison"] = c25_out
    out["waterfall"] = waterfall_out
    if "warnings" in payload:
        out["warnings"] = warnings_out
    return out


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
    if kind == "placement":
        return {
            "schemaVersion": SAMPLE_APP_SCHEMA_VERSIONS[kind],
            "payload": {
                "mode": "demo",
                "sourceStatus": "ok",
                "sourceWarnings": [],
                "targetFocus": "all",
                "plan": {
                    "schema": "avd-workload-plan/v1",
                    "exportMode": "public-redacted",
                    "exportable": True,
                    "customOverridesApplied": False,
                    "hasSuppressedSmallCohorts": False,
                    "pricingCatalogSha256": "sha256:" + "0" * 64,
                    "pricedAtUtc": "2026-12-28T00:00:00Z",
                    "stalePriceSnapshot": False,
                    "pricingBasis": "retail-list",
                    "cloudEnvironment": "commercial",
                    "region": "centralus",
                    "inputConfidence": "prior",
                    "tcoDisclosure": {
                        "includedForPreset": "ent_std_q4_e5",
                        "includedLicensingLayer": False,
                        "includedDualRunLayer": False,
                        "includedPhysicalPcBaseline": False,
                        "excludedMeters": [],
                        "unknownMeters": [],
                        "ceilingGateSeparate": True,
                        "survivingCohortsOnly": True,
                        "forStandingScope": "landing-zone-estate",
                    },
                    "cohorts": [],
                    "estateSummary": {
                        "pricedCompleteTotalUsd": None,
                        "partialSubtotalUsd": 0.0,
                        "unpricedCohortCount": 0,
                        "forStandingLandingZoneMonthlyUsd": 0.0,
                        "hasQuoteRequiredTargets": False,
                        "hasUnknownMeters": False,
                    },
                },
                "uxGateSummary": {"blockedCohortCount": 0, "reasons": []},
                "riTrapCohorts": [],
                "aiBudgetNote": None,
            },
        }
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


def _format_money(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return "n/a"
    if isinstance(val, (int, float)):
        return f"${float(val):,.2f}"
    return _sanitize_mcp_text(val)


def _render_placement_html(schema_ver: str, payload: dict[str, Any]) -> str:
    """Render semantic zero-JS HTML for `ui://avd-workbench/placement` (zero approve buttons/inline JS/CSS)."""
    mode = _sanitize_mcp_text(payload.get("mode") or "demo")
    target_focus = _sanitize_mcp_text(payload.get("targetFocus") or "all")
    source_status = _sanitize_mcp_text(payload.get("sourceStatus") or "ok")
    warnings_raw = payload.get("sourceWarnings") if isinstance(payload.get("sourceWarnings"), list) else []
    warnings_text = _sanitize_mcp_text(", ".join(str(w) for w in warnings_raw) if warnings_raw else "none")

    plan = payload.get("plan") if isinstance(payload.get("plan"), dict) else {}
    cloud_env = _sanitize_mcp_text(plan.get("cloudEnvironment") or "commercial")
    region = _sanitize_mcp_text(plan.get("region") or "centralus")
    pricing_basis = _sanitize_mcp_text(plan.get("pricingBasis") or "retail-list")
    priced_at = _sanitize_mcp_text(plan.get("pricedAtUtc") or "unknown")
    catalog_sha = _sanitize_mcp_text(plan.get("pricingCatalogSha256") or "unknown")
    stale_snap = bool(plan.get("stalePriceSnapshot", False))
    suppressed_small = bool(plan.get("hasSuppressedSmallCohorts", False))
    sovereign_notice = plan.get("sovereignNotice")

    freshness_banner = ""
    if stale_snap or str(payload.get("sourceStatus") or "") != "ok":
        freshness_banner = (
            f'<p role="status"><strong>Catalog / Telemetry Notice:</strong> '
            f"status=<code>{source_status}</code>, warnings={warnings_text}, "
            f"stalePriceSnapshot=<code>{_sanitize_mcp_text(str(stale_snap).lower())}</code>.</p>"
        )
    suppressed_note = (
        '<p role="status">Small cohorts (&lt; 10 users) or complementary cells were suppressed for k-anonymity.</p>'
        if suppressed_small
        else ""
    )
    sovereign_note = (
        f'<p role="note"><strong>Sovereign notice:</strong> {_sanitize_mcp_text(sovereign_notice)}</p>'
        if sovereign_notice
        else ""
    )

    summary = plan.get("estateSummary") if isinstance(plan.get("estateSummary"), dict) else {}
    disclosure = plan.get("tcoDisclosure") if isinstance(plan.get("tcoDisclosure"), dict) else {}
    for_preset = _sanitize_mcp_text(disclosure.get("includedForPreset") or "none")
    for_scope = _sanitize_mcp_text(disclosure.get("forStandingScope") or "landing-zone-estate")
    for_monthly = _format_money(summary.get("forStandingLandingZoneMonthlyUsd"))
    priced_total = _format_money(summary.get("pricedCompleteTotalUsd"))
    partial_total = _format_money(summary.get("partialSubtotalUsd"))
    unpriced_cnt = _sanitize_mcp_text(str(_safe_int(summary.get("unpricedCohortCount"), 0)))

    ux_summary = payload.get("uxGateSummary") if isinstance(payload.get("uxGateSummary"), dict) else {}
    ux_blocked_count = _sanitize_mcp_text(str(_safe_int(ux_summary.get("blockedCohortCount"), 0)))
    ux_reasons_raw = ux_summary.get("reasons") if isinstance(ux_summary.get("reasons"), list) else []
    ux_reasons_html = (
        "".join(f"<li>{_sanitize_mcp_text(r)}</li>" for r in ux_reasons_raw)
        if ux_reasons_raw
        else "<li>No cohorts blocked by UX safety gate.</li>"
    )

    ri_traps_raw = payload.get("riTrapCohorts") if isinstance(payload.get("riTrapCohorts"), list) else []
    if ri_traps_raw:
        ri_items = "".join(
            f"<li>Cohort <code>{_sanitize_mcp_text(t.get('cohortId'))}</code> / "
            f"<code>{_sanitize_mcp_text(t.get('candidateId'))}</code>: "
            f"duty cycle {_sanitize_mcp_text(t.get('autoscaleDutyCyclePct'))}% &lt; "
            f"break-even {_sanitize_mcp_text(t.get('breakEvenUtilizationPct'))}%</li>"
            for t in ri_traps_raw
            if isinstance(t, dict)
        )
        ri_banner_html = (
            '<p role="status"><strong>RI-trap warning:</strong> Autoscale duty cycle is below '
            f"reservation break-even utilization for {len(ri_traps_raw)} candidate(s).</p>"
            f"<ul>{ri_items}</ul>"
        )
    else:
        ri_banner_html = "<p>No reservation utilization traps detected.</p>"

    cohorts_raw = plan.get("cohorts") if isinstance(plan.get("cohorts"), list) else []
    brownfield_rows: list[str] = []
    pareto_rows: list[str] = []
    whynot_rows: list[str] = []

    for idx, cohort in enumerate(cohorts_raw):
        if not isinstance(cohort, dict):
            continue
        cid = _sanitize_mcp_text(cohort.get("cohortId") or f"cohort-{idx}")
        persona = _sanitize_mcp_text(cohort.get("personaId") or "unknown")
        cap_status = _sanitize_mcp_text(cohort.get("regionalCapacityStatus") or "unknown")

        cvr = cohort.get("currentVsRightsized")
        if isinstance(cvr, dict):
            brownfield_rows.append(
                f"<tr><td><code>{cid}</code></td>"
                f"<td>{_sanitize_mcp_text(cvr.get('currentTarget'))} / {_sanitize_mcp_text(cvr.get('currentVmSku') or 'n/a')} "
                f"({_sanitize_mcp_text(cvr.get('currentHostCount') if cvr.get('currentHostCount') is not None else 'n/a')} hosts)</td>"
                f"<td>{_sanitize_mcp_text(cvr.get('rightsizedTarget'))} / {_sanitize_mcp_text(cvr.get('rightsizedVmSku') or 'n/a')} "
                f"({_sanitize_mcp_text(cvr.get('rightsizedHostCount') if cvr.get('rightsizedHostCount') is not None else 'n/a')} hosts)</td>"
                f"<td>{_sanitize_mcp_text(cvr.get('downsizeStatus') or ('deferred-pending-ux-fix' if cvr.get('uxGateBlocked') else 'allowed'))}</td></tr>"
            )

        rec = cohort.get("recommendation") if isinstance(cohort.get("recommendation"), dict) else {}
        primary_id = rec.get("primaryCandidateId")
        cands = cohort.get("candidates") if isinstance(cohort.get("candidates"), list) else []
        for cand in cands:
            if not isinstance(cand, dict):
                continue
            cand_id = cand.get("candidateId")
            is_pareto = bool(cand.get("isParetoOptimal", False))
            if not is_pareto and cand_id != primary_id:
                continue
            sz = cand.get("sizing") if isinstance(cand.get("sizing"), dict) else {}
            sku = _sanitize_mcp_text(sz.get("sku") or "n/a")
            hosts = sz.get("hosts")
            hosts_txt = _sanitize_mcp_text(str(hosts)) if hosts is not None else "n/a"
            tco_txt = _format_money(cand.get("recurringMonthlyTco"))
            u_hr = cand.get("costPerGoodUserHour")
            if u_hr is None:
                u_hr = cand.get("costPerModeledUserHour")
            u_hr_txt = _format_usd(u_hr)
            pareto_rows.append(
                f"<tr><td><code>{cid}</code></td><td>{persona}</td>"
                f"<td><code>{_sanitize_mcp_text(cand_id)}</code>{' (Primary)' if cand_id == primary_id else ''}</td>"
                f"<td>{sku}</td><td>{hosts_txt}</td>"
                f"<td>{_sanitize_mcp_text(cand.get('opsOverheadTier'))}</td>"
                f"<td>{_sanitize_mcp_text(cand.get('status'))}</td>"
                f"<td>{tco_txt}</td><td>{u_hr_txt}</td><td>{cap_status}</td></tr>"
            )

        elims = cohort.get("eliminatedTargets") if isinstance(cohort.get("eliminatedTargets"), list) else []
        for el in elims:
            if not isinstance(el, dict):
                continue
            whynot_rows.append(
                f"<tr><td><code>{cid}</code></td>"
                f"<td><code>{_sanitize_mcp_text(el.get('target'))}</code></td>"
                f"<td>{_sanitize_mcp_text(el.get('stage'))}</td>"
                f"<td><code>{_sanitize_mcp_text(el.get('ruleId'))}</code></td>"
                f"<td><code>{_sanitize_mcp_text(el.get('citationId'))}</code></td>"
                f"<td>{_sanitize_mcp_text(el.get('reason'))}</td></tr>"
            )

    brownfield_html = (
        "<table><caption>Brownfield current vs rightsized deltas</caption>"
        "<thead><tr><th>Cohort</th><th>Current</th><th>Rightsized</th><th>Downsize Status</th></tr></thead>"
        f"<tbody>{''.join(brownfield_rows)}</tbody></table>"
        if brownfield_rows
        else "<p>No brownfield pool deltas supplied.</p>"
    )
    pareto_tbody = (
        "".join(pareto_rows)
        if pareto_rows
        else '<tr><td colspan="10">No Pareto-optimal candidates modeled.</td></tr>'
    )
    whynot_tbody = (
        "".join(whynot_rows)
        if whynot_rows
        else '<tr><td colspan="6">No eliminated targets recorded.</td></tr>'
    )

    ai_budget_note = payload.get("aiBudgetNote")
    ai_note_html = (
        f'<section aria-label="AI budget pointer"><p role="note"><strong>AI budget note:</strong> '
        f"{_sanitize_mcp_text(ai_budget_note)}</p></section>"
        if isinstance(ai_budget_note, str) and ai_budget_note.strip()
        else ""
    )

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>AVD Workbench placement</title></head>"
        "<body><main>"
        "<h1>AVD Workload Placement</h1>"
        f"<p>Schema: <code>{schema_ver}</code> (read-only, zero approve buttons)</p>"
        "<p><strong>Desktop retention notice:</strong> Desktop MCP hosts may persist tool and "
        "resource outputs locally on disk outside browser <code>no-store</code> controls.</p>"
        f"{freshness_banner}{suppressed_note}{sovereign_note}"
        '<section aria-label="Summary"><h2>Summary</h2><dl>'
        f"<dt>Mode</dt><dd>{mode}</dd>"
        f"<dt>Focus</dt><dd>{target_focus}</dd>"
        f"<dt>Cloud / Region</dt><dd>{cloud_env} / {region}</dd>"
        f"<dt>Source Status</dt><dd>{source_status}</dd>"
        f"<dt>Pricing Basis</dt><dd>{pricing_basis}</dd>"
        f"<dt>Catalog Priced At</dt><dd>{priced_at}</dd>"
        f"<dt>Catalog SHA-256</dt><dd><code>{catalog_sha}</code></dd>"
        f"<dt>Priced Complete Total (Monthly)</dt><dd>{priced_total}</dd>"
        f"<dt>Partial Subtotal (Monthly)</dt><dd>{partial_total}</dd>"
        f"<dt>Unpriced Cohorts</dt><dd>{unpriced_cnt}</dd>"
        "</dl></section>"
        '<section aria-label="Landing-zone standing infrastructure (Layer C FOR)">'
        "<h2>Landing-Zone Standing Infrastructure (Layer C FOR — Isolated)</h2>"
        "<p>Layer C Fixed/Operational Recurring (FOR) standing costs are tracked strictly at "
        "landing-zone estate scope and excluded from per-pool primary Pareto sorting.</p><dl>"
        f"<dt>FOR Preset</dt><dd><code>{for_preset}</code></dd>"
        f"<dt>FOR Scope</dt><dd><code>{for_scope}</code></dd>"
        f"<dt>Standing Monthly USD</dt><dd>{for_monthly}</dd>"
        "</dl></section>"
        '<section aria-label="UX safety gate and brownfield deltas">'
        "<h2>UX Safety Gate &amp; Brownfield Deltas</h2>"
        f"<p>Blocked cohorts: <strong>{ux_blocked_count}</strong></p>"
        f"<ul>{ux_reasons_html}</ul>{brownfield_html}</section>"
        '<section aria-label="Reservation utilization warnings">'
        f"<h2>Reservation Utilization Warnings</h2>{ri_banner_html}</section>"
        '<section aria-label="Pareto target comparison">'
        "<h2>Pareto Target Comparison (Excludes Layer C FOR)</h2>"
        "<table><caption>Pareto-optimal and primary placement candidates</caption>"
        "<thead><tr><th>Cohort</th><th>Persona</th><th>Candidate</th><th>SKU</th>"
        "<th>Hosts</th><th>Ops Tier</th><th>Status</th><th>Monthly TCO</th>"
        "<th>Unit-Hour</th><th>Capacity</th></tr></thead>"
        f"<tbody>{pareto_tbody}</tbody></table></section>"
        '<section aria-label="Why Not eliminated targets">'
        "<h2>Why Not — Eliminated Targets</h2>"
        "<table><caption>Stage 1 and Stage 2 eliminated targets</caption>"
        "<thead><tr><th>Cohort</th><th>Target</th><th>Stage</th><th>Rule ID</th>"
        "<th>Citation ID</th><th>Reason</th></tr></thead>"
        f"<tbody>{whynot_tbody}</tbody></table></section>"
        f"{ai_note_html}"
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
    elif kind == "placement":
        safe_hash = ""
        safe_route = None
        body = _render_placement_html(schema_ver, payload)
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
