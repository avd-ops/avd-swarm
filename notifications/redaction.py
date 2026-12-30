# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Strict R17 redaction for external notification channels (docs/notifications.md section 4)."""

from __future__ import annotations

import functools
import sys
import urllib.parse
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _rel in ("mcp_server", "scripts"):
    _p = str(_REPO_ROOT / _rel)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from avd_swarm_mcp.egress import (
    EgressChokepoint,
    normalize_untrusted_text,
    scrub_telemetry_text,
)
from scan_issue_leaks import load_public_ids, scan_sink_text

from .models import NotificationEvent, RedactedNotification

FORBIDDEN_R17_KEYS = frozenset(
    {
        "targets",
        "target",
        "targetscope",
        "hostnames",
        "hostname",
        "resourceids",
        "resourceid",
        "hostpoolnames",
        "hostpoolname",
        "userupns",
        "userupn",
        "userprincipalname",
        "username",
        "userid",
        "userdisplayname",
        "sessionhost",
        "sessionhostname",
        "sessionhostresourceid",
        "computer",
        "clientsideipaddress",
        "clientip",
        "ipaddress",
        "calleripaddress",
        "correlationid",
        "requesterupn",
        "rendereddescription",
        "eventdata",
        "instancename",
        "objectkey",
        "uri",
        "storageaccountname",
        "accountname",
        "subscriptionid",
        "resourcegroup",
        "tenantid",
        "objectid",
        "parameters",
        "why",
        "conversationhistory",
        "evidence",
        "transcript",
    }
)


@functools.lru_cache(maxsize=1)
def _allowed_public_guids() -> set[str]:
    return load_public_ids(_REPO_ROOT)


def sanitize_notification_text(value: str, *, chokepoint: EgressChokepoint | None = None) -> str:
    """Apply `egress.py` NFKC/control/secret/PII scrubbing to external notification text."""
    eg = chokepoint or EgressChokepoint(egress_mode="redacted", repo_root=_REPO_ROOT)
    scrubbed = eg.scrub_string(normalize_untrusted_text(value))
    return scrub_telemetry_text(scrubbed).strip()


def _clean_plan_id(plan_id: str) -> str:
    scrubbed = sanitize_notification_text(plan_id)
    cleaned = urllib.parse.quote(scrubbed or "unknown", safe="-_.")
    return cleaned


def _clean_buddy_host(raw_host: str) -> str:
    candidate = normalize_untrusted_text(raw_host).strip().rstrip("/")
    if not candidate:
        return "avd-buddy.example.invalid"
    parsed = urllib.parse.urlsplit(candidate if "://" in candidate else f"https://{candidate}")
    if parsed.scheme not in ("https", "http") or not parsed.netloc or parsed.path not in ("", "/") or parsed.query:
        return "avd-buddy.example.invalid"
    host_only = parsed.netloc
    if scan_sink_text(host_only, allowed_guids=_allowed_public_guids(), enforce_no_crlf=True):
        return "avd-buddy.example.invalid"
    return f"{parsed.scheme}://{host_only}"


def _clean_github_run_url(raw_url: str) -> str:
    cleaned_raw = normalize_untrusted_text(raw_url).strip()
    if not cleaned_raw:
        return ""
    parsed = urllib.parse.urlsplit(cleaned_raw)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        return ""
    # Strip query string and fragment to prevent parameter leakage
    candidate = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    if scan_sink_text(candidate, allowed_guids=_allowed_public_guids(), enforce_no_crlf=True):
        return ""
    return candidate


def build_redacted_notification(
    event: NotificationEvent,
    *,
    urgency: str,
    prefix_length: int = 8,
) -> RedactedNotification:
    """Builds an R17-compliant notification payload carrying only allowed metadata."""
    eg = EgressChokepoint(egress_mode="redacted", repo_root=_REPO_ROOT)
    safe_plan_display = sanitize_notification_text(event.plan_id, chokepoint=eg) or "unknown"
    safe_plan_id = _clean_plan_id(safe_plan_display)
    plan_hash_prefix = normalize_untrusted_text(event.plan_hash or "").strip()[:prefix_length]
    base_url = _clean_buddy_host(event.buddy_host or "avd-buddy.example.invalid")
    safe_action = sanitize_notification_text(event.action or event.event_type, chokepoint=eg) or "notification"
    safe_urgency = sanitize_notification_text(urgency, chokepoint=eg) or "info"
    safe_expires = sanitize_notification_text(event.expires_at, chokepoint=eg)

    buddy_deep_link = f"{base_url}/plans/{safe_plan_id}"
    trip_url = f"{base_url}/plans/{safe_plan_id}#trip"
    github_url = _clean_github_run_url(event.github_run_url)

    notif = RedactedNotification(
        plan_id=safe_plan_display,
        plan_hash_prefix=plan_hash_prefix,
        action=safe_action,
        urgency=safe_urgency,
        expires_at=safe_expires,
        buddy_deep_link=buddy_deep_link,
        github_run_url=github_url,
        trip_url=trip_url,
    )
    assert_r17_compliant(notif.to_dict())
    return notif


def assert_r17_compliant(payload: Any) -> None:
    """Recursively verifies R17 key/URL compliance and `scan_issue_leaks` sink safety."""
    if isinstance(payload, dict):
        for k, v in payload.items():
            if str(k).strip().lower() in FORBIDDEN_R17_KEYS:
                raise ValueError(f"R17 violation: forbidden key {k!r} in external notification payload")
            assert_r17_compliant(v)
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            assert_r17_compliant(item)
    elif isinstance(payload, str):
        if "/plans/" in payload and "?" in payload:
            raise ValueError("R17 violation: /plans/<planId> deep link must not contain query parameters")
        leaks = scan_sink_text(payload, allowed_guids=_allowed_public_guids(), enforce_no_crlf=False)
        if leaks:
            cats = ", ".join(f"{item['id']}:{item['count']}" for item in leaks)
            raise ValueError(f"R17 leak-scan violation in external notification payload ({cats})")
