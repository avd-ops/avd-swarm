# avd-swarm Foundry session reaper: out-of-process wall-clock enforcement (FR3, FR15).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Out-of-process Microsoft Foundry hosted-agent session reaper (spec section 3.6, FR3, FR15).

A background routine run keeps a hosted-agent session alive past `idle_timeout_seconds: 120`, and stopping
a session leaves billing/container state behind differently from deleting it. This module enforces the
5-minute (300s) hard wall-clock ceiling outside the agent process by deleting (never stopping) expired
sessions, failing closed on missing or unparseable timestamps, and deleting all active sessions when
called during a `halt-agents` or `halt-all` kill-switch trip.

Stdlib only; never logs or returns prompts, conversation text, or Azure resource IDs (R17).
"""

from __future__ import annotations

import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable

MAX_WALL_CLOCK_SECONDS = 300
SESSION_TERMINATION_ACTION = "delete"
FOUNDRY_DATA_API_VERSION = "2025-05-15-preview"
FOUNDRY_TOKEN_RESOURCE = "https://ai.azure.com"
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses HTTP redirects on bearer-authenticated requests so tokens never leak across hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({msg})", headers, fp)


def _validate_https_endpoint(endpoint: str) -> str:
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("FOUNDRY_PROJECT_ENDPOINT must be a non-empty https:// URL")
    cleaned = endpoint.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("FOUNDRY_PROJECT_ENDPOINT must be an https:// URL")
    return cleaned


def _validate_segment(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or value in {".", ".."}
        or ".." in value
        or not _SAFE_SEGMENT_RE.fullmatch(value)
    ):
        raise ValueError(f"invalid {field}")
    return value


_ARM_AUDIENCES = {
    "management.azure.com": "https://management.azure.com",
    "management.usgovcloudapi.net": "https://management.usgovcloudapi.net",
}


def _token_audience_for(endpoint: str) -> str:
    host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
    return _ARM_AUDIENCES.get(host, FOUNDRY_TOKEN_RESOURCE)


def _default_send(method: str, url: str, headers: dict[str, str], timeout: int = 30) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("Bearer token requests must use https://")
    request = urllib.request.Request(url, method=method, headers=headers)
    if getattr(urllib.request.urlopen, "__module__", "") == "urllib.request":
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=timeout) as response:
            return response.read()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _parse_iso_utc(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _session_age_seconds(session: dict[str, Any], now_utc: datetime) -> float | None:
    """Returns age in seconds, or None when timestamp/age is missing or unparseable (fail-closed)."""
    if "ageSeconds" in session and session["ageSeconds"] is not None:
        age = session["ageSeconds"]
        if isinstance(age, bool) or not isinstance(age, (int, float)) or not math.isfinite(age) or age < 0:
            return None
        return float(age)
    created = _parse_iso_utc(session.get("createdAt"))
    if created is None:
        return None
    return (now_utc - created).total_seconds()


def reap_sessions(
    sessions: list[dict[str, Any]],
    *,
    delete_session: Callable[[str, str], None],
    now_utc: datetime | None = None,
    max_age_seconds: int = MAX_WALL_CLOCK_SECONDS,
    force_delete_all: bool = False,
) -> dict[str, Any]:
    """Deletes hosted-agent sessions exceeding wall-clock ceiling, unparseable timestamps, or on switch trip.

    Never issues a stop action (FR15) and never permits `max_age_seconds > 300` (FR3).
    """
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or not (0 < max_age_seconds <= MAX_WALL_CLOCK_SECONDS):
        raise ValueError(f"max_age_seconds must be an integer in 1..{MAX_WALL_CLOCK_SECONDS}")
    if not isinstance(sessions, list):
        raise ValueError("sessions must be a list")

    ref_now = now_utc or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    else:
        ref_now = ref_now.astimezone(timezone.utc)

    checked_count = len(sessions)
    reaped_count = 0
    skipped_count = 0
    errors: list[str] = []

    for entry in sessions:
        if not isinstance(entry, dict):
            errors.append("invalid session entry (TypeError)")
            continue
        raw_agent = entry.get("agentName")
        raw_session = entry.get("sessionId")
        if not isinstance(raw_agent, str) or not raw_agent.strip() or not isinstance(raw_session, str) or not raw_session.strip():
            errors.append("session entry missing agentName or sessionId")
            continue

        age = _session_age_seconds(entry, ref_now)
        should_reap = force_delete_all or age is None or age > max_age_seconds
        if not should_reap:
            skipped_count += 1
            continue

        try:
            delete_session(raw_agent.strip(), raw_session.strip())
            reaped_count += 1
        except Exception as exc:
            errors.append(f"delete_session failed ({type(exc).__name__})")

    return {
        "checkedCount": checked_count,
        "reapedCount": reaped_count,
        "skippedCount": skipped_count,
        "action": SESSION_TERMINATION_ACTION,
        "errors": errors,
        "event": "foundry.session.reaped" if reaped_count > 0 else None,
    }


def list_sessions_dataplane(
    endpoint: str,
    *,
    token: Callable[[str], str] | None = None,
    send: Callable[[str, str, dict[str, str]], bytes] = _default_send,
) -> list[dict[str, Any]]:
    """Lists active Foundry hosted-agent sessions from the project endpoint (https:// only)."""
    base = _validate_https_endpoint(endpoint)
    if token is None:
        from .cli import az_token

        token = az_token
    bearer = token(_token_audience_for(base))
    url = f"{base}/sessions?api-version={FOUNDRY_DATA_API_VERSION}"
    payload = json.loads(send("GET", url, {"Authorization": f"Bearer {bearer}"}) or b"{}")
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        items = payload.get("value", payload.get("sessions"))
        if isinstance(items, list):
            return items
    raise ValueError("unexpected Foundry sessions payload")


def delete_session_arm_or_dataplane(
    endpoint: str,
    agent_name: str,
    session_id: str,
    *,
    token: Callable[[str], str] | None = None,
    send: Callable[[str, str, dict[str, str]], bytes] = _default_send,
) -> None:
    """Deletes one hosted-agent session via HTTP DELETE (never stop; FR15)."""
    base = _validate_https_endpoint(endpoint)
    safe_agent = _validate_segment(agent_name, "agentName")
    safe_session = _validate_segment(session_id, "sessionId")
    if token is None:
        from .cli import az_token

        token = az_token
    bearer = token(_token_audience_for(base))
    url = (
        f"{base}/agents/{urllib.parse.quote(safe_agent, safe='')}"
        f"/sessions/{urllib.parse.quote(safe_session, safe='')}?api-version={FOUNDRY_DATA_API_VERSION}"
    )
    send("DELETE", url, {"Authorization": f"Bearer {bearer}"})
