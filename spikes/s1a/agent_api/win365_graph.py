# avd-swarm S1a read-only Windows 365 Microsoft Graph handlers. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Read-only Microsoft Graph GET handlers for the five allowlisted Windows 365 tools:

  - cloudpc_list
  - cloudpc_provisioning_policy_list
  - cloudpc_user_settings_list
  - cloudpc_anc_list
  - win365_license_utilization

All calls are strictly HTTP GET against the C26 sovereign-aware Graph endpoint
(`commercial` -> `https://graph.microsoft.com`, `usgov` -> `https://graph.microsoft.us`),
with origin-validated bounded `@odata.nextLink` pagination, bounded `429` `Retry-After`
handling (integer seconds and RFC 7231 HTTP-date), fail-closed error handling, and
PII/UPN/domain scrubbing. Uses only Python stdlib + `httpx`.
"""

from __future__ import annotations

import asyncio
import inspect
import re
import time
import urllib.parse
from collections.abc import Callable
from datetime import UTC
from email.utils import parsedate_to_datetime
from typing import Any

try:
    import httpx
except ImportError:  # pragma: no cover - minimal CI installs only PyYAML
    httpx = None  # type: ignore[assignment]

CLOUD_GRAPH_ENDPOINTS: dict[str, str] = {
    "commercial": "https://graph.microsoft.com",
    "usgov": "https://graph.microsoft.us",
}

TOOL_PATHS: dict[str, str] = {
    # Graph /v1.0 omits status and statusDetails on cloudPC objects; /beta is required
    # for provisioningStatuses (provisioned, inGracePeriod, failed).
    "cloudpc_list": "/beta/deviceManagement/virtualEndpoint/cloudPCs",
    "cloudpc_provisioning_policy_list": "/v1.0/deviceManagement/virtualEndpoint/provisioningPolicies",
    "cloudpc_user_settings_list": "/v1.0/deviceManagement/virtualEndpoint/userSettings",
    "cloudpc_anc_list": "/v1.0/deviceManagement/virtualEndpoint/onPremisesConnections",
    "win365_license_utilization": "/v1.0/subscribedSkus",
}

WIN365_READ_TOOLS: frozenset[str] = frozenset(TOOL_PATHS.keys())

DEFAULT_MAX_PAGES = 20
DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_RETRY_DELAY_S = 30.0
DEFAULT_BASE_BACKOFF_S = 1.0
RETRYABLE_STATUS_CODES = frozenset({429, 503})

_WIN365_SKU_RE = re.compile(r"^(?:CPC_|WINDOWS_365|CLOUD_PC)", re.IGNORECASE)
_UPN_OR_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

PII_AND_DOMAIN_KEYS: frozenset[str] = frozenset(
    {
        "userprincipalname",
        "owneruserprincipalname",
        "userdisplayname",
        "username",
        "userid",
        "mail",
        "email",
        "upn",
        "addomainname",
        "domainname",
        "domain",
        "onpremisesdomainname",
        "organizationalunit",
        "dnssuffix",
    }
)


class Win365GraphError(RuntimeError):
    """Fail-closed error raised on Graph auth, origin, retry, or payload violations."""


def resolve_graph_endpoint(
    cloud_env: str = "commercial", graph_endpoint: str | None = None
) -> str:
    """Resolve and validate the Microsoft Graph origin from C26 cloud_env or an explicit endpoint."""
    if graph_endpoint is not None and str(graph_endpoint).strip():
        raw = str(graph_endpoint).strip().rstrip("/")
        if any(ch.isspace() or ord(ch) < 0x20 for ch in raw):
            raise Win365GraphError(
                "Invalid graph_endpoint control or whitespace character"
            )
        parsed = urllib.parse.urlsplit(raw)
        if parsed.scheme != "https":
            raise Win365GraphError("graph_endpoint must use exact https scheme")
        if (
            parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):
            raise Win365GraphError("graph_endpoint must not contain userinfo")
        if parsed.port not in (None, 443):
            raise Win365GraphError("graph_endpoint must use port 443")
        if not parsed.netloc or not parsed.hostname:
            raise Win365GraphError("graph_endpoint must include a valid hostname")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise Win365GraphError(
                "graph_endpoint must be an origin without path, query, or fragment"
            )
        return f"https://{parsed.netloc.lower()}"

    if not isinstance(cloud_env, str) or cloud_env not in CLOUD_GRAPH_ENDPOINTS:
        raise Win365GraphError(
            f"Unsupported cloud_env {cloud_env!r}; expected one of {tuple(CLOUD_GRAPH_ENDPOINTS)}"
        )
    return CLOUD_GRAPH_ENDPOINTS[cloud_env]


def validate_next_link(next_link: str, base_endpoint: str) -> str:
    """Validate `@odata.nextLink` origin (exact https, no userinfo, port 443, exact netloc match)."""
    if (
        not isinstance(next_link, str)
        or not next_link
        or any(ch.isspace() or ord(ch) < 0x20 for ch in next_link)
    ):
        raise Win365GraphError("Invalid @odata.nextLink URL")
    base = urllib.parse.urlsplit(base_endpoint)
    parsed = urllib.parse.urlsplit(next_link)
    if parsed.scheme != "https":
        raise Win365GraphError("Rejected non-HTTPS @odata.nextLink")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise Win365GraphError("Rejected @odata.nextLink containing userinfo")
    if parsed.port not in (None, 443):
        raise Win365GraphError("Rejected @odata.nextLink with non-443 port")
    if parsed.netloc.lower() != base.netloc.lower():
        raise Win365GraphError("Rejected cross-origin @odata.nextLink")
    if not parsed.path.startswith("/"):
        raise Win365GraphError("Rejected @odata.nextLink without root path")
    return next_link


def parse_retry_after(
    header_value: str | None,
    *,
    now: float | None = None,
    max_delay_s: float = DEFAULT_MAX_RETRY_DELAY_S,
) -> float | None:
    """Parse HTTP `Retry-After` (integer seconds or RFC 7231 HTTP-date), clamped to `[0, max_delay_s]`."""
    if header_value is None:
        return None
    raw = str(header_value).strip()
    if not raw:
        return None
    if re.fullmatch(r"\d+", raw):
        return max(0.0, min(float(int(raw)), max_delay_s))
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    ref_now = time.time() if now is None else float(now)
    return max(0.0, min(dt.timestamp() - ref_now, max_delay_s))


def _safe_nonneg_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, (int, float)):
        return max(0, int(value))
    try:
        return max(0, int(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def _scrub_str(text: str) -> str:
    cleaned = _UPN_OR_EMAIL_RE.sub("[redacted-upn]", text)
    return _IPV4_RE.sub("[redacted-ip]", cleaned)


def scrub_value(value: Any) -> Any:
    """Recursively scrub PII, UPN, IP, and domain fields from Graph payloads."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, val in value.items():
            if str(key).lower() in PII_AND_DOMAIN_KEYS:
                continue
            out[key] = scrub_value(val)
        return out
    if isinstance(value, list):
        return [scrub_value(item) for item in value]
    if isinstance(value, str):
        return _scrub_str(value)
    return value


async def _sleep(sleep_fn: Callable[[float], Any], delay: float) -> None:
    res = sleep_fn(delay)
    if inspect.isawaitable(res):
        await res


async def _get_json_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    token: str,
    sleep_fn: Callable[[float], Any],
    now_fn: Callable[[], float],
    max_retries: int,
    max_retry_delay_s: float,
) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    http_exc = getattr(httpx, "HTTPError", OSError) if httpx is not None else OSError
    for attempt in range(max_retries + 1):
        try:
            response = await client.get(url, headers=headers)
        except http_exc as exc:
            raise Win365GraphError(
                f"Graph GET request failed ({type(exc).__name__})"
            ) from exc

        if response.status_code in RETRYABLE_STATUS_CODES:
            if attempt >= max_retries:
                raise Win365GraphError(
                    f"Graph GET failed with status {response.status_code} after {max_retries} retries"
                )
            delay = parse_retry_after(
                response.headers.get("retry-after"),
                now=now_fn(),
                max_delay_s=max_retry_delay_s,
            )
            if delay is None:
                delay = min(max_retry_delay_s, DEFAULT_BASE_BACKOFF_S * (2**attempt))
            await _sleep(sleep_fn, delay)
            continue

        if response.status_code != 200:
            raise Win365GraphError(
                f"Graph GET failed with status {response.status_code}"
            )

        try:
            payload = response.json()
        except (ValueError, TypeError) as exc:
            raise Win365GraphError("Graph response body is not valid JSON") from exc

        if not isinstance(payload, dict):
            raise Win365GraphError("Graph response JSON must be an object")
        return payload

    raise Win365GraphError("Graph GET exhausted retries")


async def _fetch_all_pages(
    client: httpx.AsyncClient,
    initial_url: str,
    base_endpoint: str,
    *,
    token: str,
    sleep_fn: Callable[[float], Any],
    now_fn: Callable[[], float],
    max_pages: int,
    max_retries: int,
    max_retry_delay_s: float,
) -> list[dict[str, Any]]:
    if max_pages < 1:
        raise Win365GraphError("max_pages must be at least 1")

    url: str | None = initial_url
    collected: list[dict[str, Any]] = []
    for _ in range(max_pages):
        if not url:
            break
        payload = await _get_json_with_retry(
            client,
            url,
            token=token,
            sleep_fn=sleep_fn,
            now_fn=now_fn,
            max_retries=max_retries,
            max_retry_delay_s=max_retry_delay_s,
        )
        raw_value = payload.get("value")
        if raw_value is None:
            page_items: list[Any] = []
        elif isinstance(raw_value, list):
            page_items = raw_value
        else:
            raise Win365GraphError("Graph response 'value' must be a list or null")

        for entry in page_items:
            if isinstance(entry, dict):
                collected.append(entry)

        next_link = payload.get("@odata.nextLink")
        if next_link is None or next_link == "":
            url = None
            break
        url = validate_next_link(next_link, base_endpoint)
    else:
        if url is not None:
            raise Win365GraphError(
                f"Exceeded maximum Graph pagination limit ({max_pages} pages)"
            )
    return collected


def _normalize_cloudpcs(
    raw_items: list[dict[str, Any]], source_url: str
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    statuses: dict[str, int] = {}
    for raw in raw_items:
        cleaned = scrub_value(raw)
        status = str(raw.get("status") or "unknown").strip() or "unknown"
        cleaned["status"] = status
        statuses[status] = statuses.get(status, 0) + 1
        items.append(cleaned)
    return {
        "items": items,
        "count": len(items),
        "provisioningStatuses": statuses,
        "source": source_url,
    }


def _normalize_provisioning_policies(
    raw_items: list[dict[str, Any]], source_url: str
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    local_admin_total = 0
    for raw in raw_items:
        cleaned = scrub_value(raw)
        local_admin = 1 if raw.get("localAdminEnabled") is True else 0
        cleaned["localAdminEnabled"] = local_admin
        local_admin_total += local_admin
        items.append(cleaned)
    return {
        "items": items,
        "count": len(items),
        "localAdminEnabled": local_admin_total,
        "source": source_url,
    }


def _is_restore_point_enabled(raw: dict[str, Any]) -> int:
    if raw.get("restorePointEnabled") is True:
        return 1
    rps = raw.get("restorePointSetting")
    if not isinstance(rps, dict):
        return 0
    user_restore = rps.get("userRestoreEnabled")
    if user_restore is True:
        return 1
    if user_restore is False:
        return 0
    freq_hours = rps.get("frequencyInHours")
    if (
        isinstance(freq_hours, (int, float))
        and not isinstance(freq_hours, bool)
        and freq_hours > 0
    ):
        return 1
    freq_type = str(rps.get("frequencyType") or "").strip().lower()
    if freq_type not in ("", "none", "disabled"):
        return 1
    return 0


def _normalize_user_settings(
    raw_items: list[dict[str, Any]], source_url: str
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    local_admin_total = 0
    restore_point_total = 0
    for raw in raw_items:
        cleaned = scrub_value(raw)
        local_admin = 1 if raw.get("localAdminEnabled") is True else 0
        restore_point = _is_restore_point_enabled(raw)
        cleaned["localAdminEnabled"] = local_admin
        cleaned["restorePointEnabled"] = restore_point
        local_admin_total += local_admin
        restore_point_total += restore_point
        items.append(cleaned)
    return {
        "items": items,
        "count": len(items),
        "localAdminEnabled": local_admin_total,
        "restorePointEnabled": restore_point_total,
        "source": source_url,
    }


def _normalize_ancs(raw_items: list[dict[str, Any]], source_url: str) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    total_failed_checks = 0
    total_in_use = 0
    for raw in raw_items:
        cleaned = scrub_value(raw)
        health_status = (
            str(raw.get("healthCheckStatus") or "unknown").strip() or "unknown"
        )
        detail = raw.get("healthCheckStatusDetail")
        checks = (
            detail.get("healthChecks")
            if isinstance(detail, dict) and isinstance(detail.get("healthChecks"), list)
            else []
        )
        failed_in_checks = sum(
            1
            for chk in checks
            if isinstance(chk, dict)
            and str(chk.get("status") or "").strip().lower() == "failed"
        )
        if failed_in_checks > 0:
            failed_checks = failed_in_checks
        elif health_status.lower() == "failed":
            failed_checks = 1
        else:
            failed_checks = 0
        in_use = 1 if raw.get("inUse") is True else 0
        cleaned["healthCheckStatus"] = health_status
        cleaned["failedChecks"] = failed_checks
        cleaned["inUse"] = bool(in_use)
        total_failed_checks += failed_checks
        total_in_use += in_use
        items.append(cleaned)
    return {
        "items": items,
        "count": len(items),
        "failedChecks": total_failed_checks,
        "inUseCount": total_in_use,
        "source": source_url,
    }


def _normalize_license_utilization(
    raw_items: list[dict[str, Any]], source_url: str
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    total_enabled = 0
    total_consumed = 0
    total_available = 0
    for raw in raw_items:
        sku_part = str(raw.get("skuPartNumber") or "").strip()
        if not _WIN365_SKU_RE.match(sku_part):
            continue
        prepaid = raw.get("prepaidUnits")
        prepaid_dict = prepaid if isinstance(prepaid, dict) else {}
        enabled = _safe_nonneg_int(prepaid_dict.get("enabled"))
        suspended = _safe_nonneg_int(prepaid_dict.get("suspended"))
        warning = _safe_nonneg_int(prepaid_dict.get("warning"))
        consumed = _safe_nonneg_int(raw.get("consumedUnits"))
        available = max(0, enabled - consumed)

        raw_plans = raw.get("servicePlans")
        plans = (
            [scrub_value(p) for p in raw_plans if isinstance(p, dict)]
            if isinstance(raw_plans, list)
            else []
        )

        items.append(
            {
                "skuId": scrub_value(raw.get("skuId")),
                "skuPartNumber": sku_part,
                "capabilityStatus": str(raw.get("capabilityStatus") or "unknown"),
                "appliesTo": str(raw.get("appliesTo") or ""),
                "enabled": enabled,
                "consumed": consumed,
                "available": available,
                "suspended": suspended,
                "warning": warning,
                "servicePlans": plans,
            }
        )
        total_enabled += enabled
        total_consumed += consumed
        total_available += available
    return {
        "items": items,
        "count": len(items),
        "totalEnabled": total_enabled,
        "totalConsumed": total_consumed,
        "totalAvailable": total_available,
        "source": source_url,
    }


_NORMALIZERS: dict[str, Callable[[list[dict[str, Any]], str], dict[str, Any]]] = {
    "cloudpc_list": _normalize_cloudpcs,
    "cloudpc_provisioning_policy_list": _normalize_provisioning_policies,
    "cloudpc_user_settings_list": _normalize_user_settings,
    "cloudpc_anc_list": _normalize_ancs,
    "win365_license_utilization": _normalize_license_utilization,
}


async def execute_win365_read_tool(
    tool_name: str,
    args: dict[str, Any] | None = None,
    *,
    token: str,
    cloud_env: str = "commercial",
    graph_endpoint: str | None = None,
    client: httpx.AsyncClient | None = None,
    sleep_fn: Callable[[float], Any] = asyncio.sleep,
    now_fn: Callable[[], float] = time.time,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_retries: int = DEFAULT_MAX_RETRIES,
    max_retry_delay_s: float = DEFAULT_MAX_RETRY_DELAY_S,
) -> dict[str, Any]:
    """Execute one allowlisted read-only Win365 Microsoft Graph GET handler."""
    del args  # Read-only fixed Graph endpoints never accept caller URL overrides.
    if tool_name not in WIN365_READ_TOOLS:
        raise Win365GraphError(f"Unsupported Win365 read tool: {tool_name!r}")
    if not isinstance(token, str) or not token.strip():
        raise Win365GraphError("Missing Graph bearer token")

    base_endpoint = resolve_graph_endpoint(
        cloud_env=cloud_env, graph_endpoint=graph_endpoint
    )
    source_url = f"{base_endpoint}{TOOL_PATHS[tool_name]}"

    if client is not None:
        raw_items = await _fetch_all_pages(
            client,
            source_url,
            base_endpoint,
            token=token,
            sleep_fn=sleep_fn,
            now_fn=now_fn,
            max_pages=max_pages,
            max_retries=max_retries,
            max_retry_delay_s=max_retry_delay_s,
        )
    else:
        if httpx is None:
            raise Win365GraphError("httpx is required when no HTTP client is supplied")
        async with httpx.AsyncClient(timeout=30.0) as owned_client:
            raw_items = await _fetch_all_pages(
                owned_client,
                source_url,
                base_endpoint,
                token=token,
                sleep_fn=sleep_fn,
                now_fn=now_fn,
                max_pages=max_pages,
                max_retries=max_retries,
                max_retry_delay_s=max_retry_delay_s,
            )

    return _NORMALIZERS[tool_name](raw_items, source_url)
