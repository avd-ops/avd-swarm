# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Reader-only Azure CLI and pinned retail pricing helpers (mcp-server-spec.md sections 4 and 6).

- `fetch_azure_retail_price`: pinned strictly to `https://prices.azure.com/api/retail/prices`, rejects redirects,
  enforces timeout <= 10s, response byte cap <= 512 KB, and per-SKU TTL cache <= 60 min.
- `run_readonly_az`: allowlisted read-only `az` subcommands only; blocks `az rest`, `--method`,
  `account get-access-token`, `vm run-command`, `@file` arguments, and any mutating verb.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

RETAIL_PRICE_HOST = "prices.azure.com"
RETAIL_PRICE_PATH = "/api/retail/prices"
MAX_PRICE_BYTES = 512 * 1024
MAX_PRICE_TIMEOUT_S = 10.0
MAX_PRICE_TTL_S = 3600.0
MAX_PRICE_CACHE_ENTRIES = 256
ARM_SKU_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,64}\Z")
ARM_REGION_RE = re.compile(r"\A[a-z0-9]{1,32}\Z")

_BLOCKED_AZ_TOKENS = frozenset(
    {
        "rest",
        "--method",
        "-m",
        "create",
        "update",
        "delete",
        "set",
        "start",
        "stop",
        "restart",
        "deallocate",
        "put",
        "patch",
        "post",
        "push",
        "invoke",
        "exec",
        "run-command",
        "get-access-token",
    }
)
_ALLOWED_AZ_READ_PREFIXES = (
    ("desktopvirtualization", "hostpool", "list"),
    ("desktopvirtualization", "hostpool", "show"),
    ("desktopvirtualization", "sessionhost", "list"),
    ("desktopvirtualization", "sessionhost", "show"),
    ("monitor", "log-analytics", "query"),
    ("account", "show"),
)


class ReadonlyViolationError(PermissionError):
    """Raised when a caller attempts a non-GET HTTP request, non-allowlisted host, or mutating CLI verb."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ReadonlyViolationError(f"HTTP redirect refused for pinned retail pricing fetch (status={code})")


_PRICE_CACHE_LOCK = threading.Lock()
_PRICE_CACHE: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()


def clear_price_cache() -> None:
    with _PRICE_CACHE_LOCK:
        _PRICE_CACHE.clear()


def _prune_price_cache_locked(now: float, eff_ttl: float) -> None:
    expired_keys = [k for k, (ts, _) in _PRICE_CACHE.items() if (now - ts) >= eff_ttl]
    for k in expired_keys:
        _PRICE_CACHE.pop(k, None)
    while len(_PRICE_CACHE) >= MAX_PRICE_CACHE_ENTRIES:
        _PRICE_CACHE.popitem(last=False)


def fetch_azure_retail_price(
    sku_name: str,
    region: str = "eastus2",
    *,
    timeout_s: float = 5.0,
    ttl_s: float = 1800.0,
    opener: Callable[..., Any] | None = None,
    now_monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Fetch a single SKU retail price from `https://prices.azure.com/api/retail/prices` (GET-only, no redirects)."""
    safe_sku = str(sku_name or "").strip()
    safe_region = str(region or "").strip().lower()
    if not ARM_SKU_RE.match(safe_sku):
        raise ValueError(f"Invalid ARM sku_name: {sku_name!r}")
    if not ARM_REGION_RE.match(safe_region):
        raise ValueError(f"Invalid ARM region: {region!r}")

    eff_ttl = min(float(ttl_s), MAX_PRICE_TTL_S)
    eff_timeout = min(float(timeout_s), MAX_PRICE_TIMEOUT_S)
    cache_key = f"{safe_sku.lower()}|{safe_region}"
    now = now_monotonic()
    with _PRICE_CACHE_LOCK:
        cached = _PRICE_CACHE.get(cache_key)
        if cached is not None:
            if (now - cached[0]) < eff_ttl:
                _PRICE_CACHE.move_to_end(cache_key)
                return dict(cached[1])
            _PRICE_CACHE.pop(cache_key, None)

    odata = f"armSkuName eq '{safe_sku}' and armRegionName eq '{safe_region}' and priceType eq 'Consumption'"
    url = f"https://{RETAIL_PRICE_HOST}{RETAIL_PRICE_PATH}?{urllib.parse.urlencode({'$filter': odata})}"
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != RETAIL_PRICE_HOST or parsed.path != RETAIL_PRICE_PATH:
        raise ReadonlyViolationError(f"Unpinned retail pricing URL refused: {url!r}")

    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    if opener is None:
        default_opener = urllib.request.build_opener(_NoRedirectHandler())
        open_fn = default_opener.open
    else:
        open_fn = opener

    with open_fn(req, timeout=eff_timeout) as resp:
        status = int(getattr(resp, "status", 200))
        if 300 <= status < 400:
            raise ReadonlyViolationError(f"HTTP redirect refused for retail pricing fetch (status={status})")
        if status >= 400:
            raise RuntimeError(f"Retail pricing fetch failed (HTTP {status})")
        raw = resp.read(MAX_PRICE_BYTES + 1)
        if len(raw) > MAX_PRICE_BYTES:
            raise ReadonlyViolationError(f"Retail pricing response exceeded {MAX_PRICE_BYTES} bytes")

    data = json.loads(raw.decode("utf-8"))
    items = data.get("Items") or []
    result = {
        "skuName": safe_sku,
        "region": safe_region,
        "unitPrice": float(items[0].get("retailPrice", 0.0)) if items else None,
        "currencyCode": str(items[0].get("currencyCode", "USD")) if items else "USD",
        "unitOfMeasure": str(items[0].get("unitOfMeasure", "1 Hour")) if items else "1 Hour",
        "pricingBasis": "retail-api-only" if items else "unknown",
        "ttlMinutes": int(eff_ttl // 60),
    }
    with _PRICE_CACHE_LOCK:
        _prune_price_cache_locked(now, eff_ttl)
        _PRICE_CACHE[cache_key] = (now, result)
        _PRICE_CACHE.move_to_end(cache_key)
    return dict(result)


def validate_readonly_az_args(args: list[str] | tuple[str, ...]) -> None:
    """Enforce strict GET-only allowlist for Azure CLI invocations (blocks rest, @file, run-command, tokens)."""
    if not args:
        raise ReadonlyViolationError("Empty az command refused.")
    lowered = [str(a).strip().lower() for a in args]
    for tok in args:
        s = str(tok).strip()
        if s.startswith("@"):
            raise ReadonlyViolationError(f"az @file argument refused: {s!r}")
        if s.lower() in _BLOCKED_AZ_TOKENS:
            raise ReadonlyViolationError(f"Blocked az subcommand or flag: {s!r}")
        if s.lower().startswith("--method"):
            raise ReadonlyViolationError("az --method flag refused (read-only allowlist only).")
    if "vm" in lowered and "run-command" in lowered:
        raise ReadonlyViolationError("az vm run-command is strictly refused (L2).")
    if "account" in lowered and "get-access-token" in lowered:
        raise ReadonlyViolationError("az account get-access-token is strictly refused.")
    if "rest" in lowered:
        raise ReadonlyViolationError("az rest is strictly refused in Mode A.")

    if not any(tuple(lowered[: len(prefix)]) == prefix for prefix in _ALLOWED_AZ_READ_PREFIXES):
        raise ReadonlyViolationError(f"az command {list(args[:3])!r} is not in the read-only allowlist.")


def run_readonly_az(
    args: list[str],
    *,
    azure_config_dir: str | None = None,
    timeout_s: float = 30.0,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run an allowlisted read-only `az` command using an isolated `AZURE_CONFIG_DIR` when supplied."""
    validate_readonly_az_args(args)
    if not azure_config_dir and not os.environ.get("AVD_SWARM_MCP_AZURE_CONFIG_DIR"):
        print(
            "avd-swarm-mcp NOTICE: dedicated Reader-only AZURE_CONFIG_DIR is recommended for live az reads.",
            file=sys.stderr,
        )
    env = dict(os.environ)
    cfg_dir = azure_config_dir or os.environ.get("AVD_SWARM_MCP_AZURE_CONFIG_DIR")
    if cfg_dir:
        env["AZURE_CONFIG_DIR"] = cfg_dir

    az_bin = shutil.which("az") or "az"
    cmd = [az_bin, *args, "--only-show-errors", "-o", "json"]
    run_fn = runner or subprocess.run
    proc = run_fn(cmd, capture_output=True, text=True, timeout=timeout_s, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"az read failed (exit={proc.returncode})")
    return json.loads(proc.stdout) if proc.stdout.strip() else {}
