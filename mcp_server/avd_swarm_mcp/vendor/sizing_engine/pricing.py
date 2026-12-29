"""Pricing catalog integrity verification, cloud mapping, and override confinement.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §2.1, §2.2, and §6.1.1.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canonical import (
    MAX_JSON_BYTES,
    MAX_SAFE_INT,
    BoundedJsonError,
    assert_no_symlink_ancestors,
    assert_safe_regular_file,
    load_bounded_json,
)

VALID_METER_STATUSES = frozenset({"unavailable", "quote-required", "unknown"})
SOVEREIGN_VERIFY_NOTICE = "not publicly documented — verify with Microsoft account team"
HOURS_PER_YEAR_RI = Decimal(8760)
HOURS_PER_3YEAR_RI = Decimal(26280)
HOURS_PER_MONTH_ANNUALIZED = 730
HOURS_PER_MONTH_CEILING = 744


class PricingError(Exception):
    """Base error for pricing catalog and meter operations."""


class CatalogIntegrityError(PricingError):
    """Raised on SHA-256 mismatch, CRLF bytes, lock mismatch, or clock skew."""


class StaleCatalogError(PricingError):
    """Raised when catalog age exceeds snapshotWarnDays in strict mode."""


class OverridePathError(PricingError):
    """Raised when local-only pricing overrides reside inside .git or OneDrive."""


def _parse_iso_utc(ts: str, field: str) -> datetime:
    if not isinstance(ts, str) or not ts:
        raise CatalogIntegrityError(f"{field}: missing ISO-8601 UTC timestamp")
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise CatalogIntegrityError(f"{field}: invalid ISO-8601 timestamp {ts!r}") from exc
    if dt.tzinfo is None:
        raise CatalogIntegrityError(f"{field}: timestamp must include UTC timezone offset")
    return dt.astimezone(UTC)


def resolve_meter(meter_obj: Any) -> tuple[float | None, str | None]:
    """Resolve a strict oneOf meter wrapper to (value, None) or (None, status).

    Rejects raw numbers, booleans, negative values, NaN/Infinity, and malformed wrappers.
    """
    if not isinstance(meter_obj, dict):
        raise PricingError(
            f"Meter must be a oneOf wrapper object, got {type(meter_obj).__name__}"
        )
    has_value = "value" in meter_obj
    has_status = "status" in meter_obj
    if has_value == has_status:
        raise PricingError("Meter wrapper must contain exactly one of 'value' or 'status'")

    if has_value:
        val = meter_obj["value"]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise PricingError(f"Meter value must be a finite number, got {val!r}")
        if not math.isfinite(val) or val < 0 or abs(val) > MAX_SAFE_INT:
            raise PricingError(f"Meter value out of bounds: {val!r}")
        return float(val), None

    status = meter_obj["status"]
    if not isinstance(status, str) or status not in VALID_METER_STATUSES:
        raise PricingError(f"Invalid meter status: {status!r}")
    return None, status


def ri_hourly_from_total(total_val: float, term_years: int) -> float:
    """Convert a 1Y/3Y Reservation upfront total into hourly cost (8760 / 26280)."""
    if isinstance(total_val, bool) or not math.isfinite(total_val) or total_val < 0:
        raise PricingError(f"Invalid reservation total: {total_val!r}")
    if term_years == 1:
        return float(Decimal(str(total_val)) / HOURS_PER_YEAR_RI)
    if term_years == 3:
        return float(Decimal(str(total_val)) / HOURS_PER_3YEAR_RI)
    raise PricingError(f"Unsupported reservation term_years: {term_years}")


def verify_and_load_catalog(
    catalog_path: str | Path,
    lock_path: str | Path,
    *,
    now_utc: str | datetime | None = None,
    strict_stale: bool = True,
    max_bytes: int = 8 * 1024 * 1024,
    max_depth: int = 16,
) -> dict[str, Any]:
    """Verify raw LF-byte SHA-256 against external lockfile BEFORE parsing catalog JSON.

    Attaches in-memory metadata keys: _catalogSha256, _stalePriceSnapshot, _ageDays.
    """
    c_path = Path(catalog_path)
    l_path = Path(lock_path)

    assert_safe_regular_file(l_path, MAX_JSON_BYTES, label="catalog lockfile")
    assert_safe_regular_file(c_path, max_bytes, label="pricing catalog")

    lock = load_bounded_json(l_path)
    if not isinstance(lock, dict) or lock.get("schema") != "avd-pricing-catalog-lock/v1":
        raise CatalogIntegrityError("Invalid lockfile schema (expected avd-pricing-catalog-lock/v1)")

    expected_sha = lock.get("rawLfSha256")
    expected_bytes = lock.get("bytes")
    if not isinstance(expected_sha, str) or not expected_sha.startswith("sha256:"):
        raise CatalogIntegrityError("Lockfile missing valid rawLfSha256")
    if isinstance(expected_bytes, bool) or not isinstance(expected_bytes, int) or expected_bytes <= 0:
        raise CatalogIntegrityError("Lockfile missing valid positive integer bytes")

    raw_bytes = c_path.read_bytes()
    if b"\r" in raw_bytes:
        raise CatalogIntegrityError("Catalog contains CR bytes; LF-only UTF-8 required")
    if len(raw_bytes) != expected_bytes:
        raise CatalogIntegrityError(
            f"Catalog byte length mismatch: actual={len(raw_bytes)} lock={expected_bytes}"
        )

    actual_sha = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha):
        raise CatalogIntegrityError(
            f"Catalog rawLfSha256 mismatch: actual={actual_sha} lock={expected_sha}"
        )

    # Only parse JSON AFTER raw-byte SHA-256 succeeds.
    catalog = load_bounded_json(raw_bytes, max_bytes=max_bytes, max_depth=max_depth)
    if not isinstance(catalog, dict) or catalog.get("schema") != "avd-pricing-catalog/v1":
        raise CatalogIntegrityError("Invalid catalog schema (expected avd-pricing-catalog/v1)")

    priced_at_str = catalog.get("pricedAtUtc")
    lock_priced_at = lock.get("pricedAtUtc")
    if lock_priced_at is not None and priced_at_str != lock_priced_at:
        raise CatalogIntegrityError("Catalog pricedAtUtc does not match lockfile pricedAtUtc")

    priced_dt = _parse_iso_utc(priced_at_str, "pricedAtUtc")
    if now_utc is None:
        now_dt = datetime.now(UTC)
    elif isinstance(now_utc, datetime):
        now_dt = (
            now_utc.replace(tzinfo=UTC)
            if now_utc.tzinfo is None
            else now_utc.astimezone(UTC)
        )
    else:
        now_dt = _parse_iso_utc(now_utc, "now_utc")

    age_days = (now_dt - priced_dt).total_seconds() / 86400.0
    if age_days < 0:
        raise CatalogIntegrityError(
            f"Catalog timestamp is in the future (clock skew: age_days={age_days:.4f})"
        )

    warn_days = catalog.get("snapshotWarnDays", 30)
    if isinstance(warn_days, bool) or not isinstance(warn_days, int) or warn_days < 0:
        raise CatalogIntegrityError("snapshotWarnDays must be a non-negative integer")

    stale = age_days > warn_days
    if stale and strict_stale:
        raise StaleCatalogError(
            f"Catalog snapshot is stale: age_days={age_days:.2f} > snapshotWarnDays={warn_days}"
        )

    catalog["_catalogSha256"] = actual_sha
    catalog["_stalePriceSnapshot"] = stale
    catalog["_ageDays"] = age_days
    return catalog


def _is_inside_dir(target: Path, parent: Path) -> bool:
    try:
        target.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_local_only_path(
    path: str | Path,
    *,
    label: str = "Pricing overrides",
) -> Path:
    """Ensure a local-only path has no symlinks and resides outside .git and OneDrive trees."""
    try:
        raw_p = assert_no_symlink_ancestors(path, label=label)
    except BoundedJsonError as exc:
        raise OverridePathError(str(exc)) from exc
    resolved = raw_p.resolve()

    # Reject any path inside a .git working tree.
    for ancestor in (resolved, *resolved.parents):
        if (ancestor / ".git").exists():
            raise OverridePathError(
                f"{label} must reside outside .git working trees: {resolved}"
            )

    # Reject OneDrive directories by path segment or environment variable roots.
    for part in resolved.parts:
        if "onedrive" in part.lower():
            raise OverridePathError(
                f"{label} must reside outside OneDrive directories: {resolved}"
            )
    resolved_lower = Path(str(resolved).lower())
    for env_key in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
        env_val = os.environ.get(env_key)
        if env_val:
            env_root = Path(env_val).resolve()
            if _is_inside_dir(resolved_lower, Path(str(env_root).lower())):
                raise OverridePathError(
                    f"{label} must reside outside {env_key}: {resolved}"
                )
    return resolved


def load_pricing_overrides(overrides_path: str | Path) -> dict[str, Any]:
    """Load local-only avd-pricing-overrides/v1 outside symlinks, .git, and OneDrive trees."""
    resolved = validate_local_only_path(overrides_path, label="Pricing overrides")
    data = load_bounded_json(resolved)
    if not isinstance(data, dict) or data.get("schema") != "avd-pricing-overrides/v1":
        raise PricingError("Invalid overrides schema (expected avd-pricing-overrides/v1)")
    if data.get("exportable") is not False:
        raise PricingError("avd-pricing-overrides/v1 must declare 'exportable': false")
    return data


def map_cloud_environment(
    cloud_env: str,
    *,
    gcc_topology: str = "gcc-fedramp",
) -> dict[str, Any]:
    """Map cloudEnvironment using spec §2.1 canonical cloud-environment table."""
    env = (cloud_env or "").strip().lower()
    if env == "commercial":
        return {
            "cloudEnvironment": "commercial",
            "pricingCloudKey": "commercial",
            "constraintsCloud": "commercial",
            "win365CloudTopology": "commercial-global",
            "sovereignNotice": None,
        }
    if env == "gcc":
        if gcc_topology not in ("gcc-fedramp", "gcc-gov"):
            raise PricingError(f"Unsupported gcc_topology: {gcc_topology!r}")
        if gcc_topology == "gcc-gov":
            return {
                "cloudEnvironment": "gcc",
                "pricingCloudKey": "usgov",
                "constraintsCloud": "usgov",
                "win365CloudTopology": "gcc-gov",
                "sovereignNotice": None,
            }
        return {
            "cloudEnvironment": "gcc",
            "pricingCloudKey": "commercial",
            "constraintsCloud": "commercial",
            "win365CloudTopology": "gcc-fedramp",
            "sovereignNotice": None,
        }
    if env == "gcch":
        return {
            "cloudEnvironment": "gcch",
            "pricingCloudKey": "usgov",
            "constraintsCloud": "usgov",
            "win365CloudTopology": "gcch-native",
            "sovereignNotice": None,
        }
    if env == "dod":
        return {
            "cloudEnvironment": "dod",
            "pricingCloudKey": "usgov",
            "constraintsCloud": "usgov",
            "win365CloudTopology": "verify-with-microsoft",
            "sovereignNotice": None,
        }
    if env in ("ussec", "usnat"):
        return {
            "cloudEnvironment": env,
            "pricingCloudKey": "usgov",
            "constraintsCloud": "usgov",
            "win365CloudTopology": "verify-with-microsoft",
            "sovereignNotice": SOVEREIGN_VERIFY_NOTICE,
        }
    raise PricingError(f"Unsupported cloudEnvironment: {cloud_env!r}")


def get_region_data(
    catalog: dict[str, Any],
    cloud_env: str,
    region: str,
    *,
    gcc_topology: str = "gcc-fedramp",
) -> dict[str, Any] | None:
    """Return the catalog region dictionary for (cloud_env, region), or None."""
    mapping = map_cloud_environment(cloud_env, gcc_topology=gcc_topology)
    key = f"{mapping['pricingCloudKey']}:{region}"
    regions = catalog.get("regions", {})
    if not isinstance(regions, dict):
        return None
    data = regions.get(key)
    return data if isinstance(data, dict) else None


def extract_interrogation_rate_snapshot(
    catalog: dict[str, Any],
    region_key: str | None = None,
    *,
    ahub_eligible_attested: bool = False,
) -> dict[str, Any]:
    """Extract the interrogation rate snapshot expected by interrogate.py evaluate_cost_guard.

    Fails closed to ``None`` for VM hourly rates when the required basis meter
    (``windowsPaygHourly`` by default per spec §4.2, or ``ahbHourly`` only when
    ``ahub_eligible_attested=True``) is unavailable in the selected region.
    """
    defaults = catalog.get("interrogationDefaults", {})
    if not isinstance(defaults, dict):
        defaults = {}
    resolved_region_key = (
        region_key
        if region_key is not None
        else (defaults.get("catalogRegionKey") or "commercial:centralus")
    )
    regions = catalog.get("regions", {})
    region_data = regions.get(resolved_region_key) if isinstance(regions, dict) else None
    if not isinstance(region_data, dict):
        raise PricingError(f"Region {resolved_region_key!r} not found in pricing catalog")

    vms = region_data.get("vms", {})
    os_disks = region_data.get("osDisksMonthly", {})
    profile_storage = region_data.get("profileStorage", {})
    vm_meter_key = "ahbHourly" if ahub_eligible_attested else "windowsPaygHourly"

    def _vm_meter(sku: str, meter_key: str) -> float | None:
        spec = vms.get(sku) if isinstance(vms, dict) else None
        if not isinstance(spec, dict) or meter_key not in spec:
            return None
        val, _status = resolve_meter(spec[meter_key])
        return val

    def _disk_monthly(sku: str) -> float | None:
        if not isinstance(os_disks, dict) or sku not in os_disks:
            return None
        val, _status = resolve_meter(os_disks[sku])
        return val

    def _files_v1_gib_monthly() -> float | None:
        v1 = profile_storage.get("filesPremiumV1Lrs") if isinstance(profile_storage, dict) else None
        if not isinstance(v1, dict) or "gibMonthUsd" not in v1:
            return None
        val, _status = resolve_meter(v1["gibMonthUsd"])
        return val

    snapshot: dict[str, Any] = dict(defaults)
    d8_hr = _vm_meter("Standard_D8ads_v5", vm_meter_key)
    d4_hr = _vm_meter("Standard_D4ads_v5", vm_meter_key)
    p10_mo = _disk_monthly("P10_LRS")
    files_v1 = _files_v1_gib_monthly()

    # Never substitute AHUB defaults for unavailable windowsPaygHourly rates (§1.4 #5, §4.2).
    # Only when AHUB is explicitly attested for the catalog's default region with a priced
    # Standard_D8ads_v5 AHUB meter may the labeled D4ads_v5 proxy default apply.
    snapshot["vmRateMeterName"] = vm_meter_key
    snapshot["d8adsV5HourlyUsd"] = d8_hr
    snapshot["d4adsV5ProxyHourlyUsd"] = (
        d4_hr
        if d4_hr is not None
        else (
            defaults.get("d4adsV5ProxyHourlyUsd")
            if (
                ahub_eligible_attested
                and d8_hr is not None
                and resolved_region_key == defaults.get("catalogRegionKey")
            )
            else None
        )
    )
    snapshot["p10OsDiskMonthlyUsd"] = (
        p10_mo if p10_mo is not None else snapshot.get("p10OsDiskMonthlyUsd")
    )
    snapshot["premiumFilesV1PerGibMonthlyUsd"] = (
        files_v1 if files_v1 is not None else snapshot.get("premiumFilesV1PerGibMonthlyUsd")
    )
    snapshot.setdefault("activeHoursPerMonth", 180)
    snapshot.setdefault("pooledSessionsPerHost", 24)
    snapshot.setdefault("pooledMinHosts", 2)
    snapshot.setdefault("pooledHeadroomRatio", 0.2)
    snapshot.setdefault("profileBaseGibPerUser", 30)
    snapshot.setdefault("profilePackingFactor", 1.25)
    snapshot.setdefault("filesV1MinGib", 100)
    if not snapshot.get("snapshotDate"):
        priced_at = catalog.get("pricedAtUtc", "")
        snapshot["snapshotDate"] = (
            priced_at[:10] if isinstance(priced_at, str) and len(priced_at) >= 10 else None
        )
    snapshot.setdefault("freshnessDays", catalog.get("snapshotWarnDays", 30))
    return snapshot
