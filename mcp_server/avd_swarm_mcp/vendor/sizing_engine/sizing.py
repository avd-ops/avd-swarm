"""Multi-SKU UX-bounded sizing, storage tier selection, OS disk, and quota aggregation.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §3.2 (G1, G4, G7).
"""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Any

from .canonical import round_usd
from .pricing import map_cloud_environment, resolve_meter

DEFAULT_OS_OVERHEAD_GIB = 3.0
DEFAULT_U_TARGET = 0.80
PROFILE_PACKING_FACTOR = 1.25  # Applied ONCE (never 1.25 * 1.25 = 1.5625x)

CPU_MULTISESSION_MAX_VCPU = 32
MAX_HOSTS_PER_POOL = 150
MAX_CONCURRENT_SESSIONS_PER_POOL = 2500
MAX_HOSTS_PER_STAMP = 400
MAX_USERS_PER_STAMP = 5000

FILES_V1_MIN_GIB = 100
FILES_V1_MAX_POOL_GIB = 102400
FILES_V1_MAX_SHARE_IOPS = 100000
FILES_V1_PACK_IOPS = 80000

FILES_V2_MIN_GIB = 32
FILES_V2_MAX_SHARE_GIB = 262144  # 256 TiB max provisioned v2 share capacity
FILES_V2_GUARDRAIL_MULTIPLIER = 5  # Microsoft Learn 5x recommended-value guardrail
FILES_V2_SSD_MIN_IOPS = 3000
FILES_V2_SSD_MIN_THROUGHPUT_MIBPS = 100
FILES_V2_SSD_MAX_THROUGHPUT_MIBPS = 10340
FILES_V2_SSD_MAX_DATA_IOPS = 102400  # Microsoft Learn PremiumV2_* data IOPS ceiling
FILES_V2_SSD_UNCACHED_META_IOPS = 12000  # Metadata IOPS ceiling without SMB metadata caching
FILES_V2_SSD_MAX_IOPS = 35000  # Metadata IOPS ceiling (SMB w/ metadata caching or NFS)
FILES_V2_HDD_MIN_IOPS = 500
FILES_V2_HDD_MIN_THROUGHPUT_MIBPS = 60
FILES_V2_HDD_MAX_IOPS = 50000  # Microsoft Learn StandardV2_* data IOPS ceiling (12,000 metadata; 20,000 is legacy PAYG)
FILES_V2_HDD_MAX_THROUGHPUT_MIBPS = 5120  # Microsoft Learn StandardV2_* max throughput MiB/s


def files_v2_guardrail_min_gib(
    tier_kind: str,
    iops_per_share: int,
    throughput_per_share_mibps: float,
    *,
    min_gib: int = FILES_V2_MIN_GIB,
) -> int:
    """Return minimum provisioned GiB per share satisfying Learn's 5x recommendation guardrail.

    Evaluates IOPS and throughput independently using exact integer math against
    Microsoft Learn Provisioned v2 recommendation formulas.
    """
    kind = tier_kind.lower()
    if kind not in ("ssd", "hdd"):
        raise ValueError(f"Unsupported Provisioned v2 tier_kind: {tier_kind!r}")

    iops_int = max(0, int(iops_per_share))
    tp_int = max(0, math.ceil(throughput_per_share_mibps))
    need_rec_iops = (iops_int + FILES_V2_GUARDRAIL_MULTIPLIER - 1) // FILES_V2_GUARDRAIL_MULTIPLIER if iops_int > 0 else 0
    need_rec_tp = (tp_int + FILES_V2_GUARDRAIL_MULTIPLIER - 1) // FILES_V2_GUARDRAIL_MULTIPLIER if tp_int > 0 else 0

    if kind == "ssd":
        g_iops = max(0, need_rec_iops - 3000)
        k_tp = max(0, need_rec_tp - 100)
        g_tp = (k_tp - 1) * 10 + 1 if k_tp >= 1 else 0
    else:
        k_iops = max(0, need_rec_iops - 1000)
        g_iops = (k_iops - 1) * 5 + 1 if k_iops >= 1 else 0
        k_tp = max(0, need_rec_tp - 60)
        g_tp = (k_tp - 1) * 50 + 1 if k_tp >= 1 else 0

    return max(min_gib, g_iops, g_tp)

ANF_LEARN_MIN_POOL_TIB = 1
ANF_FEDERAL_AVD_TEMPLATE_FLOOR_TIB = 4
GIB_PER_TIB = 1024


def size_vm_sku(
    sku: str,
    sku_spec: dict[str, Any],
    *,
    user_count: int,
    peak_concurrent_users: int,
    cpu_p95_per_user: float,
    mem_p99_per_user: float,
    os_overhead_gib: float = DEFAULT_OS_OVERHEAD_GIB,
    u_target: float = DEFAULT_U_TARGET,
    gpu_required: bool = False,
    vram_per_user_gib: float = 0.0,
    is_multisession: bool = True,
    deployment_profile: str = "production",
    c25_max_passing_sessions_per_vcpu: float | None = None,
    c25_standing: str = "prior",
    guidance_max_users_per_vcpu: float | None = None,
) -> dict[str, Any]:
    """Compute UX-bounded session density, host count, and sharding metadata for a SKU."""
    if cpu_p95_per_user <= 0:
        raise ValueError(f"cpu_p95_per_user must be > 0, got {cpu_p95_per_user!r}")
    if mem_p99_per_user <= 0:
        raise ValueError(f"mem_p99_per_user must be > 0, got {mem_p99_per_user!r}")
    if not (0.0 < u_target <= 1.0):
        raise ValueError(f"u_target must be in (0, 1], got {u_target!r}")
    if user_count < 0 or peak_concurrent_users < 0:
        raise ValueError("user_count and peak_concurrent_users must be >= 0")

    vcpu = int(sku_spec.get("vcpu", 0))
    memory_gib = float(sku_spec.get("memoryGiB", 0.0))
    gpu_count = int(sku_spec.get("gpuCount", 0))
    gpu_vram_gib = float(sku_spec.get("gpuVramGiB", 0.0))
    grid_included_max_users = int(sku_spec.get("gridIncludedMaxUsers", 0))

    # §3.2 / G4: 32-vCPU cap applies strictly to CPU-only multi-session SKUs.
    if is_multisession and gpu_count == 0 and vcpu > CPU_MULTISESSION_MAX_VCPU:
        return {
            "valid": False,
            "sku": sku,
            "eliminatedRuleId": "cpu-multisession-32-vcpu-cap",
            "reason": (
                f"CPU-only multi-session SKU {sku} has {vcpu} vCPU > {CPU_MULTISESSION_MAX_VCPU} "
                "(allowlisted GPU SKUs are exempt)"
            ),
        }

    if memory_gib <= os_overhead_gib:
        return {
            "valid": False,
            "sku": sku,
            "eliminatedRuleId": None,
            "reason": f"memoryGiB ({memory_gib}) <= os_overhead_gib ({os_overhead_gib})",
        }

    if gpu_required:
        if gpu_count <= 0 or gpu_vram_gib <= 0 or vram_per_user_gib <= 0:
            return {
                "valid": False,
                "sku": sku,
                "eliminatedRuleId": None,
                "reason": "GPU required but SKU lacks sufficient GPU/VRAM or vram_per_user_gib <= 0",
            }
        if grid_included_max_users <= 0:
            return {
                "valid": False,
                "sku": sku,
                "eliminatedRuleId": "gpu-grid-25-user-cap",
                "reason": f"GPU required and gridIncludedMaxUsers ({grid_included_max_users}) <= 0",
            }

    if not is_multisession:
        max_sessions = 1
        bound_by = "personal-1to1"
        base_hosts = user_count
        storm_buffer = 0
        hosts = user_count
        caps = {"cpu": 1, "memory": 1}
        density_basis = c25_standing if c25_max_passing_sessions_per_vcpu is not None else "prior"
    else:
        usable_ram_gib = memory_gib - os_overhead_gib
        cpu_cap = math.floor((vcpu * u_target) / cpu_p95_per_user)
        mem_cap = math.floor((usable_ram_gib * u_target) / mem_p99_per_user)
        caps: dict[str, int] = {"cpu": cpu_cap, "memory": mem_cap}

        if gpu_required:
            vram_cap = math.floor(gpu_vram_gib / vram_per_user_gib)
            # gridIncludedMaxUsers is per VM (25), NOT 25 * gpuCount.
            if grid_included_max_users < vram_cap:
                caps["grid-entitlement"] = grid_included_max_users
            else:
                caps["gpu"] = vram_cap

        density_basis = "prior"
        if c25_max_passing_sessions_per_vcpu is not None:
            caps["c25-empirical"] = math.floor(vcpu * c25_max_passing_sessions_per_vcpu)
            density_basis = c25_standing if c25_standing in ("c25-pilot", "c25-replicated") else "c25-pilot"
        elif guidance_max_users_per_vcpu is not None:
            caps["guidance"] = math.floor(vcpu * guidance_max_users_per_vcpu)

        # Deterministic tie-break order on equal caps.
        priority = ("grid-entitlement", "gpu", "c25-empirical", "memory", "cpu", "guidance")
        bound_by = min(
            caps.keys(),
            key=lambda k: (caps[k], priority.index(k) if k in priority else len(priority)),
        )
        max_sessions = caps[bound_by]

        if max_sessions < 1:
            return {
                "valid": False,
                "sku": sku,
                "eliminatedRuleId": None,
                "reason": f"Computed max_sessions ({max_sessions}) < 1 (boundBy={bound_by})",
                "caps": caps,
            }

        if peak_concurrent_users == 0:
            base_hosts = 0
            storm_buffer = 0
            hosts = 0
        elif deployment_profile in ("poc", "single-host"):
            base_hosts = math.ceil(peak_concurrent_users / max_sessions)
            storm_buffer = 0
            hosts = max(1, base_hosts)
        else:
            base_hosts = math.ceil(peak_concurrent_users / max_sessions)
            storm_buffer = math.ceil(base_hosts * 0.10)
            hosts = max(2, base_hosts + max(storm_buffer, 1))

    pools_by_hosts = math.ceil(hosts / MAX_HOSTS_PER_POOL) if hosts > 0 else 0
    pools_by_sessions = (
        math.ceil(peak_concurrent_users / MAX_CONCURRENT_SESSIONS_PER_POOL)
        if peak_concurrent_users > 0
        else 0
    )
    pools_required = max(pools_by_hosts, pools_by_sessions)
    stamps_by_hosts = math.ceil(hosts / MAX_HOSTS_PER_STAMP) if hosts > 0 else 0
    stamps_by_users = math.ceil(user_count / MAX_USERS_PER_STAMP) if user_count > 0 else 0
    stamps_required = max(stamps_by_hosts, stamps_by_users)

    return {
        "valid": True,
        "sku": sku,
        "vcpu": vcpu,
        "memoryGiB": memory_gib,
        "usableRamGiB": round_usd(memory_gib - os_overhead_gib),
        "quotaFamily": sku_spec.get("quotaFamily", "unknown"),
        "gpuCount": gpu_count,
        "gridIncludedMaxUsers": grid_included_max_users,
        "caps": caps,
        "maxSessions": max_sessions,
        "boundBy": bound_by,
        "densityBasis": density_basis,
        "deploymentProfile": deployment_profile,
        "baseHosts": base_hosts,
        "stormBuffer": storm_buffer,
        "hosts": hosts,
        "totalVcpu": hosts * vcpu,
        "sharding": {
            "maxHostsPerPool": MAX_HOSTS_PER_POOL,
            "maxConcurrentSessionsPerPool": MAX_CONCURRENT_SESSIONS_PER_POOL,
            "maxHostsPerStamp": MAX_HOSTS_PER_STAMP,
            "maxUsersPerStamp": MAX_USERS_PER_STAMP,
            "poolsRequired": pools_required,
            "stampsRequired": stamps_required,
            "exceedsPoolHostCap": hosts > MAX_HOSTS_PER_POOL,
            "exceedsPoolSessionCap": peak_concurrent_users > MAX_CONCURRENT_SESSIONS_PER_POOL,
            "exceedsStampCap": (hosts > MAX_HOSTS_PER_STAMP) or (user_count > MAX_USERS_PER_STAMP),
        },
    }


def size_profile_storage(
    *,
    user_count: int,
    peak_concurrent_users: int,
    profile_p95_gib: float,
    steady_iops_p95: float,
    storm_iops_p95: float,
    share_cap_gib: int = FILES_V1_MAX_POOL_GIB,
    storm_arrival_factor: float = 1.0,
) -> dict[str, Any]:
    """Compute profile capacity (1.25x ONCE, G7) and peak/blended IOPS (G1)."""
    if user_count < 0 or peak_concurrent_users < 0:
        raise ValueError("user_count and peak_concurrent_users must be >= 0")
    if profile_p95_gib < 0 or steady_iops_p95 < 0 or storm_iops_p95 < 0:
        raise ValueError("profile_p95_gib, steady_iops_p95, and storm_iops_p95 must be >= 0")
    if share_cap_gib <= 0:
        raise ValueError("share_cap_gib must be > 0")
    if not (0.0 < storm_arrival_factor <= 1.0):
        raise ValueError("storm_arrival_factor must be in (0, 1]")

    required_gib = math.ceil(user_count * profile_p95_gib * PROFILE_PACKING_FACTOR)
    share_count = math.ceil(required_gib / share_cap_gib) if required_gib > 0 else 0
    peak_storm_iops = math.ceil(peak_concurrent_users * storm_iops_p95 * storm_arrival_factor)
    # Blended average retained for observability; Provisioned v2 bills provisioned peak IOPS.
    monthly_avg_iops = peak_concurrent_users * (0.75 * steady_iops_p95 + 0.25 * storm_iops_p95)

    return {
        "requiredGiB": required_gib,
        "packingFactorApplied": PROFILE_PACKING_FACTOR,
        "shareCount": share_count,
        "shareCapGiB": share_cap_gib,
        "peakStormIops": peak_storm_iops,
        "monthlyAvgIops": round_usd(monthly_avg_iops),
    }


def _eval_files_v1(
    required_gib: int,
    peak_storm_iops: int,
    tier_data: dict[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(tier_data, dict):
        return {"tier": "filesPremiumV1", "feasible": False, "status": "unavailable", "monthlyCostUsd": None}
    gib_rate, err = resolve_meter(tier_data["gibMonthUsd"]) if "gibMonthUsd" in tier_data else (None, "unavailable")
    if gib_rate is None:
        return {"tier": "filesPremiumV1", "feasible": False, "status": err or "unavailable", "monthlyCostUsd": None}

    min_gib = int(tier_data.get("minGiB", FILES_V1_MIN_GIB))
    max_share_iops = int(tier_data.get("maxShareIops", FILES_V1_MAX_SHARE_IOPS))
    pack_iops = int(tier_data.get("packIops", FILES_V1_PACK_IOPS))
    max_pool_gib = int(tier_data.get("maxPoolGiB", FILES_V1_MAX_POOL_GIB))

    base_gib = max(required_gib, min_gib)
    shares_by_cap = math.ceil(base_gib / max_pool_gib) if required_gib > 0 else 1
    shares_by_iops = math.ceil(peak_storm_iops / pack_iops) if peak_storm_iops > 0 else 1
    shares_required = max(1, shares_by_cap, shares_by_iops)
    billable_gib = max(required_gib, shares_required * min_gib)
    floor_gib = max(0, billable_gib - required_gib)

    monthly_cost = round_usd(Decimal(billable_gib) * Decimal(str(gib_rate)))
    floor_delta = round_usd(Decimal(floor_gib) * Decimal(str(gib_rate)))
    return {
        "tier": "filesPremiumV1",
        "feasible": True,
        "status": "priced",
        "billableGiB": billable_gib,
        "minGiB": min_gib,
        "floorDeltaUsd": floor_delta,
        "maxIops": shares_required * max_share_iops,
        "packIopsCeiling": shares_required * pack_iops,
        "sharesRequired": shares_required,
        "monthlyCostUsd": monthly_cost,
    }


def _eval_files_v2(
    tier_name: str,
    required_gib: int,
    peak_storm_iops: int,
    monthly_avg_iops: float,
    tier_data: dict[str, Any] | None,
    *,
    max_share_iops: int,
    max_throughput_mibps: int | None,
    throughput_mibps: float | None,
    hours_per_month: int,
    allow_sharding: bool = True,
    smb_metadata_caching: bool | None = None,
) -> dict[str, Any]:
    if not isinstance(tier_data, dict):
        return {"tier": tier_name, "feasible": False, "status": "unavailable", "monthlyCostUsd": None}

    gib_hr, e1 = resolve_meter(tier_data["gibHourUsd"]) if "gibHourUsd" in tier_data else (None, "unavailable")
    iops_hr, e2 = resolve_meter(tier_data["iopsHourUsd"]) if "iopsHourUsd" in tier_data else (None, "unavailable")
    tp_hr, e3 = resolve_meter(tier_data["throughputMibpsHourUsd"]) if "throughputMibpsHourUsd" in tier_data else (None, "unavailable")
    if gib_hr is None or iops_hr is None or tp_hr is None:
        return {
            "tier": tier_name,
            "feasible": False,
            "status": e1 or e2 or e3 or "unavailable",
            "monthlyCostUsd": None,
        }

    min_gib = int(tier_data.get("minGiB", FILES_V2_MIN_GIB))
    max_pool_gib = int(tier_data.get("maxPoolGiB", FILES_V2_MAX_SHARE_GIB))
    tier_kind = "hdd" if "hdd" in tier_name.lower() else "ssd"
    min_iops = FILES_V2_HDD_MIN_IOPS if tier_kind == "hdd" else FILES_V2_SSD_MIN_IOPS
    min_tp = FILES_V2_HDD_MIN_THROUGHPUT_MIBPS if tier_kind == "hdd" else FILES_V2_SSD_MIN_THROUGHPUT_MIBPS

    # Derive conservative throughput prior (16 KiB avg IO, 60 MiB/s floor) when omitted.
    throughput_prior_applied = throughput_mibps is None
    req_tp = (
        round_usd(max(60.0, peak_storm_iops * 16.0 / 1024.0))
        if throughput_prior_applied
        else float(throughput_mibps)
    )

    if not allow_sharding:
        if peak_storm_iops > max_share_iops:
            return {
                "tier": tier_name,
                "feasible": False,
                "status": "iops-ceiling-exceeded",
                "reason": f"peak_storm_iops ({peak_storm_iops}) > ceiling ({max_share_iops})",
                "maxIops": max_share_iops,
                "monthlyCostUsd": None,
            }
        if max_throughput_mibps is not None and req_tp > max_throughput_mibps:
            return {
                "tier": tier_name,
                "feasible": False,
                "status": "throughput-ceiling-exceeded",
                "reason": f"throughput_mibps ({req_tp}) > ceiling ({max_throughput_mibps})",
                "maxIops": max_share_iops,
                "monthlyCostUsd": None,
            }
        shares_required = 1
    else:
        shares_by_cap = math.ceil(max(required_gib, min_gib) / max_pool_gib) if required_gib > 0 else 1
        shares_by_iops = math.ceil(peak_storm_iops / max_share_iops) if peak_storm_iops > 0 else 1
        shares_by_tp = (
            math.ceil(req_tp / max_throughput_mibps)
            if (max_throughput_mibps is not None and req_tp > 0)
            else 1
        )
        shares_required = max(1, shares_by_cap, shares_by_iops, shares_by_tp)

    iops_per_share = max(min_iops, math.ceil(peak_storm_iops / shares_required))
    tp_per_share = max(min_tp, math.ceil(req_tp / shares_required))
    guardrail_gib_per_share = files_v2_guardrail_min_gib(
        tier_kind, iops_per_share, tp_per_share, min_gib=min_gib
    )
    billable_gib = max(required_gib, shares_required * guardrail_gib_per_share)
    floor_gib = max(0, billable_gib - required_gib)
    hrs = Decimal(hours_per_month)  # Strictly 730 for annualized TCO, never 744.

    # Provisioned v2 bills provisioned IOPS and throughput hourly, not consumed averages.
    provisioned_iops = max(float(shares_required * min_iops), float(peak_storm_iops))
    provisioned_tp = max(float(shares_required * min_tp), float(req_tp))

    free_iops = (
        shares_required * float(tier_data.get("freeIopsBase", 0))
        + float(tier_data.get("freeIopsPerGiB", 0)) * billable_gib
    )
    billable_iops = max(0.0, provisioned_iops - free_iops)

    free_tp = (
        shares_required * float(tier_data.get("freeThroughputBaseMibps", 0))
        + float(tier_data.get("freeThroughputPerGiBMibps", 0)) * billable_gib
    )
    billable_tp = max(0.0, provisioned_tp - free_tp)

    cap_usd = Decimal(billable_gib) * Decimal(str(gib_hr)) * hrs
    iops_usd = Decimal(str(billable_iops)) * Decimal(str(iops_hr)) * hrs
    tp_usd = Decimal(str(billable_tp)) * Decimal(str(tp_hr)) * hrs
    floor_delta = round_usd(Decimal(floor_gib) * Decimal(str(gib_hr)) * hrs)

    result: dict[str, Any] = {
        "tier": tier_name,
        "feasible": True,
        "status": "priced",
        "billableGiB": billable_gib,
        "minGiB": min_gib,
        "floorDeltaUsd": floor_delta,
        "maxIops": shares_required * max_share_iops,
        "sharesRequired": shares_required,
        "hoursPerMonthBasis": hours_per_month,
        "monthlyCostUsd": round_usd(cap_usd + iops_usd + tp_usd),
    }
    return result


def _is_hourly_meter(meter_obj: Any) -> bool:
    return isinstance(meter_obj, dict) and (
        meter_obj.get("priceSemantics") == "hourly"
        or meter_obj.get("billingUnit") == "perHour"
    )


def _eval_anf(
    required_gib: int,
    anf_data: dict[str, Any] | None,
    *,
    anf_tier: str = "standard",
    prefer_federal_anf_floor: bool = False,
    hours_per_month: int = 730,
) -> dict[str, Any]:
    if not isinstance(anf_data, dict) or anf_tier not in anf_data:
        return {"tier": f"anf:{anf_tier}", "feasible": False, "status": "unavailable", "monthlyCostUsd": None}
    meter_obj = anf_data[anf_tier]
    gib_rate, err = resolve_meter(meter_obj)
    if gib_rate is None:
        return {"tier": f"anf:{anf_tier}", "feasible": False, "status": err or "unavailable", "monthlyCostUsd": None}

    is_hourly = _is_hourly_meter(meter_obj)
    monthly_gib_rate = (
        Decimal(str(gib_rate)) * Decimal(hours_per_month)
        if is_hourly
        else Decimal(str(gib_rate))
    )

    learn_min_tib = int(anf_data.get("learnMinPoolTiB", ANF_LEARN_MIN_POOL_TIB))
    fed_min_tib = int(anf_data.get("federalAvdTemplateFloorTiB", ANF_FEDERAL_AVD_TEMPLATE_FLOOR_TIB))
    min_gib = (fed_min_tib if prefer_federal_anf_floor else learn_min_tib) * GIB_PER_TIB
    billable_gib = max(required_gib, min_gib)
    floor_gib = max(0, billable_gib - required_gib)
    out_anf: dict[str, Any] = {
        "tier": f"anf:{anf_tier}",
        "feasible": True,
        "status": "priced",
        "billableGiB": billable_gib,
        "minGiB": min_gib,
        "learnMinPoolTiB": learn_min_tib,
        "federalAvdTemplateFloorTiB": fed_min_tib,
        "floorDeltaUsd": round_usd(Decimal(floor_gib) * monthly_gib_rate),
        "maxIops": None,
        "sharesRequired": 1,
        "monthlyCostUsd": round_usd(Decimal(billable_gib) * monthly_gib_rate),
    }
    if is_hourly:
        out_anf["hoursPerMonthBasis"] = hours_per_month
    return out_anf


def select_storage_tier(
    required_gib: int,
    peak_storm_iops: int,
    monthly_avg_iops: float,
    region_profile_storage: dict[str, Any],
    *,
    throughput_mibps: float | None = None,
    redundancy: str = "LRS",
    prefer_federal_anf_floor: bool = False,
    hours_per_month: int = 730,
    smb_metadata_caching: bool = False,
    allow_sharding: bool = True,
) -> dict[str, Any]:
    """Compare Files v1, Provisioned v2 SSD/HDD, and ANF against capacity and storm IOPS."""
    suffix = "Zrs" if redundancy.upper() == "ZRS" else "Lrs"
    ssd_iops_ceiling = (
        FILES_V2_SSD_MAX_IOPS if smb_metadata_caching else FILES_V2_SSD_UNCACHED_META_IOPS
    )
    candidates = [
        _eval_files_v1(
            required_gib,
            peak_storm_iops,
            region_profile_storage.get(f"filesPremiumV1{suffix}"),
        ),
        _eval_files_v2(
            "filesProvisionedV2Ssd",
            required_gib,
            peak_storm_iops,
            monthly_avg_iops,
            region_profile_storage.get(f"filesProvisionedV2Ssd{suffix}"),
            max_share_iops=ssd_iops_ceiling,
            max_throughput_mibps=FILES_V2_SSD_MAX_THROUGHPUT_MIBPS,
            throughput_mibps=throughput_mibps,
            hours_per_month=hours_per_month,
            allow_sharding=allow_sharding,
            smb_metadata_caching=smb_metadata_caching,
        ),
        _eval_files_v2(
            "filesProvisionedV2Hdd",
            required_gib,
            peak_storm_iops,
            monthly_avg_iops,
            region_profile_storage.get(f"filesProvisionedV2Hdd{suffix}"),
            max_share_iops=FILES_V2_HDD_MAX_IOPS,
            max_throughput_mibps=FILES_V2_HDD_MAX_THROUGHPUT_MIBPS,
            throughput_mibps=throughput_mibps,
            hours_per_month=hours_per_month,
            allow_sharding=allow_sharding,
        ),
        _eval_anf(
            required_gib,
            region_profile_storage.get("anf"),
            anf_tier="standard",
            prefer_federal_anf_floor=prefer_federal_anf_floor,
            hours_per_month=hours_per_month,
        ),
    ]

    feasible = [c for c in candidates if c.get("feasible") and c.get("monthlyCostUsd") is not None]
    selected = min(feasible, key=lambda c: (c["monthlyCostUsd"], c["tier"])) if feasible else None

    return {
        "selected": selected,
        "evaluatedTiers": candidates,
        "bindingStormIops": peak_storm_iops,
        "hoursPerMonthBasis": hours_per_month,
    }


def select_os_disk(
    sku_spec: dict[str, Any],
    cloud_env: str,
    *,
    is_pooled: bool = True,
    session_host_config_enabled: bool = False,
    os_image_gib: int = 128,
    preferred_managed_sku: str = "P10_LRS",
    gcc_topology: str = "gcc-fedramp",
) -> dict[str, Any]:
    """Select Ephemeral OS disk (Commercial pooled + SHC + eligible only) or Managed disk."""
    mapping = map_cloud_environment(cloud_env, gcc_topology=gcc_topology)
    is_usgov = mapping["pricingCloudKey"] == "usgov" or mapping["cloudEnvironment"] != "commercial"
    temp_gib = int(sku_spec.get("tempDiskGiB", 0))
    cache_gib = int(sku_spec.get("cacheDiskGiB", 0))
    fits = max(temp_gib, cache_gib) >= os_image_gib
    eligible = bool(sku_spec.get("ephemeralOsEligible", False))

    if (not is_usgov) and is_pooled and session_host_config_enabled and eligible and fits:
        return {
            "diskType": "ephemeral",
            "sku": "Ephemeral",
            "osImageGiB": os_image_gib,
            "persistent24x7Billing": False,
            "notes": (
                "Ephemeral VMs delete/re-image rather than stop-deallocate; disclose "
                "automatedHostPool.bicep CMK/HSM and KeepOne orphan-host billing."
            ),
        }

    return {
        "diskType": "managed",
        "sku": preferred_managed_sku,
        "osImageGiB": os_image_gib,
        "persistent24x7Billing": True,
        "ephemeralRejectedReason": (
            "usgov-unsupported"
            if is_usgov
            else (
                "not-pooled"
                if not is_pooled
                else (
                    "session-host-config-disabled"
                    if not session_host_config_enabled
                    else ("sku-ineligible" if not eligible else "disk-does-not-fit")
                )
            )
        ),
    }


def aggregate_regional_quota(
    demands: list[dict[str, Any]],
    quota_limits: dict[tuple[str, str, str], dict[str, int]] | None = None,
) -> dict[str, Any]:
    """Aggregate vCPU demand estate-wide per (subscription, region, quotaFamily)."""
    totals: dict[tuple[str, str, str], int] = {}
    for entry in demands:
        key = (
            str(entry.get("subscription", "default")),
            str(entry.get("region", "unknown")),
            str(entry.get("quotaFamily", "unknown")),
        )
        vcpu = int(entry.get("vcpu", 0))
        totals[key] = totals.get(key, 0) + vcpu

    breakdown: list[dict[str, Any]] = []
    worst_rank = 0
    rank_to_status = {0: "available", 1: "constrained", 2: "quota-exceeded", 3: "unknown"}

    if not totals:
        return {"regionalCapacityStatus": "unknown", "families": []}

    for key in sorted(totals.keys()):
        needed = totals[key]
        limit_info = quota_limits.get(key) if quota_limits else None
        if not limit_info or "limit" not in limit_info:
            status = "unknown"
            rank = 3
            remaining = None
            limit_val = None
            used_val = None
        else:
            limit_val = int(limit_info["limit"])
            used_val = int(limit_info.get("used", 0))
            total_projected = used_val + needed
            remaining = limit_val - total_projected
            if total_projected > limit_val:
                status = "quota-exceeded"
                rank = 2
            elif limit_val > 0 and (total_projected / limit_val) >= 0.85:
                status = "constrained"
                rank = 1
            else:
                status = "available"
                rank = 0

        worst_rank = max(worst_rank, rank)
        breakdown.append(
            {
                "subscription": key[0],
                "region": key[1],
                "quotaFamily": key[2],
                "requestedVcpu": needed,
                "usedVcpu": used_val,
                "limitVcpu": limit_val,
                "remainingVcpu": remaining,
                "status": status,
            }
        )

    return {
        "regionalCapacityStatus": rank_to_status[worst_rank],
        "families": breakdown,
    }
