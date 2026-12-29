"""Full-stack layered TCO, 5-model commitment math, Layer C FOR presets, and unit-hour metric.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §4.2, §4.3, §4.3.1, and §4.4.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from .canonical import add_usd, round_unit_hour, round_usd
from .pricing import (
    HOURS_PER_MONTH_ANNUALIZED,
    resolve_meter,
    ri_hourly_from_total,
)

FOR_PRESETS = (
    "none",
    "nz_clean",
    "nz_clean_with_jit_dr",
    "ent_std_q3_floor",
    "ent_std_q4_e5",
    "ent_full_q4_e5_anf",
    "nz_leaked",
)

NZ_CLEAN_BASELINE_USD = Decimal("1.70")
NZ_JIT_DR_ADDON_USD = Decimal("5.00")
DEFAULT_DEFENDER_P2_HOURLY = Decimal("0.02")
LA_FREE_GRANT_GB_MONTH = 5
GIB_PER_TIB = 1024


def compute_five_models(
    vm_spec: dict[str, Any],
    total_hosts: int,
    active_host_hours: float,
    *,
    ahub_eligible_attested: bool = False,
    min_active_hosts: int = 0,
    hours_per_month: int = HOURS_PER_MONTH_ANNUALIZED,
) -> dict[str, Any]:
    """Compute PAYG, SP 1Y/3Y, RI 1Y/3Y, break-even utilization, RI trap, and partial floor."""
    ahb_val, ahb_status = (
        resolve_meter(vm_spec["ahbHourly"]) if "ahbHourly" in vm_spec else (None, "unavailable")
    )
    win_val, win_status = (
        resolve_meter(vm_spec["windowsPaygHourly"])
        if "windowsPaygHourly" in vm_spec
        else (None, "unavailable")
    )

    compute_meter_name = "ahbHourly" if ahub_eligible_attested else "windowsPaygHourly"
    active_payg_hourly = ahb_val if ahub_eligible_attested else win_val
    active_payg_status = ahb_status if ahub_eligible_attested else win_status

    total_host_hours = float(total_hosts * hours_per_month)
    duty_cycle_pct = (
        (active_host_hours / total_host_hours) * 100.0 if total_host_hours > 0 else 0.0
    )

    if active_payg_hourly is None:
        unavailable_row = {
            "status": active_payg_status or "unavailable",
            "reason": f"missing-{compute_meter_name}",
            "monthlyUsd": None,
            "annualUsd": None,
        }
        return {
            "computeMeterName": compute_meter_name,
            "ahubEligibleAttested": ahub_eligible_attested,
            "autoscaleDutyCyclePct": round_usd(duty_cycle_pct),
            "models": {
                "payg": unavailable_row,
                "sp1y": unavailable_row,
                "sp3y": unavailable_row,
                "ri1y": unavailable_row,
                "ri3y": unavailable_row,
            },
        }

    payg_monthly = round_usd(Decimal(str(active_host_hours)) * Decimal(str(active_payg_hourly)))
    models: dict[str, Any] = {
        "payg": {
            "status": "priced",
            "computeMeterName": compute_meter_name,
            "effectiveHourlyUsd": round_unit_hour(active_payg_hourly),
            "monthlyUsd": payg_monthly,
            "annualUsd": round_usd(Decimal(str(payg_monthly)) * Decimal(12)),
        }
    }

    windows_delta = (
        Decimal(0)
        if ahub_eligible_attested
        else (
            Decimal(str(win_val)) - Decimal(str(ahb_val))
            if (win_val is not None and ahb_val is not None)
            else None
        )
    )

    def _build_commitment_row(
        meter_key: str,
        *,
        ri_years: int | None = None,
    ) -> dict[str, Any]:
        if meter_key not in vm_spec:
            return {
                "status": "unavailable",
                "reason": f"missing-{meter_key}",
                "monthlyUsd": None,
                "annualUsd": None,
            }
        raw_val, raw_status = resolve_meter(vm_spec[meter_key])
        if raw_val is None:
            return {
                "status": raw_status or "unavailable",
                "reason": f"{meter_key}-{raw_status}",
                "monthlyUsd": None,
                "annualUsd": None,
            }
        if not ahub_eligible_attested and windows_delta is None:
            return {
                "status": ahb_status or "unavailable",
                "reason": "missing-ahbHourly-for-windows-delta",
                "monthlyUsd": None,
                "annualUsd": None,
            }
        if not ahub_eligible_attested and windows_delta < Decimal(0):
            return {
                "status": "unavailable",
                "reason": "rate-inversion",
                "monthlyUsd": None,
                "annualUsd": None,
            }

        commitment_hourly = (
            ri_hourly_from_total(raw_val, ri_years) if ri_years is not None else raw_val
        )
        comm_dec = Decimal(str(commitment_hourly))
        commitment_base = Decimal(total_hosts) * Decimal(hours_per_month) * comm_dec
        delta_charge = (
            Decimal(0)
            if ahub_eligible_attested
            else windows_delta * Decimal(str(active_host_hours))
        )
        monthly = round_usd(commitment_base + delta_charge)

        if ahb_val is not None and ahb_val > 0:
            break_even_pct = round_usd((comm_dec / Decimal(str(ahb_val))) * Decimal(100))
            ri_trap = duty_cycle_pct < float(break_even_pct)
        else:
            break_even_pct = None
            ri_trap = False

        floor_hours = Decimal(min_active_hosts) * Decimal(hours_per_month)
        active_hours_dec = Decimal(str(active_host_hours))
        floor_active_hours = min(active_hours_dec, floor_hours)
        partial_windows_delta = (
            Decimal(0) if ahub_eligible_attested else windows_delta * floor_active_hours
        )
        partial_base = floor_hours * comm_dec + partial_windows_delta
        burst_hours = max(Decimal(0), active_hours_dec - floor_hours)
        partial_burst = burst_hours * Decimal(str(active_payg_hourly))
        partial_monthly = round_usd(partial_base + partial_burst)

        return {
            "status": "priced",
            "computeMeterName": compute_meter_name,
            "commitmentHourlyUsd": round_unit_hour(commitment_hourly),
            "monthlyUsd": monthly,
            "annualUsd": round_usd(Decimal(str(monthly)) * Decimal(12)),
            "breakEvenUtilizationPct": break_even_pct,
            "riTrapDetected": ri_trap,
            "partialMinActiveCommitmentMonthlyUsd": partial_monthly,
        }

    models["sp1y"] = _build_commitment_row("sp1yHourly")
    models["sp3y"] = _build_commitment_row("sp3yHourly")
    models["ri1y"] = _build_commitment_row("ri1yTotal", ri_years=1)
    models["ri3y"] = _build_commitment_row("ri3yTotal", ri_years=3)

    return {
        "computeMeterName": compute_meter_name,
        "ahubEligibleAttested": ahub_eligible_attested,
        "autoscaleDutyCyclePct": round_usd(duty_cycle_pct),
        "models": models,
    }


def _resolve_standing_meter(
    ns: dict[str, Any],
    key: str,
    missing: list[str],
) -> Decimal | None:
    if key not in ns:
        missing.append(key)
        return None
    val, _status = resolve_meter(ns[key])
    if val is None:
        missing.append(key)
        return None
    return Decimal(str(val))


def compute_for_standing_landing_zone(
    preset: str,
    region_data: dict[str, Any],
    *,
    total_estate_hosts: int,
    active_host_hours: float | None = None,
    is_reused_workspace: bool = False,
    default_routing: str = "default",
    anf_floor_gib: int = 4 * GIB_PER_TIB,
    allocated_anf_gib: int = 0,
    hours_per_month: int = HOURS_PER_MONTH_ANNUALIZED,
) -> dict[str, Any]:
    """Compute Layer C T4 FOR standing infrastructure at landing-zone/estate scope only."""
    if preset not in FOR_PRESETS:
        raise ValueError(f"Unsupported FOR preset: {preset!r} (expected one of {FOR_PRESETS})")

    base_out: dict[str, Any] = {
        "preset": preset,
        "scope": "landing-zone-estate",
        "isReusedWorkspace": is_reused_workspace,
        "nonApplesToApplesVsW365": preset == "none",
    }

    if preset == "none":
        return {
            **base_out,
            "status": "priced",
            "monthlyUsd": 0.0,
            "components": {},
            "missingMeters": [],
        }

    if preset == "nz_clean":
        return {
            **base_out,
            "status": "priced",
            "monthlyUsd": round_usd(NZ_CLEAN_BASELINE_USD),
            "components": {"entraMinimalStanding": round_usd(NZ_CLEAN_BASELINE_USD)},
            "missingMeters": [],
        }

    if preset == "nz_clean_with_jit_dr":
        total = NZ_CLEAN_BASELINE_USD + NZ_JIT_DR_ADDON_USD
        return {
            **base_out,
            "status": "priced",
            "monthlyUsd": round_usd(total),
            "components": {
                "entraMinimalStanding": round_usd(NZ_CLEAN_BASELINE_USD),
                "jitRecoveryBaseline": round_usd(NZ_JIT_DR_ADDON_USD),
            },
            "missingMeters": [],
        }

    ns = region_data.get("networkAndStanding", {}) if isinstance(region_data, dict) else {}
    hrs = Decimal(hours_per_month)
    node_hours = Decimal(
        str(
            active_host_hours
            if active_host_hours is not None
            else total_estate_hosts * hours_per_month
        )
    )
    missing: list[str] = []
    components: dict[str, float] = {}
    total_dec = Decimal(0)

    la_grant = 0 if is_reused_workspace else LA_FREE_GRANT_GB_MONTH

    if preset == "nz_leaked":
        pe_hr = _resolve_standing_meter(ns, "privateEndpointHourly", missing)
        nat_hr = _resolve_standing_meter(ns, "natGatewayHourly", missing)
        pip_hr = _resolve_standing_meter(ns, "publicIpStaticHourly", missing)
        la_gb = _resolve_standing_meter(ns, "logAnalyticsIngestionPerGb", missing)
        if missing:
            return {
                **base_out,
                "status": "unavailable",
                "monthlyUsd": None,
                "components": {},
                "missingMeters": missing,
            }
        pe_cost = Decimal(4) * hrs * pe_hr
        nat_cost = hrs * nat_hr
        pip_cost = hrs * pip_hr
        billable_gb = Decimal(max(0, 15 - la_grant))
        log_cost = billable_gb * la_gb
        fixed_misc = NZ_CLEAN_BASELINE_USD
        components["privateEndpoints"] = round_usd(pe_cost)
        components["natGateway"] = round_usd(nat_cost)
        components["publicIpStatic"] = round_usd(pip_cost)
        components["logAnalytics"] = round_usd(log_cost)
        components["fixedMiscBase"] = round_usd(fixed_misc)
        total_dec = pe_cost + nat_cost + pip_cost + log_cost + fixed_misc
        return {
            **base_out,
            "status": "priced",
            "sentinelIncluded": False,
            "fixedMiscMonthlyUsd": round_usd(fixed_misc),
            "monthlyUsd": round_usd(total_dec),
            "billableLogGb": int(billable_gb),
            "components": components,
            "missingMeters": [],
        }

    # Enterprise presets: ent_std_q3_floor, ent_std_q4_e5, ent_full_q4_e5_anf.
    fw_key = "firewallPremiumHourly" if preset == "ent_full_q4_e5_anf" else "firewallStandardHourly"
    fw_hr = _resolve_standing_meter(ns, fw_key, missing)
    pe_hr = _resolve_standing_meter(ns, "privateEndpointHourly", missing)
    dns_mo = _resolve_standing_meter(ns, "privateDnsZoneMonthly", missing)
    bastion_hr = _resolve_standing_meter(ns, "bastionStandardHourly", missing)
    la_gb = _resolve_standing_meter(ns, "logAnalyticsIngestionPerGb", missing)
    sent_gb = _resolve_standing_meter(ns, "sentinelIngestionPerGb", missing)

    # Defender rate resolved strictly via canonical catalog keys (no hardcoded fallback).
    if preset == "ent_std_q3_floor":
        def_hr = _resolve_standing_meter(ns, "defenderForServersHourly", missing)
    else:
        def_hr = _resolve_standing_meter(ns, "defenderForServersP2MdatpHourly", missing)

    nat_hr: Decimal | None = None
    pip_hr: Decimal | None = None
    if default_routing == "nat":
        nat_hr = _resolve_standing_meter(ns, "natGatewayHourly", missing)
        pip_hr = _resolve_standing_meter(ns, "publicIpStaticHourly", missing)

    anf_gib_rate: Decimal | None = None
    anf_is_hourly = False
    if preset == "ent_full_q4_e5_anf":
        anf_obj = region_data.get("profileStorage", {}).get("anf", {}) if isinstance(region_data, dict) else {}
        if isinstance(anf_obj, dict) and "standard" in anf_obj:
            anf_meter = anf_obj["standard"]
            rate_val, _st = resolve_meter(anf_meter)
            if rate_val is None:
                missing.append("anf.standard")
            else:
                anf_gib_rate = Decimal(str(rate_val))
                anf_is_hourly = isinstance(anf_meter, dict) and (
                    anf_meter.get("priceSemantics") == "hourly"
                    or anf_meter.get("billingUnit") == "perHour"
                )
        else:
            missing.append("anf.standard")

    if missing:
        return {
            **base_out,
            "status": "unavailable",
            "monthlyUsd": None,
            "components": {},
            "missingMeters": missing,
        }

    fw_cost = hrs * fw_hr
    pe_cost = Decimal(5) * hrs * pe_hr
    dns_cost = Decimal(3) * dns_mo
    bastion_cost = hrs * bastion_hr
    def_cost = node_hours * def_hr
    billable_gb = Decimal(max(0, total_estate_hosts - la_grant))
    log_cost = billable_gb * (la_gb + sent_gb)

    components["firewall"] = round_usd(fw_cost)
    components["privateEndpoints"] = round_usd(pe_cost)
    components["privateDnsZones"] = round_usd(dns_cost)
    components["bastion"] = round_usd(bastion_cost)
    components["defenderForServers"] = round_usd(def_cost)
    components["logAnalyticsAndSentinel"] = round_usd(log_cost)
    total_dec = fw_cost + pe_cost + dns_cost + bastion_cost + def_cost + log_cost

    if nat_hr is not None:
        nat_cost = hrs * nat_hr
        components["natGateway"] = round_usd(nat_cost)
        total_dec += nat_cost
    if pip_hr is not None:
        pip_cost = hrs * pip_hr
        components["publicIpStatic"] = round_usd(pip_cost)
        total_dec += pip_cost

    if anf_gib_rate is not None:
        unused_anf_floor_gib = max(0, anf_floor_gib - max(0, int(allocated_anf_gib)))
        anf_cost = (
            Decimal(unused_anf_floor_gib) * anf_gib_rate * hrs
            if anf_is_hourly
            else Decimal(unused_anf_floor_gib) * anf_gib_rate
        )
        components["anfPoolFloor"] = round_usd(anf_cost)
        total_dec += anf_cost

    return {
        **base_out,
        "status": "priced",
        "monthlyUsd": round_usd(total_dec),
        "billableLogGb": int(billable_gb),
        "components": components,
        "missingMeters": [],
    }


def compute_layer_b_storage(
    *,
    os_disk_selection: dict[str, Any],
    total_hosts: int,
    os_disks_monthly: dict[str, Any],
    selected_storage_tier: dict[str, Any] | None,
    backup_monthly_usd: float = 0.0,
) -> dict[str, Any]:
    """Compute Layer B (OS disk 24x7 if managed, profile storage + floor delta, backup)."""
    if os_disk_selection.get("diskType") == "ephemeral":
        os_disk_monthly = 0.0
        os_disk_status = "priced"
    else:
        sku = os_disk_selection.get("sku", "P10_LRS")
        if sku in os_disks_monthly:
            disk_rate, err = resolve_meter(os_disks_monthly[sku])
            if disk_rate is None:
                os_disk_monthly = None
                os_disk_status = err or "unavailable"
            else:
                os_disk_monthly = round_usd(Decimal(total_hosts) * Decimal(str(disk_rate)))
                os_disk_status = "priced"
        else:
            os_disk_monthly = None
            os_disk_status = "unavailable"

    if selected_storage_tier and selected_storage_tier.get("status") == "priced":
        profile_monthly = round_usd(selected_storage_tier["monthlyCostUsd"])
        profile_floor = round_usd(selected_storage_tier.get("floorDeltaUsd", 0.0))
        profile_status = "priced"
    else:
        profile_monthly = None
        profile_floor = 0.0
        profile_status = selected_storage_tier.get("status", "unavailable") if selected_storage_tier else "unavailable"

    return {
        "osDiskMonthlyUsd": os_disk_monthly,
        "osDiskStatus": os_disk_status,
        "profileStorageMonthlyUsd": profile_monthly,
        "profileStorageFloorUsd": profile_floor,
        "profileStorageStatus": profile_status,
        "backupMonthlyUsd": round_usd(backup_monthly_usd),
    }


def compute_layer_d(
    *,
    user_count: int = 0,
    licensing_delta_per_user_monthly: float = 0.0,
    external_user_access_tier: str | None = None,
    cloud_env: str = "commercial",
    is_client_os: bool = True,
    region_external_rates: dict[str, Any] | None = None,
    dual_run_one_time_usd: float = 0.0,
    physical_pc_baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute optional Layer D items (dualRunOneTime excluded from recurring MonthlyTCO)."""
    licensing_monthly = round_usd(Decimal(user_count) * Decimal(str(licensing_delta_per_user_monthly)))

    external_usd = 0.0
    external_status = "not-applicable"
    external_warning: str | None = None
    if external_user_access_tier in ("appsOnly", "desktopsAndApps"):
        if cloud_env != "commercial" or not is_client_os:
            external_status = "unavailable"
            external_usd = None
        else:
            rates = region_external_rates or {
                "appsOnly": {"value": 5.50},
                "desktopsAndApps": {"value": 10.00},
            }
            if external_user_access_tier in rates:
                val, st = resolve_meter(rates[external_user_access_tier])
                if val is None:
                    external_usd = None
                    external_status = st or "unavailable"
                else:
                    external_usd = round_usd(Decimal(user_count) * Decimal(str(val)))
                    external_status = "priced"
                    external_warning = (
                        "Isolate external per-user access in a separate subscription or "
                        "licensed internal users will be double-charged."
                    )
            else:
                external_usd = None
                external_status = "unavailable"

    pc_monthly = 0.0
    if physical_pc_baseline:
        dev = Decimal(str(physical_pc_baseline.get("deviceCostUsd", 0.0)))
        acc = Decimal(str(physical_pc_baseline.get("accessoriesUsd", 0.0)))
        refresh_mo = int(physical_pc_baseline.get("refreshMonths", 48))
        support = Decimal(str(physical_pc_baseline.get("supportMonthlyUsd", 0.0)))
        if refresh_mo <= 0:
            raise ValueError("physical_pc_baseline.refreshMonths must be > 0")
        per_pc = ((dev + acc) / Decimal(refresh_mo)) + support
        pc_monthly = round_usd(per_pc * Decimal(max(1, user_count) if user_count > 0 else 1))

    return {
        "licensingDelta": licensing_monthly,
        "externalUserAccess": external_usd,
        "externalUserAccessStatus": external_status,
        "externalUserAccessWarning": external_warning,
        "dualRunOneTime": round_usd(dual_run_one_time_usd),
        "physicalPcBaseline": pc_monthly,
    }


def compute_cost_per_user_hour(
    recurring_monthly_tco: float | None,
    user_count: int,
    active_hours_per_user_month: float,
    *,
    is_ux_validated: bool = False,
) -> dict[str, Any]:
    """Compute costPerGoodUserHour (Tier 2/3) or costPerModeledUserHour (Tier 1 prior)."""
    metric_name = "costPerGoodUserHour" if is_ux_validated else "costPerModeledUserHour"
    if recurring_monthly_tco is None:
        return {"metricName": metric_name, "value": None, "status": "unavailable"}
    if user_count <= 0 or active_hours_per_user_month <= 0:
        return {"metricName": metric_name, "value": None, "status": "invalid-denominator"}

    denom = Decimal(user_count) * Decimal(str(active_hours_per_user_month))
    rate = Decimal(str(recurring_monthly_tco)) / denom
    return {
        "metricName": metric_name,
        "value": round_unit_hour(rate),
        "status": "priced",
    }


def sum_recurring_monthly_tco(
    *,
    compute_monthly: float | None,
    layer_b: dict[str, Any],
    layer_d: dict[str, Any] | None = None,
) -> float | None:
    """Sum recurring Layers A + B + selected recurring D (excludes dualRunOneTime and Layer C FOR)."""
    if compute_monthly is None:
        return None
    if layer_b.get("osDiskMonthlyUsd") is None or layer_b.get("profileStorageMonthlyUsd") is None:
        return None
    parts: list[float] = [
        compute_monthly,
        layer_b["osDiskMonthlyUsd"],
        layer_b["profileStorageMonthlyUsd"],
        layer_b.get("backupMonthlyUsd", 0.0),
    ]
    if layer_d:
        parts.append(layer_d.get("licensingDelta", 0.0))
        ext = layer_d.get("externalUserAccess")
        if ext is None:
            return None
        parts.append(ext)
    return add_usd(*parts)
