"""730-hour calendar autoscale schedule simulator.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §4.1.
"""

from __future__ import annotations

import math
from typing import Any

from .canonical import round_usd

HOURS_PER_MONTH = 730

# Labeled Tier 1 default shift curve (8 AM - 5 PM weekday knowledge-worker profile).
DEFAULT_HOURLY_CONCURRENCY_24: tuple[float, ...] = (
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.10,
    0.55, 0.85, 0.90, 0.90, 0.70, 0.85, 0.90, 0.85,
    0.65, 0.25, 0.05, 0.0, 0.0, 0.0, 0.0, 0.0,
)


def _clamp(val: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, val))


def simulate_autoscale_schedule(
    user_count: int,
    max_sessions: int,
    total_hosts: int,
    *,
    business_days: int = 22,
    hourly_concurrency: list[float] | tuple[float, ...] | None = None,
    min_active_hosts: int = 1,
    min_active_hosts_offhours: int | None = None,
    ramp_up_lead_hour: bool = False,
    drain_buffer_hosts: int = 0,
    patching_host_hours: float = 0.0,
    is_personal: bool = False,
    start_vm_on_connect: bool = False,
) -> dict[str, Any]:
    """Simulate all 730 calendar hours/month for autoscale active/deallocated host-hours."""
    if isinstance(business_days, bool) or not isinstance(business_days, int):
        raise TypeError("business_days must be an integer")
    if business_days < 0 or (business_days * 24) > HOURS_PER_MONTH:
        raise ValueError(
            f"business_days={business_days} invalid: must satisfy 0 <= business_days * 24 <= {HOURS_PER_MONTH}"
        )
    if user_count < 0 or total_hosts < 0 or max_sessions < 1:
        raise ValueError("user_count and total_hosts must be >= 0; max_sessions must be >= 1")
    if min_active_hosts < 0 or drain_buffer_hosts < 0 or patching_host_hours < 0:
        raise ValueError("min_active_hosts, drain_buffer_hosts, and patching_host_hours must be >= 0")

    if hourly_concurrency is None:
        curve = list(DEFAULT_HOURLY_CONCURRENCY_24)
        schedule_source = "tier1-default-shift-curve"
    else:
        if len(hourly_concurrency) != 24:
            raise ValueError(f"hourly_concurrency must have length 24, got {len(hourly_concurrency)}")
        curve = []
        for idx, frac in enumerate(hourly_concurrency):
            if isinstance(frac, bool) or not isinstance(frac, (int, float)) or not (0.0 <= frac <= 1.0):
                raise ValueError(f"hourly_concurrency[{idx}] must be in [0.0, 1.0], got {frac!r}")
            curve.append(float(frac))
        schedule_source = "hourly-concurrency-24"

    eff_min_active = _clamp(min_active_hosts, 0, total_hosts)
    eff_min_offhours = (
        eff_min_active
        if min_active_hosts_offhours is None
        else _clamp(min_active_hosts_offhours, 0, total_hosts)
    )

    off_hours_month = HOURS_PER_MONTH - (business_days * 24)
    total_host_hours = float(total_hosts * HOURS_PER_MONTH)

    if is_personal and not start_vm_on_connect:
        active_host_hours = total_host_hours
        deallocated_host_hours = 0.0
        active_hours_per_user = float(HOURS_PER_MONTH) if user_count > 0 else 0.0
        duty_cycle_pct = 100.0 if total_host_hours > 0 else 0.0
        return {
            "totalHostHours": round_usd(total_host_hours),
            "activeHostHours": round_usd(active_host_hours),
            "deallocatedHostHours": round_usd(deallocated_host_hours),
            "autoscaleDutyCyclePct": round_usd(duty_cycle_pct),
            "activeHoursPerUserMonth": round_usd(active_hours_per_user),
            "offHoursMonth": off_hours_month,
            "businessDays": business_days,
            "scheduleSource": "personal-always-on",
            "minActiveHosts": total_hosts,
            "minActiveHostsOffhours": total_hosts,
        }

    # Optional +1 pre-start ramp-up lead hour before the morning start transition.
    effective_curve = list(curve)
    if ramp_up_lead_hour:
        for h in range(1, 24):
            if curve[h] > 0.0 and curve[h - 1] == 0.0:
                effective_curve[h - 1] = max(effective_curve[h - 1], curve[h])

    biz_day_host_hours = 0
    biz_day_user_hours = 0.0
    for h in range(24):
        active_users_h = math.ceil(user_count * effective_curve[h])
        biz_day_user_hours += active_users_h
        if is_personal:
            raw_hosts_h = active_users_h
        else:
            raw_hosts_h = math.ceil(active_users_h / max_sessions) if active_users_h > 0 else 0
        drain_h = drain_buffer_hosts if active_users_h > 0 else 0
        hosts_h = _clamp(raw_hosts_h + drain_h, eff_min_active, total_hosts)
        biz_day_host_hours += hosts_h

    sum_biz_hours = float(biz_day_host_hours * business_days)
    off_hours_host_hours = float(off_hours_month * eff_min_offhours)
    raw_active = sum_biz_hours + off_hours_host_hours + float(patching_host_hours)
    active_host_hours = min(total_host_hours, raw_active)
    deallocated_host_hours = max(0.0, total_host_hours - active_host_hours)
    duty_cycle_pct = (active_host_hours / total_host_hours) * 100.0 if total_host_hours > 0 else 0.0
    active_hours_per_user = (
        (biz_day_user_hours * business_days) / user_count if user_count > 0 else 0.0
    )

    return {
        "totalHostHours": round_usd(total_host_hours),
        "activeHostHours": round_usd(active_host_hours),
        "deallocatedHostHours": round_usd(deallocated_host_hours),
        "autoscaleDutyCyclePct": round_usd(duty_cycle_pct),
        "activeHoursPerUserMonth": round_usd(active_hours_per_user),
        "offHoursMonth": off_hours_month,
        "businessDays": business_days,
        "scheduleSource": schedule_source,
        "minActiveHosts": eff_min_active,
        "minActiveHostsOffhours": eff_min_offhours,
    }
