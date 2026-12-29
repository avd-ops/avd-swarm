"""Brownfield UX safety gate (anti-naive-downsizing).

Pure Python 3 standard library only (Guardrail 6).
Implements spec §3.3 (C1).
"""

from __future__ import annotations

from typing import Any

from .canonical import round_usd

LOGON_P95_THRESHOLD_SEC = 45.0
INPUT_DELAY_P95_THRESHOLD_MS = 100.0
AGGREGATE_RAM_UTIL_THRESHOLD = 0.85
AGGREGATE_CPU_UTIL_THRESHOLD = 0.85
STORM_IOPS_UTIL_THRESHOLD = 0.80

_REMEDIATIONS = {
    "logon-hot": "Remediate slow logon (FSLogix profile exclusions, GPO/login scripts, WDOT optimization) before downsizing.",
    "input-delay-hot": "Diagnose host CPU/GPU contention, RDP transport, or region RTT before reducing capacity.",
    "memory-tight": "Increase host memory SKU or lower maxSessionLimit to keep aggregate host RAM p99 <= 85%.",
    "cpu-tight": "Upsize vCPU or reduce session density to keep aggregate host CPU p95 <= 85%.",
    "storage-storm-clip": "Upgrade profile storage tier or provisioned IOPS to keep peak storm IOPS <= 80% of ceiling.",
    "insufficient-telemetry": "Collect >= 14 days of Analytics telemetry covering peak hours (measurementGate.passed=true) before downsizing.",
}


def evaluate_ux_gate(
    *,
    logon_duration_p95_seconds: float | None = None,
    input_delay_p95_ms: float | None = None,
    projected_sessions_per_host: float | None = None,
    mem_p99_gib_per_user: float | None = None,
    host_memory_gib: float | None = None,
    os_overhead_gib: float = 3.0,
    observed_host_ram_p99_pct: float | None = None,
    cpu_p95_cores_per_user: float | None = None,
    host_vcpu: float | None = None,
    observed_host_cpu_p95_pct: float | None = None,
    peak_storm_iops: float | None = None,
    target_storage_max_iops: float | None = None,
    measurement_gate_passed: bool | None = None,
) -> dict[str, Any]:
    """Evaluate §3.3 brownfield UX safety gate before allowing any downsize."""
    reasons: list[str] = []
    projected_ram_util_pct: float | None = None
    projected_cpu_util_pct: float | None = None
    storm_iops_util_pct: float | None = None

    if logon_duration_p95_seconds is not None and logon_duration_p95_seconds > LOGON_P95_THRESHOLD_SEC:
        reasons.append("logon-hot")

    if input_delay_p95_ms is not None and input_delay_p95_ms > INPUT_DELAY_P95_THRESHOLD_MS:
        reasons.append("input-delay-hot")

    ram_tight = False
    if (
        projected_sessions_per_host is not None
        and mem_p99_gib_per_user is not None
        and host_memory_gib is not None
    ):
        usable_ram = host_memory_gib - os_overhead_gib
        if usable_ram <= 0:
            ram_tight = True
            projected_ram_util_pct = 100.0
        else:
            ram_ratio = (projected_sessions_per_host * mem_p99_gib_per_user) / usable_ram
            projected_ram_util_pct = round_usd(ram_ratio * 100.0)
            if ram_ratio > AGGREGATE_RAM_UTIL_THRESHOLD:
                ram_tight = True

    if observed_host_ram_p99_pct is not None and observed_host_ram_p99_pct > (AGGREGATE_RAM_UTIL_THRESHOLD * 100.0):
        ram_tight = True

    if ram_tight:
        reasons.append("memory-tight")

    cpu_tight = False
    if (
        projected_sessions_per_host is not None
        and cpu_p95_cores_per_user is not None
        and host_vcpu is not None
    ):
        if host_vcpu <= 0:
            cpu_tight = True
            projected_cpu_util_pct = 100.0
        else:
            cpu_ratio = (projected_sessions_per_host * cpu_p95_cores_per_user) / host_vcpu
            projected_cpu_util_pct = round_usd(cpu_ratio * 100.0)
            if cpu_ratio > AGGREGATE_CPU_UTIL_THRESHOLD:
                cpu_tight = True

    if observed_host_cpu_p95_pct is not None and observed_host_cpu_p95_pct > (AGGREGATE_CPU_UTIL_THRESHOLD * 100.0):
        cpu_tight = True

    if cpu_tight:
        reasons.append("cpu-tight")

    if peak_storm_iops is not None and target_storage_max_iops is not None:
        if target_storage_max_iops <= 0:
            storm_iops_util_pct = 100.0
            reasons.append("storage-storm-clip")
        else:
            iops_ratio = peak_storm_iops / target_storage_max_iops
            storm_iops_util_pct = round_usd(iops_ratio * 100.0)
            if iops_ratio > STORM_IOPS_UTIL_THRESHOLD:
                reasons.append("storage-storm-clip")

    if measurement_gate_passed is False:
        reasons.append("insufficient-telemetry")

    blocked = len(reasons) > 0
    remediations = [_REMEDIATIONS[r] for r in reasons]
    return {
        "uxGateBlocked": blocked,
        "uxBlockReasons": reasons,
        "remediationActions": remediations,
        "downsizeStatus": "deferred-pending-ux-fix" if blocked else "allowed",
        "projectedRamUtilPct": projected_ram_util_pct,
        "projectedCpuUtilPct": projected_cpu_util_pct,
        "stormIopsUtilPct": storm_iops_util_pct,
    }
