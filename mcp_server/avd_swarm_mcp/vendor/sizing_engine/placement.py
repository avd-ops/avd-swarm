"""Three-stage deterministic target placement pipeline and workload plan orchestrator.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §2.3, §2.6, §5.1, §5.1.1, §5.2, and §5.3.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from .autoscale import simulate_autoscale_schedule
from .canonical import (
    add_usd,
    apply_k_anonymity_and_complementary_suppression,
    compute_plan_fingerprint,
    enforce_export_policy,
    generate_salted_cohort_id,
    round_usd,
    strip_override_dollars,
)
from .handoffs import (
    build_byo_deployer_handoff,
    build_deploy_config_seed,
    build_retain_local_handoff,
    build_win365_handoff,
    calculate_win365_license_count,
)
from .pricing import (
    SOVEREIGN_VERIFY_NOTICE,
    get_region_data,
    map_cloud_environment,
    resolve_meter,
)
from .sizing import (
    aggregate_regional_quota,
    select_os_disk,
    select_storage_tier,
    size_profile_storage,
    size_vm_sku,
)
from .tco import (
    compute_cost_per_user_hour,
    compute_five_models,
    compute_for_standing_landing_zone,
    compute_layer_b_storage,
    compute_layer_d,
    sum_recurring_monthly_tco,
)
from .ux_gate import evaluate_ux_gate

VALID_TARGETS: tuple[str, ...] = (
    "avd-pooled",
    "avd-personal",
    "avd-remoteapp",
    "win365-enterprise",
    "win365-flex-dedicated",
    "win365-flex-shared",
    "win365-reserve",
    "azure-local",
    "avd-hybrid",
    "retain-physical-pc",
)

WIN365_TARGETS: frozenset[str] = frozenset(
    {"win365-enterprise", "win365-flex-dedicated", "win365-flex-shared", "win365-reserve"}
)

EXCLUDED_NON_TARGETS: tuple[str, ...] = ("dev-box", "avd-classic")

OPS_OVERHEAD_TIER: dict[str, str] = {
    "win365-enterprise": "saas-managed",
    "win365-flex-dedicated": "saas-managed",
    "win365-flex-shared": "saas-managed",
    "win365-reserve": "saas-managed",
    "avd-pooled": "azure-iaas-managed",
    "avd-personal": "azure-iaas-managed",
    "avd-remoteapp": "azure-iaas-managed",
    "azure-local": "customer-hci-hybrid",
    "avd-hybrid": "customer-hci-hybrid",
    "retain-physical-pc": "local-pc",
}

OPS_OVERHEAD_RANK: dict[str, int] = {
    "saas-managed": 0,
    "azure-iaas-managed": 1,
    "customer-hci-hybrid": 2,
    "local-pc": 3,
}

C25_STANDING_RANK: dict[str, int] = {
    "prior": 0,
    "c25-pilot": 1,
    "c25-replicated": 2,
}

AZURE_LOCAL_N6_WINDOW: tuple[int, int] = (2605, 2611)

CANONICAL_RULE_IDS: tuple[str, ...] = (
    "win365-flex-shared-global-only",
    "win365-gov-gpu-unavailable",
    "win365-single-session-only",
    "win365-no-entra-ds",
    "win365-no-gateway-privatelink",
    "azure-local-eos-23h2-or-outside-n6",
    "avd-azure-local-disconnected",
    "avd-hybrid-no-client-multisession",
    "avd-hybrid-no-entra-only-server",
    "avd-pooled-needs-local-admin",
    "avd-pooled-strict-1to1",
    "gpu-grid-25-user-cap",
    "cpu-multisession-32-vcpu-cap",
    "devbox-retiring-excluded",
    "avd-classic-retired-excluded",
)


def is_azure_local_build_supported(
    build_id: str | None,
    *,
    window: tuple[int, int] = AZURE_LOCAL_N6_WINDOW,
) -> tuple[bool, str]:
    """Validate Azure Local build is 24H2+ and within Microsoft's N-6 support window."""
    if not build_id:
        return True, "no-build-specified"
    cleaned = str(build_id).strip().lower()
    if "23h2" in cleaned:
        return False, "Azure Local 23H2 reached EOS in April 2026"
    # Accept YYMM numeric strings (e.g. "2605", "2611") or "azloc-2611".
    digits = "".join(ch for ch in cleaned if ch.isdigit())
    if len(digits) == 4:
        val = int(digits)
        if not (window[0] <= val <= window[1]):
            return False, f"Azure Local build {digits} outside N-6 window ({window[0]}-{window[1]})"
        return True, "supported-n6"
    return True, "build-unparsed-verify"


def stage1_eliminate_targets(
    cohort: dict[str, Any],
    *,
    cloud_env: str,
    gcc_topology: str = "gcc-fedramp",
) -> tuple[list[str], list[dict[str, Any]]]:
    """Stage 1: hard feasibility, sovereignty, and entitlement elimination across 10 targets."""
    mapping = map_cloud_environment(cloud_env, gcc_topology=gcc_topology)
    env = mapping["cloudEnvironment"]
    is_non_commercial = env != "commercial"
    is_air_gapped = env in ("ussec", "usnat")

    eliminated: list[dict[str, Any]] = []
    removed: set[str] = set()

    def _elim(target: str, stage: str, rule_id: str, citation_id: str, reason: str) -> None:
        eliminated.append(
            {
                "target": target,
                "stage": stage,
                "ruleId": rule_id,
                "citationId": citation_id,
                "reason": reason,
            }
        )
        removed.add(target)

    # Always exclude retiring/retired non-targets if explicitly requested or noted.
    requested = cohort.get("requestedTargets") or []
    for req in requested:
        if req == "dev-box":
            _elim(
                "dev-box",
                "feasibility",
                "devbox-retiring-excluded",
                "ms-learn-devbox-retire",
                "Microsoft Dev Box retires 2028-09-18T17:00:00Z; transition to Windows 365.",
            )
        elif req == "avd-classic":
            _elim(
                "avd-classic",
                "feasibility",
                "avd-classic-retired-excluded",
                "ms-learn-avd-classic-retire",
                "AVD Classic retired 2026-09-30; valid strictly as C28 migration source.",
            )

    needs_local_admin = bool(cohort.get("needsLocalAdmin", False))
    strict_1to1 = bool(cohort.get("strict1to1Isolation", False))
    multi_session_required = bool(cohort.get("multiSessionRequired", False))
    os_family = str(cohort.get("osFamily", "client")).lower()  # "client" | "server"
    identity_lane = str(cohort.get("identityLane", "entra-id")).lower()
    gateway_pl_required = bool(cohort.get("gatewayPrivateLinkRequired", False))
    gpu_required = bool(cohort.get("gpuRequired", False))
    connectivity = str(cohort.get("connectivity", "connected")).lower()
    azure_local_build = cohort.get("azureLocalBuild")
    full_desktop_required = bool(cohort.get("fullDesktopRequired", True))
    is_contingency_only = bool(cohort.get("isContingencyOnly", False))

    if needs_local_admin:
        _elim(
            "avd-pooled",
            "entitlement",
            "avd-pooled-needs-local-admin",
            "adr-0061-pooled-admin",
            "Pooled hosts cannot safely grant users local administrator privileges.",
        )
        _elim(
            "avd-remoteapp",
            "entitlement",
            "avd-pooled-needs-local-admin",
            "adr-0061-pooled-admin",
            "RemoteApp multi-session hosts cannot grant users local administrator privileges.",
        )

    if strict_1to1:
        _elim(
            "avd-pooled",
            "feasibility",
            "avd-pooled-strict-1to1",
            "adr-0061-strict-1to1",
            "Strict 1:1 user isolation requires personal/dedicated compute.",
        )
        _elim(
            "avd-remoteapp",
            "feasibility",
            "avd-pooled-strict-1to1",
            "adr-0061-strict-1to1",
            "Strict 1:1 isolation precludes shared multi-session RemoteApp.",
        )

    if full_desktop_required and not bool(cohort.get("remoteAppOnly", False)):
        _elim(
            "avd-remoteapp",
            "feasibility",
            "avd-remoteapp-full-desktop",
            "spec-5.1-remoteapp",
            "Cohort requires full desktop session rather than single RemoteApp publishing.",
        )

    # Windows 365 rules.
    if is_non_commercial:
        _elim(
            "win365-flex-shared",
            "sovereignty",
            "win365-flex-shared-global-only",
            "ms-learn-win365-flex-shared",
            (
                SOVEREIGN_VERIFY_NOTICE
                if is_air_gapped
                else "Windows 365 Flex Shared is Global Cloud only and unavailable in US Gov."
            ),
        )

    if mapping["pricingCloudKey"] != "commercial" and gpu_required:
        for t in WIN365_TARGETS:
            if t not in removed:
                _elim(
                    t,
                    "sovereignty",
                    "win365-gov-gpu-unavailable",
                    "ms-learn-win365-gov-gpu",
                    (
                        SOVEREIGN_VERIFY_NOTICE
                        if is_air_gapped
                        else "Windows 365 GPU Cloud PCs are unavailable in US Gov regions."
                    ),
                )

    if multi_session_required or os_family == "server":
        for t in WIN365_TARGETS:
            if t not in removed:
                _elim(
                    t,
                    "feasibility",
                    "win365-single-session-only",
                    "ms-learn-win365-single-session",
                    "Windows 365 supports single-session Windows 10/11 client OS only.",
                )

    if identity_lane == "entra-ds":
        for t in WIN365_TARGETS:
            if t not in removed:
                _elim(
                    t,
                    "entitlement",
                    "win365-no-entra-ds",
                    "ms-learn-win365-identity",
                    "Windows 365 does not support Microsoft Entra Domain Services.",
                )

    if gateway_pl_required:
        for t in WIN365_TARGETS:
            if t not in removed:
                _elim(
                    t,
                    "feasibility",
                    "win365-no-gateway-privatelink",
                    "ms-learn-win365-networking",
                    "Windows 365 does not provide gateway Private Link.",
                )

    if not is_contingency_only and "win365-reserve" not in removed and not bool(cohort.get("includeReserveContingency", False)):
        _elim(
            "win365-reserve",
            "feasibility",
            "win365-reserve-contingency-only",
            "ms-learn-win365-reserve",
            "Windows 365 Reserve is physical-PC contingency/burst only, not primary daily desktop.",
        )

    # Azure Local rules.
    if connectivity == "disconnected" or is_air_gapped:
        _elim(
            "azure-local",
            "feasibility",
            "avd-azure-local-disconnected",
            "adr-0061-azure-local-connected",
            "AVD on Azure Local requires connected operations; disconnected ops unsupported.",
        )
    else:
        ok_build, build_reason = is_azure_local_build_supported(azure_local_build)
        if not ok_build:
            _elim(
                "azure-local",
                "feasibility",
                "azure-local-eos-23h2-or-outside-n6",
                "ms-learn-azure-local-n6",
                build_reason,
            )

    # AVD Hybrid rules.
    if os_family == "client" and multi_session_required:
        _elim(
            "avd-hybrid",
            "entitlement",
            "avd-hybrid-no-client-multisession",
            "adr-0069-hybrid-os",
            "AVD Hybrid does not support Windows 10/11 client multi-session.",
        )
    if os_family == "server" and identity_lane in ("entra-id", "entra-only"):
        _elim(
            "avd-hybrid",
            "entitlement",
            "avd-hybrid-no-entra-only-server",
            "adr-0069-hybrid-identity",
            "AVD Hybrid requires AD DS/hybrid identity for Windows Server hosts (no Entra-only Server).",
        )

    feasible = [t for t in VALID_TARGETS if t not in removed]
    return feasible, eliminated


def _pareto_dominates(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Return True iff candidate a weakly dominates b on all 4 un-blended dimensions and strictly on >= 1."""
    # Only compare priced candidates against priced candidates for TCO dominance.
    if a.get("recurringMonthlyTco") is None or b.get("recurringMonthlyTco") is None:
        return False

    a_vec = (
        a["recurringMonthlyTco"],
        OPS_OVERHEAD_RANK.get(a["opsOverheadTier"], 99),
        -int(a.get("uxIsolationFitRank", 0)),
        -int(a.get("sovereignFitRank", 0)),
    )
    b_vec = (
        b["recurringMonthlyTco"],
        OPS_OVERHEAD_RANK.get(b["opsOverheadTier"], 99),
        -int(b.get("uxIsolationFitRank", 0)),
        -int(b.get("sovereignFitRank", 0)),
    )
    weakly_better = all(x <= y for x, y in zip(a_vec, b_vec, strict=True))
    strictly_better = any(x < y for x, y in zip(a_vec, b_vec, strict=True))
    return weakly_better and strictly_better


def _is_ux_gate_blocked(cand: dict[str, Any]) -> bool:
    ux = cand.get("uxGate")
    if not isinstance(ux, dict):
        return False
    return ux.get("uxGateBlocked") is True or ux.get("downsizeStatus") == "deferred-pending-ux-fix"


def select_stage3_pareto_and_recommendation(
    candidates: list[dict[str, Any]],
    *,
    simplicity_threshold: float = 0.15,
    user_count: int = 1,
    physical_cores_hint: int = 1,
    active_vcpu_hint: int = 1,
) -> dict[str, Any]:
    """Stage 3: 4D Pareto frontier (zero composite score), deterministic tie-break, callouts."""
    for cand in candidates:
        if cand.get("recurringMonthlyTco") is None or _is_ux_gate_blocked(cand):
            cand["isParetoOptimal"] = False
            continue
        dominated = any(
            _pareto_dominates(other, cand)
            for other in candidates
            if other is not cand and not _is_ux_gate_blocked(other)
        )
        cand["isParetoOptimal"] = not dominated

    priced = [
        c
        for c in candidates
        if c.get("status") == "priced"
        and c.get("recurringMonthlyTco") is not None
        and not _is_ux_gate_blocked(c)
    ]
    ux_blocked = [
        c
        for c in candidates
        if c.get("status") == "priced"
        and c.get("recurringMonthlyTco") is not None
        and _is_ux_gate_blocked(c)
    ]
    unpriced = [
        c
        for c in candidates
        if c.get("status") != "priced" or c.get("recurringMonthlyTco") is None
    ]

    def _tie_key(c: dict[str, Any]) -> tuple[Any, ...]:
        return (
            c["recurringMonthlyTco"],
            OPS_OVERHEAD_RANK.get(c["opsOverheadTier"], 99),
            -C25_STANDING_RANK.get(c.get("sizing", {}).get("densityBasis", "prior"), 0),
            c.get("target", ""),
            c.get("sizing", {}).get("sku", "") or "",
        )

    priced.sort(key=_tie_key)

    if not priced:
        return {
            "primaryCandidateId": None,
            "primaryStatus": "quote-required-only",
            "rationale": (
                "deferred-pending-ux-fix"
                if ux_blocked
                else "no-fully-priced-feasible-candidates"
            ),
            "runnerUpCandidateIds": [c["candidateId"] for c in ux_blocked]
            + [c["candidateId"] for c in unpriced],
            "runnerUpSimplicityCallouts": [],
            "quoteRequiredAlternatives": [
                _format_quote_alternative(
                    c,
                    primary_tco=None,
                    user_count=user_count,
                    physical_cores_hint=physical_cores_hint,
                    active_vcpu_hint=active_vcpu_hint,
                )
                for c in unpriced
            ],
        }

    primary = priced[0]
    primary_tco = float(primary["recurringMonthlyTco"])
    primary_ops_rank = OPS_OVERHEAD_RANK.get(primary["opsOverheadTier"], 99)

    simplicity_callouts: list[dict[str, Any]] = []
    for cand in priced[1:]:
        cand_ops_rank = OPS_OVERHEAD_RANK.get(cand["opsOverheadTier"], 99)
        if cand_ops_rank < primary_ops_rank:
            cand_tco = float(cand["recurringMonthlyTco"])
            delta = round_usd(cand_tco - primary_tco)
            if primary_tco == 0.0:
                # Never divide by zero when primary TCO is $0 (100% pre-owned licenses).
                simplicity_callouts.append(
                    {
                        "candidateId": cand["candidateId"],
                        "target": cand["target"],
                        "opsOverheadTier": cand["opsOverheadTier"],
                        "deltaMonthlyUsd": delta,
                        "pctDelta": None,
                        "callout": f"Simpler {cand['opsOverheadTier']} option is +${delta:.2f}/mo above $0.00 primary.",
                    }
                )
            else:
                pct = (cand_tco - primary_tco) / primary_tco
                if pct <= simplicity_threshold:
                    simplicity_callouts.append(
                        {
                            "candidateId": cand["candidateId"],
                            "target": cand["target"],
                            "opsOverheadTier": cand["opsOverheadTier"],
                            "deltaMonthlyUsd": delta,
                            "pctDelta": round_usd(pct * 100.0),
                            "callout": (
                                f"Simpler {cand['opsOverheadTier']} option within "
                                f"{round_usd(pct * 100.0):.2f}% (+${delta:.2f}/mo) of primary."
                            ),
                        }
                    )

    runner_up_ids = (
        [c["candidateId"] for c in priced[1:4]]
        + [c["candidateId"] for c in ux_blocked]
        + [c["candidateId"] for c in unpriced]
    )
    quote_alts = [
        _format_quote_alternative(
            c,
            primary_tco=primary_tco,
            user_count=user_count,
            physical_cores_hint=physical_cores_hint,
            active_vcpu_hint=active_vcpu_hint,
        )
        for c in unpriced
    ]

    return {
        "primaryCandidateId": primary["candidateId"],
        "primaryStatus": "priced",
        "rationale": "lowest-recurring-tco-matching-posture",
        "runnerUpCandidateIds": runner_up_ids,
        "runnerUpSimplicityCallouts": simplicity_callouts,
        "quoteRequiredAlternatives": quote_alts,
    }


def _format_quote_alternative(
    cand: dict[str, Any],
    *,
    primary_tco: float | None,
    user_count: int,
    physical_cores_hint: int,
    active_vcpu_hint: int,
) -> dict[str, Any]:
    target = cand["target"]
    if target in WIN365_TARGETS:
        break_even = (
            round_usd(Decimal(str(primary_tco)) / Decimal(max(1, user_count)))
            if primary_tco is not None
            else None
        )
        guidance = (
            f"Wins vs. primary if quoted <= ${break_even:.2f}/user/mo"
            if break_even is not None
            else "Supply local override quote in $/user/mo to compare."
        )
        unit = "$/user/mo"
    elif target == "azure-local":
        guidance = (
            "Supply local quote in $/physical-core/mo + $/active-vCPU/mo "
            f"(hint: {physical_cores_hint} physical cores, {active_vcpu_hint} active vCPUs)."
        )
        unit = "$/physical-core/mo + $/active-vCPU/mo"
        break_even = None
    else:
        guidance = "Supply local override quote to evaluate recurring TCO."
        unit = "$/month"
        break_even = None

    return {
        "candidateId": cand["candidateId"],
        "target": target,
        "status": "partial-quote-required",
        "billingUnit": unit,
        "breakEvenPerUnitUsd": break_even,
        "guidance": guidance,
    }


def _build_avd_candidates_for_target(
    target: str,
    cohort: dict[str, Any],
    region_data: dict[str, Any],
    *,
    cloud_env: str,
    gcc_topology: str,
    ahub_eligible_attested: bool,
    input_confidence: str,
    eliminated: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    is_multisession = target in ("avd-pooled", "avd-remoteapp")
    user_count = int(cohort["userCount"])
    peak_concurrent = int(cohort.get("peakConcurrentUsers", user_count))
    cpu_p95 = float(cohort.get("cpuP95PerUser", 0.25))
    mem_p99 = float(cohort.get("memP99PerUser", 2.0))
    gpu_required = bool(cohort.get("gpuRequired", False))
    vram_per_user = float(cohort.get("vramPerUserGiB", 0.0))
    os_overhead = float(cohort.get("osOverheadGiB", 3.0))
    deployment_profile = str(cohort.get("deploymentProfile", "production"))
    profile_p95_gib = float(cohort.get("profileP95GiB", 10.0))
    steady_iops = float(cohort.get("steadyIopsP95", 4.0))
    storm_iops = float(cohort.get("stormIopsP95", 50.0))
    business_days = int(cohort.get("businessDays", 22))
    hourly_curve = cohort.get("hourlyConcurrency")
    min_active_hosts = int(cohort.get("minActiveHosts", 1))
    min_active_offhours = cohort.get("minActiveHostsOffhours")
    session_host_config = bool(cohort.get("sessionHostConfigEnabled", False))
    c25_density = cohort.get("c25MaxPassingSessionsPerVcpu")
    c25_standing = str(cohort.get("c25Standing", "prior"))
    ux_validated = input_confidence in ("observed", "observed-external") and bool(
        cohort.get("measurementGatePassed", True)
    )

    storage_sizing = size_profile_storage(
        user_count=user_count,
        peak_concurrent_users=peak_concurrent,
        profile_p95_gib=profile_p95_gib,
        steady_iops_p95=steady_iops,
        storm_iops_p95=storm_iops,
    )
    tier_choice = select_storage_tier(
        storage_sizing["requiredGiB"],
        storage_sizing["peakStormIops"],
        storage_sizing["monthlyAvgIops"],
        region_data.get("profileStorage", {}),
        throughput_mibps=cohort.get("throughputMibps"),
        redundancy=str(cohort.get("storageRedundancy", "LRS")),
    )
    selected_tier = tier_choice["selected"]

    vms = region_data.get("vms", {})
    os_disks_monthly = region_data.get("osDisksMonthly", {})
    out: list[dict[str, Any]] = []

    for sku, sku_spec in sorted(vms.items()):
        sz = size_vm_sku(
            sku,
            sku_spec,
            user_count=user_count,
            peak_concurrent_users=peak_concurrent,
            cpu_p95_per_user=cpu_p95,
            mem_p99_per_user=mem_p99,
            os_overhead_gib=os_overhead,
            gpu_required=gpu_required,
            vram_per_user_gib=vram_per_user,
            is_multisession=is_multisession,
            deployment_profile=deployment_profile,
            c25_max_passing_sessions_per_vcpu=c25_density,
            c25_standing=c25_standing,
        )
        if not sz.get("valid"):
            if sz.get("eliminatedRuleId"):
                eliminated.append(
                    {
                        "target": f"{target}:{sku}",
                        "stage": "capacity",
                        "ruleId": sz["eliminatedRuleId"],
                        "citationId": "ms-learn-avd-sizing",
                        "reason": sz["reason"],
                    }
                )
            continue

        schedule = simulate_autoscale_schedule(
            user_count,
            sz["maxSessions"],
            sz["hosts"],
            business_days=business_days,
            hourly_concurrency=hourly_curve,
            min_active_hosts=min_active_hosts,
            min_active_hosts_offhours=min_active_offhours,
            is_personal=not is_multisession,
            start_vm_on_connect=bool(cohort.get("startVmOnConnect", False)),
        )
        five_models = compute_five_models(
            sku_spec,
            sz["hosts"],
            schedule["activeHostHours"],
            ahub_eligible_attested=ahub_eligible_attested,
            min_active_hosts=schedule["minActiveHosts"],
        )
        os_disk = select_os_disk(
            sku_spec,
            cloud_env,
            is_pooled=is_multisession,
            session_host_config_enabled=session_host_config,
            gcc_topology=gcc_topology,
        )
        layer_b = compute_layer_b_storage(
            os_disk_selection=os_disk,
            total_hosts=sz["hosts"],
            os_disks_monthly=os_disks_monthly,
            selected_storage_tier=selected_tier,
        )
        layer_d = compute_layer_d(
            user_count=user_count,
            licensing_delta_per_user_monthly=float(cohort.get("licensingDeltaPerUserMonthly", 0.0)),
            external_user_access_tier=cohort.get("externalUserAccessTier"),
            cloud_env=cloud_env,
            is_client_os=(str(cohort.get("osFamily", "client")).lower() == "client"),
            region_external_rates=region_data.get("externalUserAccessMonthly"),
            dual_run_one_time_usd=float(cohort.get("dualRunOneTimeUsd", 0.0)),
        )

        payg_monthly = five_models["models"]["payg"]["monthlyUsd"]
        recurring_tco = sum_recurring_monthly_tco(
            compute_monthly=payg_monthly,
            layer_b=layer_b,
            layer_d=layer_d,
        )
        unit_hr = compute_cost_per_user_hour(
            recurring_tco,
            user_count,
            schedule["activeHoursPerUserMonth"],
            is_ux_validated=ux_validated,
        )
        ux_gate = evaluate_ux_gate(
            logon_duration_p95_seconds=cohort.get("logonDurationP95Seconds"),
            input_delay_p95_ms=cohort.get("inputDelayP95Ms"),
            projected_sessions_per_host=sz["maxSessions"],
            mem_p99_gib_per_user=mem_p99,
            host_memory_gib=sz["memoryGiB"],
            os_overhead_gib=os_overhead,
            observed_host_ram_p99_pct=cohort.get("observedHostRamP99Pct"),
            cpu_p95_cores_per_user=cpu_p95,
            host_vcpu=sz["vcpu"],
            observed_host_cpu_p95_pct=cohort.get("observedHostCpuP95Pct"),
            peak_storm_iops=storage_sizing["peakStormIops"],
            target_storage_max_iops=selected_tier.get("maxIops") if selected_tier else None,
            measurement_gate_passed=cohort.get("measurementGatePassed"),
        )

        standing_rank = C25_STANDING_RANK.get(sz["densityBasis"], 0)
        isolation_bonus = 1 if not is_multisession else 0
        sovereign_fit = 2 if cloud_env != "commercial" else 1
        status = "priced" if recurring_tco is not None else "partial-quote-required"
        status_reason: str | None = None
        if session_host_config and is_multisession:
            # automatedHostPool incurs unmodeled helperVm / managedHsm / KeepOne residual meters.
            status = "partial-quote-required"
            status_reason = "automated-host-pool-unmodeled-residual-meters"

        cand: dict[str, Any] = {
            "candidateId": f"{target}:{sku}",
            "target": target,
            "status": status,
            "opsOverheadTier": OPS_OVERHEAD_TIER[target],
            "uxIsolationFitRank": standing_rank * 2 + isolation_bonus,
            "sovereignFitRank": sovereign_fit,
            "sizing": {**sz, "storage": storage_sizing, "storageTier": selected_tier},
            "osDisk": os_disk,
            "autoscaleSchedule": schedule,
            "costModels": five_models,
            "uxGate": ux_gate,
            "recurringMonthlyTco": recurring_tco,
            "costBreakdown": {
                "compute": payg_monthly,
                "computeMeterName": five_models["computeMeterName"],
                "osDisk": layer_b["osDiskMonthlyUsd"],
                "profileStorage": layer_b["profileStorageMonthlyUsd"],
                "profileStorageFloor": layer_b["profileStorageFloorUsd"],
                "backup": layer_b["backupMonthlyUsd"],
                "licensingDelta": layer_d["licensingDelta"],
                "externalUserAccess": layer_d["externalUserAccess"],
                "dualRunOneTime": layer_d["dualRunOneTime"],
                "physicalPcBaseline": layer_d["physicalPcBaseline"],
            },
            unit_hr["metricName"]: unit_hr["value"],
        }
        if status_reason is not None:
            cand["statusReason"] = status_reason
        out.append(cand)
    return out


def _build_win365_candidate(
    target: str,
    cohort: dict[str, Any],
    region_data: dict[str, Any],
    *,
    cloud_env: str,
    gcc_topology: str,
) -> dict[str, Any]:
    edition = target.removeprefix("win365-")
    edition_key_map = {
        "enterprise": "enterprise",
        "flex-dedicated": "flexDedicated",
        "flex-shared": "flexShared",
        "reserve": "reserve",
    }
    sku = str(cohort.get("win365Sku", "4vcpu_16gb_128gb"))
    user_count = int(cohort["userCount"])
    peak_concurrent = int(cohort.get("peakConcurrentUsers", user_count))
    lic_count, concurrency_mode = calculate_win365_license_count(
        edition,
        user_count=user_count,
        peak_concurrent_users=peak_concurrent,
        physical_pc_fleet=int(cohort.get("physicalPcFleet", user_count)),
        expected_concurrent_failure_pct=float(cohort.get("expectedConcurrentFailurePct", 0.10)),
    )

    w365_data = region_data.get("windows365Monthly", {})
    mapping = map_cloud_environment(cloud_env, gcc_topology=gcc_topology)
    is_air_gapped = cloud_env in ("ussec", "usnat")

    monthly_tco: float | None = None
    status = "partial-quote-required"
    reason: str | None = SOVEREIGN_VERIFY_NOTICE if is_air_gapped else "quote-required"

    if isinstance(w365_data, dict):
        if "status" in w365_data:
            _, st = resolve_meter(w365_data)
            reason = SOVEREIGN_VERIFY_NOTICE if is_air_gapped else (st or "quote-required")
        else:
            ed_data = w365_data.get(edition_key_map[edition], {})
            if isinstance(ed_data, dict) and sku in ed_data:
                per_lic, st = resolve_meter(ed_data[sku])
                if per_lic is not None:
                    monthly_tco = round_usd(Decimal(str(per_lic)) * Decimal(lic_count))
                    status = "priced"
                    reason = None
                else:
                    reason = st or "quote-required"

    return {
        "candidateId": f"{target}:{sku}",
        "target": target,
        "status": status,
        "statusReason": reason,
        "opsOverheadTier": OPS_OVERHEAD_TIER[target],
        "uxIsolationFitRank": 2,
        "sovereignFitRank": 1 if mapping["win365CloudTopology"] == "commercial-global" else 2,
        "sizing": {
            "sku": sku,
            "licenseCount": lic_count,
            "concurrencyMode": concurrency_mode,
            "densityBasis": "prior",
        },
        "recurringMonthlyTco": monthly_tco,
        "costBreakdown": {
            "compute": monthly_tco,
            "computeMeterName": f"windows365.{edition}",
            "osDisk": 0.0,
            "profileStorage": 0.0,
            "profileStorageFloor": 0.0,
            "backup": 0.0,
            "licensingDelta": 0.0,
            "externalUserAccess": 0.0,
            "dualRunOneTime": 0.0,
            "physicalPcBaseline": 0.0,
        },
        "costPerModeledUserHour": None,
    }


def _build_hybrid_or_local_candidate(
    target: str,
    cohort: dict[str, Any],
    region_data: dict[str, Any],
) -> dict[str, Any]:
    if target == "retain-physical-pc":
        pc_cfg = cohort.get("physicalPcBaseline")
        user_count = int(cohort["userCount"])
        if pc_cfg:
            ld = compute_layer_d(user_count=user_count, physical_pc_baseline=pc_cfg)
            monthly = ld["physicalPcBaseline"]
            status = "priced"
        else:
            monthly = None
            status = "partial-quote-required"
        return {
            "candidateId": "retain-physical-pc:local",
            "target": target,
            "status": status,
            "opsOverheadTier": OPS_OVERHEAD_TIER[target],
            "uxIsolationFitRank": 1,
            "sovereignFitRank": 2,
            "sizing": {"sku": "physical-pc", "hosts": user_count, "densityBasis": "prior"},
            "recurringMonthlyTco": monthly,
            "costBreakdown": {
                "compute": 0.0,
                "computeMeterName": "retain-physical-pc",
                "osDisk": 0.0,
                "profileStorage": 0.0,
                "profileStorageFloor": 0.0,
                "backup": 0.0,
                "licensingDelta": 0.0,
                "externalUserAccess": 0.0,
                "dualRunOneTime": 0.0,
                "physicalPcBaseline": monthly,
            },
            "costPerModeledUserHour": None,
        }

    # azure-local or avd-hybrid: quote-required unless overrides supply rates.
    return {
        "candidateId": f"{target}:byo",
        "target": target,
        "status": "partial-quote-required",
        "statusReason": "quote-required",
        "opsOverheadTier": OPS_OVERHEAD_TIER[target],
        "uxIsolationFitRank": 1,
        "sovereignFitRank": 2,
        "sizing": {"sku": "byo-node", "densityBasis": "prior"},
        "recurringMonthlyTco": None,
        "costBreakdown": {
            "compute": None,
            "computeMeterName": f"hybrid.{target}",
            "osDisk": None,
            "profileStorage": None,
            "profileStorageFloor": 0.0,
            "backup": 0.0,
            "licensingDelta": 0.0,
            "externalUserAccess": 0.0,
            "dualRunOneTime": 0.0,
            "physicalPcBaseline": 0.0,
        },
        "costPerModeledUserHour": None,
    }


def build_workload_plan(
    intake: dict[str, Any],
    catalog: dict[str, Any],
    *,
    overrides: dict[str, Any] | None = None,
    c11: dict[str, Any] | None = None,
    c27: dict[str, Any] | None = None,
    export_mode: str = "public-redacted",
    salt_bytes: bytes | None = None,
    simplicity_threshold: float = 0.15,
    k_anonymity: int = 10,
) -> dict[str, Any]:
    """Orchestrate full avd-workload-plan/v1 across all cohorts with privacy and egress guards."""
    cloud_env = str(intake.get("cloudEnvironment", "commercial")).lower()
    region = str(intake.get("region", "eastus2"))
    gcc_topology = str(intake.get("gccTopology", "gcc-fedramp"))
    design_philosophy = intake.get("designPhilosophy", {})
    for_preset = str(design_philosophy.get("forStandingPreset", "none"))
    ahub_attested = bool(design_philosophy.get("ahubEligibleAttested", False))
    is_reused_ws = bool(design_philosophy.get("isReusedWorkspace", False))
    default_routing = str(design_philosophy.get("defaultRouting", "default"))
    input_confidence = str(intake.get("inputConfidence", "prior"))

    mapping = map_cloud_environment(cloud_env, gcc_topology=gcc_topology)
    region_data = get_region_data(catalog, cloud_env, region, gcc_topology=gcc_topology) or {}
    custom_overrides_applied = overrides is not None

    raw_cohorts = list(intake.get("cohorts", []))
    visible_inputs, has_suppressed = apply_k_anonymity_and_complementary_suppression(
        raw_cohorts, k=k_anonymity
    )

    plan_cohorts: list[dict[str, Any]] = []
    quota_demands: list[dict[str, Any]] = []
    priced_complete_parts: list[float] = []
    partial_subtotal_parts: list[float] = []
    dual_run_parts: list[float] = []
    unpriced_count = 0
    has_quote_required = False
    has_unknown_meters = False
    total_estate_hosts = 0
    total_active_host_hours = 0.0
    total_allocated_anf_gib = 0
    excluded_meters: set[str] = {"backup:not-modeled"}
    unknown_meters: set[str] = set()

    _RESIDUAL_USAGE_METERS = (
        "natGatewayPerGb",
        "privateEndpointDataProcessedPerGb",
        "privateDnsQueriesPerMillion",
        "networkInterAzEgressPerGb",
        "nvaDataProcessedPerGb",
        "dcrDropProcessingPerGb",
        "logAnalyticsExtendedRetentionPerGb",
        "logAnalyticsBasicAuxQueryPerGb",
        "monitorAlertRuleMonthly",
        "backupVaultInstanceMonthly",
        "filesSoftDeletedUsagePerGb",
        "filesOverflowSnapshotPerGb",
        "recoveryServicesVaultBaseMonthly",
        "ddosNetworkProtectionMonthly",
        "managedHsmStandardB1Hourly",
    )
    ns_meters = region_data.get("networkAndStanding", {}) if isinstance(region_data, dict) else {}
    if isinstance(ns_meters, dict):
        for rkey in _RESIDUAL_USAGE_METERS:
            rval = ns_meters.get(rkey)
            if rval is None or (isinstance(rval, dict) and "status" in rval and "value" not in rval):
                excluded_meters.add(rkey)

    for idx, cohort in enumerate(visible_inputs):
        raw_id = str(cohort.get("rawId", cohort.get("cohortId", f"cohort-{idx}")))
        cohort_id = generate_salted_cohort_id(raw_id, salt_bytes=salt_bytes)
        persona_id = str(cohort.get("personaId", "knowledge-worker"))
        c_conf = str(cohort.get("inputConfidence", input_confidence))

        feasible_targets, eliminated = stage1_eliminate_targets(
            cohort, cloud_env=cloud_env, gcc_topology=gcc_topology
        )
        candidates: list[dict[str, Any]] = []
        for target in feasible_targets:
            if target in ("avd-pooled", "avd-personal", "avd-remoteapp"):
                candidates.extend(
                    _build_avd_candidates_for_target(
                        target,
                        cohort,
                        region_data,
                        cloud_env=cloud_env,
                        gcc_topology=gcc_topology,
                        ahub_eligible_attested=ahub_attested,
                        input_confidence=c_conf,
                        eliminated=eliminated,
                    )
                )
            elif target in WIN365_TARGETS:
                candidates.append(
                    _build_win365_candidate(
                        target,
                        cohort,
                        region_data,
                        cloud_env=cloud_env,
                        gcc_topology=gcc_topology,
                    )
                )
            else:
                candidates.append(_build_hybrid_or_local_candidate(target, cohort, region_data))

        recommendation = select_stage3_pareto_and_recommendation(
            candidates,
            simplicity_threshold=simplicity_threshold,
            user_count=int(cohort["userCount"]),
        )
        primary_cand = next(
            (c for c in candidates if c["candidateId"] == recommendation["primaryCandidateId"]),
            None,
        )

        # Build zero-GUID handoff pointer.
        if primary_cand is not None:
            p_target = primary_cand["target"]
            if p_target in ("avd-pooled", "avd-personal", "avd-remoteapp"):
                handoff = build_deploy_config_seed(cohort_id, primary_cand, region, cloud_env)
                sz = primary_cand.get("sizing", {})
                hosts = int(sz.get("hosts", 0))
                total_estate_hosts += hosts
                sched = primary_cand.get("autoscaleSchedule", {})
                total_active_host_hours += float(sched.get("activeHostHours", hosts * 730))
                st_tier = sz.get("storageTier")
                if isinstance(st_tier, dict) and str(st_tier.get("tier", "")).startswith("anf:"):
                    total_allocated_anf_gib += int(st_tier.get("billableGiB", 0))
                if primary_cand.get("statusReason") == "automated-host-pool-unmodeled-residual-meters":
                    excluded_meters.update(
                        {
                            "automatedHostPool:helperVm",
                            "automatedHostPool:managedHsm",
                            "automatedHostPool:keepOneOrphanHosts",
                        }
                    )
                quota_demands.append(
                    {
                        "subscription": "default",
                        "region": region,
                        "quotaFamily": sz.get("quotaFamily", "unknown"),
                        "vcpu": int(sz.get("totalVcpu", 0)),
                    }
                )
            elif p_target in WIN365_TARGETS:
                handoff = build_win365_handoff(
                    p_target.removeprefix("win365-"),
                    str(primary_cand.get("sizing", {}).get("sku", "4vcpu_16gb_128gb")),
                    user_count=int(cohort["userCount"]),
                    peak_concurrent_users=int(cohort.get("peakConcurrentUsers", cohort["userCount"])),
                    cloud_env=cloud_env,
                    region=region,
                    gcc_topology=gcc_topology,
                )
            elif p_target in ("azure-local", "avd-hybrid"):
                handoff = build_byo_deployer_handoff(cohort_id, p_target, primary_cand, cloud_env)
            else:
                handoff = build_retain_local_handoff(cohort_id)

            p_tco = primary_cand.get("recurringMonthlyTco")
            if p_tco is not None:
                priced_complete_parts.append(p_tco)
            dual_run_parts.append(float(cohort.get("dualRunOneTimeUsd", 0.0)))
        else:
            unpriced_count += 1
            has_quote_required = True
            handoff = build_retain_local_handoff(cohort_id, reason="quote-required-only")

        if any(c.get("status") != "priced" for c in candidates):
            has_quote_required = True

        # Optional brownfield comparison hook when C11/C27 provided.
        current_vs_rightsized: dict[str, Any] | None = None
        if c11 and isinstance(cohort.get("currentPoolId"), str):
            pool_id = cohort["currentPoolId"]
            pool_info = c11.get("hostPools", {}).get(pool_id, {}).get("sizing")
            if pool_info and primary_cand is not None:
                cur_ux = primary_cand.get("uxGate", {})
                current_vs_rightsized = {
                    "currentTarget": "avd-pooled",
                    "currentVmSku": pool_info.get("vmSize"),
                    "currentHostCount": pool_info.get("currentHostCount"),
                    "rightsizedTarget": primary_cand["target"],
                    "rightsizedVmSku": primary_cand.get("sizing", {}).get("sku"),
                    "rightsizedHostCount": primary_cand.get("sizing", {}).get("hosts"),
                    "uxGateBlocked": bool(cur_ux.get("uxGateBlocked", False)),
                    "uxBlockReasons": list(cur_ux.get("uxBlockReasons", [])),
                    "downsizeStatus": cur_ux.get("downsizeStatus", "allowed"),
                }

        cohort_entry: dict[str, Any] = {
            "cohortId": cohort_id,
            "personaId": persona_id,
            "inputConfidence": c_conf,
            "regionalCapacityStatus": "unknown",
            "eliminatedTargets": eliminated,
            "candidates": candidates,
            "recommendation": recommendation,
            "handoff": handoff,
        }
        if current_vs_rightsized is not None:
            cohort_entry["currentVsRightsized"] = current_vs_rightsized
        plan_cohorts.append(cohort_entry)

    # Aggregate regional quota estate-wide across all visible cohorts.
    quota_agg = aggregate_regional_quota(quota_demands, intake.get("quotaLimits"))
    for cohort_entry in plan_cohorts:
        cohort_entry["regionalCapacityStatus"] = quota_agg["regionalCapacityStatus"]

    # Layer C FOR strictly at estate / landing-zone scope.
    for_result = compute_for_standing_landing_zone(
        for_preset,
        region_data,
        total_estate_hosts=total_estate_hosts,
        active_host_hours=total_active_host_hours,
        is_reused_workspace=is_reused_ws,
        default_routing=default_routing,
        allocated_anf_gib=total_allocated_anf_gib,
    )
    if for_result["status"] != "priced":
        has_unknown_meters = True
    unknown_meters.update(for_result.get("missingMeters", []))
    for cohort_entry in plan_cohorts:
        for cand in cohort_entry.get("candidates", []):
            if cand.get("statusReason") == "automated-host-pool-unmodeled-residual-meters":
                excluded_meters.update(
                    {
                        "automatedHostPool:helperVm",
                        "automatedHostPool:managedHsm",
                        "automatedHostPool:keepOneOrphanHosts",
                    }
                )
            elif (
                cand.get("status") != "priced"
                and cand.get("target") in ("avd-pooled", "avd-personal", "avd-remoteapp")
                and cand.get("costBreakdown", {}).get("compute") is None
            ):
                unknown_meters.add(f"{cand['candidateId']}:compute")

    priced_total = None if (unpriced_count > 0 or has_unknown_meters) else add_usd(*priced_complete_parts)
    partial_subtotal = add_usd(*priced_complete_parts, *partial_subtotal_parts) if priced_complete_parts else 0.0

    plan: dict[str, Any] = {
        "schema": "avd-workload-plan/v1",
        "exportMode": export_mode,
        "exportable": not custom_overrides_applied,
        "pricingCatalogSha256": catalog.get("_catalogSha256", "sha256:" + "0" * 64),
        "pricedAtUtc": catalog.get("pricedAtUtc", ""),
        "stalePriceSnapshot": bool(catalog.get("_stalePriceSnapshot", False)),
        "pricingBasis": "local-override" if custom_overrides_applied else (
            "mixed-with-quote-required" if has_quote_required else "retail-list"
        ),
        "customOverridesApplied": custom_overrides_applied,
        "hasSuppressedSmallCohorts": has_suppressed,
        "cloudEnvironment": mapping["cloudEnvironment"],
        "region": region,
        "inputConfidence": input_confidence,
        "tcoDisclosure": {
            "includedForPreset": for_preset,
            "includedLicensingLayer": any(
                float(c.get("licensingDeltaPerUserMonthly", 0.0)) > 0 for c in visible_inputs
            ),
            "includedDualRunLayer": any(
                float(c.get("dualRunOneTimeUsd", 0.0)) > 0 for c in visible_inputs
            ),
            "includedPhysicalPcBaseline": any(
                c.get("physicalPcBaseline") is not None for c in visible_inputs
            ),
            "excludedMeters": sorted(excluded_meters),
            "unknownMeters": sorted(unknown_meters),
            "ceilingGateSeparate": True,
            "survivingCohortsOnly": True,
            "forStandingScope": "landing-zone-estate",
        },
        "cohorts": plan_cohorts,
        "estateSummary": {
            "pricedCompleteTotalUsd": priced_total,
            "partialSubtotalUsd": partial_subtotal,
            "unpricedCohortCount": unpriced_count,
            "forStandingLandingZoneMonthlyUsd": for_result.get("monthlyUsd"),
            "hasQuoteRequiredTargets": has_quote_required,
            "hasUnknownMeters": has_unknown_meters,
            "dualRunPeakMonthUsd": add_usd(*dual_run_parts) if dual_run_parts else 0.0,
            "writtenCostEstimateCeiling744Ref": "ceilings/written-cost-estimate-v2.json",
        },
    }
    if mapping["sovereignNotice"]:
        plan["sovereignNotice"] = mapping["sovereignNotice"]

    if custom_overrides_applied and export_mode == "public-redacted":
        plan = strip_override_dollars(plan)

    plan = enforce_export_policy(plan, export_mode=export_mode)
    plan["planFingerprint"] = compute_plan_fingerprint(plan)
    return plan
