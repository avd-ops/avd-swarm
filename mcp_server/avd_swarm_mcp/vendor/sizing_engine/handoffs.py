"""Zero-GUID typed handoff builders for deploy, BYO-deployer, Windows 365, and retain-local.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §2.3, §2.4, and §2.6.
"""

from __future__ import annotations

import math
from typing import Any

from .pricing import SOVEREIGN_VERIFY_NOTICE, map_cloud_environment

LEARN_DOC_LINKS = {
    "win365Overview": "https://learn.microsoft.com/en-us/windows-365/enterprise/overview",
    "win365Gov": "https://learn.microsoft.com/en-us/windows-365/enterprise/introduction-windows-365-government",
    "win365GccSetup": "https://learn.microsoft.com/en-us/windows-365/enterprise/set-up-tenants-windows-365-gcc",
    "win365Reserve": "https://learn.microsoft.com/en-us/windows-365/enterprise/introduction-windows-365-reserve",
    "win365Flex": "https://learn.microsoft.com/en-us/windows-365/enterprise/introduction-windows-365-flex",
    "azureLocalAvd": "https://learn.microsoft.com/en-us/azure/virtual-desktop/azure-local-overview",
    "avdHybrid": "https://learn.microsoft.com/en-us/azure/virtual-desktop/hybrid-overview",
}

ADR_0069_TEARDOWN_DEPENDENCIES = (
    "Remove DoNotDelete resource locks before cleanup.",
    "Disconnect Azure Arc resource bridge.",
    "Delete Custom Location bound to the cluster.",
    "Remove both associated storage accounts (verify backups before deletion).",
    "Purge soft-deleted Key Vault if purge protection is enabled.",
)


def build_deploy_config_seed(
    cohort_id: str,
    primary_candidate: dict[str, Any],
    region: str,
    cloud_env: str,
) -> dict[str, Any]:
    """Emit a zero-GUID deploy-config-seed pointer completed locally into deploy-config/v2."""
    sizing = primary_candidate.get("sizing", {})
    return {
        "type": "deploy-config-seed",
        "seedRef": f"seeds/{cohort_id}.json",
        "target": primary_candidate.get("target", "avd-pooled"),
        "cloudEnvironment": cloud_env,
        "region": region,
        "vmSku": sizing.get("sku"),
        "hostCount": sizing.get("hosts"),
        "maxSessionLimit": sizing.get("maxSessions"),
        "osDiskType": primary_candidate.get("osDisk", {}).get("diskType"),
        "osDiskSku": primary_candidate.get("osDisk", {}).get("sku"),
        "deployer": "Azure/FederalAVD",
    }


def build_byo_deployer_handoff(
    cohort_id: str,
    target: str,
    candidate: dict[str, Any],
    cloud_env: str,
) -> dict[str, Any]:
    """Emit byo-deployer-handoff/v1 for azure-local or avd-hybrid (ADR 0069)."""
    if target not in ("azure-local", "avd-hybrid"):
        raise ValueError(f"byo-deployer-handoff/v1 supports only azure-local/avd-hybrid, got {target!r}")
    residuals = (
        [
            "31-day post-delete ARM residual on v12.2504.1001.20+.",
            "Arc Windows Server 7-day trial with 24-48h metering lag.",
            "Windows Server 2016 ESU Jan 2027 retroactive billing with 5-day lag.",
        ]
        if target == "azure-local"
        else [
            "avd-hybrid requires dual OS + AVD Hybrid service entitlement.",
            "Arc Windows Server 7-day trial with 24-48h metering lag.",
            "No Azure autoscale deallocation on non-HCI hybrid hosts.",
        ]
    )
    learn_url = (
        LEARN_DOC_LINKS["azureLocalAvd"] if target == "azure-local" else LEARN_DOC_LINKS["avdHybrid"]
    )
    return {
        "schema": "byo-deployer-handoff/v1",
        "type": "byo-deployer-handoff/v1",
        "handoffRef": f"handoffs/{cohort_id}-{target}.json",
        "target": target,
        "cloudEnvironment": cloud_env,
        "teardownDependencies": list(ADR_0069_TEARDOWN_DEPENDENCIES),
        "billingResiduals": residuals,
        "guidanceLinks": [learn_url],
        "candidateStatus": candidate.get("status", "partial-quote-required"),
    }


def calculate_win365_license_count(
    edition: str,
    *,
    user_count: int = 0,
    peak_concurrent_users: int = 0,
    physical_pc_fleet: int = 0,
    expected_concurrent_failure_pct: float = 0.0,
) -> tuple[int, str]:
    """Apply exact spec §2.4 Windows 365 license quantity formulas."""
    if edition == "enterprise":
        return max(0, int(user_count)), "dedicated-1-to-1"
    if edition == "flex-shared":
        return max(0, int(user_count)), "shared-non-persistent-1-to-1"
    if edition == "flex-dedicated":
        return max(math.ceil(max(0, user_count) / 3), max(0, peak_concurrent_users)), "dedicated-3-to-1"
    if edition == "reserve":
        if not (0.0 <= expected_concurrent_failure_pct <= 1.0):
            raise ValueError("expected_concurrent_failure_pct must be a fraction in [0.0, 1.0]")
        return math.ceil(max(0, physical_pc_fleet) * expected_concurrent_failure_pct), "reserve-contingency"
    raise ValueError(f"Unsupported Windows 365 edition: {edition!r}")


def build_win365_handoff(
    edition: str,
    sku: str,
    *,
    user_count: int = 0,
    peak_concurrent_users: int = 0,
    physical_pc_fleet: int = 0,
    expected_concurrent_failure_pct: float = 0.0,
    cloud_env: str = "commercial",
    region: str = "eastus2",
    network_mode: str = "mhn",
    gcc_topology: str = "gcc-fedramp",
    burst_days_per_year: int = 10,
) -> dict[str, Any]:
    """Emit inert win365-handoff/v1 matching spec §2.4 and §2.6 (zero GUIDs/secrets/.exe URLs)."""
    if network_mode not in ("mhn", "anc"):
        raise ValueError(f"Unsupported network_mode: {network_mode!r}")

    mapping = map_cloud_environment(cloud_env, gcc_topology=gcc_topology)
    cloud_topology = mapping["win365CloudTopology"]
    license_count, concurrency_mode = calculate_win365_license_count(
        edition,
        user_count=user_count,
        peak_concurrent_users=peak_concurrent_users,
        physical_pc_fleet=physical_pc_fleet,
        expected_concurrent_failure_pct=expected_concurrent_failure_pct,
    )

    prerequisites = ["windows-enterprise", "intune", "entra-id-p1"]
    guidance_links = [LEARN_DOC_LINKS["win365Overview"]]
    if edition == "reserve":
        guidance_links.append(LEARN_DOC_LINKS["win365Reserve"])
    elif edition in ("flex-dedicated", "flex-shared"):
        guidance_links.append(LEARN_DOC_LINKS["win365Flex"])

    if cloud_topology in ("gcc-gov", "gcch-native", "verify-with-microsoft"):
        guidance_links.append(LEARN_DOC_LINKS["win365Gov"])

    procurement_channel = (
        "EA(LSP)/AOS-G only" if cloud_topology == "gcch-native" else "EA/CSP/Web"
    )

    notes: list[str] = [
        "MHN includes RAM-tiered outbound egress allowances; zero gateway Private Link."
        if network_mode == "mhn"
        else "ANC uses customer VNet; include customer-VNet infrastructure meters for T4 FOR parity."
    ]
    if cloud_topology == "gcc-gov" and network_mode == "anc":
        guidance_links.append(LEARN_DOC_LINKS["win365GccSetup"])
        notes.append(
            "Cross-tenant GCC setup requires GCCSetupTool.exe verified via "
            "Get-AuthenticodeSignature (Status -eq 'Valid', signer 'Microsoft Corporation')."
        )
    if mapping["sovereignNotice"]:
        notes.append(SOVEREIGN_VERIFY_NOTICE)

    # Inert policyStarter strictly matching Microsoft Graph provisioningPolicies shape (§2.6).
    provisioning_type = "shared" if edition == "flex-shared" else "dedicated"
    policy_starter = {
        "displayName": f"avd-ops-win365-{edition}-starter",
        "provisioningType": provisioning_type,
        "microsoftManagedDesktop": {"managedType": "starterManaged"},
        "domainJoinConfigurations": [
            {"domainJoinType": "azureADJoin", "regionName": region}
        ],
        "enableSingleSignOn": True,
    }

    out: dict[str, Any] = {
        "schema": "win365-handoff/v1",
        "type": "win365-handoff/v1",
        "cloudTopology": cloud_topology,
        "edition": edition,
        "sku": sku,
        "licenseCount": license_count,
        "concurrencyMode": concurrency_mode,
        "networkMode": network_mode,
        "procurementChannel": procurement_channel,
        "prerequisites": prerequisites,
        "guidanceLinks": guidance_links,
        "notes": notes,
        "policyStarter": policy_starter,
    }
    if edition == "reserve":
        out["burstQuota"] = {"burstDaysPerYear": burst_days_per_year}
    return out


def build_retain_local_handoff(
    cohort_id: str,
    reason: str = "non-vdi-baseline",
) -> dict[str, Any]:
    """Emit retain-local disposition record."""
    return {
        "type": "retain-local",
        "recordRef": f"retain/{cohort_id}.json",
        "reason": reason,
    }
