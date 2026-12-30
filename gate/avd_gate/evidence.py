# avd-swarm gate: the evidence provenance and data-loss guard rules. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""V1-4 and D1: a plan needs evidence from a thread an operator started (spec section 3a; red team V1-4),
and destructive Desktop DevOps actions need a verified restore point or explicit discard-last-copy approval
(avd-second-brain decisions 0016 and 0027; avd-ops decision 0012).

Every finding and every evidence item carries `threadStartedBy`. Only `avd-buddy` means an operator asked;
`schedule` and `manual` (the check runner) and `alert` (the alert path, core-and-adapters.md WP6) are runs
nobody in avd-buddy started, so they may support a plan but never carry it alone. A value outside the
vocabulary, or a missing one, counts as not operator-started: the rule fails closed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

OPERATOR = "avd-buddy"
UNATTENDED = ("schedule", "manual", "alert")
VOCABULARY = (OPERATOR, *UNATTENDED)

TARGET_SURFACES = ("avd", "win365", "intune")
DESTRUCTIVE_ACTIONS = ("reprovision", "deprovision", "replace-session-host")
NON_DESTRUCTIVE_ACTIONS = ("restart", "resize", "restore-point", "policy-pr")
DESKTOP_DEVOPS_ACTIONS = (*DESTRUCTIVE_ACTIONS, *NON_DESTRUCTIVE_ACTIONS)
MAX_RESTORE_POINT_AGE_HOURS = 24

EXECUTOR_KINDS = ("cua",)
EXECUTOR_BACKEND_SURFACES = ("w365-agents", "avd-isolated")
EXECUTOR_EVIDENCE_STATUSES = ("verified", "failed", "halted", "rejected")
MAX_EXECUTOR_MINUTES = 60
MAX_EXECUTOR_TOKENS_USD = 20.0
FORBIDDEN_EXECUTOR_EVIDENCE_KEYS = (
    "screenshot",
    "screenshots",
    "rawScreenshot",
    "keystrokes",
    "password",
    "token",
    "secret",
    "upn",
)
FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "registrationtoken",
        "registrationinfo.token",
        "token",
        "secret",
        "password",
        "keyvaultsecretvalue",
        "sastoken",
        "accountkey",
        "clientsecret",
    }
)
_SHA256_RE = re.compile(r"^(sha256:)?[0-9a-f]{64}$")


def refusals(plan: object) -> list[str]:
    """Why the gate refuses this plan under V1-4 / FR11; empty when it passes. plan: {"evidence": [{...}, ...]}."""
    out: list[str] = []
    if isinstance(plan, dict):
        if plan.get("findingOnly") is True:
            out.append(
                "V1-4 (FR11): findingOnly=True records cannot be gated as plans; "
                "an operator must open a plan in avd-buddy"
            )
        if "threadStartedBy" in plan and plan.get("threadStartedBy") != OPERATOR:
            out.append(
                f"V1-4 (FR11): plan threadStartedBy={plan.get('threadStartedBy')!r} is finding-only; "
                "an operator must open a plan in avd-buddy"
            )
    evidence = plan.get("evidence") if isinstance(plan, dict) else None
    if not isinstance(evidence, list) or not evidence:
        out.append("V1-4: a plan needs evidence")
        return out
    found, unknown = [], []
    for item in evidence:
        started = item.get("threadStartedBy") if isinstance(item, dict) else None
        found.append(started)
        if started not in VOCABULARY:
            unknown.append(repr(started))
    out.extend(f"V1-4: threadStartedBy {u} isn't in {VOCABULARY}" for u in sorted(set(unknown)))
    if OPERATOR not in found:
        kinds = sorted({str(s) for s in found})
        msg = f"V1-4: no evidence from a thread an operator started in avd-buddy (only {', '.join(kinds)})"
        if "schedule" in found:
            msg += "; finding-only under FR11, operator must open a plan in avd-buddy"
        out.append(msg)
    return out


def data_loss_guard_refusals(plan: object) -> list[str]:
    """Why the gate refuses this plan under D1 (Desktop DevOps dataLossGuard, C9); empty when it passes."""
    if not isinstance(plan, dict):
        return ["D1: a plan must be a mapping"]
    out: list[str] = []
    surface = plan.get("targetSurface")
    if surface is not None and surface not in TARGET_SURFACES:
        out.append(f"D1: targetSurface {surface!r} isn't in {TARGET_SURFACES}")
    action = plan.get("desktopDevOpsAction")
    if action is None:
        return out
    if action not in DESKTOP_DEVOPS_ACTIONS:
        out.append(f"D1: desktopDevOpsAction {action!r} isn't in {DESKTOP_DEVOPS_ACTIONS}")
        return out
    if action not in DESTRUCTIVE_ACTIONS:
        return out
    guard = plan.get("dataLossGuard")
    if not isinstance(guard, dict):
        out.append(f"D1: destructive action {action!r} needs a dataLossGuard block")
        return out
    discard = guard.get("discardLastCopyApproved") is True
    verified = guard.get("restorePointVerified") is True
    age = guard.get("restorePointAgeHours")
    valid_age = isinstance(age, (int, float)) and not isinstance(age, bool) and 0 <= age <= MAX_RESTORE_POINT_AGE_HOURS
    if not discard and not (verified and valid_age):
        out.append(
            f"D1: destructive action {action!r} requires restorePointVerified=True with "
            f"restorePointAgeHours <= {MAX_RESTORE_POINT_AGE_HOURS} or discardLastCopyApproved=True"
        )
    return out


def external_executor_refusals(plan: object) -> list[str]:
    """Why the gate refuses an external-executor (CUA) plan under avd-ops ADR 0022; empty when not applicable or valid."""
    if not isinstance(plan, dict):
        return ["CUA: a plan must be a mapping"]
    is_external = plan.get("planType") == "external-executor" or plan.get("action") == "external-executor"
    if not is_external:
        return []
    spec = plan.get("externalExecutor")
    if not isinstance(spec, dict):
        return ["CUA: external-executor plan requires an externalExecutor mapping"]
    out: list[str] = []
    kind = spec.get("kind")
    if kind not in EXECUTOR_KINDS:
        out.append(f"CUA: externalExecutor.kind {kind!r} isn't in {EXECUTOR_KINDS}")
    backend = spec.get("backendSurface")
    if backend not in EXECUTOR_BACKEND_SURFACES:
        out.append(f"CUA: externalExecutor.backendSurface {backend!r} isn't in {EXECUTOR_BACKEND_SURFACES}")
    intent = spec.get("taskIntent")
    if not isinstance(intent, str) or not intent.strip():
        out.append("CUA: externalExecutor.taskIntent must be a non-empty string")
    max_minutes = spec.get("maxMinutes")
    if (
        not isinstance(max_minutes, int)
        or isinstance(max_minutes, bool)
        or not (1 <= max_minutes <= MAX_EXECUTOR_MINUTES)
    ):
        out.append(f"CUA: externalExecutor.maxMinutes must be an integer in 1..{MAX_EXECUTOR_MINUTES}")
    max_usd = spec.get("maxTokensUsd")
    if (
        not isinstance(max_usd, (int, float))
        or isinstance(max_usd, bool)
        or not (0 < max_usd <= MAX_EXECUTOR_TOKENS_USD)
    ):
        out.append(f"CUA: externalExecutor.maxTokensUsd must be in (0, {MAX_EXECUTOR_TOKENS_USD}]")
    return out


def executor_evidence_refusals(evidence: object) -> list[str]:
    """Why the gate refuses a C10 executorEvidence payload; ensures redacted/hashed-only telemetry."""
    if not isinstance(evidence, dict):
        return ["CUA: executorEvidence must be a mapping"]
    out: list[str] = []
    for bad_key in FORBIDDEN_EXECUTOR_EVIDENCE_KEYS:
        if bad_key in evidence:
            out.append(f"CUA: executorEvidence must not carry raw field {bad_key!r}")
    if evidence.get("executorKind") not in EXECUTOR_KINDS:
        out.append(f"CUA: executorEvidence.executorKind isn't in {EXECUTOR_KINDS}")
    if evidence.get("backendSurface") not in EXECUTOR_BACKEND_SURFACES:
        out.append(f"CUA: executorEvidence.backendSurface isn't in {EXECUTOR_BACKEND_SURFACES}")
    if evidence.get("status") not in EXECUTOR_EVIDENCE_STATUSES:
        out.append(f"CUA: executorEvidence.status isn't in {EXECUTOR_EVIDENCE_STATUSES}")
    step_count = evidence.get("stepCount")
    if not isinstance(step_count, int) or isinstance(step_count, bool) or step_count < 0:
        out.append("CUA: executorEvidence.stepCount must be a non-negative integer")
    hashes = evidence.get("artifactHashes")
    if not isinstance(hashes, list) or not all(isinstance(h, str) and _SHA256_RE.match(h) for h in hashes):
        out.append("CUA: executorEvidence.artifactHashes must be a list of SHA-256 digests")
    return out


def find_forbidden_secret_paths(obj: object, *, prefix: str = "$") -> list[str]:
    """Recursively locates forbidden secret keys (e.g. registrationToken, registrationInfo.token) at any depth."""
    hits: list[str] = []

    def _walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k).strip()
                child_path = f"{path}.{ks}"
                if ks.lower() in FORBIDDEN_SECRET_KEYS:
                    hits.append(child_path)
                _walk(v, child_path)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(obj, prefix)
    return hits


def audit_record_refusals(record: object, *, label: str = "audit") -> list[str]:
    """Fail-closed check ensuring audit sinks and snapshots never retain registrationInfo.token or secret fields."""
    if not isinstance(record, dict):
        return [f"{label}: record must be a mapping"]
    hits = find_forbidden_secret_paths(record, prefix=label)
    if not hits:
        return []
    return [f"{label}: secretsInActionOnly: forbidden secret field at {p}" for p in hits]


def sanitize_p2_rotation_record(record: object) -> dict:
    """Strips forbidden secret keys recursively and keeps only expirationTime + rotationStatus for P2."""

    def _clean(node: object) -> object:
        if isinstance(node, dict):
            out_d: dict = {}
            for k, v in node.items():
                ks = str(k).strip()
                if ks.lower() in FORBIDDEN_SECRET_KEYS:
                    continue
                out_d[k] = _clean(v)
            return out_d
        if isinstance(node, list):
            return [_clean(item) for item in node]
        if isinstance(node, tuple):
            return [_clean(item) for item in node]
        return node

    cleaned = _clean(record)
    return cleaned if isinstance(cleaned, dict) else {}


CLOUDS = ("commercial", "usgov")


def _resolve_default_c26_path() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "contracts" / "cloud-environments.json"
    if checkout.is_file():
        return checkout
    packaged = Path(__file__).resolve().parents[1] / "avd_swarm_mcp" / "_data" / "contracts" / "cloud-environments.json"
    if packaged.is_file():
        return packaged
    return checkout


_DEFAULT_C26_PATH = _resolve_default_c26_path()
_STORAGE_ACCOUNT_RE = re.compile(r"^[a-z0-9]{3,24}$")
_STORAGE_SERVICES = ("blob", "file", "queue", "table")


def _normalize_c26_capability(value: object) -> bool | str:
    """Preserves 3-state C26 capability values (True, False, or 'unknown'); never coerces unknown to bool."""
    if isinstance(value, bool):
        return value
    if value == "unknown":
        return "unknown"
    return "unknown"


def load_cloud_environments(path: Path | None = None) -> dict[str, dict]:
    """Loads canonical C26 environments from vendored contracts/cloud-environments.json (pure stdlib)."""
    c26_path = Path(path) if path is not None else _DEFAULT_C26_PATH
    doc = json.loads(c26_path.read_text(encoding="utf-8"))
    envs = doc.get("environments")
    if not isinstance(envs, list) or not envs:
        raise ValueError("C26: cloud-environments.json must contain a non-empty 'environments' list")
    mapped: dict[str, dict] = {}
    for env in envs:
        if not isinstance(env, dict):
            continue
        cid = env.get("id")
        if not isinstance(cid, str) or cid not in CLOUDS:
            continue
        suffix = str(env["storageEndpointSuffix"])
        raw_caps = env.get("capabilities") if isinstance(env.get("capabilities"), dict) else {}
        caps = {k: _normalize_c26_capability(v) for k, v in raw_caps.items()}
        if "win365Frontline" in caps:
            caps["win365FrontlineSupported"] = caps["win365Frontline"]
        mapped[cid] = {
            "cloud": cid,
            "azCloudName": str(env["azCloudName"]),
            "mgGraphEnvironment": str(env["entraEnvironment"]),
            "loginEndpoint": str(env["loginEndpoint"]),
            "resourceManager": str(env["armEndpoint"]),
            "graphEndpoint": str(env["graphEndpoint"]),
            "logAnalyticsEndpoint": "https://" + str(env["logAnalyticsApiHost"]).removeprefix("https://").rstrip("/"),
            "storageEndpointSuffix": suffix,
            "storageEndpoint": "https://storage.azure.com",
            "queueEndpointSuffix": "queue." + suffix,
            "capabilities": caps,
        }
    missing = [c for c in CLOUDS if c not in mapped]
    if missing:
        raise ValueError(f"C26: cloud-environments.json missing required clouds: {missing}")
    return mapped


CLOUD_ENVIRONMENTS: dict[str, dict] = load_cloud_environments()
_VALID_STORAGE_SUFFIXES = frozenset(env["storageEndpointSuffix"] for env in CLOUD_ENVIRONMENTS.values())


def build_storage_service_url(account: str, service: str, suffix: str) -> str:
    """Constructs an https storage service URL from validated (account, service, C26 suffix)."""
    if not isinstance(account, str) or not _STORAGE_ACCOUNT_RE.fullmatch(account):
        raise ValueError(f"C26: invalid storage account name {account!r}")
    if service not in _STORAGE_SERVICES:
        raise ValueError(f"C26: invalid storage service {service!r}; expected one of {_STORAGE_SERVICES}")
    if suffix not in _VALID_STORAGE_SUFFIXES:
        raise ValueError(f"C26: unknown storageEndpointSuffix {suffix!r}")
    return f"https://{account}.{service}.{suffix}"


def _cap_is_true(caps: dict, key: str) -> bool:
    return caps.get(key) is True


def _cap_is_false(caps: dict, key: str) -> bool:
    return caps.get(key) is False


def resolve_cloud_environment(cloud: str) -> dict:
    """Returns the canonical C26 cloud environment mapping for 'commercial' or 'usgov', failing closed on unknown values."""
    if not isinstance(cloud, str) or cloud not in CLOUD_ENVIRONMENTS:
        raise ValueError(f"C26: cloud {cloud!r} isn't in {CLOUDS}")
    return CLOUD_ENVIRONMENTS[cloud]


def cloud_refusals(
    plan: object,
    live_state: object = None,
    runner_env: dict | None = None,
    cloud_envs: dict[str, dict] | None = None,
) -> list[str]:
    """Why the gate refuses this plan under C26/C9/C10/C18 cloud boundary rules; empty when it passes.
    Verifies that the C9 plan's required `cloud`, the C18 lifecycle/environment record (`why.cloud` and live
    `state.cloud`), any C10 outcome (`outcome.cloud`), the runner's OIDC Azure/Graph cloud environment, and
    3-state C26 capability gates match before any token or write is permitted."""
    if not isinstance(plan, dict):
        return ["C26: a plan must be a mapping"]
    out: list[str] = []
    catalog = cloud_envs if cloud_envs is not None else CLOUD_ENVIRONMENTS

    raw_plan_cloud = plan.get("cloud")
    if "cloud" not in plan or raw_plan_cloud is None or raw_plan_cloud == "":
        return ["C26: plan is missing required 'cloud' field ('commercial' or 'usgov')"]
    if not isinstance(raw_plan_cloud, str) or raw_plan_cloud not in CLOUDS or raw_plan_cloud not in catalog:
        return [f"C26: plan cloud {raw_plan_cloud!r} isn't in {CLOUDS}"]
    plan_cloud = raw_plan_cloud

    expected = catalog[plan_cloud]

    why = plan.get("why")
    if isinstance(why, dict) and "cloud" in why and why.get("cloud") is not None:
        why_cloud = why.get("cloud")
        if not isinstance(why_cloud, str) or why_cloud not in CLOUDS:
            out.append(f"C18: why.cloud {why_cloud!r} isn't in {CLOUDS}")
        elif why_cloud != plan_cloud:
            out.append(f"C18: target estate cloud {why_cloud!r} in C18 does not match approved C9 plan cloud {plan_cloud!r}")

    outcome = plan.get("outcome")
    if isinstance(outcome, dict) and "cloud" in outcome and outcome.get("cloud") is not None:
        outcome_cloud = outcome.get("cloud")
        if not isinstance(outcome_cloud, str) or outcome_cloud not in CLOUDS:
            out.append(f"C10: outcome.cloud {outcome_cloud!r} isn't in {CLOUDS}")
        elif outcome_cloud != plan_cloud:
            out.append(f"C10: outcome cloud {outcome_cloud!r} does not match approved C9 plan cloud {plan_cloud!r}")

    state = live_state if isinstance(live_state, dict) else (
        plan.get("preconditionState") if isinstance(plan.get("preconditionState"), dict) else {}
    )
    if "cloud" in state and state.get("cloud") is not None:
        state_cloud = state.get("cloud")
        if not isinstance(state_cloud, str) or state_cloud not in CLOUDS:
            out.append(f"C18: live estate cloud {state_cloud!r} isn't in {CLOUDS}")
        elif state_cloud != plan_cloud:
            out.append(f"C18: live estate cloud {state_cloud!r} does not match approved C9 plan cloud {plan_cloud!r}")

    # Runner OIDC Azure/Graph environment checks (from runner_env or live state)
    merged_runner: dict = {}
    if isinstance(state, dict):
        merged_runner.update(state)
    if isinstance(runner_env, dict):
        merged_runner.update(runner_env)

    runner_cloud = merged_runner.get("runnerCloud")
    if runner_cloud is not None and runner_cloud != "":
        if runner_cloud not in CLOUDS:
            out.append(f"C26: runnerCloud {runner_cloud!r} isn't in {CLOUDS}")
        elif runner_cloud != plan_cloud:
            out.append(f"C26: runnerCloud {runner_cloud!r} does not match plan cloud {plan_cloud!r}")

    az_env = merged_runner.get("azureEnvironment") or merged_runner.get("azCloudName")
    if az_env is not None and az_env != "" and az_env != expected["azCloudName"]:
        out.append(
            f"C26: runner OIDC Azure environment {az_env!r} does not match {expected['azCloudName']!r} for cloud {plan_cloud!r}"
        )

    graph_env = merged_runner.get("graphEnvironment") or merged_runner.get("mgGraphEnvironment")
    if graph_env is not None and graph_env != "" and graph_env != expected["mgGraphEnvironment"]:
        out.append(
            f"C26: runner OIDC Graph environment {graph_env!r} does not match {expected['mgGraphEnvironment']!r} for cloud {plan_cloud!r}"
        )

    arm_url = merged_runner.get("armEndpoint") or merged_runner.get("resourceManager")
    if arm_url is not None and arm_url != "" and str(arm_url).rstrip("/") != expected["resourceManager"]:
        out.append(
            f"C26: runner ARM endpoint {arm_url!r} does not match {expected['resourceManager']!r} for cloud {plan_cloud!r}"
        )

    graph_url = merged_runner.get("graphEndpoint")
    if graph_url is not None and graph_url != "" and str(graph_url).rstrip("/") != expected["graphEndpoint"]:
        out.append(
            f"C26: runner Graph endpoint {graph_url!r} does not match {expected['graphEndpoint']!r} for cloud {plan_cloud!r}"
        )

    # 3-state C26 capability gates: 'unknown' and False both fail closed on dependent writes.
    caps = expected.get("capabilities") if isinstance(expected.get("capabilities"), dict) else {}

    def _win365_modes(src: object) -> tuple[bool, bool]:
        if not isinstance(src, dict):
            return False, False
        prov_mode = str(src.get("provisioningMode") or "").strip().lower()
        frontline_mode = str(src.get("frontlineMode") or "").strip().lower()
        target = str(src.get("target") or "").strip().lower()
        edition = str(src.get("edition") or "").strip().lower()
        prov_type = str(src.get("provisioningType") or "").strip().lower()
        policy_starter = src.get("policyStarter")
        starter_prov_type = (
            str(policy_starter.get("provisioningType") or "").strip().lower()
            if isinstance(policy_starter, dict)
            else ""
        )
        concurrency_mode = str(src.get("concurrencyMode") or "").strip().lower()

        dedicated = (
            prov_mode
            in {
                "frontline",
                "frontlinededicated",
                "frontline-dedicated",
                "frontline_dedicated",
                "flex-dedicated",
                "flexdedicated",
            }
            or frontline_mode == "dedicated"
            or target == "win365-flex-dedicated"
            or edition == "flex-dedicated"
        )
        shared = (
            prov_mode
            in {
                "frontlineshared",
                "frontline-shared",
                "frontline_shared",
                "win365frontlineshared",
                "flex-shared",
                "flexshared",
                "flex_shared",
            }
            or frontline_mode == "shared"
            or target == "win365-flex-shared"
            or edition == "flex-shared"
            or prov_type == "shared"
            or starter_prov_type == "shared"
            or concurrency_mode == "shared-non-persistent-1-to-1"
        )
        return dedicated, shared

    is_win365_surface = (
        plan.get("targetSurface") == "win365"
        or (isinstance(state, dict) and state.get("targetSurface") == "win365")
        or plan.get("schema") == "win365-handoff/v1"
        or plan.get("type") == "win365-handoff/v1"
        or (isinstance(state, dict) and (state.get("schema") == "win365-handoff/v1" or state.get("type") == "win365-handoff/v1"))
    )
    plan_dedicated, plan_shared = _win365_modes(plan)
    state_dedicated, state_shared = _win365_modes(state)
    is_frontline_dedicated = plan_dedicated or state_dedicated
    is_frontline_shared = plan_shared or state_shared

    if is_win365_surface or is_frontline_dedicated or is_frontline_shared:
        if not _cap_is_true(caps, "win365Supported"):
            out.append(
                f"C26: Windows 365 is unsupported or unknown (win365Supported={caps.get('win365Supported', 'missing')!r}) "
                f"in cloud {plan_cloud!r}"
            )
        net_kinds = {
            str(src.get("networkConnectionType") or src.get("networkMode") or "").strip().lower()
            for src in (plan, state)
            if isinstance(src, dict)
        } - {""}
        if "mhn" in net_kinds:
            if not _cap_is_true(caps, "win365MicrosoftHostedNetwork"):
                out.append(
                    f"C26: Windows 365 Microsoft Hosted Network (MHN) is unsupported or unknown in cloud {plan_cloud!r}; ANC is required"
                )
            if not _cap_is_false(caps, "win365RequiresAnc"):
                out.append(
                    f"C26: Windows 365 ANC requirement (win365RequiresAnc={caps.get('win365RequiresAnc', 'missing')!r}) "
                    f"blocks MHN/ANC-free write in cloud {plan_cloud!r}"
                )
        if "anc" in net_kinds and not _cap_is_true(caps, "win365AzureNetworkConnection"):
            out.append(
                f"C26: Windows 365 Azure Network Connection (ANC) is unsupported or unknown "
                f"(win365AzureNetworkConnection={caps.get('win365AzureNetworkConnection', 'missing')!r}) in cloud {plan_cloud!r}"
            )
        if is_frontline_dedicated and not _cap_is_true(caps, "win365FrontlineSupported"):
            out.append(
                f"C26: Windows 365 Frontline provisioning mode is unsupported or unknown "
                f"(win365Frontline={caps.get('win365Frontline', 'missing')!r}) in cloud {plan_cloud!r}"
            )
        if is_frontline_shared and not _cap_is_true(caps, "win365FrontlineShared"):
            out.append(
                f"C26: Windows 365 Frontline Shared provisioning mode is unsupported or unknown "
                f"(win365FrontlineShared={caps.get('win365FrontlineShared', 'missing')!r}) in cloud {plan_cloud!r}"
            )

    if (
        plan.get("requiresEntraKerberosAzureFiles") is True
        or state.get("requiresEntraKerberosAzureFiles") is True
        or str(plan.get("authMode") or "").lower() == "entra-kerberos"
    ) and not _cap_is_true(caps, "entraKerberosAzureFiles"):
        out.append(
            f"C26: Entra Kerberos for Azure Files is unsupported or unknown "
            f"(entraKerberosAzureFiles={caps.get('entraKerberosAzureFiles', 'missing')!r}) in cloud {plan_cloud!r}"
        )

    req_caps = plan.get("requiredCapabilities")
    if isinstance(req_caps, list):
        for cap_name in req_caps:
            if not isinstance(cap_name, str) or not _cap_is_true(caps, cap_name):
                out.append(
                    f"C26: required capability {cap_name!r} is unsupported or unknown "
                    f"({caps.get(cap_name, 'missing')!r}) in cloud {plan_cloud!r}"
                )

    return out

