# avd-swarm gate: pre-execution live re-read, preconditions, and approved write runner (spec section 5, 5a, 6d, 6f).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""The governance gate's pre-approval check and post-approval `apply` step (avd-swarm#43):
1. Checks the kill switch first (`halt-actions` or `halt-all` refuses; an unreadable flag refuses).
2. Validates the plan's evidence provenance (V1-4), Desktop DevOps data-loss guard (D1), and `why` block (C18).
3. Validates every host precondition from spec section 5a (`notDrainedByOthers`, `noActiveSessions`,
   `notPowerLocked`, `notScalingExcluded`, `powerState != 'deallocated'`, `hostPoolAvailableHostsAbove`,
   `noInFlightPlanOnPool`, `serviceHealthClear`).
4. In `apply_approved_plan`, re-reads live target state before any write, rebuilds the canonical plan digest
   from the live state, and refuses if the live digest differs from the approved plan hash or if any live
   precondition fails (spec section 5 step 7 and section 6d).
5. Applies the reversible change via the caller's action runner, checks positive post-action verification
   (missing verification is a failure, never a pass; brain H5), and returns a redacted execution record
   carrying only `planId`, `planHash`, `action`, `passedCount`, `failedCount`, and `status` — never a target,
   parameter, resource ID, or host name (red team R17; spec section 5 step 5).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import unicodedata
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .arc import (
    arc_runcommand_refusals,
    is_arc_runcommand_plan,
    verify_pinned_script_lf_sha256,
)
from .cosign import verify_cosignature
from .evidence import (
    CLOUD_ENVIRONMENTS,  # noqa: F401
    CLOUDS,  # noqa: F401
    audit_record_refusals,
    cloud_refusals,
    data_loss_guard_refusals,
    executor_evidence_refusals,  # noqa: F401
    external_executor_refusals,
    find_forbidden_secret_paths,
    resolve_cloud_environment,  # noqa: F401
)
from .evidence import refusals as evidence_refusals
from .policy import policy_refusals

REPO_ROOT = Path(__file__).resolve().parents[2]
WHY_KINDS = ("build", "configure", "expand", "contract", "fix", "recover", "retire")
KILL_SWITCH_REFUSE_ACTIONS = ("halt-actions", "halt-agents", "halt-all")
HOST_ACTIONS = ("host.drain", "host.restart-agent", "host.recycle-empty", "host.reregister", "host.stop", "host.resume")
HOST_POOL_ACTIONS = ("host.rdp-lockdown", "host.rotate-and-drain")
VALID_HOST_PLACEMENTS = ("azure", "azure-local", "avd-hybrid", "mixed")
READ_ONLY_ACTIONS = frozenset({"host.arc-diagnostics"})
ARC_COMPATIBLE_HOOK_ACTIONS = frozenset({"host.restart-agent", "host.arc-diagnostics"})
PLACEMENT_ALLOWED_ACTIONS: dict[str, frozenset[str]] = {
    "azure": frozenset(HOST_ACTIONS) | frozenset(HOST_POOL_ACTIONS) | READ_ONLY_ACTIONS,
    "azure-local": frozenset({"host.drain", "host.restart-agent"}) | READ_ONLY_ACTIONS,
    "avd-hybrid": frozenset({"host.drain", "host.restart-agent"}) | READ_ONLY_ACTIONS,
    "mixed": READ_ONLY_ACTIONS,
}
_PLACEMENT_BLOCK_CONTEXT: dict[str, str] = {
    "azure": "only allowlisted Azure AVD host, host-pool, and read-only actions are permitted (default-deny)",
    "azure-local": (
        "blocks Azure IaaS VM additions, Azure Files profile migration (ADR 0023), "
        "lifecycle power/recycle/reregister, Autoscale, Start VM on Connect, and Session Host Configuration"
    ),
    "avd-hybrid": (
        "blocks Autoscale plans, Start VM on Connect, Azure VM start/stop/deallocate/recycle/reregister, "
        "and Session Host Configuration"
    ),
    "mixed": (
        "fail closed on all lifecycle, scaling, VM-addition, and storage mutations until split "
        "(read-only actions only)"
    ),
}
FORBIDDEN_PLAN_SECRET_KEYS = (
    "registrationToken",
    "registrationInfo.token",
    "token",
    "secret",
    "password",
    "keyVaultSecretValue",
)
P1_ALLOWED_CUSTOM_RDP_KEYS = frozenset(
    {
        "drivestoredirect",
        "redirectclipboard",
        "redirectprinters",
        "redirectcomports",
        "redirectsmartcards",
        "enablecredsspsupport",
        "authentication level",
        "audiocapturemode",
        "camerastoredirect",
        "usbdevicestoredirect",
        "redirectwebauthn",
    }
)
_P1_VALUE_RE = re.compile(r"^(i|s):[A-Za-z0-9._:,*-]*\Z")
_BATCH_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


def approval_batch_refusals(
    plan: object,
    runner_env: dict | None = None,
    expected_batch_hash: str | None = None,
) -> list[str]:
    """Fail-closed validation of L2 `approvalBatchHash` digests using constant-time `hmac.compare_digest`."""
    has_expected = expected_batch_hash is not None
    has_plan = isinstance(plan, dict) and "approvalBatchHash" in plan
    has_env = isinstance(runner_env, dict) and "approvalBatchHash" in runner_env
    if not (has_expected or has_plan or has_env):
        return []

    out: list[str] = []
    digests: list[str] = []
    sources: list[tuple[str, object]] = []
    if has_expected:
        sources.append(("expected", expected_batch_hash))
    if has_plan and isinstance(plan, dict):
        sources.append(("plan", plan.get("approvalBatchHash")))
    if has_env and isinstance(runner_env, dict):
        sources.append(("runner_env", runner_env.get("approvalBatchHash")))

    for label, val in sources:
        if not isinstance(val, str) or not _BATCH_SHA256_RE.fullmatch(val):
            out.append(f"approval-batch: {label} approvalBatchHash must be a 64-char lowercase hex SHA-256 digest")
        else:
            digests.append(val)

    if (has_expected or has_env) and not has_plan:
        out.append("approval-batch: plan is missing approvalBatchHash")

    if len(digests) >= 2:
        anchor = digests[0]
        for other in digests[1:]:
            if not hmac.compare_digest(anchor, other):
                out.append("approval-batch: approvalBatchHash mismatch")
                break

    return out


def is_arc_compatible_action(action: str) -> bool:
    """Returns True only for canonical Wave 2C Arc-compatible hook action IDs (no alias matching)."""
    if not isinstance(action, str) or not action:
        return False
    canon = unicodedata.normalize("NFKC", action).strip().casefold()
    return action == canon and action in ARC_COMPATIBLE_HOOK_ACTIONS


def _canonicalize_placement(raw_value: object, source: str) -> tuple[str | None, list[str]]:
    if raw_value is None:
        return None, []
    if not isinstance(raw_value, str) or not raw_value:
        return None, [f"placement: {source} hostPlacement must be a non-empty string in {VALID_HOST_PLACEMENTS}"]
    canon = unicodedata.normalize("NFKC", raw_value).strip().casefold()
    if raw_value != canon:
        return None, [
            f"placement: {source} hostPlacement {raw_value!r} is non-canonical; whitespace, case, and Unicode aliases are refused"
        ]
    if canon not in VALID_HOST_PLACEMENTS:
        return None, [f"placement: {source} hostPlacement {canon!r} is not in {VALID_HOST_PLACEMENTS}"]
    return canon, []


def placement_refusals(plan: object, state: object = None) -> list[str]:
    """Evaluates canonicalized action-ID allowlisting and default-deny placement guardrails.
    Blocks whitespace/case/NFKC homoglyph action aliases, unknown actions, placement drift,
    and mutations disallowed for azure-local, avd-hybrid, or mixed host placements."""
    if not isinstance(plan, dict):
        return ["placement: plan must be a mapping"]
    out: list[str] = []

    raw_action = plan.get("action")
    action_canonical = False
    if not isinstance(raw_action, str) or not raw_action:
        out.append("placement: action must be a non-empty canonical string")
    else:
        canon_action = unicodedata.normalize("NFKC", raw_action).strip().casefold()
        if not canon_action:
            out.append("placement: action must be a non-empty canonical string")
        elif raw_action != canon_action:
            out.append(
                f"placement: action {raw_action!r} is non-canonical; whitespace, case, and Unicode aliases are refused"
            )
        else:
            action_canonical = True

    plan_hp, plan_hp_errs = _canonicalize_placement(plan.get("hostPlacement"), "plan")
    raw_state_hp = state.get("hostPlacement") if isinstance(state, dict) else None
    state_hp, state_hp_errs = _canonicalize_placement(raw_state_hp, "live")
    out.extend(plan_hp_errs)
    out.extend(state_hp_errs)

    if plan_hp_errs:
        return out

    effective_plan_hp = plan_hp if plan_hp is not None else "azure"
    if not state_hp_errs and state_hp is not None and state_hp != effective_plan_hp:
        out.append(
            f"placement: live hostPlacement {state_hp!r} disagrees with plan hostPlacement {effective_plan_hp!r}"
        )

    if action_canonical:
        allowed = PLACEMENT_ALLOWED_ACTIONS[effective_plan_hp]
        if raw_action not in allowed:
            out.append(
                f"placement ({effective_plan_hp}): action {raw_action!r} is not allowlisted; "
                f"{_PLACEMENT_BLOCK_CONTEXT[effective_plan_hp]}"
            )

    return out


def load_action_catalog(root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Loads all action manifests from catalog/actions/*.yml."""
    base = (root or REPO_ROOT) / "catalog/actions"
    if not base.is_dir():
        return {}
    out: dict[str, dict[str, Any]] = {}
    for path in sorted(base.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("id"), str):
            out[data["id"]] = data
    return out


def load_compliance_policy(root: Path | None = None) -> dict[str, Any]:
    """Loads Defender for Cloud / Azure Policy compliance gate settings from governance/compliance.yml."""
    path = (root or REPO_ROOT) / "governance/compliance.yml"
    if not path.is_file():
        return {"floor": 70.0, "verifyMinutes": 30, "standards": ["microsoft-cloud-security-benchmark"], "allowedMayLowerControls": []}
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def why_refusals(plan: object) -> list[str]:
    """Why the gate refuses this plan's `why` block (contract C18, spec section 6f); empty when it passes."""
    if not isinstance(plan, dict):
        return ["C18: a plan must be a mapping"]
    why = plan.get("why")
    if not isinstance(why, dict):
        return ["C18: a plan needs a why block"]
    out: list[str] = []
    kind = why.get("kind")
    if kind not in WHY_KINDS:
        out.append(f"C18: why.kind {kind!r} isn't in {WHY_KINDS}")
    decision = why.get("decision")
    draft = why.get("draft")
    if not decision and not isinstance(draft, dict):
        out.append("C18: why needs an accepted decision ID or a draft decision")
    if isinstance(draft, dict):
        alternatives = draft.get("alternatives")
        if not isinstance(alternatives, list) or len(alternatives) == 0:
            out.append("C18: why.draft needs at least one alternative")
    return out


def catalog_action_refusals(
    plan: object,
    state: object,
    runner_env: dict | None = None,
    root: Path | None = None,
) -> list[str]:
    """Evaluates catalog membership, section 5a rate limits & 24h circuit breaker, Run Command script hash &
    dedicated identity, secret-in-plan refusal, and governance section 2.5 compliance gate rules."""
    if not isinstance(plan, dict):
        return ["5a: plan must be a mapping"]
    base_root = root or REPO_ROOT
    catalog = load_action_catalog(base_root)
    action = str(plan.get("action") or "")
    if not catalog or action not in catalog:
        return [f"5a: action {action!r} is not in catalog/actions/"]

    manifest = catalog[action]
    out: list[str] = []
    st = state if isinstance(state, dict) else {}

    # 1. Secrets never enter the plan or state at any nesting depth (registrationInfo.token, etc.)
    for src_label, src_obj in (("plan", plan), ("state", st)):
        for secret_path in find_forbidden_secret_paths(src_obj, prefix=src_label):
            out.append(f"5a: secretsInActionOnly: {src_label} or state must never carry secret field {secret_path!r}")

    # 2. Rate limits and 24-hour circuit breaker from the action manifest
    limits = manifest.get("limits") if isinstance(manifest.get("limits"), dict) else {}
    per_hour_cap = limits.get("perHour", 1)
    per_host_day_cap = limits.get("perHostPerDay", 1)
    cb_cap = limits.get("circuitBreakerFailures24h", 3)

    plans_last_hour = st.get("plansInLastHour", 0)
    if isinstance(plans_last_hour, bool) or not isinstance(plans_last_hour, int) or plans_last_hour < 0:
        out.append("5a: limits.perHour: plansInLastHour must be a non-negative integer")
    elif plans_last_hour >= per_hour_cap:
        out.append(f"5a: limits.perHour: {plans_last_hour} plan(s) in the last hour reaches cap {per_hour_cap} for {action}")

    plans_host_day = st.get("plansForHostInLast24h", 0)
    if isinstance(plans_host_day, bool) or not isinstance(plans_host_day, int) or plans_host_day < 0:
        out.append("5a: limits.perHostPerDay: plansForHostInLast24h must be a non-negative integer")
    elif plans_host_day >= per_host_day_cap:
        out.append(
            f"5a: limits.perHostPerDay: {plans_host_day} plan(s) on target host in 24h reaches cap {per_host_day_cap} for {action}"
        )

    failures_24h = st.get("failuresInLast24h", 0)
    if isinstance(failures_24h, bool) or not isinstance(failures_24h, int) or failures_24h < 0:
        out.append("5a: limits.circuitBreakerFailures24h: failuresInLast24h must be a non-negative integer")
    elif failures_24h >= cb_cap:
        out.append(
            f"5a: circuit breaker tripped for {action}: {failures_24h} failed verification(s)/rollback(s) in 24h (cap {cb_cap})"
        )

    # 3. Dual-transport Run Command vs Arc Run Command enforcement (spec section 5a, ADR 0069 Wave 2C)
    if "transport" in plan and plan.get("transport") not in ("runCommand", "arcRunCommand"):
        out.append(f"5a: unsupported transport {plan.get('transport')!r}")

    if is_arc_runcommand_plan(plan, st):
        if "runCommand" in plan and plan.get("runCommand") is not None:
            out.append("5a: Arc plan must not specify Azure VM runCommand")
        if plan.get("transport") == "runCommand":
            out.append("5a: Arc plan must not specify transport='runCommand'")
        out.extend(arc_runcommand_refusals(plan, st, manifest, runner_env=runner_env, root=base_root))
    else:
        if "arcRunCommand" in plan or plan.get("transport") == "arcRunCommand":
            out.append("5a: Azure VM plan must not specify arcRunCommand or transport=arcRunCommand")
        if isinstance(runner_env, dict) and runner_env.get("approveEnvironment") == "approve-arc":
            out.append("5a: non-Arc plan must not run in approve-arc environment")
        cat_rc = manifest.get("runCommand")
        plan_rc = plan.get("runCommand")
        if plan_rc is not None and not isinstance(cat_rc, dict):
            out.append(f"5a: action {action} does not permit Run Command")
        if isinstance(cat_rc, dict):
            for forbidden_rc_key in ("inlineScript", "parameters", "args"):
                if forbidden_rc_key in plan or (isinstance(plan_rc, dict) and forbidden_rc_key in plan_rc):
                    out.append(f"5a: Run Command takes no {forbidden_rc_key} from the agent")
            script_rel = str(cat_rc.get("script") or "")
            pinned_sha = str(cat_rc.get("sha256") or "")
            dedicated_id = str(cat_rc.get("identity") or "")
            script_path = base_root / script_rel
            if not script_path.is_file():
                out.append(f"5a: Run Command script {script_rel!r} is missing")
            else:
                actual_sha = hashlib.sha256(script_path.read_bytes()).hexdigest()
                if actual_sha != pinned_sha:
                    out.append(f"5a: Run Command script {script_rel} sha256 {actual_sha} does not match catalog pin {pinned_sha}")
            if isinstance(plan_rc, dict):
                if "script" in plan_rc and plan_rc.get("script") != script_rel:
                    out.append(f"5a: plan runCommand.script {plan_rc.get('script')!r} does not match catalog {script_rel!r}")
                if "sha256" in plan_rc and plan_rc.get("sha256") != pinned_sha:
                    out.append(f"5a: plan runCommand.sha256 {plan_rc.get('sha256')!r} does not match catalog {pinned_sha!r}")
                if "identity" in plan_rc and plan_rc.get("identity") != dedicated_id:
                    out.append(
                        f"5a: plan runCommand.identity {plan_rc.get('identity')!r} does not match dedicated identity {dedicated_id!r}"
                    )
                if plan_rc.get("deleteRunCommandAfter", True) is not True:
                    out.append("5a: Run Command must set deleteRunCommandAfter: true")
            if "runCommandSha256" in st and st.get("runCommandSha256") != pinned_sha:
                out.append("5a: live Run Command script sha256 does not match catalog pin")
            if (
                isinstance(runner_env, dict)
                and "approveIdentity" in runner_env
                and runner_env.get("approveIdentity") != dedicated_id
            ):
                out.append(
                    f"5a: runner approveIdentity {runner_env.get('approveIdentity')!r} does not match dedicated {dedicated_id!r}"
                )

    if "armAction" in manifest:
        cat_arm = manifest.get("armAction")
        if not isinstance(cat_arm, dict):
            out.append(f"5a: action {action} has invalid armAction manifest")
        else:
            script_rel = str(cat_arm.get("script") or "")
            pinned_sha = str(cat_arm.get("sha256") or "")
            dedicated_id = str(cat_arm.get("identity") or "")
            dedicated_env = str(cat_arm.get("environment") or "")
            out.extend(verify_pinned_script_lf_sha256(base_root, script_rel, pinned_sha))
            if isinstance(runner_env, dict):
                if (
                    "approveIdentity" in runner_env
                    and runner_env.get("approveIdentity")
                    and runner_env.get("approveIdentity") != dedicated_id
                ):
                    out.append(
                        f"5a: runner approveIdentity {runner_env.get('approveIdentity')!r} does not match dedicated {dedicated_id!r}"
                    )
                if (
                    "approveEnvironment" in runner_env
                    and runner_env.get("approveEnvironment")
                    and runner_env.get("approveEnvironment") != dedicated_env
                ):
                    out.append(
                        f"5a: runner approveEnvironment {runner_env.get('approveEnvironment')!r} does not match {dedicated_env!r}"
                    )

    if action == "host.rdp-lockdown":
        out.extend(p1_rdp_lockdown_refusals(plan, st, runner_env=runner_env, manifest=manifest))
    elif action == "host.rotate-and-drain":
        out.extend(p2_rotate_and_drain_refusals(plan, st, runner_env=runner_env, manifest=manifest))
    elif action == "intune.hardening-revert" or manifest.get("kind") == "intune":
        out.extend(p3_intune_refusals(plan, st, runner_env=runner_env, manifest=manifest))

    # 4. Compliance gate (governance.md section 2.5)
    compliance_policy = load_compliance_policy(base_root)
    effect = str(plan.get("complianceEffect") or manifest.get("complianceEffect") or "none").strip()
    if effect.startswith("may-lower"):
        raw_controls = effect[len("may-lower") :].strip()
        controls = [c.strip() for c in raw_controls.split(",") if c.strip()]
        allowed_controls = set(compliance_policy.get("allowedMayLowerControls") or [])
        disallowed = [c for c in controls if c not in allowed_controls]
        if not controls or disallowed:
            out.append(
                f"2.5: complianceEffect {effect!r} refused: control(s) {disallowed or ['unspecified']} not allowed in governance/compliance.yml"
            )
        if st.get("observerVerdict") != "allow":
            out.append("2.5: may-lower plan requires an explicit observer verdict 'allow' (governance section 2.2, 2.5)")
        stop_spend = bool(plan.get("stopSpend") is True or action == "host.stop")
        floor = float(compliance_policy.get("floor", 70.0))
        score = st.get("secureScore")
        if not stop_spend:
            if isinstance(score, bool) or not isinstance(score, (int, float)):
                out.append(f"2.5: may-lower plan requires current Defender secureScore (floor {floor})")
            elif float(score) < floor:
                out.append(f"2.5: secureScore {score} is below compliance floor {floor} in governance/compliance.yml")

    return out


def host_precondition_refusals(action: str, state: object, plan_id: str = "") -> list[str]:
    """Evaluates spec section 5a host preconditions against a snapshot or live state dict.
    Any missing or unreadable field fails closed."""
    if action not in HOST_ACTIONS:
        return []
    if not isinstance(state, dict):
        return ["5a: host state is missing or unreadable"]
    out: list[str] = []

    # 1. Never undrain a host someone else drained (notDrainedByOthers)
    allow_new_session = state.get("allowNewSession")
    drained_by_plan = state.get("drainedByPlanId")
    if allow_new_session is None or not isinstance(allow_new_session, bool):
        out.append("5a: allowNewSession is unknown (notDrainedByOthers fails closed)")
    elif (
        allow_new_session is False
        and drained_by_plan
        not in (plan_id, None if action == "host.drain" and state.get("initialAllowNewSession") is False else plan_id)
        and not (action == "host.drain" and state.get("preserveInitialDrainState") is True)
    ):
        out.append("5a: notDrainedByOthers: host is already in drain mode set by another actor")

    # 2. Unknown sessions count as occupied (noActiveSessions)
    if action in ("host.restart-agent", "host.recycle-empty", "host.reregister", "host.stop"):
        heartbeat_fresh = state.get("heartbeatFresh")
        active_sessions = state.get("activeSessions")
        recent_connections = state.get("recentConnectionsInWindow")
        if heartbeat_fresh is not True or not isinstance(active_sessions, int) or isinstance(active_sessions, bool) or recent_connections is not False:
            out.append("5a: noActiveSessions: agent heartbeat must be fresh, activeSessions == 0, and no recent WVDConnections")
        elif active_sessions > 0:
            out.append(f"5a: noActiveSessions: host has {active_sessions} active session(s)")

    # 3. Not power-locked (notPowerLocked)
    power_locked = state.get("powerLocked")
    if power_locked is not False:
        out.append("5a: notPowerLocked: host carries power-locked tag or lock state is unknown")

    # 4. Not excluded from the scaling plan (notScalingExcluded)
    scaling_excluded = state.get("scalingExcluded")
    if scaling_excluded is not False:
        out.append("5a: notScalingExcluded: host carries scaling exclusion tag or state is unknown")

    # 5. Deallocated is not unhealthy
    power_state = state.get("powerState")
    if action != "host.resume" and power_state == "deallocated":
        out.append("5a: deallocated host is stopped on purpose and cannot be targeted by health/drain actions")
    elif not isinstance(power_state, str) or not power_state:
        out.append("5a: powerState is unknown")

    # 6. Availability floor (hostPoolAvailableHostsAbove)
    available_after = state.get("availableHostsAfterAction")
    required_floor = state.get("requiredAvailableHostsFloor")
    if (
        not isinstance(available_after, int)
        or isinstance(available_after, bool)
        or not isinstance(required_floor, int)
        or isinstance(required_floor, bool)
        or available_after < required_floor
    ):
        out.append("5a: hostPoolAvailableHostsAbove: available hosts after action would fall below demand + 1 or pool minimum")

    # 7. One host per pool at a time
    in_flight = state.get("inFlightPlanOnPool")
    if in_flight not in (None, False, "", plan_id):
        out.append("5a: another plan is already in flight on the same host pool")

    # 8. Service Health clear (serviceHealthClear: AVD)
    service_health = state.get("serviceHealthClear")
    if service_health is not True:
        out.append("5a: serviceHealthClear: active or unknown Azure Service Health incident in region")

    return out


def _flatten_object(node: object, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(node, dict):
        if not node and prefix:
            out[prefix] = "{}"
        for k, v in node.items():
            key_str = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten_object(v, key_str))
        return out
    if isinstance(node, list):
        out[prefix] = json.dumps(node, sort_keys=True, separators=(",", ":"))
        return out
    out[prefix] = json.dumps(node, sort_keys=True, separators=(",", ":"))
    return out


def detect_unexpected_hostpool_diff(before_obj: object, after_obj: object) -> list[str]:
    """Compares full host-pool ARM objects before and after P1 write, returning any unexpected changed fields."""
    if not isinstance(before_obj, dict) or not isinstance(after_obj, dict):
        return ["<unreadable-hostpool-object>"]
    ignored = frozenset(
        {
            "properties.customrdpproperty",
            "etag",
            "systemdata.lastmodifiedat",
            "systemdata.lastmodifiedby",
            "systemdata.lastmodifiedbytype",
        }
    )
    before_flat = _flatten_object(before_obj)
    after_flat = _flatten_object(after_obj)
    diffs: list[str] = []
    for path in sorted(set(before_flat) | set(after_flat)):
        if path.lower() in ignored:
            continue
        if path not in before_flat or path not in after_flat or before_flat[path] != after_flat[path]:
            diffs.append(path)
    return diffs


def p1_rdp_lockdown_refusals(
    plan: object,
    state: object = None,
    *,
    runner_env: dict | None = None,
    manifest: dict | None = None,
) -> list[str]:
    """Gate checks for P1 Emergency RDP Lockdown (`host.rdp-lockdown`, AVD-T06 / AVD-T08)."""
    if not isinstance(plan, dict):
        return ["P1: plan must be a mapping"]
    st = state if isinstance(state, dict) else {}
    out: list[str] = []

    if isinstance(runner_env, dict):
        if runner_env.get("approveIdentity") and runner_env.get("approveIdentity") != "approve-p1-rdp-lockdown":
            out.append("P1: approveIdentity must be 'approve-p1-rdp-lockdown'")
        if runner_env.get("approveEnvironment") and runner_env.get("approveEnvironment") != "approve-p1":
            out.append("P1: approveEnvironment must be 'approve-p1'")

    # Allowlisted customRdpProperty patch keys only
    patch = plan.get("customRdpPropertyPatch")
    if patch is None:
        patch = plan.get("patch")
    if not isinstance(patch, dict) or not patch:
        out.append("P1: plan requires non-empty allowlisted customRdpPropertyPatch mapping")
    else:
        for k, v in patch.items():
            ks = str(k)
            if ks not in P1_ALLOWED_CUSTOM_RDP_KEYS:
                out.append(f"P1: non-allowlisted host-pool or customRdpProperty key {ks!r} is refused")
                continue
            vs = str(v) if v is not None else ""
            if any(ch in vs for ch in ("\r", "\n", "\x00", ";")) or not _P1_VALUE_RE.fullmatch(vs):
                out.append(f"P1: customRdpProperty value for {ks!r} is invalid or contains delimiter/control chars")

    extra_patch_fields = plan.get("patchProperties")
    if isinstance(extra_patch_fields, dict) and set(extra_patch_fields) - {"customRdpProperty"}:
        out.append("P1: patchProperties may target customRdpProperty only")

    # ARM ETag (If-Match) concurrency check
    live_etag = st.get("etag")
    if not isinstance(live_etag, str) or not live_etag.strip():
        out.append("P1: live state is missing ARM ETag for If-Match concurrency check")
    elif "ifMatch" in plan:
        plan_etag = plan.get("ifMatch")
        if not isinstance(plan_etag, str) or not hmac.compare_digest(plan_etag.strip(), live_etag.strip()):
            out.append("P1: plan ifMatch ETag does not match live host pool ETag")

    # maxPoolsPerRun <= 3
    pools = plan.get("hostPoolNames")
    pool_count = len(pools) if isinstance(pools, list) and pools else st.get("poolsInPlan", plan.get("poolsInPlan", 1))
    if isinstance(pool_count, bool) or not isinstance(pool_count, int) or not (1 <= pool_count <= 3):
        out.append("P1: maxPoolsPerRun must be between 1 and 3")

    # Optional revertAfterHours TTL
    if "revertAfterHours" in plan and plan.get("revertAfterHours") is not None:
        ttl = plan.get("revertAfterHours")
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not (0 < float(ttl) <= 72):
            out.append("P1: revertAfterHours must be in (0, 72]")

    # Snapshot stores prior customRdpProperty scalar string ONLY
    snap = plan.get("rollbackSnapshot") or st.get("rollbackSnapshot")
    if snap is not None:
        if not isinstance(snap, dict):
            out.append("P1: rollbackSnapshot must be a mapping containing only prior customRdpProperty scalar string")
        else:
            bad_snap_keys = set(snap) - {"customRdpProperty", "schema", "planId", "revertAfterHours"}
            if bad_snap_keys:
                out.append(f"P1: rollbackSnapshot contains disallowed keys: {', '.join(sorted(bad_snap_keys))}")
            if "customRdpProperty" not in snap or not isinstance(snap.get("customRdpProperty"), str):
                out.append("P1: rollbackSnapshot.customRdpProperty must be a scalar string")

    if st.get("serviceHealthClear") is not True:
        out.append("P1: serviceHealthClear must be true")

    return out


def compute_cohort_drain_limit(
    healthy_active_hosts: int,
    max_drained_fraction: float,
    *,
    allow_single_host_override: bool = False,
    min_available_hosts: int = 1,
) -> dict[str, Any]:
    """Computes bounded P2 cohort drain limit (`floor(healthyActiveHosts * maxDrainedFraction)`)."""
    if isinstance(healthy_active_hosts, bool) or not isinstance(healthy_active_hosts, int) or healthy_active_hosts < 0:
        raise ValueError("healthy_active_hosts must be a non-negative integer")
    if isinstance(max_drained_fraction, bool) or not isinstance(max_drained_fraction, (int, float)) or not (0 < float(max_drained_fraction) <= 0.25):
        raise ValueError("max_drained_fraction must be in (0, 0.25]")
    if isinstance(min_available_hosts, bool) or not isinstance(min_available_hosts, int) or min_available_hosts < 1:
        raise ValueError("min_available_hosts must be an integer >= 1")

    max_drain = math.floor(healthy_active_hosts * float(max_drained_fraction))
    if max_drain < 1:
        if allow_single_host_override and healthy_active_hosts >= 1 and (healthy_active_hosts - 1) >= min_available_hosts:
            return {
                "status": "ok",
                "healthyActiveHosts": healthy_active_hosts,
                "maxDrainedFraction": float(max_drained_fraction),
                "maxDrainCount": 1,
                "allowedDrainCount": 1,
                "minAvailableHosts": min_available_hosts,
                "singleHostOverrideUsed": True,
            }
        return {
            "status": "insufficient_capacity",
            "healthyActiveHosts": healthy_active_hosts,
            "maxDrainedFraction": float(max_drained_fraction),
            "maxDrainCount": 0,
            "allowedDrainCount": 0,
            "minAvailableHosts": min_available_hosts,
            "singleHostOverrideUsed": False,
        }

    allowed = min(max_drain, max(0, healthy_active_hosts - min_available_hosts))
    if allowed < 1:
        return {
            "status": "insufficient_capacity",
            "healthyActiveHosts": healthy_active_hosts,
            "maxDrainedFraction": float(max_drained_fraction),
            "maxDrainCount": max_drain,
            "allowedDrainCount": 0,
            "minAvailableHosts": min_available_hosts,
            "singleHostOverrideUsed": False,
        }
    return {
        "status": "ok",
        "healthyActiveHosts": healthy_active_hosts,
        "maxDrainedFraction": float(max_drained_fraction),
        "maxDrainCount": max_drain,
        "allowedDrainCount": allowed,
        "minAvailableHosts": min_available_hosts,
        "singleHostOverrideUsed": False,
    }


def p2_rotate_and_drain_refusals(
    plan: object,
    state: object = None,
    *,
    runner_env: dict | None = None,
    manifest: dict | None = None,
) -> list[str]:
    """Gate checks for P2 Reg-Token Rotate & Cohort Drain (`host.rotate-and-drain`, AVD-T04 / AVD-T05 / AVD-T09)."""
    if not isinstance(plan, dict):
        return ["P2: plan must be a mapping"]
    st = state if isinstance(state, dict) else {}
    out: list[str] = []

    if isinstance(runner_env, dict):
        if runner_env.get("approveIdentity") and runner_env.get("approveIdentity") != "approve-p2-host-rotate-drain":
            out.append("P2: approveIdentity must be 'approve-p2-host-rotate-drain'")
        if runner_env.get("approveEnvironment") and runner_env.get("approveEnvironment") != "approve-p2":
            out.append("P2: approveEnvironment must be 'approve-p2'")

    # Strict secret invariant across plan, state, and any embedded snapshot or audit record
    for label, obj in (("plan", plan), ("state", st)):
        out.extend(audit_record_refusals(obj, label=f"P2:{label}"))

    # Capacity math
    frac = st.get("maxDrainedFraction", plan.get("maxDrainedFraction", 0.25))
    healthy_active = st.get("healthyActiveHosts", plan.get("healthyActiveHosts"))
    min_avail = st.get("minAvailableHosts", plan.get("minAvailableHosts", 1))
    override = bool(plan.get("allowSingleHostDrainOverride") is True or st.get("allowSingleHostDrainOverride") is True)
    if isinstance(frac, bool) or not isinstance(frac, (int, float)) or not (0 < float(frac) <= 0.25):
        out.append("P2: maxDrainedFraction must be in (0, 0.25]")
    elif isinstance(healthy_active, bool) or not isinstance(healthy_active, int) or healthy_active < 1:
        out.append("P2: healthyActiveHosts must be a positive integer")
    elif isinstance(min_avail, bool) or not isinstance(min_avail, int) or min_avail < 1:
        out.append("P2: minAvailableHosts must be an integer >= 1")
    else:
        cap = compute_cohort_drain_limit(
            healthy_active,
            float(frac),
            allow_single_host_override=override,
            min_available_hosts=min_avail,
        )
        if cap["status"] == "insufficient_capacity":
            out.append(
                f"P2: insufficient_capacity: healthyActiveHosts={healthy_active}, "
                f"maxDrainedFraction={float(frac)}, minAvailableHosts={min_avail}"
            )
        else:
            hosts_in_plan = st.get("hostsInPlan", plan.get("hostsInPlan", 1))
            if isinstance(hosts_in_plan, int) and not isinstance(hosts_in_plan, bool) and hosts_in_plan > cap["allowedDrainCount"]:
                out.append(
                    f"P2: hostsInPlan ({hosts_in_plan}) exceeds allowedDrainCount ({cap['allowedDrainCount']})"
                )

    # Bounded maxDrainHours TTL + auto-shutdown check
    max_hours = plan.get("maxDrainHours", st.get("maxDrainHours"))
    if isinstance(max_hours, bool) or not isinstance(max_hours, int) or not (1 <= max_hours <= 24):
        out.append("P2: maxDrainHours must be an integer in 1..24")
    if st.get("autoShutdownChecked") is not True or st.get("autoShutdownConflict") is True:
        out.append("P2: autoShutdownChecked must be true with zero auto-shutdown conflicts")

    # Explicit dataLossGuard for active FSLogix sessions
    active_fslogix = st.get("activeFslogixSessions", 0)
    guard = plan.get("dataLossGuard") if isinstance(plan.get("dataLossGuard"), dict) else {}
    if isinstance(active_fslogix, bool) or not isinstance(active_fslogix, int) or active_fslogix < 0:
        out.append("P2: activeFslogixSessions must be a non-negative integer")
    elif active_fslogix > 0 and not (
        guard.get("fslogixSessionSafe") is True or guard.get("restorePointVerified") is True
    ):
        out.append(
            f"P2: dataLossGuard blocked drain with {active_fslogix} active FSLogix session(s) without verified protection"
        )

    # Snapshot shape (expirationTime + rotationStatus only; never token)
    snap = plan.get("rollbackSnapshot") or st.get("rollbackSnapshot")
    if snap is not None:
        if not isinstance(snap, dict):
            out.append("P2: rollbackSnapshot must be a mapping")
        else:
            out.extend(audit_record_refusals(snap, label="P2:rollbackSnapshot"))
            if not isinstance(snap.get("expirationTime"), str) or not snap.get("expirationTime"):
                out.append("P2: rollbackSnapshot must record expirationTime")
            if not isinstance(snap.get("rotationStatus"), str) or not snap.get("rotationStatus"):
                out.append("P2: rollbackSnapshot must record rotationStatus")

    if st.get("serviceHealthClear") is not True:
        out.append("P2: serviceHealthClear must be true")

    return out


def p3_intune_refusals(
    plan: object,
    state: object = None,
    *,
    runner_env: dict | None = None,
    manifest: dict | None = None,
) -> list[str]:
    """Fail-closed checks for P3 Intune Hardening / Drift Revert (`intune.hardening-revert`, proposed)."""
    if not isinstance(plan, dict):
        return ["P3: plan must be a mapping"]
    st = state if isinstance(state, dict) else {}
    out: list[str] = []

    # 1. Proposed freeze until Graph/Intune authorization feasibility proof is verified
    cat_status = manifest.get("status") if isinstance(manifest, dict) else "proposed"
    proof = plan.get("graphAuthFeasibilityProof") if isinstance(plan.get("graphAuthFeasibilityProof"), dict) else {}
    proof_verified = bool(proof.get("verified") is True and st.get("graphAuthFeasibilityProofVerified") is True)
    if cat_status == "proposed" or not proof_verified:
        out.append(
            "P3: intune.hardening-revert is proposed and frozen pending verified Graph/Intune authorization feasibility proof"
        )

    # 2. AVD-T18 is strictly excluded from P3
    threats: list[str] = []
    if isinstance(plan.get("threatId"), str):
        threats.append(plan["threatId"])
    if isinstance(plan.get("threatIds"), list):
        threats.extend(str(t) for t in plan["threatIds"])
    normalized_threats = {str(t).strip().upper() for t in threats}
    if "AVD-T18" in normalized_threats:
        out.append("P3: AVD-T18 is forbidden in P3; map AVD-T18 to local stdlib hygiene check + human pin-hold")

    # 3. Refuse tenant-wide app-only DeviceManagementConfiguration.ReadWrite.All
    auth_mode = str(plan.get("graphAuthMode") or st.get("graphAuthMode") or "").strip().lower()
    scopes: list[str] = []
    for container in (plan, st, proof):
        for key in ("graphScopes", "appPermissions", "tokenRoles", "roles"):
            val = container.get(key)
            if isinstance(val, list):
                scopes.extend(str(s) for s in val)
    has_tenant_wide_rw = any(s.strip().lower() == "devicemanagementconfiguration.readwrite.all" for s in scopes)
    if auth_mode == "app-only" or (has_tenant_wide_rw and auth_mode != "human-delegated"):
        out.append(
            "P3: tenant-wide app-only DeviceManagementConfiguration.ReadWrite.All is refused; "
            "require human-delegated execution or verified constrained authorization model"
        )
    elif auth_mode != "human-delegated" and not (proof_verified and proof.get("tenantWideAppOnly") is False):
        out.append("P3: graphAuthMode must be 'human-delegated' or backed by a verified non-tenant-wide feasibility proof")

    # 4. ADR 0078 Intune assignment-filter verification before write
    if st.get("assignmentFilterVerified") is not True or not str(
        plan.get("assignmentFilterId") or st.get("assignmentFilterId") or ""
    ).strip():
        out.append("P3: ADR 0078 requires verified Intune assignment filter before write")

    # 5. Mandatory Ring-0 soak >= 24h
    soak_hours = st.get("ring0SoakHours", plan.get("ring0SoakHours"))
    if isinstance(soak_hours, bool) or not isinstance(soak_hours, (int, float)) or float(soak_hours) < 24:
        out.append("P3: mandatory Ring-0 soak >= 24h is required before rollout")

    # 6. Quantitative abort/revert thresholds & prior policy assignment snapshot
    thresholds = plan.get("abortThresholds") if isinstance(plan.get("abortThresholds"), dict) else {}
    for req_key in ("maxSignInErrorRatePct", "maxPolicyConflictCount", "maxDeviceCheckinFailurePct"):
        val = thresholds.get(req_key)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or float(val) < 0:
            out.append(f"P3: abortThresholds.{req_key} must be a non-negative number")

    snap = plan.get("priorPolicyAssignmentSnapshot") or st.get("priorPolicyAssignmentSnapshot")
    if not isinstance(snap, dict) or not str(snap.get("policyId") or "").strip() or not isinstance(snap.get("priorAssignments"), list):
        out.append("P3: priorPolicyAssignmentSnapshot (policyId + priorAssignments) is required before write")

    return out


def canonical_plan_hash(plan: dict, live_state: dict | None = None) -> str:
    """Computes the SHA-256 digest over the security-critical plan fields and resolved target state
    (spec section 5 steps 3 and 7)."""
    state = live_state if isinstance(live_state, dict) else (plan.get("preconditionState") if isinstance(plan.get("preconditionState"), dict) else {})
    why = plan.get("why") if isinstance(plan.get("why"), dict) else {}
    resolved_cloud = str(state.get("cloud") or why.get("cloud") or plan.get("cloud") or "")
    material = {
        "planId": str(plan.get("planId", "")),
        "action": str(plan.get("action", "")),
        "cloud": resolved_cloud,
        "targetSurface": plan.get("targetSurface", "avd"),
        "desktopDevOpsAction": plan.get("desktopDevOpsAction"),
        "targetDigest": str(state.get("targetDigest") or plan.get("targetDigest") or ""),
        "initialAllowNewSession": state.get("allowNewSession"),
        "rollbackRestoreAllowNewSession": (plan.get("rollback") or {}).get("restoreAllowNewSession")
        if isinstance(plan.get("rollback"), dict)
        else None,
        "why": plan.get("why"),
    }
    resolved_hp = state.get("hostPlacement") if "hostPlacement" in state else plan.get("hostPlacement")
    if resolved_hp is not None:
        material["hostPlacement"] = resolved_hp
    for key in (
        "transport",
        "hostPoolNames",
        "ifMatch",
        "customRdpPropertyPatch",
        "patch",
        "patchProperties",
        "revertAfterHours",
        "maxDrainedFraction",
        "maxDrainHours",
    ):
        if key in plan:
            material[key] = plan[key]
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def check_plan(
    plan: object,
    live_state: dict | None = None,
    runner_env: dict | None = None,
    root: Path | None = None,
) -> dict:
    """Runs all gate rules on a plan and returns a redacted summary dict (never target names or IDs)."""
    if not isinstance(plan, dict):
        return {
            "planId": "unknown",
            "planHash": "",
            "action": "unknown",
            "useArcIdentity": False,
            "passedCount": 0,
            "failedCount": 1,
            "status": "refused",
            "reasons": ["gate: plan must be a mapping"],
        }
    plan_id = str(plan.get("planId") or "unknown")
    action = str(plan.get("action") or "unknown")
    state = live_state if live_state is not None else plan.get("preconditionState")

    rule_groups = [
        evidence_refusals(plan),
        [*data_loss_guard_refusals(plan), *external_executor_refusals(plan)],
        [*why_refusals(plan), *cloud_refusals(plan, state, runner_env=runner_env)],
        [
            *placement_refusals(plan, state),
            *host_precondition_refusals(action, state, plan_id=plan_id),
            *catalog_action_refusals(plan, state, runner_env=runner_env, root=root),
            *policy_refusals(plan, state, root=root),
            *approval_batch_refusals(plan, runner_env=runner_env),
        ],
    ]
    reasons = [r for group in rule_groups for r in group]
    passed_count = sum(1 for group in rule_groups if not group)
    failed_count = len(reasons)
    digest = canonical_plan_hash(plan, state if isinstance(state, dict) else None)
    use_arc = bool(is_arc_runcommand_plan(plan, state if isinstance(state, dict) else None))
    return {
        "planId": plan_id,
        "planHash": digest,
        "action": action,
        "useArcIdentity": use_arc,
        "passedCount": passed_count,
        "failedCount": failed_count,
        "status": "ready" if failed_count == 0 else "refused",
        "reasons": reasons,
    }


def apply_approved_plan(
    plan: dict,
    approved_hash: str,
    read_flag: Callable[[], str],
    read_live_state: Callable[[], dict],
    apply_action: Callable[[dict, dict], dict],
    verify_action: Callable[[dict, dict, dict], bool],
    runner_env: dict | None = None,
    root: Path | None = None,
    cosignature: dict | None = None,
    cosign_config: dict[str, Any] | None = None,
    now_utc: datetime | None = None,
    ticket_adapter: Any = None,
    expected_batch_hash: str | None = None,
) -> dict:
    """Executes an approved plan inside the `approve` environment after re-reading the kill switch and live state
    (spec section 5 step 7, section 5a, section 6d). Fails closed on any drift or missing verification."""
    plan_id = str(plan.get("planId") or "unknown")
    action = str(plan.get("action") or "unknown")

    # 1. Kill switch check before any live read or write
    try:
        position = str(read_flag()).strip()
    except Exception:  # noqa: BLE001
        return {
            "planId": plan_id,
            "planHash": approved_hash,
            "action": action,
            "passedCount": 0,
            "failedCount": 1,
            "status": "refused",
            "reasons": ["kill-switch: flag unreadable, refusing write"],
        }
    if position != "run":
        return {
            "planId": plan_id,
            "planHash": approved_hash,
            "action": action,
            "passedCount": 0,
            "failedCount": 1,
            "status": "refused",
            "reasons": [f"kill-switch: position {position!r} refuses writes"],
        }

    # 2. Live state re-read & gate re-evaluation (spec section 5 step 7)
    try:
        live_state = read_live_state()
    except Exception:  # noqa: BLE001
        return {
            "planId": plan_id,
            "planHash": approved_hash,
            "action": action,
            "passedCount": 0,
            "failedCount": 1,
            "status": "refused",
            "reasons": ["live-reread: failed to read live target state"],
        }

    gate_check = check_plan(plan, live_state=live_state, runner_env=runner_env, root=root)
    if gate_check["failedCount"] > 0:
        return {
            "planId": plan_id,
            "planHash": gate_check["planHash"],
            "action": action,
            "passedCount": gate_check["passedCount"],
            "failedCount": gate_check["failedCount"],
            "status": "refused",
            "reasons": gate_check["reasons"],
        }

    if gate_check["planHash"] != approved_hash:
        return {
            "planId": plan_id,
            "planHash": gate_check["planHash"],
            "action": action,
            "passedCount": gate_check["passedCount"],
            "failedCount": 1,
            "status": "refused",
            "reasons": ["live-reread: live plan hash differs from approved hash; a new approval is required"],
        }

    # 2b. Defense-in-depth placement guardrail verification before cosign / apply_action
    placement_errs = placement_refusals(plan, live_state)
    if placement_errs:
        return {
            "planId": plan_id,
            "planHash": gate_check["planHash"],
            "action": action,
            "passedCount": gate_check["passedCount"],
            "failedCount": len(placement_errs),
            "status": "refused",
            "reasons": placement_errs,
        }

    # 2b-bis. L2 approvalBatchHash digest enforcement (constant-time hmac.compare_digest)
    batch_errs = approval_batch_refusals(plan, runner_env=runner_env, expected_batch_hash=expected_batch_hash)
    if batch_errs:
        return {
            "planId": plan_id,
            "planHash": gate_check["planHash"],
            "action": action,
            "passedCount": gate_check["passedCount"],
            "failedCount": len(batch_errs),
            "status": "refused",
            "reasons": batch_errs,
        }

    # 2c. Optional / policy-required signed co-signature verification (docs/notifications.md section 5)
    cfg = cosign_config or {}
    cosign_required = bool(plan.get("requireCosign") is True or cfg.get("required") is True)
    if cosign_required or cosignature is not None:
        cosign_reasons = verify_cosignature(
            cosignature,
            expected_plan_id=plan_id,
            expected_full_plan_hash=approved_hash,
            authorized_signer_oids=cfg.get("authorizedSignerOids") or (),
            allowed_channels=cfg.get("allowedChannels") or ("teams", "servicenow"),
            channel_keys=cfg.get("channelKeys") or {},
            now_utc=now_utc,
            max_ttl_minutes=int(cfg.get("maxTtlMinutes", 60)),
        )
        if cosign_reasons:
            return {
                "planId": plan_id,
                "planHash": approved_hash,
                "action": action,
                "passedCount": gate_check["passedCount"],
                "failedCount": len(cosign_reasons),
                "status": "refused",
                "reasons": cosign_reasons,
            }

    # 2d. Execution-time LF + SHA-256 tamper verification immediately before apply_action on Arc plans
    if is_arc_runcommand_plan(plan, live_state):
        base_root = root or REPO_ROOT
        manifest = load_action_catalog(base_root).get(action)
        cat_arc = manifest.get("arcRunCommand") if isinstance(manifest, dict) else None
        if not isinstance(cat_arc, dict):
            return {
                "planId": plan_id,
                "planHash": approved_hash,
                "action": action,
                "passedCount": gate_check["passedCount"],
                "failedCount": 1,
                "status": "refused",
                "reasons": [f"5a: action {action!r} is missing arcRunCommand catalog pin at execution time"],
            }
        exec_script_errs = verify_pinned_script_lf_sha256(
            base_root,
            str(cat_arc.get("script") or ""),
            str(cat_arc.get("sha256") or ""),
        )
        if exec_script_errs:
            return {
                "planId": plan_id,
                "planHash": approved_hash,
                "action": action,
                "passedCount": gate_check["passedCount"],
                "failedCount": len(exec_script_errs),
                "status": "refused",
                "reasons": exec_script_errs,
            }

    # 3. Apply action and require positive post-action verification + no compliance regression (spec section 5a, governance 2.5)
    try:
        effect = apply_action(plan, live_state)
        secret_errs = audit_record_refusals(effect, label="effect") if isinstance(effect, dict) else []
        if secret_errs:
            return {
                "planId": plan_id,
                "planHash": approved_hash,
                "action": action,
                "passedCount": gate_check["passedCount"],
                "failedCount": len(secret_errs),
                "status": "verification-failed",
                "reasons": secret_errs,
            }

        # P1 post-write read-back diff check + auto-revert + rollback_failed incident escalation
        if action == "host.rdp-lockdown" and isinstance(effect, dict):
            before_hp = effect.get("beforeHostPool") or live_state.get("beforeHostPool")
            after_hp = effect.get("afterHostPool")
            if before_hp is not None and after_hp is not None:
                unexpected_diffs = detect_unexpected_hostpool_diff(before_hp, after_hp)
                if unexpected_diffs:
                    revert_ok = bool(effect.get("autoRevertSucceeded") is True)
                    if not revert_ok:
                        return {
                            "planId": plan_id,
                            "planHash": approved_hash,
                            "action": action,
                            "passedCount": gate_check["passedCount"],
                            "failedCount": 1,
                            "status": "rollback_failed",
                            "incidentEscalation": "rollback_failed",
                            "reasons": [
                                f"rollback_failed: unexpected host-pool field changes ({', '.join(unexpected_diffs)}) and automatic revert failed"
                            ],
                        }
                    return {
                        "planId": plan_id,
                        "planHash": approved_hash,
                        "action": action,
                        "passedCount": gate_check["passedCount"],
                        "failedCount": 1,
                        "status": "verification-failed",
                        "reasons": [
                            f"verify: P1 unexpected host-pool diff detected ({', '.join(unexpected_diffs)}); auto-reverted"
                        ],
                    }

        # P2 post-rotation read-back invalidation & partial-failure state machine (rotated token never restored)
        if action == "host.rotate-and-drain" and isinstance(effect, dict):
            if effect.get("tokenRestored") is True:
                return {
                    "planId": plan_id,
                    "planHash": approved_hash,
                    "action": action,
                    "passedCount": gate_check["passedCount"],
                    "failedCount": 1,
                    "status": "verification-failed",
                    "reasons": ["P2: rotated registration token must never be restored"],
                }
            if effect.get("partialFailure") is True:
                if effect.get("drainRevertFailed") is True:
                    return {
                        "planId": plan_id,
                        "planHash": approved_hash,
                        "action": action,
                        "passedCount": gate_check["passedCount"],
                        "failedCount": 1,
                        "status": "rollback_failed",
                        "incidentEscalation": "rollback_failed",
                        "tokenRotationIrreversible": True,
                        "tokenRestored": False,
                        "reasons": ["rollback_failed: P2 partial drain failure and drain flag revert failed; token rotation remains irreversible"],
                    }
                return {
                    "planId": plan_id,
                    "planHash": approved_hash,
                    "action": action,
                    "passedCount": gate_check["passedCount"],
                    "failedCount": 1,
                    "status": "verification-failed",
                    "tokenRotationIrreversible": True,
                    "tokenRestored": False,
                    "reasons": ["P2: partial_failure_drain_reverted: drain flags reverted; rotated registration token was NOT restored"],
                }
            if effect.get("priorTokenInvalidated") is not True or not str(effect.get("expirationTime") or "").strip():
                return {
                    "planId": plan_id,
                    "planHash": approved_hash,
                    "action": action,
                    "passedCount": gate_check["passedCount"],
                    "failedCount": 1,
                    "status": "verification-failed",
                    "reasons": ["verify: P2 post-rotation read-back failed to confirm priorTokenInvalidated and expirationTime"],
                }

        compliance_regressed = bool(
            (isinstance(effect, dict) and effect.get("complianceRegressed") is True)
            or (isinstance(live_state, dict) and live_state.get("complianceRegressed") is True)
        )
        verified = (not compliance_regressed) and (verify_action(plan, live_state, effect) is True)
    except Exception:  # noqa: BLE001
        compliance_regressed = False
        verified = False

    if not verified:
        reason = (
            "verify: compliance.regressed on target resource; rolling back"
            if compliance_regressed
            else "verify: positive post-action evidence missing or failed"
        )
        record = {
            "planId": plan_id,
            "planHash": approved_hash,
            "action": action,
            "passedCount": gate_check["passedCount"],
            "failedCount": 1,
            "status": "verification-failed",
            "reasons": [reason],
        }
        if ticket_adapter is not None:
            from runner.avd_runner.ticket_closeout import closeout_plan_ticket
            closeout_plan_ticket(plan, record, adapter=ticket_adapter)
        return record

    record = {
        "planId": plan_id,
        "planHash": approved_hash,
        "action": action,
        "passedCount": gate_check["passedCount"],
        "failedCount": 0,
        "status": "applied-and-verified",
        "reasons": [],
    }
    if ticket_adapter is not None:
        from runner.avd_runner.ticket_closeout import closeout_plan_ticket
        closeout_plan_ticket(plan, record, adapter=ticket_adapter)
    return record


def redacted_summary_markdown(result: dict) -> str:
    """Formats the workflow log and step summary (spec section 5 step 5, R17):
    carries only plan ID, hash, action name, gate rule counts, and status — never targets or names."""
    lines = [
        f"### Governance gate: `{result.get('planId', 'unknown')}`",
        "",
        f"- **Action:** `{result.get('action', 'unknown')}`",
        f"- **Plan hash:** `{result.get('planHash', '')}`",
        f"- **Status:** `{result.get('status', 'unknown')}`",
        f"- **Gate rules passed:** {int(result.get('passedCount', 0))}",
        f"- **Gate rules failed:** {int(result.get('failedCount', 0))}",
    ]
    return "\n".join(lines) + "\n"
