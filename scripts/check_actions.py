#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Checks every action manifest in catalog/actions/, .gitattributes, and RBAC Bicep templates against spec section 5a and governance section 2.5.

Enforces:
- Required S2 and Wave 2C action manifests exist and match their filename stem.
- Closed action kinds (`host`, `power`, `group`, `deploy-pr`, `recovery`), optional `standing` (`active`/`guarded`),
  defaultWhyKind, and complianceEffect.
- All 9 section 5a host/power preconditions (`notDrainedByOthers`, `restoreDrainStateFound`, `noActiveSessions`,
  `notPowerLocked`, `notScalingExcluded`, `deallocatedNotUnhealthy`, `hostPoolAvailableHostsAbove`,
  `oneHostPerPoolAtATime`, `serviceHealthClear`).
- Rate limits (`perHour`, `perHostPerDay`) and 24-hour circuit breaker (`circuitBreakerFailures24h: 3`).
- Positive verification (`positiveEvidenceRequired: true` with non-empty `fields`) and rollback (`restoreStateFound: true`).
- Run Command and Arc Run Command scripts exist under `catalog/actions/scripts/`, use LF-only without UTF-8 BOM,
  start with `#Requires -Version 5.1`, match their pinned SHA-256 digest, declare a dedicated identity, and require
  `deleteRunCommandAfter: true`.
- `arcRunCommand` invariants: `standing: guarded`, `apiVersion: 2024-11-10-preview`, `inlineOnly: true`,
  `maxOutputBytes <= 4096`, `1 <= timeoutInSeconds <= 300`, `asyncExecution: false`, `deleteRunCommandAfter: true`,
  `uniqueChildPerPlanHash: true`, `forbidRunAsPassword: true`, `orphanedChildSweeper: true`, dedicated `approve-arc-*`
  identity distinct from `approve-restart-agent`, `environment: approve-arc`, `host.arc-diagnostics` strictly
  parameterless (`allowParameters: false` and no `param(` block), and Arc preconditions (`osType: Windows`,
  `agentStatus: Connected`, `minAgentVersion: "1.33"`, `requireRunCommandHandlerEnabled: true`).
- `.gitattributes` enforces `*.ps1 text eol=lf` when present at repo root.
- Static Bicep RBAC lint ensures only `templates/rbac/avd-arc-runcommand-rbac.bicep` grants
  `Microsoft.HybridCompute/machines/runCommands/write` (scoped strictly to a Resource Group) and no Bicep template
  grants `Azure Connected Machine Resource Administrator` or `Microsoft.HybridCompute/machines/extensions/*`.
- `host.reregister` requires `secretsInActionOnly: true`.

Usage: python3 scripts/check_actions.py [repo root]
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import yaml

ACTION_DIR = "catalog/actions"
REQUIRED_S2_ACTIONS = {
    "host.drain",
    "host.restart-agent",
    "host.recycle-empty",
    "host.reregister",
    "host.stop",
    "host.resume",
}
REQUIRED_WAVE2C_ACTIONS = {
    "host.arc-diagnostics",
}
REQUIRED_WAVE3_ACTIONS = {
    "host.rdp-lockdown",
    "host.rotate-and-drain",
    "intune.hardening-revert",
}
KINDS = {"host", "host-pool", "intune", "power", "group", "deploy-pr", "recovery"}
STANDINGS = {"active", "guarded"}
WHY_KINDS = {"build", "configure", "expand", "contract", "fix", "recover", "retire"}
COMPLIANCE_RE = re.compile(r"^(none|(improves|may-lower)\s+\S.*)$")
ALLOWED_KEYS = {
    "id",
    "kind",
    "standing",
    "status",
    "title",
    "defaultWhyKind",
    "complianceEffect",
    "threatIds",
    "preconditions",
    "limits",
    "verify",
    "rollback",
    "runCommand",
    "arcRunCommand",
    "armAction",
    "intunePolicy",
    "secretsInActionOnly",
}
REQUIRED_PRECONDITIONS = {
    "notDrainedByOthers": True,
    "restoreDrainStateFound": True,
    "notPowerLocked": True,
    "notScalingExcluded": True,
    "deallocatedNotUnhealthy": True,
    "hostPoolAvailableHostsAbove": "demand-plus-one-or-min",
    "oneHostPerPoolAtATime": True,
    "serviceHealthClear": "AVD",
}
ZERO_SESSION_ACTIONS = {
    "host.restart-agent",
    "host.recycle-empty",
    "host.reregister",
    "host.stop",
}
FORBIDDEN_SHARED_IDENTITIES = {"approve", "approve-power", "approve-group", "stop-spend"}
SAFE_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z")
ARC_RBAC_TEMPLATE_REL = "templates/rbac/avd-arc-runcommand-rbac.bicep"
_BICEP_STR_PAT = r"(?:'''[\s\S]*?'''|'(?:\\.|[^'\\])*')"
_BICEP_AT_DESC_RE = re.compile(rf"@description\s*\(\s*{_BICEP_STR_PAT}\s*\)", re.IGNORECASE)
_BICEP_PROP_DESC_RE = re.compile(rf"\bdescription\s*:\s*{_BICEP_STR_PAT}", re.IGNORECASE)
_ASSIGNABLE_SCOPES_DECL_RE = re.compile(r"\bassignableScopes\s*:\s*", re.IGNORECASE)
_TARGET_SCOPE_RE = re.compile(r"^\s*targetScope\s*=\s*'([^']+)'", re.IGNORECASE | re.MULTILINE)
_FORBIDDEN_SCOPE_TOKENS = (
    "subscriptionresourceid(",
    "managementgroupresourceid(",
    "tenantresourceid(",
    "subscription(",
    "managementgroup(",
    "tenant(",
    "/subscriptions/",
    "/providers/microsoft.management/",
)


def load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _strip_ps_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if quote == '"' and c == "`" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if quote == "'" and c == "'" and i + 1 < n and text[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
        elif text.startswith("<#", i):
            end = text.find("#>", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
        elif ch == "#":
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _has_ps_param_block(text: str) -> bool:
    stripped = _strip_ps_comments(text)
    return bool(re.search(r"\bparam\s*\(", stripped, re.IGNORECASE))


def _validate_script_pin(
    root: Path,
    block_name: str,
    cfg: dict,
    *,
    require_parameterless: bool = False,
) -> list[str]:
    errors: list[str] = []
    script_rel = cfg.get("script")
    expected_sha = cfg.get("sha256")
    if not isinstance(script_rel, str) or not script_rel.startswith("catalog/actions/scripts/"):
        errors.append(f"{block_name}.script must live under catalog/actions/scripts/")
        return errors
    if not script_rel.endswith(".ps1"):
        errors.append(f"{block_name}.script must point to a .ps1 file under catalog/actions/scripts/")
        return errors

    script_path = root / script_rel
    if not script_path.is_file():
        errors.append(f"{block_name}.script points at a missing file {script_rel}")
        return errors

    raw = script_path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"{script_rel} must not contain a UTF-8 BOM")
    if b"\r\n" in raw:
        errors.append(f"{script_rel} must use LF line endings (CRLF is forbidden)")

    text = raw.decode("utf-8", errors="replace")
    if not text.startswith("#Requires -Version 5.1"):
        errors.append(f"{script_rel} must start with '#Requires -Version 5.1' for Windows PowerShell 5.1")

    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != expected_sha:
        errors.append(f"{block_name}.sha256 {expected_sha!r} doesn't match {script_rel} sha256 {actual_sha}")

    if require_parameterless and _has_ps_param_block(text):
        errors.append(f"{script_rel} must be strictly parameterless (param() block is forbidden)")

    return errors


def _validate_arc_runcommand(root: Path, action_id: str, arc: object, run_command: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(arc, dict):
        return ["arcRunCommand must be a mapping"]

    if arc.get("standing") != "guarded":
        errors.append("arcRunCommand.standing must be 'guarded'")
    if arc.get("resourceType") != "Microsoft.HybridCompute/machines/runCommands":
        errors.append("arcRunCommand.resourceType must be 'Microsoft.HybridCompute/machines/runCommands'")
    if arc.get("apiVersion") != "2024-11-10-preview":
        errors.append("arcRunCommand.apiVersion must be '2024-11-10-preview'")

    allow_params = arc.get("allowParameters")
    if not isinstance(allow_params, bool):
        errors.append("arcRunCommand.allowParameters must be a boolean")
    if action_id == "host.arc-diagnostics" and allow_params is not False:
        errors.append("host.arc-diagnostics requires arcRunCommand.allowParameters: false")

    errors.extend(
        _validate_script_pin(
            root,
            "arcRunCommand",
            arc,
            require_parameterless=(action_id == "host.arc-diagnostics" or allow_params is False),
        )
    )

    identity = arc.get("identity")
    if (
        not isinstance(identity, str)
        or not identity.strip()
        or not identity.startswith("approve-arc-")
        or identity in FORBIDDEN_SHARED_IDENTITIES
        or identity == "approve-restart-agent"
    ):
        errors.append(
            "arcRunCommand.identity must name a dedicated 'approve-arc-*' identity distinct from 'approve-restart-agent' and shared identities"
        )
    if isinstance(run_command, dict) and identity == run_command.get("identity"):
        errors.append("arcRunCommand.identity must be distinct from runCommand.identity")

    if arc.get("environment") != "approve-arc":
        errors.append("arcRunCommand.environment must be 'approve-arc'")
    if arc.get("inlineOnly") is not True:
        errors.append("arcRunCommand.inlineOnly must be true")

    max_out = arc.get("maxOutputBytes")
    if isinstance(max_out, bool) or not isinstance(max_out, int) or max_out < 1 or max_out > 4096:
        errors.append("arcRunCommand.maxOutputBytes must be an integer between 1 and 4096")

    timeout = arc.get("timeoutInSeconds")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1 or timeout > 300:
        errors.append("arcRunCommand.timeoutInSeconds must be an integer between 1 and 300")

    if arc.get("asyncExecution") is not False:
        errors.append("arcRunCommand.asyncExecution must be false")
    if arc.get("forbidRunAsPassword") is not True:
        errors.append("arcRunCommand.forbidRunAsPassword must be true")
    if arc.get("deleteRunCommandAfter") is not True:
        errors.append("arcRunCommand.deleteRunCommandAfter must be true")
    if arc.get("uniqueChildPerPlanHash") is not True:
        errors.append("arcRunCommand.uniqueChildPerPlanHash must be true")

    child_prefix = arc.get("childNamePrefix")
    if not isinstance(child_prefix, str) or not SAFE_PREFIX_RE.match(child_prefix):
        errors.append("arcRunCommand.childNamePrefix must be a non-empty safe prefix")

    if arc.get("orphanedChildSweeper") is not True:
        errors.append("arcRunCommand.orphanedChildSweeper must be true")

    arc_pre = arc.get("preconditions")
    if not isinstance(arc_pre, dict):
        errors.append("arcRunCommand.preconditions must be a mapping")
    else:
        if arc_pre.get("osType") != "Windows":
            errors.append("arcRunCommand.preconditions.osType must be 'Windows'")
        if arc_pre.get("agentStatus") != "Connected":
            errors.append("arcRunCommand.preconditions.agentStatus must be 'Connected'")
        if arc_pre.get("minAgentVersion") != "1.33":
            errors.append("arcRunCommand.preconditions.minAgentVersion must be '1.33'")
        if arc_pre.get("requireRunCommandHandlerEnabled") is not True:
            errors.append("arcRunCommand.preconditions.requireRunCommandHandlerEnabled must be true")

    return errors


def _validate_arm_action(root: Path, action_id: str, arm: object, data: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(arm, dict):
        return ["armAction must be a mapping"]

    errors.extend(_validate_script_pin(root, "armAction", arm))
    identity = arm.get("identity")
    if (
        not isinstance(identity, str)
        or not identity.strip()
        or not identity.startswith(("approve-p1-", "approve-p2-"))
        or identity in FORBIDDEN_SHARED_IDENTITIES
        or identity == "approve-restart-agent"
    ):
        errors.append("armAction.identity must name a dedicated 'approve-p1-*' or 'approve-p2-*' identity")

    env = arm.get("environment")
    if env not in {"approve-p1", "approve-p2"}:
        errors.append("armAction.environment must be 'approve-p1' or 'approve-p2'")

    if action_id == "host.rdp-lockdown":
        if data.get("kind") != "host-pool" or data.get("standing") != "guarded":
            errors.append("host.rdp-lockdown must declare kind: host-pool and standing: guarded")
        if identity != "approve-p1-rdp-lockdown" or env != "approve-p1":
            errors.append("host.rdp-lockdown must use identity 'approve-p1-rdp-lockdown' and environment 'approve-p1'")
        if arm.get("allowedPatchKeys") != ["customRdpProperty"]:
            errors.append("host.rdp-lockdown armAction.allowedPatchKeys must be ['customRdpProperty']")
        if arm.get("requireIfMatchEtag") is not True:
            errors.append("host.rdp-lockdown armAction.requireIfMatchEtag must be true")
        if arm.get("postWriteDiffRevert") is not True:
            errors.append("host.rdp-lockdown armAction.postWriteDiffRevert must be true")
        if arm.get("snapshotField") != "customRdpProperty":
            errors.append("host.rdp-lockdown armAction.snapshotField must be 'customRdpProperty'")
        max_pools = arm.get("maxPoolsPerRun")
        if isinstance(max_pools, bool) or not isinstance(max_pools, int) or not (1 <= max_pools <= 3):
            errors.append("host.rdp-lockdown armAction.maxPoolsPerRun must be an integer in 1..3")

    if action_id == "host.rotate-and-drain":
        if data.get("kind") != "host-pool" or data.get("standing") != "guarded":
            errors.append("host.rotate-and-drain must declare kind: host-pool and standing: guarded")
        if data.get("secretsInActionOnly") is not True:
            errors.append("host.rotate-and-drain must set secretsInActionOnly: true (token never enters plans or snapshots)")
        if identity != "approve-p2-host-rotate-drain" or env != "approve-p2":
            errors.append("host.rotate-and-drain must use identity 'approve-p2-host-rotate-drain' and environment 'approve-p2'")
        if arm.get("compositeReversibility") != {"drainReversible": True, "tokenRotationIrreversible": True}:
            errors.append("host.rotate-and-drain must declare compositeReversibility (drainReversible: true, tokenRotationIrreversible: true)")
        frac = arm.get("maxDrainedFraction")
        if isinstance(frac, bool) or not isinstance(frac, (int, float)) or not (0 < float(frac) <= 0.25):
            errors.append("host.rotate-and-drain armAction.maxDrainedFraction must be in (0, 0.25]")
        hours = arm.get("maxDrainHours")
        if isinstance(hours, bool) or not isinstance(hours, int) or not (1 <= hours <= 24):
            errors.append("host.rotate-and-drain armAction.maxDrainHours must be an integer in 1..24")
        if arm.get("requireDataLossGuard") is not True:
            errors.append("host.rotate-and-drain armAction.requireDataLossGuard must be true")
        if arm.get("forbidTokenPersistence") is not True:
            errors.append("host.rotate-and-drain armAction.forbidTokenPersistence must be true")

    return errors


def _validate_intune_policy(action_id: str, data: dict) -> list[str]:
    errors: list[str] = []
    if data.get("kind") != "intune" or data.get("standing") != "guarded":
        errors.append(f"{action_id} must declare kind: intune and standing: guarded")
    if data.get("status") != "proposed":
        errors.append(f"{action_id} must remain status: proposed until Graph/Intune auth feasibility proof is verified")

    threat_ids = data.get("threatIds")
    if not isinstance(threat_ids, list) or "AVD-T18" in threat_ids or not set(threat_ids).issubset({"AVD-T07", "AVD-T10", "AVD-T13"}):
        errors.append(f"{action_id}.threatIds must stay within ['AVD-T07', 'AVD-T10', 'AVD-T13'] and never include AVD-T18")

    cfg = data.get("intunePolicy")
    if not isinstance(cfg, dict):
        return errors + [f"{action_id}.intunePolicy must be a mapping"]
    if cfg.get("status") != "proposed":
        errors.append(f"{action_id}.intunePolicy.status must be 'proposed'")
    if cfg.get("identity") != "approve-p3-intune-proposed":
        errors.append(f"{action_id}.intunePolicy.identity must be 'approve-p3-intune-proposed'")
    forbid_scopes = cfg.get("forbidAppOnlyScopes") or []
    if "DeviceManagementConfiguration.ReadWrite.All" not in forbid_scopes:
        errors.append(f"{action_id}.intunePolicy.forbidAppOnlyScopes must include 'DeviceManagementConfiguration.ReadWrite.All'")
    if cfg.get("requireHumanDelegatedOrVerifiedProof") is not True:
        errors.append(f"{action_id}.intunePolicy.requireHumanDelegatedOrVerifiedProof must be true")
    if cfg.get("requireAssignmentFilterVerification") is not True:
        errors.append(f"{action_id}.intunePolicy.requireAssignmentFilterVerification must be true")
    soak = cfg.get("minRing0SoakHours")
    if isinstance(soak, bool) or not isinstance(soak, int) or soak < 24:
        errors.append(f"{action_id}.intunePolicy.minRing0SoakHours must be >= 24")

    pre = data.get("preconditions")
    if not isinstance(pre, dict) or pre.get("graphAuthFeasibilityProofVerified") is not False:
        errors.append(f"{action_id}.preconditions.graphAuthFeasibilityProofVerified must be false while proposed")
    if not isinstance(pre, dict) or pre.get("tenantWideAppOnlyWriteBlocked") is not True:
        errors.append(f"{action_id}.preconditions.tenantWideAppOnlyWriteBlocked must be true")
    return errors


def action_errors(root: Path, path: Path) -> list[str]:
    rel = path.relative_to(root).as_posix()
    try:
        data = load_yaml(path)
    except yaml.YAMLError as error:
        return [f"{rel}: invalid YAML: {error}"]
    if not data:
        return [f"{rel}: empty or non-mapping action manifest"]

    errors: list[str] = []
    unknown = sorted(set(data) - ALLOWED_KEYS)
    if unknown:
        errors.append(f"unknown key(s): {', '.join(unknown)}")

    action_id = data.get("id")
    if action_id != path.stem:
        errors.append(f"id {action_id!r} must match filename stem {path.stem!r}")

    kind = data.get("kind")
    if kind not in KINDS:
        errors.append(f"kind {kind!r} must be one of {sorted(KINDS)}")

    if "standing" in data and data.get("standing") not in STANDINGS:
        errors.append(f"standing {data.get('standing')!r} must be one of {sorted(STANDINGS)}")
    if action_id == "host.arc-diagnostics" and data.get("standing") != "guarded":
        errors.append("host.arc-diagnostics must declare standing: guarded")

    title = data.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title must be non-empty text")

    why_kind = data.get("defaultWhyKind")
    if why_kind not in WHY_KINDS:
        errors.append(f"defaultWhyKind {why_kind!r} must be one of {sorted(WHY_KINDS)}")

    compliance = data.get("complianceEffect")
    if not isinstance(compliance, str) or not COMPLIANCE_RE.match(compliance):
        errors.append("complianceEffect must be 'none', 'improves <controls>', or 'may-lower <controls>'")

    pre = data.get("preconditions")
    if not isinstance(pre, dict):
        errors.append("preconditions must be a mapping")
    elif kind in {"host", "power"}:
        for key, expected in REQUIRED_PRECONDITIONS.items():
            if pre.get(key) != expected:
                errors.append(f"preconditions.{key} must be {expected!r} (spec section 5a)")
        if not isinstance(pre.get("noActiveSessions"), bool):
            errors.append("preconditions.noActiveSessions must be a boolean")
        elif action_id in ZERO_SESSION_ACTIONS and pre.get("noActiveSessions") is not True:
            errors.append(f"{action_id} requires preconditions.noActiveSessions: true")
        extra_pre = sorted(set(pre) - set(REQUIRED_PRECONDITIONS) - {"noActiveSessions"})
        if extra_pre:
            errors.append(f"preconditions has unknown key(s): {', '.join(extra_pre)}")

    limits = data.get("limits")
    if not isinstance(limits, dict):
        errors.append("limits must be a mapping")
    else:
        for key in ("perHour", "perHostPerDay"):
            val = limits.get(key)
            if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                errors.append(f"limits.{key} must be a positive integer")
        cb = limits.get("circuitBreakerFailures24h")
        if isinstance(cb, bool) or not isinstance(cb, int) or cb < 1 or cb > 3:
            errors.append("limits.circuitBreakerFailures24h must be an integer between 1 and 3 (spec section 5a)")

    verify = data.get("verify")
    if not isinstance(verify, dict):
        errors.append("verify must be a mapping")
    else:
        if verify.get("positiveEvidenceRequired") is not True:
            errors.append("verify.positiveEvidenceRequired must be true (zero errors is not enough)")
        fields = verify.get("fields")
        if not isinstance(fields, list) or not fields or not all(isinstance(f, str) and f.strip() for f in fields):
            errors.append("verify.fields must be a non-empty list of field names")

    rollback = data.get("rollback")
    if not isinstance(rollback, dict):
        errors.append("rollback must be a mapping")
    else:
        if rollback.get("restoreStateFound") is not True:
            errors.append("rollback.restoreStateFound must be true")
        fields = rollback.get("fields")
        if not isinstance(fields, list) or not fields or not all(isinstance(f, str) and f.strip() for f in fields):
            errors.append("rollback.fields must be a non-empty list of field names")

    if action_id == "host.restart-agent":
        if "runCommand" not in data:
            errors.append("host.restart-agent must declare runCommand with a pinned script hash")
        if "arcRunCommand" not in data:
            errors.append("host.restart-agent must declare arcRunCommand with a pinned script hash")

    if action_id == "host.arc-diagnostics":
        if "arcRunCommand" not in data:
            errors.append("host.arc-diagnostics must declare arcRunCommand with a pinned script hash")
        if "runCommand" in data:
            errors.append("host.arc-diagnostics must not declare Azure VM runCommand")

    if "runCommand" in data:
        rc = data["runCommand"]
        if not isinstance(rc, dict):
            errors.append("runCommand must be a mapping")
        else:
            errors.extend(_validate_script_pin(root, "runCommand", rc))
            identity = rc.get("identity")
            if not isinstance(identity, str) or not identity.strip() or identity in FORBIDDEN_SHARED_IDENTITIES:
                errors.append(
                    "runCommand.identity must name a dedicated identity, never shared with group or power actions (spec section 5a)"
                )
            if rc.get("deleteRunCommandAfter") is not True:
                errors.append("runCommand.deleteRunCommandAfter must be true")

    if "arcRunCommand" in data:
        errors.extend(_validate_arc_runcommand(root, str(action_id or ""), data["arcRunCommand"], data.get("runCommand")))

    if action_id == "host.reregister" and data.get("secretsInActionOnly") is not True:
        errors.append("host.reregister must set secretsInActionOnly: true (token never enters the plan)")

    if action_id in {"host.rdp-lockdown", "host.rotate-and-drain"} and "armAction" not in data:
        errors.append(f"{action_id} must declare armAction with a pinned script hash")

    if "armAction" in data:
        errors.extend(_validate_arm_action(root, str(action_id or ""), data["armAction"], data))

    if kind == "intune" or action_id == "intune.hardening-revert":
        errors.extend(_validate_intune_policy(str(action_id or ""), data))

    return [f"{rel}: {e}" for e in errors]


def _gitattributes_errors(root: Path) -> list[str]:
    gitattributes = root / ".gitattributes"
    has_repo_layout = gitattributes.is_file() or (root / "templates").is_dir() or (root / "adapters").is_dir()
    if not has_repo_layout:
        return []
    if not gitattributes.is_file():
        return [".gitattributes: missing file (must enforce '*.ps1 text eol=lf')"]
    lines = [
        ln.strip()
        for ln in gitattributes.read_text(encoding="utf-8", errors="replace").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not any(re.match(r"^\*\.ps1\s+text\s+eol=lf(?:\s|$)", ln) for ln in lines):
        return [".gitattributes: must include '*.ps1 text eol=lf'"]
    return []


def _strip_bicep_comments_and_descriptions(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("'''", i):
            end = text.find("'''", i + 3)
            if end == -1:
                out.append(text[i:])
                break
            out.append(text[i : end + 3])
            i = end + 3
        elif text[i] == "'":
            out.append("'")
            i += 1
            while i < n:
                ch = text[i]
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if ch == "'":
                    break
        elif text.startswith("//", i):
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
        else:
            out.append(text[i])
            i += 1
    no_comments = "".join(out)
    no_at_desc = _BICEP_AT_DESC_RE.sub("", no_comments)
    return _BICEP_PROP_DESC_RE.sub("description: ''", no_at_desc)


def _extract_assignable_scopes_exprs(stripped: str) -> list[str]:
    exprs: list[str] = []
    n = len(stripped)
    for match in _ASSIGNABLE_SCOPES_DECL_RE.finditer(stripped):
        i = match.end()
        while i < n and stripped[i] in " \t\r\n":
            i += 1
        if i >= n:
            exprs.append("")
            continue
        if stripped[i] == "[":
            start = i
            depth = 0
            while i < n:
                ch = stripped[i]
                if ch == "'":
                    i += 1
                    while i < n:
                        if stripped[i] == "\\" and i + 1 < n:
                            i += 2
                            continue
                        if stripped[i] == "'":
                            i += 1
                            break
                        i += 1
                    continue
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            exprs.append(stripped[start:i])
        else:
            nl = stripped.find("\n", i)
            end = n if nl == -1 else nl
            exprs.append(stripped[i:end].strip())
    return exprs


def _bicep_rbac_errors(root: Path) -> list[str]:
    has_templates = (root / "templates").is_dir()
    has_adapters = (root / "adapters").is_dir()
    if not has_templates and not has_adapters:
        return []

    errors: list[str] = []
    if has_templates and not (root / ARC_RBAC_TEMPLATE_REL).is_file():
        errors.append(f"{ARC_RBAC_TEMPLATE_REL}: missing least-privilege Arc RunCommand RBAC template")

    bicep_files: list[Path] = []
    for base_name in ("templates", "adapters"):
        base_dir = root / base_name
        if base_dir.is_dir():
            bicep_files.extend(sorted(base_dir.rglob("*.bicep")))

    for path in bicep_files:
        rel = path.relative_to(root).as_posix()
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        stripped = _strip_bicep_comments_and_descriptions(raw_text)
        lowered = stripped.lower()

        if "azure connected machine resource administrator" in lowered:
            errors.append(f"{rel}: must not grant 'Azure Connected Machine Resource Administrator'")

        if "microsoft.hybridcompute/machines/extensions/" in lowered:
            errors.append(f"{rel}: must not grant 'Microsoft.HybridCompute/machines/extensions/*'")

        for wildcard_perm in (
            "microsoft.hybridcompute/machines/runcommands/*",
            "microsoft.hybridcompute/machines/*",
            "microsoft.hybridcompute/*",
        ):
            if wildcard_perm in lowered:
                errors.append(f"{rel}: wildcard HybridCompute permission {wildcard_perm!r} is forbidden")

        grants_runcommands_write = "microsoft.hybridcompute/machines/runcommands/write" in lowered
        if grants_runcommands_write and rel != ARC_RBAC_TEMPLATE_REL:
            errors.append(
                f"{rel}: only {ARC_RBAC_TEMPLATE_REL} may grant 'Microsoft.HybridCompute/machines/runCommands/write'"
            )

        if grants_runcommands_write or rel == ARC_RBAC_TEMPLATE_REL:
            scope_match = _TARGET_SCOPE_RE.search(stripped)
            target_scope = scope_match.group(1).lower() if scope_match else ""
            if target_scope != "resourcegroup":
                errors.append(f"{rel}: targetScope for Arc RunCommand RBAC must be 'resourceGroup'")

            assignable_exprs = _extract_assignable_scopes_exprs(stripped)
            if not assignable_exprs:
                errors.append(f"{rel}: must declare assignableScopes: [resourceGroup().id]")
            for expr in assignable_exprs:
                expr_l = expr.lower()
                if any(bad in expr_l for bad in _FORBIDDEN_SCOPE_TOKENS):
                    errors.append(
                        f"{rel}: assignableScopes for runCommands/write must never target subscription, managementGroup, or tenant scope"
                    )
                if re.sub(r"\s+", "", expr_l) != "[resourcegroup().id]":
                    errors.append(f"{rel}: assignableScopes must be strictly [resourceGroup().id]")

    return errors


def check(root: Path) -> list[str]:
    action_dir = root / ACTION_DIR
    if not action_dir.is_dir():
        return [f"{ACTION_DIR}: directory does not exist"]
    paths = sorted(action_dir.glob("*.yml"))
    found_ids = {p.stem for p in paths}
    errors: list[str] = []
    missing_s2 = sorted(REQUIRED_S2_ACTIONS - found_ids)
    if missing_s2:
        errors.append(f"{ACTION_DIR}: missing required S2 action(s): {', '.join(missing_s2)}")
    missing_wave2c = sorted(REQUIRED_WAVE2C_ACTIONS - found_ids)
    if missing_wave2c:
        errors.append(f"{ACTION_DIR}: missing required Wave 2C action(s): {', '.join(missing_wave2c)}")
    missing_wave3 = sorted(REQUIRED_WAVE3_ACTIONS - found_ids)
    if missing_wave3:
        errors.append(f"{ACTION_DIR}: missing required Wave 3 action(s): {', '.join(missing_wave3)}")
    for path in paths:
        errors.extend(action_errors(root, path))
    errors.extend(_gitattributes_errors(root))
    errors.extend(_bicep_rbac_errors(root))
    return errors


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[1]
    errors = check(root)
    for e in errors:
        print(f"::error::{e}")
    count = len(list((root / ACTION_DIR).glob("*.yml"))) if (root / ACTION_DIR).is_dir() else 0
    print(f"{count} catalog actions checked, {len(errors)} findings.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
