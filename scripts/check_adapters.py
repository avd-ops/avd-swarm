#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Checks every adapter manifest (core-and-adapters.md section 3.6; spec section 3b; decision 0009).

An adapter is a paid or closed service an adopter may add to the open-source core. Each manifest must be off by
default, add to a core capability and replace none, write nothing, name no exit test, declare its meters with a
source, name the Policy deny that keeps its identity read-only and the watchdog row behind it (red team P-5),
and say how every kill switch position reaches it and what it can't reach. Repo-wide: no CI workflow or eval
depends on an adapter, and every adapter the gateway's providers need is registered here.

Usage: python3 scripts/check_adapters.py [repo root]
"""

from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from avd_gateway.flag import POSITIONS  # noqa: E402  the switch positions every manifest must answer for

KINDS = ("investigator", "incident", "scheduler", "gateway", "model-host", "policy-engine")
CORE = ("investigate", "scheduled-checks", "alert-triggered-runs", "model-gateway", "tool-governance",
        "model-host", "policy-evaluation")
STATUSES = ("designed", "built")
FIELDS = {"name", "kind", "status", "addsTo", "replaces", "default", "meters", "identity", "switch", "events",
          "writes", "exitTests"}
OPTIONAL_FIELDS = {"hardening"}
FOUNDRY_ADAPTERS = {"foundry", "foundry-routines"}
EVENT = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$")
GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")

ALLOWED_ROUTINE_TRIGGERS = {"recurring", "timer"}
FOUNDRY_ALLOWED_ROLES = {
    "agent": {
        "Reader",
        "Desktop Virtualization Reader",
        "Log Analytics Reader",
        "Cognitive Services User",
        "Cognitive Services OpenAI User",
    },
    "costAgent": {
        "Reader",
        "Desktop Virtualization Reader",
        "Log Analytics Reader",
        "Cognitive Services User",
        "Cognitive Services OpenAI User",
        "Cost Management Reader",
    },
    "projectManagedIdentity": {
        "AcrPull",
        "Monitoring Metrics Publisher",
    },
}
ALLOWED_FOUNDRY_ROLE_GUIDS = {
    "acdd72a7-3385-48ef-bd42-f606fba81ae7",  # Reader
    "49a72310-ab8d-41df-bbb0-79b649203868",  # Desktop Virtualization Reader
    "73c42c96-874c-492b-b04d-ab87d138a893",  # Log Analytics Reader
    "a97b65f3-24c7-4388-baec-2e87135dc908",  # Cognitive Services User
    "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",  # Cognitive Services OpenAI User
    "72fafb9e-0641-4937-9268-a91bfd8191a3",  # Cost Management Reader
    "7f951dda-4ed3-4680-a7ca-43fe172d538d",  # AcrPull
    "3913510d-42f4-4e42-8a64-420c390055eb",  # Monitoring Metrics Publisher
}


def text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _contains_tool_name(value, target: str) -> bool:
    target_lower = target.lower()
    if isinstance(value, str):
        return target_lower in value.lower()
    if isinstance(value, (list, tuple, set)):
        return any(_contains_tool_name(item, target) for item in value)
    if isinstance(value, dict):
        return any(
            _contains_tool_name(k, target) or _contains_tool_name(v, target)
            for k, v in value.items()
        )
    return False


def _extract_bicep_block(body: str, key: str) -> str | None:
    """Return the brace-delimited block following `<key>:` (ignoring comments and single-quoted strings)."""
    match = re.search(rf"\b{re.escape(key)}\s*:\s*\{{", body)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    i = start
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "/" and i + 1 < n and body[i + 1] == "/":
            nl = body.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and body[i + 1] == "*":
            end_c = body.find("*/", i + 2)
            i = n if end_c == -1 else end_c + 2
            continue
        if ch == "'":
            i += 1
            while i < n:
                if body[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if body[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return body[start:i + 1]
        i += 1
    return None


def _all_bicep_blocks(body: str, key: str) -> list[str]:
    blocks: list[str] = []
    pos = 0
    pattern = re.compile(rf"\b{re.escape(key)}\s*:\s*\{{")
    while True:
        match = pattern.search(body, pos)
        if not match:
            break
        block = _extract_bicep_block(body[match.start():], key)
        if block is None:
            break
        blocks.append(block)
        pos = match.start() + len(block)
    return blocks


def foundry_hardening_errors(name: str, manifest: dict) -> list[str]:
    """Enforce P1 Foundry hardening invariants (spec section 5.2, 9 refusal checks)."""
    errors: list[str] = []
    h = manifest.get("hardening")
    if not isinstance(h, dict):
        return ["hardening must be a mapping"]

    identity = manifest.get("identity") if isinstance(manifest.get("identity"), dict) else {}
    runs_as = str(identity.get("runsAs") or "")

    # 1. F4: routine creator identity is forbidden.
    if name == "foundry-routines" and h.get("dispatchIdentity") != "agent-identity":
        errors.append("F4: foundry-routines hardening.dispatchIdentity must be 'agent-identity'")
    elif "dispatchIdentity" in h and h.get("dispatchIdentity") != "agent-identity":
        errors.append("F4: hardening.dispatchIdentity must be 'agent-identity'")
    if h.get("useCreatorIdentity") or h.get("runAsCreator"):
        errors.append("F4: creator identity execution is forbidden")
    if re.search(r"(?<!never\s)(?<!not\s)\bcreator(?:\s+identity)?\b", runs_as.lower()):
        errors.append("F4: identity.runsAs must never name creator identity as an active runner")

    # 2. F5: routine event triggers are forbidden; foundry-routines allows only recurring/timer.
    if name == "foundry-routines":
        triggers = h.get("triggerTypes")
        if not isinstance(triggers, list) or not triggers or not all(
            isinstance(t, str) and t in ALLOWED_ROUTINE_TRIGGERS for t in triggers
        ):
            errors.append("F5: foundry-routines hardening.triggerTypes must be a non-empty subset of ['recurring', 'timer']")
    elif "triggerTypes" in h:
        triggers = h.get("triggerTypes")
        if not isinstance(triggers, list) or not all(
            isinstance(t, str) and t in ALLOWED_ROUTINE_TRIGGERS for t in triggers
        ):
            errors.append("F5: hardening.triggerTypes may only contain 'recurring' or 'timer'")
    if h.get("eventTriggers"):
        errors.append("F5: event triggers (GitHub issues, Teams messages, eventTriggers) are forbidden")

    # 3. F6: agent self-scheduling reminder_preview tool is forbidden.
    if h.get("allowReminderTool"):
        errors.append("F6: self-scheduling reminder_preview tool is forbidden")
    if "selfSchedulingTools" in h and h.get("selfSchedulingTools") != []:
        errors.append("F6: hardening.selfSchedulingTools must be [] (reminder_preview is forbidden)")
    for k, v in h.items():
        if _contains_tool_name(k, "reminder_preview") or _contains_tool_name(v, "reminder_preview"):
            errors.append(f"F6: reminder_preview is forbidden in hardening.{k}")

    # 4. FR24: toolboxes are forbidden in P1.
    if h.get("toolboxEnabled") is not False:
        errors.append("FR24: hardening.toolboxEnabled must be false in P1")
    if h.get("toolbox") or h.get("toolboxes"):
        errors.append("FR24: toolboxes are forbidden in P1")

    # 5. FR14: hosted-agent egress must be Enforced with defaultAction Deny (plus HTTPS:443 & GitHub deny on foundry).
    if name == "foundry" or "egress" in h:
        egress = h.get("egress")
        if not isinstance(egress, dict):
            errors.append("FR14: hardening.egress mapping is required")
        else:
            if egress.get("mode") != "Enforced":
                errors.append("FR14: hardening.egress.mode must be 'Enforced'")
            if egress.get("defaultAction") != "Deny":
                errors.append("FR14: hardening.egress.defaultAction must be 'Deny'")
            if name == "foundry":
                if egress.get("protocol") != "https":
                    errors.append("FR14: foundry hardening.egress.protocol must be 'https'")
                port = egress.get("port")
                if isinstance(port, bool) or port != 443:
                    errors.append("FR14: foundry hardening.egress.port must be integer 443")
                for flag in ("requirePurpose", "forbidWildcards", "forbidIps", "forbidUrls"):
                    if egress.get(flag) is not True:
                        errors.append(f"FR14: foundry hardening.egress.{flag} must be true")
                denied = egress.get("deniedDestinations")
                required_denied = {"github.com", "githubusercontent.com", "github.io"}
                if not isinstance(denied, list) or not required_denied <= {str(d).lower() for d in denied}:
                    errors.append(
                        f"FR10: foundry hardening.egress.deniedDestinations must include {sorted(required_denied)}"
                    )

    # 6. FR9 reuse: conversation/session reuse forbidden, and protocol must be invocations v1.0.0 on foundry.
    if h.get("reuseConversationOrSession") is not False:
        errors.append("FR9: hardening.reuseConversationOrSession must be false")
    if h.get("reuseConversation") or h.get("reuseSession"):
        errors.append("FR9: conversation or session reuse is forbidden")
    if name == "foundry":
        if h.get("protocol") != "invocations":
            errors.append("FR9: foundry hardening.protocol must be 'invocations'")
        if h.get("protocolVersion") != "1.0.0" or not isinstance(h.get("protocolVersion"), str):
            errors.append("FR9: foundry hardening.protocolVersion must be quoted string '1.0.0'")

        # 6a. Container resources must use quoted strings (Foundry Go struct rejects numeric YAML/JSON).
        res = h.get("containerResources")
        if not isinstance(res, dict):
            errors.append("hardening.containerResources mapping is required on foundry")
        else:
            if res.get("requireQuotedStrings") is not True:
                errors.append("hardening.containerResources.requireQuotedStrings must be true")
            cpu = res.get("cpu")
            memory = res.get("memory")
            if not isinstance(cpu, str) or cpu not in {"0.25", "0.5", "1", "2"}:
                errors.append("hardening.containerResources.cpu must be a quoted string in {'0.25','0.5','1','2'}")
            if not isinstance(memory, str) or memory not in {"0.5Gi", "1Gi", "2Gi", "4Gi"}:
                errors.append("hardening.containerResources.memory must be a quoted string in {'0.5Gi','1Gi','2Gi','4Gi'}")

        # 6b. Runtime env guards (IMDS/statsbeat crash fixes, content-capture contract, reserved prefixes).
        runtime_env = h.get("runtimeEnv")
        if not isinstance(runtime_env, dict):
            errors.append("hardening.runtimeEnv mapping is required on foundry")
        else:
            req = runtime_env.get("required")
            expected_req = {
                "OTEL_EXPERIMENTAL_RESOURCE_DETECTORS": "",
                "APPLICATIONINSIGHTS_STATSBEAT_DISABLED_ALL": "true",
                "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "false",
            }
            if not isinstance(req, dict):
                errors.append("hardening.runtimeEnv.required mapping is required")
            else:
                for rk, rv in expected_req.items():
                    if rk not in req or not isinstance(req[rk], str) or req[rk] != rv:
                        errors.append(
                            f"hardening.runtimeEnv.required.{rk} must be quoted string {rv!r}"
                        )
            forbidden_exact = runtime_env.get("forbiddenExact")
            required_forbidden_exact = {
                "AZURE_TRACING_GEN_AI_CONTENT_RECORDING_ENABLED",
                "OTEL_INSTRUMENTATION_GENAI_CONTENT_RECORDING_ENABLED",
                "APPLICATIONINSIGHTS_CONNECTION_STRING",
            }
            if not isinstance(forbidden_exact, list) or not required_forbidden_exact <= set(forbidden_exact):
                errors.append(
                    f"hardening.runtimeEnv.forbiddenExact must include {sorted(required_forbidden_exact)}"
                )
            forbidden_prefixes = runtime_env.get("forbiddenPrefixes")
            required_prefixes = {"FOUNDRY_", "AGENT_"}
            if not isinstance(forbidden_prefixes, list) or not required_prefixes <= set(forbidden_prefixes):
                errors.append(
                    f"hardening.runtimeEnv.forbiddenPrefixes must include {sorted(required_prefixes)}"
                )
            endpoint_var = runtime_env.get("projectEndpointEnvVar")
            if (
                not isinstance(endpoint_var, str)
                or not endpoint_var.strip()
                or any(endpoint_var.upper().startswith(p) for p in required_prefixes)
            ):
                errors.append(
                    "hardening.runtimeEnv.projectEndpointEnvVar must be non-empty and not use a forbidden prefix"
                )

        # 6c. Immutable sha256 image digest pinning (forbid remote_build & mutable tags).
        pinning = h.get("imagePinning")
        if not isinstance(pinning, dict):
            errors.append("hardening.imagePinning mapping is required on foundry")
        else:
            for flag in ("requireSha256Digest", "forbidRemoteBuild", "forbidMutableTags"):
                if pinning.get(flag) is not True:
                    errors.append(f"hardening.imagePinning.{flag} must be true")

    # 7. FR9 trace capture: trace content recording and estate text tracing are forbidden.
    tracing = h.get("tracing")
    if not isinstance(tracing, dict):
        errors.append("FR9: hardening.tracing mapping is required")
    else:
        if tracing.get("contentRecording") is not False:
            errors.append("FR9: hardening.tracing.contentRecording must be false")
        if tracing.get("traceFunctionWithEstateText") is not False:
            errors.append("FR9: hardening.tracing.traceFunctionWithEstateText must be false")

    # 8. F14 / FR8: Anthropic-hosted Claude version is forbidden.
    if name == "foundry" or "claudeHosting" in h:
        claude = h.get("claudeHosting")
        if not isinstance(claude, dict):
            errors.append("F14/FR8: hardening.claudeHosting mapping is required")
        else:
            if claude.get("forbidAnthropicHosted") is not True:
                errors.append("F14/FR8: hardening.claudeHosting.forbidAnthropicHosted must be true")
            allowed_versions = claude.get("allowedVersions")
            if not isinstance(allowed_versions, list) or not allowed_versions or any(
                v != "hosted-on-azure" for v in allowed_versions
            ):
                errors.append("F14/FR8: hardening.claudeHosting.allowedVersions must only allow ['hosted-on-azure']")

    # 9. FR5: roles beyond section 3.4 per-identity allowlist are forbidden.
    if name == "foundry" or "allowedRolesByIdentity" in h:
        roles_by_id = h.get("allowedRolesByIdentity")
        if not isinstance(roles_by_id, dict):
            errors.append("FR5: hardening.allowedRolesByIdentity mapping is required")
        else:
            missing_ids = sorted(set(FOUNDRY_ALLOWED_ROLES) - set(roles_by_id))
            extra_ids = sorted(set(roles_by_id) - set(FOUNDRY_ALLOWED_ROLES))
            if missing_ids:
                errors.append(f"FR5: allowedRolesByIdentity missing identity classes {missing_ids}")
            if extra_ids:
                errors.append(f"FR5: allowedRolesByIdentity has unknown identity classes {extra_ids}")
            for ident, allowed_roles in FOUNDRY_ALLOWED_ROLES.items():
                if ident not in roles_by_id:
                    continue
                declared = roles_by_id[ident]
                if not isinstance(declared, list) or not declared or not all(isinstance(r, str) for r in declared):
                    errors.append(f"FR5: allowedRolesByIdentity.{ident} must be a non-empty list of role names")
                    continue
                disallowed = sorted(set(declared) - allowed_roles)
                if disallowed:
                    errors.append(f"FR5: allowedRolesByIdentity.{ident} contains forbidden roles {disallowed}")

    return errors


def foundry_policy_bicep_errors(root: Path) -> list[str]:
    """Verify adapters/foundry/policy-deny.bicep enforces section 3.4 role and scope restrictions."""
    bicep_path = root / "adapters/foundry/policy-deny.bicep"
    if not bicep_path.is_file():
        return ["adapters/foundry/policy-deny.bicep: missing file"]
    body = bicep_path.read_text(encoding="utf-8")
    errors: list[str] = []

    if "Microsoft.Authorization/roleAssignments/scope" in body:
        errors.append(
            "adapters/foundry/policy-deny.bicep: FR5 forbids Microsoft.Authorization/roleAssignments/scope; "
            "extract scope from field('id') instead"
        )

    for meta_block in _all_bicep_blocks(body, "metadata"):
        for scope_key in ("allowedScopeIds", "allowedAvdScopeIds", "allowedModelScopeIds", "projectAllowedScopeIds"):
            if scope_key in meta_block:
                errors.append(
                    f"adapters/foundry/policy-deny.bicep: FR5 forbids metadata-only {scope_key}; "
                    "enforce scopes in policyRule"
                )
                break

    policy_rule = _extract_bicep_block(body, "policyRule")
    if policy_rule is None:
        errors.append("adapters/foundry/policy-deny.bicep: FR5 missing policyRule block")
    else:
        if "field('id')" not in policy_rule and "field(\\'id\\')" not in policy_rule:
            errors.append("adapters/foundry/policy-deny.bicep: FR5 policyRule must extract scope from field('id')")
        for scope_token in ("allowedAvdScopeIds", "allowedModelScopeIds", "projectAllowedScopeIds"):
            if scope_token not in policy_rule:
                errors.append(f"adapters/foundry/policy-deny.bicep: FR5 policyRule must enforce {scope_token}")
        if "trim(" not in policy_rule:
            errors.append("adapters/foundry/policy-deny.bicep: FR5 policyRule must trim() scope entries")
        if "/resourcegroups/" not in policy_rule.lower():
            errors.append(
                "adapters/foundry/policy-deny.bicep: FR5 policyRule must require /resourcegroups/ scope prefix"
            )
        for required_token in (
            "foundryPrincipalIds",
            "agentAvdAllowedRoleDefinitionIds",
            "costAgentPrincipalIds",
            "costAgentAvdAllowedRoleDefinitionIds",
            "modelAllowedRoleDefinitionIds",
            "projectPrincipalIds",
            "projectAllowedRoleDefinitionIds",
        ):
            if required_token not in policy_rule:
                errors.append(
                    f"adapters/foundry/policy-deny.bicep: FR5 policyRule missing per-identity enforcement token {required_token!r}"
                )

    agent_block = _extract_bicep_block(body, "agentAvdAllowedRoleDefinitionIds")
    if agent_block and "costManagementReaderRoleGuid" in agent_block:
        errors.append(
            "adapters/foundry/policy-deny.bicep: FR5 general agentAvdAllowedRoleDefinitionIds must not include costManagementReaderRoleGuid"
        )
    project_block = _extract_bicep_block(body, "projectAllowedRoleDefinitionIds")
    if project_block:
        for forbidden_var in (
            "readerRoleGuid",
            "desktopVirtualizationReaderRoleGuid",
            "logAnalyticsReaderRoleGuid",
            "cognitiveServicesUserRoleGuid",
            "cognitiveServicesOpenAiUserRoleGuid",
            "costManagementReaderRoleGuid",
        ):
            if forbidden_var in project_block:
                errors.append(
                    f"adapters/foundry/policy-deny.bicep: FR5 projectAllowedRoleDefinitionIds must not include {forbidden_var}"
                )

    found_guids = {g.lower() for g in GUID_RE.findall(body)}
    disallowed_guids = sorted(found_guids - ALLOWED_FOUNDRY_ROLE_GUIDS)
    if disallowed_guids:
        errors.append(
            f"adapters/foundry/policy-deny.bicep: FR5 forbids role GUIDs outside section 3.4 allowlist: {disallowed_guids}"
        )

    return errors


def manifest_errors(name: str, m: dict) -> list[str]:
    if not isinstance(m, dict):
        return ["adapter.yml must be a mapping"]
    errors = [f"unknown key {k!r}" for k in sorted(set(m) - FIELDS - OPTIONAL_FIELDS)]
    errors += [f"missing {k!r}" for k in sorted(FIELDS - set(m))]
    if name in FOUNDRY_ADAPTERS and "hardening" not in m:
        errors.append("missing 'hardening'")
    if errors:
        return errors
    if m["name"] != name:
        errors.append(f"name must be the folder's, {name}")
    if m["kind"] not in KINDS:
        errors.append(f"kind must be one of {KINDS}")
    if m["status"] not in STATUSES:
        errors.append(f"status must be one of {STATUSES}")
    if m["addsTo"] not in CORE:
        errors.append(f"addsTo must name a core capability, one of {CORE}")
    if m["replaces"] != []:
        errors.append("an adapter adds to the core and never replaces it: replaces must be []")
    # YAML 1.1 reads a bare off as False; both spellings mean off, anything else is refused.
    if m["default"] not in (False, "off"):
        errors.append("default must be off: every adapter is off until an adopter estimates it and turns it on")
    if m["writes"] != "none":
        errors.append("writes must be none: every write an adapter wants comes back as propose_change through the gate")
    if m["exitTests"] != []:
        errors.append("exitTests must be []: no v1 exit test, CI job or eval may depend on an adapter")

    meters = m["meters"] if isinstance(m["meters"], list) else []
    if not meters:
        errors.append("meters must list what it bills on, so the spend estimate is written from the manifest")
    for i, meter in enumerate(meters):
        meter = meter if isinstance(meter, dict) else {}
        for key in ("service", "meter"):
            if not text(meter.get(key)):
                errors.append(f"meters[{i}].{key} is required")
        if not isinstance(meter.get("standing"), bool):
            errors.append(f"meters[{i}].standing must say whether it bills while idle (true or false)")
        idle = meter.get("monthlyUsdIdle")
        if idle is not None and (isinstance(idle, bool) or not isinstance(idle, (int, float)) or idle < 0):
            errors.append(f"meters[{i}].monthlyUsdIdle must be a number or null")
        if not (text(meter.get("source")) and meter["source"].startswith("https://")):
            errors.append(f"meters[{i}].source must be an https link to the published price")

    identity = m["identity"] if isinstance(m["identity"], dict) else {}
    for key in ("runsAs", "policyDeny", "watchdog"):
        if not text(identity.get(key)):
            errors.append(f"identity.{key} is required (red team P-5: writes: none is enforced by Azure, not trusted)")
    if not isinstance(identity.get("mustNotHold"), list) or not identity["mustNotHold"]:
        errors.append("identity.mustNotHold must list the roles it may never hold")
    elif not {"Owner", "Contributor"} <= set(identity["mustNotHold"]):
        errors.append("identity.mustNotHold must include Owner and Contributor")

    switch = m["switch"] if isinstance(m["switch"], dict) else {}
    for key in (*POSITIONS, "residual"):
        if not text(switch.get(key)):
            errors.append(f"switch.{key} must say what that position does to it" if key != "residual"
                          else "switch.residual must state what the kill switch can't reach")
    if set(switch) - {*POSITIONS, "residual"}:
        errors.append(f"switch has unknown keys {sorted(set(switch) - {*POSITIONS, 'residual'})}")

    events = m["events"] if isinstance(m["events"], list) else None
    if events is None or not all(isinstance(e, str) and EVENT.match(e) for e in events):
        errors.append("events must be a list of dotted event names (counts only, governance section 2.2)")

    if name in FOUNDRY_ADAPTERS:
        errors.extend(foundry_hardening_errors(name, m))
    return errors


def providers_under(root: Path) -> dict:
    """The gateway's PROVIDERS from this root's own copy, not whichever avd_gateway was imported first."""
    saved = {k: v for k, v in sys.modules.items() if k == "avd_gateway" or k.startswith("avd_gateway.")}
    for k in saved:
        del sys.modules[k]
    sys.path.insert(0, str(root / "gateway"))
    try:
        return importlib.import_module("avd_gateway.providers").PROVIDERS
    finally:
        sys.path.remove(str(root / "gateway"))
        for k in [k for k in sys.modules if k == "avd_gateway" or k.startswith("avd_gateway.")]:
            del sys.modules[k]
        sys.modules.update(saved)


def check(root: Path) -> list[str]:
    errors, names = [], set()
    adapters = root / "adapters"
    for folder in sorted(p for p in adapters.iterdir() if p.is_dir()) if adapters.is_dir() else []:
        rel = folder.relative_to(root).as_posix()
        manifest = folder / "adapter.yml"
        if not manifest.is_file():
            errors.append(f"{rel}: no adapter.yml")
            continue
        if not (folder / "README.md").is_file():
            errors.append(f"{rel}: no README.md, the page a person reads before turning it on")
        names.add(folder.name)
        try:
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        except yaml.YAMLError as error:
            errors.append(f"{rel}/adapter.yml: {error}")
            continue
        errors += [f"{rel}/adapter.yml: {e}" for e in manifest_errors(folder.name, data)]

    if "foundry" in names:
        errors.extend(foundry_policy_bicep_errors(root))

    # Nothing in CI or the evals depends on an adapter.
    dependents = list((root / ".github/workflows").glob("*.y*ml")) + [p for p in (root / "evals").rglob("*") if p.is_file()]
    for path in dependents:
        body = path.read_text(encoding="utf-8", errors="replace")
        for name in sorted(names):
            if f"adapters/{name}" in body:
                errors.append(f"{path.relative_to(root)}: depends on adapters/{name}; no CI job or eval may")

    # Every adapter the gateway's providers need is a registered model-host adapter.
    if (root / "gateway/avd_gateway/providers.py").is_file():
        for provider in providers_under(root).values():
            if provider.adapter and provider.adapter not in names:
                errors.append(f"gateway/avd_gateway/providers.py: {provider.name} needs adapter {provider.adapter}, which has no manifest")
    return errors


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[1]
    errors = check(root)
    for e in errors:
        print(f"::error::{e}")
    count = len([p for p in (root / "adapters").iterdir() if p.is_dir()]) if (root / "adapters").is_dir() else 0
    print(f"{count} adapters checked, {len(errors)} findings.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
