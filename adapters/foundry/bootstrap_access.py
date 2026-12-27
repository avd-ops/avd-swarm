# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Two-phase --plan / --apply / --revoke RBAC bootstrap for Foundry hosted agents (stdlib only).

Adopts the post-creation bootstrap pattern from Azure/agent-landing-zone ADR-0013:
- Resolves the post-creation Entra Agent ID instance principal (#microsoft.graph.agentIdentity).
- Verifies Cognitive Services disableLocalAuth == true via raw ARM GET (api-version=2025-06-01)
  before granting Cognitive Services User (which carries listKeys/action).
- Verifies MCP app role matches governance/mcp-callers.yml ('mcp.foundry'), never ReadWrite.All.
- Refuses non-commercial clouds (F11/C26), forbidden pre-existing roles, ABAC conditional conflicts,
  control-plane RGs (swarm/runstore), management-group/subscription scopes, and Windows az.cmd/@file injection.
- Emits structured JSON receipts on --apply and supports targeted --revoke of created grants only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from roles import (  # noqa: E402
    EXPECTED_MCP_FOUNDRY_APP_ROLE,
    FIRST_PARTY_FORBIDDEN_APP_IDS,
    FORBIDDEN_ROLE_GUIDS,
    ROLE_GUIDS,
    SPECIALIST_AVD_RG_ROLES,
    allowed_guids_for_specialist,
)

UUID_RE = re.compile(r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
RG_SCOPE_RE = re.compile(r"\A/subscriptions/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}\Z")
CS_ACCOUNT_SCOPE_RE = re.compile(
    r"\A/subscriptions/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
    r"/resourceGroups/[A-Za-z0-9._()-]{1,90}"
    r"/providers/Microsoft\.CognitiveServices/accounts/[A-Za-z0-9-]{2,64}\Z"
)
CONTROL_PLANE_RG_RE = re.compile(r"(?i)(?:swarm|runstore)")
CMD_METACHARS = set("?&#|^%!")
GRAPH_PREFIX = "https://graph.microsoft.com/"
ARM_PREFIX = "https://management.azure.com"
CS_API_VERSION = "2025-06-01"
AGENT_IDENTITY_ODATA_TYPE = "#microsoft.graph.agentIdentity"
MAX_GRAPH_PAGES = 20

AzRunner = Callable[[list[str]], Any]


def _redact_secrets(text: str) -> str:
    """Strip Authorization bearer tokens and 3-part JWTs before logging or printing errors."""
    text = re.sub(r"(?i)bearer\s+\S+", "Bearer ***", text)
    return re.sub(r"[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}", "***", text)


def _reject_unsafe_chars(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string.")
    if value.startswith(("-", "@")):
        raise ValueError(f"{label} must not start with '-' or '@'.")
    if ".." in value:
        raise ValueError(f"{label} must not contain '..'.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in CMD_METACHARS for ch in value):
        raise ValueError(f"{label} contains forbidden characters or whitespace.")
    if value.endswith("/"):
        raise ValueError(f"{label} must not have a trailing '/'.")
    return value


def validate_uuid(value: Any, label: str) -> str:
    text = _reject_unsafe_chars(value, label)
    if not UUID_RE.fullmatch(text):
        raise ValueError(f"{label} must be a valid UUID, got {text!r}.")
    return text.lower()


def validate_rg_scope(scope: Any, label: str = "avd_resource_group_id") -> str:
    text = _reject_unsafe_chars(scope, label)
    if not RG_SCOPE_RE.fullmatch(text):
        raise ValueError(f"{label} must be a resource-group ARM scope (/subscriptions/<id>/resourceGroups/<rg>).")
    rg_name = text.rsplit("/", 1)[-1]
    if CONTROL_PLANE_RG_RE.search(rg_name):
        raise ValueError(f"{label} targets a protected control-plane resource group ({rg_name!r}).")
    return text


def validate_cs_account_scope(scope: Any, label: str) -> str:
    text = _reject_unsafe_chars(scope, label)
    if not CS_ACCOUNT_SCOPE_RE.fullmatch(text):
        raise ValueError(
            f"{label} must be a Cognitive Services account ARM scope "
            "(/subscriptions/<id>/resourceGroups/<rg>/providers/Microsoft.CognitiveServices/accounts/<name>)."
        )
    return text


def _default_az_runner(args: list[str]) -> Any:
    for arg in args:
        if not isinstance(arg, str):
            raise ValueError("az CLI argument must be a string.")
        if arg.startswith("@") and not arg.startswith("@" + tempfile.gettempdir()):
            raise ValueError("Refusing arbitrary '@file' argument for az CLI.")
        if os.name == "nt" and any(ch in arg for ch in ("&", "|", "^", "%", "!", "\r", "\n")):
            raise ValueError("Refusing shell metacharacter in az CLI argument on Windows.")
    proc = subprocess.run(["az", *args], capture_output=True, text=True, shell=False, check=False)
    if proc.returncode != 0:
        err = _redact_secrets((proc.stderr or proc.stdout or "").strip())
        raise RuntimeError(f"az {args[0]} failed (exit {proc.returncode}): {err}")
    out = proc.stdout.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return out


def _role_guid_from_id(role_definition_id: str) -> str:
    if not isinstance(role_definition_id, str) or "/" not in role_definition_id:
        return ""
    return role_definition_id.rsplit("/", 1)[-1].lower()


def _verify_commercial_cloud(az: AzRunner) -> None:
    cloud = az(["cloud", "show", "--query", "name", "-o", "json"])
    if isinstance(cloud, str):
        cloud = cloud.strip().strip('"')
    if cloud != "AzureCloud":
        raise ValueError(
            f"F11/C26: Foundry hosted agents require commercial AzureCloud; got {cloud!r}."
        )


def _verify_agent_identity(az: AzRunner, oid: str) -> dict[str, Any]:
    url = f"{GRAPH_PREFIX}v1.0/servicePrincipals/{oid}?$select=id,appId,displayName,servicePrincipalType,tags"
    sp = az(["rest", "--method", "get", "--url", url])
    if not isinstance(sp, dict):
        raise ValueError("Graph agent identity lookup returned an invalid response.")
    if str(sp.get("id", "")).lower() != oid:
        raise ValueError("Graph agent identity 'id' does not match requested principal ID.")
    odata_type = sp.get("@odata.type")
    if odata_type != AGENT_IDENTITY_ODATA_TYPE:
        raise ValueError(
            f"Expected Graph @odata.type {AGENT_IDENTITY_ODATA_TYPE!r}, got {odata_type!r}. "
            "Refusing non-agent principal."
        )
    return sp


def _verify_cognitive_services_account(
    az: AzRunner, scope: str, *, require_disable_local_auth: bool
) -> dict[str, Any]:
    url = f"{ARM_PREFIX}{scope}?api-version={CS_API_VERSION}"
    acct = az(["rest", "--method", "get", "--url", url])
    if not isinstance(acct, dict):
        raise ValueError(f"ARM GET for {scope} returned an invalid response.")
    if str(acct.get("id", "")).lower() != scope.lower():
        raise ValueError(f"ARM GET id mismatch for {scope}.")
    if str(acct.get("type", "")).lower() != "microsoft.cognitiveservices/accounts":
        raise ValueError(f"ARM GET unexpected resource type {acct.get('type')!r} for {scope}.")
    props = acct.get("properties") if isinstance(acct.get("properties"), dict) else {}
    if require_disable_local_auth and props.get("disableLocalAuth") is not True:
        raise ValueError(
            f"Refusing Cognitive Services User (listKeys/action) on {scope}: "
            "properties.disableLocalAuth must be true."
        )
    return acct


def _verify_mcp_app_role(az: AzRunner, mcp_app_sp_id: str, mcp_app_role_id: str) -> dict[str, Any]:
    url = f"{GRAPH_PREFIX}v1.0/servicePrincipals/{mcp_app_sp_id}?$select=id,appId,displayName,appRoles"
    sp = az(["rest", "--method", "get", "--url", url])
    if not isinstance(sp, dict):
        raise ValueError("Graph MCP service principal lookup returned an invalid response.")
    app_id = str(sp.get("appId", "")).lower()
    if app_id in FIRST_PARTY_FORBIDDEN_APP_IDS:
        raise ValueError(f"Refusing first-party Microsoft appId {app_id!r} as MCP target.")
    if str(sp.get("id", "")).lower() != mcp_app_sp_id:
        raise ValueError("Graph MCP service principal 'id' mismatch.")
    roles = sp.get("appRoles")
    if not isinstance(roles, list):
        raise ValueError("Graph MCP service principal has no appRoles list.")
    matched = [r for r in roles if isinstance(r, dict) and str(r.get("id", "")).lower() == mcp_app_role_id]
    if len(matched) != 1:
        raise ValueError(f"MCP app role {mcp_app_role_id!r} not uniquely found on {mcp_app_sp_id!r}.")
    role = matched[0]
    if role.get("isEnabled") is not True:
        raise ValueError(f"MCP app role {mcp_app_role_id!r} is disabled.")
    member_types = role.get("allowedMemberTypes") or []
    if "Application" not in member_types:
        raise ValueError(f"MCP app role {mcp_app_role_id!r} must allow 'Application' assignment.")
    if role.get("value") != EXPECTED_MCP_FOUNDRY_APP_ROLE:
        raise ValueError(
            f"MCP app role value must be {EXPECTED_MCP_FOUNDRY_APP_ROLE!r} "
            f"(per governance/mcp-callers.yml), got {role.get('value')!r}."
        )
    return role


def _list_graph_app_role_assignments(az: AzRunner, oid: str) -> list[dict[str, Any]]:
    url: str | None = f"{GRAPH_PREFIX}v1.0/servicePrincipals/{oid}/appRoleAssignments"
    items: list[dict[str, Any]] = []
    for _ in range(MAX_GRAPH_PAGES):
        if not url:
            break
        if not url.startswith(GRAPH_PREFIX):
            raise ValueError(f"Refusing non-Graph @odata.nextLink: {_redact_secrets(url)}")
        page = az(["rest", "--method", "get", "--url", url])
        if not isinstance(page, dict):
            raise ValueError("Graph appRoleAssignments lookup returned an invalid response.")
        page_items = page.get("value")
        if not isinstance(page_items, list):
            raise ValueError("Graph appRoleAssignments response missing 'value' list.")
        items.extend(i for i in page_items if isinstance(i, dict))
        next_link = page.get("@odata.nextLink")
        url = next_link if isinstance(next_link, str) and next_link else None
    else:
        raise ValueError("Exceeded maximum Graph pagination limit for appRoleAssignments.")
    return items


def build_plan(
    *,
    specialist: str,
    agent_principal_id: str,
    avd_resource_group_ids: list[str],
    foundry_account_id: str = "",
    content_safety_account_id: str = "",
    mcp_app_sp_id: str = "",
    mcp_app_role_id: str = "",
    prefer_openai_user_on_foundry: bool = True,
    az_runner: AzRunner | None = None,
) -> dict[str, Any]:
    """Compute a read-only bootstrap plan with pre-existing forbidden and ABAC conflict checks."""
    if specialist not in SPECIALIST_AVD_RG_ROLES:
        raise ValueError(f"specialist must be one of {tuple(SPECIALIST_AVD_RG_ROLES)}, got {specialist!r}.")
    oid = validate_uuid(agent_principal_id, "agent_principal_id")
    if not avd_resource_group_ids:
        raise ValueError("At least one AVD resource group ID is required.")
    rg_scopes = [validate_rg_scope(s) for s in avd_resource_group_ids]

    foundry_scope = validate_cs_account_scope(foundry_account_id, "foundry_account_id") if foundry_account_id else ""
    cs_scope = (
        validate_cs_account_scope(content_safety_account_id, "content_safety_account_id")
        if content_safety_account_id
        else ""
    )

    if bool(mcp_app_sp_id) != bool(mcp_app_role_id):
        raise ValueError("mcp_app_sp_id and mcp_app_role_id must both be provided or both omitted.")
    mcp_sp = validate_uuid(mcp_app_sp_id, "mcp_app_sp_id") if mcp_app_sp_id else ""
    mcp_role = validate_uuid(mcp_app_role_id, "mcp_app_role_id") if mcp_app_role_id else ""

    az = az_runner or _default_az_runner
    _verify_commercial_cloud(az)
    _verify_agent_identity(az, oid)

    desired_rbac: list[dict[str, str]] = []
    for scope in rg_scopes:
        for role_name in SPECIALIST_AVD_RG_ROLES[specialist]:
            desired_rbac.append({"kind": "rbac", "roleName": role_name, "roleGuid": ROLE_GUIDS[role_name], "scope": scope})

    if foundry_scope:
        foundry_role = "Cognitive Services OpenAI User" if prefer_openai_user_on_foundry else "Cognitive Services User"
        _verify_cognitive_services_account(
            az, foundry_scope, require_disable_local_auth=(foundry_role == "Cognitive Services User")
        )
        desired_rbac.append(
            {
                "kind": "rbac",
                "roleName": foundry_role,
                "roleGuid": ROLE_GUIDS[foundry_role],
                "scope": foundry_scope,
            }
        )

    if cs_scope:
        _verify_cognitive_services_account(az, cs_scope, require_disable_local_auth=True)
        desired_rbac.append(
            {
                "kind": "rbac",
                "roleName": "Cognitive Services User",
                "roleGuid": ROLE_GUIDS["Cognitive Services User"],
                "scope": cs_scope,
            }
        )

    desired_app_roles: list[dict[str, str]] = []
    if mcp_sp and mcp_role:
        _verify_mcp_app_role(az, mcp_sp, mcp_role)
        desired_app_roles.append(
            {
                "kind": "appRole",
                "resourceId": mcp_sp,
                "appRoleId": mcp_role,
                "roleValue": EXPECTED_MCP_FOUNDRY_APP_ROLE,
            }
        )

    existing_rbac_raw = az(["role", "assignment", "list", "--assignee", oid, "--all", "-o", "json"])
    if existing_rbac_raw is None:
        existing_rbac_raw = []
    if not isinstance(existing_rbac_raw, list):
        raise ValueError("az role assignment list returned an invalid response.")

    allowed_guids = allowed_guids_for_specialist(specialist)
    declared_scopes_lower = {g["scope"].lower() for g in desired_rbac}
    pre_existing_forbidden: list[dict[str, Any]] = []
    conditional_conflicts: list[dict[str, Any]] = []

    for item in existing_rbac_raw:
        if not isinstance(item, dict):
            continue
        role_guid = _role_guid_from_id(item.get("roleDefinitionId", ""))
        scope_lower = str(item.get("scope", "")).lower()
        has_condition = bool(item.get("condition"))
        is_allowed_role = role_guid in allowed_guids
        is_declared_scope = scope_lower in declared_scopes_lower
        if not is_allowed_role or not is_declared_scope:
            label = FORBIDDEN_ROLE_GUIDS.get(role_guid, "out-of-allowlist-or-scope")
            entry = {
                "id": item.get("id"),
                "roleGuid": role_guid,
                "reason": label,
                "scope": item.get("scope"),
                "conditional": has_condition,
            }
            pre_existing_forbidden.append(entry)
            if has_condition:
                conditional_conflicts.append(entry)
        elif has_condition:
            conditional_conflicts.append(
                {
                    "id": item.get("id"),
                    "roleGuid": role_guid,
                    "reason": "existing conditional (ABAC) assignment on target principal+scope",
                    "scope": item.get("scope"),
                    "conditional": True,
                }
            )

    rbac_actions: list[dict[str, Any]] = []
    for grant in desired_rbac:
        matches = [
            item
            for item in existing_rbac_raw
            if isinstance(item, dict)
            and _role_guid_from_id(item.get("roleDefinitionId", "")) == grant["roleGuid"]
            and str(item.get("scope", "")).lower() == grant["scope"].lower()
            and not item.get("condition")
        ]
        if matches:
            rbac_actions.append({**grant, "action": "reuse", "assignmentId": matches[0].get("id")})
        else:
            rbac_actions.append({**grant, "action": "create", "assignmentId": None})

    existing_app_roles = _list_graph_app_role_assignments(az, oid) if desired_app_roles else []
    app_role_actions: list[dict[str, Any]] = []
    for grant in desired_app_roles:
        matches = [
            item
            for item in existing_app_roles
            if str(item.get("resourceId", "")).lower() == grant["resourceId"]
            and str(item.get("appRoleId", "")).lower() == grant["appRoleId"]
        ]
        if matches:
            app_role_actions.append({**grant, "action": "reuse", "assignmentId": matches[0].get("id")})
        else:
            app_role_actions.append({**grant, "action": "create", "assignmentId": None})

    blocked = bool(pre_existing_forbidden or conditional_conflicts)
    return {
        "specialist": specialist,
        "agentPrincipalId": oid,
        "blocked": blocked,
        "preExistingForbidden": pre_existing_forbidden,
        "conditionalConflicts": conditional_conflicts,
        "actions": rbac_actions + app_role_actions,
    }


def apply_plan(plan: dict[str, Any], *, az_runner: AzRunner | None = None) -> tuple[int, dict[str, Any]]:
    """Apply missing unconditional grants from a validated plan; fail-stop with structured receipt."""
    if plan.get("blocked"):
        return 2, {
            "status": "blocked",
            "agentPrincipalId": plan.get("agentPrincipalId"),
            "created": [],
            "reused": [],
            "failed": [],
            "preExistingForbidden": plan.get("preExistingForbidden", []),
            "conditionalConflicts": plan.get("conditionalConflicts", []),
        }

    az = az_runner or _default_az_runner
    oid = plan["agentPrincipalId"]
    created: list[dict[str, Any]] = []
    reused: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for item in plan.get("actions", []):
        if item.get("action") == "reuse":
            reused.append(item)
            continue
        try:
            if item["kind"] == "rbac":
                res = az(
                    [
                        "role",
                        "assignment",
                        "create",
                        "--assignee-object-id",
                        oid,
                        "--assignee-principal-type",
                        "ServicePrincipal",
                        "--role",
                        item["roleGuid"],
                        "--scope",
                        item["scope"],
                        "-o",
                        "json",
                    ]
                )
                assignment_id = res.get("id") if isinstance(res, dict) else None
                created.append({**item, "assignmentId": assignment_id})
            elif item["kind"] == "appRole":
                body = json.dumps(
                    {
                        "principalId": oid,
                        "resourceId": item["resourceId"],
                        "appRoleId": item["appRoleId"],
                    }
                )
                with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as tf:
                    tf.write(body)
                    temp_path = tf.name
                try:
                    os.chmod(temp_path, 0o600)
                except OSError:
                    pass
                try:
                    res = az(
                        [
                            "rest",
                            "--method",
                            "post",
                            "--url",
                            f"{GRAPH_PREFIX}v1.0/servicePrincipals/{oid}/appRoleAssignments",
                            "--body",
                            f"@{temp_path}",
                        ]
                    )
                finally:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
                assignment_id = res.get("id") if isinstance(res, dict) else None
                created.append({**item, "assignmentId": assignment_id})
            else:
                raise ValueError(f"Unsupported grant kind {item.get('kind')!r}.")
        except Exception as exc:
            failed.append({**item, "error": _redact_secrets(str(exc))})
            return 1, {
                "status": "partial_failure",
                "agentPrincipalId": oid,
                "created": created,
                "reused": reused,
                "failed": failed,
                "preExistingForbidden": [],
                "conditionalConflicts": [],
            }

    return 0, {
        "status": "applied",
        "agentPrincipalId": oid,
        "created": created,
        "reused": reused,
        "failed": [],
        "preExistingForbidden": [],
        "conditionalConflicts": [],
    }


def revoke_receipt(receipt: dict[str, Any], *, az_runner: AzRunner | None = None) -> tuple[int, dict[str, Any]]:
    """Revoke ONLY assignments listed in receipt['created'] (never touching 'reused' grants)."""
    oid = validate_uuid(receipt.get("agentPrincipalId"), "agentPrincipalId")
    az = az_runner or _default_az_runner
    _verify_commercial_cloud(az)

    revoked: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for item in receipt.get("created", []):
        assignment_id = item.get("assignmentId")
        if not assignment_id:
            failed.append({**item, "error": "Missing assignmentId in receipt."})
            continue
        try:
            if item["kind"] == "rbac":
                az(["role", "assignment", "delete", "--ids", str(assignment_id)])
            elif item["kind"] == "appRole":
                clean_id = _reject_unsafe_chars(str(assignment_id), "appRoleAssignmentId")
                az(
                    [
                        "rest",
                        "--method",
                        "delete",
                        "--url",
                        f"{GRAPH_PREFIX}v1.0/servicePrincipals/{oid}/appRoleAssignments/{clean_id}",
                    ]
                )
            else:
                raise ValueError(f"Unsupported grant kind {item.get('kind')!r}.")
            revoked.append(item)
        except Exception as exc:
            failed.append({**item, "error": _redact_secrets(str(exc))})

    status = "revoked" if not failed else "partial_revoke_failure"
    return (0 if not failed else 1), {
        "status": status,
        "agentPrincipalId": oid,
        "revoked": revoked,
        "failed": failed,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Two-phase --plan/--apply/--revoke RBAC bootstrap for Foundry agents.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="Read-only discovery and drift check (default).")
    mode.add_argument("--apply", action="store_true", help="Create missing unconditional assignments after checks.")
    mode.add_argument("--revoke", action="store_true", help="Delete only assignments recorded in --receipt created[].")
    parser.add_argument("--receipt", default="", help="Path to JSON receipt from --apply (required with --revoke).")
    parser.add_argument("--specialist", choices=tuple(SPECIALIST_AVD_RG_ROLES), default="hosts")
    parser.add_argument("--agent-principal-id", default="")
    parser.add_argument("--avd-resource-group-id", action="append", default=[])
    parser.add_argument("--foundry-account-id", default="")
    parser.add_argument("--content-safety-account-id", default="")
    parser.add_argument("--mcp-app-sp-id", default="")
    parser.add_argument("--mcp-app-role-id", default="")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.revoke:
            if not args.receipt:
                raise ValueError("--receipt is required with --revoke.")
            receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
            code, out = revoke_receipt(receipt)
            print(json.dumps(out, indent=2, sort_keys=True))
            return code

        plan = build_plan(
            specialist=args.specialist,
            agent_principal_id=args.agent_principal_id,
            avd_resource_group_ids=args.avd_resource_group_id,
            foundry_account_id=args.foundry_account_id,
            content_safety_account_id=args.content_safety_account_id,
            mcp_app_sp_id=args.mcp_app_sp_id,
            mcp_app_role_id=args.mcp_app_role_id,
        )
        if args.apply:
            code, out = apply_plan(plan)
            print(json.dumps(out, indent=2, sort_keys=True))
            return code
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 2 if plan["blocked"] else 0
    except Exception as exc:
        print(json.dumps({"error": _redact_secrets(str(exc))}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
