# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit tests for adapters/foundry/roles.py, bootstrap_access.py, and Bootstrap-HostedAccess.ps1."""

from __future__ import annotations

import builtins
import importlib
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "adapters/foundry"))
sys.path.insert(0, str(ROOT / "scripts"))
import bootstrap_access  # noqa: E402
import check_adapters  # noqa: E402
import roles  # noqa: E402

SUB_ID = "11111111-1111-1111-1111-111111111111"
AGENT_OID = "22222222-2222-2222-2222-222222222222"
MCP_SP_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
MCP_APP_ID = "11111111-2222-3333-4444-555555555555"
MCP_ROLE_ID = "22222222-3333-4444-5555-666666666666"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
FOUNDRY_USER_GUID = "53ca6127-db72-4b80-b1b0-d745d6d5456d"

AVD_RG = f"/subscriptions/{SUB_ID}/resourceGroups/rg-avd-lab"
FOUNDRY_ACCT = f"/subscriptions/{SUB_ID}/resourceGroups/rg-avd-lab/providers/Microsoft.CognitiveServices/accounts/ai-lab"
CS_ACCT = f"/subscriptions/{SUB_ID}/resourceGroups/rg-avd-lab/providers/Microsoft.CognitiveServices/accounts/cs-lab"


class _FakeAz:
    def __init__(
        self,
        *,
        cloud="AzureCloud",
        agent_odata="#microsoft.graph.agentIdentity",
        cs_disable_local_auth=True,
        mcp_app_id=MCP_APP_ID,
        mcp_role_value="mcp.foundry",
        mcp_role_enabled=True,
        existing_rbac=None,
        existing_app_roles=None,
        fail_create_index=None,
    ):
        self.cloud = cloud
        self.agent_odata = agent_odata
        self.cs_disable_local_auth = cs_disable_local_auth
        self.mcp_app_id = mcp_app_id
        self.mcp_role_value = mcp_role_value
        self.mcp_role_enabled = mcp_role_enabled
        self.existing_rbac = list(existing_rbac or [])
        self.existing_app_roles = list(existing_app_roles or [])
        self.fail_create_index = fail_create_index
        self.create_count = 0
        self.deleted = []

    def __call__(self, args):
        if args[:2] == ["cloud", "show"]:
            return self.cloud
        if args[:3] == ["role", "assignment", "list"]:
            return self.existing_rbac
        if args[:3] == ["role", "assignment", "create"]:
            self.create_count += 1
            if self.fail_create_index == self.create_count:
                raise RuntimeError("transient error Bearer secret-tok-value eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123456")
            return {"id": f"{args[args.index('--scope') + 1]}/providers/Microsoft.Authorization/roleAssignments/created-{self.create_count}"}
        if args[:3] == ["role", "assignment", "delete"]:
            self.deleted.append(args[args.index("--ids") + 1])
            return None
        if args[0] == "rest":
            method = args[args.index("--method") + 1]
            url = args[args.index("--url") + 1]
            if method == "get" and f"/servicePrincipals/{AGENT_OID}?" in url:
                return {"@odata.type": self.agent_odata, "id": AGENT_OID, "servicePrincipalType": "ServicePrincipal"}
            if method == "get" and "api-version=2025-06-01" in url:
                scope = url.replace("https://management.azure.com", "").split("?", 1)[0]
                return {
                    "id": scope,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {"disableLocalAuth": self.cs_disable_local_auth},
                }
            if method == "get" and f"/servicePrincipals/{MCP_SP_ID}?" in url:
                return {
                    "id": MCP_SP_ID,
                    "appId": self.mcp_app_id,
                    "appRoles": [
                        {
                            "id": MCP_ROLE_ID,
                            "value": self.mcp_role_value,
                            "isEnabled": self.mcp_role_enabled,
                            "allowedMemberTypes": ["Application"],
                        }
                    ],
                }
            if method == "get" and url.endswith(f"/servicePrincipals/{AGENT_OID}/appRoleAssignments"):
                return {"value": self.existing_app_roles}
            if method == "post" and url.endswith(f"/servicePrincipals/{AGENT_OID}/appRoleAssignments"):
                self.create_count += 1
                return {"id": f"approle-created-{self.create_count}"}
            if method == "delete" and f"/servicePrincipals/{AGENT_OID}/appRoleAssignments/" in url:
                self.deleted.append(url.rsplit("/", 1)[-1])
                return None
        raise AssertionError(f"Unexpected az call: {args}")


class RoleParityAndStdlibTests(unittest.TestCase):
    def test_roles_py_matches_check_adapters(self):
        self.assertEqual(roles.ALLOWED_ROLE_GUIDS, check_adapters.ALLOWED_FOUNDRY_ROLE_GUIDS)
        for ident, names in check_adapters.FOUNDRY_ALLOWED_ROLES.items():
            self.assertEqual(roles.ALLOWED_ROLES_BY_IDENTITY[ident], frozenset(names), ident)

    def test_foundry_modules_are_stdlib_only(self):
        real_import = builtins.__import__

        def block_yaml(name, *args, **kwargs):
            if name == "yaml" or name.startswith("yaml."):
                raise ImportError("yaml blocked for stdlib check")
            return real_import(name, *args, **kwargs)

        builtins.__import__ = block_yaml
        try:
            for mod_name in ("roles", "egress", "deploy", "bootstrap_access"):
                if mod_name in sys.modules:
                    importlib.reload(sys.modules[mod_name])
                else:
                    importlib.import_module(mod_name)
        finally:
            builtins.__import__ = real_import


class BootstrapAccessTests(unittest.TestCase):
    def test_clean_plan_and_idempotent_apply_and_revoke(self):
        existing = [
            {
                "id": f"{AVD_RG}/providers/Microsoft.Authorization/roleAssignments/existing-reader",
                "roleDefinitionId": f"/subscriptions/{SUB_ID}/providers/Microsoft.Authorization/roleDefinitions/{roles.ROLE_GUIDS['Reader']}",
                "scope": AVD_RG,
            }
        ]
        az = _FakeAz(existing_rbac=existing)
        plan = bootstrap_access.build_plan(
            specialist="cost",
            agent_principal_id=AGENT_OID,
            avd_resource_group_ids=[AVD_RG],
            foundry_account_id=FOUNDRY_ACCT,
            content_safety_account_id=CS_ACCT,
            mcp_app_sp_id=MCP_SP_ID,
            mcp_app_role_id=MCP_ROLE_ID,
            az_runner=az,
        )
        self.assertFalse(plan["blocked"])
        actions = {a.get("roleName", a.get("roleValue")): a["action"] for a in plan["actions"]}
        self.assertEqual(actions["Reader"], "reuse")
        self.assertEqual(actions["Cost Management Reader"], "create")
        self.assertEqual(actions["Cognitive Services OpenAI User"], "create")
        self.assertEqual(actions["Cognitive Services User"], "create")
        self.assertEqual(actions["mcp.foundry"], "create")

        code, receipt = bootstrap_access.apply_plan(plan, az_runner=az)
        self.assertEqual(code, 0)
        self.assertEqual(receipt["status"], "applied")
        self.assertEqual(len(receipt["reused"]), 1)
        self.assertEqual(len(receipt["created"]), 6)

        rcode, rreceipt = bootstrap_access.revoke_receipt(receipt, az_runner=az)
        self.assertEqual(rcode, 0)
        self.assertEqual(len(rreceipt["revoked"]), 6)
        self.assertFalse(any("existing-reader" in d for d in az.deleted))

    def test_rejects_usgov_non_agent_identity_and_local_auth(self):
        with self.assertRaises(ValueError):
            bootstrap_access.build_plan(
                specialist="hosts",
                agent_principal_id=AGENT_OID,
                avd_resource_group_ids=[AVD_RG],
                az_runner=_FakeAz(cloud="AzureUSGovernment"),
            )
        with self.assertRaises(ValueError):
            bootstrap_access.build_plan(
                specialist="hosts",
                agent_principal_id=AGENT_OID,
                avd_resource_group_ids=[AVD_RG],
                az_runner=_FakeAz(agent_odata="#microsoft.graph.servicePrincipal"),
            )
        with self.assertRaises(ValueError):
            bootstrap_access.build_plan(
                specialist="hosts",
                agent_principal_id=AGENT_OID,
                avd_resource_group_ids=[AVD_RG],
                content_safety_account_id=CS_ACCT,
                az_runner=_FakeAz(cs_disable_local_auth=False),
            )

    def test_rejects_bad_mcp_targets_and_forbidden_scopes(self):
        for bad_az in (
            _FakeAz(mcp_app_id=GRAPH_APP_ID),
            _FakeAz(mcp_role_value="Mcp.Tools.ReadWrite.All"),
            _FakeAz(mcp_role_enabled=False),
        ):
            with self.assertRaises(ValueError):
                bootstrap_access.build_plan(
                    specialist="hosts",
                    agent_principal_id=AGENT_OID,
                    avd_resource_group_ids=[AVD_RG],
                    mcp_app_sp_id=MCP_SP_ID,
                    mcp_app_role_id=MCP_ROLE_ID,
                    az_runner=bad_az,
                )

        for bad_rg in (
            "/",
            f"/subscriptions/{SUB_ID}",
            "/providers/Microsoft.Management/managementGroups/mg-root",
            f"/subscriptions/{SUB_ID}/resourceGroups/rg-avd-swarm-prod",
            f"/subscriptions/{SUB_ID}/resourceGroups/rg-avd-runstore",
            f"{AVD_RG}/",
            f"{AVD_RG}/../other",
            f"{AVD_RG}?api-version=1",
            "@file.json",
            "--apply",
        ):
            with self.subTest(scope=bad_rg), self.assertRaises(ValueError):
                bootstrap_access.validate_rg_scope(bad_rg)

    def test_blocks_preexisting_foundry_user_and_conditional_conflicts(self):
        forbidden = [
            {
                "id": f"{AVD_RG}/providers/Microsoft.Authorization/roleAssignments/bad-1",
                "roleDefinitionId": f"/subscriptions/{SUB_ID}/providers/Microsoft.Authorization/roleDefinitions/{FOUNDRY_USER_GUID}",
                "scope": AVD_RG,
            },
            {
                "id": f"{AVD_RG}/providers/Microsoft.Authorization/roleAssignments/cond-1",
                "roleDefinitionId": f"/subscriptions/{SUB_ID}/providers/Microsoft.Authorization/roleDefinitions/{roles.ROLE_GUIDS['Reader']}",
                "scope": AVD_RG,
                "condition": "((!(ActionMatches{'x'})))",
            },
        ]
        az = _FakeAz(existing_rbac=forbidden)
        plan = bootstrap_access.build_plan(
            specialist="hosts",
            agent_principal_id=AGENT_OID,
            avd_resource_group_ids=[AVD_RG],
            az_runner=az,
        )
        self.assertTrue(plan["blocked"])
        self.assertEqual(plan["preExistingForbidden"][0]["reason"], "Foundry User")
        self.assertEqual(len(plan["conditionalConflicts"]), 1)
        code, receipt = bootstrap_access.apply_plan(plan, az_runner=az)
        self.assertEqual(code, 2)
        self.assertEqual(receipt["created"], [])

    def test_partial_failure_redacts_secrets_and_stops(self):
        az = _FakeAz(fail_create_index=2)
        plan = bootstrap_access.build_plan(
            specialist="hosts",
            agent_principal_id=AGENT_OID,
            avd_resource_group_ids=[AVD_RG],
            az_runner=az,
        )
        code, receipt = bootstrap_access.apply_plan(plan, az_runner=az)
        self.assertEqual(code, 1)
        self.assertEqual(receipt["status"], "partial_failure")
        self.assertEqual(len(receipt["created"]), 1)
        err = receipt["failed"][0]["error"]
        self.assertNotIn("secret-tok-value", err)
        self.assertNotIn("signature123456", err)
        self.assertIn("Bearer ***", err)

    def test_powershell_wrapper_has_comment_help_for_every_parameter(self):
        ps1 = (ROOT / "adapters/foundry/Bootstrap-HostedAccess.ps1").read_text(encoding="utf-8")
        for section in (".SYNOPSIS", ".DESCRIPTION", ".EXAMPLE"):
            self.assertIn(section, ps1)
        declared = re.findall(r"\[(?:switch|string|string\[\])\]\s*\$([A-Za-z0-9_]+)", ps1)
        self.assertTrue(declared)
        for param in declared:
            self.assertRegex(ps1, rf"\.PARAMETER\s+{re.escape(param)}\b", f"Missing .PARAMETER {param}")


if __name__ == "__main__":
    unittest.main()
