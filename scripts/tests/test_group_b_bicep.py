# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for ADR 0073 Group B Bicep hardening, RBAC scoping, and budget alert invariants."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
S1A_BICEP = ROOT / "spikes/s1a/infra/main.bicep"
BUDDY_BICEP = ROOT / "templates/buddy/main.bicep"
MCP_BICEP = ROOT / "templates/mcp-server/main.bicep"
PUBLIC_IDS_PATH = ROOT / "scripts/public-ids.txt"

GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LOCAL_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[A-Za-z0-9._-]+|/(?:Users|home)/[A-Za-z0-9._-]+/)")


def _extract_block(text: str, marker: str) -> str:
    idx = text.index(marker)
    brace_start = text.index("{", idx)
    depth = 0
    for pos in range(brace_start, len(text)):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_start : pos + 1]
    raise AssertionError(f"Unclosed block starting at {marker!r}")


class GroupBBicepHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.s1a = S1A_BICEP.read_text(encoding="utf-8")
        self.buddy = BUDDY_BICEP.read_text(encoding="utf-8")
        self.mcp = MCP_BICEP.read_text(encoding="utf-8")

    def _assert_budget_hardening(self, text: str, resource_name: str, expected_default_usd: int) -> None:
        self.assertIn(f"param monthlyBudgetUsd int = {expected_default_usd}", text)
        self.assertIn("param budgetActionGroupIds array = []", text)
        self.assertIn("param budgetStartDate string = utcNow('yyyy-MM-01')", text)
        self.assertNotIn("'2026-11-01'", text)
        self.assertIn("var hasBudgetNotification = !empty(budgetAlertEmail) || !empty(budgetActionGroupIds)", text)
        self.assertIn(f"resource {resource_name} 'Microsoft.Consumption/budgets@2023-11-01' = if (hasBudgetNotification)", text)

        budget_block = _extract_block(text, f"resource {resource_name} 'Microsoft.Consumption/budgets@2023-11-01'")
        notif_block = _extract_block(budget_block, "notifications:")

        forecasted80 = _extract_block(notif_block, "forecasted80:")
        self.assertIn("enabled: true", forecasted80)
        self.assertIn("threshold: 80", forecasted80)
        self.assertIn("thresholdType: 'Forecasted'", forecasted80)
        self.assertIn("contactGroups: budgetActionGroupIds", forecasted80)

        actual80 = _extract_block(notif_block, "actual80:")
        self.assertIn("enabled: true", actual80)
        self.assertIn("threshold: 80", actual80)
        self.assertIn("thresholdType: 'Actual'", actual80)
        self.assertIn("contactGroups: budgetActionGroupIds", actual80)

        actual100 = _extract_block(notif_block, "actual100:")
        self.assertIn("threshold: 100", actual100)
        self.assertIn("thresholdType: 'Actual'", actual100)
        self.assertIn("contactGroups: budgetActionGroupIds", actual100)

    def test_s1a_defaults_ingress_and_kql_gating(self) -> None:
        for expected in (
            "param provider string = 'azure-openai'",
            "param agentModel string = 'gpt-4.1-nano'",
            "param promptShields bool = true",
            "param promptShieldsMode string = 'enforce'",
            "param storageNetworkMode string = 'service-endpoint'",
            "param mcpExternalIngress bool = false",
            "param tokenSpendCapUsd string = '5.00'",
            "param enableKqlLogs bool = false",
            "resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (enableKqlLogs)",
            "resource hostPoolLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (enableKqlLogs)",
            "appLogsConfiguration: enableKqlLogs ? {",
            "destination: 'log-analytics'",
            "logAnalyticsConfiguration: {",
            "external: mcpExternalIngress",
            "external: false",
            "allowInsecure: false",
        ):
            self.assertIn(expected, self.s1a)

        mcp_env_block = _extract_block(
            self.s1a,
            "resource mcpEnvironment 'Microsoft.App/managedEnvironments@2024-03-01'",
        )
        mcp_env_code = "\n".join(
            line for line in mcp_env_block.splitlines() if not line.lstrip().startswith("//")
        )
        self.assertNotIn("'none'", mcp_env_code)
        self.assertIn("} : null", mcp_env_code)

    def test_s1a_digest_pinned_image_and_signing_key(self) -> None:
        self.assertRegex(
            self.s1a,
            r"param agentsImage string = 'ghcr\.io/avd-ops/avd-swarm-agents@sha256:[0-9a-f]{64}'",
        )
        self.assertIn("image: agentsImage", self.s1a)
        self.assertNotIn("docker.io/library/python:3.13-slim", self.s1a)
        self.assertNotIn("codeload.github.com", self.s1a)

        self.assertRegex(self.s1a, r"@secure\(\)\s+param internalSigningKey string = ''")
        self.assertIn("{ name: 'AVD_INTERNAL_SIGNING_KEY', secretRef: 'internal-signing-key' }", self.s1a)
        self.assertIn("{ name: 'AVD_HOSTED', value: '1' }", self.s1a)
        self.assertIn("name: 'LEDGER_TABLE_ENDPOINT'", self.s1a)
        self.assertNotIn("Microsoft.KeyVault", self.s1a)

    def test_s1a_storage_hardening_tables_and_scoped_rbac(self) -> None:
        storage_block = _extract_block(self.s1a, "resource stateStorage 'Microsoft.Storage/storageAccounts@2023-05-01'")
        for expected in (
            "kind: 'StorageV2'",
            "sku: { name: 'Standard_LRS' }",
            "minimumTlsVersion: 'TLS1_2'",
            "allowBlobPublicAccess: false",
            "allowSharedKeyAccess: false",
            "supportsHttpsTrafficOnly: true",
            "publicNetworkAccess: storageNetworkMode == 'private-endpoint' ? 'Disabled' : 'Enabled'",
            "defaultAction: 'Deny'",
            "bypass: 'None'",
            "virtualNetworkRules: storageNetworkMode == 'service-endpoint' ?",
        ):
            self.assertIn(expected, storage_block)

        blob_block = _extract_block(self.s1a, "resource stateBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01'")
        self.assertIn("isVersioningEnabled: false", blob_block)
        self.assertIn("enabled: false", blob_block)

        self.assertIn("resource stateTableService 'Microsoft.Storage/storageAccounts/tableServices@2023-05-01'", self.s1a)
        for table_name in ("ledger", "reservations", "f0budget", "nonces", "jobs", "state"):
            self.assertIn(f"'{table_name}'", self.s1a)

        table_rbac = _extract_block(self.s1a, "resource agentsTableContributor 'Microsoft.Authorization/roleAssignments@2022-04-01'")
        self.assertIn("scope: stateTables[i]", table_rbac)
        self.assertIn("storageTableDataContributorRoleId", table_rbac)
        self.assertNotIn("scope: stateStorage", self.s1a)
        self.assertIn("var storageTableDataContributorRoleId = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'", self.s1a)

        rg_reader = _extract_block(self.s1a, "resource agentsRgReader 'Microsoft.Authorization/roleAssignments@2022-04-01'")
        self.assertIn("readerRoleId", rg_reader)
        self.assertIn("agentsIdentity!.properties.principalId", rg_reader)
        self.assertIn("var readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'", self.s1a)

    def test_s1a_buddy_and_mcp_budget_alerts(self) -> None:
        self._assert_budget_hardening(self.s1a, "s1aBudget", 50)
        self._assert_budget_hardening(self.buddy, "assistantBudget", 1)
        self._assert_budget_hardening(self.mcp, "mcpBudget", 1)

    def test_buddy_zero_rbac_zero_kv_and_signing_key(self) -> None:
        self.assertIn("param tokenSpendCapUsd string = '5.00'", self.buddy)
        self.assertIn("param enableLearnSearch string = '0'", self.buddy)
        self.assertIn("maxReplicas: 1", self.buddy)
        self.assertIn("activeRevisionsMode: 'Single'", self.buddy)
        self.assertNotIn("Microsoft.Authorization/roleAssignments", self.buddy)
        self.assertNotIn("Microsoft.KeyVault", self.buddy)

        self.assertRegex(self.buddy, r"@secure\(\)\s+param internalSigningKey string = ''")
        self.assertIn("var wireSigningKey = !empty(agentApiInternalUrl) && !empty(internalSigningKey)", self.buddy)
        self.assertIn("{ name: 'AVD_INTERNAL_SIGNING_KEY', secretRef: 'internal-signing-key' }", self.buddy)

    def test_encoding_and_public_safety_isolation(self) -> None:
        allowed_ids = {
            line.split()[0].lower()
            for line in PUBLIC_IDS_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for path in (S1A_BICEP, BUDDY_BICEP, MCP_BICEP, Path(__file__)):
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM forbidden in {path}")
            self.assertNotIn(b"\r\n", raw, f"CRLF forbidden in {path}")
            text = raw.decode("utf-8")
            self.assertEqual(LOCAL_USER_PATH_RE.findall(text), [], f"Local user path forbidden in {path}")
            for guid in GUID_RE.findall(text):
                self.assertIn(guid.lower(), allowed_ids, f"Unallowlisted GUID {guid} in {path}")
            self.assertEqual(EMAIL_RE.findall(text), [], f"Email address forbidden in {path}")


if __name__ == "__main__":
    unittest.main()
