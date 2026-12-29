# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for ADR 0075 Phase B PR 2 (deploy, packaging, networking, workflows, and spike scripts)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
S1A_BICEP = ROOT / "spikes/s1a/infra/main.bicep"
BUDDY_BICEP = ROOT / "templates/buddy/main.bicep"
MCP_BICEP = ROOT / "templates/mcp-server/main.bicep"
AGENT_DOCKERFILE = ROOT / "spikes/s1a/agent_api/Dockerfile"
AGENT_REQS = ROOT / "spikes/s1a/agent_api/requirements.txt"
AGENT_WORKFLOW = ROOT / ".github/workflows/agent-api-image.yml"
START_SPIKE = ROOT / "spikes/s1a/scripts/Start-Spike.ps1"
REMOVE_SPIKE = ROOT / "spikes/s1a/scripts/Remove-Spike.ps1"
ESTIMATE_SPIKE = ROOT / "spikes/s1a/scripts/Get-SpikeEstimate.ps1"
PUBLIC_IDS = ROOT / "scripts/public-ids.txt"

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


class PhaseBDeployNetworkingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.s1a = S1A_BICEP.read_text(encoding="utf-8")
        self.buddy = BUDDY_BICEP.read_text(encoding="utf-8")
        self.mcp = MCP_BICEP.read_text(encoding="utf-8")
        self.dockerfile = AGENT_DOCKERFILE.read_text(encoding="utf-8")
        self.workflow = AGENT_WORKFLOW.read_text(encoding="utf-8")
        self.start_ps1 = START_SPIKE.read_text(encoding="utf-8")
        self.remove_ps1 = REMOVE_SPIKE.read_text(encoding="utf-8")
        self.estimate_ps1 = ESTIMATE_SPIKE.read_text(encoding="utf-8")

    def test_s1a_agents_ingress_internal_and_vnet_storage_modes(self) -> None:
        self.assertNotIn("param agentsExternalIngress", self.s1a)
        agents_block = _extract_block(self.s1a, "resource agentsApp 'Microsoft.App/containerApps@2024-03-01'")
        ingress_block = _extract_block(agents_block, "ingress:")
        self.assertIn("external: false", ingress_block)
        self.assertIn("allowInsecure: false", ingress_block)
        self.assertIn("workloadProfileName: 'Consumption'", agents_block)

        self.assertIn("@allowed(['service-endpoint', 'private-endpoint'])", self.s1a)
        self.assertIn("param storageNetworkMode string = 'service-endpoint'", self.s1a)
        self.assertIn("10.200.0.0/24", self.s1a)
        self.assertIn("10.200.0.0/27", self.s1a)
        self.assertIn("10.200.0.32/27", self.s1a)
        self.assertIn("serviceName: 'Microsoft.App/environments'", self.s1a)
        self.assertIn("service: 'Microsoft.Storage'", self.s1a)
        self.assertIn("workloadProfileType: 'Consumption'", self.s1a)
        self.assertIn("vnetConfiguration:", self.s1a)
        self.assertIn("immutable", self.s1a)

        self.assertIn("privatelink.blob.${environment().suffixes.storage}", self.s1a)
        self.assertIn("privatelink.table.${environment().suffixes.storage}", self.s1a)
        self.assertIn("resource blobPrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-01-01' = if (deployPrivateEndpoints)", self.s1a)
        self.assertIn("resource tablePrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-01-01' = if (deployPrivateEndpoints)", self.s1a)

    def test_s1a_missions_container_lifecycle_and_scoped_rbac(self) -> None:
        self.assertIn("resource missionsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = if (useContainerAppAgents)", self.s1a)
        container_block = _extract_block(self.s1a, "resource missionsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01'")
        self.assertIn("name: 'missions'", container_block)
        self.assertIn("publicAccess: 'None'", container_block)

        policy_block = _extract_block(self.s1a, "resource missionsLifecyclePolicy 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01'")
        self.assertIn("daysAfterCreationGreaterThan: 90", policy_block)
        self.assertIn("'missions/'", policy_block)

        blob_rbac = _extract_block(self.s1a, "resource agentsMissionsBlobContributor 'Microsoft.Authorization/roleAssignments@2022-04-01'")
        self.assertIn("scope: missionsContainer", blob_rbac)
        self.assertIn("storageBlobDataContributorRoleId", blob_rbac)
        self.assertIn("ba92f5b4-2d11-453d-a403-e96b0029c9fe", self.s1a)
        self.assertIn("ba92f5b4-2d11-453d-a403-e96b0029c9fe", PUBLIC_IDS.read_text(encoding="utf-8"))
        self.assertNotIn("scope: stateStorage", self.s1a)

        for env_name in (
            "JOBS_TABLE_NAME",
            "STATE_TABLE_NAME",
            "MISSIONS_BLOB_ENDPOINT",
            "MISSIONS_BLOB_CONTAINER",
            "AVD_WORKBENCH_FANOUT",
            "MCP_CALLER_OID",
            "AVD_MCP_INTERNAL_SIGNING_KEY",
            "AGENT_IDENTITY_APP_ID",
        ):
            self.assertIn(f"name: '{env_name}'", self.s1a)
        self.assertIn("param agentIdentityAppId string = ''", self.s1a)

    def test_mcp_and_buddy_bicep_internal_proxy_and_zero_rbac(self) -> None:
        self.assertIn("param agentApiInternalUrl string = ''", self.mcp)
        self.assertIn("param mcpAppId string = ''", self.mcp)
        self.assertRegex(self.mcp, r"@secure\(\)\s+param internalSigningKey string = ''")
        self.assertIn("startsWith(agentApiInternalUrl, 'https://')", self.mcp)
        self.assertIn("{ name: 'AVD_MCP_INTERNAL_SIGNING_KEY', secretRef: 'mcp-internal-signing-key' }", self.mcp)
        self.assertNotIn("Microsoft.Authorization/roleAssignments", self.mcp)
        self.assertNotIn("Microsoft.KeyVault", self.mcp)

        self.assertIn("param workbenchFanout string = '0'", self.buddy)
        self.assertIn("{ name: 'AVD_WORKBENCH_FANOUT', value: workbenchFanout }", self.buddy)
        self.assertNotIn("Microsoft.Authorization/roleAssignments", self.buddy)
        self.assertNotIn("Microsoft.KeyVault", self.buddy)

    def test_agent_api_dockerfile_and_workflow_hardening(self) -> None:
        reqs = AGENT_REQS.read_text(encoding="utf-8")
        self.assertRegex(reqs, r"(?m)^uvicorn==[0-9]+\.[0-9]+\.[0-9]+$")

        for expected in (
            "FROM python:3.13-slim-trixie AS builder",
            "FROM gcr.io/distroless/python3-debian13:nonroot",
            "chmod -R a-w /app /opt/pydeps",
            "USER nonroot",
            "MODEL_PRICES_FILE=/app/governance/model-prices.yml",
            "GATEWAY_CONFIG_FILE=/app/governance/gateway.yml",
            "mcp_server/avd_swarm_mcp/confinement.py",
            "mcp_server/avd_swarm_mcp/egress.py",
            "mcp_server/avd_swarm_mcp/mission_overview.py",
            "mcp_server/avd_swarm_mcp/contracts.py",
            "scripts/claim_check.py",
            "scripts/sot_tools/",
            "runner/avd_runner/",
            "runbooks/",
            'ENTRYPOINT ["/usr/bin/python3", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]',
        ):
            self.assertIn(expected, self.dockerfile)

        self.assertIn("persist-credentials: false", self.workflow)
        self.assertIn("aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25", self.workflow)
        self.assertIn("severity: 'HIGH,CRITICAL'", self.workflow)
        self.assertIn("packages: write", self.workflow)
        self.assertIn("--read-only", self.workflow)
        self.assertIn("os.urandom(32).hex()", self.workflow)
        self.assertIn("AVD_WORKBENCH_FANOUT=0", self.workflow)

    def test_spike_scripts_hardening(self) -> None:
        for expected in (
            "PromptShieldsMode = 'enforce'",
            "[switch] $EnableKqlLogs",
            "StorageNetworkMode = 'service-endpoint'",
            "function Assert-SpikeAgentsImageDigest",
            "function Assert-SpikeSigningKey",
            "function New-SpikeTempParameterFile",
            "function Assert-SpikeTpmQuota",
            "BudgetActionGroupIds is required for unattended hosted operation",
            "password manager",
        ):
            self.assertIn(expected, self.start_ps1)
        self.assertNotIn("Bitwarden", self.start_ps1)
        self.assertNotIn("internalSigningKey=", self.start_ps1)
        self.assertNotIn("mcpInternalSigningKey=", self.start_ps1)

        for expected in (
            "serviceAssociationLinks",
            "private-endpoint",
            "private-dns",
        ):
            self.assertIn(expected, self.remove_ps1)

        for expected in (
            "StorageNetworkMode = 'service-endpoint'",
            "[switch] $EnableKqlLogs",
            "Storage Blob Hot LRS (missions)",
            "Storage Tables Standard LRS",
            "Private Endpoints (blob + table)",
            "Azure DNS Private Zones (blob + table)",
        ):
            self.assertIn(expected, self.estimate_ps1)

    def test_encoding_and_public_safety_isolation(self) -> None:
        allowed_ids = {
            line.split()[0].lower()
            for line in PUBLIC_IDS.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for path in (
            S1A_BICEP,
            BUDDY_BICEP,
            MCP_BICEP,
            AGENT_DOCKERFILE,
            AGENT_WORKFLOW,
            START_SPIKE,
            REMOVE_SPIKE,
            ESTIMATE_SPIKE,
            Path(__file__),
        ):
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM forbidden in {path}")
            self.assertNotIn(b"\r\n", raw, f"CRLF forbidden in {path}")
            text = raw.decode("utf-8")
            self.assertEqual(LOCAL_USER_PATH_RE.findall(text), [], f"Local user path forbidden in {path}")
            for guid in GUID_RE.findall(text):
                self.assertIn(guid.lower(), allowed_ids, f"Unallowlisted GUID {guid} in {path}")
            emails = [e for e in EMAIL_RE.findall(text) if not e.endswith("@odata.bind")]
            self.assertEqual(emails, [], f"Email address forbidden in {path}")


if __name__ == "__main__":
    unittest.main()
