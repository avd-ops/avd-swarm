# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit tests for adapters/foundry/deploy.py (P1 hardened hosted-agent deployer)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "adapters/foundry"))
import deploy  # noqa: E402

VALID_IMAGE = f"contosoreg.azurecr.io/avdswarm/agent@sha256:{'b' * 64}"
SUB_ID = "11111111-1111-1111-1111-111111111111"
PROJECT_URL = "https://foundry.contoso.example/api/projects/p1"
CS_URL = "https://cs.contoso.example"
MCP_URL = "https://mcp.contoso.example/mcp"
EGRESS = [
    {"fqdn": "foundry.contoso.example", "protocol": "https", "port": 443, "purpose": "Model endpoint."},
    {"fqdn": "mcp.contoso.example", "protocol": "https", "port": 443, "purpose": "Tool layer MCP."},
]


class _FakeClient:
    def __init__(self):
        self.calls = []

    def create_hosted_agent(self, name, definition):
        self.calls.append((name, definition))
        return {"id": "agent-ver-1", "name": name}


class DeployTests(unittest.TestCase):
    def _build(self, **overrides):
        kwargs = {
            "specialist": "hosts",
            "image": VALID_IMAGE,
            "project_endpoint": PROJECT_URL,
            "content_safety_endpoint": CS_URL,
            "mcp_url": MCP_URL,
            "egress_rules": EGRESS,
            "dry_run": True,
        }
        kwargs.update(overrides)
        return deploy.build_hosted_agent_definition(**kwargs)

    def test_valid_dry_run_hosts_and_cost(self):
        hosts = self._build(specialist="hosts", cpu="0.25", memory="0.5Gi")
        defn = hosts["definition"]
        self.assertEqual(hosts["agentName"], "avdswarm-hosts")
        self.assertEqual(defn["cpu"], "0.25")
        self.assertEqual(defn["memory"], "0.5Gi")
        self.assertEqual(defn["idle_timeout_seconds"], 120)
        self.assertEqual(defn["protocol_versions"], [{"protocol": "invocations", "version": "1.0.0"}])
        env = defn["environment_variables"]
        self.assertEqual(env["OTEL_EXPERIMENTAL_RESOURCE_DETECTORS"], "")
        self.assertEqual(env["APPLICATIONINSIGHTS_STATSBEAT_DISABLED_ALL"], "true")
        self.assertEqual(env["OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"], "false")
        self.assertEqual(env["AVDSWARM_PROJECT_ENDPOINT"], PROJECT_URL)
        self.assertNotIn("FOUNDRY_PROJECT_ENDPOINT", env)
        self.assertIn("ACR Basic", hosts["standingMeterWarning"])

        out = deploy.deploy_hosted_agent(hosts, dry_run=True)
        self.assertEqual(out["mode"], "dry-run")
        self.assertTrue(out["validated"])

        cost = self._build(specialist="cost", cpu="0.5", memory="1Gi")
        self.assertEqual(cost["agentName"], "avdswarm-cost")

    def test_live_apply_with_fake_client(self):
        payload = self._build(
            dry_run=False,
            swarm_subscription=SUB_ID,
            swarm_resource_group="rg-avdswarm-lab",
            spend_run_id="run-20261227-01",
        )
        fake = _FakeClient()
        out = deploy.deploy_hosted_agent(payload, client=fake, dry_run=False)
        self.assertEqual(out["mode"], "applied")
        self.assertEqual(len(fake.calls), 1)

    def test_rejects_protocol_resources_idle_timeout_and_claude(self):
        for bad in (
            {"protocol": "responses", "protocol_version": "2.0.0"},
            {"cpu": 0.5},
            {"memory": 1},
            {"idle_timeout_seconds": 900},
            {"model_family": "anthropic"},
            {"prompt_shields_mode": "observe"},
            {"content_safety_endpoint": ""},
            {"token_spend_cap_usd": "nan"},
            {"token_spend_cap_usd": "0"},
            {"token_spend_cap_usd": "99.0"},
            {"dry_run": False, "swarm_subscription": SUB_ID, "swarm_resource_group": "rg-lab"},
            {"dry_run": False, "spend_run_id": "run-1", "extra_env": {"SKIP_KILL_SWITCH_CHECK": "true"}},
            {"image": "contosoreg.azurecr.io/avdswarm/agent:latest"},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self._build(**bad)

    def test_rejects_forbidden_env_keys_and_code_configuration(self):
        for bad_key in (
            "FOUNDRY_PROJECT_ENDPOINT",
            "AGENT_CUSTOM",
            "APPLICATIONINSIGHTS_CONNECTION_STRING",
            "AZURE_TRACING_GEN_AI_CONTENT_RECORDING_ENABLED",
            "OTEL_INSTRUMENTATION_GENAI_CONTENT_RECORDING_ENABLED",
        ):
            with self.subTest(key=bad_key), self.assertRaises(ValueError):
                self._build(extra_env={bad_key: "1"})

        payload = self._build()
        mutated = copy.deepcopy(payload)
        mutated["definition"]["code_configuration"] = {"dependency_resolution": "remote_build"}
        with self.assertRaises(ValueError):
            deploy.deploy_hosted_agent(mutated, dry_run=True)


if __name__ == "__main__":
    unittest.main()
