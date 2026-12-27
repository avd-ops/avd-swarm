# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for scripts/check_adapters.py (core-and-adapters.md section 3.6; decision 0009; red team P-5)."""

import copy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gateway"))
import check_adapters  # noqa: E402
from avd_gateway import providers  # noqa: E402
from avd_gateway.prices import PriceBook  # noqa: E402

GOOD = yaml.safe_load((ROOT / "adapters/apim/adapter.yml").read_text(encoding="utf-8"))
FOUNDRY_GOOD = yaml.safe_load((ROOT / "adapters/foundry/adapter.yml").read_text(encoding="utf-8"))
ROUTINES_GOOD = yaml.safe_load((ROOT / "adapters/foundry-routines/adapter.yml").read_text(encoding="utf-8"))


def errors_for(**changes):
    m = copy.deepcopy(GOOD)
    for key, value in changes.items():
        if value is None:
            m.pop(key)
        else:
            m[key] = value
    return check_adapters.manifest_errors("apim", m)


class Manifest(unittest.TestCase):
    def test_the_repo_passes(self):
        self.assertEqual(check_adapters.check(ROOT), [])

    def test_every_adapter_is_off(self):
        for name in ("sre-agent", "logic-apps", "apim", "foundry", "foundry-routines"):
            data = yaml.safe_load((ROOT / f"adapters/{name}/adapter.yml").read_text(encoding="utf-8"))
            self.assertIn(data["default"], (False, "off"), name)

    def assertFails(self, fragment, **changes):
        errors = errors_for(**changes)
        self.assertTrue(any(fragment in e for e in errors), errors)

    def test_on_by_default_fails(self):
        self.assertFails("default must be off", default="on")
        self.assertFails("default must be off", default=True)

    def test_replacing_a_core_capability_fails(self):
        self.assertFails("never replaces", replaces=["model-gateway"])

    def test_writing_fails(self):
        self.assertFails("writes must be none", writes="propose-and-apply")

    def test_an_exit_test_fails(self):
        self.assertFails("exitTests must be []", exitTests=["step-2-eval"])

    def test_identity_needs_the_policy_deny_and_watchdog(self):
        identity = dict(GOOD["identity"], policyDeny="")
        self.assertFails("identity.policyDeny", identity=identity)
        identity = dict(GOOD["identity"])
        identity.pop("watchdog")
        self.assertFails("identity.watchdog", identity=identity)
        self.assertFails("Owner and Contributor", identity=dict(GOOD["identity"], mustNotHold=["Reader"]))

    def test_every_switch_position_and_the_residual(self):
        switch = dict(GOOD["switch"])
        switch.pop("halt-agents")
        self.assertFails("switch.halt-agents", switch=switch)
        switch = dict(GOOD["switch"], residual=" ")
        self.assertFails("can't reach", switch=switch)

    def test_meters_need_a_source_and_say_if_standing(self):
        self.assertFails("meters must list", meters=[])
        meter = dict(GOOD["meters"][0], source="see the portal")
        self.assertFails("source must be an https link", meters=[meter])
        meter = dict(GOOD["meters"][0])
        meter.pop("standing")
        self.assertFails("standing", meters=[meter])

    def test_unknown_and_missing_keys(self):
        self.assertFails("unknown key 'apply'", apply="yes")
        self.assertFails("missing 'switch'", switch=None)

    def test_core_capability_and_kind_are_from_the_lists(self):
        self.assertFails("addsTo", addsTo="everything")
        self.assertFails("kind", kind="writer")


class Repo(unittest.TestCase):
    def copy_repo(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ("adapters", "gateway", "evals", ".github"):
            shutil.copytree(ROOT / name, tmp / name)
        return tmp

    def test_a_workflow_that_needs_an_adapter_fails(self):
        tmp = self.copy_repo()
        (tmp / ".github/workflows/x.yml").write_text("jobs: {a: {steps: [{run: cat adapters/sre-agent/adapter.yml}]}}\n")
        errors = check_adapters.check(tmp)
        self.assertTrue(any("depends on adapters/sre-agent" in e for e in errors), errors)

    def test_a_gateway_provider_without_its_adapter_fails(self):
        tmp = self.copy_repo()
        shutil.rmtree(tmp / "adapters/foundry")
        errors = check_adapters.check(tmp)
        self.assertTrue(any("needs adapter foundry" in e for e in errors), errors)

    def test_reads_the_providers_of_the_root_it_checks(self):
        tmp = self.copy_repo()
        path = tmp / "gateway/avd_gateway/providers.py"
        path.write_text(path.read_text().replace('"azure-openai", "entra-managed-identity", AZURE_OPENAI, "foundry"',
                                                 '"azure-openai", "entra-managed-identity", AZURE_OPENAI, "openai-host"'))
        errors = check_adapters.check(tmp)
        self.assertTrue(any("needs adapter openai-host" in e for e in errors), errors)
        self.assertEqual(check_adapters.check(ROOT), [])  # and the repo's own copy is still the one under ROOT

    def test_an_adapter_needs_its_page(self):
        tmp = self.copy_repo()
        (tmp / "adapters/apim/README.md").unlink()
        errors = check_adapters.check(tmp)
        self.assertTrue(any("no README.md" in e for e in errors), errors)


class FoundryHardening(unittest.TestCase):
    def copy_repo(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ("adapters", "gateway", "evals", ".github"):
            shutil.copytree(ROOT / name, tmp / name)
        return tmp

    def _foundry(self, **hardening_updates):
        m = copy.deepcopy(FOUNDRY_GOOD)
        m["hardening"].update(hardening_updates)
        return m

    def _routines(self, **hardening_updates):
        m = copy.deepcopy(ROUTINES_GOOD)
        m["hardening"].update(hardening_updates)
        return m

    def test_valid_foundry_manifests_pass(self):
        self.assertEqual(check_adapters.manifest_errors("foundry", copy.deepcopy(FOUNDRY_GOOD)), [])
        self.assertEqual(check_adapters.manifest_errors("foundry-routines", copy.deepcopy(ROUTINES_GOOD)), [])

    def test_foundry_manifests_require_hardening_section(self):
        for name, base in (("foundry", FOUNDRY_GOOD), ("foundry-routines", ROUTINES_GOOD)):
            m = copy.deepcopy(base)
            m.pop("hardening")
            errors = check_adapters.manifest_errors(name, m)
            self.assertTrue(any("missing 'hardening'" in e for e in errors), (name, errors))

    def test_f4_refuses_creator_identity(self):
        for bad_dispatch in ("creator-identity", "creator", "user"):
            errors = check_adapters.foundry_hardening_errors("foundry-routines", self._routines(dispatchIdentity=bad_dispatch))
            self.assertTrue(any("F4" in e for e in errors), errors)

        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(useCreatorIdentity=True))
        self.assertTrue(any("F4" in e for e in errors), errors)

        m = copy.deepcopy(ROUTINES_GOOD)
        m["identity"]["runsAs"] = "creator identity"
        errors = check_adapters.foundry_hardening_errors("foundry-routines", m)
        self.assertTrue(any("F4" in e for e in errors), errors)

    def test_f5_refuses_event_triggers(self):
        for bad_triggers in (["github-issue"], ["recurring", "teams-message"], ["event"], []):
            errors = check_adapters.foundry_hardening_errors("foundry-routines", self._routines(triggerTypes=bad_triggers))
            self.assertTrue(any("F5" in e for e in errors), (bad_triggers, errors))

        for name, m in (
            ("foundry", self._foundry(eventTriggers=True)),
            ("foundry-routines", self._routines(eventTriggers=["github-issue"])),
            ("foundry", self._foundry(triggerTypes=["teams-message"])),
        ):
            errors = check_adapters.foundry_hardening_errors(name, m)
            self.assertTrue(any("F5" in e for e in errors), (name, errors))

    def test_f6_refuses_reminder_preview_self_scheduling_tool(self):
        for name, m in (
            ("foundry", self._foundry(selfSchedulingTools=["reminder_preview"])),
            ("foundry-routines", self._routines(selfSchedulingTools=["reminder_preview"])),
            ("foundry", self._foundry(tools=["virtualdesktop_hostpool_list", "reminder_preview"])),
            ("foundry", self._foundry(customTools=["reminder_preview"])),
            ("foundry-routines", self._routines(customTools={"nested": ("REMINDER_PREVIEW",)})),
            ("foundry", self._foundry(nested={"inner": {"reminder_preview"}})),
            ("foundry-routines", self._routines(allowReminderTool=True)),
        ):
            errors = check_adapters.foundry_hardening_errors(name, m)
            self.assertTrue(any("F6" in e for e in errors), (name, errors))

    def test_fr24_refuses_toolboxes_in_p1(self):
        for name, m in (
            ("foundry", self._foundry(toolboxEnabled=True)),
            ("foundry-routines", self._routines(toolboxEnabled=True)),
            ("foundry", self._foundry(toolboxes=["avd-toolbox"])),
            ("foundry-routines", self._routines(toolbox="default")),
        ):
            errors = check_adapters.foundry_hardening_errors(name, m)
            self.assertTrue(any("FR24" in e for e in errors), (name, errors))

    def test_fr14_refuses_egress_not_enforced_or_not_deny(self):
        for bad_egress in (
            {"mode": "Audit", "defaultAction": "Deny"},
            {"mode": "Enforced", "defaultAction": "Allow"},
            None,
        ):
            errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(egress=bad_egress))
            self.assertTrue(any("FR14" in e for e in errors), (bad_egress, errors))

    def test_fr9_refuses_conversation_or_session_reuse_and_wrong_protocol(self):
        for m in (
            self._foundry(reuseConversationOrSession=True),
            self._routines(reuseConversationOrSession=True),
            self._foundry(reuseConversation=True),
            self._foundry(reuseSession=True),
            self._foundry(protocol="responses"),
        ):
            errors = check_adapters.foundry_hardening_errors("foundry", m)
            self.assertTrue(any("FR9" in e for e in errors), errors)

    def test_fr9_refuses_trace_content_capture(self):
        for name, m in (
            ("foundry", self._foundry(tracing={"contentRecording": True, "traceFunctionWithEstateText": False})),
            ("foundry", self._foundry(tracing={"contentRecording": False, "traceFunctionWithEstateText": True})),
            ("foundry-routines", self._routines(tracing={"contentRecording": True, "traceFunctionWithEstateText": False})),
            ("foundry-routines", self._routines(tracing={"contentRecording": False, "traceFunctionWithEstateText": True})),
        ):
            errors = check_adapters.foundry_hardening_errors(name, m)
            self.assertTrue(any("FR9" in e for e in errors), (name, errors))

    def test_f14_fr8_refuses_anthropic_hosted_claude(self):
        for bad_hosting in (
            {"allowedVersions": ["hosted-on-azure"], "forbidAnthropicHosted": False},
            {"allowedVersions": ["anthropic-hosted"], "forbidAnthropicHosted": True},
            {"allowedVersions": ["hosted-on-azure", "hosted-on-anthropic"], "forbidAnthropicHosted": True},
            {"allowedVersions": [], "forbidAnthropicHosted": True},
        ):
            errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(claudeHosting=bad_hosting))
            self.assertTrue(any("F14/FR8" in e for e in errors), (bad_hosting, errors))

    def test_fr5_refuses_extra_roles_beyond_per_identity_allowlist(self):
        roles_agent = copy.deepcopy(FOUNDRY_GOOD["hardening"]["allowedRolesByIdentity"])
        roles_agent["agent"].append("Cost Management Reader")
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(allowedRolesByIdentity=roles_agent))
        self.assertTrue(any("FR5" in e and "agent" in e for e in errors), errors)

        roles_cost = copy.deepcopy(FOUNDRY_GOOD["hardening"]["allowedRolesByIdentity"])
        roles_cost["costAgent"].append("Contributor")
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(allowedRolesByIdentity=roles_cost))
        self.assertTrue(any("FR5" in e and "costAgent" in e for e in errors), errors)

        roles_proj = copy.deepcopy(FOUNDRY_GOOD["hardening"]["allowedRolesByIdentity"])
        roles_proj["projectManagedIdentity"].append("Reader")
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(allowedRolesByIdentity=roles_proj))
        self.assertTrue(any("FR5" in e and "projectManagedIdentity" in e for e in errors), errors)

    def test_fr5_policy_deny_bicep_enforces_scope_and_role_allowlist(self):
        self.assertEqual(check_adapters.foundry_policy_bicep_errors(ROOT), [])

        # 1. Metadata-only allowedAvdScopeIds (removed from policyRule / placed in metadata)
        tmp = self.copy_repo()
        bicep = tmp / "adapters/foundry/policy-deny.bicep"
        text_orig = bicep.read_text(encoding="utf-8")
        bicep.write_text(
            text_orig.replace(
                "    notScopes: []",
                "    notScopes: []\n    metadata: {\n      allowedAvdScopeIds: allowedAvdScopeIds\n    }",
            ),
            encoding="utf-8",
        )
        errors = check_adapters.foundry_policy_bicep_errors(tmp)
        self.assertTrue(any("metadata-only allowedAvdScopeIds" in e for e in errors), errors)

        # 2. Missing field('id') scope extraction in policyRule
        tmp2 = self.copy_repo()
        bicep2 = tmp2 / "adapters/foundry/policy-deny.bicep"
        bicep2.write_text(text_orig.replace("field(\\'id\\')", "field(\\'name\\')"), encoding="utf-8")
        errors2 = check_adapters.foundry_policy_bicep_errors(tmp2)
        self.assertTrue(any("field('id')" in e for e in errors2), errors2)

        # 3. Forbidden Microsoft.Authorization/roleAssignments/scope
        tmp3 = self.copy_repo()
        bicep3 = tmp3 / "adapters/foundry/policy-deny.bicep"
        bicep3.write_text(
            text_orig.replace(
                "field: 'type'",
                "field: 'Microsoft.Authorization/roleAssignments/scope'\n          }\n          {\n            field: 'type'",
            ),
            encoding="utf-8",
        )
        errors3 = check_adapters.foundry_policy_bicep_errors(tmp3)
        self.assertTrue(any("Microsoft.Authorization/roleAssignments/scope" in e for e in errors3), errors3)

        # 4. Forbidden role GUID outside the 8 allowed section 3.4 built-in role GUIDs (e.g. Storage Blob Data Owner)
        tmp4 = self.copy_repo()
        bicep4 = tmp4 / "adapters/foundry/policy-deny.bicep"
        bicep4.write_text(
            text_orig.replace(
                "acdd72a7-3385-48ef-bd42-f606fba81ae7",
                "b7e6dc6d-f1e8-4753-8033-0f276bb0955b",
            ),
            encoding="utf-8",
        )
        errors4 = check_adapters.check(tmp4)
        self.assertTrue(any("b7e6dc6d-f1e8-4753-8033-0f276bb0955b" in e for e in errors4), errors4)

        # 5. Missing costAgentPrincipalIds / projectPrincipalIds / allowedModelScopeIds restriction in policyRule
        tmp5 = self.copy_repo()
        bicep5 = tmp5 / "adapters/foundry/policy-deny.bicep"
        bicep5.write_text(
            text_orig.replace("costAgentPrincipalIds", "otherIds")
            .replace("projectPrincipalIds", "otherProjIds")
            .replace("allowedModelScopeIds", "otherModelScopes"),
            encoding="utf-8",
        )
        errors5 = check_adapters.foundry_policy_bicep_errors(tmp5)
        self.assertTrue(any("costAgentPrincipalIds" in e for e in errors5), errors5)
        self.assertTrue(any("projectPrincipalIds" in e for e in errors5), errors5)
        self.assertTrue(any("allowedModelScopeIds" in e for e in errors5), errors5)

    def test_runtime_env_resources_pinning_and_egress_guards(self):
        # Numeric cpu/memory rejected
        bad_res = dict(FOUNDRY_GOOD["hardening"]["containerResources"], cpu=0.5)
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(containerResources=bad_res))
        self.assertTrue(any("containerResources.cpu" in e for e in errors), errors)

        bad_mem = dict(FOUNDRY_GOOD["hardening"]["containerResources"], memory=1)
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(containerResources=bad_mem))
        self.assertTrue(any("containerResources.memory" in e for e in errors), errors)

        # Unquoted YAML boolean false parsed as bool rejected
        bad_env = copy.deepcopy(FOUNDRY_GOOD["hardening"]["runtimeEnv"])
        bad_env["required"]["OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"] = False
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(runtimeEnv=bad_env))
        self.assertTrue(any("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT" in e for e in errors), errors)

        # Missing IMDS / statsbeat vars rejected
        bad_env2 = copy.deepcopy(FOUNDRY_GOOD["hardening"]["runtimeEnv"])
        bad_env2["required"].pop("APPLICATIONINSIGHTS_STATSBEAT_DISABLED_ALL")
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(runtimeEnv=bad_env2))
        self.assertTrue(any("APPLICATIONINSIGHTS_STATSBEAT_DISABLED_ALL" in e for e in errors), errors)

        # Missing forbiddenExact conflict var rejected
        bad_env3 = copy.deepcopy(FOUNDRY_GOOD["hardening"]["runtimeEnv"])
        bad_env3["forbiddenExact"].remove("OTEL_INSTRUMENTATION_GENAI_CONTENT_RECORDING_ENABLED")
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(runtimeEnv=bad_env3))
        self.assertTrue(any("forbiddenExact" in e for e in errors), errors)

        # Reserved FOUNDRY_ prefix in projectEndpointEnvVar rejected
        bad_env4 = copy.deepcopy(FOUNDRY_GOOD["hardening"]["runtimeEnv"])
        bad_env4["projectEndpointEnvVar"] = "FOUNDRY_PROJECT_ENDPOINT"
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(runtimeEnv=bad_env4))
        self.assertTrue(any("projectEndpointEnvVar" in e for e in errors), errors)

        # Remote build allowed rejected
        bad_pin = dict(FOUNDRY_GOOD["hardening"]["imagePinning"], forbidRemoteBuild=False)
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(imagePinning=bad_pin))
        self.assertTrue(any("forbidRemoteBuild" in e for e in errors), errors)

        # Missing denied GitHub suffix or boolean port rejected
        bad_egress = dict(FOUNDRY_GOOD["hardening"]["egress"], deniedDestinations=["github.com"])
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(egress=bad_egress))
        self.assertTrue(any("deniedDestinations" in e for e in errors), errors)

        bad_port = dict(FOUNDRY_GOOD["hardening"]["egress"], port=True)
        errors = check_adapters.foundry_hardening_errors("foundry", self._foundry(egress=bad_port))
        self.assertTrue(any("egress.port" in e for e in errors), errors)

    def test_gateway_foundry_claude_is_fail_closed_and_azure_openai_is_priced(self):
        book = PriceBook.load(ROOT / "governance/model-prices.yml")
        foundry_provider = providers.PROVIDERS["foundry"]
        self.assertEqual(foundry_provider.adapter, "foundry")
        self.assertEqual(providers.missing_prices(foundry_provider, book), list(providers.CLAUDE))

        azure_openai = providers.PROVIDERS["azure-openai"]
        self.assertEqual(azure_openai.adapter, "foundry")
        self.assertIn("gpt-4.1-mini", azure_openai.models)
        self.assertEqual(providers.missing_prices(azure_openai, book), [])


if __name__ == "__main__":
    unittest.main()
