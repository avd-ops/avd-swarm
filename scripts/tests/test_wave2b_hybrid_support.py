# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Wave 2B tests: AVD on Azure Local & AVD Hybrid (ADR 0069 Option 1 BYO-Deployer Only)."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _rel in ("buddy", "scripts", "mcp_server", "gate"):
    _p = str(ROOT / _rel)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import claim_check
import server as buddy_server
import vendor_sync
from avd_gate import apply as gate_apply
from avd_swarm_mcp import contracts, tools

EXPECTED_PIN_COMMIT = "fd2a266df37dff13db95caac294884654d59ddee"
STATIC_LEARN_LINKS = [
    "https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview",
    "https://learn.microsoft.com/azure/virtual-desktop/hybrid-overview",
    "https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid",
    "https://learn.microsoft.com/azure/virtual-desktop/licensing",
    "https://learn.microsoft.com/azure/azure-local/concepts/billing",
    "https://learn.microsoft.com/azure/azure-local/manage/disconnected-operations-overview",
    "https://learn.microsoft.com/azure/azure-arc/servers/overview",
]
SYNTHETIC_GUID = "11111111-1111-1111-1111-111111111111"


def _valid_byo_payload(
    *,
    host_placement: str = "azure-local",
    cloud: str = "commercial",
    connectivity: str = "connected",
    profile_storage: str = "local-smb",
    pricing_status: str = "unknown",
    manual_ceiling: float | None = None,
) -> dict:
    contract_data = json.loads((ROOT / "buddy/app/deploy/deploy-contract.json").read_text(encoding="utf-8"))
    handoff = contract_data["byoDeployerHandoff"]
    billing = copy.deepcopy(handoff["billingDisclosures"])
    if pricing_status == "manual-ceiling":
        billing[0]["pricingStatus"] = "manual-ceiling"
        if manual_ceiling is not None:
            billing[0]["manualCeilingUsd"] = manual_ceiling
    return {
        "schema": "byo-deployer-handoff/v1",
        "deployerContract": "none",
        "estate": "est-local0001",
        "answeredOn": "2026-12-28",
        "hostPlacement": host_placement,
        "cloud": cloud,
        "connectivity": connectivity,
        "identityConstraints": "hybrid-ad",
        "profileStorageType": profile_storage,
        "reasonCode": "byo-deployer-required",
        "reason": "Azure Local and AVD Hybrid use Option 1 BYO deployer handoff without generated templates.",
        "interrogation": {
            "ruleSetSha256": "sha256:" + ("0" * 64),
            "designFingerprint": "sha256:" + ("1" * 64),
            "status": "aligned",
            "costGuardOutcome": "unknown",
        },
        "learnLinks": list(STATIC_LEARN_LINKS),
        "billingDisclosures": billing,
        "teardownDisclosures": copy.deepcopy(handoff["teardownDisclosures"]),
        "arcOnboardingChecklist": copy.deepcopy(handoff["arcOnboardingChecklist"]),
        "redactionStatus": "public-redacted",
    }


def _valid_azure_blueprint_payload(
    *,
    params: dict | None = None,
    params_path: str = "parameters/sub/a..b.parameters.json",
    target_path: str | None = None,
) -> dict:
    clean_params = params if params is not None else {"customToken1": {"value": "safe-marker"}}
    content_json = json.dumps({"parameters": clean_params}, sort_keys=True)
    import hashlib

    return {
        "deployerContract": "federalavd-handoff/v1",
        "targetRepo": "avd-ops/FederalAVD",
        "cloudEnvironment": "commercial",
        "parametersJson": clean_params,
        "parametersFilePath": params_path,
        "pricingBasis": "unknown",
        "pricedAtUtc": "2026-12-28T00:00:00Z",
        "priceTtlMinutes": 60,
        "writtenCostEstimateUsd": 0.0,
        "dailyBurnUsd": 0.0,
        "perRunCapUsd": 20.0,
        "monthlyCapUsd": 150.0,
        "unpricedLines": ["skuName-not-supplied"],
        "standingMetersWarning": ["Deallocated OS disks continue billing until deleted."],
        "cloudCapabilityStatus": "supported",
        "exportModes": ["parameters-json", "draft-pr-inline"],
        "prBundle": {
            "draftOnly": True,
            "targetPath": target_path if target_path is not None else params_path,
            "allowedPrefix": "parameters/**/*.parameters.json",
            "contentSha256": hashlib.sha256(content_json.encode("utf-8")).hexdigest(),
            "contentJson": content_json,
        },
    }


def _valid_posture_payload() -> dict:
    return {
        "planes": [{"id": "azure", "status": "ok", "gapCount": 0}],
        "wafPillars": [{"pillar": "reliability", "status": "ok", "openFindings": 0}],
        "poolSummaries": [
            {
                "poolRef": "hp-pooled-01",
                "hostCount": 4,
                "healthyCount": 4,
                "activeSessions": 12,
                "status": "healthy",
            }
        ],
        "poolCount": 1,
        "driftItems": [],
        "openGaps": [],
        "activeL1Quarantines": [],
        "quarantineCount": 0,
        "logAnalyticsMeters": {
            "dailyQuotaGb": 0.05,
            "billingAccountPaygGb": "unknown",
            "estimatedBillableIngestionGb": 0.0,
            "paidScanGb": 0.0,
            "retentionCostUsd": "unknown",
            "exportCostUsd": "unknown",
            "alertCostUsd": "unknown",
            "overQuotaDetected": False,
        },
        "truncated": False,
    }


def _wrap_envelope(schema_version: str, payload: dict) -> dict:
    return {
        "schemaVersion": schema_version,
        "artifactId": "art-test-wave2b",
        "layer": 0,
        "runtimeTier": "local",
        "tokenCost": 0,
        "generatedAtUtc": "2026-12-28T00:00:00Z",
        "provenance": [{"source": "wave2b-test", "ref": "unit", "sha256Prefix": "0123456789ab"}],
        "meta": {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True},
        "redacted": True,
        "_untrusted": True,
        "payload": payload,
    }


def _valid_live_state(host_placement: str | None = None) -> dict:
    state: dict = {
        "targetDigest": "host-digest-01",
        "allowNewSession": True,
        "heartbeatFresh": True,
        "activeSessions": 0,
        "recentConnectionsInWindow": False,
        "powerLocked": False,
        "scalingExcluded": False,
        "powerState": "running",
        "availableHostsAfterAction": 3,
        "requiredAvailableHostsFloor": 2,
        "inFlightPlanOnPool": None,
        "serviceHealthClear": True,
    }
    if host_placement is not None:
        state["hostPlacement"] = host_placement
    return state


def _valid_gate_plan(
    *,
    action: str = "host.drain",
    host_placement: str | None = None,
    plan_id: str = "plan-20261228-wb01",
) -> dict:
    plan: dict = {
        "planId": plan_id,
        "action": action,
        "cloud": "commercial",
        "targetSurface": "avd",
        "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0001"},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": _valid_live_state(host_placement),
    }
    if host_placement is not None:
        plan["hostPlacement"] = host_placement
    return plan


class R1PinAndVendorSyncTests(unittest.TestCase):
    def test_pins_match_v580_and_verify_pins_passes(self) -> None:
        pins = json.loads((ROOT / "contracts/PINS.json").read_text(encoding="utf-8"))
        self.assertEqual(pins["sources"]["avd-assess"]["commit"], EXPECTED_PIN_COMMIT)
        ok, errs = claim_check.verify_pins(ROOT)
        self.assertTrue(ok, errs)
        self.assertEqual(errs, [])

    def test_vendor_sync_verify_offline_cli_and_tamper_detection(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "buddy/vendor_sync.py"), "--verify"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["assess"]["fileCount"], 8)
        self.assertEqual(report["status"]["fileCount"], 5)
        self.assertEqual(report["deploy"]["fileCount"], 23)

        with tempfile.TemporaryDirectory() as tmp:
            app_copy = Path(tmp) / "app"
            shutil.copytree(ROOT / "buddy/app", app_copy)
            self.assertEqual(vendor_sync.verify_vendored_manifests(app_copy)["deploy"]["fileCount"], 23)

            # 1. Tampered SHA-256 detected
            status_js = app_copy / "status/status.js"
            status_js.write_text(status_js.read_text(encoding="utf-8") + "\n// tamper\n", encoding="utf-8", newline="\n")
            with self.assertRaises(ValueError) as ctx_sha:
                vendor_sync.verify_vendored_manifests(app_copy)
            self.assertIn("vendoredSha256 mismatch", str(ctx_sha.exception))

        with tempfile.TemporaryDirectory() as tmp:
            app_copy = Path(tmp) / "app"
            shutil.copytree(ROOT / "buddy/app", app_copy)
            # 2. CRLF line ending detected
            deploy_core = app_copy / "deploy/deploy-core.js"
            raw_crlf = deploy_core.read_bytes().replace(b"\n", b"\r\n")
            deploy_core.write_bytes(raw_crlf)
            with self.assertRaises(ValueError) as ctx_crlf:
                vendor_sync.verify_vendored_manifests(app_copy)
            self.assertIn("CRLF", str(ctx_crlf.exception))

        with tempfile.TemporaryDirectory() as tmp:
            app_copy = Path(tmp) / "app"
            shutil.copytree(ROOT / "buddy/app", app_copy)
            # 3. Missing SRI detected on deploy/index.html
            deploy_html_path = app_copy / "deploy/index.html"
            stripped_html = re.sub(r'\s+integrity="sha384-[^"]+"', "", deploy_html_path.read_text(encoding="utf-8"), count=1)
            deploy_html_path.write_text(stripped_html, encoding="utf-8", newline="\n")
            with self.assertRaises(ValueError) as ctx_sri:
                vendor_sync.verify_vendored_manifests(app_copy)
            self.assertIn("integrity mismatch", str(ctx_sri.exception))


class R2SchemaAndValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = contracts.ArtifactSchemaRegistry(ROOT)

    def test_byo_blueprint_v1_positive_and_negative_rules(self) -> None:
        for hp, pst in (("azure-local", "local-smb"), ("avd-hybrid", "azure-files"), ("mixed", "anf")):
            payload = _valid_byo_payload(host_placement=hp, profile_storage=pst)
            self.assertNotIn("parametersFilePath", payload)
            self.assertNotIn("prBundle", payload)
            self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", payload))

        # manual-ceiling > 0 passes
        self.registry.validate_envelope(
            _wrap_envelope("byo-blueprint/v1", _valid_byo_payload(pricing_status="manual-ceiling", manual_ceiling=250.0))
        )

        # $0 manualCeilingUsd fails exclusiveMinimum: 0
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(
                _wrap_envelope("byo-blueprint/v1", _valid_byo_payload(pricing_status="manual-ceiling", manual_ceiling=0))
            )

        # L3 disconnected fails
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(
                _wrap_envelope("byo-blueprint/v1", _valid_byo_payload(connectivity="disconnected"))
            )

        # Non-allowlisted and duplicate learnLinks fail
        bad_url = _valid_byo_payload()
        bad_url["learnLinks"] = ["https://evil.example/phish"]
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", bad_url))

        dup_url = _valid_byo_payload()
        dup_url["learnLinks"] = [STATIC_LEARN_LINKS[0], STATIC_LEARN_LINKS[0]]
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", dup_url))

        # Raw GUID in reason fails
        guid_reason = _valid_byo_payload()
        guid_reason["reason"] = f"Placement handoff for {SYNTHETIC_GUID} is not allowed."
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", guid_reason))

        # Top-level credential keys fail
        for cred_key in (
            "virtualMachineAdminUserName",
            "virtualMachineAdminPassword",
            "domainJoinUserPrincipalName",
            "domainJoinUserPassword",
        ):
            bad_cred = _valid_byo_payload()
            bad_cred[cred_key] = "redacted"
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", bad_cred))

    def test_deploy_blueprint_v1_hardening(self) -> None:
        # Valid 17-field Azure blueprint including customToken1 and parameters/sub/a..b.parameters.json
        valid_env = _wrap_envelope("deploy-blueprint/v1", _valid_azure_blueprint_payload())
        self.registry.validate_envelope(valid_env)

        # Traversal rejected in both parametersFilePath and prBundle.targetPath
        for bad_path in (
            "parameters/../escape.parameters.json",
            "parameters/./escape.parameters.json",
            "parameters//b.parameters.json",
        ):
            bad_fp = _valid_azure_blueprint_payload(params_path=bad_path, target_path="parameters/ok.parameters.json")
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(_wrap_envelope("deploy-blueprint/v1", bad_fp))

            bad_tp = _valid_azure_blueprint_payload(params_path="parameters/ok.parameters.json", target_path=bad_path)
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(_wrap_envelope("deploy-blueprint/v1", bad_tp))

        # > 128 properties rejected
        too_many = {f"k{i}": {"value": i} for i in range(129)}
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(
                _wrap_envelope("deploy-blueprint/v1", _valid_azure_blueprint_payload(params=too_many))
            )

        # Nesting depth > 8 fails (while depth 8 passes)
        depth_8: dict = {"leaf": "ok"}
        for _ in range(7):
            depth_8 = {"n": depth_8}
        self.registry.validate_envelope(
            _wrap_envelope("deploy-blueprint/v1", _valid_azure_blueprint_payload(params=depth_8))
        )

        depth_9: dict = {"n": depth_8}
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(
                _wrap_envelope("deploy-blueprint/v1", _valid_azure_blueprint_payload(params=depth_9))
            )

        # Secret keys rejected both top-level and nested
        for secret_key in (
            "runAsPassword",
            "sasToken",
            "sas_token",
            "my_API_KEY",
            "AccountKey",
            "clientSecret",
            "connection_string",
        ):
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(
                    _wrap_envelope("deploy-blueprint/v1", _valid_azure_blueprint_payload(params={secret_key: "x"}))
                )
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(
                    _wrap_envelope(
                        "deploy-blueprint/v1",
                        _valid_azure_blueprint_payload(params={"outer": {"inner": {secret_key: "x"}}}),
                    )
                )

    def test_deploy_blueprint_v1_rejects_secure_string_keys_and_trailing_newlines(self) -> None:
        # SECURE_STRING_KEYS (plus mixed/upper case) rejected at top-level, nested dicts, and lists of dicts
        for key in (
            "registrationToken",
            "RegistrationToken",
            "keyVaultSecretValue",
            "KEYVAULTSECRETVALUE",
            "secret",
            "Secret",
            "token",
            "Token",
        ):
            for params in (
                {key: "x"},
                {"outer": {"inner": {key: "x"}}},
                {"items": [{"safeKey": 1}, {key: "x"}]},
            ):
                with self.assertRaises(contracts.SchemaValidationError):
                    self.registry.validate_envelope(
                        _wrap_envelope("deploy-blueprint/v1", _valid_azure_blueprint_payload(params=params))
                    )

        # Uppercase prefix and trailing newline in path rejected by executable schema
        for bad_path in ("PARAMETERS/x.parameters.json", "parameters/x.parameters.json\n"):
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(
                    _wrap_envelope(
                        "deploy-blueprint/v1",
                        _valid_azure_blueprint_payload(params_path=bad_path, target_path="parameters/ok.parameters.json"),
                    )
                )
            with self.assertRaises(contracts.SchemaValidationError):
                self.registry.validate_envelope(
                    _wrap_envelope(
                        "deploy-blueprint/v1",
                        _valid_azure_blueprint_payload(params_path="parameters/ok.parameters.json", target_path=bad_path),
                    )
                )

        # Trailing newline in BYO estate / answeredOn rejected by executable schema
        bad_est = _valid_byo_payload()
        bad_est["estate"] = "est-abcd\n"
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", bad_est))

        bad_date = _valid_byo_payload()
        bad_date["answeredOn"] = "2026-12-28\n"
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("byo-blueprint/v1", bad_date))

    def test_estate_posture_v1_backward_compat_and_wave2b_fields(self) -> None:
        # Existing 10-field fixture passes
        base = _valid_posture_payload()
        self.registry.validate_envelope(_wrap_envelope("estate-posture/v1", base))

        # Extended fixture with hostPlacement, azureLocal 5-count object, and hybridIdleSpendWarning passes
        for hp in ("azure", "azure-local", "avd-hybrid", "mixed"):
            ext = copy.deepcopy(base)
            ext["poolSummaries"][0]["hostPlacement"] = hp
            ext["azureLocal"] = {
                "clusters": 2,
                "clustersRegistered23h2Plus": 2,
                "customLocations": 2,
                "vmInstances": 8,
                "connectedMachineAgentConnected": 8,
            }
            ext["hybridIdleSpendWarning"] = hp == "avd-hybrid"
            self.registry.validate_envelope(_wrap_envelope("estate-posture/v1", ext))

        # Invalid hostPlacement fails
        bad_hp = copy.deepcopy(base)
        bad_hp["poolSummaries"][0]["hostPlacement"] = "on-prem-unknown"
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("estate-posture/v1", bad_hp))

        # Extra property rejected (additionalProperties: false)
        extra_az = copy.deepcopy(base)
        extra_az["azureLocal"] = {
            "clusters": 1,
            "clustersRegistered23h2Plus": 1,
            "customLocations": 1,
            "vmInstances": 2,
            "connectedMachineAgentConnected": 2,
            "unexpected": 1,
        }
        with self.assertRaises(contracts.SchemaValidationError):
            self.registry.validate_envelope(_wrap_envelope("estate-posture/v1", extra_az))


class R3McpServerAndUiXssTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.bundles = self.tmp / "bundles"
        self.vault.mkdir()
        self.bundles.mkdir()
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            bundle_dir=self.bundles,
            switch_file=self.switch_file,
            egress_mode="redacted",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_tool_posture_get_and_server_preserve_wave2b_fields(self) -> None:
        (self.vault / "estate").mkdir()
        (self.vault / "estate/posture.json").write_text(
            json.dumps(
                {
                    "poolSummaries": [
                        {
                            "poolRef": "hp-hybrid-01",
                            "hostCount": 3,
                            "healthyCount": 3,
                            "activeSessions": 5,
                            "status": "healthy",
                            "hostPlacement": "avd-hybrid",
                        }
                    ],
                    "azureLocal": {
                        "clusters": -3,
                        "clustersRegistered23h2Plus": 1,
                        "customLocations": 1,
                        "vmInstances": 4,
                        "connectedMachineAgentConnected": True,
                    },
                }
            ),
            encoding="utf-8",
        )
        res = self.core.call_tool("avd_posture_get", {})
        env = res["structuredContent"]
        self.core.schemas.validate_envelope(env)
        p = env["payload"]
        self.assertEqual(p["poolSummaries"][0]["hostPlacement"], "avd-hybrid")
        self.assertEqual(p["azureLocal"]["clusters"], 0)
        self.assertEqual(p["azureLocal"]["connectedMachineAgentConnected"], 0)
        self.assertEqual(p["azureLocal"]["vmInstances"], 4)
        self.assertIs(p["hybridIdleSpendWarning"], True)

        state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True)
        state.estate_status["hostPools"] = [
            {
                "id": "hp-azl-01",
                "hostsTotal": 2,
                "hostsAvailable": 2,
                "activeSessions": 0,
                "hostPlacement": "azure-local",
            }
        ]
        state.estate_status["azureLocal"] = {
            "clusters": 1,
            "clustersRegistered23h2Plus": 1,
            "customLocations": 1,
            "vmInstances": 2,
            "connectedMachineAgentConnected": 2,
        }
        state.estate_status["hybridIdleSpendWarning"] = False
        srv_env = state.build_artifact("posture")
        self.core.schemas.validate_envelope(srv_env)
        self.assertEqual(srv_env["payload"]["poolSummaries"][0]["hostPlacement"], "azure-local")
        self.assertEqual(srv_env["payload"]["azureLocal"]["clusters"], 1)
        self.assertIs(srv_env["payload"]["hybridIdleSpendWarning"], False)

    def test_tool_blueprint_draft_byo_and_hardened_azure_branches(self) -> None:
        self.assertEqual(len(tools.FROZEN_TOOL_ALLOWLIST), 12)
        for commit_name in ("approve_plan", "apply_plan", "commit_pr", "deploy_apply"):
            self.assertNotIn(commit_name, tools.FROZEN_TOOL_ALLOWLIST)

        # BYO branch cases
        for args, exp_hp in (
            ({"hostPlacement": "azure-local"}, "azure-local"),
            ({"hostPlacement": "avd-hybrid"}, "avd-hybrid"),
            ({"hostPlacement": "mixed"}, "mixed"),
            ({"profileStorageType": "local-smb"}, "azure-local"),
        ):
            env = self.core.call_tool("avd_blueprint_draft", args)["structuredContent"]
            self.assertEqual(env["schemaVersion"], "byo-blueprint/v1")
            self.core.schemas.validate_envelope(env)
            payload = env["payload"]
            self.assertEqual(payload["deployerContract"], "none")
            self.assertEqual(payload["hostPlacement"], exp_hp)
            self.assertNotIn("prBundle", payload)
            self.assertNotIn("parametersFilePath", payload)
            for item in payload["billingDisclosures"]:
                self.assertEqual(item["pricingStatus"], "unknown")
                self.assertNotIn("manualCeilingUsd", item)

        # Incompatible / disconnected / invalid placement fail closed
        with self.assertRaises(contracts.InputValidationError):
            self.core.call_tool("avd_blueprint_draft", {"hostPlacement": "azure", "profileStorageType": "local-smb"})
        with self.assertRaises(contracts.InputValidationError):
            self.core.call_tool("avd_blueprint_draft", {"hostPlacement": "azure-local", "connectivity": "disconnected"})
        with self.assertRaises(contracts.InputValidationError):
            self.core.call_tool("avd_blueprint_draft", {"hostPlacement": "baremetal-unknown"})

        # Azure branch rejects uppercase prefix, trailing newline, traversal, bounds, and secret keys
        for bad_path in (
            "PARAMETERS/x.parameters.json",
            "parameters/x.parameters.json\n",
            "parameters//b.parameters.json",
        ):
            with self.assertRaises(contracts.InputValidationError):
                self.core.call_tool(
                    "avd_blueprint_draft",
                    {"parametersFilePath": bad_path, "parameters": {"customToken1": "ok"}},
                )

        # BYO branch rejects trailing newline in estate and answeredOn cleanly
        for bad_byo_args in (
            {"hostPlacement": "azure-local", "estate": "est-abcd\n"},
            {"hostPlacement": "azure-local", "answeredOn": "2026-12-28\n"},
        ):
            with self.assertRaises(contracts.InputValidationError):
                self.core.call_tool("avd_blueprint_draft", bad_byo_args)
        with self.assertRaises(contracts.InputValidationError):
            self.core.call_tool(
                "avd_blueprint_draft",
                {
                    "parametersFilePath": "parameters/prod.parameters.json",
                    "parameters": {f"k{i}": i for i in range(129)},
                },
            )
        with self.assertRaises(contracts.InputValidationError):
            self.core.call_tool(
                "avd_blueprint_draft",
                {
                    "parametersFilePath": "parameters/prod.parameters.json",
                    "parameters": {"nested": {"sasToken": "redacted"}},
                },
            )

    def test_workbench_js_node_dom_xss_and_url_allowlist(self) -> None:
        wb_js_path = ROOT / "buddy/app/workbench.js"
        wb_raw = wb_js_path.read_text(encoding="utf-8")
        wb_nc = re.sub(r"/\*.*?\*/", "", wb_raw, flags=re.DOTALL)
        wb_nc = re.sub(r"//.*", "", wb_nc)
        for sink in ("innerHTML", "outerHTML", "eval("):
            self.assertNotIn(sink, wb_nc)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        harness = r"""
const assert = require("assert");
const path = require("path");

function makeNode(tag, text) {
  const attrs = {};
  const children = [];
  const node = {
    tagName: tag.toUpperCase(),
    className: "",
    children,
    _text: text !== undefined ? String(text) : "",
    attributes: attrs,
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); },
    get innerHTML() { return ""; },
    set innerHTML(_v) { throw new Error("innerHTML assignment forbidden"); },
    get outerHTML() { return ""; },
    set outerHTML(_v) { throw new Error("outerHTML assignment forbidden"); },
    setAttribute(k, v) { attrs[k] = String(v); },
    removeAttribute(k) { delete attrs[k]; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    appendChild(child) { children.push(child); return child; },
    replaceChildren(...items) { children.length = 0; for (const it of items) children.push(it); },
  };
  Object.defineProperty(node, "href", {
    get() { return attrs.href || ""; },
    set(v) { attrs.href = String(v); },
  });
  Object.defineProperty(node, "target", {
    get() { return attrs.target || ""; },
    set(v) { attrs.target = String(v); },
  });
  Object.defineProperty(node, "rel", {
    get() { return attrs.rel || ""; },
    set(v) { attrs.rel = String(v); },
  });
  return node;
}

const postureRoot = makeNode("div");
const deployRoot = makeNode("div");
global.document = {
  documentElement: makeNode("html"),
  getElementById(id) {
    if (id === "wb-posture-body") return postureRoot;
    if (id === "wb-deploy-body") return deployRoot;
    return null;
  },
  createElement(tag) { return makeNode(tag); },
  createTextNode(text) { return makeNode("#text", text); },
};

const wb = require(process.argv[1]);
assert.strictEqual(wb.PLACEMENT_LABELS["azure"], "Azure");
assert.strictEqual(wb.PLACEMENT_LABELS["azure-local"], "Azure Local");
assert.strictEqual(wb.PLACEMENT_LABELS["avd-hybrid"], "AVD Hybrid");
assert.strictEqual(wb.PLACEMENT_LABELS["mixed"], "Mixed");
assert.strictEqual(wb.STATIC_LEARN_ALLOWLIST.size, 7);

assert.strictEqual(wb.safeLearnHref("javascript:alert(1)"), null);
assert.strictEqual(wb.safeLearnHref("https://evil.example/phish"), null);
assert.strictEqual(
  wb.safeLearnHref("https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview?foo=bar"),
  null
);
const allowedLearn = "https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview";
assert.strictEqual(wb.safeLearnHref(allowedLearn), allowedLearn);

function walkNodes(root, fn) {
  fn(root);
  for (const c of root.children || []) walkNodes(c, fn);
}
function collectText(root) {
  const out = [];
  walkNodes(root, (n) => { if (n._text) out.push(n._text); });
  return out.join("\n");
}

const xssImg = "<img src=x onerror=alert(1)>";
const xssScript = "<script>alert(1)</script>";
const protoStr = "__proto__";

wb.renderPosture({
  schemaVersion: "estate-posture/v1",
  redacted: true,
  payload: {
    poolCount: 4,
    quarantineCount: 0,
    poolSummaries: [
      { poolRef: "hp-1 " + xssImg, hostCount: 2, healthyCount: 2, activeSessions: 1, status: "healthy", hostPlacement: "azure" },
      { poolRef: "hp-2 " + xssScript, hostCount: 2, healthyCount: 2, activeSessions: 0, status: "healthy", hostPlacement: "azure-local" },
      { poolRef: "hp-3 " + protoStr, hostCount: 2, healthyCount: 2, activeSessions: 0, status: "healthy", hostPlacement: "avd-hybrid" },
      { poolRef: "hp-4", hostCount: 2, healthyCount: 2, activeSessions: 0, status: "healthy", hostPlacement: "mixed" }
    ],
    azureLocal: { clusters: 2, clustersRegistered23h2Plus: 2, customLocations: 2, vmInstances: 6, connectedMachineAgentConnected: 6 },
    hybridIdleSpendWarning: true,
    activeL1Quarantines: [],
    logAnalyticsMeters: { dailyQuotaGb: 0.05, billingAccountPaygGb: "unknown", paidScanGb: 0 }
  }
});

const postureNodes = [];
walkNodes(postureRoot, (n) => postureNodes.push(n));
assert(!postureNodes.some((n) => n.tagName === "IMG" || n.tagName === "SCRIPT" || n.tagName === "BUTTON"));
const badges = postureNodes.filter((n) => n.className === "wb-placement-badge").map((n) => n.textContent);
assert.deepStrictEqual(badges, ["Azure", "Azure Local", "AVD Hybrid", "Mixed"]);
const postureText = collectText(postureRoot);
assert(postureText.includes(xssImg));
assert(postureText.includes(xssScript));
assert(postureText.includes(protoStr));
assert(postureText.includes("Azure Local & Arc posture"));
assert(postureText.includes("AVD Hybrid idle-spend warning"));

wb.renderDeploy({
  schemaVersion: "byo-blueprint/v1",
  payload: {
    schema: "byo-deployer-handoff/v1",
    deployerContract: "none",
    hostPlacement: "avd-hybrid",
    cloud: "commercial",
    connectivity: "connected",
    identityConstraints: "hybrid-ad",
    profileStorageType: "azure-files",
    reasonCode: "avd-hybrid-byo-required " + xssImg,
    reason: xssScript + " " + protoStr,
    billingDisclosures: [{ id: "b1", area: "Area " + xssImg, pricingStatus: "unknown", note: "Note " + xssScript }],
    teardownDisclosures: [{ id: "t1", item: "Item " + protoStr, detail: "Detail " + xssImg }],
    arcOnboardingChecklist: [{ id: "a1", plane: "host", step: "Step " + xssScript, required: true }],
    learnLinks: [
      "javascript:alert(1)",
      "https://evil.example/phish",
      "https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview?foo=bar",
      allowedLearn
    ]
  }
});

const deployNodes = [];
walkNodes(deployRoot, (n) => deployNodes.push(n));
assert(!deployNodes.some((n) => n.tagName === "IMG" || n.tagName === "SCRIPT" || n.tagName === "BUTTON"));
const anchors = deployNodes.filter((n) => n.tagName === "A");
const learnAnchors = anchors.filter((a) => a.href.startsWith("https://learn.microsoft.com/"));
assert.strictEqual(learnAnchors.length, 1);
assert.strictEqual(learnAnchors[0].href, allowedLearn);
assert.strictEqual(learnAnchors[0].rel, "noopener noreferrer nofollow");
assert(!anchors.some((a) => a.href.includes("javascript:") || a.href.includes("evil.example") || a.href.includes("?foo=bar")));
const deployText = collectText(deployRoot);
assert(deployText.includes(xssImg));
assert(deployText.includes(xssScript));
assert(deployText.includes(protoStr));
assert(deployText.includes("AVD Hybrid idle-spend warning"));
"""
        proc = subprocess.run(
            [node_bin, "-e", harness, str(wb_js_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node UI harness failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}")


class R4PlanGateGuardrailTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.bundles = self.tmp / "bundles"
        self.vault.mkdir()
        self.bundles.mkdir()
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            bundle_dir=self.bundles,
            switch_file=self.switch_file,
            egress_mode="redacted",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_azure_allows_canonical_host_actions_and_blocks_aliases(self) -> None:
        for action in (
            "host.drain",
            "host.restart-agent",
            "host.stop",
            "host.resume",
            "host.recycle-empty",
            "host.reregister",
        ):
            res = gate_apply.check_plan(_valid_gate_plan(action=action, host_placement="azure"), root=ROOT)
            self.assertEqual(res["status"], "ready", f"{action}: {res}")

        for bad_action in (
            "HOST.STOP",
            " host.drain ",
            "\uff48ost.drain",
            "host.restart_agent",
            "hosts.drain",
            "unknown.action",
        ):
            res = gate_apply.check_plan(_valid_gate_plan(action=bad_action, host_placement="azure"), root=ROOT)
            self.assertEqual(res["status"], "refused", bad_action)
            self.assertTrue(any("placement" in r for r in res["reasons"]), res["reasons"])

    def test_azure_local_avd_hybrid_mixed_allow_and_block_matrices(self) -> None:
        self.assertTrue(gate_apply.is_arc_compatible_action("host.restart-agent"))
        self.assertTrue(gate_apply.is_arc_compatible_action("host.arc-diagnostics"))
        self.assertFalse(gate_apply.is_arc_compatible_action("HOST.RESTART-AGENT"))

        # azure-local
        res_drain_local = gate_apply.check_plan(_valid_gate_plan(action="host.drain", host_placement="azure-local"), root=ROOT)
        self.assertEqual(res_drain_local["status"], "ready", res_drain_local)
        self.assertFalse(res_drain_local["useArcIdentity"])

        arc_restart_local = _valid_gate_plan(action="host.restart-agent", host_placement="azure-local")
        arc_restart_local["preconditionState"].update(
            {
                "osType": "Windows",
                "agentStatus": "Connected",
                "agentVersion": "1.40.0",
                "runCommandHandlerEnabled": True,
                "machineName": "arc-host-01",
                "resourceGroup": "rg-arc-avd-01",
            }
        )
        res_restart_local = gate_apply.check_plan(
            arc_restart_local,
            runner_env={
                "approveIdentity": "approve-arc-restart-agent",
                "approveEnvironment": "approve-arc",
            },
            root=ROOT,
        )
        self.assertEqual(res_restart_local["status"], "ready", res_restart_local)
        self.assertTrue(res_restart_local["useArcIdentity"])
        self.assertEqual(
            gate_apply.placement_refusals(
                _valid_gate_plan(action="host.arc-diagnostics", host_placement="azure-local"),
                _valid_live_state("azure-local"),
            ),
            [],
        )
        for bad_action in (
            "host.stop",
            "host.resume",
            "host.recycle-empty",
            "host.reregister",
            "vm.add",
            "storage.migrate-azure-files",
            "autoscale.enable",
        ):
            res = gate_apply.check_plan(_valid_gate_plan(action=bad_action, host_placement="azure-local"), root=ROOT)
            self.assertEqual(res["status"], "refused", bad_action)
            self.assertTrue(any("azure-local" in r for r in res["reasons"]), res["reasons"])

        # avd-hybrid
        res_drain_hybrid = gate_apply.check_plan(_valid_gate_plan(action="host.drain", host_placement="avd-hybrid"), root=ROOT)
        self.assertEqual(res_drain_hybrid["status"], "ready", res_drain_hybrid)
        self.assertFalse(res_drain_hybrid["useArcIdentity"])

        arc_restart_hybrid = _valid_gate_plan(action="host.restart-agent", host_placement="avd-hybrid")
        arc_restart_hybrid["preconditionState"].update(
            {
                "osType": "Windows",
                "agentStatus": "Connected",
                "agentVersion": "1.40.0",
                "runCommandHandlerEnabled": True,
                "machineName": "arc-host-02",
                "resourceGroup": "rg-arc-avd-01",
            }
        )
        res_restart_hybrid = gate_apply.check_plan(
            arc_restart_hybrid,
            runner_env={
                "approveIdentity": "approve-arc-restart-agent",
                "approveEnvironment": "approve-arc",
            },
            root=ROOT,
        )
        self.assertEqual(res_restart_hybrid["status"], "ready", res_restart_hybrid)
        self.assertTrue(res_restart_hybrid["useArcIdentity"])
        self.assertEqual(
            gate_apply.placement_refusals(
                _valid_gate_plan(action="host.arc-diagnostics", host_placement="avd-hybrid"),
                _valid_live_state("avd-hybrid"),
            ),
            [],
        )
        for bad_action in (
            "autoscale.enable",
            "start-vm-on-connect.enable",
            "host.stop",
            "host.resume",
            "host.recycle-empty",
            "session-host-config.update",
            "host.reregister",
        ):
            res = gate_apply.check_plan(_valid_gate_plan(action=bad_action, host_placement="avd-hybrid"), root=ROOT)
            self.assertEqual(res["status"], "refused", bad_action)
            self.assertTrue(any("avd-hybrid" in r for r in res["reasons"]), res["reasons"])

        # mixed fails closed on ALL mutations, while placement_refusals allows read-only host.arc-diagnostics hook
        self.assertEqual(
            gate_apply.placement_refusals(
                _valid_gate_plan(action="host.arc-diagnostics", host_placement="mixed"),
                _valid_live_state("mixed"),
            ),
            [],
        )
        for bad_action in (
            "host.drain",
            "host.restart-agent",
            "host.stop",
            "vm.add",
            "storage.migrate-azure-files",
            "autoscale.enable",
        ):
            res = gate_apply.check_plan(_valid_gate_plan(action=bad_action, host_placement="mixed"), root=ROOT)
            self.assertEqual(res["status"], "refused", bad_action)
            self.assertTrue(any("mixed" in r for r in res["reasons"]), res["reasons"])

    def test_apply_approved_plan_direct_entry_and_drift_refusal(self) -> None:
        # Direct-entry blocked action/placement never reaches apply_action
        blocked_plan = _valid_gate_plan(action="host.stop", host_placement="avd-hybrid")
        bad_hash = gate_apply.canonical_plan_hash(blocked_plan)
        apply_calls: list[str] = []
        res_blocked = gate_apply.apply_approved_plan(
            plan=blocked_plan,
            approved_hash=bad_hash,
            read_flag=lambda: "run",
            read_live_state=lambda: _valid_live_state("avd-hybrid"),
            apply_action=lambda p, _s: (apply_calls.append(p["planId"]) or {"ok": True}),
            verify_action=lambda _p, _s, _e: True,
            root=ROOT,
        )
        self.assertEqual(res_blocked["status"], "refused")
        self.assertEqual(apply_calls, [])

        # Live hostPlacement drift (omitted plan hostPlacement defaults to 'azure', live is 'avd-hybrid') fails closed
        azure_plan = _valid_gate_plan(action="host.drain", host_placement=None)
        approved_hash = gate_apply.check_plan(azure_plan, root=ROOT)["planHash"]
        res_drift = gate_apply.apply_approved_plan(
            plan=azure_plan,
            approved_hash=approved_hash,
            read_flag=lambda: "run",
            read_live_state=lambda: _valid_live_state("avd-hybrid"),
            apply_action=lambda p, _s: (apply_calls.append(p["planId"]) or {"ok": True}),
            verify_action=lambda _p, _s, _e: True,
            root=ROOT,
        )
        self.assertEqual(res_drift["status"], "refused")
        self.assertTrue(any("disagrees with plan hostPlacement" in r for r in res_drift["reasons"]), res_drift["reasons"])
        self.assertEqual(apply_calls, [])

    def test_mcp_avd_propose_change_refuses_placement_blocks_even_under_halt_actions(self) -> None:
        blocked = {
            "planId": "plan-20261228-wb02",
            "action": "host.stop",
            "hostPlacement": "avd-hybrid",
            "cloud": "commercial",
            "targetSurface": "avd",
            "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
            "why": {"kind": "fix", "decision": "dec-0001"},
            "rollback": {"restoreAllowNewSession": True},
            "preconditionState": _valid_live_state("avd-hybrid"),
        }
        for switch_pos in ("run", "halt-actions"):
            self.switch_file.write_text(switch_pos, encoding="utf-8")
            env = self.core.call_tool("avd_propose_change", {"plan": blocked})["structuredContent"]
            payload = env["payload"]
            self.assertEqual(payload["gateStatus"], "refused", switch_pos)
            self.assertFalse(payload["persisted"], switch_pos)
            self.assertFalse(payload["approvable"], switch_pos)
            self.assertIsNone(payload["bundlePath"], switch_pos)
            self.assertEqual(list(self.bundles.glob("*.bundle.json")), [], switch_pos)

    def test_mcp_avd_propose_change_refuses_precondition_state_placement_drift(self) -> None:
        for plan_hp in (None, "azure"):
            drifted = {
                "planId": "plan-20261228-wb03",
                "action": "host.drain",
                "cloud": "commercial",
                "targetSurface": "avd",
                "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
                "why": {"kind": "fix", "decision": "dec-0001"},
                "rollback": {"restoreAllowNewSession": True},
                "preconditionState": _valid_live_state("avd-hybrid"),
            }
            if plan_hp is not None:
                drifted["hostPlacement"] = plan_hp

            for switch_pos in ("run", "halt-actions"):
                self.switch_file.write_text(switch_pos, encoding="utf-8")
                env = self.core.call_tool("avd_propose_change", {"plan": drifted})["structuredContent"]
                payload = env["payload"]
                self.assertEqual(payload["gateStatus"], "refused", (plan_hp, switch_pos))
                self.assertFalse(payload["persisted"], (plan_hp, switch_pos))
                self.assertFalse(payload["approvable"], (plan_hp, switch_pos))
                self.assertIsNone(payload["bundlePath"], (plan_hp, switch_pos))
                self.assertEqual(list(self.bundles.glob("*.bundle.json")), [], (plan_hp, switch_pos))


class R5LedgerAndWave2CExclusionTests(unittest.TestCase):
    def test_standing_cost_ledger_zero_delta(self) -> None:
        ledger = json.loads((ROOT / "docs/standing-cost-ledger.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger["idleMonthlyTotalUsd"], 0.0)
        for name, meter in ledger["disabledAddonMeters"].items():
            self.assertIs(meter["enabled"], False, name)
        for item in ledger["items"]:
            self.assertEqual(item["monthlyRecurringUsd"], 0.0, item["resource"])

    def test_wave2c_exclusions_enforced(self) -> None:
        # Wave 2C implements arcRunCommand, host.arc-diagnostics, RBAC Bicep, approve-arc, and $0.00/mo ledger item,
        # while preserving zero L3 disconnected support, zero BYO-deployer VM templates, and standing: guarded.
        restart_yml = (ROOT / "catalog/actions/host.restart-agent.yml").read_text(encoding="utf-8")
        self.assertIn("arcRunCommand:", restart_yml)
        self.assertIn("standing: guarded", restart_yml)

        action_ymls = sorted(p.name for p in (ROOT / "catalog/actions").glob("*.yml"))
        self.assertEqual(
            action_ymls,
            [
                "host.arc-diagnostics.yml",
                "host.drain.yml",
                "host.rdp-lockdown.yml",
                "host.recycle-empty.yml",
                "host.reregister.yml",
                "host.restart-agent.yml",
                "host.resume.yml",
                "host.rotate-and-drain.yml",
                "host.stop.yml",
                "intune.hardening-revert.yml",
            ],
        )
        diag_yml = (ROOT / "catalog/actions/host.arc-diagnostics.yml").read_text(encoding="utf-8")
        self.assertIn("standing: guarded", diag_yml)

        scripts = sorted(p.name for p in (ROOT / "catalog/actions/scripts").iterdir() if p.is_file())
        self.assertEqual(
            scripts,
            [
                "Get-AvdArcDiagnostics.ps1",
                "Invoke-AvdRegTokenRotateAndDrain.ps1",
                "Restart-AvdAgent.ps1",
                "Set-AvdRdpLockdown.ps1",
            ],
        )

        rbac_bicep = ROOT / "templates/rbac/avd-arc-runcommand-rbac.bicep"
        self.assertTrue(rbac_bicep.is_file())
        rbac_text = rbac_bicep.read_text(encoding="utf-8")
        self.assertIn("targetScope = 'resourceGroup'", rbac_text)
        self.assertNotIn("Microsoft.Compute/virtualMachines", rbac_text)
        self.assertNotIn("Microsoft.DesktopVirtualization/hostPools", rbac_text)

        approve_yml = (ROOT / "templates/workflows/approve.yml").read_text(encoding="utf-8")
        self.assertIn("environment: approve-arc", approve_yml)

        # Zero L3 disconnected support invariant preserved
        byo_schema = json.loads((ROOT / "contracts/artifacts/byo-blueprint.v1.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(byo_schema["properties"]["connectivity"]["enum"], ["connected", "intermittent"])
        self.assertNotIn("disconnected", byo_schema["properties"]["connectivity"]["enum"])

        # Zero BYO-deployer VM/host-pool templates in templates/
        rbac_biceps = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "templates/rbac").rglob("*.bicep"))
        self.assertEqual(
            rbac_biceps,
            [
                "templates/rbac/avd-arc-runcommand-rbac.bicep",
                "templates/rbac/avd-threat-defense-rbac.bicep",
            ],
        )
        for bicep in (ROOT / "templates").rglob("*.bicep"):
            bicep_text = bicep.read_text(encoding="utf-8")
            self.assertNotRegex(bicep_text, r"resource\s+\w+\s+'Microsoft\.Compute/virtualMachines@", bicep)
            self.assertNotRegex(bicep_text, r"resource\s+\w+\s+'Microsoft\.DesktopVirtualization/hostPools@", bicep)
            self.assertNotIn("Microsoft.AzureStackHCI/", bicep_text, bicep)

        # Wave 2C ledger item carries $0.00/mo recurring delta
        ledger = json.loads((ROOT / "docs/standing-cost-ledger.json").read_text(encoding="utf-8"))
        wave2c_items = [it for it in ledger["items"] if "Wave 2C" in it["resource"]]
        self.assertEqual(len(wave2c_items), 1)
        self.assertEqual(wave2c_items[0]["monthlyRecurringUsd"], 0.0)


if __name__ == "__main__":
    unittest.main()
