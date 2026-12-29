# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Section G black-box acceptance & security suite for ADR 0074 Wave 3 (workload-placement/v1)."""

from __future__ import annotations

import asyncio
import base64
import copy
import gzip
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _rel in ("mcp_server", "gate", "buddy", "gateway", "scripts", "spikes/s1a/agent_api", "scripts/tests"):
    _p = str(ROOT / _rel)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import assistant_router
import build_artifacts
import build_buddy_icons
import server as buddy_server
import test_agent_api_startup as startup_helpers
from avd_gateway import operator_assertion
from avd_swarm_mcp import (
    confinement,
    contracts,
    egress,
    http_server,
    mcp_apps,
    server,
    tools,
    workload_placement,
)
from avd_swarm_mcp.vendor.sizing_engine import canonical, placement, pricing, sizing


def _syn_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_OID, f"avd-swarm-wave3:{label}"))


_TENANT_UUID = _syn_uuid("tenant")
_OP_UUID = _syn_uuid("operator")
_HARNESS_OID = _syn_uuid("harness-operator")
_BUDDY_UAMI_OID = _syn_uuid("buddy-uami")
_APP_UUID = _syn_uuid("mcp-app")
_BUDDY_KEY = "b" * 40
_PRICED_AT_DT = datetime(2026, 12, 28, 0, 0, 0, tzinfo=UTC)


def _easy_auth_header(
    tid: str,
    oid: str,
    *,
    name: str = "op@contoso.com",
    scp: str | None = None,
    roles: str | None = None,
    aud: str = "",
    iss: str = "",
) -> str:
    claims: list[dict[str, str]] = [
        {"typ": "tid", "val": tid},
        {"typ": "oid", "val": oid},
        {"typ": "preferred_username", "val": name},
        {"typ": "exp", "val": str(int(time.time()) + 1800)},
    ]
    if scp is not None:
        claims.append({"typ": "scp", "val": scp})
    if roles is not None:
        claims.append({"typ": "roles", "val": roles})
    if aud:
        claims.append({"typ": "aud", "val": aud})
    if iss:
        claims.append({"typ": "iss", "val": iss})
    return base64.b64encode(json.dumps({"auth_typ": "aad", "claims": claims}).encode("utf-8")).decode("ascii")


def _http_req(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base_url + path, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
        finally:
            err.close()


def _valid_intake_args(**overrides: object) -> dict:
    base: dict = {
        "mode": "intake",
        "cloudEnvironment": "commercial",
        "region": "centralus",
        "cohorts": [
            {
                "personaId": "knowledge-worker",
                "userCount": 40,
                "peakConcurrencyPct": 0.8,
            }
        ],
    }
    base.update(overrides)
    return base


class _HtmlSecurityAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag.lower(), {k.lower(): v for k, v in attrs}))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


class G1AllowlistAndSchemaTests(unittest.TestCase):
    def test_counts_and_read_only_metadata(self) -> None:
        self.assertEqual(len(tools.FROZEN_TOOL_ALLOWLIST), 12)
        self.assertIn("avd_workload_model", tools.FROZEN_TOOL_ALLOWLIST)
        self.assertEqual(len(tools.UI_RESOURCE_SPECS), 8)
        self.assertEqual(len(mcp_apps.SAMPLE_APP_SCHEMA_VERSIONS), 8)

        registry = contracts.ArtifactSchemaRegistry(ROOT)
        schema_enum = registry.envelope_schema["properties"]["schemaVersion"]["enum"]
        self.assertEqual(len(schema_enum), 11)
        self.assertIn("workload-placement/v1", schema_enum)
        self.assertIn("workload-placement/v1", registry.payload_schemas)

        spec = tools.TOOL_SPECS["avd_workload_model"]
        self.assertEqual(spec["category"], "read")
        self.assertEqual(spec["sideEffects"], "none")
        self.assertIs(spec["approvable"], False)
        self.assertIs(spec["annotations"]["readOnlyHint"], True)
        self.assertIs(spec["annotations"]["destructiveHint"], False)

        plugin = json.loads((ROOT / "adapters/m365-copilot/ai-plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(len(plugin["functions"]), 12)
        self.assertIn("avd_workload_model", {f["name"] for f in plugin["functions"]})

        with tempfile.TemporaryDirectory() as tmp:
            sw = Path(tmp) / "switch.flag"
            sw.write_text("run", encoding="utf-8")
            core = tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                switch_file=sw,
                egress_mode="redacted",
                workload_clock=lambda: _PRICED_AT_DT,
            )
            listed = {t["name"]: t for t in core.list_tools()}
            self.assertEqual(len(listed), 12)
            self.assertEqual(listed["avd_workload_model"]["_meta"]["sideEffects"], "none")
            self.assertIs(listed["avd_workload_model"]["annotations"]["readOnlyHint"], True)

            res = core.call_tool("avd_workload_model", _valid_intake_args())
            self.assertIs(res["_meta"]["io.avd-ops/readOnly"]["hasApproveButton"], False)
            self.assertIs(res["_meta"]["io.avd-ops/approvable"], False)
            env = res["structuredContent"]
            self.assertEqual(env["layer"], 0)
            self.assertEqual(env["tokenCost"], 0)
            self.assertIs(env["redacted"], True)
            self.assertIs(env["_untrusted"], True)
            registry.validate_envelope(env)


class G2EngineVendorAndCatalogIntegrityTests(unittest.TestCase):
    def test_sizing_engine_sync_verify_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/sizing_engine_sync.py"), "--verify"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["schemaVersion"], "sizing-engine-vendor-manifest/v1")
        self.assertEqual(report["upstreamCommit"], "be7e2d6c9536cc41a6ee3130c98cc49a0ee5eb70")

    def test_files_v2_guardrail_and_centralus_rates_v2(self) -> None:
        self.assertEqual(sizing.files_v2_guardrail_min_gib("ssd", 15160, 100), 32)
        self.assertEqual(sizing.files_v2_guardrail_min_gib("ssd", 15161, 100), 33)
        self.assertEqual(sizing.files_v2_guardrail_min_gib("hdd", 12288, 60), 7286)

        engine_dir = ROOT / "mcp_server/avd_swarm_mcp/vendor/sizing_engine"
        catalog = pricing.verify_and_load_catalog(
            engine_dir / "retail-catalog.snapshot.json",
            engine_dir / "retail-catalog.lock.json",
            now_utc=_PRICED_AT_DT,
        )
        central = catalog["regions"]["commercial:centralus"]
        d4 = central["vms"]["Standard_D4ads_v5"]
        d8 = central["vms"]["Standard_D8ads_v5"]
        self.assertEqual(d4["ahbHourly"]["value"], 0.233)
        self.assertEqual(d4["windowsPaygHourly"]["value"], 0.417)
        self.assertEqual(d8["ahbHourly"]["value"], 0.466)
        self.assertEqual(d8["windowsPaygHourly"]["value"], 0.834)

        ssd = central["profileStorage"]["filesProvisionedV2SsdLrs"]
        hdd = central["profileStorage"]["filesProvisionedV2HddLrs"]
        self.assertEqual(ssd["freeIopsBase"], 3000)
        self.assertEqual(ssd["freeIopsPerGiB"], 0)
        self.assertEqual(ssd["freeThroughputBaseMibps"], 100)
        self.assertEqual(ssd["freeThroughputPerGiBMibps"], 0)
        self.assertEqual(hdd["freeIopsBase"], 0)
        self.assertEqual(hdd["freeThroughputBaseMibps"], 0)

    def test_mutated_catalog_fails_pre_parse_before_json_loads(self) -> None:
        engine_dir = ROOT / "mcp_server/avd_swarm_mcp/vendor/sizing_engine"
        with tempfile.TemporaryDirectory() as tmp:
            cat = Path(tmp) / "retail-catalog.snapshot.json"
            lock = Path(tmp) / "retail-catalog.lock.json"
            raw = bytearray((engine_dir / "retail-catalog.snapshot.json").read_bytes())
            raw[-2] = ord(" ") if raw[-2] != ord(" ") else ord("\n")
            cat.write_bytes(bytes(raw))
            lock.write_bytes((engine_dir / "retail-catalog.lock.json").read_bytes())

            orig_load_bounded = canonical.load_bounded_json
            orig_json_loads = json.loads

            def _guard_load_bounded(source: object, *args: object, **kwargs: object) -> object:
                self.assertNotIsInstance(source, (bytes, bytearray), "Catalog JSON parsing ran despite mutated rawLfSha256")
                return orig_load_bounded(source, *args, **kwargs)

            def _guard_json_loads(s: object, *args: object, **kwargs: object) -> object:
                if isinstance(s, str) and (len(s) > 1024 or '"regions"' in s):
                    raise AssertionError("json.loads must NOT be called on catalog when rawLfSha256 fails")
                return orig_json_loads(s, *args, **kwargs)

            with (
                mock.patch.object(pricing, "load_bounded_json", side_effect=_guard_load_bounded),
                mock.patch("json.loads", side_effect=_guard_json_loads),
                self.assertRaises(pricing.CatalogIntegrityError),
            ):
                pricing.verify_and_load_catalog(cat, lock, now_utc=_PRICED_AT_DT)

    def test_injectable_clock_negative_1d_and_stale_31d(self) -> None:
        engine_dir = ROOT / "mcp_server/avd_swarm_mcp/vendor/sizing_engine"
        cat_path = engine_dir / "retail-catalog.snapshot.json"
        lock_path = engine_dir / "retail-catalog.lock.json"

        with tempfile.TemporaryDirectory() as tmp:
            sw = Path(tmp) / "switch.flag"
            sw.write_text("run", encoding="utf-8")

            # -1d clock skew -> CatalogIntegrityError + stdio -32001 + buddy HTTP 503
            skew_clock = lambda: _PRICED_AT_DT - timedelta(days=1)
            skew_core = tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                switch_file=sw,
                egress_mode="redacted",
                workload_clock=skew_clock,
            )
            with self.assertRaises(tools.ToolExecutionError) as ctx:
                skew_core.call_tool("avd_workload_model", _valid_intake_args())
            self.assertEqual(ctx.exception.code, -32001)
            self.assertIsInstance(ctx.exception.__cause__, pricing.CatalogIntegrityError)

            rpc_err = server.handle_jsonrpc_message(
                skew_core,
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "avd_workload_model", "arguments": _valid_intake_args()},
                },
            )
            self.assertEqual(rpc_err["error"]["code"], -32001)

            state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=False)
            state.mcp_core = skew_core
            srv = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                st_503, hdrs_503, _ = _http_req(f"http://127.0.0.1:{srv.server_address[1]}", "/api/artifacts/workload-placement")
                self.assertEqual(st_503, 503)
                self.assertEqual(hdrs_503.get("cache-control"), "no-store")
            finally:
                srv.shutdown()
                srv.server_close()

            # +31d stale catalog -> strict pricing guard fails closed (StaleCatalogError),
            # exploratory placement marks stale-price-snapshot & strips ceiling744 ref.
            stale_clock = lambda: _PRICED_AT_DT + timedelta(days=31)
            with self.assertRaises(pricing.StaleCatalogError):
                pricing.verify_and_load_catalog(cat_path, lock_path, now_utc=stale_clock(), strict_stale=True)

            stale_core = tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                switch_file=sw,
                egress_mode="redacted",
                workload_clock=stale_clock,
            )
            stale_env = stale_core.call_tool("avd_workload_model", _valid_intake_args())["structuredContent"]
            stale_core.schemas.validate_envelope(stale_env)
            self.assertEqual(stale_env["payload"]["sourceStatus"], "stale-price-snapshot")
            self.assertIn("stale-price-snapshot", stale_env["payload"]["sourceWarnings"])
            self.assertIs(stale_env["payload"]["plan"]["stalePriceSnapshot"], True)
            self.assertNotIn("writtenCostEstimateCeiling744Ref", stale_env["payload"]["plan"]["estateSummary"])


class G3InputConfinementAndBanFuzzTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.vault.mkdir()
        self.sw = self.tmp / "switch.flag"
        self.sw.write_text("run", encoding="utf-8")
        self.http_core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            switch_file=None,
            egress_mode="redacted",
            workload_clock=lambda: _PRICED_AT_DT,
        )
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            switch_file=self.sw,
            egress_mode="redacted",
            workload_clock=lambda: _PRICED_AT_DT,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_forbidden_keys_rejected_at_arbitrary_depth_before_execution(self) -> None:
        banned_keys = (
            "schema",
            "overrides",
            "pricingOverrides",
            "avd-pricing-overrides/v1",
            "vmRates",
            "ahbHourly",
            "windowsPaygHourly",
            "deviceCostUsd",
            "diskRates",
            "win365Rates",
            "hybridAndLocal",
            "exportMode",
            "exportable",
            "customOverridesApplied",
            "pricingBasis",
            "seedRef",
            "writtenCostEstimateCeiling744Ref",
            "vaultDir",
            "dir",
            "tenantId",
            "subscriptionId",
            "path",
            "filePath",
            "file",
            "url",
            "uri",
            "requestedBy",
            "catalogPath",
            "lockPath",
        )
        with mock.patch.object(workload_placement, "build_workload_plan", side_effect=AssertionError("must not run")):
            for key in banned_keys:
                payload = _valid_intake_args(extra={"deep": [{key: "tamper"}]})
                with self.subTest(key=key), self.assertRaises(contracts.InputValidationError):
                    self.core.call_tool("avd_workload_model", payload)

    def test_vault_confinement_raw_patterns_symlinks_and_bounded_json_rejections(self) -> None:
        for bad_name in (
            "estate/package.zip",
            "estate/c14-target-state.json",
            "estate/current-state-package.json",
            "estate/stratusphere-raw.json",
            "pricing-override.json",
            "local-overrides.json",
        ):
            with self.subTest(bad_name=bad_name), self.assertRaises(confinement.PathConfinementError):
                confinement.read_confined_bytes(self.vault, bad_name)

        # Missing estate telemetry fails closed with null primary total (zero invented numbers)
        empty_env = self.core.call_tool("avd_workload_model", {"mode": "estate"})["structuredContent"]
        self.core.schemas.validate_envelope(empty_env)
        self.assertEqual(empty_env["payload"]["sourceStatus"], "missing-estate-telemetry")
        self.assertEqual(empty_env["payload"]["sourceWarnings"], ["missing-estate-telemetry"])
        self.assertEqual(empty_env["payload"]["plan"]["cohorts"], [])
        self.assertIsNone(empty_env["payload"]["plan"]["estateSummary"]["pricedCompleteTotalUsd"])

        # Symlink in vault_dir refused
        outside = self.tmp / "outside.json"
        outside.write_text('{"hostPools": {}}', encoding="utf-8")
        sym = self.vault / "c11-facts.json"
        try:
            os.symlink(outside, sym)
            with self.assertRaises(confinement.PathConfinementError):
                self.core.call_tool("avd_workload_model", {"mode": "estate"})
            sym.unlink()
        except OSError:
            if sym.exists():
                sym.unlink()

        # Oversized (> 524288 B), deep (> 12), duplicate-key, __proto__, PS*, and smuggling chars rejected
        c11 = self.vault / "c11-facts.json"
        c11.write_text('{"pad": "' + ("a" * 530000) + '"}', encoding="utf-8")
        with self.assertRaises(confinement.PathConfinementError):
            self.core.call_tool("avd_workload_model", {"mode": "estate"})

        deep: dict = {"x": 1}
        for _ in range(13):
            deep = {"n": deep}
        c11.write_text(json.dumps(deep), encoding="utf-8")
        with self.assertRaises(contracts.InputValidationError):
            self.core.call_tool("avd_workload_model", {"mode": "estate"})

        for bad_json in (
            '{"a": 1, "a": 2}',
            '{"__proto__": {"polluted": true}}',
            '{"PSVersionTable": {}}',
            '{"note": "bad\u202ebidi"}',
            '{"note": "bad\u200bzw"}',
            '{"note": "bad\x01ctrl"}',
            '{"note": "bad\U000e0041tag"}',
        ):
            c11.write_text(bad_json, encoding="utf-8")
            with self.subTest(bad_json=bad_json[:30]), self.assertRaises(contracts.InputValidationError):
                self.core.call_tool("avd_workload_model", {"mode": "estate"})


class G4PrivacyAndLocalOnlyRejectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.vault.mkdir()
        self.sw = self.tmp / "switch.flag"
        self.sw.write_text("run", encoding="utf-8")
        self.http_core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            switch_file=None,
            egress_mode="redacted",
            workload_clock=lambda: _PRICED_AT_DT,
        )
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            switch_file=self.sw,
            egress_mode="redacted",
            workload_clock=lambda: _PRICED_AT_DT,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_valid_precomputed_plan(self, *, cohorts_override: list[dict] | None = None) -> dict:
        cat, _ = workload_placement.load_verified_catalog(workload_clock=lambda: _PRICED_AT_DT)
        intake = {
            "cloudEnvironment": "commercial",
            "region": "centralus",
            "inputConfidence": "observed",
            "designPhilosophy": {"forStandingPreset": "none", "ahubEligibleAttested": False},
            "cohorts": cohorts_override
            or [
                {
                    "rawId": "c-small",
                    "personaId": "task-worker",
                    "userCount": 8,
                    "peakConcurrentUsers": 6,
                    "cpuP95PerUser": 0.1667,
                    "memP99PerUser": 1.5,
                    "profileP95GiB": 5.0,
                },
                {
                    "rawId": "c-large",
                    "personaId": "knowledge-worker",
                    "userCount": 50,
                    "peakConcurrentUsers": 40,
                    "cpuP95PerUser": 0.25,
                    "memP99PerUser": 2.0,
                    "profileP95GiB": 10.0,
                },
            ],
        }
        return placement.build_workload_plan(intake, cat, export_mode="public-redacted", k_anonymity=10)

    def test_k_anonymity_complementary_suppression_and_ghost_trap_exclusion(self) -> None:
        # 1. Estate c27 with userCount=8 + single remaining userCount=50 + canary record:
        #    canary excluded, small cohort suppressed, single remaining cell complementarily suppressed.
        c27_doc = {
            "cloudEnvironment": "commercial",
            "region": "centralus",
            "cohorts": [
                {"rawId": "canary-pool", "personaId": "knowledge-worker", "userCount": 90, "tags": {"avd-security-canary": "true"}},
                {"rawId": "small-pool", "personaId": "task-worker", "userCount": 8, "peakConcurrencyPct": 0.75},
                {"rawId": "sole-survivor", "personaId": "knowledge-worker", "userCount": 50, "peakConcurrencyPct": 0.8},
            ],
        }
        (self.vault / "c27-measured-usage.json").write_text(json.dumps(c27_doc), encoding="utf-8")
        env = self.core.call_tool("avd_workload_model", {"mode": "estate"})["structuredContent"]
        self.core.schemas.validate_envelope(env)
        plan = env["payload"]["plan"]
        self.assertIs(plan["hasSuppressedSmallCohorts"], True)
        self.assertEqual(plan["cohorts"], [])
        self.assertIsNone(plan["estateSummary"]["pricedCompleteTotalUsd"])
        self.assertNotIn("suppressedCount", json.dumps(plan))

        # 2. If two cohorts >= 10 survive alongside one cohort with userCount=8, only the 8-user cohort drops.
        c27_doc["cohorts"].append(
            {"rawId": "second-survivor", "personaId": "developer", "userCount": 30, "peakConcurrencyPct": 0.8}
        )
        (self.vault / "c27-measured-usage.json").write_text(json.dumps(c27_doc), encoding="utf-8")
        env2 = self.core.call_tool("avd_workload_model", {"mode": "estate"})["structuredContent"]
        self.core.schemas.validate_envelope(env2)
        plan2 = env2["payload"]["plan"]
        self.assertIs(plan2["hasSuppressedSmallCohorts"], True)
        self.assertEqual(len(plan2["cohorts"]), 2)
        self.assertEqual([c["personaId"] for c in plan2["cohorts"]], ["knowledge-worker", "developer"])
        self.assertNotIn("task-worker", json.dumps(plan2))
        self.assertNotIn("canary", json.dumps(plan2).lower())

    def test_non_exportable_precomputed_plan_rejected_never_laundered(self) -> None:
        base_plan = self._build_valid_precomputed_plan(
            cohorts_override=[
                {
                    "rawId": "c1",
                    "personaId": "knowledge-worker",
                    "userCount": 40,
                    "peakConcurrentUsers": 32,
                    "cpuP95PerUser": 0.25,
                    "memP99PerUser": 2.0,
                    "profileP95GiB": 10.0,
                }
            ]
        )
        wplan = self.vault / "workload-plan.json"
        for field, bad_val in (
            ("exportable", False),
            ("exportMode", "local-attach"),
            ("customOverridesApplied", True),
            ("pricingBasis", "local-override"),
        ):
            tampered = copy.deepcopy(base_plan)
            tampered[field] = bad_val
            tampered["planFingerprint"] = canonical.compute_plan_fingerprint(tampered)
            wplan.write_text(json.dumps(tampered), encoding="utf-8")
            with self.subTest(field=field, bad_val=bad_val), self.assertRaises(contracts.InputValidationError):
                self.core.call_tool("avd_workload_model", {"mode": "estate"})

        # Forged planFingerprint or mismatched pricingCatalogSha256 also rejected
        for bad_key, bad_v in (("planFingerprint", "sha256:" + "f" * 64), ("pricingCatalogSha256", "sha256:" + "e" * 64)):
            forged = copy.deepcopy(base_plan)
            forged[bad_key] = bad_v
            wplan.write_text(json.dumps(forged), encoding="utf-8")
            with self.subTest(forged=bad_key), self.assertRaises(contracts.InputValidationError):
                self.core.call_tool("avd_workload_model", {"mode": "estate"})


class G5OAuthScopesAndKillSwitchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.vault.mkdir()
        self.sw = self.tmp / "switch.flag"
        self.sw.write_text("run", encoding="utf-8")

        self.http_core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            switch_file=None,
            egress_mode="redacted",
            workload_clock=lambda: _PRICED_AT_DT,
        )
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            switch_file=self.sw,
            egress_mode="redacted",
            workload_clock=lambda: _PRICED_AT_DT,
        )
        self.tokens = {
            "tok-harness-rw": http_server.TokenClaims(
                aud=f"api://{_APP_UUID}",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid=_TENANT_UUID,
                oid=_HARNESS_OID,
                azp="app-copilot",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=time.time() + 1800,
                is_harness=True,
            ),
            "tok-harness-propose": http_server.TokenClaims(
                aud=f"api://{_APP_UUID}",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid=_TENANT_UUID,
                oid=_HARNESS_OID,
                azp="app-copilot",
                scopes=frozenset({http_server.HARNESS_PROPOSE_SCOPE}),
                exp=time.time() + 1800,
                is_harness=True,
            ),
            "tok-harness-read": http_server.TokenClaims(
                aud=f"api://{_APP_UUID}",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid=_TENANT_UUID,
                oid=_HARNESS_OID,
                azp="app-copilot",
                scopes=frozenset({http_server.HARNESS_READ_SCOPE}),
                exp=time.time() + 1800,
                is_harness=True,
            ),
            "tok-human-rw": http_server.TokenClaims(
                aud=f"api://{_APP_UUID}",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid=_TENANT_UUID,
                oid=_OP_UUID,
                azp="app-workbench",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=time.time() + 1800,
                is_harness=False,
            ),
        }
        self.cfg = http_server.HttpMcpConfig(
            expected_aud=f"api://{_APP_UUID}",
            expected_iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
            expected_tid=_TENANT_UUID,
            mcp_hostname="mcp.contoso.example",
            harness_app_ids=frozenset({"app-copilot"}),
            egress_mode="redacted",
            switch_position="run",
        )
        self.state = http_server.HttpMcpState(
            core=self.http_core,
            config=self.cfg,
            token_verifier=lambda tok: self.tokens.get(tok),
        )
        self.srv = http_server.BoundedThreadingHTTPServer(("127.0.0.1", 0), http_server.make_http_handler(self.state))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._tmp.cleanup()

    def _mcp_call(self, token: str, arguments: dict) -> tuple[int, dict[str, str], dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            raw = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "avd_workload_model", "arguments": arguments},
                }
            ).encode("utf-8")
            conn.request(
                "POST",
                "/mcp",
                body=raw,
                headers={
                    "Authorization": f"Bearer {token}",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(raw)),
                },
            )
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def test_scope_matrix_spoofed_requested_by_and_2026_envelope(self) -> None:
        args = _valid_intake_args()

        # isHarness + Mcp.Tools.ReadWrite -> 403 harness-scope-escalation
        st_esc, _, body_esc = self._mcp_call("tok-harness-rw", args)
        self.assertEqual(st_esc, 403)
        self.assertEqual(body_esc["error"], "harness-scope-escalation")

        # Mcp.Tools.Harness.Propose only -> 403 insufficient-scope
        st_prop, hdrs_prop, body_prop = self._mcp_call("tok-harness-propose", args)
        self.assertEqual(st_prop, 403)
        self.assertEqual(body_prop["error"], "insufficient-scope")
        self.assertIn(http_server.HARNESS_READ_SCOPE, hdrs_prop.get("www-authenticate", ""))

        # Mcp.Tools.Harness.Read -> 200 + 2026-07-28 private zero-TTL envelope + server-stamped requestedBy
        st_ok, _, body_ok = self._mcp_call("tok-harness-read", args)
        self.assertEqual(st_ok, 200)
        res = body_ok["result"]
        self.assertEqual(res["resultType"], "complete")
        self.assertEqual(res["cacheScope"], "private")
        self.assertEqual(res["ttlMs"], 0)
        self.assertEqual(res["_meta"]["io.avd-ops/caller"]["requestedBy"], _HARNESS_OID)
        self.assertIs(res["_meta"]["io.avd-ops/readOnly"]["hasApproveButton"], False)

        # Spoofed requestedBy -> 400
        st_spoof, _, _ = self._mcp_call("tok-harness-read", _valid_intake_args(requestedBy="evil-oid"))
        self.assertEqual(st_spoof, 400)

    def test_kill_switch_matrix_http_and_stdio(self) -> None:
        args = _valid_intake_args()

        # halt-actions: allowed on both stdio & HTTP
        self.cfg.switch_position = "halt-actions"
        self.sw.write_text("halt-actions", encoding="utf-8")
        st_ha, _, _ = self._mcp_call("tok-harness-read", args)
        self.assertEqual(st_ha, 200)
        self.assertEqual(self.core.call_tool("avd_workload_model", args)["structuredContent"]["layer"], 0)

        # halt-agents: blocks stdio (-32001) & HTTP harness (403), while human browser L0 read stays open (200)
        self.cfg.switch_position = "halt-agents"
        self.sw.write_text("halt-agents", encoding="utf-8")
        st_har, _, body_har = self._mcp_call("tok-harness-read", args)
        self.assertEqual(st_har, 403)
        self.assertEqual(body_har["error"], "halt-agents-harness-blocked")

        st_hum, _, _ = self._mcp_call("tok-human-rw", args)
        self.assertEqual(st_hum, 200)

        rpc_ha = server.handle_jsonrpc_message(
            self.core,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "avd_workload_model", "arguments": args}},
        )
        self.assertEqual(rpc_ha["error"]["code"], -32001)

        # halt-all / switch_unreadable -> HTTP 503, stdio -32001
        self.cfg.switch_position = "halt-all"
        self.sw.write_text("halt-all", encoding="utf-8")
        st_all, _, _ = self._mcp_call("tok-human-rw", args)
        self.assertEqual(st_all, 503)
        rpc_all = server.handle_jsonrpc_message(
            self.core,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "avd_workload_model", "arguments": args}},
        )
        self.assertEqual(rpc_all["error"]["code"], -32001)

        self.cfg.switch_position = "run"
        self.cfg.switch_unreadable = True
        self.sw.write_text("invalid-flag", encoding="utf-8")
        st_unr, _, _ = self._mcp_call("tok-human-rw", args)
        self.assertEqual(st_unr, 503)


class G6Tier2FailClosedProxyAndAgentApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def test_buddy_tier2_proxy_fail_closed_and_no_store_headers(self) -> None:
        hdr_ok = {
            "X-MS-CLIENT-PRINCIPAL": _easy_auth_header(
                _TENANT_UUID,
                _OP_UUID,
                scp="Mcp.Tools.ReadWrite",
            )
        }
        hdr_bad_scope = {
            "X-MS-CLIENT-PRINCIPAL": _easy_auth_header(
                _TENANT_UUID,
                _OP_UUID,
                scp="User.Read",
            )
        }

        # 1. Missing AGENT_API_URL in hosted Tier 2 -> 502 tier2-placement-unavailable + no-store (never demo fallback)
        state_no_url = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=False,
            runtime_tier="hosted",
            agent_api_url="",
            internal_signing_key=_BUDDY_KEY,
        )
        srv0 = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state_no_url))
        threading.Thread(target=srv0.serve_forever, daemon=True).start()
        try:
            base0 = f"http://127.0.0.1:{srv0.server_address[1]}"
            # Unauthenticated -> 401 + no-store
            st_401, h_401, _ = _http_req(base0, "/api/artifacts/workload-placement")
            self.assertEqual(st_401, 401)
            self.assertEqual(h_401.get("cache-control"), "no-store")

            # Bad scope -> 403 + no-store
            st_403, h_403, _ = _http_req(base0, "/api/artifacts/workload-placement", headers=hdr_bad_scope)
            self.assertEqual(st_403, 403)
            self.assertEqual(h_403.get("cache-control"), "no-store")

            # Valid auth but missing AGENT_API_URL -> 502 + no-store
            st_502, h_502, b_502 = _http_req(base0, "/api/artifacts/workload-placement", headers=hdr_ok)
            self.assertEqual(st_502, 502)
            self.assertEqual(h_502.get("cache-control"), "no-store")
            self.assertEqual(json.loads(b_502.decode("utf-8"))["error"], "tier2-placement-unavailable")

            # Non-HTTPS http:// URL in hosted Tier 2 -> 502 + no-store
            state_no_url.agent_api_url = "http://127.0.0.1:9999"
            st_http, h_http, b_http = _http_req(base0, "/api/artifacts/workload-placement", headers=hdr_ok)
            self.assertEqual(st_http, 502)
            self.assertEqual(h_http.get("cache-control"), "no-store")
            self.assertEqual(json.loads(b_http.decode("utf-8"))["error"], "tier2-placement-unavailable")
        finally:
            srv0.shutdown()
            srv0.server_close()

        # 2. Mock upstream agent_api on loopback (non-hosted runtime_tier with require_easy_auth=True -> Tier 2)
        mode_box = {"mode": "ok"}
        captured_assertions: list[dict] = []
        valid_env = workload_placement.build_demo_workload_placement(
            egress.EgressChokepoint(egress_mode="redacted", repo_root=ROOT),
            contracts.ArtifactSchemaRegistry(ROOT),
            runtime_tier="hosted",
        )

        class MockUpstream(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                m = mode_box["mode"]
                if m == "500":
                    raw = b'{"error":"boom"}'
                    self.send_response(500)
                elif m == "oversized":
                    raw = b'{"pad":"' + (b"a" * 530000) + b'"}'
                    self.send_response(200)
                elif m == "bad-schema":
                    bad_env = copy.deepcopy(valid_env)
                    bad_env["schemaVersion"] = "estate-posture/v1"
                    raw = json.dumps(bad_env).encode("utf-8")
                    self.send_response(200)
                elif m == "bad-envelope":
                    bad_env = copy.deepcopy(valid_env)
                    bad_env["payload"].pop("plan", None)
                    raw = json.dumps(bad_env).encode("utf-8")
                    self.send_response(200)
                else:
                    hdr = self.headers.get(operator_assertion.ASSERTION_HEADER, "")
                    req_path, _, req_query = self.path.partition("?")
                    verified = operator_assertion.verify_assertion(
                        hdr,
                        key_ring={"k1": _BUDDY_KEY},
                        method="GET",
                        path=req_path,
                        query=req_query,
                        idempotency_key="",
                        require_v2=True,
                    )
                    captured_assertions.append(verified)
                    raw = json.dumps(valid_env).encode("utf-8")
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        up_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
        threading.Thread(target=up_srv.serve_forever, daemon=True).start()
        up_url = f"http://127.0.0.1:{up_srv.server_address[1]}"

        t2_state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=False,
            runtime_tier="local",
            agent_api_url=up_url,
            internal_signing_key=_BUDDY_KEY,
            internal_signing_kid="k1",
        )
        t2_srv = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(t2_state))
        threading.Thread(target=t2_srv.serve_forever, daemon=True).start()
        t2_base = f"http://127.0.0.1:{t2_srv.server_address[1]}"
        try:
            # Happy path proxies + verifies signed v2 assertion + emits no-store
            st_ok, h_ok, b_ok = _http_req(t2_base, "/api/artifacts/workload-placement?focus=cost", headers=hdr_ok)
            self.assertEqual(st_ok, 200)
            self.assertEqual(h_ok.get("cache-control"), "no-store")
            self.assertEqual(json.loads(b_ok.decode("utf-8"))["schemaVersion"], "workload-placement/v1")
            self.assertEqual(captured_assertions[-1]["oid"], _OP_UUID)

            for bad_mode in ("500", "oversized", "bad-schema", "bad-envelope"):
                mode_box["mode"] = bad_mode
                st_b, h_b, raw_b = _http_req(t2_base, "/api/artifacts/workload-placement", headers=hdr_ok)
                self.assertEqual(st_b, 502, bad_mode)
                self.assertEqual(h_b.get("cache-control"), "no-store", bad_mode)
                self.assertEqual(json.loads(raw_b.decode("utf-8"))["error"], "tier2-placement-unavailable", bad_mode)

            # Timeout failure -> 502 + no-store
            with mock.patch.object(t2_state, "_agent_api_raw_request", side_effect=TimeoutError("upstream timed out")):
                st_to, h_to, raw_to = _http_req(t2_base, "/api/artifacts/workload-placement", headers=hdr_ok)
                self.assertEqual(st_to, 502)
                self.assertEqual(h_to.get("cache-control"), "no-store")
                self.assertEqual(json.loads(raw_to.decode("utf-8"))["error"], "tier2-placement-unavailable")
        finally:
            t2_srv.shutdown()
            t2_srv.server_close()
            up_srv.shutdown()
            up_srv.server_close()

    def test_agent_api_workload_placement_auth_kill_switch_and_flag(self) -> None:
        saved_modules = startup_helpers._install_stubs()
        saved_main = sys.modules.pop("main", None)
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "AZURE_TENANT_ID": _TENANT_UUID,
                "BLUEPRINT_APP_ID": "blueprint-test",
                "UAMI_CLIENT_ID": "uami-test",
                "MCP_APP_ID": _APP_UUID,
                "MCP_URL": "https://mcp.example.invalid",
                "OPERATOR_OID": _OP_UUID,
                "BUDDY_CALLER_OID": _BUDDY_UAMI_OID,
                "AVD_INTERNAL_SIGNING_KEY": _BUDDY_KEY,
                "AVD_INTERNAL_SIGNING_KID": "k1",
                "MODEL_PROVIDER": "anthropic",
                "MODEL_PRICES_FILE": str(ROOT / "governance" / "model-prices.yml"),
                "AVD_VAULT_DIR": tmp,
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("AVD_WORKLOAD_PLACEMENT", None)
                main_mod = __import__("main")
                try:
                    class _FakeReq:
                        def __init__(self, *, headers: dict[str, str], query_params: dict[str, str] | None = None) -> None:
                            self.method = "GET"
                            self.url = type("_U", (), {"path": "/api/artifacts/workload-placement", "query": ""})()
                            self.headers = dict(headers)
                            self.query_params = dict(query_params or {})
                            self.path_params: dict[str, str] = {}
                            self.state = type("_S", (), {})()

                        async def body(self) -> bytes:
                            return b""

                    buddy_claims = {"oid": _BUDDY_UAMI_OID, "idtyp": "app"}
                    stranger_claims = {"oid": _syn_uuid("stranger"), "idtyp": "app"}
                    assertion = operator_assertion.sign_assertion(
                        signing_key=_BUDDY_KEY,
                        kid="k1",
                        tid=_TENANT_UUID,
                        oid=_OP_UUID,
                        method="GET",
                        path="/api/artifacts/workload-placement",
                        idempotency_key="",
                        body=b"",
                        caller_class="person",
                    )
                    signed_req = _FakeReq(headers={operator_assertion.ASSERTION_HEADER: assertion})

                    endpoint = main_mod.guarded(main_mod.workload_placement, allow_buddy=True, require_assertion=True)

                    # Bad JWT -> 401
                    with mock.patch.object(main_mod, "verified_claims", return_value=stranger_claims):
                        r_unauth = asyncio.run(endpoint(signed_req))
                        self.assertEqual(r_unauth.status_code, 401)

                    with mock.patch.object(main_mod, "verified_claims", return_value=buddy_claims):
                        # Missing v2 assertion -> 401
                        r_no_sig = asyncio.run(endpoint(_FakeReq(headers={})))
                        self.assertEqual(r_no_sig.status_code, 401)

                        # Valid JWT + v2 HMAC + run -> 200 + Cache-Control: no-store
                        with mock.patch.object(main_mod, "authoritative_kill_switch_check", return_value="run"):
                            r_ok = asyncio.run(endpoint(signed_req))
                            self.assertEqual(r_ok.status_code, 200)
                            self.assertEqual(r_ok.headers.get("Cache-Control"), "no-store")
                            body = r_ok.body if isinstance(r_ok.body, dict) else json.loads(r_ok.body)
                            self.assertEqual(body["schemaVersion"], "workload-placement/v1")

                        # halt-all -> 503 + Cache-Control: no-store
                        with mock.patch.object(main_mod, "authoritative_kill_switch_check", return_value="halt-all"):
                            r_all = asyncio.run(endpoint(_FakeReq(headers={
                                operator_assertion.ASSERTION_HEADER: operator_assertion.sign_assertion(
                                    signing_key=_BUDDY_KEY,
                                    kid="k1",
                                    tid=_TENANT_UUID,
                                    oid=_OP_UUID,
                                    method="GET",
                                    path="/api/artifacts/workload-placement",
                                    idempotency_key="",
                                    body=b"",
                                    caller_class="person",
                                )
                            })))
                            self.assertEqual(r_all.status_code, 503)
                            self.assertEqual(r_all.headers.get("Cache-Control"), "no-store")

                        # AVD_WORKLOAD_PLACEMENT=0 -> 404 + Cache-Control: no-store
                        with mock.patch.dict(os.environ, {"AVD_WORKLOAD_PLACEMENT": "0"}):
                            r_off = asyncio.run(endpoint(_FakeReq(headers={
                                operator_assertion.ASSERTION_HEADER: operator_assertion.sign_assertion(
                                    signing_key=_BUDDY_KEY,
                                    kid="k1",
                                    tid=_TENANT_UUID,
                                    oid=_OP_UUID,
                                    method="GET",
                                    path="/api/artifacts/workload-placement",
                                    idempotency_key="",
                                    body=b"",
                                    caller_class="person",
                                )
                            })))
                            self.assertEqual(r_off.status_code, 404)
                            self.assertEqual(r_off.headers.get("Cache-Control"), "no-store")
                finally:
                    sys.modules.pop("main", None)
                    if saved_main is not None:
                        sys.modules["main"] = saved_main
                    startup_helpers._restore_stubs(saved_modules)


class G7ZeroJsMcpAppCspAndXssTests(unittest.TestCase):
    def test_placement_mcp_app_csp_retention_and_xss_escaping(self) -> None:
        directives = [d.strip() for d in mcp_apps.MCP_APP_CSP.split(";") if d.strip()]
        self.assertEqual(len(directives), 10)
        for expected in (
            "default-src 'none'",
            "style-src 'none'",
            "script-src 'none'",
            "img-src 'none'",
            "font-src 'none'",
            "connect-src 'none'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ):
            self.assertIn(expected, directives)

        sample = mcp_apps.build_sample_mcp_app_envelope("placement")
        res = mcp_apps.render_mcp_app_resource("placement", envelope=sample)
        self.assertEqual(res["mimeType"], "text/html;profile=mcp-app")
        self.assertEqual(res["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})
        self.assertNotIn("sandbox", res)
        self.assertIn("Desktop retention notice:", res["text"])
        self.assertIn("zero approve buttons", res["text"].lower())

        # Fuzz XSS vectors inside rendered placement fields
        xss_env = copy.deepcopy(sample)
        xss_env["payload"]["aiBudgetNote"] = '<script>alert(1)</script> style="color:red" <foreignObject>x</foreignObject>'
        xss_env["payload"]["uxGateSummary"] = {
            "blockedCohortCount": 1,
            "reasons": ["javascript:alert(1)", "data:text/html,<script>1</script>", "onload=alert(1)"],
        }
        xss_env["payload"]["plan"]["cohorts"] = [
            {
                "cohortId": "<img src=x onerror=alert(1)>",
                "personaId": "knowledge-worker",
                "userCount": 25,
                "recommendation": {"primaryCandidateId": "avd-pooled", "rationale": "ok"},
                "candidates": [
                    {
                        "candidateId": "avd-pooled",
                        "target": "avd-pooled",
                        "isParetoOptimal": True,
                        "status": "priced",
                        "opsOverheadTier": "azure-iaas-managed",
                        "recurringMonthlyTco": {"totalUsd": 500.0},
                    }
                ],
                "eliminatedTargets": [
                    {
                        "target": "win365-enterprise",
                        "stage": "ux-gate",
                        "ruleId": '<svg onload="alert(2)">',
                        "citationId": "ref:win365#1",
                        "reason": "onclick=alert(3)",
                    }
                ],
            }
        ]
        rendered = mcp_apps.render_mcp_app_resource("placement", envelope=xss_env)["text"]
        low = rendered.lower()
        for forbidden in ("<script", "<style", 'style="', "<foreignobject", "<form", "<button", "<img", "<svg"):
            self.assertNotIn(forbidden, low)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertIn("style=&quot;color:red&quot;", rendered)

        auditor = _HtmlSecurityAuditor()
        auditor.feed(rendered)
        auditor.close()
        for tag, attrs in auditor.tags:
            self.assertNotIn(tag, {"script", "style", "form", "button", "foreignobject", "img", "a", "svg"})
            self.assertNotIn("style", attrs)
            for attr_name, attr_val in attrs.items():
                self.assertFalse(attr_name.startswith("on"), f"Event handler attribute {attr_name!r} leaked")
                if attr_val is not None:
                    self.assertNotIn("javascript:", attr_val.lower())
                    self.assertNotIn("data:text/html", attr_val.lower())


class G8SlashRouterAndFeatureFlagTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.sw = self.tmp / "switch.flag"
        self.sw.write_text("run", encoding="utf-8")
        self.state = buddy_server.BuddyState(
            require_easy_auth=False,
            sim_mode=True,
            switch_file=self.sw,
        )
        self.state.mcp_core.workload_clock = lambda: _PRICED_AT_DT
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._tmp.cleanup()

    def test_zero_token_slash_routing_and_bounded_kv_validation(self) -> None:
        # /budget routes to posture with AI spend cap summary at 0 tokens
        st_b, _, raw_b = _http_req(
            self.base, "/api/turns", method="POST", body={"question": "/budget", "idempotencyKey": "b1"}
        )
        self.assertEqual(st_b, 200)
        turn_b = json.loads(raw_b.decode("utf-8"))["turn"]
        self.assertEqual(turn_b["tokenCost"], 0)
        self.assertEqual(turn_b["artifactTab"], "posture")
        self.assertIn("Binding cap remaining", turn_b["answer"])

        # /rightsize, /cost, /place route to placement at 0 tokens; /cost includes aiBudgetNote
        for cmd, idx in (("/rightsize", 1), ("/cost", 2), ("/place", 3)):
            st_c, _, raw_c = _http_req(
                self.base,
                "/api/turns",
                method="POST",
                body={"question": f"{cmd} personaId=developer userCount=40 region=centralus", "idempotencyKey": f"p{idx}"},
            )
            self.assertEqual(st_c, 200, cmd)
            turn_c = json.loads(raw_c.decode("utf-8"))["turn"]
            self.assertEqual(turn_c["tokenCost"], 0, cmd)
            self.assertEqual(turn_c["stage"], 1, cmd)
            self.assertEqual(turn_c["artifactTab"], "placement", cmd)
            if cmd == "/cost":
                self.assertIn("/budget", turn_c["answer"])
                self.assertIn("/budget", turn_c["placement"]["payload"]["aiBudgetNote"])

        # Malformed key=value / URL / path / duplicate / override args rejected cleanly
        for bad_line in (
            "/rightsize userCount=10 userCount=20",
            "/rightsize url=https://evil.example",
            "/rightsize path=../secret.json",
            "/rightsize vmRates=1.23",
            "/rightsize overrides=yes",
            "/rightsize peakConcurrencyPct=NaN",
            "/rightsize region=central\u202eus",
        ):
            with self.subTest(bad_line=bad_line), self.assertRaises((ValueError, contracts.InputValidationError)):
                assistant_router.parse_workload_slash_args(bad_line)

    def test_feature_flag_zero_disables_all_workload_placement_surfaces(self) -> None:
        with mock.patch.dict(os.environ, {"AVD_WORKLOAD_PLACEMENT": "0"}):
            # 1. MCP list_tools / call_tool / list_resources / read_resource hide & disable placement
            listed_names = {t["name"] for t in self.state.mcp_core.list_tools()}
            self.assertEqual(len(listed_names), 11)
            self.assertNotIn("avd_workload_model", listed_names)
            with self.assertRaises(tools.ToolExecutionError) as exc_tool:
                self.state.mcp_core.call_tool("avd_workload_model", _valid_intake_args())
            self.assertEqual(exc_tool.exception.code, -32002)

            res_uris = {r["uri"] for r in self.state.mcp_core.list_resources()}
            self.assertNotIn("ui://avd-workbench/placement", res_uris)
            with self.assertRaises(tools.ToolExecutionError) as exc_res:
                self.state.mcp_core.read_resource("ui://avd-workbench/placement")
            self.assertEqual(exc_res.exception.code, -32002)

            # 2. /api/status reports workloadPlacementEnabled=false
            st_s, _, raw_s = _http_req(self.base, "/api/status")
            self.assertEqual(st_s, 200)
            self.assertIs(json.loads(raw_s.decode("utf-8"))["workloadPlacementEnabled"], False)

            # 3. GET /api/artifacts/workload-placement returns 404 + no-store
            st_a, hdrs_a, raw_a = _http_req(self.base, "/api/artifacts/workload-placement")
            self.assertEqual(st_a, 404)
            self.assertEqual(hdrs_a.get("cache-control"), "no-store")
            self.assertEqual(json.loads(raw_a.decode("utf-8"))["error"], "workload-placement-disabled")

            # 4. /rightsize & /place report disabled (posture); /cost falls back to /budget
            st_r, _, raw_r = _http_req(
                self.base, "/api/turns", method="POST", body={"question": "/rightsize", "idempotencyKey": "off-r"}
            )
            self.assertEqual(st_r, 200)
            turn_r = json.loads(raw_r.decode("utf-8"))["turn"]
            self.assertEqual(turn_r["artifactTab"], "posture")
            self.assertIn("disabled", turn_r["answer"].lower())

            st_c, _, raw_c = _http_req(
                self.base, "/api/turns", method="POST", body={"question": "/cost", "idempotencyKey": "off-c"}
            )
            self.assertEqual(st_c, 200)
            turn_c = json.loads(raw_c.decode("utf-8"))["turn"]
            self.assertEqual(turn_c["artifactTab"], "posture")
            self.assertIn("Binding cap remaining", turn_c["answer"])

    def test_workbench_js_placement_disable_and_hosted_fail_closed(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeNode(tag) {
  return {
    tagName: tag, className: "", textContent: "", value: "", hidden: false, open: false,
    children: [], attrs: {}, listeners: {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); },
      toggle(c, f) { if (f === undefined ? !this._s.has(c) : f) this._s.add(c); else this._s.delete(c); },
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] || ""; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    appendChild(c) { this.children.push(c); return c; },
    replaceChildren(...items) { this.children = items; },
    focus() {}, scrollIntoView() {},
  };
}
function collectText(n) {
  if (!n) return "";
  let s = n.textContent || "";
  for (const c of n.children || []) s += " " + collectText(c);
  return s;
}
const byId = {};
for (const id of [
  "wb-mission-body", "wb-attention-strip", "wb-inbox-list", "wb-plan-body",
  "wb-evidence-body", "wb-posture-body", "wb-placement-body", "composer-input",
  "tab-mission", "panel-mission", "tab-placement", "panel-placement",
  "artifact-pane", "wb-artifacts-toggle"
]) byId[id] = makeNode("div");
const tabs = ["posture", "mission", "plan", "evidence", "deploy", "benchmark", "placement"].map((t) => {
  const b = makeNode("button");
  b.setAttribute("data-tab", t);
  b.setAttribute("aria-selected", t === "posture" ? "true" : "false");
  return b;
});
const fxCtx = { window: {} };
fxCtx.globalThis = fxCtx;
vm.runInNewContext(fs.readFileSync("buddy/app/fixtures.js", "utf8"), fxCtx);
const wbCtx = {
  URL, URLSearchParams, Set, Map, Object, Array, Number, String, Boolean, Math, JSON,
  console, setTimeout, clearTimeout,
  HTMLButtonElement: { prototype: {} }, HTMLDialogElement: { prototype: {} },
  AVD_BUDDY_FIXTURES: fxCtx.window.AVD_BUDDY_FIXTURES,
  window: { location: { search: "" } },
  fetch: async () => ({ ok: false, status: 502, json: async () => ({ error: "tier2-placement-unavailable" }) }),
  document: {
    getElementById(id) {
      if (byId[id]) return byId[id];
      for (const root of Object.values(byId)) {
        const hit = (function find(n) {
          if (!n) return null;
          if (n.id === id) return n;
          for (const c of n.children || []) { const r = find(c); if (r) return r; }
          return null;
        })(root);
        if (hit) return hit;
      }
      return null;
    },
    querySelectorAll(sel) {
      if (sel === "[data-tab]") return tabs;
      if (sel === "[data-focus]") return [];
      return [];
    },
    createElement(tag) { return makeNode(tag); },
    createElementNS(_ns, tag) { return makeNode(tag); },
    createTextNode(t) { return { textContent: String(t), children: [] }; },
    addEventListener() {},
  },
};
wbCtx.globalThis = wbCtx;
vm.runInNewContext(fs.readFileSync("buddy/app/workbench.js", "utf8"), wbCtx);
const bridge = wbCtx.window.AVDWorkbenchBridge;
const api = wbCtx.window.AvdWorkbench;
bridge.onStatusUpdate({ runtimeTier: "hosted", workloadPlacementEnabled: true, missionOverviewEnabled: true });
bridge.onMissionUpdate(fxCtx.window.AVD_BUDDY_FIXTURES.DEMO_MISSION_OVERVIEW);
const badge = byId["wb-mission-body"].children.flatMap(function walk(n) {
  return [n, ...(n.children || []).flatMap(walk)];
}).find((n) => n && n.id === "wb-mission-placement-badge");
assert(badge, "Expected mission drill-down placement badge");
assert.strictEqual(badge.hidden, false);

// Hosted Tier 2 failure never falls back to DEMO_ARTIFACTS.placement
(async () => {
  await api.loadArtifact("placement", { force: true });
  const text = collectText(byId["wb-placement-body"]);
  assert(text.toLowerCase().includes("unavailable"), "Expected fail-closed unavailable card, got: " + text);
  assert(!text.includes("knowledge-worker"), "Demo fixture must not leak on Tier 2 failure");

  // AVD_WORKLOAD_PLACEMENT=0 hides Placement tab, panel, and mission badge
  bridge.onStatusUpdate({ runtimeTier: "hosted", workloadPlacementEnabled: false, missionOverviewEnabled: true });
  assert.strictEqual(byId["tab-placement"].hidden, true);
  assert.strictEqual(byId["panel-placement"].hidden, true);
  assert.strictEqual(badge.hidden, true);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run([node_bin, "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class G9BundleBudgetAndFixtureValidationTests(unittest.TestCase):
    def test_build_artifacts_verify_budgets_and_demo_fixture_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = build_artifacts.build_artifacts(Path(tmp) / "dist", verify=True)
        budgets = report["swa"]["budgets"]
        self.assertLessEqual(budgets["zoneBJsGz"], 60 * 1024)
        self.assertLessEqual(budgets["deployJsGz"], 96 * 1024)
        self.assertLessEqual(budgets["assessJsGz"], 80 * 1024)
        self.assertLessEqual(budgets["statusJsGz"], 80 * 1024)
        self.assertLessEqual(budgets["totalPathsGz"], 400 * 1024)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        proc = subprocess.run(
            [
                node_bin,
                "-e",
                (
                    'const fs=require("fs"),vm=require("vm");'
                    'const ctx={window:{}};ctx.globalThis=ctx;'
                    'vm.runInNewContext(fs.readFileSync("buddy/app/fixtures.js","utf8"),ctx);'
                    'console.log(JSON.stringify(ctx.window.AVD_BUDDY_FIXTURES));'
                ),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        fx = json.loads(proc.stdout)
        self.assertIs(fx["INITIAL_STATUS"]["workloadPlacementEnabled"], True)
        registry = contracts.ArtifactSchemaRegistry(ROOT)
        registry.validate_envelope(fx["DEMO_WORKLOAD_PLACEMENT"])

        # Also check that total gzipped JS in buddy/app meets 60 KiB cap
        app_dir = ROOT / "buddy/app"
        zb_gz = sum(
            len(gzip.compress((app_dir / f).read_bytes(), mtime=0))
            for f in ("app.js", "workbench.js", "fixtures.js", "sw.js")
        )
        self.assertLessEqual(zb_gz, 60 * 1024)


class G10Gate2RegressionTests(unittest.TestCase):
    def test_allowlisted_catalog_meter_ids_preserved_and_arbitrary_fqdn_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sw = Path(tmp) / "switch.flag"
            sw.write_text("run", encoding="utf-8")
            core = tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                switch_file=sw,
                egress_mode="redacted",
                workload_clock=lambda: _PRICED_AT_DT,
            )
            res = core.call_tool(
                "avd_workload_model",
                _valid_intake_args(
                    cloudEnvironment="dod",
                    region="usgovvirginia",
                    forPreset="ent_full_q4_e5_anf",
                ),
            )
            env = res["structuredContent"]
            core.schemas.validate_envelope(env)
            plan = env["payload"]["plan"]
            unknown_meters = plan["tcoDisclosure"]["unknownMeters"]
            self.assertIn("anf.standard", unknown_meters)
            self.assertNotIn("<redacted-host>", unknown_meters)

            # Check windows365.enterprise meter ID preservation in costBreakdown.computeMeterName vs FQDN scrubbing
            comm_env = core.call_tool(
                "avd_workload_model",
                _valid_intake_args(cloudEnvironment="commercial", region="centralus"),
            )["structuredContent"]
            core.schemas.validate_envelope(comm_env)
            w365_cands = [
                c
                for c in comm_env["payload"]["plan"]["cohorts"][0]["candidates"]
                if c.get("target") == "win365-enterprise"
            ]
            self.assertTrue(w365_cands, "Expected win365-enterprise candidate in commercial intake")
            self.assertEqual(w365_cands[0]["costBreakdown"]["computeMeterName"], "windows365.enterprise")

            raw_payload = copy.deepcopy(comm_env["payload"])
            raw_payload["plan"]["tcoDisclosure"]["unknownMeters"] = ["anf.standard", "evil.contoso.com"]
            cand = raw_payload["plan"]["cohorts"][0]["candidates"][0]
            cand["costBreakdown"]["computeMeterName"] = "evil.contoso.com"
            final_env = workload_placement._finalize_placement_envelope(
                raw_payload,
                egress=core.egress,
                schemas=core.schemas,
                provenance=[{"source": "test", "ref": "dod:usgovvirginia", "sha256Prefix": "0" * 16}],
                runtime_tier="local",
                artifact_id="art-wp-g10reg01",
            )
            final_plan = final_env["payload"]["plan"]
            self.assertEqual(final_plan["tcoDisclosure"]["unknownMeters"], ["anf.standard", "<redacted-host>"])
            final_cands = final_plan["cohorts"][0]["candidates"]
            self.assertEqual(final_cands[0]["costBreakdown"]["computeMeterName"], "<redacted-host>")
            final_w365 = [c for c in final_cands if c.get("target") == "win365-enterprise"]
            self.assertEqual(final_w365[0]["costBreakdown"]["computeMeterName"], "windows365.enterprise")

    def test_post_nfc_duplicate_json_keys_in_estate_plan_return_400_not_500(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            vault = tmp_path / "vault"
            vault.mkdir()
            sw = tmp_path / "switch.flag"
            sw.write_text("run", encoding="utf-8")
            # Post-NFC duplicate keys: "e\u0301" and "\u00e9" both normalize to "\u00e9"
            (vault / "workload-plan.json").write_text('{"e\\u0301": 1, "\\u00e9": 2}', encoding="utf-8")

            core = tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                vault_dir=vault,
                switch_file=sw,
                egress_mode="redacted",
                workload_clock=lambda: _PRICED_AT_DT,
            )
            with self.assertRaises(contracts.InputValidationError):
                core.call_tool("avd_workload_model", {"mode": "estate"})

            rpc = server.handle_jsonrpc_message(
                core,
                {"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "avd_workload_model", "arguments": {"mode": "estate"}}},
            )
            self.assertEqual(rpc["error"]["code"], -32602)

            # agent_api GET /api/artifacts/workload-placement returns HTTP 400 (never 500) with Cache-Control: no-store
            saved_modules = startup_helpers._install_stubs()
            saved_main = sys.modules.pop("main", None)
            env = {
                "AZURE_TENANT_ID": _TENANT_UUID,
                "BLUEPRINT_APP_ID": "blueprint-test",
                "UAMI_CLIENT_ID": "uami-test",
                "MCP_APP_ID": _APP_UUID,
                "MCP_URL": "https://mcp.example.invalid",
                "OPERATOR_OID": _OP_UUID,
                "BUDDY_CALLER_OID": _BUDDY_UAMI_OID,
                "AVD_INTERNAL_SIGNING_KEY": _BUDDY_KEY,
                "AVD_INTERNAL_SIGNING_KID": "k1",
                "MODEL_PROVIDER": "anthropic",
                "MODEL_PRICES_FILE": str(ROOT / "governance" / "model-prices.yml"),
                "AVD_VAULT_DIR": str(vault),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("AVD_WORKLOAD_PLACEMENT", None)
                main_mod = __import__("main")
                try:
                    class _FakeReq:
                        def __init__(self, headers: dict[str, str]) -> None:
                            self.method = "GET"
                            self.url = type("_U", (), {"path": "/api/artifacts/workload-placement", "query": ""})()
                            self.headers = dict(headers)
                            self.query_params: dict[str, str] = {}
                            self.path_params: dict[str, str] = {}
                            self.state = type("_S", (), {})()

                        async def body(self) -> bytes:
                            return b""

                    assertion = operator_assertion.sign_assertion(
                        signing_key=_BUDDY_KEY,
                        kid="k1",
                        tid=_TENANT_UUID,
                        oid=_OP_UUID,
                        method="GET",
                        path="/api/artifacts/workload-placement",
                        idempotency_key="",
                        body=b"",
                        caller_class="person",
                    )
                    endpoint = main_mod.guarded(
                        main_mod.workload_placement, allow_buddy=True, require_assertion=True, no_store=True
                    )
                    with (
                        mock.patch.object(main_mod, "verified_claims", return_value={"oid": _BUDDY_UAMI_OID, "idtyp": "app"}),
                        mock.patch.object(main_mod, "authoritative_kill_switch_check", return_value="run"),
                    ):
                        resp = asyncio.run(endpoint(_FakeReq({operator_assertion.ASSERTION_HEADER: assertion})))
                    self.assertEqual(resp.status_code, 400)
                    self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
                    body = resp.body if isinstance(resp.body, dict) else json.loads(resp.body)
                    self.assertEqual(body["error"], "invalid-workload-input")
                finally:
                    sys.modules.pop("main", None)
                    if saved_main is not None:
                        sys.modules["main"] = saved_main
                    startup_helpers._restore_stubs(saved_modules)

    def test_agent_api_guarded_no_store_on_401_and_503(self) -> None:
        saved_modules = startup_helpers._install_stubs()
        saved_main = sys.modules.pop("main", None)
        env = {
            "AZURE_TENANT_ID": _TENANT_UUID,
            "BLUEPRINT_APP_ID": "blueprint-test",
            "UAMI_CLIENT_ID": "uami-test",
            "MCP_APP_ID": _APP_UUID,
            "MCP_URL": "https://mcp.example.invalid",
            "OPERATOR_OID": _OP_UUID,
            "BUDDY_CALLER_OID": _BUDDY_UAMI_OID,
            "AVD_INTERNAL_SIGNING_KEY": _BUDDY_KEY,
            "AVD_INTERNAL_SIGNING_KID": "k1",
            "MODEL_PROVIDER": "anthropic",
            "MODEL_PRICES_FILE": str(ROOT / "governance" / "model-prices.yml"),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            main_mod = __import__("main")
            try:
                class _FakeReq:
                    def __init__(self, headers: dict[str, str]) -> None:
                        self.method = "GET"
                        self.url = type("_U", (), {"path": "/api/artifacts/workload-placement", "query": ""})()
                        self.headers = dict(headers)
                        self.query_params: dict[str, str] = {}
                        self.path_params: dict[str, str] = {}
                        self.state = type("_S", (), {})()

                    async def body(self) -> bytes:
                        return b""

                endpoint = main_mod.guarded(
                    main_mod.workload_placement, allow_buddy=True, require_assertion=True, no_store=True
                )

                # 1. Missing / invalid Bearer JWT -> 401 + Cache-Control: no-store
                with mock.patch.object(main_mod, "verified_claims", side_effect=PermissionError("no bearer token")):
                    r_no_jwt = asyncio.run(endpoint(_FakeReq({})))
                self.assertEqual(r_no_jwt.status_code, 401)
                self.assertEqual(r_no_jwt.headers.get("Cache-Control"), "no-store")

                # 2. Missing / invalid X-Avd-Operator-Assertion -> 401 + Cache-Control: no-store
                with mock.patch.object(main_mod, "verified_claims", return_value={"oid": _BUDDY_UAMI_OID, "idtyp": "app"}):
                    r_no_assert = asyncio.run(endpoint(_FakeReq({})))
                    self.assertEqual(r_no_assert.status_code, 401)
                    self.assertEqual(r_no_assert.headers.get("Cache-Control"), "no-store")

                    r_bad_assert = asyncio.run(endpoint(_FakeReq({operator_assertion.ASSERTION_HEADER: "v2.invalid"})))
                    self.assertEqual(r_bad_assert.status_code, 401)
                    self.assertEqual(r_bad_assert.headers.get("Cache-Control"), "no-store")

                    # 3. Assertion verification backend exception -> 503 + Cache-Control: no-store
                    with mock.patch.object(main_mod, "_verify_operator_assertion", side_effect=RuntimeError("boom")):
                        r_backend = asyncio.run(endpoint(_FakeReq({})))
                    self.assertEqual(r_backend.status_code, 503)
                    self.assertEqual(r_backend.headers.get("Cache-Control"), "no-store")

                # 4. Hosted config invalid -> 503 + Cache-Control: no-store
                with mock.patch.object(main_mod, "validate_hosted_config", return_value=["missing-cfg"]):
                    r_cfg = asyncio.run(endpoint(_FakeReq({})))
                self.assertEqual(r_cfg.status_code, 503)
                self.assertEqual(r_cfg.headers.get("Cache-Control"), "no-store")
            finally:
                sys.modules.pop("main", None)
                if saved_main is not None:
                    sys.modules["main"] = saved_main
                startup_helpers._restore_stubs(saved_modules)

    def test_workbench_ui_skip_load_pre_status_fail_closed_and_cmd_palette_hiding(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeNode(tag) {
  return {
    tagName: tag, id: "", className: "", textContent: "", value: "", hidden: false, open: false,
    children: [], attrs: {}, listeners: {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); },
      toggle(c, f) { if (f === undefined ? !this._s.has(c) : f) this._s.add(c); else this._s.delete(c); },
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] || ""; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    appendChild(c) { this.children.push(c); return c; },
    replaceChildren(...items) { this.children = items; },
    focus() {}, scrollIntoView() {},
  };
}
function collectText(n) {
  if (!n) return "";
  let s = n.textContent || "";
  for (const c of n.children || []) s += " " + collectText(c);
  return s;
}

const byId = {};
for (const id of [
  "wb-mission-body", "wb-attention-strip", "wb-inbox-list", "wb-plan-body",
  "wb-evidence-body", "wb-posture-body", "wb-placement-body", "composer-input",
  "tab-mission", "panel-mission", "tab-placement", "panel-placement",
  "artifact-pane", "wb-artifacts-toggle"
]) byId[id] = makeNode("div");

const tabs = ["posture", "mission", "plan", "evidence", "deploy", "benchmark", "placement"].map((t) => {
  const b = makeNode("button");
  b.setAttribute("data-tab", t);
  b.setAttribute("aria-selected", t === "posture" ? "true" : "false");
  return b;
});

const cmdItems = ["artifact:posture", "artifact:placement", "slash:/rightsize", "slash:/place"].map((cmd) => {
  const ci = makeNode("button");
  ci.className = "wb-cmd-item";
  ci.setAttribute("data-cmd", cmd);
  ci.textContent = cmd;
  return ci;
});

const fxCtx = { window: {} };
fxCtx.globalThis = fxCtx;
vm.runInNewContext(fs.readFileSync("buddy/app/fixtures.js", "utf8"), fxCtx);

const fetchUrls = [];
const wbCtx = {
  URL, URLSearchParams, Set, Map, Object, Array, Number, String, Boolean, Math, JSON,
  console, setTimeout, clearTimeout,
  HTMLButtonElement: { prototype: {} }, HTMLDialogElement: { prototype: {} },
  AVD_BUDDY_FIXTURES: fxCtx.window.AVD_BUDDY_FIXTURES,
  window: { location: { search: "" } },
  fetch: async (url) => {
    fetchUrls.push(String(url));
    return { ok: false, status: 502, json: async () => ({ error: "tier2-placement-unavailable" }) };
  },
  document: {
    getElementById(id) { return byId[id] || null; },
    querySelector(sel) {
      const m = sel.match(/^\.wb-cmd-item\[data-cmd="([^"]+)"\]$/);
      if (m) return cmdItems.find((ci) => ci.getAttribute("data-cmd") === m[1]) || null;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === "[data-tab]") return tabs;
      if (sel === ".wb-cmd-item") return cmdItems;
      return [];
    },
    createElement(tag) { return makeNode(tag); },
    createElementNS(_ns, tag) { return makeNode(tag); },
    createTextNode(t) { return { textContent: String(t), children: [] }; },
    addEventListener() {},
  },
};
wbCtx.globalThis = wbCtx;
vm.runInNewContext(fs.readFileSync("buddy/app/workbench.js", "utf8"), wbCtx);

const appSrc = fs.readFileSync("buddy/app/app.js", "utf8");
const m = appSrc.match(/function forwardTurnArtifact\(turnResult\)\s*\{[\s\S]*?\n  \}/);
assert(m, "forwardTurnArtifact not found in buddy/app/app.js");
const forwardTurnArtifact = vm.runInNewContext(m[0] + "\nforwardTurnArtifact;", {
  window: wbCtx.window,
  Boolean,
});

const bridge = wbCtx.window.AVDWorkbenchBridge;
const api = wbCtx.window.AvdWorkbench;

(async () => {
  // 5. Before onStatusUpdate resolves (non-?sim=1): selectTab("placement") fails closed on 502, never demo fallback
  api.selectTab("placement", { openPane: true });
  await new Promise((r) => setTimeout(r, 10));
  assert(fetchUrls.includes("/api/artifacts/workload-placement"), "Expected fetch before onStatusUpdate");
  const preText = collectText(byId["wb-placement-body"]);
  assert(preText.toLowerCase().includes("unavailable"), "Expected fail-closed message, got: " + preText);
  assert(!preText.includes("knowledge-worker"), "Must not fall back to DEMO_ARTIFACTS.placement before onStatusUpdate");

  // 4. Live turn forwardTurnArtifact with placement sets skipLoad: true (no overwriting fetch)
  fetchUrls.length = 0;
  const customPlacement = JSON.parse(JSON.stringify(fxCtx.window.AVD_BUDDY_FIXTURES.DEMO_WORKLOAD_PLACEMENT));
  customPlacement.payload.aiBudgetNote = "Custom live turn placement note.";
  forwardTurnArtifact({ artifactTab: "placement", placement: customPlacement });
  await new Promise((r) => setTimeout(r, 10));
  assert.strictEqual(fetchUrls.length, 0, "Expected skipLoad=true to suppress overwriting GET fetch");
  assert(collectText(byId["wb-placement-body"]).includes("Custom live turn placement note."));

  // 6. onStatusUpdate({ workloadPlacementEnabled: false }) hides .wb-cmd-item entries directly without filterItems()
  bridge.onStatusUpdate({ workloadPlacementEnabled: false });
  assert.strictEqual(cmdItems.find((c) => c.getAttribute("data-cmd") === "artifact:placement").hidden, true);
  assert.strictEqual(cmdItems.find((c) => c.getAttribute("data-cmd") === "slash:/rightsize").hidden, true);
  assert.strictEqual(cmdItems.find((c) => c.getAttribute("data-cmd") === "slash:/place").hidden, true);
  assert.strictEqual(cmdItems.find((c) => c.getAttribute("data-cmd") === "artifact:posture").hidden, false);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run([node_bin, "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)



if __name__ == "__main__":
    unittest.main()
