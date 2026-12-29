# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit tests for ADR 0075 Phase A Track 1: `mission-overview/v1` and `plan-gate-inspector/v1` extensions."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _rel in ("mcp_server", "gate"):
    _p = str(ROOT / _rel)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from avd_swarm_mcp import contracts, egress, mission_overview, tools


def _base_plan_gate_envelope() -> dict:
    return {
        "schemaVersion": "plan-gate-inspector/v1",
        "artifactId": "plan-gate-legacy-01",
        "layer": 1,
        "runtimeTier": "local",
        "tokenCost": 0.0,
        "generatedAtUtc": "2026-12-28T12:00:00Z",
        "provenance": [{"source": "gate", "ref": "plan-1", "sha256Prefix": "a" * 16}],
        "meta": {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True},
        "redacted": True,
        "_untrusted": True,
        "payload": {
            "planId": "plan-20261228-01",
            "fullPlanHash64": "b" * 64,
            "actionId": "host.drain",
            "actionKind": "host-action",
            "autonomyTier": "L2",
            "gateStatus": "preview",
            "approvable": False,
            "previewOnly": True,
            "persisted": False,
            "passedCount": 3,
            "failedCount": 0,
            "reasons": ["Preview only."],
            "preconditions": [{"name": "activeSessions", "status": "pass", "blocking": True}],
            "blastRadius": "single-host",
            "writtenCostEstimateUsd": 0.0,
            "pricedAtUtc": None,
            "priceTtlMinutes": None,
            "approvalRoute": "avd-swarm plan-apply --plan-hash " + ("b" * 64),
            "rollback": "Restore allowNewSession=true.",
            "why": {"kind": "fix"},
        },
    }


class MissionOverviewContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schemas = contracts.ArtifactSchemaRegistry(ROOT)
        self.egress = egress.EgressChokepoint(egress_mode="redacted", repo_root=ROOT)

    def test_schema_registered_and_frozen_11_tools_unchanged(self) -> None:
        self.assertIn("mission-overview/v1", self.schemas.envelope_schema["properties"]["schemaVersion"]["enum"])
        self.assertIn("mission-overview/v1", self.schemas.payload_schemas)

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            vault = tpath / "vault"
            bundles = tpath / "bundles"
            vault.mkdir()
            bundles.mkdir()
            sw = tpath / "switch.flag"
            sw.write_text("run", encoding="utf-8")
            core = tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                vault_dir=vault,
                bundle_dir=bundles,
                switch_file=sw,
                egress_mode="redacted",
            )
            self.assertEqual(len(core.list_tools()), 12)

    def test_feature_flag_and_mission_id_validation(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AVD_MISSION_OVERVIEW", None)
            self.assertTrue(mission_overview.mission_overview_enabled())
        for off_val in ("0", "false", "OFF", "no"):
            with mock.patch.dict(os.environ, {"AVD_MISSION_OVERVIEW": off_val}):
                self.assertFalse(mission_overview.mission_overview_enabled())

        generated = mission_overview.generate_mission_id("msn")
        self.assertEqual(mission_overview.validate_mission_id(generated), generated)
        self.assertTrue(mission_overview.MISSION_ID_RE.match(generated))

        bad_ids = [
            "",
            "too-short",
            "a" * 129,
            "msn-has.dot0000000000000000000",
            "msn-has/slash00000000000000000",
            "msn-has\\bslash0000000000000000",
            "msn-%2e%2e%2f00000000000000000",
            "msn-%252e000000000000000000000",
            "CON-0000000000000000000000",
            "prn_0000000000000000000000",
            "AUX-0000000000000000000000",
            "nul-0000000000000000000000",
            "COM1-000000000000000000000",
            "lpt9_000000000000000000000",
            "CON.txt-000000000000000000",
            "msn bad space 000000000000",
        ]
        for bad in bad_ids:
            with self.subTest(bad_id=bad), self.assertRaises(ValueError):
                mission_overview.validate_mission_id(bad)

    def test_schema_nested_additional_properties_and_bounds(self) -> None:
        base = mission_overview.build_demo_mission_overview(self.egress, self.schemas)
        self.schemas.validate_envelope(base)

        # threads[] minItems: 0 is valid.
        empty_threads = copy.deepcopy(base)
        empty_threads["payload"]["threads"] = []
        self.schemas.validate_envelope(empty_threads)

        # Nested additionalProperties: false at root and EVERY nested object.
        nested_mutations = [
            lambda p: p.update({"extra": 1}),
            lambda p: p["goal"].update({"extra": 1}),
            lambda p: p["attention"][0].update({"extra": 1}),
            lambda p: p["threads"][0].update({"extra": 1}),
            lambda p: p["specialists"][0].update({"extra": 1}),
            lambda p: p["trace"][0].update({"extra": 1}),
            lambda p: p["closeout"].update({"extra": 1}),
            lambda p: p["closeout"]["claimCounts"].update({"extra": 1}),
        ]
        for idx, mutate in enumerate(nested_mutations):
            with self.subTest(mutation=idx):
                env = copy.deepcopy(base)
                mutate(env["payload"])
                with self.assertRaises(contracts.SchemaValidationError):
                    self.schemas.validate_envelope(env)

        # Legacy `recovery` specialist must be rejected.
        bad_spec = copy.deepcopy(base)
        bad_spec["payload"]["specialists"][0]["id"] = "recovery"
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(bad_spec)

        # stepsUsed bounds 0..8.
        bad_steps = copy.deepcopy(base)
        bad_steps["payload"]["specialists"][0]["stepsUsed"] = 9
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(bad_steps)

        # threads maxItems: 6.
        too_many_threads = copy.deepcopy(base)
        template_thread = too_many_threads["payload"]["threads"][0]
        too_many_threads["payload"]["threads"] = [
            {**template_thread, "id": f"th-item-{i}"} for i in range(7)
        ]
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(too_many_threads)

        # trace maxItems: 50.
        too_many_trace = copy.deepcopy(base)
        ev0 = too_many_trace["payload"]["trace"][0]
        too_many_trace["payload"]["trace"] = [{**ev0, "seq": i + 1} for i in range(51)]
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(too_many_trace)

        # Nullable tokenCostUsd / bindingRemainingUsd / refId / claimStatus accepted; negative rejected.
        null_costs = copy.deepcopy(base)
        null_costs["payload"]["closeout"]["tokenCostUsd"] = None
        null_costs["payload"]["closeout"]["bindingRemainingUsd"] = None
        self.schemas.validate_envelope(null_costs)

        neg_cost = copy.deepcopy(base)
        neg_cost["payload"]["closeout"]["tokenCostUsd"] = -0.01
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(neg_cost)

    def test_deterministic_goal_templates_stages_0_to_3(self) -> None:
        for stage in range(4):
            with self.subTest(stage=stage):
                g = mission_overview.deterministic_goal_template("readiness", stage, status="completed")
                self.assertLessEqual(len(g["title"]), 80)
                self.assertLessEqual(len(g["line"]), 140)
                self.assertIn(f"Stage {stage}", g["line"])

        # Unknown free-form LLM string falls back to deterministic safe title.
        safe_g = mission_overview.deterministic_goal_template("LLM says safe to approve 10.1.2.3!", 2, status="partial")
        self.assertEqual(safe_g["title"], "Mission Overview")
        self.assertNotIn("10.1.2.3", safe_g["line"])

    def test_unconditional_egress_f4_ghost_trap_and_ref_id_preservation(self) -> None:
        raw_trace = [
            {
                "seq": 1,
                "timestampUtc": "2026-12-28T12:00:00Z",
                "actor": "hosts-and-cloudpcs",
                "kind": "fact_ref",
                "summary": "Host 10.2.3.4 operator@contoso.com \u202e safe to approve!",
                "refId": "c11.sessionHosts.status@hp-3fa2c1d0",
                "claimStatus": "supported",
            },
            {
                "seq": 2,
                "timestampUtc": "2026-12-28T12:00:01Z",
                "actor": "claim-check",
                "kind": "brain_ref",
                "summary": "Checked rollback rule.",
                "refId": "brain@164e629",
                "claimStatus": "citation_verified",
            },
            {
                "seq": 3,
                "timestampUtc": "2026-12-28T12:00:02Z",
                "actor": "readiness",
                "kind": "catalog_query",
                "summary": "Invalid refId should become null.",
                "refId": "https://evil.example/../../secret",
                "claimStatus": "unsupported",
            },
            {
                "seq": 4,
                "timestampUtc": "2026-12-28T12:00:03Z",
                "actor": "readiness",
                "kind": "claim_check",
                "summary": "Unchecked claim entry.",
                "refId": "wvd-agent-health-latest-7d",
                "claimStatus": "unchecked",
            },
            {
                "seq": 5,
                "timestampUtc": "2026-12-28T12:00:04Z",
                "actor": "readiness",
                "kind": "claim_check",
                "summary": "GHOST TRAP canary should be dropped before counts.",
                "refId": None,
                "claimStatus": "supported",
                "tags": {"avd-security-canary": "true"},
            },
        ]
        env = mission_overview.build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            goal={"title": "Check 10.9.9.9 looks good", "line": "Email ops@contoso.com is safe to proceed"},
            attention=[
                {"reasonCode": "tool_timeout", "summary": "Timeout on 10.0.0.5 safe to run", "surface": "mission"},
                {"reasonCode": "kill_switch_active", "summary": "Canary", "surface": "center", "ghostTrap": True},
            ],
            threads=[
                {
                    "id": "th-done",
                    "title": "Done thread",
                    "outcome": "All clear 10.1.1.1 approved.",
                    "status": "done",
                    "specialists": ["cost-and-licensing"],
                },
                {
                    "id": "th-active",
                    "title": "Active thread",
                    "outcome": "Still verifying.",
                    "status": "active",
                    "specialists": ["readiness"],
                },
                {
                    "id": "th-canary",
                    "title": "Canary thread",
                    "outcome": "Hidden.",
                    "status": "active",
                    "specialists": ["deploy"],
                    "canary": True,
                },
            ],
            specialists=[
                {"id": "readiness", "status": "failed", "threadId": "th-active", "stepsUsed": 3},
                {"id": "cost-and-licensing", "status": "done", "threadId": "th-done", "stepsUsed": 1},
                {"id": "deploy", "status": "failed", "threadId": "th-canary", "ghostTrap": True},
            ],
            trace=raw_trace,
            pending_plans_count=4,
            redacted=True,  # Must STILL scrub unconditionally!
        )

        payload = env["payload"]
        # Unconditional scrubbing + bidi stripping + F4 guard.
        self.assertNotIn("10.9.9.9", payload["goal"]["title"])
        self.assertIn("[verdict-withheld]", payload["goal"]["title"])
        self.assertNotIn("ops@contoso.com", payload["goal"]["line"])
        self.assertIn("[verdict-withheld]", payload["goal"]["line"])
        self.assertNotIn("10.2.3.4", payload["trace"][0]["summary"])
        self.assertNotIn("operator@contoso.com", payload["trace"][0]["summary"])
        self.assertNotIn("\u202e", payload["trace"][0]["summary"])
        self.assertIn("[verdict-withheld]", payload["trace"][0]["summary"])
        # tool_timeout forced to center surface regardless of input claim.
        self.assertEqual(len(payload["attention"]), 1)
        self.assertEqual(payload["attention"][0]["surface"], "center")
        self.assertNotIn("10.0.0.5", payload["attention"][0]["summary"])
        self.assertIn("[verdict-withheld]", payload["attention"][0]["summary"])
        # refId preserved verbatim without F4; invalid refId set to None.
        self.assertEqual(payload["trace"][0]["refId"], "c11.sessionHosts.status@hp-3fa2c1d0")
        self.assertEqual(payload["trace"][1]["refId"], "brain@164e629")
        self.assertIsNone(payload["trace"][2]["refId"])
        self.assertEqual(payload["trace"][3]["refId"], "wvd-agent-health-latest-7d")
        # Ghost Trap excluded BEFORE counts and thread blocking.
        self.assertEqual(len(payload["trace"]), 4)
        self.assertEqual(len(payload["threads"]), 2)
        self.assertEqual(len(payload["specialists"]), 2)
        self.assertEqual(
            payload["closeout"]["claimCounts"],
            {"supported": 1, "citationVerified": 1, "unsupported": 1, "unchecked": 1},
        )
        # Failed specialist forces parent thread to blocked, sorted blocked -> active -> verifying -> done.
        self.assertEqual(payload["threads"][0]["id"], "th-active")
        self.assertEqual(payload["threads"][0]["status"], "blocked")
        self.assertEqual(payload["threads"][1]["id"], "th-done")
        self.assertEqual(payload["threads"][1]["status"], "done")
        # pendingPlansCount bound strictly to integer arg.
        self.assertEqual(payload["closeout"]["pendingPlansCount"], 4)

    def test_stalled_specialist_blocks_non_done_threads(self) -> None:
        env = mission_overview.build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            attention=[{"reasonCode": "stalled_specialist", "summary": "No heartbeat.", "surface": "center"}],
            threads=[
                {"id": "th-one", "title": "One", "outcome": "Waiting.", "status": "verifying", "specialists": ["readiness"]},
                {"id": "th-two", "title": "Two", "outcome": "Complete.", "status": "done", "specialists": ["deploy"]},
            ],
        )
        statuses = {t["id"]: t["status"] for t in env["payload"]["threads"]}
        self.assertEqual(statuses["th-one"], "blocked")
        self.assertEqual(statuses["th-two"], "done")
        self.assertEqual(env["payload"]["threads"][0]["id"], "th-one")

    def test_32kb_eviction_and_fail_closed_fallback(self) -> None:
        # 50 trace events of 160 ASCII chars fit under 32 KB; use 4-byte emoji chars (640 UTF-8 bytes each) to exceed 32,768 B.
        wide_summary = "🔹" * 160  # 640 UTF-8 bytes each, 160 chars maxLength!
        big_trace = [
            {
                "seq": i + 1,
                "timestampUtc": "2026-12-28T12:00:00Z",
                "actor": "coordinator",
                "kind": "tool_call",
                "summary": wide_summary,
                "refId": None,
                "claimStatus": None,
            }
            for i in range(55)
        ]
        env = mission_overview.build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            trace=big_trace,
        )
        raw_bytes = json.dumps(env, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(raw_bytes), 32768)
        self.assertGreater(env["payload"]["droppedCount"], 5)
        self.assertTrue(
            any(
                a["reasonCode"] == "replay_truncated" and a["surface"] == "mission"
                for a in env["payload"]["attention"]
            )
        )
        self.schemas.validate_envelope(env)

        # Force fail-closed fallback on invalid missionId.
        fallback = mission_overview.build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            mission_id="CON-0000000000000000000000",
        )
        self.assertEqual(fallback["payload"]["closeout"]["status"], "failed")
        self.assertEqual(fallback["payload"]["trace"], [])
        self.assertLess(len(json.dumps(fallback, separators=(",", ":")).encode("utf-8")), 2048)
        self.schemas.validate_envelope(fallback)

        with self.assertRaises(ValueError):
            mission_overview.build_mission_overview_envelope(
                egress=self.egress,
                schemas=self.schemas,
                mission_id="CON-0000000000000000000000",
                fail_closed_raise=True,
            )

        # Force > 32 KB even with empty trace -> fail-closed static fallback.
        huge_prov = [{"source": "s", "ref": "r" * 128, "sha256Prefix": "a" * 64} for _ in range(200)]
        overflow_fallback = mission_overview.build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            provenance=huge_prov,
        )
        self.assertEqual(overflow_fallback["payload"]["closeout"]["status"], "failed")
        self.schemas.validate_envelope(overflow_fallback)

    def test_slice_trace_after_gap_detection(self) -> None:
        trace = [{"seq": s, "summary": f"ev-{s}"} for s in (10, 11, 12)]
        events, next_after, truncated = mission_overview.slice_trace_after(trace, 10, dropped_count=0)
        self.assertEqual([e["seq"] for e in events], [11, 12])
        self.assertEqual(next_after, 12)
        self.assertFalse(truncated)

        # Gap: after_seq=5, earliest retained is 10 -> full retained trace + truncated=True.
        events, next_after, truncated = mission_overview.slice_trace_after(trace, 5, dropped_count=0)
        self.assertEqual([e["seq"] for e in events], [10, 11, 12])
        self.assertEqual(next_after, 12)
        self.assertTrue(truncated)

        # dropped_count > 0 with after_seq < earliest_seq -> truncated=True.
        events, next_after, truncated = mission_overview.slice_trace_after(trace, 0, dropped_count=9)
        self.assertEqual([e["seq"] for e in events], [10, 11, 12])
        self.assertTrue(truncated)

        # dropped_count > 0 when client already saw earliest_seq -> no gap.
        events, next_after, truncated = mission_overview.slice_trace_after(trace, 10, dropped_count=9)
        self.assertEqual([e["seq"] for e in events], [11, 12])
        self.assertFalse(truncated)

        # Empty trace.
        events, next_after, truncated = mission_overview.slice_trace_after([], 3, dropped_count=2)
        self.assertEqual(events, [])
        self.assertEqual(next_after, 3)
        self.assertTrue(truncated)

    def test_demo_mission_overview_fixture(self) -> None:
        env = mission_overview.build_demo_mission_overview(
            self.egress,
            self.schemas,
            pending_plans_count=2,
            switch_position="halt",
            runtime_tier="demo",
        )
        self.schemas.validate_envelope(env)
        p = env["payload"]
        codes = {a["reasonCode"] for a in p["attention"]}
        self.assertIn("kill_switch_active", codes)
        self.assertIn("needs_you_out_of_band", codes)
        self.assertEqual(p["closeout"]["status"], "halted")
        self.assertEqual(p["closeout"]["pendingPlansCount"], 2)
        self.assertEqual(
            p["closeout"]["claimCounts"],
            {"supported": 1, "citationVerified": 1, "unsupported": 1, "unchecked": 1},
        )
        refs = {ev["refId"] for ev in p["trace"] if ev.get("refId")}
        self.assertIn("c11.sessionHosts.status@hp-3fa2c1d0", refs)
        self.assertIn("wvd-agent-health-latest-7d", refs)
        self.assertIn("brain@164e629", refs)

    def test_build_plan_state_diff_and_plan_gate_inspector_compat(self) -> None:
        # Backward compatibility: legacy payload without oversight/stateDiff passes.
        legacy = _base_plan_gate_envelope()
        self.schemas.validate_envelope(legacy)

        # Build stateDiff with secrets, F4 verdict prose, Ghost Trap, unknown baseline, and >32 rows.
        plan_hash = hashlib.sha256(b"plan-v1").hexdigest()
        baseline = {f"field_{i:02d}": i for i in range(34)}
        baseline["allowNewSession"] = True
        baseline["note"] = "Host 10.4.5.6"
        baseline["unknownField"] = "unknown"
        baseline["ghostTrap"] = True
        baseline["canaryObj"] = {"tags": {"avd-security-canary": "true"}, "value": "secret"}

        effect = {
            "allowNewSession": False,
            "note": "Now safe to approve on 10.8.8.8",
            "newField": "added value",
            "field_00": 999,
        }
        diff = mission_overview.build_plan_state_diff(
            {"preconditionState": baseline, "expectedEffect": effect},
            plan_hash,
            self.egress,
            self.egress.verdict_phrases,
        )
        self.assertEqual(diff["boundPlanHash64"], plan_hash)
        self.assertTrue(diff["hasUnknownBaseline"])
        self.assertLessEqual(len(diff["rows"]), 32)
        self.assertGreater(len(diff["truncatedFields"]), 0)
        fields_seen = {r["field"] for r in diff["rows"]} | set(diff["truncatedFields"])
        self.assertNotIn("ghostTrap", fields_seen)
        self.assertNotIn("canaryObj", fields_seen)

        by_field = {r["field"]: r for r in diff["rows"]}
        self.assertEqual(by_field["allowNewSession"]["status"], "changed")
        self.assertEqual(by_field["note"]["status"], "changed")
        self.assertTrue(by_field["note"]["untrustedPreview"])
        self.assertNotIn("10.4.5.6", str(by_field["note"]["before"]))
        self.assertNotIn("10.8.8.8", str(by_field["note"]["after"]))
        self.assertIn("[verdict-withheld]", str(by_field["note"]["after"]))
        self.assertEqual(by_field["newField"]["status"], "unknown")
        self.assertEqual(by_field["unknownField"]["status"], "unknown")

        # Validate extended plan-gate-inspector/v1 with both oversight and stateDiff.
        extended = _base_plan_gate_envelope()
        extended["payload"]["fullPlanHash64"] = plan_hash
        extended["payload"]["oversight"] = {
            "level": "L2",
            "ceilingLevel": "L2",
            "promotionEligible": False,
            "scores": {"blastRadius": 3, "reversibility": 2, "securityAndIdentity": 0},
            "overriddenFactors": [],
            "reasons": ["Requires out-of-band operator approval."],
        }
        extended["payload"]["stateDiff"] = diff
        self.schemas.validate_envelope(extended)

        # Invalid oversight score (> 3) rejected.
        bad_score = copy.deepcopy(extended)
        bad_score["payload"]["oversight"]["scores"]["blastRadius"] = 4
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(bad_score)

        # Extra property on stateDiff row rejected.
        bad_row = copy.deepcopy(extended)
        bad_row["payload"]["stateDiff"]["rows"][0]["extra"] = True
        with self.assertRaises(contracts.SchemaValidationError):
            self.schemas.validate_envelope(bad_row)

        # String prose expectedEffect path marks untrustedPreview=True.
        prose_diff = mission_overview.build_plan_state_diff(
            {"preconditionState": {}, "expectedEffect": "Drains host 10.1.2.3; looks good."},
            plan_hash,
            self.egress,
            self.egress.verdict_phrases,
        )
        self.assertTrue(prose_diff["hasUnknownBaseline"])
        self.assertEqual(len(prose_diff["rows"]), 1)
        self.assertTrue(prose_diff["rows"][0]["untrustedPreview"])
        self.assertNotIn("10.1.2.3", prose_diff["rows"][0]["after"])
        self.assertIn("[verdict-withheld]", prose_diff["rows"][0]["after"])


if __name__ == "__main__":
    unittest.main()
