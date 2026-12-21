# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Unit tests for the L0-L3 oversight rubric and earned-autonomy engine (gate/avd_gate/oversight.py)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "gate") not in sys.path:
    sys.path.insert(0, str(ROOT / "gate"))

from avd_gate import __main__ as gate_cli
from avd_gate import oversight


def _make_history(count: int, *, action: str = "host.drain", target_type: str = "host") -> list[dict]:
    return [
        {
            "action": action,
            "targetType": target_type,
            "verified": True,
            "rollbackTriggered": False,
            "observerTripped": False,
            "generatedUtc": f"2026-11-{day + 1:02d}T12:00:00Z",
        }
        for day in range(count)
    ]


def _base_evidence(**overrides) -> dict:
    ev = {
        "reversibility": "scripted_tested_in_place",
        "blastRadius": "single_host",
        "securityAndIdentity": "none",
        "estimatedUsd": 0.0,
        "startsNewMeter": False,
        "userImpact": "off_hours_drained",
        "evidenceQuality": "fresh_deterministic",
    }
    ev.update(overrides)
    return ev


class OversightRubricTests(unittest.TestCase):
    def setUp(self):
        self.plan = {
            "planId": "plan-001",
            "action": "host.drain",
            "targets": ["/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-lab/providers/Microsoft.DesktopVirtualization/hostPools/hp-lab/sessionHosts/sh-01.contoso.com"],
        }

    def test_l0_autonomous_after_ten_verified_successes(self):
        res = oversight.evaluate_oversight(
            self.plan,
            gate_evidence=_base_evidence(),
            history=_make_history(10),
            root=ROOT,
        )
        self.assertEqual(res["level"], "L0")
        self.assertEqual(res["name"], "autonomous")
        self.assertEqual(res["gateDecision"], "allow-autonomous")
        self.assertIsNone(res["autoRevertMinutes"])
        self.assertEqual(res["scores"]["cost"], 0)
        self.assertEqual(res["scores"]["confidence"], 0)
        self.assertEqual(res["scores"]["novelty"], 0)
        self.assertEqual(res["ceilingLevel"], "L0")
        self.assertEqual(res["consecutiveVerifiedSuccesses"], 10)

    def test_l1_act_notify_auto_revert_fifteen_minutes(self):
        res = oversight.evaluate_oversight(
            self.plan,
            gate_evidence=_base_evidence(evidenceQuality="fresh_single_cause"),
            history=_make_history(10),
            root=ROOT,
        )
        self.assertEqual(res["level"], "L1")
        self.assertEqual(res["gateDecision"], "allow-with-auto-revert")
        self.assertEqual(res["autoRevertMinutes"], 15)

        res_cost = oversight.evaluate_oversight(
            self.plan,
            gate_evidence=_base_evidence(estimatedUsd=1.0, preApprovedBatch=True),
            history=_make_history(10),
            budget_gate={"perRunCapUsd": 20.0, "monthlyCapUsd": 150.0},
            root=ROOT,
        )
        self.assertEqual(res_cost["scores"]["cost"], 1)
        self.assertEqual(res_cost["level"], "L1")
        self.assertEqual(res_cost["autoRevertMinutes"], 15)

        res_novelty = oversight.evaluate_oversight(
            self.plan,
            gate_evidence=_base_evidence(),
            history=_make_history(5),
            root=ROOT,
        )
        self.assertEqual(res_novelty["scores"]["novelty"], 1)
        self.assertEqual(res_novelty["level"], "L1")
        self.assertEqual(res_novelty["autoRevertMinutes"], 15)

    def test_l2_propose_person_approves_on_unscored_or_two_or_confidence_three(self):
        # Missing evidence defaults unscored factors to 2 -> L2
        res_missing = oversight.evaluate_oversight(self.plan, gate_evidence={}, history=_make_history(12), root=ROOT)
        self.assertEqual(res_missing["level"], "L2")
        self.assertEqual(res_missing["gateDecision"], "require-human-approval")

        # Confidence 3 lands in L2 even with 15 verified successes (history never lowers confidence)
        res_conf3 = oversight.evaluate_oversight(
            self.plan,
            gate_evidence=_base_evidence(evidenceQuality="no_evidence_or_model_only"),
            history=_make_history(15),
            root=ROOT,
        )
        self.assertEqual(res_conf3["scores"]["confidence"], 3)
        self.assertEqual(res_conf3["scores"]["novelty"], 0)
        self.assertEqual(res_conf3["level"], "L2")

    def test_l3_person_only_on_structural_three_or_governance(self):
        for override in (
            {"reversibility": "irreversible"},
            {"blastRadius": "multi_pool"},
            {"securityAndIdentity": "identity_or_governance"},
            {"estimatedUsd": 25.0, "preApprovedBatch": True},
            {"estimatedUsd": 1.0, "preApprovedBatch": False},
            {"unpriced": True},
            {"recurringCommitment": True},
            {"userImpact": "data_loss_or_sign_in_outage"},
            {"touchesGovernanceOrKillSwitch": True},
        ):
            res = oversight.evaluate_oversight(
                self.plan,
                gate_evidence=_base_evidence(**override),
                history=_make_history(20),
                budget_gate={"perRunCapUsd": 20.0, "monthlyCapUsd": 150.0},
                root=ROOT,
            )
            self.assertEqual(res["level"], "L3", f"Expected L3 for {override}")
            self.assertEqual(res["gateDecision"], "reject-to-human")
            self.assertEqual(res["ceilingLevel"], "L3")
            self.assertFalse(res["promotionEligible"])

    def test_out_of_catalog_rejected_with_l3_operator_override(self):
        plan = {"planId": "plan-ooc", "action": "host.unknown-action", "targets": ["/subscriptions/0/resourceGroups/rg-avd-lab/providers/Microsoft.DesktopVirtualization/hostPools/hp-1"]}
        res = oversight.evaluate_oversight(
            plan,
            gate_evidence=_base_evidence(),
            history=_make_history(20, action="host.unknown-action"),
            root=ROOT,
        )
        self.assertTrue(res["outOfCatalog"])
        self.assertEqual(res["scores"]["novelty"], 3)
        self.assertEqual(res["level"], "L3")
        self.assertEqual(res["gateDecision"], "reject-out-of-catalog")
        self.assertEqual(res["operatorOverrideLevel"], "L3")

    def test_gate_rescores_and_blocks_agent_underrating(self):
        agent_scores = {f: 0 for f in oversight.FACTORS}
        res = oversight.evaluate_oversight(
            self.plan,
            agent_scores=agent_scores,
            gate_evidence=_base_evidence(
                securityAndIdentity="identity_or_governance",
                evidenceQuality="stale_or_ambiguous",
                estimatedUsd=50.0,
                preApprovedBatch=True,
            ),
            history=_make_history(0),
            budget_gate={"perRunCapUsd": 20.0, "monthlyCapUsd": 150.0},
            root=ROOT,
        )
        self.assertEqual(res["level"], "L3")
        self.assertIn("securityAndIdentity", res["overriddenFactors"])
        self.assertIn("cost", res["overriddenFactors"])
        self.assertIn("confidence", res["overriddenFactors"])
        self.assertIn("novelty", res["overriddenFactors"])

    def test_structural_ceiling_prevents_promotion_below_l2(self):
        res = oversight.evaluate_oversight(
            self.plan,
            gate_evidence=_base_evidence(blastRadius="whole_pool"),
            history=_make_history(15),
            root=ROOT,
        )
        self.assertEqual(res["level"], "L2")
        self.assertEqual(res["ceilingLevel"], "L2")
        self.assertFalse(res["promotionEligible"])

    def test_single_failure_rollback_revert_failure_or_observer_trip_demotes_to_l2(self):
        for bad_event in (
            {"verified": False},
            {"verified": True, "rollbackTriggered": True},
            {"verified": True, "revertFailed": True},
            {"verified": True, "observerTripped": True},
        ):
            hist = _make_history(12)
            hist.append({
                "action": "host.drain",
                "targetType": "host",
                "generatedUtc": "2026-12-01T12:00:00Z",
                **bad_event,
            })
            res = oversight.evaluate_oversight(
                self.plan,
                gate_evidence=_base_evidence(),
                history=hist,
                root=ROOT,
            )
            self.assertEqual(res["consecutiveVerifiedSuccesses"], 0)
            self.assertTrue(res["demoted"])
            self.assertEqual(res["scores"]["novelty"], 2)
            self.assertEqual(res["level"], "L2")

    def test_cli_oversight_outputs_redacted_json(self):
        sample_host = "sh-sample-host-99.contoso.com"
        target_id = f"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-lab/sessionHosts/{sample_host}"
        with tempfile.TemporaryDirectory() as td:
            p_plan = Path(td) / "plan.json"
            p_ev = Path(td) / "ev.json"
            p_hist = Path(td) / "hist.json"
            p_plan.write_text(
                json.dumps({"planId": "cli-plan-1", "action": "host.drain", "targets": [target_id]}),
                encoding="utf-8",
            )
            p_ev.write_text(json.dumps(_base_evidence()), encoding="utf-8")
            p_hist.write_text(json.dumps(_make_history(10)), encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate_cli.main(["oversight", "--plan", str(p_plan), "--evidence", str(p_ev), "--history", str(p_hist)])
            self.assertEqual(rc, 0)
            raw = buf.getvalue()
            self.assertNotIn(sample_host, raw)
            self.assertNotIn("/subscriptions/", raw)
            parsed = json.loads(raw)
            self.assertEqual(parsed["level"], "L0")
            self.assertEqual(parsed["planId"], "cli-plan-1")

            # Out-of-catalog exits non-zero (3)
            p_ooc = Path(td) / "ooc.json"
            p_ooc.write_text(json.dumps({"planId": "cli-ooc", "action": "nope.action", "targets": [target_id]}), encoding="utf-8")
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = gate_cli.main(["oversight", "--plan", str(p_ooc), "--evidence", str(p_ev)])
            self.assertEqual(rc2, 3)
            self.assertEqual(json.loads(buf2.getvalue())["gateDecision"], "reject-out-of-catalog")


if __name__ == "__main__":
    unittest.main()
