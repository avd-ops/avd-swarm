# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Unit tests for gate/avd_gate/rsi.py (bounded RSI ring-promotion, anti-oscillation, Digital Twin, and C35 guards)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gate"))
from avd_gate import rsi  # noqa: E402


def _base_plan() -> dict:
    return {
        "planId": "ring0-fslogix-20261128-01",
        "action": "fslogix.compact",
        "rollback": {"restorePolicy": True},
    }


def _base_live() -> dict:
    return {"inFlightPlanOnPool": None, "serviceHealthClear": True}


class RsiGateTests(unittest.TestCase):
    def test_ring0_allowed_with_rollback_and_digital_twin_pass(self):
        res = rsi.check_rsi_proposal(
            plan=_base_plan(),
            ring="ring-0",
            change_variable="fslogix.vhdCompactPolicy",
            live_state=_base_live(),
            digital_twin_verdict="provable-pass",
        )
        self.assertTrue(res["allowed"], res)
        self.assertEqual(res["reasons"], [])

    def test_missing_rollback_or_active_mutex_or_rejected_twin_blocks(self):
        res = rsi.check_rsi_proposal(
            plan={"planId": "p1"},
            ring="ring-0",
            change_variable="fslogix.vhdCompactPolicy",
            live_state={"inFlightPlanOnPool": "other-plan", "serviceHealthClear": False},
            digital_twin_verdict="rejected",
        )
        self.assertFalse(res["allowed"])
        self.assertIn("missing-rollback-plan", res["reasons"])
        self.assertIn("pool-mutex-active", res["reasons"])
        self.assertIn("external-health-degraded", res["reasons"])
        self.assertIn("digital-twin-rejected", res["reasons"])

    def test_cooldown_and_two_strike_circuit_breaker(self):
        history = [
            {
                "changeVariable": "autoscale.minHosts",
                "ring": "ring-0",
                "verdict": "regressed",
                "rollbackTriggered": True,
                "generatedUtc": "2026-11-20T12:00:00Z",
            },
            {
                "changeVariable": "autoscale.minHosts",
                "ring": "ring-0",
                "verdict": "regressed",
                "rollbackTriggered": True,
                "generatedUtc": "2026-11-25T12:00:00Z",
            },
        ]
        res = rsi.check_rsi_proposal(
            plan=_base_plan(),
            ring="ring-0",
            change_variable="autoscale.minHosts",
            live_state=_base_live(),
            outcome_history=history,
            now_utc="2026-11-28T12:00:00Z",
        )
        self.assertFalse(res["allowed"])
        self.assertIn("circuit-breaker-tripped", res["reasons"])
        self.assertIn("cooldown-active", res["reasons"])

        # After 7d cooldown and explicit owner reset, allowed again
        res2 = rsi.check_rsi_proposal(
            plan=_base_plan(),
            ring="ring-0",
            change_variable="autoscale.minHosts",
            live_state=_base_live(),
            outcome_history=history,
            circuit_breaker_reset=True,
            now_utc="2026-12-03T12:00:00Z",
        )
        self.assertTrue(res2["allowed"], res2)

    def test_ring_promotion_requires_prior_ring_soak(self):
        res_no_ring0 = rsi.check_rsi_proposal(
            plan=_base_plan(),
            ring="ring-1",
            change_variable="fslogix.vhdCompactPolicy",
            live_state=_base_live(),
            outcome_history=[],
        )
        self.assertFalse(res_no_ring0["allowed"])
        self.assertIn("ring-0-soak-required", res_no_ring0["reasons"])

        history = [
            {
                "changeVariable": "fslogix.vhdCompactPolicy",
                "ring": "ring-0",
                "soakStage": "t-plus-24h",
                "verdict": "improved",
                "rollbackTriggered": False,
                "generatedUtc": "2026-11-27T12:00:00Z",
            }
        ]
        res_ok = rsi.check_rsi_proposal(
            plan=_base_plan(),
            ring="ring-1",
            change_variable="fslogix.vhdCompactPolicy",
            live_state=_base_live(),
            outcome_history=history,
        )
        self.assertTrue(res_ok["allowed"], res_ok)

    def test_evaluate_c35_verdict_pareto_hysteresis_and_health_guard(self):
        pre = {"logonDurationP95Sec": 40, "idleHostHours": 4.0}
        self.assertEqual(
            rsi.evaluate_c35_verdict(pre, {"logonDurationP95Sec": 28, "idleHostHours": 4.0}, target_metric="logonDurationP95Sec"),
            "improved",
        )
        self.assertEqual(
            rsi.evaluate_c35_verdict(pre, {"logonDurationP95Sec": 39, "idleHostHours": 4.0}, target_metric="logonDurationP95Sec"),
            "neutral",
        )
        self.assertEqual(
            rsi.evaluate_c35_verdict(pre, {"logonDurationP95Sec": 55, "idleHostHours": 1.0}, target_metric="idleHostHours"),
            "regressed",
        )
        self.assertEqual(
            rsi.evaluate_c35_verdict(pre, {"logonDurationP95Sec": 70, "idleHostHours": 4.0}, external_health_degraded=True),
            "neutral",
        )


if __name__ == "__main__":
    unittest.main()
