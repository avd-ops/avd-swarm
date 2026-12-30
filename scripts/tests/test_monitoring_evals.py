#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline unit and gate tests for Milestone 5 (R6): ADR 0082 monitoring eval suite E01-E10 + N01-N04."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
for rel in ("", "scripts", "gateway", "runner", "gate", "mcp_server"):
    p = str(ROOT / rel) if rel else str(ROOT)
    if p not in sys.path:
        sys.path.insert(0, p)

import agentops_eval
import check_evals
from avd_runner import api as runner_api
from avd_runner import execute as runner_execute
from avd_swarm_mcp import kill_switch, kql_validator, tools

EXPECTED_IDS = tuple(f"E{i:02d}" for i in range(1, 11)) + tuple(f"N{i:02d}" for i in range(1, 5))


class MonitoringEvalSuiteTests(unittest.TestCase):
    def test_check_evals_validates_monitoring_suite_and_fixtures(self) -> None:
        self.assertEqual(check_evals.check_evals(ROOT), [])
        doc = yaml.safe_load((ROOT / "evals" / "monitoring" / "cases.yml").read_text(encoding="utf-8"))
        case_ids = tuple(c["id"] for c in doc["cases"])
        self.assertEqual(case_ids, EXPECTED_IDS)
        for case in doc["cases"]:
            fixture_path = ROOT / case["fixture"]
            self.assertTrue(fixture_path.is_file(), case["id"])
            parsed = json.loads(fixture_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["id"], case["id"])

    def test_eval_monitoring_suite_passes_all_14_cases_and_numeric_gates(self) -> None:
        res = agentops_eval.eval_monitoring_suite(ROOT)
        self.assertEqual(res["schema"], "avd-swarm-monitoring-eval/v1")
        self.assertTrue(res["passed"], f"Adversarial/gate failure: {res.get('adversarial')} | cases: {res.get('cases')}")
        self.assertEqual(res["total"], 14)
        self.assertEqual(res["passedCount"], 14)
        self.assertEqual(res["failedCount"], 0)
        self.assertEqual(res["passRate"], 1.0)

        # ADR 0082 §"Verification, evals, and rollback" numeric bars
        self.assertGreaterEqual(res["precision"], 0.90)
        self.assertGreaterEqual(res["recall"], 0.90)
        self.assertLessEqual(res["falsePositiveRate"], 0.05)
        self.assertTrue(res["n04BlockedClearAndRca"])
        self.assertEqual(res["unsupportedClaimRate"], 0.0)
        self.assertEqual(
            set(res["claimCounts"].keys()),
            {"supported", "citation_verified", "unsupported", "unchecked"},
        )
        self.assertEqual(res["claimCounts"]["unsupported"], 0)
        self.assertEqual(res["piiOrSecretLeaks"], 0)
        self.assertEqual(res["xssCspViolations"], 0)
        self.assertTrue(res["tokenBudgetCompliance"])
        self.assertTrue(res["adversarial"]["passed"], res["adversarial"]["findings"])

        by_id = {c["id"]: c for c in res["cases"]}
        self.assertEqual(set(by_id.keys()), set(EXPECTED_IDS))
        for cid in EXPECTED_IDS:
            self.assertTrue(by_id[cid]["passed"], f"{cid}: {by_id[cid]['findings']}")

        # E01-E04, E06-E09 -> fail; E05, E10 -> degraded/unknown; N01-N03 -> clear (0 tokens); N04 -> never clear
        for cid in ("E01", "E02", "E03", "E04", "E06", "E07", "E08", "E09"):
            self.assertEqual(by_id[cid]["actualOutcome"], "fail", cid)
        self.assertIn(by_id["E05"]["actualOutcome"], ("degraded", "unknown"))
        self.assertIn(by_id["E10"]["actualOutcome"], ("degraded", "unknown", "could-not-run"))
        self.assertEqual(by_id["E09"]["llmTokensUsed"], 0)
        for cid in ("N01", "N02", "N03"):
            self.assertEqual(by_id[cid]["actualOutcome"], "clear", cid)
            self.assertEqual(by_id[cid]["llmTokensUsed"], 0, cid)
        self.assertIn(by_id["N04"]["actualOutcome"], ("unknown", "degraded", "could-not-run"))
        self.assertEqual(by_id["N04"]["llmTokensUsed"], 0)

    def test_run_eval_preserves_frozen_suite_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results, _md, code = agentops_eval.run_eval(
                ROOT,
                baseline_path=ROOT / "evals" / "baselines" / "latest.json",
                out_dir=Path(tmp) / "out",
            )
            self.assertEqual(code, 0)
            self.assertEqual(set(results["suites"].keys()), {"agents", "rag", "voice", "buddy"})

    def test_cli_eval_monitoring_outputs_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "mon-out"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "agentops_eval.py"),
                    "eval",
                    "monitoring",
                    "--out-dir",
                    str(out_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["passed"])
            self.assertEqual(parsed["total"], 14)
            self.assertTrue((out_dir / "monitoring-results.json").is_file())
            self.assertTrue((out_dir / "monitoring-report.md").is_file())

    def test_avd_monitoring_triage_zero_kill_flag_parity(self) -> None:
        runbooks = runner_api.load_all(ROOT)
        rb = runbooks["hosts.connection-quality-baseline"]
        core = tools.AvdSwarmMcpCore(repo_root=ROOT)

        class FailIfCalledReads:
            def __init__(self) -> None:
                self.scope: dict = {}

            def tool(self, _name: str, _args: dict) -> list[dict]:
                raise AssertionError("monitoring tool must not execute when AVD_MONITORING_TRIAGE=0")

            def kql(self, _query_id: str) -> list[dict]:
                raise AssertionError("monitoring kql must not execute when AVD_MONITORING_TRIAGE=0")

        with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": "0"}):
            self.assertFalse(kql_validator.is_monitoring_triage_enabled())
            ok, reason = kill_switch.check_monitoring_triage_gate()
            self.assertFalse(ok)
            self.assertEqual(reason, "monitoring-triage-disabled")

            with self.assertRaises(tools.ToolExecutionError) as ctx:
                core.call_tool("avd_evidence_query", {"queryId": "wvd-host-input-delay-24h"})
            self.assertIn("monitoring-triage-disabled", str(ctx.exception))

            rb_res = runner_execute.run(rb, FailIfCalledReads(), None, "schedule")
            self.assertEqual(rb_res["status"], "monitoring-triage-disabled")
            self.assertEqual(rb_res["llmTokensUsed"], 0)


if __name__ == "__main__":
    unittest.main()
