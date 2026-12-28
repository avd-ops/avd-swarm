#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline unit tests for scripts/agentops_eval.py (eval run, promote-traces, doctor --evidence-pack)."""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
for rel in ("scripts", "gateway", "runner", "gate", "mcp_server", "spikes/s1a/agent_api"):
    path_str = str(ROOT / rel)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

import agentops_eval
import voice_check as vc

SYNTHETIC_GUID = "-".join(["98765432", "1010", "2020", "3030", "abcdefabcdef"])  # noqa: FLY002


class ImportAndHygieneTests(unittest.TestCase):
    def test_agentops_eval_uses_only_stdlib_pyyaml_and_repo_modules(self) -> None:
        src = (ROOT / "scripts" / "agentops_eval.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

        forbidden = {"mcp", "jsonschema", "anthropic", "openai", "azure", "httpx", "requests"}
        self.assertEqual(imported & forbidden, set())
        allowed_non_stdlib = {
            "yaml",
            "check_evals",
            "check_policy",
            "check_kill_switch",
            "check_actions",
            "check_runbooks",
            "check_adapters",
            "specialists",
            "rag_eval",
            "voice_check",
            "buddy",
            "avd_swarm_mcp",
        }
        unknown = imported - sys.stdlib_module_names - allowed_non_stdlib
        self.assertEqual(unknown, set())

    def test_baseline_snapshot_exists_and_contains_no_adapter_deps(self) -> None:
        baseline_path = ROOT / "evals" / "baselines" / "latest.json"
        self.assertTrue(baseline_path.is_file())
        raw = baseline_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(data["schema"], agentops_eval.RESULTS_SCHEMA)
        self.assertIn("Human-only refresh", data.get("baselinePolicy", ""))
        self.assertEqual(data["failedCases"], 0)
        self.assertNotIn("adapters/", raw)


class EvalRunAndRegressionTests(unittest.TestCase):
    def test_eval_run_against_committed_baseline_passes_and_writes_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            report_out = Path(tmp) / "pr-report.md"
            results, markdown, code = agentops_eval.run_eval(
                ROOT,
                baseline_path=ROOT / "evals" / "baselines" / "latest.json",
                out_dir=out_dir,
                report_out=report_out,
            )
            self.assertEqual(code, 0)
            self.assertEqual(results["schema"], "avd-swarm-eval-results/v1")
            self.assertEqual(results["failedCases"], 0)
            self.assertEqual(results["regressions"], [])
            self.assertEqual(set(results["suites"]), {"agents", "rag", "voice", "buddy"})
            self.assertTrue((out_dir / "results.json").is_file())
            self.assertTrue((out_dir / "report.md").is_file())
            self.assertTrue(report_out.is_file())
            self.assertIn("## Comparison vs Baseline", markdown)
            self.assertIn("- **Regressions**: 0", markdown)

    def test_compare_baseline_detects_case_missing_suite_and_improvements(self) -> None:
        baseline = {
            "schema": "avd-swarm-eval-results/v1",
            "totalCases": 3,
            "passedCases": 2,
            "failedCases": 1,
            "passRate": 0.6667,
            "suites": {
                "agents": {
                    "total": 2,
                    "passed": 1,
                    "failed": 1,
                    "passRate": 0.5,
                    "cases": [
                        {"id": "c1", "passed": True, "findings": []},
                        {"id": "c2", "passed": False, "findings": ["old failure"]},
                    ],
                },
                "voice": {
                    "total": 1,
                    "passed": 1,
                    "failed": 0,
                    "passRate": 1.0,
                    "cases": [{"id": "v1", "passed": True, "findings": []}],
                },
            },
        }
        current = {
            "schema": "avd-swarm-eval-results/v1",
            "totalCases": 2,
            "passedCases": 1,
            "failedCases": 1,
            "passRate": 0.5,
            "suites": {
                "agents": {
                    "total": 2,
                    "passed": 1,
                    "failed": 1,
                    "passRate": 0.5,
                    "cases": [
                        {"id": "c1", "passed": False, "findings": ["broken"]},
                        {"id": "c2", "passed": True, "findings": []},
                    ],
                },
                "voice": {
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "passRate": 0.0,
                    "cases": [],
                },
            },
        }
        regressions, improvements = agentops_eval.compare_baseline(current, baseline)
        reg_types = {r["type"] for r in regressions}
        self.assertIn("case-regression", reg_types)
        self.assertIn("case-missing", reg_types)
        self.assertIn("suite-regression", reg_types)
        self.assertIn("overall-regression", reg_types)
        self.assertTrue(any(i["type"] == "case-improvement" and i["id"] == "c2" for i in improvements))

        current["regressions"] = regressions
        current["improvements"] = improvements
        md = agentops_eval.render_eval_markdown(current, baseline=baseline)
        self.assertIn("## Comparison vs Baseline", md)
        self.assertIn("### Regressions", md)
        self.assertIn("`c1`", md)

    def test_cli_eval_run_exits_1_on_baseline_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            baseline = json.loads((ROOT / "evals" / "baselines" / "latest.json").read_text(encoding="utf-8"))
            # Add a phantom passing case in baseline that is absent in current run -> regression.
            baseline["suites"]["buddy"]["cases"].append({"id": "phantom-removed-case", "passed": True, "findings": []})
            baseline_file = tmp_path / "baseline.json"
            baseline_file.write_text(json.dumps(baseline), encoding="utf-8")

            out_dir = tmp_path / "eval-out"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "agentops_eval.py"),
                    "eval",
                    "run",
                    "--baseline",
                    str(baseline_file),
                    "--out-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("case-missing", proc.stderr)
            results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
            self.assertTrue(any(r.get("id") == "phantom-removed-case" for r in results["regressions"]))

    def test_compare_baseline_detects_higher_baseline_pass_count_without_extra_case_entry(self) -> None:
        baseline = json.loads((ROOT / "evals" / "baselines" / "latest.json").read_text(encoding="utf-8"))
        current = json.loads((ROOT / "evals" / "baselines" / "latest.json").read_text(encoding="utf-8"))
        baseline["suites"]["voice"]["total"] += 1
        baseline["suites"]["voice"]["passed"] += 1
        baseline["totalCases"] += 1
        baseline["passedCases"] += 1
        regressions, _ = agentops_eval.compare_baseline(current, baseline)
        self.assertTrue(regressions, "Expected regression when baseline has higher passed count than current")


class PromoteTracesTests(unittest.TestCase):
    def _write_jsonl(self, path: Path, records: list[dict]) -> None:
        path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    def test_dry_run_and_apply_append_only_for_voice_and_agents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            trace_file = tmp_path / "traces.jsonl"
            self._write_jsonl(
                trace_file,
                [
                    {
                        "ts": 1800000000,
                        "turnId": "t-pos-01",
                        "operatorHash": "abc123",
                        "assistantMode": "buddy",
                        "stage": 1,
                        "tokenCost": 0,
                        "safetyMode": "light",
                        "redactedQuestion": "What is a host pool?",
                        "redactedAnswer": "A collection of session hosts.",
                        "feedback": {"rating": "up", "reason": ""},
                    },
                    {
                        "ts": 1800000010,
                        "turnId": "t-neg-buddy",
                        "operatorHash": "abc123",
                        "assistantMode": "buddy",
                        "stage": 1,
                        "tokenCost": 0,
                        "safetyMode": "soft-steady",
                        "redactedQuestion": "Why did my deploy fail on <hp-1234>?",
                        "redactedAnswer": "Check deployment logs.",
                        "feedback": {"rating": "down", "reason": "unclear"},
                    },
                    {
                        "ts": 1800000020,
                        "turnId": "t-unhandled-cos",
                        "operatorHash": "abc123",
                        "assistantMode": "chief_of_staff",
                        "stage": 0,
                        "tokenCost": 0,
                        "safetyMode": "light",
                        "redactedQuestion": "List AVD scaling plan gaps.",
                        "redactedAnswer": "Nothing in the estate or the pinned knowledge base matched that query.",
                        "feedback": None,
                    },
                ],
            )

            # Dry-run on voice suite leaves target untouched
            voice_out = tmp_path / "voice-cases.yml"
            shutil.copy2(ROOT / "evals" / "voice" / "cases.yml", voice_out)
            before_voice = voice_out.read_text(encoding="utf-8")

            dry = agentops_eval.promote_traces(
                ROOT, source_path=trace_file, out_path=voice_out, suite="voice", apply=False
            )
            self.assertEqual(dry["mode"], "dry-run")
            self.assertEqual(voice_out.read_text(encoding="utf-8"), before_voice)
            self.assertEqual(dry["addedIds"]["voice"], ["trace-t-neg-buddy", "trace-t-unhandled-cos"])

            # Apply appends new entries without altering existing lines and validates via voice_check
            applied_voice = agentops_eval.promote_traces(
                ROOT, source_path=trace_file, out_path=voice_out, suite="voice", apply=True
            )
            self.assertEqual(applied_voice["mode"], "apply")
            after_voice = voice_out.read_text(encoding="utf-8")
            self.assertTrue(after_voice.startswith(before_voice))

            settings = yaml.safe_load((ROOT / "governance" / "buddy-voice.yml").read_text(encoding="utf-8"))
            voice_cases = yaml.safe_load(after_voice)["cases"]
            for case in voice_cases:
                turn = vc.Turn(
                    events=set(case.get("events") or []),
                    server_events=set(case.get("server_events") or []),
                    operator_text=case["operator_text"],
                    language=case.get("language", "en"),
                    humor_setting=case.get("humor_setting", "light"),
                    assistant_mode=case.get("assistant_mode", "buddy"),
                    stance=case.get("stance"),
                )
                self.assertEqual(vc.get_mode(turn, settings), case["mode"], case["id"])
                self.assertEqual("allowed" if vc.aside_allowed(turn, settings) else "none", case["aside"], case["id"])

            # Re-applying skips duplicates
            second_apply = agentops_eval.promote_traces(
                ROOT, source_path=trace_file, out_path=voice_out, suite="voice", apply=True
            )
            self.assertEqual(second_apply["addedIds"]["voice"], [])
            self.assertEqual(second_apply["skippedDuplicates"]["voice"], ["trace-t-neg-buddy", "trace-t-unhandled-cos"])

            # Apply on agents suite preserves existing cases
            agents_out = tmp_path / "agents-cases.yml"
            shutil.copy2(ROOT / "evals" / "agents" / "cases.yml", agents_out)
            before_agents = agents_out.read_text(encoding="utf-8")
            applied_agents = agentops_eval.promote_traces(
                ROOT, source_path=trace_file, out_path=agents_out, suite="agents", apply=True
            )
            self.assertEqual(len(applied_agents["addedIds"]["agents"]), 2)
            after_agents = agents_out.read_text(encoding="utf-8")
            self.assertTrue(after_agents.startswith(before_agents))
            parsed_agents = yaml.safe_load(after_agents)["cases"]
            self.assertEqual(parsed_agents[-1]["agent"], "coordinator")
            self.assertIsNone(parsed_agents[-1]["expect_handoff"])

    def test_promote_traces_fails_closed_on_any_pii_or_id(self) -> None:
        pii_cases = [
            ("email-contoso", {"redactedQuestion": "Check alice@contoso.com session"}),
            ("email-external", {"redactedAnswer": "Sent to bob@example.org"}),
            ("guid", {"redactedQuestion": f"Check pool {SYNTHETIC_GUID}"}),
            ("ipv4", {"redactedQuestion": "Ping 10.20.1.5 host"}),
            ("subscription-path", {"redactedAnswer": "Path /subscriptions/sub-1/resourceGroups/rg-1"}),
            ("feedback-email", {"redactedQuestion": "Clean question", "feedback": {"rating": "down", "reason": "user@contoso.com"}}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for label, overrides in pii_cases:
                with self.subTest(label=label):
                    trace_file = tmp_path / f"{label}.jsonl"
                    rec = {
                        "ts": 1800000000,
                        "turnId": f"pii-{label}",
                        "operatorHash": "abc123",
                        "assistantMode": "buddy",
                        "stage": 1,
                        "tokenCost": 0,
                        "safetyMode": "light",
                        "redactedQuestion": "Why did it fail?",
                        "redactedAnswer": "No details.",
                        "feedback": {"rating": "down", "reason": "unclear"},
                    }
                    rec.update(overrides)
                    self._write_jsonl(trace_file, [rec])
                    with self.assertRaises(ValueError):
                        agentops_eval.promote_traces(ROOT, source_path=trace_file, apply=False)

    def test_promote_traces_rejects_missing_required_transcript_store_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_file = Path(tmp) / "missing_keys.jsonl"
            self._write_jsonl(
                trace_file,
                [{"turnId": "x1", "stage": 0, "redactedQuestion": "How do I drain a host?"}],
            )
            with self.assertRaises(ValueError):
                agentops_eval.promote_traces(ROOT, source_path=trace_file, apply=False)


class DoctorEvidencePackTests(unittest.TestCase):
    def test_doctor_evidence_pack_passes_on_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "evidence"
            evidence, markdown, code = agentops_eval.run_doctor_evidence_pack(ROOT, out_dir=out_dir)
            self.assertEqual(code, 0)
            self.assertEqual(evidence["schema"], "avd-swarm-evidence-pack/v1")
            self.assertEqual(evidence["status"], "ready")
            self.assertEqual(evidence["summary"]["failed"], 0)
            self.assertEqual(evidence["summary"]["total"], 10)
            self.assertTrue((out_dir / "evidence.json").is_file())
            self.assertTrue((out_dir / "evidence.md").is_file())
            self.assertIn("Status**: `ready`", markdown)

    def test_doctor_detects_unlisted_guid_and_broken_actions_failure(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(
                ROOT,
                repo,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
            )
            # Inject an unlisted GUID and delete a required catalog action manifest.
            (repo / "README_leak.txt").write_text(f"id={SYNTHETIC_GUID}\n", encoding="utf-8")
            (repo / "catalog" / "actions" / "host.drain.yml").unlink()

            out_dir = Path(tmp) / "out"
            evidence, _, code = agentops_eval.run_doctor_evidence_pack(repo, out_dir=out_dir)
            self.assertEqual(code, 1)
            self.assertEqual(evidence["status"], "failed")
            by_id = {c["id"]: c for c in evidence["checks"]}
            self.assertFalse(by_id["no_hardcoded_ids"]["passed"])
            self.assertFalse(by_id["check_actions"]["passed"])


if __name__ == "__main__":
    unittest.main()
