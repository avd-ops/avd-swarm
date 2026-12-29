# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for scripts/check_protected_paths.py and mcp_server/** / spikes/** protection."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_agent_pr
import check_protected_paths


class ProtectedPathsSidecarTests(unittest.TestCase):
    def _copy_governance(self) -> Path:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(ROOT / "governance", tmp / "governance")
        return tmp

    def test_repo_sidecar_parity_passes(self):
        self.assertEqual(check_protected_paths.check(ROOT), [])
        self.assertEqual(check_protected_paths.main(["--root", str(ROOT)]), 0)
        sidecar = json.loads((ROOT / "governance/protected-paths.json").read_text(encoding="utf-8"))
        self.assertEqual(sidecar["schema"], "avd-swarm-protected-paths-sidecar/v1")
        self.assertEqual(sidecar["sourcePath"], "governance/protected-paths.yml")
        self.assertIn("mcp_server/**", sidecar["protected"])
        self.assertIn("spikes/**", sidecar["protected"])

    def test_missing_sidecar_refused(self):
        tmp = self._copy_governance()
        (tmp / "governance/protected-paths.json").unlink()
        findings = check_protected_paths.check(tmp)
        self.assertTrue(any("missing sidecar" in f for f in findings), findings)
        self.assertEqual(check_protected_paths.main(["--root", str(tmp)]), 1)

    def test_stale_source_sha256_refused(self):
        tmp = self._copy_governance()
        sidecar_path = tmp / "governance/protected-paths.json"
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        data["sourceSha256"] = "0" * 64
        sidecar_path.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))

        findings = check_protected_paths.check(tmp)
        self.assertTrue(any("sourceSha256 mismatch" in f for f in findings), findings)
        self.assertEqual(check_protected_paths.main(["--root", str(tmp)]), 1)

    def test_modified_yaml_without_regenerating_sidecar_refused(self):
        tmp = self._copy_governance()
        yml_path = tmp / "governance/protected-paths.yml"
        yml_path.write_bytes(yml_path.read_bytes() + b"\n# drift\n")
        findings = check_protected_paths.check(tmp)
        self.assertTrue(any("sourceSha256 mismatch" in f for f in findings), findings)

    def test_mutated_protected_list_refused(self):
        tmp = self._copy_governance()
        sidecar_path = tmp / "governance/protected-paths.json"
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        data["protected"] = [p for p in data["protected"] if p != "mcp_server/**"]
        sidecar_path.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))

        findings = check_protected_paths.check(tmp)
        self.assertTrue(any("protected does not match" in f for f in findings), findings)
        self.assertTrue(any("mcp_server/**" in f for f in findings), findings)

    def test_missing_required_patterns_in_yaml_and_sidecar_refused(self):
        tmp = self._copy_governance()
        yml_path = tmp / "governance/protected-paths.yml"
        text = yml_path.read_text(encoding="utf-8").replace("  - spikes/**\n", "")
        yml_path.write_bytes(text.encode("utf-8"))
        self.assertEqual(check_protected_paths.main(["--write", "--root", str(tmp)]), 1)
        findings = check_protected_paths.check(tmp)
        self.assertTrue(any("spikes/**" in f for f in findings), findings)

    def test_schema_mismatch_refused(self):
        tmp = self._copy_governance()
        sidecar_path = tmp / "governance/protected-paths.json"
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        data["schema"] = "wrong-schema/v0"
        sidecar_path.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))

        findings = check_protected_paths.check(tmp)
        self.assertTrue(any("schema mismatch" in f for f in findings), findings)

    def test_check_agent_pr_enforces_mcp_server_and_spikes(self):
        policy = json.loads((ROOT / "governance/protected-paths.json").read_text(encoding="utf-8"))
        pr = {"author": {"login": "app/avd-swarm-improve"}, "commits": [{"authors": [{"login": "avd-swarm-improve[bot]"}]}]}
        changes = check_agent_pr.parse_name_status(
            "A\tmcp_server/avd_swarm_mcp/new_file.py\n"
            "M\tmcp_server/avd_swarm_mcp/tools.py\n"
            "A\tspikes/s1a/agent_api/mcp_tool_server.py\n"
            "M\tspikes/s1a/agent_api/mcp_tool_server.py\n"
        )
        findings = check_agent_pr.check(policy, pr, changes, root=ROOT)
        self.assertEqual(len(findings), 4, findings)
        self.assertTrue(any("mcp_server/avd_swarm_mcp/new_file.py" in f for f in findings), findings)
        self.assertTrue(any("mcp_server/avd_swarm_mcp/tools.py" in f for f in findings), findings)
        self.assertEqual(
            sum("spikes/s1a/agent_api/mcp_tool_server.py: protected path" in f for f in findings),
            2,
            findings,
        )

        # More-specific append_only (spikes/s1a/evals/**) still takes precedence over spikes/** for status A
        append_only_add = check_agent_pr.parse_name_status("A\tspikes/s1a/evals/new-case.json\n")
        self.assertEqual(check_agent_pr.check(policy, pr, append_only_add, root=ROOT), [])
        append_only_mod = check_agent_pr.parse_name_status("M\tspikes/s1a/evals/questions.json\n")
        mod_findings = check_agent_pr.check(policy, pr, append_only_mod, root=ROOT)
        self.assertEqual(len(mod_findings), 1, mod_findings)
        self.assertIn("append-only", mod_findings[0])


if __name__ == "__main__":
    unittest.main()
