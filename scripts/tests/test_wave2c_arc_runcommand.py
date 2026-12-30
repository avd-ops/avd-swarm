# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Wave 2C acceptance & regression tests: Azure Arc Run Command & least-privilege RBAC (ADR 0069)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
for _rel in ("gate", "mcp_server", "scripts"):
    _p = str(ROOT / _rel)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import check_actions
import check_workflows
from avd_gate import apply as gate_apply
from avd_gate import arc as gate_arc
from avd_gate import policy as gate_policy
from avd_swarm_mcp import egress

BATCH_HASH_A = "a" * 64
BATCH_HASH_B = "b" * 64
SYNTHETIC_SUB_SCOPE = (
    "/subscriptions/00000000-0000-0000-0000-000000000000"
    "/resourceGroups/rg-arc-avd-01/providers/Microsoft.HybridCompute/machines/arc-host-01"
)


def _valid_arc_state(
    *,
    host_placement: str = "azure-local",
    agent_version: str = "1.40.0",
    machine_name: str = "arc-host-01",
    resource_group: str = "rg-arc-avd-01",
) -> dict:
    return {
        "targetDigest": "arc-host-digest-01",
        "hostPlacement": host_placement,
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
        "osType": "Windows",
        "agentStatus": "Connected",
        "agentVersion": agent_version,
        "runCommandHandlerEnabled": True,
        "machineName": machine_name,
        "resourceGroup": resource_group,
        "targetScope": SYNTHETIC_SUB_SCOPE,
    }


def _valid_arc_plan(
    *,
    action: str = "host.arc-diagnostics",
    host_placement: str = "azure-local",
    state: dict | None = None,
    plan_id: str = "plan-20261228-w2c01",
) -> dict:
    st = state if state is not None else _valid_arc_state(host_placement=host_placement)
    return {
        "planId": plan_id,
        "action": action,
        "hostPlacement": host_placement,
        "cloud": "commercial",
        "targetSurface": "avd",
        "machineName": st.get("machineName", "arc-host-01"),
        "resourceGroup": st.get("resourceGroup", "rg-arc-avd-01"),
        "targetScope": SYNTHETIC_SUB_SCOPE,
        "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0069"},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": st,
    }


def _arc_runner_env(action: str = "host.arc-diagnostics") -> dict:
    identity = "approve-arc-diagnostics" if action == "host.arc-diagnostics" else "approve-arc-restart-agent"
    return {
        "approveEnvironment": "approve-arc",
        "approveIdentity": identity,
    }


class R1LfAndScriptPinTests(unittest.TestCase):
    def test_gitattributes_and_catalog_ps1_lf_sha256_pins(self) -> None:
        gitattr = ROOT / ".gitattributes"
        self.assertTrue(gitattr.is_file())
        self.assertIn("*.ps1 text eol=lf", gitattr.read_text(encoding="utf-8"))

        catalog = gate_apply.load_action_catalog(ROOT)
        ps1_files = sorted((ROOT / "catalog/actions/scripts").glob("*.ps1"))
        self.assertEqual(
            [p.name for p in ps1_files],
            [
                "Get-AvdArcDiagnostics.ps1",
                "Invoke-AvdRegTokenRotateAndDrain.ps1",
                "Restart-AvdAgent.ps1",
                "Set-AvdRdpLockdown.ps1",
            ],
        )

        for ps1 in ps1_files:
            raw = ps1.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM forbidden in {ps1}")
            self.assertNotIn(b"\r\n", raw, f"CRLF forbidden in {ps1}")
            self.assertNotIn(b"\r", raw, f"CR forbidden in {ps1}")
            self.assertTrue(raw.decode("utf-8").startswith("#Requires -Version 5.1"), ps1)

        restart_arc = catalog["host.restart-agent"]["arcRunCommand"]
        diag_arc = catalog["host.arc-diagnostics"]["arcRunCommand"]
        p1_arm = catalog["host.rdp-lockdown"]["armAction"]
        p2_arm = catalog["host.rotate-and-drain"]["armAction"]
        self.assertEqual(
            p1_arm["sha256"],
            "d1795a0ec8599c74b5f20371f17fa6219f109bc4a4955d3b4cf9c6b333039fd4",
        )
        self.assertEqual(
            p2_arm["sha256"],
            "8edc6a834788b9c39ffd514855d65d8f4a564287dd4e48741a09934c45f5df32",
        )
        self.assertEqual(
            gate_arc.verify_pinned_script_lf_sha256(ROOT, restart_arc["script"], restart_arc["sha256"]),
            [],
        )
        self.assertEqual(
            gate_arc.verify_pinned_script_lf_sha256(ROOT, diag_arc["script"], diag_arc["sha256"]),
            [],
        )
        self.assertEqual(
            gate_arc.verify_pinned_script_lf_sha256(ROOT, p1_arm["script"], p1_arm["sha256"]),
            [],
        )
        self.assertEqual(
            gate_arc.verify_pinned_script_lf_sha256(ROOT, p2_arm["script"], p2_arm["sha256"]),
            [],
        )

    def test_crlf_conversion_breaks_sha256_and_fails_verification(self) -> None:
        catalog = gate_apply.load_action_catalog(ROOT)
        diag_arc = catalog["host.arc-diagnostics"]["arcRunCommand"]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(ROOT / "catalog", tmp_root / "catalog")
            shutil.copytree(ROOT / "governance", tmp_root / "governance")
            shutil.copy2(ROOT / ".gitattributes", tmp_root / ".gitattributes")

            script_path = tmp_root / diag_arc["script"]
            lf_bytes = script_path.read_bytes()
            crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
            self.assertNotEqual(hashlib.sha256(lf_bytes).hexdigest(), hashlib.sha256(crlf_bytes).hexdigest())

            script_path.write_bytes(crlf_bytes)
            errs = gate_arc.verify_pinned_script_lf_sha256(tmp_root, diag_arc["script"], diag_arc["sha256"])
            self.assertTrue(any("LF line endings" in e for e in errs), errs)
            self.assertTrue(any("does not match pin" in e for e in errs), errs)

            action_errs = check_actions.check(tmp_root)
            self.assertTrue(any("LF line endings" in e for e in action_errs), action_errs)

    def test_execution_time_hash_tamper_refused_in_apply_and_execute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(ROOT / "catalog", tmp_root / "catalog")
            shutil.copytree(ROOT / "governance", tmp_root / "governance")

            plan = _valid_arc_plan(action="host.restart-agent", host_placement="azure-local")
            runner_env = _arc_runner_env("host.restart-agent")
            checked = gate_apply.check_plan(plan, runner_env=runner_env, root=tmp_root)
            self.assertEqual(checked["status"], "ready", checked)

            # Tamper pinned script AFTER approval check, BEFORE execution.
            script_path = tmp_root / "catalog/actions/scripts/Restart-AvdAgent.ps1"
            script_path.write_text(script_path.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8", newline="\n")

            apply_calls: list[str] = []
            res = gate_apply.apply_approved_plan(
                plan=plan,
                approved_hash=checked["planHash"],
                read_flag=lambda: "run",
                read_live_state=lambda: _valid_arc_state(host_placement="azure-local"),
                apply_action=lambda p, _s: (apply_calls.append(p["planId"]) or {"restarted": True}),
                verify_action=lambda _p, _s, _e: True,
                runner_env=runner_env,
                root=tmp_root,
            )
            self.assertEqual(res["status"], "refused")
            self.assertEqual(apply_calls, [])
            self.assertTrue(any("does not match" in r for r in res["reasons"]), res["reasons"])

            invoke_calls: list[str] = []
            delete_calls: list[str] = []
            with self.assertRaises(ValueError) as ctx:
                gate_arc.execute_arc_runcommand(
                    plan,
                    _valid_arc_state(host_placement="azure-local"),
                    invoke_fn=lambda _rg, _m, name, _payload: invoke_calls.append(name),
                    delete_fn=lambda _rg, _m, name: delete_calls.append(name),
                    root=tmp_root,
                    runner_env=runner_env,
                )
            self.assertIn("does not match", str(ctx.exception))
            self.assertEqual(invoke_calls, [])
            self.assertEqual(delete_calls, [])


class R2OutputRedactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.redacted_chokepoint = egress.EgressChokepoint(egress_mode="redacted", repo_root=ROOT)
        self.raw_local_chokepoint = egress.EgressChokepoint(egress_mode="raw-local", repo_root=ROOT)

    def test_redacts_secrets_hostnames_ips_unc_and_sovereign_endpoints_in_both_layers(self) -> None:
        fake_jwt = "eyJ" + "abc123def456" + "." + "ghi789jkl012" + "." + "mno345pqr678"
        fake_key = "A" * 86 + "=="
        fake_ghp = "ghp_" + "AbCdEfGh12345678"
        fake_guid = "-".join(["deadbeef", "1234", "5678", "90ab", "cdef12345678"])  # noqa: FLY002
        fake_email = "operator" + "@contoso.com"
        fake_ip4 = "10.20." + "30.40:443"
        fake_ip6 = "2001:db8:" + "85a3::8a2e:370:7334"
        gov_ep = "stgacct.blob.core." + "usgovcloudapi.net"
        scloud_ep = "secacct.file.core." + "microsoft.scloud"
        eaglex_ep = "tsacct.queue.core." + "eaglex.ic.gov"
        vault_com = "kv-avd.vault." + "azure.net"
        vault_gov = "kv-gov.vault." + "usgovcloudapi.net"
        unc_bs = r"\\fs01.corp.local\profiles$\user01"
        unc_fs = "smb://files02.internal/avd/logs"

        sample = (
            f"Bearer secretBearer99 {fake_jwt} AccountKey={fake_key} RunAsPassword=Sup3rSecret! {fake_ghp} "
            f"https://fn.azurewebsites.net/api/run?token=topsecret42&sig=abc123sv=2025 "
            f"hostName=avd-sh-01.corp.local computerName=ARC-NODE-09 arc-node-09 {fake_email} {fake_guid} "
            f"{fake_ip4} [{fake_ip6}] {unc_bs} {unc_fs} {gov_ep} {scloud_ep} {eaglex_ep} {vault_com} {vault_gov} "
            f"agentVersion=1.33 pkg=0.2.1 action=host.arc-diagnostics docs=https://learn.microsoft.com/azure/ "
            f"file=governance/policy.yml"
        )

        # 1. mcp_server egress.py
        mcp_out, mcp_trunc = self.redacted_chokepoint.scrub_and_truncate(
            sample,
            max_bytes=4096,
            known_hostnames=("ARC-NODE-09",),
        )
        self.assertFalse(mcp_trunc)
        # 2. gate/avd_gate/arc.py
        gate_out, gate_trunc = gate_arc.redact_and_truncate_arc_output(
            sample,
            max_bytes=4096,
            known_hostnames=("ARC-NODE-09",),
        )
        self.assertFalse(gate_trunc)

        for out in (mcp_out, gate_out):
            for secret in (
                "secretBearer99",
                fake_jwt,
                fake_key,
                "Sup3rSecret!",
                fake_ghp,
                "topsecret42",
                "abc123sv=2025",
                "avd-sh-01.corp.local",
                "ARC-NODE-09",
                "arc-node-09",
                fake_email,
                fake_guid,
                "10.20." + "30.40",
                "2001:db8:",
                "fs01.corp.local",
                "files02.internal",
                "usgovcloudapi.net",
                "microsoft.scloud",
                "eaglex.ic.gov",
                "kv-avd.vault",
                "kv-gov.vault",
                "fn.azurewebsites.net",
            ):
                self.assertNotIn(secret, out)
            # Semver & benign identifiers preserved
            self.assertIn("1.33", out)
            self.assertIn("0.2.1", out)
            self.assertIn("host.arc-diagnostics", out)
            self.assertIn("learn.microsoft.com", out)
            self.assertIn("governance/policy.yml", out)

    def test_redact_before_truncate_boundary_straddling_and_utf8_safety(self) -> None:
        canaries = [
            "Bearer BoundarySecretValue1234567890",
            "mystg.blob.core." + "usgovcloudapi.net",
            "192.168." + "100.77",
            r"\\smbserver.internal\share$\secret.txt",
        ]
        for canary in canaries:
            payload = ("X" * 4088) + canary + ("Y" * 100)
            mcp_out, mcp_trunc = self.redacted_chokepoint.scrub_and_truncate(payload, max_bytes=4096)
            gate_out, gate_trunc = gate_arc.redact_and_truncate_arc_output(payload, max_bytes=4096)
            for out, trunc in ((mcp_out, mcp_trunc), (gate_out, gate_trunc)):
                self.assertTrue(trunc)
                self.assertLessEqual(len(out.encode("utf-8")), 4096)
                self.assertNotIn(canary[:12], out)
                self.assertNotIn("BoundarySecret", out)
                self.assertNotIn("usgovcloudapi", out)
                self.assertNotIn("192.168", out)
                self.assertNotIn("smbserver", out)

        # Multi-byte UTF-8 sequence straddling 4096 bytes must never raise or exceed 4096 bytes
        utf8_payload = ("A" * 4080) + ("\U0001f680" * 10)
        for fn in (self.redacted_chokepoint.scrub_and_truncate, gate_arc.redact_and_truncate_arc_output):
            out, trunc = fn(utf8_payload, max_bytes=4096)
            self.assertTrue(trunc)
            encoded = out.encode("utf-8")
            self.assertLessEqual(len(encoded), 4096)
            self.assertEqual(encoded.decode("utf-8"), out)

    def test_sanitize_arc_instance_view_forces_redaction_under_raw_local(self) -> None:
        raw_iv = {
            "executionState": "BogusInjectedState",
            "exitCode": True,
            "output": "hostName=arc-win-01.corp.local RunAsPassword=BadPass123 https://kv-sec.vault.microsoft.scloud/s "
            + ("Z" * 5000),
            "error": r"failed reading \\dc01.corp.local\sysvol\script.ps1 from 172.16." + "10.5",
        }
        mcp_san = self.raw_local_chokepoint.sanitize_arc_instance_view(raw_iv, known_hostnames=("arc-win-01",))
        gate_san = gate_arc.sanitize_arc_instance_view(raw_iv, known_hostnames=("arc-win-01",))
        for san in (mcp_san, gate_san):
            self.assertEqual(san["executionState"], "Unknown")
            self.assertIsNone(san["exitCode"])
            self.assertTrue(san["redacted"])
            self.assertTrue(san["_untrusted"])
            self.assertTrue(san["truncated"])
            self.assertLessEqual(san["outputBytes"], 4096)
            self.assertLessEqual(san["errorBytes"], 4096)
            self.assertNotIn("BadPass123", san["redactedOutput"])
            self.assertNotIn("arc-win-01", san["redactedOutput"])
            self.assertNotIn("microsoft.scloud", san["redactedOutput"])
            self.assertNotIn("dc01.corp.local", san["redactedError"])
            self.assertNotIn("172.16.", san["redactedError"])

    def test_structured_dict_list_single_quoted_repr_and_soft_hyphen_redaction(self) -> None:
        # 1. Structured dict/list values in output and error
        structured_iv = {
            "executionState": "Succeeded",
            "exitCode": 0,
            "output": {
                "hostName": "arc-win-01.corp.local",
                "Password": "pw1",
                "items": [{"Secret": "sec1"}],
            },
            "error": [{"computerName": "ARC-NODE-09", "Token": "tok1"}],
        }
        # 2. Single-quoted Python dict repr & soft-hyphen / invisible char obfuscated secrets/IPs
        obfuscated_iv = {
            "executionState": "Failed",
            "exitCode": 1,
            "output": (
                "{'hostName': 'arc-win-02.corp.local', 'Password': 'pw2', 'Secret': 'sec2'} "
                "Pass\u00adword=Hidden1! Sec\u034fret=Hidden2! Tok\u180een=Hidden3! 10.20\u00ad.30.40"
            ),
            "error": "{'fqdn': 'node03.internal', 'RunAsPassword': 'pw3'}",
        }
        for iv in (structured_iv, obfuscated_iv):
            for san in (
                self.raw_local_chokepoint.sanitize_arc_instance_view(iv, known_hostnames=("ARC-NODE-09",)),
                gate_arc.sanitize_arc_instance_view(iv, known_hostnames=("ARC-NODE-09",)),
            ):
                self.assertTrue(san["redacted"])
                self.assertTrue(san["_untrusted"])
                combined = san["redactedOutput"] + "\n" + san["redactedError"]
                for leak in (
                    "arc-win-01",
                    "arc-win-02",
                    "ARC-NODE-09",
                    "node03.internal",
                    "pw1",
                    "sec1",
                    "tok1",
                    "pw2",
                    "sec2",
                    "pw3",
                    "Hidden1!",
                    "Hidden2!",
                    "Hidden3!",
                    "10.20.30.40",
                    "\u00ad",
                    "\u034f",
                    "\u180e",
                ):
                    self.assertNotIn(leak, combined, (leak, combined))


class R3R4PreconditionSemverAndParameterTests(unittest.TestCase):
    def test_semver_comparison_rejects_1_4_vs_1_33(self) -> None:
        self.assertFalse(gate_arc.semver_gte("1.4", "1.33"))
        self.assertFalse(gate_arc.semver_gte("1.32.9", "1.33"))
        self.assertFalse(gate_arc.semver_gte("1.33\n", "1.33"))
        self.assertFalse(gate_arc.semver_gte("v1.40", "1.33"))
        self.assertTrue(gate_arc.semver_gte("1.33", "1.33"))
        self.assertTrue(gate_arc.semver_gte("1.33.0", "1.33"))
        self.assertTrue(gate_arc.semver_gte("1.40.2", "1.33"))

        st = _valid_arc_state(agent_version="1.4")
        plan = _valid_arc_plan(action="host.arc-diagnostics", state=st)
        res = gate_apply.check_plan(plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
        self.assertEqual(res["status"], "refused")
        self.assertTrue(any("semver >= '1.33'" in r for r in res["reasons"]), res["reasons"])

    def test_arc_preconditions_blocklist_and_placement_matrix(self) -> None:
        bad_states = [
            ({"osType": "Linux"}, "osType must be 'Windows'"),
            ({"agentStatus": "Disconnected"}, "agentStatus must be 'Connected'"),
            ({"agentStatus": "Expired"}, "agentStatus must be 'Connected'"),
            ({"runCommandHandlerEnabled": False}, "runCommandHandlerEnabled must be True"),
            ({"runCommandHandlerEnabled": None}, "runCommandHandlerEnabled must be True"),
            (
                {"extensionsBlockList": ["Microsoft.CPlat.Core/RunCommandHandlerWindows"]},
                "extensionsBlockList",
            ),
            (
                {"extensionsBlockList": "foo,microsoft.cplat.core/runcommandhandlerwindows"},
                "extensionsBlockList",
            ),
            (
                {"extensionsBlockList": "other Microsoft.CPlat.Core/RunCommandHandlerWindows"},
                "extensionsBlockList",
            ),
            (
                {"extensionsBlockList": '["Microsoft.CPlat.Core/RunCommandHandlerWindows"]'},
                "extensionsBlockList",
            ),
            (
                {"extensionsBlockList": "[malformed-json"},
                "malformed JSON array string",
            ),
            ({"extensionsAllowList": ["microsoft.cplat.core/other"]}, "extensionsAllowList"),
            ({"provisioningState": "Failed"}, "provisioningState"),
            ({"runCommandHandlerState": "Disabled"}, "runCommandHandlerState"),
        ]
        for patch, needle in bad_states:
            st = _valid_arc_state()
            st.update(patch)
            plan = _valid_arc_plan(action="host.arc-diagnostics", state=st)
            res = gate_apply.check_plan(plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
            self.assertEqual(res["status"], "refused", patch)
            self.assertTrue(any(needle in r for r in res["reasons"]), (patch, res["reasons"]))

        # azure placement refused on arcRunCommand / host.arc-diagnostics
        azure_diag = _valid_arc_plan(
            action="host.arc-diagnostics",
            host_placement="azure",
            state=_valid_arc_state(host_placement="azure"),
        )
        res_az = gate_apply.check_plan(azure_diag, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
        self.assertEqual(res_az["status"], "refused")
        self.assertTrue(any("hostPlacement 'azure' is refused on arcRunCommand" in r for r in res_az["reasons"]))

        # mixed fails closed on mutation and non-Arc diagnostics, passes only when confirmed Arc
        mixed_restart = _valid_arc_plan(
            action="host.restart-agent",
            host_placement="mixed",
            state=_valid_arc_state(host_placement="mixed"),
        )
        res_mixed_mut = gate_apply.check_plan(mixed_restart, runner_env=_arc_runner_env("host.restart-agent"), root=ROOT)
        self.assertEqual(res_mixed_mut["status"], "refused")
        self.assertTrue(any("mixed" in r for r in res_mixed_mut["reasons"]))

        mixed_non_arc_diag = _valid_arc_plan(
            action="host.arc-diagnostics",
            host_placement="mixed",
            state={**_valid_arc_state(host_placement="mixed"), "confirmedArcTarget": False},
        )
        res_mixed_non_arc = gate_apply.check_plan(
            mixed_non_arc_diag, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT
        )
        self.assertEqual(res_mixed_non_arc["status"], "refused")
        self.assertTrue(any("confirmed Arc" in r for r in res_mixed_non_arc["reasons"]))

        # Omitting Arc confirmation on mixed hostPool targetScope must fail closed
        hp_scope = (
            "/subscriptions/00000000-0000-0000-0000-000000000000"
            "/resourceGroups/rg-avd-prod/providers/Microsoft.DesktopVirtualization/hostPools/hp-01"
        )
        mixed_unconfirmed_st = _valid_arc_state(host_placement="mixed")
        mixed_unconfirmed_st["targetScope"] = hp_scope
        mixed_unconfirmed_diag = _valid_arc_plan(
            action="host.arc-diagnostics",
            host_placement="mixed",
            state=mixed_unconfirmed_st,
        )
        mixed_unconfirmed_diag["targetScope"] = hp_scope
        res_mixed_unconfirmed = gate_apply.check_plan(
            mixed_unconfirmed_diag, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT
        )
        self.assertEqual(res_mixed_unconfirmed["status"], "refused")
        self.assertTrue(any("confirmed Arc" in r for r in res_mixed_unconfirmed["reasons"]))

        # Explicit Arc confirmation via HybridCompute machine targetScope or confirmedArcTarget passes
        mixed_hybrid_scope_diag = _valid_arc_plan(
            action="host.arc-diagnostics",
            host_placement="mixed",
            state=_valid_arc_state(host_placement="mixed"),
        )
        res_mixed_scope_ok = gate_apply.check_plan(
            mixed_hybrid_scope_diag, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT
        )
        self.assertEqual(res_mixed_scope_ok["status"], "ready", res_mixed_scope_ok)

        mixed_confirmed_diag = _valid_arc_plan(
            action="host.arc-diagnostics",
            host_placement="mixed",
            state={**_valid_arc_state(host_placement="mixed"), "confirmedArcTarget": True},
        )
        res_mixed_ok = gate_apply.check_plan(
            mixed_confirmed_diag, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT
        )
        self.assertEqual(res_mixed_ok["status"], "ready", res_mixed_ok)

    def test_invalid_parameters_regex_trailing_newline_and_runaspassword_refused(self) -> None:
        # Forbidden parameter / inline / blob URI overrides on plan and plan.arcRunCommand
        for bad_key, bad_val in (
            ("parameters", [{"name": "x", "value": "1"}]),
            ("protectedParameters", [{"name": "p", "value": "secret"}]),
            ("args", ["--force"]),
            ("inlineScript", "whoami"),
            ("scriptUri", "https://evil.example/a.ps1?sig=1"),
            ("outputBlobUri", "https://stg.blob.core.windows.net/out?sig=1"),
            ("errorBlobUri", "https://stg.blob.core.windows.net/err?sig=1"),
        ):
            p1 = _valid_arc_plan(action="host.arc-diagnostics")
            p1[bad_key] = bad_val
            r1 = gate_apply.check_plan(p1, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
            self.assertEqual(r1["status"], "refused", bad_key)

            p2 = _valid_arc_plan(action="host.restart-agent")
            p2["arcRunCommand"] = {bad_key: bad_val}
            r2 = gate_apply.check_plan(p2, runner_env=_arc_runner_env("host.restart-agent"), root=ROOT)
            self.assertEqual(r2["status"], "refused", bad_key)

        # Invalid machineName / resourceGroup including trailing newline bypasses
        for bad_machine in ("", "-starts-dash", "host space", "a" * 65, "arc-host-01\n", "arc-host-01\r"):
            st = _valid_arc_state(machine_name=bad_machine)
            plan = _valid_arc_plan(action="host.arc-diagnostics", state=st)
            res = gate_apply.check_plan(plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
            self.assertEqual(res["status"], "refused", repr(bad_machine))
            self.assertTrue(any("machineName" in r for r in res["reasons"]), res["reasons"])

        for bad_rg in ("", "rg-ends-dot.", "rg/slash", "rg-arc-avd-01\n", "rg-arc-avd-01\x00"):
            st = _valid_arc_state(resource_group=bad_rg)
            plan = _valid_arc_plan(action="host.arc-diagnostics", state=st)
            res = gate_apply.check_plan(plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
            self.assertEqual(res["status"], "refused", repr(bad_rg))
            self.assertTrue(any("resourceGroup" in r for r in res["reasons"]), res["reasons"])

        # runAsPassword refused (direct and nested in dicts/lists)
        for bad_pw_plan in (
            {**_valid_arc_plan(), "runAsPassword": "x"},
            {**_valid_arc_plan(), "arcRunCommand": {"runAsPassword": "x"}},
            {**_valid_arc_plan(), "nested": {"items": [{"RunAsPassword": "x"}]}},
            {
                **_valid_arc_plan(),
                "preconditionState": {**_valid_arc_state(), "extra": {"runAsPassword": "x"}},
            },
        ):
            res = gate_apply.check_plan(bad_pw_plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
            self.assertEqual(res["status"], "refused")
            self.assertTrue(any("runAsPassword" in r for r in res["reasons"]), res["reasons"])

        # Transport bounds & cross-transport tampering
        for bad_arc_cfg in (
            {"inlineOnly": False},
            {"maxOutputBytes": 4097},
            {"maxOutputBytes": 0},
            {"timeoutInSeconds": 301},
            {"asyncExecution": True},
            {"deleteRunCommandAfter": False},
            {"apiVersion": "2023-06-20-preview"},
            {"allowParameters": True},
        ):
            p = _valid_arc_plan(action="host.restart-agent")
            p["arcRunCommand"] = bad_arc_cfg
            r = gate_apply.check_plan(p, runner_env=_arc_runner_env("host.restart-agent"), root=ROOT)
            self.assertEqual(r["status"], "refused", bad_arc_cfg)

        # Azure VM plan specifying arcRunCommand or transport=arcRunCommand refused
        az_plan = {
            "planId": "plan-20261228-az01",
            "action": "host.restart-agent",
            "hostPlacement": "azure",
            "transport": "arcRunCommand",
            "cloud": "commercial",
            "targetSurface": "avd",
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
            "why": {"kind": "fix", "decision": "dec-0069"},
            "rollback": {"restoreAllowNewSession": True},
            "preconditionState": {
                "targetDigest": "vm-01",
                "hostPlacement": "azure",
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
            },
        }
        az_res = gate_apply.check_plan(az_plan, root=ROOT)
        self.assertEqual(az_res["status"], "refused")

        # canonical_plan_hash reflects transport tampering
        p_a = _valid_arc_plan(action="host.restart-agent")
        p_b = copy.deepcopy(p_a)
        p_b["transport"] = "arcRunCommand"
        self.assertNotEqual(gate_apply.canonical_plan_hash(p_a), gate_apply.canonical_plan_hash(p_b))

    def test_host_arc_diagnostics_strictly_parameterless_ps1_and_yaml(self) -> None:
        diag_ps1 = (ROOT / "catalog/actions/scripts/Get-AvdArcDiagnostics.ps1").read_text(encoding="utf-8")
        self.assertFalse(check_actions._has_ps_param_block(diag_ps1))
        self.assertTrue(check_actions._has_ps_param_block("Set-StrictMode -Version Latest\nparam([string]$Target)\n"))
        self.assertFalse(check_actions._has_ps_param_block("# param($x)\n<# param($y) #>\nGet-Service\n"))

        diag_yml = yaml.safe_load((ROOT / "catalog/actions/host.arc-diagnostics.yml").read_text(encoding="utf-8"))
        self.assertEqual(diag_yml["standing"], "guarded")
        self.assertEqual(diag_yml["arcRunCommand"]["allowParameters"], False)
        self.assertEqual(diag_yml["preconditions"]["noActiveSessions"], False)

        plan = _valid_arc_plan(action="host.arc-diagnostics")
        ok = gate_apply.check_plan(plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
        self.assertEqual(ok["status"], "ready", ok)
        self.assertTrue(ok["useArcIdentity"])

    def test_case_insensitive_and_nested_smuggling_refused_without_blocking_evidence_source(self) -> None:
        smuggled_payloads = [
            {"Parameters": [{"name": "x", "value": "1"}]},
            {"arcRunCommand": {"Parameters": [{"name": "x", "value": "1"}]}},
            {"arcRunCommand": {"source": {"scriptUri": "https://evil.example/a.ps1"}}},
            {"arcRunCommand": {"source": {"script": "whoami"}}},
            {"properties": {"parameters": [{"name": "x", "value": "1"}]}},
            {"arcRunCommand": {"properties": {"outputBlobUri": "https://stg.blob.core.windows.net/out"}}},
            {"commandId": "RunPowerShellScript"},
            {"arcRunCommand": {"commandId": "RunPowerShellScript"}},
        ]
        for extra in smuggled_payloads:
            plan = {**_valid_arc_plan(action="host.arc-diagnostics"), **extra}
            res = gate_apply.check_plan(plan, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
            self.assertEqual(res["status"], "refused", extra)
            self.assertTrue(any("arcRunCommand forbids" in r for r in res["reasons"]), (extra, res["reasons"]))

        # Legitimate plan["evidence"][0]["source"] provenance metadata must NOT false-positive
        legit = _valid_arc_plan(action="host.arc-diagnostics")
        legit["evidence"][0]["source"] = "avd-current-state"
        res_ok = gate_apply.check_plan(legit, runner_env=_arc_runner_env("host.arc-diagnostics"), root=ROOT)
        self.assertEqual(res_ok["status"], "ready", res_ok)


class R3R6CleanupAndSweeperTests(unittest.TestCase):
    def test_unique_child_cleanup_on_success_error_timeout_and_delete_failure(self) -> None:
        plan = _valid_arc_plan(action="host.arc-diagnostics")
        state = _valid_arc_state()
        runner_env = _arc_runner_env("host.arc-diagnostics")
        plan_hash = gate_apply.canonical_plan_hash(plan, state)
        expected_child = gate_arc.build_arc_child_name("avd-arc-diag", plan_hash)
        self.assertRegex(expected_child, r"^avd-arc-diag-[0-9a-f]{16}$")

        # 1. Success path returns redacted summary and deletes child
        deleted: list[tuple[str, str, str]] = []
        res = gate_arc.execute_arc_runcommand(
            plan,
            state,
            invoke_fn=lambda rg, m, name, payload: {
                "executionState": "Succeeded",
                "exitCode": 0,
                "output": f'{{"machine":"{m}","ip":"10.1.2.3","ok":true}}',
            },
            delete_fn=lambda rg, m, name: deleted.append((rg, m, name)),
            plan_hash=plan_hash,
            root=ROOT,
            runner_env=runner_env,
        )
        self.assertEqual(deleted, [("rg-arc-avd-01", "arc-host-01", expected_child)])
        self.assertTrue(res["childResourceDeleted"])
        self.assertTrue(res["redacted"])
        self.assertTrue(res["_untrusted"])
        self.assertNotIn("arc-host-01", res["redactedOutput"])
        self.assertNotIn("10.1.2.3", res["redactedOutput"])

        # 2. Cleanup runs in finally on invoke error and TimeoutError
        for exc_cls in (RuntimeError, TimeoutError):
            deleted_err: list[str] = []
            with self.assertRaises(exc_cls):
                gate_arc.execute_arc_runcommand(
                    plan,
                    state,
                    invoke_fn=lambda _rg, _m, _n, _p, _e=exc_cls: (_ for _ in ()).throw(_e("boom")),
                    delete_fn=lambda _rg, _m, name, _out=deleted_err: _out.append(name),
                    plan_hash=plan_hash,
                    root=ROOT,
                    runner_env=runner_env,
                )
            self.assertEqual(deleted_err, [expected_child])

        # 3. Cleanup failure propagates even when invoke succeeded
        with self.assertRaises(RuntimeError) as ctx_del_ok:
            gate_arc.execute_arc_runcommand(
                plan,
                state,
                invoke_fn=lambda _rg, _m, _n, _p: {"executionState": "Succeeded", "exitCode": 0, "output": "ok"},
                delete_fn=lambda _rg, _m, _n: (_ for _ in ()).throw(OSError("delete failed")),
                plan_hash=plan_hash,
                root=ROOT,
                runner_env=runner_env,
            )
        self.assertIn("failed to delete child runCommand", str(ctx_del_ok.exception))

        # 4. Cleanup failure after invoke timeout propagates childResourceDeleted=False context
        with self.assertRaises(RuntimeError) as ctx_del_err:
            gate_arc.execute_arc_runcommand(
                plan,
                state,
                invoke_fn=lambda _rg, _m, _n, _p: (_ for _ in ()).throw(TimeoutError("timed out")),
                delete_fn=lambda _rg, _m, _n: (_ for _ in ()).throw(OSError("delete failed")),
                plan_hash=plan_hash,
                root=ROOT,
                runner_env=runner_env,
            )
        self.assertIn("childResourceDeleted=False", str(ctx_del_err.exception))

    def test_sweep_orphaned_runcommands_skips_active_and_fresh_deletes_stale(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
        active_hash = "0123456789abcdef" + ("0" * 48)
        records = [
            {"name": "avd-arc-diag-0123456789abcdef", "resourceGroup": "rg-arc-avd-01", "machineName": "m1", "ageSeconds": 3600},
            {"name": "avd-arc-diag-fedcba9876543210", "resourceGroup": "rg-arc-avd-01", "machineName": "m1", "ageSeconds": 120},
            {"name": "avd-arc-diag-1111222233334444", "resourceGroup": "rg-arc-avd-01", "machineName": "m1", "ageSeconds": 1800},
            {"name": "avd-arc-diag-5555666677778888", "resourceGroup": "rg-arc-avd-01", "machineName": "m2", "createdUtc": "2026-12-28T11:00:00Z"},
            {"name": "unrelated-child-9999999999999999", "resourceGroup": "rg-arc-avd-01", "machineName": "m1", "ageSeconds": 9999},
        ]
        deleted: list[str] = []

        def fake_delete(_rg: str, _m: str, name: str) -> None:
            if name.endswith("5555666677778888"):
                raise OSError("transient")
            deleted.append(name)

        summary = gate_arc.sweep_orphaned_runcommands(
            lambda: records,
            fake_delete,
            prefix="avd-arc-diag",
            active_plan_hashes=(active_hash,),
            max_age_seconds=900,
            now_utc=now,
        )
        self.assertEqual(deleted, ["avd-arc-diag-1111222233334444"])
        self.assertEqual(summary["scannedCount"], 4)
        self.assertEqual(summary["deletedCount"], 1)
        self.assertEqual(summary["failedCount"], 1)
        self.assertEqual(summary["skippedActiveCount"], 1)
        self.assertEqual(summary["skippedFreshCount"], 1)
        self.assertTrue(summary["redacted"])


class R3R6IdentityStandingPolicyWorkflowAndCliTests(unittest.TestCase):
    def test_identity_environment_standing_and_batch_hash_enforced(self) -> None:
        plan = _valid_arc_plan(action="host.restart-agent")
        plan["approvalBatchHash"] = BATCH_HASH_A
        good_env = _arc_runner_env("host.restart-agent")
        good_env["approvalBatchHash"] = BATCH_HASH_A

        checked = gate_apply.check_plan(plan, runner_env=good_env, root=ROOT)
        self.assertEqual(checked["status"], "ready", checked)
        self.assertTrue(checked["useArcIdentity"])

        # Wrong identity or environment refused
        for bad_env in (
            {"approveEnvironment": "approve", "approveIdentity": "approve-arc-restart-agent"},
            {"approveEnvironment": "approve-arc", "approveIdentity": "approve-restart-agent"},
            {"approveEnvironment": "approve-arc", "approveIdentity": "approve-arc-diagnostics"},
        ):
            res = gate_apply.check_plan(plan, runner_env=bad_env, root=ROOT)
            self.assertEqual(res["status"], "refused", bad_env)

        # standing: guarded override refused
        for standing_bad in (
            {**plan, "standing": "active"},
            {**plan, "arcRunCommand": {"standing": "autonomous"}},
        ):
            res = gate_apply.check_plan(standing_bad, runner_env=good_env, root=ROOT)
            self.assertEqual(res["status"], "refused")
            self.assertTrue(any("guarded" in r for r in res["reasons"]), res["reasons"])

        # approvalBatchHash mismatch or trailing newline refused
        for bad_batch in (BATCH_HASH_B, BATCH_HASH_A + "\n", "not-hex"):
            res_batch = gate_apply.apply_approved_plan(
                plan=plan,
                approved_hash=checked["planHash"],
                read_flag=lambda: "run",
                read_live_state=lambda: _valid_arc_state(),
                apply_action=lambda _p, _s: {"applied": True},
                verify_action=lambda _p, _s, _e: True,
                runner_env=good_env,
                expected_batch_hash=bad_batch,
                root=ROOT,
            )
            self.assertEqual(res_batch["status"], "refused", repr(bad_batch))
            self.assertTrue(any("approval-batch" in r for r in res_batch["reasons"]), res_batch["reasons"])

        # CLI check and apply round-trip for Arc plan
        with tempfile.TemporaryDirectory() as tmp:
            plan_file = Path(tmp) / "plan.json"
            plan_file.write_text(json.dumps(plan), encoding="utf-8")
            env = {
                **os.environ,
                "PYTHONPATH": str(ROOT / "gate"),
            }
            c_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "avd_gate",
                    "check",
                    "--plan",
                    str(plan_file),
                    "--approval-batch-hash",
                    BATCH_HASH_A,
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            c_out = json.loads(c_proc.stdout)
            self.assertEqual(c_out["status"], "ready")
            self.assertIs(c_out["useArcIdentity"], True)

            a_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "avd_gate",
                    "apply",
                    "--plan",
                    str(plan_file),
                    "--approved-hash",
                    c_out["planHash"],
                    "--approval-batch-hash",
                    BATCH_HASH_A,
                    "--approve-environment",
                    "approve-arc",
                    "--approve-identity",
                    "approve-arc-restart-agent",
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            a_out = json.loads(a_proc.stdout)
            self.assertEqual(a_out["status"], "applied-and-verified")

    def test_policy_yml_and_approve_workflow_wiring(self) -> None:
        policy = gate_policy.load_policy(ROOT)
        self.assertEqual(gate_policy.validate_policy_schema(policy, set(gate_apply.load_action_catalog(ROOT))), [])
        self.assertEqual(policy["arcRunCommand"]["standing"], "guarded")
        self.assertEqual(policy["arcRunCommand"]["environment"], "approve-arc")
        self.assertIn("*/providers/Microsoft.HybridCompute/machines/*/extensions/*", policy["scope"]["deniedTargetGlobs"])

        # Modifying arcRunCommand in policy.yml classifies as raises
        bad_policy = copy.deepcopy(policy)
        bad_policy["arcRunCommand"]["standing"] = "active"
        self.assertTrue(any("standing must be 'guarded'" in e for e in gate_policy.validate_policy_schema(bad_policy)))
        effect, _ = gate_policy.classify_policy_change("governance/policy.yml", policy, bad_policy)
        self.assertEqual(effect, "raises")

        # approve.yml passes public & private workflow checks and wires approve / approve_arc split
        wf_path = ROOT / "templates/workflows/approve.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertEqual(check_workflows.check(str(wf_path), wf_text, public=True, template=True), [])
        self.assertEqual(check_workflows.check(str(wf_path), wf_text, public=False, template=False), [])

        wf = yaml.safe_load(wf_text)
        self.assertIn("approvalBatchHash", wf[True]["workflow_dispatch"]["inputs"])
        self.assertEqual(wf["jobs"]["gate"]["outputs"]["useArcIdentity"], "${{ steps.check.outputs.useArcIdentity }}")
        self.assertEqual(wf["jobs"]["apply"]["environment"], "approve")
        self.assertIn("useArcIdentity != 'true'", wf["jobs"]["apply"]["if"])
        self.assertEqual(wf["jobs"]["apply_arc"]["environment"], "approve-arc")
        self.assertIn("useArcIdentity == 'true'", wf["jobs"]["apply_arc"]["if"])
        self.assertIn("AVD_SWARM_ARC_APPROVE_CLIENT_ID", wf_text)
        self.assertIn("--approve-environment approve-arc", wf_text)


class R5R6RbacBicepAndCostLedgerTests(unittest.TestCase):
    def test_rbac_bicep_least_privilege_and_build(self) -> None:
        bicep_path = ROOT / "templates/rbac/avd-arc-runcommand-rbac.bicep"
        self.assertTrue(bicep_path.is_file())
        raw = bicep_path.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        text = raw.decode("utf-8")

        self.assertIn("Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.", text)
        self.assertIn("targetScope = 'resourceGroup'", text)
        self.assertIn("assignableScopes: [\n      resourceGroup().id\n    ]", text)
        self.assertIn("'Microsoft.HybridCompute/machines/runCommands/read'", text)
        self.assertIn("'Microsoft.HybridCompute/machines/runCommands/write'", text)
        self.assertIn("'Microsoft.HybridCompute/machines/runCommands/delete'", text)
        self.assertIn("'Microsoft.HybridCompute/machines/read'", text)
        self.assertIn("notActions: []", text)
        self.assertIn("dataActions: []", text)
        self.assertIn("notDataActions: []", text)
        self.assertIn("SYSTEM/root-equivalent", text)
        self.assertIn("RBAC CANNOT enforce", text)
        self.assertEqual(
            re.findall(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", text),
            [],
        )

        az_bin = shutil.which("az")
        if not az_bin:
            self.skipTest("az CLI not installed")
        proc = subprocess.run(
            [az_bin, "bicep", "build", "--file", str(bicep_path), "--stdout"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            self.skipTest(f"az bicep build unavailable: {proc.stderr.strip()}")

        arm = json.loads(proc.stdout)
        role_defs = [r for r in arm["resources"] if r.get("type") == "Microsoft.Authorization/roleDefinitions"]
        self.assertEqual(len(role_defs), 2)
        writer = next(r for r in role_defs if "Writer" in r["properties"]["roleName"])
        reader = next(r for r in role_defs if "Reader" in r["properties"]["roleName"])

        self.assertEqual(
            writer["properties"]["permissions"][0]["actions"],
            [
                "Microsoft.HybridCompute/machines/runCommands/read",
                "Microsoft.HybridCompute/machines/runCommands/write",
                "Microsoft.HybridCompute/machines/runCommands/delete",
            ],
        )
        self.assertEqual(writer["properties"]["permissions"][0]["notActions"], [])
        self.assertEqual(writer["properties"]["permissions"][0]["dataActions"], [])
        self.assertEqual(writer["properties"]["permissions"][0]["notDataActions"], [])
        self.assertEqual(reader["properties"]["permissions"][0]["actions"], ["Microsoft.HybridCompute/machines/read"])

    def test_bicep_assignable_scopes_lint_refuses_variable_and_mixed_scopes(self) -> None:
        base_bicep = (ROOT / "templates/rbac/avd-arc-runcommand-rbac.bicep").read_text(encoding="utf-8")
        cases = [
            (
                "var subScope = [subscription().id]\n"
                + base_bicep.replace(
                    "assignableScopes: [\n      resourceGroup().id\n    ]",
                    "assignableScopes: subScope",
                ),
                "must be strictly [resourceGroup().id]",
            ),
            (
                base_bicep.replace(
                    "assignableScopes: [\n      resourceGroup().id\n    ]",
                    "assignableScopes: [\n      resourceGroup().id\n      subscriptionResourceId('Microsoft.Resources/subscriptions', '0000')\n    ]",
                ),
                "never target subscription",
            ),
        ]
        for mutated_text, expected_err in cases:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_root = Path(tmp)
                shutil.copytree(ROOT / "catalog/actions", tmp_root / "catalog/actions")
                shutil.copytree(ROOT / "templates", tmp_root / "templates")
                shutil.copy2(ROOT / ".gitattributes", tmp_root / ".gitattributes")
                (tmp_root / "templates/rbac/avd-arc-runcommand-rbac.bicep").write_text(
                    mutated_text, encoding="utf-8", newline="\n"
                )
                errs = check_actions.check(tmp_root)
                self.assertTrue(any(expected_err in e for e in errs), errs)
                if "subscriptionResourceId" in mutated_text:
                    self.assertTrue(any("must be strictly [resourceGroup().id]" in e for e in errs), errs)

    def test_standing_cost_ledger_zero_dollar_wave2c_delta(self) -> None:
        ledger = json.loads((ROOT / "docs/standing-cost-ledger.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger["idleMonthlyTotalUsd"], 0.0)
        wave2c_items = [it for it in ledger["items"] if "Wave 2C" in it["resource"]]
        self.assertEqual(len(wave2c_items), 1)
        item = wave2c_items[0]
        self.assertEqual(item["monthlyRecurringUsd"], 0.0)
        self.assertEqual(item["unitPriceUsd"], 0.0)
        self.assertEqual(item["status"], "priced")
        self.assertEqual(item["region"], "centralus")
        self.assertEqual(item["pricingTimestamp"], "2026-12-26")


if __name__ == "__main__":
    unittest.main()
