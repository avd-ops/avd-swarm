# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for gate/avd_gate/apply.py and templates/workflows/approve.yml (spec section 5, 5a, 6d, 6f; avd-swarm#43)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gate"))
sys.path.insert(0, str(ROOT / "scripts"))
import check_workflows
from avd_gate import apply as gate_apply


def valid_live_state() -> dict:
    return {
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


def valid_plan(live: dict | None = None) -> dict:
    state = live if live is not None else valid_live_state()
    return {
        "planId": "plan-20261108-0001",
        "action": "host.drain",
        "cloud": "commercial",
        "targetSurface": "avd",
        "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0001"},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": state,
    }


class GateApplyTests(unittest.TestCase):
    def test_valid_plan_passes_gate_and_applies_when_live_state_matches_hash(self):
        plan = valid_plan()
        checked = gate_apply.check_plan(plan)
        self.assertEqual(checked["status"], "ready", checked)
        self.assertEqual(checked["failedCount"], 0)
        self.assertEqual(checked["passedCount"], 4)

        applied_calls = []
        res = gate_apply.apply_approved_plan(
            plan=plan,
            approved_hash=checked["planHash"],
            read_flag=lambda: "run",
            read_live_state=valid_live_state,
            apply_action=lambda p, s: (applied_calls.append(p["planId"]) or {"drained": True}),
            verify_action=lambda _p, _s, eff: eff.get("drained") is True,
        )
        self.assertEqual(res["status"], "applied-and-verified")
        self.assertEqual(applied_calls, ["plan-20261108-0001"])

        md = gate_apply.redacted_summary_markdown(res)
        self.assertIn("plan-20261108-0001", md)
        self.assertIn("applied-and-verified", md)
        self.assertNotIn("host-digest-01", md)

    def test_kill_switch_halt_actions_or_unreadable_refuses_before_apply(self):
        plan = valid_plan()
        approved_hash = gate_apply.check_plan(plan)["planHash"]
        applied = []
        for flag_fn in (lambda: "halt-actions", lambda: "halt-all", lambda: (_ for _ in ()).throw(RuntimeError("boom"))):
            res = gate_apply.apply_approved_plan(
                plan=plan,
                approved_hash=approved_hash,
                read_flag=flag_fn,
                read_live_state=valid_live_state,
                apply_action=lambda _p, _s: (applied.append(1) or {}),
                verify_action=lambda _p, _s, _e: True,
            )
            self.assertEqual(res["status"], "refused")
        self.assertEqual(applied, [])

    def test_live_state_drift_changes_hash_or_trips_precondition_and_refuses(self):
        plan = valid_plan()
        approved_hash = gate_apply.check_plan(plan)["planHash"]
        applied = []

        # Case 1: another admin already drained the host before apply ran (notDrainedByOthers + hash drift)
        drifted = valid_live_state()
        drifted["allowNewSession"] = False
        res = gate_apply.apply_approved_plan(
            plan=plan,
            approved_hash=approved_hash,
            read_flag=lambda: "run",
            read_live_state=lambda: drifted,
            apply_action=lambda _p, _s: (applied.append(1) or {}),
            verify_action=lambda _p, _s, _e: True,
        )
        self.assertEqual(res["status"], "refused")
        self.assertEqual(applied, [])

        # Case 2: preconditions pass, but targetDigest changed underneath the approved hash
        retargeted = valid_live_state()
        retargeted["targetDigest"] = "host-digest-02"
        res2 = gate_apply.apply_approved_plan(
            plan=plan,
            approved_hash=approved_hash,
            read_flag=lambda: "run",
            read_live_state=lambda: retargeted,
            apply_action=lambda _p, _s: (applied.append(1) or {}),
            verify_action=lambda _p, _s, _e: True,
        )
        self.assertEqual(res2["status"], "refused")
        self.assertTrue(any("differs from approved hash" in r for r in res2["reasons"]))
        self.assertEqual(applied, [])

    def test_missing_positive_verification_fails_closed(self):
        plan = valid_plan()
        approved_hash = gate_apply.check_plan(plan)["planHash"]
        res = gate_apply.apply_approved_plan(
            plan=plan,
            approved_hash=approved_hash,
            read_flag=lambda: "run",
            read_live_state=valid_live_state,
            apply_action=lambda _p, _s: {"drained": True},
            verify_action=lambda _p, _s, _e: False,
        )
        self.assertEqual(res["status"], "verification-failed")
        self.assertEqual(res["failedCount"], 1)

    def test_host_preconditions_and_why_rules_fail_closed(self):
        bad_plan = valid_plan()
        bad_plan["why"] = {"kind": "fix", "draft": {"alternatives": []}}
        self.assertTrue(any("C18" in r for r in gate_apply.why_refusals(bad_plan)))

        occupied = valid_live_state()
        occupied["activeSessions"] = 2
        self.assertTrue(any("noActiveSessions" in r for r in gate_apply.host_precondition_refusals("host.restart-agent", occupied)))

        deallocated = valid_live_state()
        deallocated["powerState"] = "deallocated"
        self.assertTrue(any("deallocated" in r for r in gate_apply.host_precondition_refusals("host.drain", deallocated)))

    def test_cli_and_approve_workflow_template(self):
        wf_path = ROOT / "templates/workflows/approve.yml"
        self.assertTrue(wf_path.is_file())
        self.assertEqual(
            check_workflows.check(str(wf_path), wf_path.read_text(encoding="utf-8"), public=True, template=True),
            [],
        )
        self.assertEqual(
            check_workflows.check(str(wf_path), wf_path.read_text(encoding="utf-8"), public=False, template=False),
            [],
        )

        with tempfile.TemporaryDirectory() as tmp:
            plan = valid_plan()
            plan_file = Path(tmp) / "plan.json"
            plan_file.write_text(json.dumps(plan), encoding="utf-8")
            check_proc = subprocess.run(
                [sys.executable, "-m", "avd_gate", "check", "--plan", str(plan_file)],
                cwd=str(ROOT),
                env={"PYTHONPATH": str(ROOT / "gate")},
                capture_output=True,
                text=True,
                check=True,
            )
            check_out = json.loads(check_proc.stdout)
            self.assertEqual(check_out["status"], "ready")

            apply_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "avd_gate",
                    "apply",
                    "--plan",
                    str(plan_file),
                    "--approved-hash",
                    check_out["planHash"],
                ],
                cwd=str(ROOT),
                env={"PYTHONPATH": str(ROOT / "gate")},
                capture_output=True,
                text=True,
                check=True,
            )
            apply_out = json.loads(apply_proc.stdout)
            self.assertEqual(apply_out["status"], "applied-and-verified")

    def test_usgov_c26_contract_and_cloud_boundary_gate(self):
        c26 = json.loads((ROOT / "contracts/cloud-environments.json").read_text(encoding="utf-8"))
        self.assertEqual(c26["schema"], "avd-cloud-environments/v1")
        self.assertEqual(c26["version"], 1)
        self.assertEqual(set(c26["clouds"]), {"commercial", "usgov"})
        self.assertEqual(c26["clouds"]["usgov"]["armEndpoint"], "https://management.usgovcloudapi.net")
        self.assertEqual(c26["clouds"]["usgov"]["graphEndpoint"], "https://graph.microsoft.us")
        self.assertEqual(c26["clouds"]["usgov"]["loginEndpoint"], "https://login.microsoftonline.us")

        # Valid usgov plan with matching C18 why.cloud, live state cloud, and runner OIDC environment
        usgov_live = valid_live_state()
        usgov_live["cloud"] = "usgov"
        usgov_live["azureEnvironment"] = "AzureUSGovernment"
        usgov_live["graphEnvironment"] = "USGov"
        usgov_plan = valid_plan(usgov_live)
        usgov_plan["cloud"] = "usgov"
        usgov_plan["why"]["cloud"] = "usgov"
        checked = gate_apply.check_plan(usgov_plan)
        self.assertEqual(checked["status"], "ready", checked)
        self.assertNotEqual(checked["planHash"], gate_apply.check_plan(valid_plan())["planHash"])

        # Mismatched C18 why.cloud fails closed
        mismatch_why = valid_plan(usgov_live)
        mismatch_why["cloud"] = "usgov"
        mismatch_why["why"]["cloud"] = "commercial"
        self.assertEqual(gate_apply.check_plan(mismatch_why)["status"], "refused")

        # Mismatched live estate cloud fails closed
        commercial_live = valid_live_state()
        commercial_live["cloud"] = "commercial"
        res = gate_apply.apply_approved_plan(
            plan=usgov_plan,
            approved_hash=checked["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: commercial_live,
            apply_action=lambda _p, _s: {"drained": True},
            verify_action=lambda _p, _s, _e: True,
        )
        self.assertEqual(res["status"], "refused")
        self.assertTrue(any("does not match approved C9 plan cloud" in r for r in res["reasons"]))

        # Mismatched runner OIDC Azure/Graph environment fails closed before any action
        bad_oidc = gate_apply.check_plan(
            usgov_plan,
            runner_env={
                "azureEnvironment": "AzureCloud",
                "graphEnvironment": "Global",
                "armEndpoint": "https://management.azure.com",
                "graphEndpoint": "https://graph.microsoft.com",
            },
        )
        self.assertEqual(bad_oidc["status"], "refused")
        self.assertGreaterEqual(bad_oidc["failedCount"], 4)

        # Under avd-assess@v5.12.0, usgov allows Frontline Dedicated (win365Frontline=True)
        # while failing closed on Frontline Shared (win365FrontlineShared=False).
        from copy import deepcopy

        from avd_gate import evidence as gate_evidence

        for ded_mode in ("frontline", "frontlineDedicated"):
            w365_plan = valid_plan(usgov_live)
            w365_plan["cloud"] = "usgov"
            w365_plan["why"]["cloud"] = "usgov"
            w365_plan["targetSurface"] = "win365"
            w365_plan["networkConnectionType"] = "mhn"
            w365_plan["provisioningMode"] = ded_mode
            self.assertEqual(gate_evidence.cloud_refusals(w365_plan, usgov_live), [], ded_mode)

        for shared_mode in ("frontlineShared", "flex-shared"):
            shared_gov = valid_plan(usgov_live)
            shared_gov["cloud"] = "usgov"
            shared_gov["why"]["cloud"] = "usgov"
            shared_gov["targetSurface"] = "win365"
            shared_gov["provisioningMode"] = shared_mode
            shared_gov_reasons = gate_evidence.cloud_refusals(shared_gov, usgov_live)
            self.assertTrue(any("win365FrontlineShared" in r and "usgov" in r for r in shared_gov_reasons), shared_gov_reasons)

        comm_live = valid_live_state()
        comm_live["cloud"] = "commercial"
        comm_shared = valid_plan(comm_live)
        comm_shared["cloud"] = "commercial"
        comm_shared["why"]["cloud"] = "commercial"
        comm_shared["targetSurface"] = "win365"
        comm_shared["provisioningMode"] = "frontlineShared"
        self.assertEqual(gate_evidence.cloud_refusals(comm_shared, comm_live), [])

        # Mixed plan Dedicated + state Shared (via provisioningMode or win365-handoff/v1 fields) MUST fail closed in usgov
        mixed_state_cases = (
            {"provisioningMode": "frontlineShared"},
            {"edition": "flex-shared"},
            {"provisioningType": "shared"},
            {"policyStarter": {"provisioningType": "shared"}},
            {"concurrencyMode": "shared-non-persistent-1-to-1"},
        )
        for state_extra in mixed_state_cases:
            mixed_plan = valid_plan(usgov_live)
            mixed_plan["cloud"] = "usgov"
            mixed_plan["why"]["cloud"] = "usgov"
            mixed_plan["targetSurface"] = "win365"
            mixed_plan["provisioningMode"] = "frontline"
            mixed_state = {**usgov_live, **state_extra}
            mixed_reasons = gate_evidence.cloud_refusals(mixed_plan, mixed_state)
            self.assertTrue(
                any("win365FrontlineShared" in r and "usgov" in r for r in mixed_reasons),
                (state_extra, mixed_reasons),
            )

        # Disabled capabilities in usgov (confidentialVms, bastionDeveloperSku) fail closed via check_plan
        for disabled_cap in ("confidentialVms", "bastionDeveloperSku"):
            cap_plan = valid_plan(usgov_live)
            cap_plan["cloud"] = "usgov"
            cap_plan["why"]["cloud"] = "usgov"
            cap_plan["requiredCapabilities"] = [disabled_cap]
            cap_check = gate_apply.check_plan(cap_plan)
            self.assertEqual(cap_check["status"], "refused", disabled_cap)
            self.assertTrue(any(disabled_cap in r for r in cap_check["reasons"]), cap_check["reasons"])

        # Synthetic cloud_envs where MHN and Frontline are disabled still fail closed
        disabled_w365_envs = deepcopy(gate_apply.CLOUD_ENVIRONMENTS)
        disabled_w365_envs["usgov"]["capabilities"]["win365RequiresAnc"] = True
        disabled_w365_envs["usgov"]["capabilities"]["win365Frontline"] = False
        disabled_w365_envs["usgov"]["capabilities"]["win365FrontlineSupported"] = False
        disabled_reasons = gate_evidence.cloud_refusals(w365_plan, cloud_envs=disabled_w365_envs)
        self.assertTrue(any("MHN" in r or "ANC" in r for r in disabled_reasons), disabled_reasons)
        self.assertTrue(any("Frontline" in r for r in disabled_reasons), disabled_reasons)

        # Missing plan.cloud fails closed (never defaults to commercial)
        no_cloud = valid_plan()
        no_cloud.pop("cloud", None)
        no_cloud_check = gate_apply.check_plan(no_cloud)
        self.assertEqual(no_cloud_check["status"], "refused")
        self.assertTrue(any("missing required 'cloud'" in r for r in no_cloud_check["reasons"]))

    def test_usgov_readonly_agent_and_runner_endpoint_routing(self):
        sys.path.insert(0, str(ROOT / "spikes/s1a/agent_api"))
        sys.path.insert(0, str(ROOT / "gateway"))
        sys.path.insert(0, str(ROOT / "runner"))
        import runbook_endpoint
        from avd_gateway import flag as gw_flag
        from avd_runner import alert as runner_alert

        gov = runbook_endpoint.resolve_cloud_endpoints("usgov", "contoso.onmicrosoft.us")
        self.assertEqual(gov["resourceManager"], "https://management.usgovcloudapi.net")
        self.assertEqual(gov["graphEndpoint"], "https://graph.microsoft.us")
        self.assertEqual(gov["loginEndpoint"], "https://login.microsoftonline.us")
        self.assertEqual(gov["logAnalyticsEndpoint"], "https://api.loganalytics.us")
        self.assertEqual(gov["issuer"], "https://login.microsoftonline.us/contoso.onmicrosoft.us/v2.0")
        with self.assertRaises(ValueError):
            runbook_endpoint.resolve_cloud_endpoints("dod")

        urls = []
        reader = gw_flag.arm_flag_reader(
            lambda u: (urls.append(u) or {"tags": {"avd-swarm-switch": "run"}}),
            "sub-1",
            "rg-1",
            "avd-swarm-switch",
            cloud="usgov",
        )
        self.assertEqual(reader(), "run")
        self.assertTrue(urls[0].startswith("https://management.usgovcloudapi.net/subscriptions/sub-1/"))

        q = runner_alert.Queue("govacct", "alerts", cloud="usgov")
        self.assertEqual(q.base, "https://govacct.queue.core.usgovcloudapi.net/alerts/messages")

    def test_catalog_rate_limits_circuit_breaker_run_command_and_secrets(self):
        # Unknown action outside catalog/actions/ is refused
        unknown = valid_plan()
        unknown["action"] = "host.nonexistent"
        res_unknown = gate_apply.check_plan(unknown)
        self.assertEqual(res_unknown["status"], "refused")
        self.assertTrue(any("not in catalog/actions/" in r for r in res_unknown["reasons"]))

        # Per-hour rate limit (host.drain cap is 4/hour)
        over_hour = valid_live_state()
        over_hour["plansInLastHour"] = 4
        res_hour = gate_apply.check_plan(valid_plan(over_hour))
        self.assertEqual(res_hour["status"], "refused")
        self.assertTrue(any("limits.perHour" in r for r in res_hour["reasons"]))

        # Per-host-per-day rate limit (host.restart-agent cap is 1/day)
        over_day = valid_live_state()
        over_day["plansForHostInLast24h"] = 1
        restart_plan = valid_plan(over_day)
        restart_plan["action"] = "host.restart-agent"
        res_day = gate_apply.check_plan(restart_plan)
        self.assertEqual(res_day["status"], "refused")
        self.assertTrue(any("limits.perHostPerDay" in r for r in res_day["reasons"]))

        # 24-hour circuit breaker trips at 3 failures
        tripped = valid_live_state()
        tripped["failuresInLast24h"] = 3
        res_cb = gate_apply.check_plan(valid_plan(tripped))
        self.assertEqual(res_cb["status"], "refused")
        self.assertTrue(any("circuit breaker tripped" in r for r in res_cb["reasons"]))

        # Run Command validation: valid pinned hash & identity pass; tampered hash, wrong identity, or parameters fail
        good_rc = valid_plan()
        good_rc["action"] = "host.restart-agent"
        good_rc["runCommand"] = {
            "script": "catalog/actions/scripts/Restart-AvdAgent.ps1",
            "sha256": "1d9b4aae7ac8184909faeae7d8bcaa379a82277a2c11e4917101661006126848",
            "identity": "approve-restart-agent",
            "deleteRunCommandAfter": True,
        }
        self.assertEqual(gate_apply.check_plan(good_rc)["status"], "ready")

        bad_rc = json.loads(json.dumps(good_rc))
        bad_rc["runCommand"]["sha256"] = "0" * 64
        bad_rc["runCommand"]["identity"] = "approve-group"
        bad_rc["runCommand"]["parameters"] = ["--force"]
        res_bad_rc = gate_apply.check_plan(bad_rc)
        self.assertEqual(res_bad_rc["status"], "refused")
        self.assertTrue(any("runCommand.sha256" in r for r in res_bad_rc["reasons"]))
        self.assertTrue(any("runCommand.identity" in r for r in res_bad_rc["reasons"]))
        self.assertTrue(any("takes no parameters" in r for r in res_bad_rc["reasons"]))

        # Secrets in plan or state are always refused (host.reregister secretsInActionOnly)
        secret_plan = valid_plan()
        secret_plan["action"] = "host.reregister"
        secret_plan["registrationToken"] = "redacted-placeholder"
        res_secret = gate_apply.check_plan(secret_plan)
        self.assertEqual(res_secret["status"], "refused")
        self.assertTrue(any("secretsInActionOnly" in r for r in res_secret["reasons"]))

    def test_compliance_gate_floor_observer_and_regression(self):
        # may-lower plan refused by default when control is not in governance/compliance.yml
        may_lower = valid_plan()
        may_lower["complianceEffect"] = "may-lower NS-1"
        res_default = gate_apply.check_plan(may_lower)
        self.assertEqual(res_default["status"], "refused")
        self.assertTrue(any("not allowed in governance/compliance.yml" in r for r in res_default["reasons"]))
        self.assertTrue(any("observer verdict" in r for r in res_default["reasons"]))

        # With NS-1 allowed in a temp copy of compliance.yml, check floor and observer verdict
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / "catalog").mkdir()
            import shutil

            shutil.copytree(ROOT / "catalog/actions", tmp_root / "catalog/actions")
            (tmp_root / "governance").mkdir()
            (tmp_root / "governance/compliance.yml").write_text(
                "floor: 70.0\nverifyMinutes: 30\nstandards:\n  - microsoft-cloud-security-benchmark\nallowedMayLowerControls:\n  - NS-1\n",
                encoding="utf-8",
            )

            low_score_state = valid_live_state()
            low_score_state["observerVerdict"] = "allow"
            low_score_state["secureScore"] = 65.0
            low_score_plan = valid_plan(low_score_state)
            low_score_plan["complianceEffect"] = "may-lower NS-1"
            res_low = gate_apply.check_plan(low_score_plan, root=tmp_root)
            self.assertEqual(res_low["status"], "refused")
            self.assertTrue(any("below compliance floor 70.0" in r for r in res_low["reasons"]))

            # Stopping spend is never blocked by the score floor (governance.md section 2.3, 2.5)
            stop_plan = valid_plan(low_score_state)
            stop_plan["action"] = "host.stop"
            stop_plan["complianceEffect"] = "may-lower NS-1"
            self.assertEqual(gate_apply.check_plan(stop_plan, root=tmp_root)["status"], "ready")

            # Above the floor with observer allow passes
            high_score_state = valid_live_state()
            high_score_state["observerVerdict"] = "allow"
            high_score_state["secureScore"] = 82.5
            high_score_plan = valid_plan(high_score_state)
            high_score_plan["complianceEffect"] = "may-lower NS-1"
            self.assertEqual(gate_apply.check_plan(high_score_plan, root=tmp_root)["status"], "ready")

        # Post-action compliance regression rolls back and fails verification
        plan = valid_plan()
        approved_hash = gate_apply.check_plan(plan)["planHash"]
        regressed = gate_apply.apply_approved_plan(
            plan=plan,
            approved_hash=approved_hash,
            read_flag=lambda: "run",
            read_live_state=valid_live_state,
            apply_action=lambda _p, _s: {"drained": True, "complianceRegressed": True},
            verify_action=lambda _p, _s, _e: True,
        )
        self.assertEqual(regressed["status"], "verification-failed")
        self.assertTrue(any("compliance.regressed" in r for r in regressed["reasons"]))

    def test_external_executor_cua_plan_and_evidence_validation(self):
        from avd_gate.evidence import (
            executor_evidence_refusals,
            external_executor_refusals,
        )

        for backend in ("w365-agents", "avd-isolated"):
            plan = {
                **valid_plan(),
                "planType": "external-executor",
                "externalExecutor": {
                    "kind": "cua",
                    "backendSurface": backend,
                    "taskIntent": "verify legacy portal setting",
                    "maxMinutes": 15,
                    "maxTokensUsd": 5.0,
                },
            }
            self.assertEqual(external_executor_refusals(plan), [], backend)

        bad_plan = {
            **valid_plan(),
            "planType": "external-executor",
            "externalExecutor": {
                "kind": "unknown",
                "backendSurface": "shared-multisession",
                "taskIntent": "",
                "maxMinutes": 120,
                "maxTokensUsd": 50.0,
            },
        }
        bad_reasons = external_executor_refusals(bad_plan)
        self.assertEqual(len(bad_reasons), 5, bad_reasons)
        checked = gate_apply.check_plan(bad_plan)
        self.assertEqual(checked["status"], "refused")
        self.assertTrue(any(r.startswith("CUA:") for r in checked["reasons"]))

        good_evidence = {
            "executorKind": "cua",
            "backendSurface": "w365-agents",
            "status": "verified",
            "stepCount": 8,
            "artifactHashes": ["sha256:" + ("a" * 64)],
        }
        self.assertEqual(executor_evidence_refusals(good_evidence), [])

        leaky_evidence = {**good_evidence, "screenshot": "base64...", "upn": "user@contoso.com", "artifactHashes": ["bad"]}
        leaky_reasons = executor_evidence_refusals(leaky_evidence)
        self.assertTrue(any("screenshot" in r for r in leaky_reasons))
        self.assertTrue(any("upn" in r for r in leaky_reasons))
        self.assertTrue(any("artifactHashes" in r for r in leaky_reasons))

    def test_wave3_p1_p2_p3_gate_controls_and_nested_secret_refusal(self):
        import copy

        # 1. P1: allowlisted patch, ETag match, <=3 pools, unexpected diff auto-revert & rollback_failed escalation
        before_hp = {
            "name": "hp-01",
            "etag": 'W/"etag-10"',
            "properties": {"customRdpProperty": "drivestoredirect:s:*;", "loadBalancerType": "BreadthFirst"},
        }
        p1_state = {
            "targetDigest": "hp-digest-p1",
            "targetScope": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-prod/providers/Microsoft.DesktopVirtualization/hostPools/hp-01",
            "etag": 'W/"etag-10"',
            "serviceHealthClear": True,
            "beforeHostPool": before_hp,
        }
        p1_plan = {
            "planId": "plan-20261230-p100",
            "action": "host.rdp-lockdown",
            "cloud": "commercial",
            "targetSurface": "avd",
            "hostPoolNames": ["hp-01"],
            "customRdpPropertyPatch": {"redirectclipboard": "i:0", "drivestoredirect": "s:"},
            "ifMatch": 'W/"etag-10"',
            "revertAfterHours": 24,
            "rollbackSnapshot": {"customRdpProperty": "drivestoredirect:s:*;"},
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.hostPool.count"}],
            "why": {"kind": "fix", "decision": "dec-0079"},
            "rollback": {"restoreStateFound": True},
            "preconditionState": p1_state,
        }
        env_p1 = {"approveEnvironment": "approve-p1", "approveIdentity": "approve-p1-rdp-lockdown"}
        p1_check = gate_apply.check_plan(p1_plan, runner_env=env_p1, root=ROOT)
        self.assertEqual(p1_check["status"], "ready", p1_check)

        # Non-allowlisted key & ETag mismatch refused
        p1_bad_key = copy.deepcopy(p1_plan)
        p1_bad_key["customRdpPropertyPatch"] = {"maxSessionLimit": "i:2"}
        self.assertEqual(gate_apply.check_plan(p1_bad_key, runner_env=env_p1, root=ROOT)["status"], "refused")

        p1_bad_etag = copy.deepcopy(p1_plan)
        p1_bad_etag["ifMatch"] = 'W/"etag-old"'
        self.assertEqual(gate_apply.check_plan(p1_bad_etag, runner_env=env_p1, root=ROOT)["status"], "refused")

        p1_over_pools = copy.deepcopy(p1_plan)
        p1_over_pools["hostPoolNames"] = ["hp-01", "hp-02", "hp-03", "hp-04"]
        self.assertEqual(gate_apply.check_plan(p1_over_pools, runner_env=env_p1, root=ROOT)["status"], "refused")

        after_bad_hp = copy.deepcopy(before_hp)
        after_bad_hp["properties"]["loadBalancerType"] = "DepthFirst"
        res_p1_rev = gate_apply.apply_approved_plan(
            plan=p1_plan,
            approved_hash=p1_check["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: p1_state,
            apply_action=lambda _p, _s: {"beforeHostPool": before_hp, "afterHostPool": after_bad_hp, "autoRevertSucceeded": True},
            verify_action=lambda _p, _s, _e: True,
            runner_env=env_p1,
            root=ROOT,
        )
        self.assertEqual(res_p1_rev["status"], "verification-failed")

        res_p1_fail = gate_apply.apply_approved_plan(
            plan=p1_plan,
            approved_hash=p1_check["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: p1_state,
            apply_action=lambda _p, _s: {"beforeHostPool": before_hp, "afterHostPool": after_bad_hp, "autoRevertSucceeded": False},
            verify_action=lambda _p, _s, _e: True,
            runner_env=env_p1,
            root=ROOT,
        )
        self.assertEqual(res_p1_fail["status"], "rollback_failed")
        self.assertEqual(res_p1_fail["incidentEscalation"], "rollback_failed")

        # 2. P2: floor() capacity, insufficient_capacity on 1..3 hosts, nested token refusal, partial-failure irreversibility
        for n in (1, 2, 3):
            self.assertEqual(gate_apply.compute_cohort_drain_limit(n, 0.25)["status"], "insufficient_capacity")
        self.assertEqual(gate_apply.compute_cohort_drain_limit(4, 0.25)["allowedDrainCount"], 1)
        self.assertEqual(
            gate_apply.compute_cohort_drain_limit(2, 0.25, allow_single_host_override=True, min_available_hosts=1)["allowedDrainCount"],
            1,
        )

        p2_state = {
            "targetDigest": "hp-digest-p2",
            "targetScope": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-prod/providers/Microsoft.DesktopVirtualization/hostPools/hp-01",
            "healthyActiveHosts": 8,
            "maxDrainedFraction": 0.25,
            "minAvailableHosts": 2,
            "hostsInPlan": 2,
            "maxDrainHours": 12,
            "autoShutdownChecked": True,
            "autoShutdownConflict": False,
            "activeFslogixSessions": 1,
            "serviceHealthClear": True,
        }
        p2_plan = {
            "planId": "plan-20261230-p200",
            "action": "host.rotate-and-drain",
            "cloud": "commercial",
            "targetSurface": "avd",
            "healthyActiveHosts": 8,
            "maxDrainedFraction": 0.25,
            "minAvailableHosts": 2,
            "hostsInPlan": 2,
            "maxDrainHours": 12,
            "dataLossGuard": {"fslogixSessionSafe": True},
            "rollbackSnapshot": {"expirationTime": "2026-12-30T16:00:00Z", "rotationStatus": "pending"},
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
            "why": {"kind": "fix", "decision": "dec-0079"},
            "rollback": {"restoreStateFound": True},
            "preconditionState": p2_state,
        }
        env_p2 = {"approveEnvironment": "approve-p2", "approveIdentity": "approve-p2-host-rotate-drain"}
        p2_check = gate_apply.check_plan(p2_plan, runner_env=env_p2, root=ROOT)
        self.assertEqual(p2_check["status"], "ready", p2_check)

        # Nested registrationInfo.token in plan, state, or snapshot must fail closed
        leaky_p2 = copy.deepcopy(p2_plan)
        leaky_p2["rollbackSnapshot"]["nested"] = {"registrationInfo": {"token": "redacted-" + "tok"}}
        leaky_check = gate_apply.check_plan(leaky_p2, runner_env=env_p2, root=ROOT)
        self.assertEqual(leaky_check["status"], "refused")
        self.assertTrue(any("secretsInActionOnly" in r for r in leaky_check["reasons"]))

        # Partial failure keeps token irreversible; attempting tokenRestored=True fails
        res_p2_partial = gate_apply.apply_approved_plan(
            plan=p2_plan,
            approved_hash=p2_check["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: p2_state,
            apply_action=lambda _p, _s: {"partialFailure": True, "drainRevertFailed": False},
            verify_action=lambda _p, _s, _e: True,
            runner_env=env_p2,
            root=ROOT,
        )
        self.assertEqual(res_p2_partial["status"], "verification-failed")
        self.assertTrue(res_p2_partial["tokenRotationIrreversible"])
        self.assertFalse(res_p2_partial["tokenRestored"])

        # 3. P3: proposed freeze, app-only scope refusal, AVD-T18 exclusion
        p3_plan = {
            "planId": "plan-20261230-p300",
            "action": "intune.hardening-revert",
            "cloud": "commercial",
            "targetSurface": "intune",
            "threatId": "AVD-T18",
            "graphAuthMode": "app-only",
            "graphScopes": ["DeviceManagementConfiguration.ReadWrite.All"],
            "ring0SoakHours": 12,
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.intune.assignmentFiltersCount"}],
            "why": {"kind": "fix", "decision": "dec-0079"},
            "preconditionState": {"targetDigest": "pol-1", "assignmentFilterVerified": False},
        }
        p3_check = gate_apply.check_plan(p3_plan, root=ROOT)
        self.assertEqual(p3_check["status"], "refused")
        self.assertTrue(any("AVD-T18" in r for r in p3_check["reasons"]))
        self.assertTrue(any("DeviceManagementConfiguration.ReadWrite.All" in r for r in p3_check["reasons"]))

        # P1 canonical_plan_hash tampering: mutating customRdpPropertyPatch or revertAfterHours changes hash and fails apply
        for field, mutated_val in (
            ("customRdpPropertyPatch", {"redirectclipboard": "i:1"}),
            ("revertAfterHours", 48),
        ):
            tampered_p1 = copy.deepcopy(p1_plan)
            tampered_p1[field] = mutated_val
            self.assertNotEqual(
                gate_apply.canonical_plan_hash(tampered_p1, p1_state),
                p1_check["planHash"],
                field,
            )
            res_tamper = gate_apply.apply_approved_plan(
                plan=tampered_p1,
                approved_hash=p1_check["planHash"],
                read_flag=lambda: "run",
                read_live_state=lambda: p1_state,
                apply_action=lambda _p, _s: {"applied": True},
                verify_action=lambda _p, _s, _e: True,
                runner_env=env_p1,
                root=ROOT,
            )
            self.assertEqual(res_tamper["status"], "refused", field)
            self.assertTrue(any("differs from approved hash" in r for r in res_tamper["reasons"]), res_tamper["reasons"])

        # P3 case-insensitive AVD-T18 refusal (" avd-t18 ")
        p3_ci = copy.deepcopy(p3_plan)
        p3_ci["threatId"] = " avd-t18 "
        p3_ci["threatIds"] = [" avd-t18 "]
        self.assertTrue(any("AVD-T18" in r for r in gate_apply.p3_intune_refusals(p3_ci, p3_ci["preconditionState"])))

        # Dotted 'registrationInfo.token' & non-JWT registrationToken nested inside plan["meta"] fail check_plan
        for bad_meta in (
            {"registrationInfo.token": "nonjwt-secret-value"},
            {"nested": {"registrationToken": "nonjwt-secret-value"}},
        ):
            meta_plan = copy.deepcopy(p2_plan)
            meta_plan["meta"] = bad_meta
            res_meta = gate_apply.check_plan(meta_plan, runner_env=env_p2, root=ROOT)
            self.assertEqual(res_meta["status"], "refused", bad_meta)
            self.assertTrue(any("secretsInActionOnly" in r for r in res_meta["reasons"]), res_meta["reasons"])


if __name__ == "__main__":
    unittest.main()

