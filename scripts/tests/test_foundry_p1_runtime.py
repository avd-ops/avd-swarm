# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline tests for Milestone 3: FR11 gate rule, Foundry session reaper, Git-diff watchdog, CLI, and workflow template."""

from __future__ import annotations

import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
for rel in ("gate", "runner", "scripts"):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

import check_workflows  # noqa: E402
from avd_gate import apply as gate_apply  # noqa: E402
from avd_gate import evidence  # noqa: E402
from avd_runner import cli, foundry_reaper, foundry_watchdog  # noqa: E402


def _valid_live_state() -> dict:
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


def _valid_plan() -> dict:
    return {
        "planId": "plan-20261227-0001",
        "action": "host.drain",
        "cloud": "commercial",
        "targetSurface": "avd",
        "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-1"}],
        "why": {"kind": "fix", "decision": "dec-0001"},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": _valid_live_state(),
    }


def _clean_live_dataplane(*, routines: list | None = None) -> dict:
    return {
        "routines": [] if routines is None else routines,
        "toolboxes": [],
        "agentVersions": [
            {
                "name": "hosts",
                "version": "1",
                "model": "gpt-4.1-mini",
                "deployment": "gpt-4.1-mini",
                "egress": {"mode": "Enforced", "defaultAction": "Deny"},
                "sessionExec": False,
                "reuseConversationOrSession": False,
                "tracing": {"contentRecording": False, "traceFunctionWithEstateText": False},
                "claudeHosting": "hosted-on-azure",
            },
            {
                "name": "cost",
                "version": "1",
                "model": "gpt-4.1-mini",
                "deployment": "gpt-4.1-mini",
                "egress": {"mode": "Enforced", "defaultAction": "Deny"},
                "sessionExec": False,
                "reuseConversationOrSession": False,
                "tracing": {"contentRecording": False, "traceFunctionWithEstateText": False},
                "claudeHosting": "hosted-on-azure",
            },
        ],
    }


class GateFR11Tests(unittest.TestCase):
    def test_schedule_only_evidence_refused_as_finding_only(self):
        reasons = evidence.refusals({"evidence": [{"threadStartedBy": "schedule"}]})
        self.assertTrue(any("no evidence from a thread an operator started" in r for r in reasons), reasons)
        self.assertTrue(any("FR11" in r for r in reasons), reasons)

    def test_plan_level_schedule_or_finding_only_refused_even_with_buddy_evidence(self):
        sched_plan = _valid_plan()
        sched_plan["threadStartedBy"] = "schedule"
        self.assertTrue(any("FR11" in r for r in evidence.refusals(sched_plan)))
        self.assertEqual(gate_apply.check_plan(sched_plan)["status"], "refused")

        finding_only_plan = _valid_plan()
        finding_only_plan["findingOnly"] = True
        self.assertTrue(any("findingOnly=True" in r for r in evidence.refusals(finding_only_plan)))
        self.assertEqual(gate_apply.check_plan(finding_only_plan)["status"], "refused")

    def test_operator_opened_plan_with_supporting_schedule_evidence_passes(self):
        plan = _valid_plan()
        plan["threadStartedBy"] = "avd-buddy"
        plan["evidence"].append({"threadStartedBy": "schedule", "factId": "c11.hostPool.sessionHosts.total"})
        self.assertEqual(evidence.refusals(plan), [])
        self.assertEqual(gate_apply.check_plan(plan)["status"], "ready")


class FoundryReaperTests(unittest.TestCase):
    def test_reaps_only_sessions_over_300s_and_deletes_never_stops(self):
        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        sessions = [
            {"agentName": "hosts", "sessionId": "s-fresh", "createdAt": (now - timedelta(seconds=120)).isoformat().replace("+00:00", "Z")},
            {"agentName": "hosts", "sessionId": "s-edge", "ageSeconds": 300},
            {"agentName": "cost", "sessionId": "s-expired", "createdAt": (now - timedelta(seconds=301)).isoformat()},
            {"agentName": "hosts", "sessionId": "s-old-age", "ageSeconds": 600},
        ]
        deleted = []
        res = foundry_reaper.reap_sessions(
            sessions,
            delete_session=lambda agent, sid: deleted.append((agent, sid)),
            now_utc=now,
        )
        self.assertEqual(deleted, [("cost", "s-expired"), ("hosts", "s-old-age")])
        self.assertEqual(res["checkedCount"], 4)
        self.assertEqual(res["reapedCount"], 2)
        self.assertEqual(res["skippedCount"], 2)
        self.assertEqual(res["action"], "delete")
        self.assertEqual(res["event"], "foundry.session.reaped")
        self.assertEqual(res["errors"], [])

    def test_force_delete_all_deletes_even_fresh_sessions(self):
        deleted = []
        res = foundry_reaper.reap_sessions(
            [{"agentName": "hosts", "sessionId": "s-10s", "ageSeconds": 10}],
            delete_session=lambda a, s: deleted.append((a, s)),
            force_delete_all=True,
        )
        self.assertEqual(deleted, [("hosts", "s-10s")])
        self.assertEqual(res["reapedCount"], 1)
        self.assertEqual(res["action"], "delete")

    def test_missing_or_unparseable_timestamps_fail_closed(self):
        deleted = []
        sessions = [
            {"agentName": "hosts", "sessionId": "s-missing"},
            {"agentName": "hosts", "sessionId": "s-bad-ts", "createdAt": "not-a-timestamp"},
            {"agentName": "cost", "sessionId": "s-neg-age", "ageSeconds": -5},
            {"agentName": "cost", "sessionId": "s-bool-age", "ageSeconds": True},
        ]
        res = foundry_reaper.reap_sessions(sessions, delete_session=lambda a, s: deleted.append((a, s)))
        self.assertEqual(len(deleted), 4)
        self.assertEqual(res["reapedCount"], 4)

    def test_refuses_max_age_above_300_or_non_positive(self):
        for bad in (0, -1, 301, True):
            with self.assertRaises(ValueError):
                foundry_reaper.reap_sessions([], delete_session=lambda *_: None, max_age_seconds=bad)

    def test_delete_error_and_output_are_redacted(self):
        def boom(_agent, _sid):
            raise RuntimeError("secret prompt text and /subscriptions/00000000-0000-0000-0000-000000000000/rg-secret")

        res = foundry_reaper.reap_sessions(
            [{"agentName": "hosts", "sessionId": "s-1", "ageSeconds": 400, "prompt": "secret user prompt"}],
            delete_session=boom,
        )
        self.assertEqual(res["reapedCount"], 0)
        self.assertEqual(len(res["errors"]), 1)
        serialized = json.dumps(res)
        self.assertNotIn("secret prompt", serialized)
        self.assertNotIn("/subscriptions/", serialized)
        self.assertIn("RuntimeError", serialized)

    def test_dataplane_delete_uses_http_delete_and_blocks_redirects(self):
        seen = []

        def fake_send(method, url, headers):
            seen.append((method, url, headers))
            return b""

        foundry_reaper.delete_session_arm_or_dataplane(
            "https://foundry.services.ai.azure.com/api/projects/p1",
            "hosts",
            "sess-1",
            token=lambda _res: "tok",
            send=fake_send,
        )
        self.assertEqual(seen[0][0], "DELETE")
        self.assertNotIn("/stop", seen[0][1])
        self.assertEqual(seen[0][2]["Authorization"], "Bearer tok")

        with self.assertRaises(ValueError):
            foundry_reaper.delete_session_arm_or_dataplane("http://insecure", "hosts", "sess-1", token=lambda _: "t")
        for bad_agent, bad_session in (("..", "sess-1"), (".", "sess-1"), ("hosts", "."), ("hosts", ".."), ("a..b", "sess-1")):
            with self.assertRaises(ValueError, msg=(bad_agent, bad_session)):
                foundry_reaper.delete_session_arm_or_dataplane(
                    "https://foundry.services.ai.azure.com/api/projects/p1",
                    bad_agent,
                    bad_session,
                    token=lambda _: "t",
                    send=fake_send,
                )
        handler = foundry_reaper._NoRedirectHandler()
        req = urllib.request.Request("https://foundry.services.ai.azure.com/sessions", method="DELETE")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/")
        ctx.exception.close()

    def test_token_audience_exact_hostname_allowlist(self):
        self.assertEqual(
            foundry_reaper._token_audience_for("https://management.azure.com"),
            "https://management.azure.com",
        )
        self.assertEqual(
            foundry_reaper._token_audience_for("https://management.usgovcloudapi.net"),
            "https://management.usgovcloudapi.net",
        )
        for url in (
            "https://evil-management.azure.com",
            "https://evil-management.usgovcloudapi.net",
            "https://myaccount.services.ai.azure.com/api/projects/p1",
        ):
            self.assertEqual(
                foundry_reaper._token_audience_for(url),
                foundry_reaper.FOUNDRY_TOKEN_RESOURCE,
                url,
            )


class FoundryWatchdogTests(unittest.TestCase):
    def test_clean_dataplane_passes_with_routines_disabled_by_default(self):
        expected = foundry_watchdog.expected_dataplane_from_git(ROOT)
        self.assertEqual(expected["routines"], [])
        self.assertEqual(expected["toolboxes"], [])
        trips = []
        res = foundry_watchdog.run_watchdog(
            ROOT,
            read_live=lambda: _clean_live_dataplane(),
            trip_switch=lambda pos, reason: trips.append((pos, reason)),
        )
        self.assertFalse(res["drifted"])
        self.assertIsNone(res["tripPosition"])
        self.assertIsNone(res["event"])
        self.assertEqual(trips, [])

    def test_routines_enabled_matches_git_scheduled_read_only_runbooks(self):
        expected = foundry_watchdog.expected_dataplane_from_git(ROOT, routines_enabled=True)
        self.assertGreaterEqual(len(expected["routines"]), 1)
        live = _clean_live_dataplane(routines=expected["routines"])
        trips = []
        res = foundry_watchdog.run_watchdog(
            ROOT,
            read_live=lambda: live,
            trip_switch=lambda pos, reason: trips.append((pos, reason)),
            routines_enabled=True,
        )
        self.assertFalse(res["drifted"], res)
        self.assertEqual(trips, [])

    def test_drift_cases_all_trip_halt_agents(self):
        expected_routines = foundry_watchdog.expected_dataplane_from_git(ROOT, routines_enabled=True)["routines"]

        cases = [
            ("portal routine while routines_enabled=False", False, {
                **_clean_live_dataplane(),
                "routines": [{"id": "hosts.agent-unhealthy", "triggerType": "recurring", "dispatchIdentity": "agent-identity"}],
            }, "routines"),
            ("creator identity routine (F4)", True, {
                **_clean_live_dataplane(),
                "routines": [{**expected_routines[0], "dispatchIdentity": "creator"}, *expected_routines[1:]],
            }, "routines"),
            ("github-issue event trigger (F5)", True, {
                **_clean_live_dataplane(),
                "routines": [{**expected_routines[0], "triggerType": "github-issue"}, *expected_routines[1:]],
            }, "routines"),
            ("toolbox in P1 (FR24)", False, {
                **_clean_live_dataplane(),
                "toolboxes": [{"name": "portal-tb", "tools": ["virtualdesktop_hostpool_list"]}],
            }, "toolboxes"),
            ("reminder_preview in toolbox (F6)", False, {
                **_clean_live_dataplane(),
                "toolboxes": [{"name": "tb", "tools": ["reminder_preview"]}],
            }, "toolboxes"),
            ("egress not Enforced+Deny (FR14)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{**_clean_live_dataplane()["agentVersions"][0], "egress": {"mode": "Audit", "defaultAction": "Allow"}}],
            }, "agentVersions"),
            ("sessionExec enabled (FR7)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{**_clean_live_dataplane()["agentVersions"][0], "sessionExec": True}],
            }, "agentVersions"),
            ("anthropic-hosted Claude (F14/FR8)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{**_clean_live_dataplane()["agentVersions"][0], "claudeHosting": "anthropic-hosted"}],
            }, "agentVersions"),
            ("conversation reuse enabled (FR9)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{**_clean_live_dataplane()["agentVersions"][0], "reuseConversationOrSession": True}],
            }, "agentVersions"),
            ("unexpected model/specialist (FR7)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{"name": "rogue", "model": "gpt-4o", "egress": {"mode": "Enforced", "defaultAction": "Deny"}}],
            }, "agentVersions"),
            ("empty agentVersions list fails closed (FR7)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [],
            }, "agentVersions"),
            ("missing model and deployment fails closed (FR7)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{
                    k: v
                    for k, v in _clean_live_dataplane()["agentVersions"][0].items()
                    if k not in ("model", "deployment")
                }],
            }, "agentVersions"),
            ("nested function reminder_preview in toolbox (F6)", False, {
                **_clean_live_dataplane(),
                "toolboxes": [{"name": "tb", "tools": [{"type": "function", "function": {"name": "reminder_preview"}}]}],
            }, "toolboxes"),
            ("nested tool dict reminder_preview on agent (F6)", False, {
                **_clean_live_dataplane(),
                "agentVersions": [{
                    **_clean_live_dataplane()["agentVersions"][0],
                    "tools": [{"tool": {"name": "reminder_preview"}}],
                }],
            }, "agentVersions"),
        ]

        for label, r_enabled, live, category in cases:
            with self.subTest(label=label):
                trips = []
                res = foundry_watchdog.run_watchdog(
                    ROOT,
                    read_live=lambda snap=live: snap,
                    trip_switch=lambda pos, reason, t=trips: t.append((pos, reason)),
                    routines_enabled=r_enabled,
                )
                self.assertTrue(res["drifted"], res)
                self.assertEqual(res["tripPosition"], "halt-agents")
                self.assertEqual(res["event"], "foundry.dataplane.drift")
                self.assertTrue(res["categories"][category], res)
                self.assertEqual(len(trips), 1)
                self.assertEqual(trips[0][0], "halt-agents")

    def test_unreadable_dataplane_fails_closed_to_halt_agents(self):
        trips = []
        res = foundry_watchdog.run_watchdog(
            ROOT,
            read_live=lambda: (_ for _ in ()).throw(RuntimeError("403 Forbidden")),
            trip_switch=lambda pos, reason: trips.append((pos, reason)),
        )
        self.assertTrue(res["drifted"])
        self.assertEqual(res["tripPosition"], "halt-agents")
        self.assertEqual(len(trips), 1)
        self.assertEqual(trips[0][0], "halt-agents")

    def test_trip_kill_switch_http_refuses_run_reset(self):
        with self.assertRaises(ValueError):
            foundry_watchdog.trip_kill_switch_http("https://switch.example/trip", "run", "reset")
        sent = []
        foundry_watchdog.trip_kill_switch_http(
            "https://switch.example/trip",
            "halt-agents",
            "drift",
            send=lambda m, u, h, b: sent.append((m, u, h, json.loads(b))) or b"",
        )
        self.assertEqual(sent[0][0], "POST")
        self.assertEqual(sent[0][3]["position"], "halt-agents")


class CliRuntimeTests(unittest.TestCase):
    def test_reap_sessions_cli_offline_snapshot_and_validation(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        snap = tmp / "sessions.json"
        snap.write_text(
            json.dumps([
                {"agentName": "hosts", "sessionId": "s1", "ageSeconds": 60},
                {"agentName": "cost", "sessionId": "s2", "ageSeconds": 350},
            ]),
            encoding="utf-8",
        )
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            code = cli.main(["reap-sessions", "--snapshot", str(snap), "--max-age-seconds", "300"])
        self.assertEqual(code, 0)
        summary = json.loads(out.getvalue())
        self.assertEqual(summary["reapedCount"], 1)
        self.assertEqual(summary["action"], "delete")

        self.assertEqual(cli.main(["reap-sessions", "--max-age-seconds", "301"]), 2)
        self.assertEqual(cli.main(["reap-sessions", "--snapshot", str(tmp / "missing.json")]), 1)

    def test_foundry_diff_cli_offline_and_trip_dispatch(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        clean_file = tmp / "clean.json"
        clean_file.write_text(json.dumps(_clean_live_dataplane()), encoding="utf-8")
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(cli.main(["foundry-diff", "--live", str(clean_file)]), 0)
        self.assertFalse(json.loads(out.getvalue())["drifted"])

        drifted_file = tmp / "drifted.json"
        drifted = _clean_live_dataplane()
        drifted["toolboxes"] = [{"name": "extra"}]
        drifted_file.write_text(json.dumps(drifted), encoding="utf-8")
        with (
            mock.patch.dict("os.environ", {"KILL_SWITCH_TRIP_URL": "https://switch.example/trip"}, clear=False),
            mock.patch.object(foundry_watchdog, "trip_kill_switch_http") as trip_mock,
            mock.patch("sys.stdout", new_callable=io.StringIO) as out,
        ):
            code = cli.main(["foundry-diff", "--live", str(drifted_file)])
        self.assertEqual(code, 1)
        trip_mock.assert_called_once()
        self.assertEqual(trip_mock.call_args.args[1], "halt-agents")
        self.assertTrue(json.loads(out.getvalue())["drifted"])

        self.assertEqual(cli.main(["foundry-diff", "--live", str(tmp / "missing.json")]), 1)


class WatchdogWorkflowTemplateTests(unittest.TestCase):
    def test_template_passes_workflow_checks_public_and_private(self):
        wf_path = ROOT / "templates/workflows/foundry-watchdog.yml"
        self.assertTrue(wf_path.is_file())
        text = wf_path.read_text(encoding="utf-8")
        self.assertEqual(check_workflows.check(str(wf_path), text, public=True, template=True), [])
        self.assertEqual(check_workflows.check(str(wf_path), text, public=False, template=False), [])

        wf = yaml.safe_load(text)
        on = wf.get("on", wf.get(True))
        self.assertEqual(on["schedule"], [{"cron": "0 * * * *"}])
        self.assertIn("vars.ADAPTER_FOUNDRY_ENABLED == 'true'", text)
        self.assertIn("pyyaml==6.0.2", text)
        self.assertIn("PYTHONPATH: runner", text)
        self.assertIn("continue-on-error: false", text)
        self.assertIn("repos/$REPO", text)


if __name__ == "__main__":
    unittest.main()
