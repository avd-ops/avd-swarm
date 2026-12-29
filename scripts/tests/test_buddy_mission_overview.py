# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Track 2 tests for ADR 0075 Phase A: Mission Overview endpoints, inbox ranking, cursor replay, and TranscriptStore."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_buddy_icons
import server as buddy_server
from avd_swarm_mcp import contracts, egress, mission_overview

from buddy import assistant_router, transcript_store


def _http_req(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _make_principal_header(oid: str, name: str, tid: str | None = None) -> str:
    payload = {
        "auth_typ": "aad",
        "claims": [
            {"typ": "tid", "val": tid or str(uuid.uuid4())},
            {"typ": "oid", "val": oid},
            {"typ": "preferred_username", "val": name},
            {"typ": "exp", "val": str(int(time.time()) + 1800)},
        ],
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


class TranscriptStoreMissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schemas = contracts.ArtifactSchemaRegistry(ROOT)
        self.egress = egress.EgressChokepoint(egress_mode="redacted", repo_root=ROOT)

    def _make_mission_env(self, mission_id: str, *, summary: str = "Checked posture.") -> dict:
        return mission_overview.build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            mission_id=mission_id,
            goal_category="posture",
            stage=1,
            trace=[
                {
                    "seq": 1,
                    "timestampUtc": "2026-12-28T12:00:00Z",
                    "actor": "coordinator",
                    "kind": "fact_ref",
                    "summary": summary,
                    "refId": "c11.sessionHosts.status@hp-3fa2c1d0",
                    "claimStatus": "supported",
                }
            ],
        )

    def test_save_get_latest_list_upsert_and_persist_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "transcripts.jsonl"
            store = transcript_store.TranscriptStore(path=log_path)
            mid_1 = mission_overview.generate_mission_id("msn")
            mid_2 = mission_overview.generate_mission_id("msn")
            now_ts = 1_800_000_000.0

            env_1 = self._make_mission_env(mid_1, summary="First summary.")
            env_1_raw = json.loads(json.dumps(env_1))
            env_1_raw["payload"]["goal"]["line"] = "Email ops@contoso.com from 10.2.3.4"
            store.save_mission(env_1_raw, operator_id="alice", now_ts=now_ts)

            # Upsert same missionId for same operator replaces rather than duplicating.
            env_1_v2 = self._make_mission_env(mid_1, summary="Updated summary.")
            store.save_mission(env_1_v2, operator_id="alice", now_ts=now_ts + 10)

            env_2 = self._make_mission_env(mid_2, summary="Bob mission.")
            store.save_mission(env_2, operator_id="bob", now_ts=now_ts + 20)

            # Operator scoping.
            self.assertIsNotNone(store.get_mission(mid_1, operator_id="alice"))
            self.assertIsNone(store.get_mission(mid_1, operator_id="bob"))
            self.assertEqual(store.get_latest_mission(operator_id="alice")["payload"]["missionId"], mid_1)
            self.assertEqual(store.get_latest_mission(operator_id="bob")["payload"]["missionId"], mid_2)
            alice_list = store.list_missions(operator_id="alice", limit=10)
            self.assertEqual(len(alice_list), 1)
            self.assertEqual(alice_list[0]["payload"]["trace"][0]["summary"], "Updated summary.")
            self.assertEqual(
                alice_list[0]["payload"]["trace"][0]["refId"],
                "c11.sessionHosts.status@hp-3fa2c1d0",
            )

            # Reload from confined JSONL file; inject a corrupt mission record and ensure load skips it.
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"kind": "mission", "ts": int(now_ts), "missionId": "CON-bad", "operatorHash": "x", "envelope": {}}) + "\n")
            reloaded = transcript_store.TranscriptStore(path=log_path)
            self.assertEqual(len(reloaded.list_missions(limit=10)), 2)

            # Prose redaction works directly on save_mission even if caller passed unredacted envelope.
            mid_3 = mission_overview.generate_mission_id("msn")
            unredacted = self._make_mission_env(mid_3)
            unredacted["payload"]["goal"]["line"] = "Contact ops@contoso.com at 10.9.8.7"
            unredacted["payload"]["trace"][0]["summary"] = "Host 10.9.8.7 ref ops@contoso.com"
            saved = reloaded.save_mission(unredacted, operator_id="alice", now_ts=now_ts + 30)
            self.assertNotIn("ops@contoso.com", saved["envelope"]["payload"]["goal"]["line"])
            self.assertNotIn("10.9.8.7", saved["envelope"]["payload"]["goal"]["line"])
            self.assertNotIn("10.9.8.7", saved["envelope"]["payload"]["trace"][0]["summary"])
            self.assertEqual(
                saved["envelope"]["payload"]["trace"][0]["refId"],
                "c11.sessionHosts.status@hp-3fa2c1d0",
            )

    def test_validate_mission_id_enforced_and_retention_and_cap(self) -> None:
        store = transcript_store.TranscriptStore()
        bad_ids = [
            "too-short",
            "msn-%2e%2e%2f00000000000000000",
            "CON-0000000000000000000000",
            "msn-has/slash00000000000000000",
        ]
        for bad in bad_ids:
            with self.subTest(bad_id=bad):
                with self.assertRaises(ValueError):
                    store.get_mission(bad)
                with self.assertRaises(ValueError):
                    store.save_mission({"payload": {"missionId": bad}})

        # 90-day retention pruning.
        base_ts = 1_800_000_000.0
        old_mid = mission_overview.generate_mission_id("msn")
        new_mid = mission_overview.generate_mission_id("msn")
        store.save_mission(self._make_mission_env(old_mid), operator_id="alice", now_ts=base_ts)
        store.save_mission(
            self._make_mission_env(new_mid),
            operator_id="alice",
            now_ts=base_ts + transcript_store.RETENTION_SECONDS + 10,
        )
        self.assertIsNone(store.get_mission(old_mid, operator_id="alice"))
        self.assertIsNotNone(store.get_mission(new_mid, operator_id="alice"))

        # MAX_RECORDS_PER_OPERATOR = 500 cap.
        cap_store = transcript_store.TranscriptStore()
        first_mid = mission_overview.generate_mission_id("msn")
        cap_store.save_mission(self._make_mission_env(first_mid), operator_id="op1", now_ts=base_ts)
        for i in range(transcript_store.MAX_RECORDS_PER_OPERATOR + 5):
            mid = f"msn-{i:028d}"
            cap_store.save_mission(self._make_mission_env(mid), operator_id="op1", now_ts=base_ts + i + 1)
        all_op1 = cap_store.list_missions(operator_id="op1", limit=1000)
        self.assertEqual(len(all_op1), transcript_store.MAX_RECORDS_PER_OPERATOR)
        self.assertIsNone(cap_store.get_mission(first_mid, operator_id="op1"))


class BuddyMissionOverviewServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def setUp(self) -> None:
        self.schemas = contracts.ArtifactSchemaRegistry(ROOT)
        self.healthz_calls = 0
        self.job_response: dict = {"status": "running"}
        self.job_http_status = 200
        self.job_raise = False
        test_case = self

        class MockAgentApi(buddy_server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def _send(self, code: int, payload: dict) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    test_case.healthz_calls += 1
                    self._send(200, {"ok": True, "meter": {"spentUsd": 4.25, "capUsd": 5.0, "stopped": False}})
                    return
                if self.path.startswith("/ask/"):
                    if test_case.job_raise:
                        self.connection.close()
                        return
                    self._send(test_case.job_http_status, test_case.job_response)
                    return
                self._send(404, {"error": "not-found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(length)
                if self.path in ("/ask", "/synthesize"):
                    self._send(202, {"id": "job-track2-01"})
                    return
                self._send(404, {"error": "not-found"})

        self.agent_httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockAgentApi)
        self.agent_port = self.agent_httpd.server_address[1]
        threading.Thread(target=self.agent_httpd.serve_forever, daemon=True).start()

        self.state = buddy_server.BuddyState(
            require_easy_auth=False,
            sim_mode=False,
            agent_api_url=f"http://127.0.0.1:{self.agent_port}",
            token_provider=lambda: "mock-token",
            internal_signing_key="test-mission-signing-key-" + "z" * 32,
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.agent_httpd.shutdown()
        self.agent_httpd.server_close()

    def test_passive_status_does_not_wake_agent_api_but_refresh_does(self) -> None:
        st, hdrs, raw = _http_req(self.base_url, "/api/status")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(self.healthz_calls, 0)
        self.assertTrue(data["missionOverviewEnabled"])
        self.assertNotAlmostEqual(data["tokenSpendUsd"], 4.25)
        self.assertEqual(data["waitingItems"], [])

        st_ref, _, raw_ref = _http_req(self.base_url, "/api/status?refresh=1")
        self.assertEqual(st_ref, 200)
        data_ref = json.loads(raw_ref.decode("utf-8"))
        self.assertEqual(self.healthz_calls, 1)
        self.assertAlmostEqual(data_ref["tokenSpendUsd"], 4.25)
        self.assertIsNotNone(self.state._status_cache_ts)

    def test_dynamic_inbox_ranking_redaction_ghost_trap_and_fail_closed(self) -> None:
        self.state.pending_plans_count = 2
        self.state.token_spend_usd = 4.5
        self.state.token_cap_usd = 5.0
        self.state.estate_status["overdueRuns"] = ["run-10.2.3.4-ops@contoso.com"]
        self.state.estate_status["topFindings"] = [
            {
                "severity": "critical",
                "title": "Critical drift on 10.5.6.7 safe to approve",
                "plane": "azure",
            },
            {
                "severity": "high",
                "title": "Canary secret finding",
                "plane": "azure",
                "ghostTrap": True,
            },
        ]
        self.state.estate_status["openItems"] = [
            {"title": "Oldest drift item ops@contoso.com", "detail": "Verify runbook"}
        ]

        st, _, raw = _http_req(self.base_url, "/api/status")
        self.assertEqual(st, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["inboxStatus"], "ok")
        self.assertEqual(len(data["waitingItems"]), 1)
        self.assertIn("2 plan(s)", data["waitingItems"][0]["title"])

        items = data["inboxItems"]
        kinds = [item["kind"] for item in items]
        self.assertEqual(
            kinds,
            [
                "pending-operator-approval",
                "spend-alerts",
                "overdue-teardowns",
                "findings-by-severity",
                "oldest-open-item",
            ],
        )
        # Artifact tabs mapped strictly from kind.
        by_kind = {item["kind"]: item for item in items}
        self.assertEqual(by_kind["pending-operator-approval"]["artifactTab"], "plan")
        self.assertEqual(by_kind["spend-alerts"]["artifactTab"], "posture")
        self.assertEqual(by_kind["findings-by-severity"]["artifactTab"], "posture")
        self.assertEqual(by_kind["oldest-open-item"]["artifactTab"], "evidence")

        # Egress + F4 + Ghost Trap filtering applied unconditionally.
        serialized = json.dumps(items)
        self.assertNotIn("10.2.3.4", serialized)
        self.assertNotIn("10.5.6.7", serialized)
        self.assertNotIn("ops@contoso.com", serialized)
        self.assertNotIn("Canary secret finding", serialized)
        self.assertIn("[verdict-withheld]", by_kind["findings-by-severity"]["title"])

        # Fail closed to [] / "unavailable" when rank_triage_items raises.
        with mock.patch.object(assistant_router, "rank_triage_items", side_effect=RuntimeError("boom")):
            st_err, _, raw_err = _http_req(self.base_url, "/api/status")
            self.assertEqual(st_err, 200)
            err_data = json.loads(raw_err.decode("utf-8"))
            self.assertEqual(err_data["inboxItems"], [])
            self.assertEqual(err_data["inboxStatus"], "unavailable")

    def test_monotonic_cursor_slicing_and_gap_detection(self) -> None:
        st, _, raw = _http_req(
            self.base_url,
            "/api/turns",
            method="POST",
            body={
                "question": "Which hosts were idle?",
                "idempotencyKey": "cursor-1",
                "synthesize": False,
            },
        )
        self.assertEqual(st, 200)
        turn_data = json.loads(raw.decode("utf-8"))
        turn_id = turn_data["turnId"]
        self.assertIn("missionId", turn_data)
        self.assertIn("missionOverview", turn_data)
        self.schemas.validate_envelope(turn_data["missionOverview"])

        # Simulate evicted older trace events so client cursor=0 hits a gap.
        turn_obj = self.state.turns[turn_id]
        turn_obj["trace"] = [
            {"seq": 10, "timestampUtc": "2026-12-28T12:00:00Z", "actor": "coordinator", "kind": "tool_call", "summary": "e10", "refId": None, "claimStatus": None},
            {"seq": 11, "timestampUtc": "2026-12-28T12:00:01Z", "actor": "coordinator", "kind": "closeout", "summary": "e11", "refId": None, "claimStatus": None},
        ]
        turn_obj["droppedCount"] = 9

        st_gap, hdrs_gap, raw_gap = _http_req(self.base_url, f"/api/turns/{turn_id}?after=0")
        self.assertEqual(st_gap, 200)
        self.assertEqual(hdrs_gap.get("cache-control"), "no-store")
        gap_data = json.loads(raw_gap.decode("utf-8"))
        self.assertTrue(gap_data["replayTruncated"])
        self.assertEqual(gap_data["droppedCount"], 9)
        self.assertEqual(gap_data["nextAfter"], 11)
        self.assertEqual([e["seq"] for e in gap_data["traceEvents"]], [10, 11])
        self.assertIn("missionOverview", gap_data)

        # Cursor already at earliest retained seq=10 -> no gap, only seq=11 returned.
        st_ok, _, raw_ok = _http_req(self.base_url, f"/api/turns/{turn_id}?after=10")
        self.assertEqual(st_ok, 200)
        ok_data = json.loads(raw_ok.decode("utf-8"))
        self.assertFalse(ok_data["replayTruncated"])
        self.assertEqual([e["seq"] for e in ok_data["traceEvents"]], [11])
        self.assertEqual(ok_data["nextAfter"], 11)

    def test_poll_turn_retries_to_tool_timeout_and_stall_threshold(self) -> None:
        # 1. Start live turn.
        st, _, raw = _http_req(
            self.base_url,
            "/api/turns",
            method="POST",
            body={
                "question": "Which hosts were idle all weekend?",
                "idempotencyKey": "poll-timeout-1",
                "synthesize": True,
                "context": "Estate snapshot idle host summary.",
            },
        )
        self.assertEqual(st, 202)
        turn_id = json.loads(raw.decode("utf-8"))["turnId"]
        turn_obj = self.state.turns[turn_id]
        mission_id = turn_obj["missionId"]

        # 2. Stall threshold emits stalled_specialist with surface="center" while running.
        turn_obj["lastProgressMonotonic"] = time.monotonic() - (buddy_server.STALL_THRESHOLD_S + 2.0)
        self.job_http_status = 200
        self.job_response = {"status": "running"}
        st_stall, _, raw_stall = _http_req(self.base_url, f"/api/turns/{turn_id}?after=0")
        self.assertEqual(st_stall, 200)
        stall_data = json.loads(raw_stall.decode("utf-8"))
        self.assertFalse(stall_data["done"])
        stall_att = stall_data["missionOverview"]["payload"]["attention"]
        self.assertTrue(
            any(a["reasonCode"] == "stalled_specialist" and a["surface"] == "center" for a in stall_att)
        )

        # 3. Exhaust MAX_POLL_RETRIES (3) on non-200 responses; 4th failure transitions to terminal tool_timeout.
        self.job_http_status = 502
        for expected_retry in range(1, buddy_server.MAX_POLL_RETRIES + 1):
            st_r, _, raw_r = _http_req(self.base_url, f"/api/turns/{turn_id}?after=1")
            self.assertEqual(st_r, 200)
            r_data = json.loads(raw_r.decode("utf-8"))
            self.assertFalse(r_data["done"])
            self.assertEqual(self.state.turns[turn_id]["pollRetryCount"], expected_retry)

        st_fail, _, raw_fail = _http_req(self.base_url, f"/api/turns/{turn_id}?after=1")
        self.assertEqual(st_fail, 200)
        fail_data = json.loads(raw_fail.decode("utf-8"))
        self.assertTrue(fail_data["done"])
        self.assertEqual(fail_data["turn"]["closeoutStatus"], "failed")
        m_env = fail_data["missionOverview"]
        self.schemas.validate_envelope(m_env)
        self.assertEqual(m_env["payload"]["closeout"]["status"], "failed")
        self.assertTrue(
            any(a["reasonCode"] == "tool_timeout" and a["surface"] == "center" for a in m_env["payload"]["attention"])
        )
        self.assertEqual(m_env["payload"]["trace"][-1]["kind"], "closeout")

        # Verify updated mission envelope persisted in TranscriptStore.
        stored = self.state.transcript_store.get_mission(mission_id, operator_id="sim-operator")
        self.assertIsNotNone(stored)
        self.assertEqual(stored["payload"]["closeout"]["status"], "failed")

    def test_mission_endpoints_validation_isolation_no_store_and_halt_all(self) -> None:
        # Bad IDs -> 400.
        for bad_path in (
            "/api/missions/too-short",
            "/api/missions/msn-%2e%2e%2f00000000000000000",
            "/api/missions/CON-0000000000000000000000",
            "/api/missions/msn-has/slash00000000000000000",
        ):
            st, hdrs, raw = _http_req(self.base_url, bad_path)
            self.assertEqual(st, 400, bad_path)
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            self.assertEqual(json.loads(raw.decode("utf-8"))["error"], "invalid-mission-id")

        # Unknown valid ID -> 404.
        unknown_mid = mission_overview.generate_mission_id("msn")
        st_404, hdrs_404, _ = _http_req(self.base_url, f"/api/missions/{unknown_mid}")
        self.assertEqual(st_404, 404)
        self.assertEqual(hdrs_404.get("cache-control"), "no-store")

        # Create mission as alice via Easy Auth header and verify bob gets 404 (isolation).
        self.state.require_easy_auth = True
        shared_tid = str(uuid.uuid4())
        alice_hdr = {"X-MS-CLIENT-PRINCIPAL": _make_principal_header(str(uuid.uuid4()), "alice@contoso.com", tid=shared_tid)}
        bob_hdr = {"X-MS-CLIENT-PRINCIPAL": _make_principal_header(str(uuid.uuid4()), "bob@contoso.com", tid=shared_tid)}

        st_post, _, raw_post = _http_req(
            self.base_url,
            "/api/turns",
            method="POST",
            body={"question": "Show status summary", "idempotencyKey": "iso-1"},
            headers=alice_hdr,
        )
        self.assertEqual(st_post, 200)
        alice_mid = json.loads(raw_post.decode("utf-8"))["missionId"]

        st_alice, hdrs_alice, raw_alice = _http_req(self.base_url, f"/api/missions/{alice_mid}", headers=alice_hdr)
        self.assertEqual(st_alice, 200)
        self.assertEqual(hdrs_alice.get("cache-control"), "no-store")
        self.schemas.validate_envelope(json.loads(raw_alice.decode("utf-8")))

        st_bob, _, _ = _http_req(self.base_url, f"/api/missions/{alice_mid}", headers=bob_hdr)
        self.assertEqual(st_bob, 404)

        # /api/missions/latest and /api/artifacts/mission work and validate.
        for path in ("/api/missions/latest", "/api/artifacts/mission"):
            st_m, hdrs_m, raw_m = _http_req(self.base_url, path, headers=alice_hdr)
            self.assertEqual(st_m, 200, path)
            self.assertEqual(hdrs_m.get("cache-control"), "no-store")
            env_m = json.loads(raw_m.decode("utf-8"))
            self.assertEqual(env_m["schemaVersion"], "mission-overview/v1")
            self.schemas.validate_envelope(env_m)
            # Zero UI write path: approvalRoute must never appear on mission-overview/v1.
            self.assertNotIn("approvalRoute", json.dumps(env_m))

        # halt-all -> 503 across all mission endpoints.
        self.state.switch_position = "halt-all"
        for path in ("/api/artifacts/mission", "/api/missions/latest", f"/api/missions/{alice_mid}"):
            st_h, _, _ = _http_req(self.base_url, path, headers=alice_hdr)
            self.assertEqual(st_h, 503, path)

    def test_disable_switch_hides_mission_endpoints_keeps_core_and_server_lock(self) -> None:
        self.state.sim_mode = True
        self.state.pending_plans_count = 1
        with mock.patch.dict(os.environ, {"AVD_MISSION_OVERVIEW": "0"}):
            st_s, _, raw_s = _http_req(self.base_url, "/api/status")
            self.assertEqual(st_s, 200)
            self.assertFalse(json.loads(raw_s.decode("utf-8"))["missionOverviewEnabled"])

            mid = mission_overview.generate_mission_id("msn")
            for path in ("/api/artifacts/mission", "/api/missions/latest", f"/api/missions/{mid}"):
                st_off, _, raw_off = _http_req(self.base_url, path)
                self.assertEqual(st_off, 404, path)
                self.assertEqual(json.loads(raw_off.decode("utf-8"))["error"], "mission-overview-disabled")

            # Core posture and plan endpoints still succeed.
            for core_path in ("/api/artifacts/posture", "/api/artifacts/plan"):
                st_c, _, raw_c = _http_req(self.base_url, core_path)
                self.assertEqual(st_c, 200, core_path)
                self.schemas.validate_envelope(json.loads(raw_c.decode("utf-8")))

            # Step 1 server-locked challenge cannot be downgraded by /triage.
            st_t, _, raw_t = _http_req(
                self.base_url,
                "/api/turns",
                method="POST",
                body={"question": "/triage", "idempotencyKey": "lock-off-1"},
            )
            self.assertEqual(st_t, 200)
            t_data = json.loads(raw_t.decode("utf-8"))
            self.assertNotIn("missionOverview", t_data)
            self.assertNotIn("missionId", t_data)
            self.assertEqual(t_data["turn"]["stance"], "challenge")
            self.assertEqual(t_data["turn"]["stanceSource"], "server-lock")

    def test_plan_artifact_includes_oversight_0_to_3_and_state_diff_and_11_tools_frozen(self) -> None:
        st, hdrs, raw = _http_req(self.base_url, "/api/artifacts/plan")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        env = json.loads(raw.decode("utf-8"))
        self.schemas.validate_envelope(env)
        payload = env["payload"]
        self.assertIn("oversight", payload)
        self.assertIn("stateDiff", payload)
        self.assertEqual(payload["oversight"]["scores"]["securityAndIdentity"], 0)
        for val in payload["oversight"]["scores"].values():
            self.assertGreaterEqual(val, 0)
            self.assertLessEqual(val, 3)
        self.assertEqual(payload["stateDiff"]["boundPlanHash64"], payload["fullPlanHash64"])
        self.assertTrue(payload["approvalRoute"].startswith("https://github.com/avd-ops/"))
        self.assertEqual(len(self.state.mcp_core.list_tools()), 12)


if __name__ == "__main__":
    unittest.main()
