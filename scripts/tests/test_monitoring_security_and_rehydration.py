#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for Milestone 3: Prompt Shields enforce, F0 reserve, kill switch, AVD_MONITORING_TRIAGE=0,
volatile single-user re-hydration, and deterministic zero-LLM timeline card (ADR 0082 R3 + R4)."""

from __future__ import annotations

import asyncio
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
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for rel in ("", "buddy", "gateway", "mcp_server", "gate", "scripts"):
    p = str(ROOT / rel) if rel else str(ROOT)
    if p not in sys.path:
        sys.path.insert(0, p)

import rehydration as buddy_rehydration
import scan_issue_leaks
import server as buddy_server
from avd_gateway import shield as gw_shield
from avd_swarm_mcp import contracts, kill_switch, tools

TID_A = "11111111-1111-1111-1111-111111111111"
TID_B = "22222222-2222-2222-2222-222222222222"
OID_A = "11111111-2222-3333-4444-555555555555"
OID_B = "22222222-3333-4444-5555-666666666666"
CORR_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


def _encode_principal(claims: list[dict[str, object]]) -> str:
    payload = {"auth_typ": "aad", "claims": claims}
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


def _human_claims(
    *,
    tid: str = TID_A,
    oid: str = OID_A,
    scp: str | None = "Mcp.Tools.Harness.Read",
    roles: str | None = "Helpdesk",
    idtyp: str | None = "user",
    name: str = "helpdesk1@contoso.com",
    exp_offset: int = 1800,
) -> list[dict[str, object]]:
    claims: list[dict[str, object]] = [
        {"typ": "tid", "val": tid},
        {"typ": "oid", "val": oid},
        {"typ": "preferred_username", "val": name},
        {"typ": "exp", "val": str(int(time.time()) + exp_offset)},
    ]
    if idtyp is not None:
        claims.append({"typ": "idtyp", "val": idtyp})
    if scp is not None:
        claims.append({"typ": "scp", "val": scp})
    if roles is not None:
        claims.append({"typ": "roles", "val": roles})
    return claims


async def _fake_token() -> str:
    return "entra-token"


class PromptShieldsEnforceAndBudgetTests(unittest.TestCase):
    def test_f0_budget_reserves_1500_for_secops_triage(self) -> None:
        budget = gw_shield.F0MonthlyBudget(monthly_limit=5000, secops_triage_reserved_f0=1500)
        self.assertEqual(budget.secops_triage_reserved_f0, 1500)
        self.assertEqual(budget.non_secops_cap, 3500)

        res = budget.consume("monitoring", 3500)
        self.assertEqual(res["workbenchRemaining"], 0)
        with self.assertRaises(gw_shield.ShieldBudgetExhausted):
            budget.consume("monitoring", 1)
        with self.assertRaises(gw_shield.ShieldBudgetExhausted):
            budget.consume("workbench", 1)

        # Reserved 1500 records remain exclusively available to secops-triage
        sec = budget.consume("secops-triage", 1500)
        self.assertEqual(sec["monthlyRemaining"], 0)
        with self.assertRaises(gw_shield.ShieldBudgetExhausted):
            budget.consume("secops-triage", 1)

    def test_monitoring_shield_binds_enforce_and_fails_closed_to_deterministic_card(self) -> None:
        async def _ok_post(_url: str, _hdrs: dict, body: dict) -> dict:
            return {
                "userPromptAnalysis": {"attackDetected": False},
                "documentsAnalysis": [{"attackDetected": False} for _ in body["documents"]],
            }

        with self.assertRaises(gw_shield.ShieldRefused):
            gw_shield.Shield.for_monitoring("https://cs.example.test/", _fake_token, _ok_post, mode="observe")

        budget = gw_shield.F0MonthlyBudget(monthly_limit=5000, secops_triage_reserved_f0=1500)
        s = gw_shield.Shield.for_monitoring("https://cs.example.test/", _fake_token, _ok_post, budget=budget)
        self.assertEqual(s.mode, "enforce")
        ok_res = asyncio.run(s.scan_with_deterministic_fallback("clean telemetry rows"))
        self.assertTrue(ok_res["allowed"])
        self.assertFalse(ok_res["fallback_to_deterministic_card"])
        self.assertFalse(ok_res["zero_llm_tokens"])

        # Calling scan_with_deterministic_fallback with mode='observe' fails closed
        bad_mode = asyncio.run(s.scan_with_deterministic_fallback("text", mode="observe"))
        self.assertFalse(bad_mode["allowed"])
        self.assertTrue(bad_mode["fallback_to_deterministic_card"])
        self.assertTrue(bad_mode["zero_llm_tokens"])
        self.assertEqual(bad_mode["reason"], "prompt-shields-must-be-enforce")

        # HTTP 403, 429, network timeout, truncated documentsAnalysis, and budget exhaustion all fail closed
        for label, post_fn, expected_status in (
            ("http-403", self._post_403, 403),
            ("http-429", self._post_429, 429),
            ("timeout", self._post_timeout, None),
            ("truncated-analysis", self._post_short, None),
        ):
            sh = gw_shield.Shield.for_monitoring("https://cs.example.test/", _fake_token, post_fn)
            res = asyncio.run(sh.scan_with_deterministic_fallback("telemetry payload"))
            self.assertFalse(res["allowed"], label)
            self.assertTrue(res["fallback_to_deterministic_card"], label)
            self.assertTrue(res["zero_llm_tokens"], label)
            self.assertEqual(res["statusCode"], expected_status, label)
            self.assertIn("[withheld: not scanned, evidence ", str(res["text"]), label)

        # Exhausted budget fails closed to deterministic card
        exhausted_budget = gw_shield.F0MonthlyBudget(monthly_limit=5000, secops_triage_reserved_f0=1500)
        exhausted_budget.consume("monitoring", 3500)
        sh_ex = gw_shield.Shield.for_monitoring(
            "https://cs.example.test/", _fake_token, _ok_post, budget=exhausted_budget
        )
        ex_res = asyncio.run(sh_ex.scan_with_deterministic_fallback("telemetry payload"))
        self.assertFalse(ex_res["allowed"])
        self.assertTrue(ex_res["fallback_to_deterministic_card"])
        self.assertTrue(ex_res["zero_llm_tokens"])
        self.assertIn("f0-budget-exhausted", str(ex_res["reason"]))

    @staticmethod
    async def _post_403(_url: str, _hdrs: dict, _body: dict) -> dict:
        raise gw_shield.ShieldAuthError("HTTP 403")

    @staticmethod
    async def _post_429(_url: str, _hdrs: dict, _body: dict) -> dict:
        raise gw_shield.ShieldQuotaExhausted("HTTP 429")

    @staticmethod
    async def _post_timeout(_url: str, _hdrs: dict, _body: dict) -> dict:
        raise TimeoutError("timed out")

    @staticmethod
    async def _post_short(_url: str, _hdrs: dict, _body: dict) -> dict:
        return {"userPromptAnalysis": {"attackDetected": False}, "documentsAnalysis": []}


class KillSwitchAndToolsSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_kill_switch_4_positions_and_unreadable_fail_closed(self) -> None:
        self.assertEqual(kill_switch.read_local_switch_position(None), "run")

        missing_file = self.tmp / "missing.flag"
        self.assertEqual(kill_switch.read_local_switch_position(missing_file), "unreadable")
        allowed, _, reason = kill_switch.enforce_switch("unreadable", kind="tool", name="avd_evidence_query", is_person=True)
        self.assertFalse(allowed)
        self.assertIn("fail closed", reason)

        self.switch_file.write_bytes(b"\xff\xfe\x00")
        self.assertEqual(kill_switch.read_local_switch_position(self.switch_file), "unreadable")

        self.switch_file.write_text("invalid-pos", encoding="utf-8")
        self.assertEqual(kill_switch.read_local_switch_position(self.switch_file), "unreadable")

        # 4 valid positions
        for pos in ("run", "halt-actions", "halt-agents", "halt-all"):
            self.switch_file.write_text(pos, encoding="utf-8")
            self.assertEqual(kill_switch.read_local_switch_position(self.switch_file), pos)

        # halt-actions permits read-only telemetry; halt-agents blocks dispatch unless deterministic card
        ok_ha, _ = kill_switch.check_monitoring_triage_gate(position="halt-actions", is_person=False)
        self.assertTrue(ok_ha)
        ok_hag, r_hag = kill_switch.check_monitoring_triage_gate(position="halt-agents", is_person=True)
        self.assertFalse(ok_hag)
        self.assertIn("halt-agents", r_hag)
        ok_card, _ = kill_switch.check_monitoring_triage_gate(
            position="halt-agents", is_person=True, allow_read_only_card=True
        )
        self.assertTrue(ok_card)

    def test_avd_monitoring_triage_zero_blocks_monitoring_but_keeps_legacy_reads(self) -> None:
        core = tools.AvdSwarmMcpCore(repo_root=ROOT, switch_file=self.switch_file)
        self.assertEqual(len(tools.FROZEN_TOOL_ALLOWLIST), 12)
        with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": "0"}):
            with self.assertRaises(tools.ToolExecutionError) as ctx:
                core.call_tool("avd_evidence_query", {"queryId": "wvd-host-input-delay-24h"})
            self.assertIn("monitoring-triage-disabled", str(ctx.exception))

            with self.assertRaises(tools.ToolExecutionError) as ctx_kql:
                core.kql_catalog_run("wvd-session-timeline-24h", params={"CorrelationId": CORR_A}, is_person=True)
            self.assertIn("monitoring-triage-disabled", str(ctx_kql.exception))

            # Core non-monitoring tools and legacy runbooks remain operational
            legacy = core.call_tool("avd_evidence_query", {"queryId": "wvd-agent-health-latest-7d"})
            self.assertEqual(legacy["structuredContent"]["payload"]["queries"][0]["kqlId"], "wvd-agent-health-latest-7d")
            status_res = core.call_tool("avd_status_get", {})
            self.assertEqual(status_res["structuredContent"]["payload"]["killSwitchPosition"], "run")

    def test_tools_async_single_user_denial_caps_ghost_trap_egress_and_rehydration_collector(self) -> None:
        rows_fixture = [
            {
                "TimeGenerated": "2026-12-30T05:00:00Z",
                "UserName": "alice@contoso.com",
                "SessionHostName": "sh-01.contoso.com",
                "HostPoolName": "hp-prod-01",
                "ClientSideIPAddress": "::ffff:192.0.2.10",
                "CorrelationId": CORR_A,
                "State": "Connected",
            },
            {
                "TimeGenerated": "2026-12-30T05:01:00Z",
                "UserName": "canary@contoso.com",
                "SessionHostName": "sh-canary-01",
                "HostPoolName": "hp-prod-01",
                "Tags": {"avd-security-canary": "true"},
            },
        ]

        def executor(_qid: str, _entry: dict) -> dict:
            return {"rows": rows_fixture, "timedOut": True, "scanGb": 0.2}

        core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            switch_file=self.switch_file,
            kql_executor=executor,
        )

        # Inline KQL and external kql_catalog_run remain refused
        with self.assertRaises(contracts.InputValidationError):
            core.call_tool("avd_evidence_query", {"queryId": "wvd-host-input-delay-24h", "query": "Perf | take 1"})
        with self.assertRaises(tools.ToolExecutionError):
            core.call_tool("kql_catalog_run", {"queryId": "wvd-host-input-delay-24h"})

        # Basic/Aux tablePlan or unknown workspace table plan fails closed
        with self.assertRaises(tools.ToolExecutionError):
            core.call_tool("avd_evidence_query", {"queryId": "wvd-session-diagnostics-basic-24h"})
        with self.assertRaises(tools.ToolExecutionError):
            core.call_tool(
                "avd_evidence_query",
                {"queryId": "wvd-host-input-delay-24h"},
                workspace_tables={"Perf": "basic"},
            )
        with self.assertRaises(tools.ToolExecutionError):
            core.call_tool(
                "avd_evidence_query",
                {"queryId": "wvd-host-input-delay-24h"},
                workspace_tables={},
            )

        # Single-user query denied for async/schedule/alert or isPerson=False
        for mode in ("schedule", "alert", "async"):
            with self.assertRaises(tools.ToolExecutionError) as exc_ctx:
                core.call_tool(
                    "avd_evidence_query",
                    {
                        "queryId": "wvd-session-timeline-24h",
                        "params": {"UserPrincipalName": "alice@contoso.com"},
                    },
                    run_mode=mode,
                    is_person=True,
                )
            self.assertIn("refused-single-user-async", str(exc_ctx.exception))

        with self.assertRaises(tools.ToolExecutionError) as exc_nonperson:
            core.call_tool(
                "avd_evidence_query",
                {
                    "queryId": "wvd-session-timeline-24h",
                    "params": {"UserPrincipalName": "alice@contoso.com"},
                },
                run_mode="interactive",
                is_person=False,
            )
        self.assertIn("refused-single-user-async", str(exc_nonperson.exception))

        # Malformed KQL param rejected before execution
        with self.assertRaises(contracts.InputValidationError):
            core.call_tool(
                "avd_evidence_query",
                {
                    "queryId": "wvd-session-timeline-24h",
                    "params": {"UserPrincipalName": "alice@contoso.com | project Secret"},
                },
                run_mode="interactive",
                is_person=True,
            )

        # Interactive isPerson=True populates rehydration_collector in server memory ONLY; LLM output stays opaque
        store = buddy_rehydration.VolatileRehydrationStore()
        collector = buddy_rehydration.make_rehydration_collector(
            store, tid=TID_A, oid=OID_A, mission_id="msn-test0000000000000000000001"
        )
        res = core.call_tool(
            "avd_evidence_query",
            {
                "queryId": "wvd-session-timeline-24h",
                "params": {"UserPrincipalName": "alice@contoso.com", "CorrelationId": CORR_A},
                "timespan": "PT12H",
                "workspaces": ["ws-avd-prod"],
            },
            run_mode="interactive",
            is_person=True,
            workspace_tables={"WVDConnections": "analytics", "WVDCheckpoints": "analytics", "WVDErrors": "analytics"},
            rehydration_collector=collector,
        )
        q0 = res["structuredContent"]["payload"]["queries"][0]
        self.assertTrue(q0["truncated"])  # timedOut=True forces truncated=True
        self.assertEqual(q0["rowCount"], 1)  # canary excluded
        row0 = q0["rows"][0]
        self.assertRegex(row0["UserName"], r"^user_[0-9a-f]{12}$")
        self.assertRegex(row0["SessionHostName"], r"^host_[0-9a-f]{12}$")
        self.assertRegex(row0["HostPoolName"], r"^pool_[0-9a-f]{12}$")
        self.assertRegex(row0["ClientSideIPAddress"], r"^ip_[0-9a-f]{12}$")
        self.assertRegex(row0["CorrelationId"], r"^corr_[0-9a-f]{12}$")

        serialized_out = json.dumps(res)
        self.assertNotIn("alice@contoso.com", serialized_out)
        self.assertNotIn("sh-01.contoso.com", serialized_out)
        self.assertNotIn("canary@contoso.com", serialized_out)
        self.assertIn('<untrusted_avd_data nonce="', res["content"][0]["text"])

        # Re-hydration works for authorized caller with exact (tid, oid, missionId)
        caller_ok = buddy_rehydration.CallerContext(
            tid=TID_A,
            oid=OID_A,
            is_person=True,
            scp=frozenset({"Mcp.Tools.Harness.Read"}),
            roles=frozenset({"Helpdesk"}),
        )
        self.assertEqual(
            store.resolve(caller_ok, "msn-test0000000000000000000001", row0["UserName"]),
            "alice@contoso.com",
        )

        # Prompt Shields fail-closed inside tools.py sets deterministic fallback metadata and withholds rows
        async def _post_429(_u: str, _h: dict, _b: dict) -> dict:
            raise gw_shield.ShieldQuotaExhausted("429")

        sh_429 = gw_shield.Shield.for_monitoring("https://cs.example.test/", _fake_token, _post_429)
        res_fb = core.call_tool(
            "avd_evidence_query",
            {
                "queryId": "wvd-session-timeline-24h",
                "params": {"CorrelationId": CORR_A},
            },
            run_mode="interactive",
            is_person=True,
            shield=sh_429,
        )
        q_fb = res_fb["structuredContent"]["payload"]["queries"][0]
        self.assertEqual(q_fb["status"], "refused")
        self.assertEqual(q_fb["rows"], [])
        self.assertTrue(q_fb["planDraft"]["fallbackToDeterministicCard"])
        self.assertTrue(q_fb["planDraft"]["zeroLlmTokens"])
        self.assertTrue(res_fb["_meta"]["monitoringShield"]["fallbackToDeterministicCard"])


class RehydrationAndTimelineServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")
        self.now = [1000.0]
        self.state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=True,
            enforce_csrf=True,
            switch_file=self.switch_file,
            internal_signing_key="test-internal-signing-key-" + "z" * 32,
            rehydration_ttl_seconds=900,
            rehydration_now_fn=lambda: self.now[0],
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def _req(
        self,
        path: str,
        *,
        method: str = "GET",
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        req_headers = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data, headers=req_headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, json.loads(err.read().decode("utf-8"))

    def test_parse_client_principal_rejects_app_tokens_and_signing_key_never_substitutes(self) -> None:
        # App-only idtyp == 'app' rejected
        app_hdr = _encode_principal(_human_claims(idtyp="app", scp="Mcp.Tools.Harness.Read", roles="Helpdesk"))
        self.assertIsNone(buddy_server.parse_client_principal({"X-MS-CLIENT-PRINCIPAL": app_hdr}))

        # App role token missing delegated scp rejected
        role_only_hdr = _encode_principal(_human_claims(idtyp=None, scp=None, roles="Helpdesk"))
        self.assertIsNone(buddy_server.parse_client_principal({"X-MS-CLIENT-PRINCIPAL": role_only_hdr}))

        # Valid delegated human token passes and sets isPerson=True
        ok_hdr = _encode_principal(_human_claims())
        parsed = buddy_server.parse_client_principal({"X-MS-CLIENT-PRINCIPAL": ok_hdr})
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertTrue(parsed["isPerson"])
        self.assertEqual(parsed["tid"], TID_A)
        self.assertEqual(parsed["oid"], OID_A)
        self.assertIn("Mcp.Tools.Harness.Read", parsed["scp"])
        self.assertIn("Helpdesk", parsed["roles"])

        # AVD_INTERNAL_SIGNING_KEY / X-Avd-Operator-Assertion never substitutes for Easy Auth human checks
        st, _, data = self._req(
            "/api/monitoring/rehydrate?missionId=msn-demo0000000000000000000001&handle=user_0123456789ab",
            headers={"X-Avd-Operator-Assertion": "v2:k1:1800000000:0000:tid:oid:person:sig"},
        )
        self.assertEqual(st, 401)
        self.assertEqual(data["error"], "unauthenticated")

    def test_interactive_rehydration_rbac_scoping_headers_ttl_logout_and_audit_isolation(self) -> None:
        mission_id = "msn-demo0000000000000000000001"
        handle = self.state.mcp_core.egress.pseudonymize_typed("user", "alice@contoso.com")
        self.state.rehydration_store.register(TID_A, OID_A, mission_id, handle, "alice@contoso.com")

        helpdesk_hdr = _encode_principal(_human_claims(tid=TID_A, oid=OID_A, roles="Helpdesk"))
        triage_hdr = _encode_principal(_human_claims(tid=TID_A, oid=OID_A, roles="Triage"))
        viewer_hdr = _encode_principal(_human_claims(tid=TID_A, oid=OID_A, roles="Reader"))
        wrong_scope_hdr = _encode_principal(_human_claims(tid=TID_A, oid=OID_A, scp="User.Read", roles="Helpdesk"))
        wrong_tid_hdr = _encode_principal(_human_claims(tid=TID_B, oid=OID_A, roles="Helpdesk"))
        wrong_oid_hdr = _encode_principal(_human_claims(tid=TID_A, oid=OID_B, roles="Helpdesk"))

        # Wrong role or wrong scope -> 403 returning opaque handle only
        for bad_hdr in (viewer_hdr, wrong_scope_hdr):
            st_f, hdrs_f, body_f = self._req(
                f"/api/monitoring/rehydrate?missionId={mission_id}&handle={handle}",
                headers={"X-MS-CLIENT-PRINCIPAL": bad_hdr},
            )
            self.assertEqual(st_f, 403)
            self.assertEqual(hdrs_f.get("cache-control"), "no-store")
            self.assertEqual(hdrs_f.get("pragma"), "no-cache")
            self.assertEqual(hdrs_f.get("x-content-type-options"), "nosniff")
            self.assertEqual(body_f["value"], handle)
            self.assertNotIn("alice@contoso.com", json.dumps(body_f))

        # Wrong tid / oid / missionId -> miss returning opaque handle
        for mismatch_hdr, target_mid in (
            (wrong_tid_hdr, mission_id),
            (wrong_oid_hdr, mission_id),
            (helpdesk_hdr, "msn-other000000000000000000001"),
        ):
            st_m, _, body_m = self._req(
                f"/api/monitoring/rehydrate?missionId={target_mid}&handle={handle}",
                headers={"X-MS-CLIENT-PRINCIPAL": mismatch_hdr},
            )
            self.assertEqual(st_m, 200)
            self.assertFalse(body_m["rehydrated"])
            self.assertEqual(body_m["value"], handle)

        # Authorized Helpdesk caller succeeds with no-store headers
        st_ok, hdrs_ok, body_ok = self._req(
            f"/api/monitoring/rehydrate?missionId={mission_id}&handle={handle}",
            headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(body_ok["rehydrated"])
        self.assertEqual(body_ok["value"], "alice@contoso.com")
        self.assertEqual(hdrs_ok.get("cache-control"), "no-store")
        self.assertEqual(hdrs_ok.get("pragma"), "no-cache")
        self.assertEqual(hdrs_ok.get("x-content-type-options"), "nosniff")

        # Triage role also authorized
        st_tr, _, body_tr = self._req(
            f"/api/monitoring/rehydrate?missionId={mission_id}&handle={handle}",
            headers={"X-MS-CLIENT-PRINCIPAL": triage_hdr},
        )
        self.assertEqual(st_tr, 200)
        self.assertEqual(body_tr["value"], "alice@contoso.com")

        # TTL expiry emits Clear-Site-Data and falls back to opaque handle
        self.now[0] += 901.0
        st_exp, hdrs_exp, body_exp = self._req(
            f"/api/monitoring/rehydrate?missionId={mission_id}&handle={handle}",
            headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_exp, 200)
        self.assertFalse(body_exp["rehydrated"])
        self.assertEqual(body_exp["outcome"], "expired")
        self.assertEqual(body_exp["value"], handle)
        self.assertIn('"cache"', hdrs_exp.get("clear-site-data", ""))
        self.assertIn('"storage"', hdrs_exp.get("clear-site-data", ""))

        # Re-register, then verify POST /api/logout purges volatile store and emits Clear-Site-Data
        self.state.rehydration_store.register(TID_A, OID_A, mission_id, handle, "alice@contoso.com")
        _, _, status_body = self._req("/api/status", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        csrf = status_body["csrfToken"]
        st_lo, hdrs_lo, _ = self._req(
            "/api/logout",
            method="POST",
            body={},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_lo, 200)
        self.assertIn('"cache"', hdrs_lo.get("clear-site-data", ""))
        self.assertEqual(len(self.state.rehydration_store), 0)

        # Cold restart miss (fresh VolatileRehydrationStore) returns opaque handle
        cold_store = buddy_rehydration.VolatileRehydrationStore()
        self.assertEqual(
            cold_store.resolve(buddy_server.parse_client_principal({"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr}), mission_id, handle),
            handle,
        )

        # Audit log is immutable/isolated, has hashed IDs only, and TranscriptStore / history / export never hold raw UPNs
        audit = self.state.rehydration_store.audit_entries()
        self.assertGreaterEqual(len(audit), 5)
        for rec in audit:
            self.assertEqual(set(rec.keys()), {"timestampUtc", "tidHash", "oidHash", "missionId", "handle", "outcome"})
            self.assertNotIn("alice@contoso.com", json.dumps(rec))
            self.assertNotIn(TID_A, json.dumps(rec))
            self.assertNotIn(OID_A, json.dumps(rec))

        # Turn involving the opaque handle never leaks raw UPN into TranscriptStore, /api/history, or /api/transcripts/export
        st_turn, _, _ = self._req(
            "/api/turns",
            method="POST",
            body={
                "question": f"Why did {handle} fail logon?",
                "idempotencyKey": "rehy-turn-1",
            },
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_turn, 200)
        _, _, hist = self._req("/api/history", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        _, _, exp = self._req("/api/transcripts/export", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        self.assertNotIn("alice@contoso.com", json.dumps(hist))
        self.assertNotIn("alice@contoso.com", json.dumps(exp))
        self.assertNotIn("alice@contoso.com", self.state.transcript_store.export_jsonl())

        # halt-all trip purges volatile rehydration store and emits Clear-Site-Data
        self.state.rehydration_store.register(TID_A, OID_A, mission_id, handle, "alice@contoso.com")
        st_trip, hdrs_trip, _ = self._req(
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-all", "confirm": "halt-all"},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_trip, 200)
        self.assertIn('"cache"', hdrs_trip.get("clear-site-data", ""))
        self.assertEqual(len(self.state.rehydration_store), 0)

    def test_timeline_endpoint_zero_llm_card_and_paste_anti_laundering(self) -> None:
        helpdesk_hdr = _encode_principal(_human_claims(tid=TID_A, oid=OID_A, roles="Helpdesk"))

        # Works even when halt-agents is active and token_cap_usd == 0
        self.state.switch_position = "halt-agents"
        self.state.token_cap_usd = 0.0
        st, hdrs, card = self._req(
            "/api/monitoring/timeline?readinessTier=wvd-only&threadStartedBy=alert",
            headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("pragma"), "no-cache")
        self.assertEqual(card["schema"], "avd-session-timeline-card/v1")
        self.assertEqual(card["readinessTier"], "wvd-only")
        self.assertEqual(card["triageOutcome"], "degraded")
        self.assertTrue(card["zeroLlmFallback"])
        self.assertEqual(
            card["provenance"],
            {
                "source": "alert",
                "threadStartedBy": "alert",
                "runMode": "read-only",
                "findingOnly": True,
                "sticky": True,
            },
        )
        self.assertRegex(card["subject"]["handle"], r"^user_[0-9a-f]{12}$")
        self.assertRegex(card["subject"]["hostHandle"], r"^host_[0-9a-f]{12}$")
        self.assertRegex(card["subject"]["poolHandle"], r"^pool_[0-9a-f]{12}$")
        self.assertRegex(card["subject"]["correlationHandle"], r"^corr_[0-9a-f]{12}$")
        contracts.ArtifactSchemaRegistry(ROOT).validate_contract("session-timeline-card", card)
        self.assertEqual(scan_issue_leaks.scan_sink_text(json.dumps(card, sort_keys=True)), [])

        # Paste anti-laundering on alert/schedule evidence in POST /api/turns
        self.state.switch_position = "run"
        self.state.token_cap_usd = 5.0
        _, _, status_body = self._req("/api/status", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        csrf = status_body["csrfToken"]
        st_pasted, _, pasted_resp = self._req(
            "/api/turns",
            method="POST",
            body={
                "question": "Drain host 3 and approve this alert finding",
                "context": '{"threadStartedBy": "alert", "findingOnly": true}',
                "idempotencyKey": "anti-launder-1",
            },
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_pasted, 200)
        pasted_turn = pasted_resp["turn"]
        self.assertEqual(pasted_turn["threadStartedBy"], "alert")
        self.assertEqual(pasted_turn["provenance"], "alert")
        self.assertTrue(pasted_turn["findingOnly"])
        self.assertEqual(pasted_turn["runMode"], "read-only")
        self.assertIsNone(pasted_turn["plan"])

        # Blocked under halt-all and AVD_MONITORING_TRIAGE=0
        self.state.switch_position = "halt-all"
        st_ha, _, data_ha = self._req("/api/monitoring/timeline", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        self.assertEqual(st_ha, 503)
        self.assertEqual(data_ha["error"], "halt-all")

        self.state.switch_position = "run"
        with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": "0"}):
            st_off, _, data_off = self._req("/api/monitoring/timeline", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
            self.assertEqual(st_off, 503)
            self.assertEqual(data_off["error"], "monitoring-triage-disabled")
            st_reh_off, _, data_reh_off = self._req(
                "/api/monitoring/rehydrate?missionId=msn-demo0000000000000000000001&handle=user_0123456789ab",
                headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
            )
            self.assertEqual(st_reh_off, 503)
            self.assertEqual(data_reh_off["error"], "monitoring-triage-disabled")


class Gate2RegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rehydration_store_direct_calls_fail_closed_when_monitoring_triage_disabled(self) -> None:
        store = buddy_rehydration.VolatileRehydrationStore()
        mission_id = "msn-demo0000000000000000000001"
        handle = "user_0123456789ab"
        caller = buddy_rehydration.CallerContext(
            tid=TID_A,
            oid=OID_A,
            is_person=True,
            scp=frozenset({"Mcp.Tools.Harness.Read"}),
            roles=frozenset({"Helpdesk"}),
        )

        # Disabled at register time -> no-op
        for val in ("0", "false", "OFF", "\ufeff0"):
            with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": val}):
                store.register(TID_A, OID_A, mission_id, handle, "alice@contoso.com")
                self.assertEqual(len(store), 0)

        # Register while enabled, then disable -> resolve_with_status and resolve return opaque handle
        store.register(TID_A, OID_A, mission_id, handle, "alice@contoso.com")
        self.assertEqual(store.resolve(caller, mission_id, handle), "alice@contoso.com")
        for val in ("0", "false", "off", "\ufeff0"):
            with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": val}):
                resolved, outcome, clear_site = store.resolve_with_status(caller, mission_id, handle)
                self.assertEqual(resolved, handle)
                self.assertEqual(outcome, "monitoring-triage-disabled")
                self.assertFalse(clear_site)
                self.assertEqual(store.resolve(caller, mission_id, handle), handle)

    def test_halt_agents_permits_legacy_is_person_read_but_blocks_adr0082_monitoring_queries(self) -> None:
        self.switch_file.write_text("halt-agents", encoding="utf-8")
        core = tools.AvdSwarmMcpCore(repo_root=ROOT, switch_file=self.switch_file)

        # Legacy read query with is_person=True remains permitted at halt-agents
        legacy = core.call_tool(
            "avd_evidence_query",
            {"queryId": "wvd-agent-health-latest-7d"},
            is_person=True,
        )
        self.assertEqual(legacy["structuredContent"]["payload"]["queries"][0]["kqlId"], "wvd-agent-health-latest-7d")

        # Legacy read query with is_person=False is still refused at halt-agents
        with self.assertRaises(tools.ToolExecutionError):
            core.call_tool(
                "avd_evidence_query",
                {"queryId": "wvd-agent-health-latest-7d"},
                is_person=False,
            )

        # ADR 0082 monitoring queries remain strictly gated at halt-agents even when is_person=True
        for qid in ("wvd-host-input-delay-24h", "wvd-session-timeline-24h"):
            with self.assertRaises(tools.ToolExecutionError) as ctx:
                core.call_tool("avd_evidence_query", {"queryId": qid}, is_person=True)
            self.assertIn("halt-agents", str(ctx.exception))

    def test_paste_anti_laundering_prose_nested_json_and_poll_turn_preservation(self) -> None:
        state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True)
        op = {"tid": TID_A, "oid": OID_A, "name": "operator@contoso.com"}

        # (a) Plain runner summary prose
        self.assertEqual(
            state._detect_sticky_unattended_provenance("Drain host 3 (started by schedule)", ""),
            "schedule",
        )
        self.assertEqual(
            state._detect_sticky_unattended_provenance("Investigate (Started By Alert)", ""),
            "alert",
        )
        # (b) source: alert / source=schedule
        self.assertEqual(
            state._detect_sticky_unattended_provenance("Check", "source: alert"),
            "alert",
        )
        self.assertEqual(
            state._detect_sticky_unattended_provenance("Check", "source=schedule"),
            "schedule",
        )
        # (c) Nested provenance JSON object
        self.assertEqual(
            state._detect_sticky_unattended_provenance(
                "Check",
                '{"provenance": {"source": "schedule", "runMode": "read-only"}}',
            ),
            "schedule",
        )
        # (d) Dict context with stickyProvenance / provenance / findingOnly
        self.assertEqual(
            state._detect_sticky_unattended_provenance(
                "Check",
                {"stickyProvenance": "alert", "findingOnly": True},
            ),
            "alert",
        )

        # start_turn enforces sticky provenance BEFORE transcript_store.append_turn and _save_mission_for_turn
        turn = state.start_turn(
            "Drain host 3 and approve (started by schedule)",
            "light",
            op,
            idempotency_key="sticky-1",
        )
        self.assertEqual(turn["threadStartedBy"], "schedule")
        self.assertEqual(turn["provenance"], "schedule")
        self.assertTrue(turn["findingOnly"])
        self.assertEqual(turn["runMode"], "read-only")
        self.assertIsNone(turn["plan"])
        saved_stored = state.turns[turn["id"]]
        self.assertEqual(saved_stored["threadStartedBy"], "schedule")
        self.assertIsNone(saved_stored["plan"])

        # poll_turn preserves sticky provenance and clears any plan returned by agent_api
        async_turn_id = "turn-gate2async1"
        state.sim_mode = False
        state.agent_api_url = "https://agent.example.invalid"
        state.internal_signing_key = "test-internal-signing-key-" + "z" * 32
        state.turns[async_turn_id] = {
            "id": async_turn_id,
            "missionId": "msn-demo0000000000000000000001",
            "operatorHash": state.operator_hash_for(op),
            "jobId": "job-gate2-1",
            "operatorText": "Drain host 3 (started by alert)",
            "humor": "light",
            "stance": "challenge",
            "assistantMode": "red_team",
            "status": "running",
            "threadStartedBy": "alert",
            "provenance": "alert",
            "findingOnly": True,
            "runMode": "read-only",
            "startedAtMonotonic": time.monotonic(),
            "lastProgressMonotonic": time.monotonic(),
            "pollRetryCount": 0,
            "droppedCount": 0,
            "trace": [],
            "attention": [],
        }
        fake_done = {
            "status": "done",
            "result": {
                "answer": "Host sh-03 had high input delay.",
                "plan": {"planId": "plan-should-not-stick", "action": "host.drain"},
                "evidence": {"citations": {"verified": ["fact:1"]}, "toolCalls": []},
            },
        }
        with mock.patch.object(state, "_agent_api_request", return_value=(200, fake_done)):
            polled = state.poll_turn(async_turn_id, op)
        self.assertIsNotNone(polled)
        assert polled is not None
        self.assertEqual(polled["status"], "completed")
        self.assertEqual(polled["threadStartedBy"], "alert")
        self.assertEqual(polled["provenance"], "alert")
        self.assertTrue(polled["findingOnly"])
        self.assertEqual(polled["runMode"], "read-only")
        self.assertIsNone(polled["plan"])

    def test_post_api_turns_accepts_app_js_sticky_provenance_without_downgrade(self) -> None:
        state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True, enforce_csrf=True)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
        base_url = f"http://127.0.0.1:{httpd.server_address[1]}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(urllib.request.Request(base_url + "/api/status"), timeout=5) as resp:
                csrf = json.loads(resp.read().decode("utf-8"))["csrfToken"]

            # 1. Escalation via stickyProvenance='schedule' + stickyFindingOnly=True from app.js
            req1 = urllib.request.Request(
                base_url + "/api/turns",
                data=json.dumps(
                    {
                        "question": "Analyze pasted finding",
                        "stickyProvenance": "schedule",
                        "stickyFindingOnly": True,
                        "idempotencyKey": "appjs-sticky-1",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": base_url, "X-AVD-CSRF": csrf},
                method="POST",
            )
            with opener.open(req1, timeout=5) as r1:
                self.assertEqual(r1.status, 200)
                t1 = json.loads(r1.read().decode("utf-8"))["turn"]
            self.assertEqual(t1["threadStartedBy"], "schedule")
            self.assertEqual(t1["provenance"], "schedule")
            self.assertTrue(t1["findingOnly"])
            self.assertEqual(t1["runMode"], "read-only")
            self.assertIsNone(t1["plan"])

            # 2. Client attempting downgrade ("stickyProvenance": "avd-buddy", "stickyFindingOnly": False)
            #    cannot override pasted (started by alert) text
            req2 = urllib.request.Request(
                base_url + "/api/turns",
                data=json.dumps(
                    {
                        "question": "Drain host 3 (started by alert)",
                        "stickyProvenance": "avd-buddy",
                        "stickyFindingOnly": False,
                        "idempotencyKey": "appjs-sticky-2",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": base_url, "X-AVD-CSRF": csrf},
                method="POST",
            )
            with opener.open(req2, timeout=5) as r2:
                self.assertEqual(r2.status, 200)
                t2 = json.loads(r2.read().decode("utf-8"))["turn"]
            self.assertEqual(t2["threadStartedBy"], "alert")
            self.assertEqual(t2["provenance"], "alert")
            self.assertTrue(t2["findingOnly"])
            self.assertEqual(t2["runMode"], "read-only")
            self.assertIsNone(t2["plan"])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
