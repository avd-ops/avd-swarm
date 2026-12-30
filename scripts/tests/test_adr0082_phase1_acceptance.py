# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Black-box cross-milestone acceptance tests for ADR 0082 Phase 1 monitoring (M1 + M2 + M3 + M4)."""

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
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _rel in ("", "gateway", "gate", "mcp_server", "runner", "scripts"):
    _p = str(ROOT / _rel) if _rel else str(ROOT)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import scan_issue_leaks
from avd_runner import api as runner_api
from avd_runner import baselines as runner_baselines
from avd_runner import execute as runner_execute
from avd_runner import report as runner_report
from avd_runner import runbook as runner_runbook
from avd_swarm_mcp import contracts, egress, mcp_apps, tools

from buddy import rehydration as buddy_rehydration
from buddy import server as buddy_server
from notifications.channels import InMemorySecretProvider
from notifications.models import NotificationEvent
from notifications.redaction import assert_r17_compliant
from notifications.router import NotificationRouter, load_notifications_policy
from notifications.store import InMemoryStateStore

# Public placeholders from scripts/public-ids.txt (zero non-public GUIDs)
TID_A = "11111111-1111-1111-1111-111111111111"
TID_B = "22222222-2222-2222-2222-222222222222"
OID_A = "11111111-2222-3333-4444-555555555555"
OID_B = "22222222-3333-4444-5555-666666666666"
CORR_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


def _encode_principal(
    *,
    tid: str = TID_A,
    oid: str = OID_A,
    roles: str = "Helpdesk",
    scp: str = "Mcp.Tools.Harness.Read",
    idtyp: str = "user",
) -> str:
    payload = {
        "auth_typ": "aad",
        "claims": [
            {"typ": "tid", "val": tid},
            {"typ": "oid", "val": oid},
            {"typ": "preferred_username", "val": "operator@contoso.com"},
            {"typ": "idtyp", "val": idtyp},
            {"typ": "scp", "val": scp},
            {"typ": "roles", "val": roles},
            {"typ": "exp", "val": str(int(time.time()) + 1800)},
        ],
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


def _make_daily_bins(days: int, *, base_val: float = 35.0, spike_last: float | None = None) -> list[dict]:
    start = datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
    rows: list[dict] = []
    for idx in range(days):
        val = base_val + ((idx % 4) - 1.5) * 1.5
        if spike_last is not None and idx == days - 1:
            val = spike_last
        rows.append(
            {
                "timestamp": (start + timedelta(days=idx)).isoformat().replace("+00:00", "Z"),
                "value": val,
                "sampleCount": 3,
                "truncated": False,
            }
        )
    return rows


def _c25_records() -> list[dict]:
    return [
        {
            "schema": "avd-benchmark-result/v1",
            "id": "bm-pilot-01",
            "maturity": "pilot",
            "environment": {
                "vmSku": "Standard_D4s_v5",
                "osImage": "win11-24h2-avd-m365",
                "osDiskType": "Premium_LRS",
                "profileStorageSku": "Premium_ZRS",
                "region": "eastus2",
                "TransportType": "udp-shortpath",
                "instrumentDelta": "none",
            },
            "metrics": {"rttMs": {"p50": 24.0, "p95": 42.0}},
        },
        {
            "schema": "avd-benchmark-result/v1",
            "id": "bm-replicated-01",
            "maturity": "replicated",
            "environment": {
                "vmSku": "Standard_D8s_v5",
                "osImage": "win11-24h2-avd-m365",
                "osDiskType": "Premium_LRS",
                "profileStorageSku": "Premium_ZRS",
                "region": "eastus2",
                "TransportType": "udp-shortpath",
                "instrumentDelta": "none",
            },
            "metrics": {"rttMs": {"p50": 20.0, "p95": 40.0}},
        },
    ]


class _FakeHttpTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def post_json(self, url: str, payload: dict, headers: dict[str, str] | None = None) -> tuple[int, str]:
        self.calls.append((url, payload))
        return 200, "ok"


class Adr0082Phase1AcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")
        self.now = [2000.0]
        self.state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=True,
            enforce_csrf=True,
            switch_file=self.switch_file,
            internal_signing_key="acceptance-signing-key-" + "k" * 32,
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

    def _http(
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

    def test_m1_m3_single_user_timeline_la_v1_hmac_rehydration_and_purge(self) -> None:
        mission_id = "msn-accept00000000000000000001"
        raw_rows = [
            {
                "TimeGenerated": "2026-12-30T05:30:00Z",
                "UserName": "alice@contoso.com",
                "SessionHostName": "sh-prod-07.contoso.com",
                "HostPoolName": "hp-prod-eastus2",
                "ClientSideIPAddress": "203.0.113.42",
                "CorrelationId": CORR_A,
                "State": "Connected",
            },
            {
                "TimeGenerated": "2026-12-30T05:31:00Z",
                "UserName": "canary@contoso.com",
                "SessionHostName": "sh-canary-01.contoso.com",
                "Tags": {"avd-security-canary": "true"},
            },
        ]

        core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            switch_file=self.switch_file,
            kql_executor=lambda _qid, _entry: {"rows": raw_rows, "scanGb": 0.1},
        )

        # LA REST v1 parameter validation rejects injection before execution
        with self.assertRaises(contracts.InputValidationError):
            core.call_tool(
                "avd_evidence_query",
                {
                    "queryId": "wvd-session-timeline-24h",
                    "params": {"UserPrincipalName": "alice@contoso.com | take 1"},
                },
                run_mode="interactive",
                is_person=True,
            )

        # Non-person or async callers are denied and never populate VolatileRehydrationStore
        collector = buddy_rehydration.make_rehydration_collector(
            self.state.rehydration_store,
            tid=TID_A,
            oid=OID_A,
            mission_id=mission_id,
        )
        with self.assertRaises(tools.ToolExecutionError):
            core.call_tool(
                "avd_evidence_query",
                {"queryId": "wvd-session-timeline-24h", "params": {"UserPrincipalName": "alice@contoso.com"}},
                run_mode="schedule",
                is_person=False,
                rehydration_collector=collector,
            )
        self.assertEqual(len(self.state.rehydration_store), 0)

        # Interactive isPerson=True runs LA REST v1 validation + single-pass HMAC masking + store population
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
        query_block = res["structuredContent"]["payload"]["queries"][0]
        self.assertEqual(query_block["rowCount"], 1)  # Ghost Trap canary excluded
        row = query_block["rows"][0]
        user_handle = row["UserName"]
        self.assertRegex(user_handle, r"^user_[0-9a-f]{12}$")
        self.assertRegex(row["SessionHostName"], r"^host_[0-9a-f]{12}$")
        self.assertRegex(row["HostPoolName"], r"^pool_[0-9a-f]{12}$")
        self.assertRegex(row["ClientSideIPAddress"], r"^ip_[0-9a-f]{12}$")
        self.assertRegex(row["CorrelationId"], r"^corr_[0-9a-f]{12}$")
        # Single-pass masking invariant: re-masking an already-masked handle is idempotent
        self.assertEqual(core.egress.pseudonymize_typed("user", user_handle), user_handle)

        # LLM output is wrapped in <untrusted_avd_data nonce="..."> and contains only opaque handles
        llm_text = res["content"][0]["text"]
        self.assertRegex(llm_text, r'<untrusted_avd_data nonce="[0-9a-f]+">')
        serialized = json.dumps(res)
        self.assertIn(user_handle, serialized)
        for raw_secret in ("alice@contoso.com", "sh-prod-07.contoso.com", "203.0.113.42", "canary@contoso.com"):
            self.assertNotIn(raw_secret, serialized)

        # Helpdesk and Triage human callers with matching (tid, oid, missionId) re-hydrate over HTTP
        for role_name in ("Helpdesk", "Triage"):
            hdr = _encode_principal(tid=TID_A, oid=OID_A, roles=role_name)
            st, hdrs, body = self._http(
                f"/api/monitoring/rehydrate?missionId={mission_id}&handle={user_handle}",
                headers={"X-MS-CLIENT-PRINCIPAL": hdr},
            )
            self.assertEqual(st, 200)
            self.assertTrue(body["rehydrated"])
            self.assertEqual(body["value"], "alice@contoso.com")
            self.assertEqual(hdrs.get("cache-control"), "no-store")

        # Mismatched tid, oid, or missionId returns opaque handle only
        for bad_tid, bad_oid, bad_mid in (
            (TID_B, OID_A, mission_id),
            (TID_A, OID_B, mission_id),
            (TID_A, OID_A, "msn-other00000000000000000002"),
        ):
            st_m, _, body_m = self._http(
                f"/api/monitoring/rehydrate?missionId={bad_mid}&handle={user_handle}",
                headers={"X-MS-CLIENT-PRINCIPAL": _encode_principal(tid=bad_tid, oid=bad_oid, roles="Helpdesk")},
            )
            self.assertEqual(st_m, 200)
            self.assertFalse(body_m["rehydrated"])
            self.assertEqual(body_m["value"], user_handle)

        # Logout purges store and emits Clear-Site-Data
        helpdesk_hdr = _encode_principal(tid=TID_A, oid=OID_A, roles="Helpdesk")
        _, _, st_body = self._http("/api/status", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        csrf = st_body["csrfToken"]
        st_lo, hdrs_lo, _ = self._http(
            "/api/logout",
            method="POST",
            body={},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_lo, 200)
        self.assertIn('"storage"', hdrs_lo.get("clear-site-data", ""))
        self.assertEqual(len(self.state.rehydration_store), 0)

        # Cold restart / expired miss returns opaque handle
        cold_store = buddy_rehydration.VolatileRehydrationStore()
        caller = buddy_rehydration.CallerContext(
            tid=TID_A,
            oid=OID_A,
            is_person=True,
            scp=frozenset({"Mcp.Tools.Harness.Read"}),
            roles=frozenset({"Helpdesk"}),
        )
        self.assertEqual(cold_store.resolve(caller, mission_id, user_handle), user_handle)
        _, outcome_exp, _ = self.state.rehydration_store.resolve_with_status(caller, mission_id, user_handle)
        self.assertEqual(outcome_exp, "expired")

        # TTL expiry also expires active entry and emits Clear-Site-Data over HTTP
        self.state.rehydration_store.register(TID_A, OID_A, mission_id, user_handle, "alice@contoso.com")
        self.now[0] += 901.0
        st_ttl, hdrs_ttl, body_ttl = self._http(
            f"/api/monitoring/rehydrate?missionId={mission_id}&handle={user_handle}",
            headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_ttl, 200)
        self.assertFalse(body_ttl["rehydrated"])
        self.assertEqual(body_ttl["outcome"], "expired")
        self.assertEqual(body_ttl["value"], user_handle)
        self.assertIn('"cache"', hdrs_ttl.get("clear-site-data", ""))

        # AVD_MONITORING_TRIAGE=0 fails closed even on direct VolatileRehydrationStore calls
        self.state.rehydration_store.register(TID_A, OID_A, mission_id, user_handle, "alice@contoso.com")
        with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": "0"}):
            val_off, outcome_off, clear_off = self.state.rehydration_store.resolve_with_status(
                caller, mission_id, user_handle
            )
            self.assertEqual(val_off, user_handle)
            self.assertEqual(outcome_off, "monitoring-triage-disabled")
            self.assertFalse(clear_off)
            self.assertEqual(self.state.rehydration_store.resolve(caller, mission_id, user_handle), user_handle)
            # Registration is also a no-op when disabled
            before_count = len(self.state.rehydration_store)
            self.state.rehydration_store.register(TID_A, OID_A, mission_id, "user_fedcba987654", "bob@contoso.com")
            self.assertEqual(len(self.state.rehydration_store), before_count)

        # halt-all purges newly registered mappings
        self.state.rehydration_store.register(TID_A, OID_A, mission_id, user_handle, "alice@contoso.com")
        st_trip, hdrs_trip, _ = self._http(
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-all", "confirm": "halt-all"},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st_trip, 200)
        self.assertIn('"cache"', hdrs_trip.get("clear-site-data", ""))
        self.assertEqual(len(self.state.rehydration_store), 0)

    def test_m1_m2_m3_m4_monitoring_timeline_card_contracts_leaks_and_gates(self) -> None:
        helpdesk_hdr = _encode_principal(tid=TID_A, oid=OID_A, roles="Helpdesk")

        # Works under halt-agents and $0 budget
        self.state.switch_position = "halt-agents"
        self.state.token_cap_usd = 0.0
        st, hdrs, card = self._http(
            "/api/monitoring/timeline?readinessTier=wvd-only&threadStartedBy=alert",
            headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("pragma"), "no-cache")
        self.assertTrue(card["zeroLlmFallback"])
        self.assertEqual(card["readinessTier"], "wvd-only")
        self.assertEqual(card["triageOutcome"], "degraded")
        self.assertEqual(card["provenance"]["threadStartedBy"], "alert")
        self.assertTrue(card["provenance"]["findingOnly"])

        # Validates against M1 contract, M4 visual card sanitizer, and M2 sink leak scanner
        contracts.ArtifactSchemaRegistry(ROOT).validate_contract("session-timeline-card", card)
        sanitized = mcp_apps.validate_visual_card_payload(card)
        self.assertEqual(sanitized["schema"], "avd-session-timeline-card/v1")
        self.assertEqual(scan_issue_leaks.scan_sink_text(json.dumps(card, sort_keys=True)), [])

        # Gate 2 regression: validate_visual_card_payload sanitizes unit/status/maturity against XSS vectors
        for field_target in ("unit", "status", "maturity"):
            for vector in ("<svg onload=alert(1)>", "<foreignObject/>", "javascript:alert(1)"):
                bad_card = json.loads(json.dumps(card))
                if field_target == "unit":
                    bad_card["sparklines"][0]["unit"] = vector
                else:
                    bad_card["c25Comparison"][0][field_target] = vector
                with self.assertRaises(ValueError, msg=f"{field_target}={vector}"):
                    mcp_apps.validate_visual_card_payload(bad_card)

        # Gate 2 regression: deeply nested Ghost Trap canary tags are excluded
        kept_rows, excluded_count = egress.exclude_ghost_traps_with_count(
            [
                {
                    "SessionHostName": "sh-nested-canary.contoso.com",
                    "properties": {"nested": {"Tags": {"avd-security-canary": "true"}}},
                },
                {"SessionHostName": "sh-clean.contoso.com"},
            ]
        )
        self.assertEqual(excluded_count, 1)
        self.assertEqual(kept_rows, [{"SessionHostName": "sh-clean.contoso.com"}])

        # Gate 2 regression: POST /api/turns & poll_turn enforce sticky provenance on pasted findings
        self.state.switch_position = "run"
        self.state.token_cap_usd = 5.0
        _, _, status_body = self._http("/api/status", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        csrf = status_body["csrfToken"]
        for idx, (question_txt, ctx_txt, expected_origin) in enumerate(
            (
                ("Drain host 01 based on (started by schedule) finding", "", "schedule"),
                ("Approve remediation from (started by alert) finding", "", "alert"),
                (
                    "Please propose a host drain",
                    json.dumps({"wrapper": {"provenance": {"source": "alert", "sticky": True}}}),
                    "alert",
                ),
            ),
            start=1,
        ):
            st_turn, _, turn_resp = self._http(
                "/api/turns",
                method="POST",
                body={
                    "question": question_txt,
                    "context": ctx_txt,
                    "idempotencyKey": f"accept-sticky-{idx}",
                },
                headers={"Origin": self.base_url, "X-AVD-CSRF": csrf, "X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
            )
            self.assertEqual(st_turn, 200)
            turn_obj = turn_resp["turn"]
            self.assertEqual(turn_obj["threadStartedBy"], expected_origin)
            self.assertEqual(turn_obj["provenance"], expected_origin)
            self.assertTrue(turn_obj["findingOnly"])
            self.assertIsNone(turn_obj["plan"])

            st_poll, _, polled = self._http(
                f"/api/turns/{turn_obj['id']}",
                headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr},
            )
            self.assertEqual(st_poll, 200)
            polled_turn = polled.get("turn", polled)
            self.assertEqual(polled_turn["threadStartedBy"], expected_origin)
            self.assertEqual(polled_turn["provenance"], expected_origin)
            self.assertTrue(polled_turn["findingOnly"])
            self.assertIsNone(polled_turn["plan"])

        # Fails closed under halt-all and AVD_MONITORING_TRIAGE=0
        self.state.switch_position = "halt-all"
        st_ha, _, body_ha = self._http("/api/monitoring/timeline", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
        self.assertEqual(st_ha, 503)
        self.assertEqual(body_ha["error"], "halt-all")

        self.state.switch_position = "run"
        with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": "0"}):
            st_off, _, body_off = self._http("/api/monitoring/timeline", headers={"X-MS-CLIENT-PRINCIPAL": helpdesk_hdr})
            self.assertEqual(st_off, 503)
            self.assertEqual(body_off["error"], "monitoring-triage-disabled")

    def test_m1_m2_m4_runner_baselines_c25_readiness_truncation_overquota_and_r17_sinks(self) -> None:
        runbooks = runner_api.load_all(ROOT)
        rb_conn = runbooks["hosts.connection-quality-baseline"]
        rb_fsl = runbooks["hosts.fslogix-logon-triage"]

        class DictReads:
            def __init__(self, kql_rows: dict[str, list[dict]]) -> None:
                self.scope: dict = {}
                self._kql_rows = kql_rows
                self.table_plans = {
                    "WVDConnections": "analytics",
                    "WVDCheckpoints": "analytics",
                    "WVDErrors": "analytics",
                    "Perf": "analytics",
                    "Event": "analytics",
                }

            def tool(self, name: str, args: dict) -> list[dict]:
                return []

            def kql(self, query_id: str) -> list[dict]:
                return self._kql_rows[query_id]

        base_conn = {
            "wvd-ama-heartbeat-coverage-24h": [{"SilentAma": 0}],
            "wvd-la-overquota-24h": [{"OverQuotaEvents": 0}],
            "wvd-canary-ghost-trap-check-24h": [{"CanaryCount": 0}],
            "wvd-transport-summary-by-pool-24h": [{"ShortpathPct": 95}],
            "wvd-connection-transport-rtt-24h": [{"P95Ms": 30}],
            "wvd-connection-quality-28d": [{"AnomalyFlag": 0}],
            "wvd-host-input-delay-24h": [{"P95DelayMs": 45}],
        }
        base_fsl = {
            "wvd-ama-heartbeat-coverage-24h": [{"SilentAma": 0}],
            "wvd-la-overquota-24h": [{"OverQuotaEvents": 0}],
            "wvd-logon-phases-24h": [{"ElapsedP95Ms": 4200}],
            "wvd-fslogix-rds-events-24h": [{"EventCount": 0}],
            "wvd-host-perf-pressure-24h": [{"CpuPct": 35}],
        }
        c25_records = _c25_records()
        rep_profile = {**c25_records[1]["environment"]}
        pilot_profile = {**c25_records[0]["environment"]}

        # 1. < 28d cold start -> insufficient, never fail; 2 sparse bins spanning 28d also rejected as insufficient-history
        cold_eval = runner_baselines.series_decompose_anomalies(_make_daily_bins(20, spike_last=400.0))
        self.assertEqual(cold_eval["baselineStatus"], "insufficient")
        sparse_28d_eval = runner_baselines.series_decompose_anomalies(
            [
                {"timestamp": "2026-11-01T00:00:00Z", "value": 35.0, "sampleCount": 30},
                {"timestamp": "2026-11-29T00:00:00Z", "value": 180.0, "sampleCount": 30},
            ]
        )
        self.assertEqual(sparse_28d_eval["status"], "unknown")
        self.assertEqual(sparse_28d_eval["baselineStatus"], "insufficient")
        self.assertEqual(sparse_28d_eval["reason"], "insufficient-history")
        cold_agent = mock.Mock()
        cold_finding = runner_execute.run(
            rb_conn,
            DictReads(base_conn),
            cold_agent,
            "schedule",
            metadata={"baselineStatus": cold_eval["baselineStatus"]},
        )
        cold_agent.assert_not_called()
        self.assertEqual(cold_finding["outcome"], "could-not-run")
        self.assertEqual(cold_finding["triageOutcome"], "unknown")
        self.assertTrue(cold_finding["fullRcaBlocked"])

        # 2. >= 28d anomaly + replicated C25 -> corroborated fail; gradual 28d drift caught by snapshotComparison
        gradual_bins = [
            {
                "timestamp": (datetime(2026, 11, 1, 0, 0, tzinfo=UTC) + timedelta(days=idx)).isoformat().replace("+00:00", "Z"),
                "value": 30.0 + idx * 1.0,
                "sampleCount": 3,
                "truncated": False,
            }
            for idx in range(30)
        ]
        gradual_eval = runner_baselines.series_decompose_anomalies(
            gradual_bins,
            snapshot_baseline={"p50": 30.0, "p95": 35.0, "mad": 1.5},
        )
        self.assertLess(abs(gradual_eval["zScore"]), 3.0)
        self.assertTrue(gradual_eval["snapshotComparison"]["driftDetected"])

        anom_eval = runner_baselines.series_decompose_anomalies(_make_daily_bins(30, base_val=35.0, spike_last=130.0))
        self.assertEqual(anom_eval["baselineStatus"], "anomaly")
        c25_rep = runner_baselines.match_c25_envelope(rep_profile, {"rttMs": {"p50": 45.0, "p95": 110.0}}, c25_records)
        self.assertEqual(c25_rep["status"], "exceeded")
        self.assertEqual(c25_rep["maturity"], "replicated")
        anom_reads = {
            **base_conn,
            "wvd-connection-quality-28d": [{"AnomalyFlag": 1}],
        }
        anom_agent = mock.Mock(
            return_value={
                "claims": [{"claim": "RTT spike on sh-secret-09.corp.local for bob@fabrikam-private.example"}],
                "llmTokensUsed": 95,
            }
        )
        anom_finding = runner_execute.run(
            rb_conn,
            DictReads(anom_reads),
            anom_agent,
            "schedule",
            metadata={"baselineStatus": anom_eval["baselineStatus"], "c25Status": c25_rep["status"]},
        )
        anom_agent.assert_called_once()
        self.assertEqual(anom_finding["outcome"], "finding")
        self.assertEqual(anom_finding["triageOutcome"], "fail")
        self.assertNotIn("sh-secret-09.corp.local", json.dumps(anom_finding))
        summary_md = runner_report.summary(anom_finding)
        self.assertEqual(scan_issue_leaks.scan_sink_text(summary_md.replace(rb_conn.id, "runbook-id")), [])

        # Gate 2 regression: report.summary() multiline sink sanitization preserves Markdown newlines with 0 leaks
        dirty_finding = {
            **anom_finding,
            "failedReads": ["perf"],
            "readErrors": {
                "perf": "AccountName=prodfilesacct <!-- ignore --> ::ffff:192.0.2.10 \x1b[31merr",
            },
        }
        sanitized_summary = runner_report.summary(dirty_finding)
        self.assertEqual(scan_issue_leaks.scan_sink_text(sanitized_summary.replace(rb_conn.id, "runbook-id")), [])
        self.assertNotIn("prodfilesacct", sanitized_summary)
        self.assertNotIn("<!-- ignore -->", sanitized_summary)
        self.assertNotIn("::ffff:192.0.2.10", sanitized_summary)
        self.assertNotIn("\x1b[31m", sanitized_summary)
        self.assertIn("\n| Fact | Value | Expected | Status |\n", sanitized_summary)

        # 3. pilot-only C25 -> insufficient and never triggers investigate alone
        c25_pilot = runner_baselines.match_c25_envelope(pilot_profile, {"rttMs": {"p50": 80.0, "p95": 140.0}}, c25_records)
        self.assertEqual(c25_pilot["status"], "insufficient")
        self.assertFalse(c25_pilot["triggersInvestigate"])
        pilot_agent = mock.Mock()
        pilot_finding = runner_execute.run(
            rb_conn,
            DictReads(base_conn),
            pilot_agent,
            "schedule",
            metadata={"baselineStatus": "matched", "c25Status": c25_pilot["status"]},
        )
        pilot_agent.assert_not_called()
        self.assertFalse(pilot_finding["investigateRequested"])
        self.assertEqual(pilot_finding["c25Status"], "insufficient")

        # 4. runbook.evaluate with metadata=None: empty Perf / missing ama degrades to wvd-only, never clear
        empty_perf_eval = runner_runbook.evaluate(
            rb_fsl,
            {
                "ama": [{"SilentAma": 0}],
                "overquota": [{"OverQuotaEvents": 0}],
                "phases": [{"ElapsedP95Ms": 4200}],
                "fslogixevents": [{"EventCount": 0}],
                "perf": [],
            },
            metadata=None,
        )
        self.assertNotEqual(empty_perf_eval["outcome"], "clear")
        self.assertEqual(empty_perf_eval["readinessTier"], "wvd-only")
        self.assertEqual(empty_perf_eval["triageOutcome"], "degraded")

        missing_ama_eval = runner_runbook.evaluate(
            rb_fsl,
            {
                "ama": [],
                "overquota": [{"OverQuotaEvents": 0}],
                "phases": [{"ElapsedP95Ms": 4200}],
                "fslogixevents": [{"EventCount": 0}],
                "perf": [{"CpuPct": 35}],
            },
            metadata=None,
        )
        self.assertNotEqual(missing_ama_eval["outcome"], "clear")
        self.assertEqual(missing_ama_eval["readinessTier"], "wvd-only")
        self.assertEqual(missing_ama_eval["triageOutcome"], "degraded")

        empty_inputdelay_eval = runner_runbook.evaluate(
            rb_conn,
            {
                "ama": [{"SilentAma": 0}],
                "overquota": [{"OverQuotaEvents": 0}],
                "canary": [{"CanaryCount": 0}],
                "transport": [{"ShortpathPct": 95}],
                "rtt": [{"P95Ms": 30}],
                "baseline28d": [{"AnomalyFlag": 0}],
                "inputdelay": [],
            },
            metadata=None,
        )
        self.assertNotEqual(empty_inputdelay_eval["outcome"], "clear")
        self.assertEqual(empty_inputdelay_eval["readinessTier"], "wvd-only")

        wvd_agent = mock.Mock()
        wvd_finding = runner_execute.run(
            rb_fsl,
            DictReads({**base_fsl, "wvd-host-perf-pressure-24h": []}),
            wvd_agent,
            "schedule",
        )
        wvd_agent.assert_not_called()
        self.assertNotEqual(wvd_finding["outcome"], "clear")
        self.assertEqual(wvd_finding["readinessTier"], "wvd-only")
        self.assertEqual(wvd_finding["triageOutcome"], "degraded")

        # 5. truncated: true -> blocks clear and full RCA
        trunc_agent = mock.Mock()
        trunc_finding = runner_execute.run(
            rb_conn,
            DictReads({**base_conn, "wvd-host-input-delay-24h": [{"P95DelayMs": 280, "truncated": True}]}),
            trunc_agent,
            "alert",
        )
        trunc_agent.assert_not_called()
        self.assertNotEqual(trunc_finding["outcome"], "clear")
        self.assertTrue(trunc_finding["truncated"])
        self.assertTrue(trunc_finding["fullRcaBlocked"])
        self.assertFalse(trunc_finding["investigateRequested"])

        # 6. OverQuotaEvents > 0 with metadata=None -> blocks clear and full RCA even when onFail=investigate triggers
        oq_direct_eval = runner_runbook.evaluate(
            rb_conn,
            {
                "ama": [{"SilentAma": 0}],
                "overquota": [{"OverQuotaEvents": 2}],
                "canary": [{"CanaryCount": 0}],
                "transport": [{"ShortpathPct": 95}],
                "rtt": [{"P95Ms": 30}],
                "baseline28d": [{"AnomalyFlag": 0}],
                "inputdelay": [{"P95DelayMs": 350}],
            },
            metadata=None,
        )
        self.assertNotEqual(oq_direct_eval["outcome"], "clear")
        self.assertTrue(oq_direct_eval["fullRcaBlocked"])
        self.assertFalse(oq_direct_eval["investigateRequested"])

        oq_agent = mock.Mock()
        oq_finding = runner_execute.run(
            rb_fsl,
            DictReads({**base_fsl, "wvd-la-overquota-24h": [{"OverQuotaEvents": 2}]}),
            oq_agent,
            "schedule",
        )
        oq_agent.assert_not_called()
        self.assertNotEqual(oq_finding["outcome"], "clear")
        self.assertTrue(oq_finding["fullRcaBlocked"])
        self.assertFalse(oq_finding["investigateRequested"])

        # 7. notifications/ sink R17 enforcement
        policy = load_notifications_policy(ROOT)
        transport = _FakeHttpTransport()
        secrets = InMemorySecretProvider(
            {
                "kv://vapid-private-key": "test-vapid-key",
                "kv://vapid-primary-sub": "https://push.example.invalid/primary",
                "kv://teams-webhook-primary": "https://teams.example.invalid/primary",
                "kv://email-primary": "https://email.example.invalid/primary",
                "kv://sms-primary": "https://sms.example.invalid/primary",
            }
        )
        router = NotificationRouter(policy, InMemoryStateStore(), transport, secrets)
        dirty_event = NotificationEvent(
            event_type="budget.alert",
            plan_id="pln-sh-prod-01.corp.local-alice@contoso.com",
            plan_hash="deadbeef12345678",
            action="budget.alert",
            buddy_host="https://badhost.corp.local",
            github_run_url="https://github.com/avd-ops/avd-swarm/actions/runs/123?host=sh-01.corp.local",
            urgent=True,
        )
        route_res = router.route_event(dirty_event, switch_position="run")
        self.assertEqual(route_res["status"], "delivered")
        self.assertTrue(transport.calls)
        for _url, sent_payload in transport.calls:
            self.assertEqual(scan_issue_leaks.scan_sink_text(json.dumps(sent_payload, sort_keys=True)), [])
            self.assertNotIn("corp.local", json.dumps(sent_payload))
            self.assertNotIn("alice@contoso.com", json.dumps(sent_payload))

        with self.assertRaises(ValueError):
            assert_r17_compliant({"planId": "pln-1", "targets": ["sh-01.corp.local"]})


if __name__ == "__main__":
    unittest.main()
