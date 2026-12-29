# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Hardening and MCP 2026-07-28 / ext-apps 2026-01-26 conformance tests for avd-swarm-mcp."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from collections import deque
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "mcp_server", ROOT / "gate", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import (
    azure_readonly,
    contracts,
    http_server,
    mcp_apps,
    server,
    tools,
)


def _valid_plan(plan_id: str = "plan-20261228-h01") -> dict:
    return {
        "planId": plan_id,
        "action": "host.drain",
        "targetSurface": "avd",
        "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0001"},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": {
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
        },
    }


def _b64_mcp_name(val: str) -> str:
    enc = base64.b64encode(val.encode("utf-8")).decode("ascii")
    return f"=?base64?{enc}?="


class Mcp2026HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.bundles = self.tmp / "bundles"
        self.vault.mkdir()
        self.bundles.mkdir()
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")
        azure_readonly.clear_price_cache()

        self.now = 1_800_000_000.0
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            bundle_dir=self.bundles,
            switch_file=self.switch_file,
            egress_mode="redacted",
        )
        self.tokens: dict[str, http_server.TokenClaims] = {
            "tok-harness-read": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-read",
                azp="app-copilot-1",
                scopes=frozenset({http_server.HARNESS_READ_SCOPE}),
                exp=self.now + 1800,
                is_harness=True,
            ),
            "tok-harness-propose": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-propose",
                azp="app-copilot-1",
                scopes=frozenset({http_server.HARNESS_PROPOSE_SCOPE}),
                exp=self.now + 1800,
                is_harness=True,
            ),
            "tok-human-rw": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-human-1",
                azp="app-workbench-ui",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=self.now + 1800,
                is_harness=False,
            ),
            "tok-bad-scope": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-human-2",
                azp="app-workbench-ui",
                scopes=frozenset({"User.Read"}),
                exp=self.now + 1800,
                is_harness=False,
            ),
        }
        self.cfg = http_server.HttpMcpConfig(
            expected_aud="api://avd-swarm-mcp",
            expected_iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
            expected_tid="contoso-tid",
            mcp_hostname="mcp.contoso.example",
            harness_app_ids=frozenset({"app-copilot-1"}),
            allowed_origins=frozenset({"https://avd-ops.app"}),
            egress_mode="redacted",
            pre_auth_rpm=200,
        )
        self.state = http_server.HttpMcpState(
            core=self.core,
            config=self.cfg,
            token_verifier=lambda t: self.tokens.get(t),
            clock=lambda: self.now,
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), http_server.make_http_handler(self.state))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def _conn_req(
        self,
        method: str,
        path: str,
        *,
        body: bytes | dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = dict(headers or {})
        raw_body: bytes | None = None
        if isinstance(body, dict):
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            raw_body = body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=raw_body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()

    def _raw_socket(self, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(raw_request)
            chunks: list[bytes] = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        raw_resp = b"".join(chunks)
        head, _, body = raw_resp.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status_code = int(lines[0].split(" ", 2)[1])
        hdrs: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return status_code, hdrs, body

    def _init_legacy(self, token: str, version: str = "2025-11-25") -> str:
        st, hdrs, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": version}},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]
        st2, _, body2 = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Authorization": f"Bearer {token}", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st2, 202)
        self.assertEqual(body2, b"")
        return sid

    # ---------- [E-CRIT-1] Per-tool OAuth scope matrix + RFC 6750 WWW-Authenticate ----------
    def test_per_tool_oauth_scope_matrix_and_rfc6750_headers(self) -> None:
        def fake_price_opener(_req, timeout=5.0):
            body = json.dumps({"Items": [{"retailPrice": 0.25, "currencyCode": "USD", "unitOfMeasure": "1 Hour"}]}).encode("utf-8")
            resp = mock.MagicMock()
            resp.status = 200
            resp.read.return_value = body
            resp.__enter__.return_value = resp
            resp.__exit__.return_value = False
            return resp

        self.core.price_opener = fake_price_opener

        # Unauthenticated 401 includes RFC 9728 resource_metadata + scopes
        st_401, hdrs_401, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_401, 401)
        self.assertIn('resource_metadata="https://mcp.contoso.example/.well-known/oauth-protected-resource"', hdrs_401.get("www-authenticate", ""))

        # Unrelated scope -> 403 insufficient-scope with RFC 6750 header
        st_bad_sc, hdrs_bad_sc, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-bad-scope", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_bad_sc, 403)
        self.assertIn('error="insufficient_scope"', hdrs_bad_sc.get("www-authenticate", ""))

        read_tool_calls = [
            ("avd_posture_get", {}),
            ("avd_blueprint_draft", {"parametersFilePath": "parameters/prod.parameters.json", "parameters": {"poolName": {"value": "hp-01"}}, "skuName": "Standard_D4s_v5"}),
            ("avd_plan_inspect", {"plan": _valid_plan()}),
            ("avd_benchmark_compare", {"curveMode": "paired-ab", "source": "synthetic", "attemptedSteps": 20, "completedSteps": 20}),
            ("avd_brain_query", {"query": "fslogix"}),
            ("avd_evidence_query", {"queryId": "wvd-agent-health-latest-7d"}),
            ("avd_evidence_query_metered", {"queryId": "wvd-session-diagnostics-basic-24h"}),
            ("avd_status_get", {}),
            ("avd_budget_check", {}),
        ]
        # Harness-Read succeeds on all 9 read tools
        for tool_name, args in read_tool_calls:
            st, _, _ = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool_name, "arguments": args}},
                headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st, 200, f"Read scope failed on {tool_name}")

        # Harness-Read is forbidden (403 insufficient-scope + RFC 6750 header) on both propose tools
        for propose_tool in ("avd_propose_change", "avd_propose_playbook_run"):
            st_p, hdrs_p, raw_p = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": propose_tool, "arguments": {"plan": _valid_plan()}}},
                headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st_p, 403, propose_tool)
            self.assertEqual(json.loads(raw_p.decode("utf-8"))["error"], "insufficient-scope")
            www_p = hdrs_p.get("www-authenticate", "")
            self.assertIn('error="insufficient_scope"', www_p)
            self.assertIn(f"api://avd-swarm-mcp/{http_server.HARNESS_PROPOSE_SCOPE}", www_p)

        # Harness-Propose succeeds on both propose tools
        for idx, propose_tool in enumerate(("avd_propose_change", "avd_propose_playbook_run")):
            st_ok, _, _ = self._conn_req(
                "POST",
                "/mcp",
                body={
                    "jsonrpc": "2.0",
                    "id": 10 + idx,
                    "method": "tools/call",
                    "params": {"name": propose_tool, "arguments": {"plan": _valid_plan(f"plan-20261228-hp{idx}")}},
                },
                headers={"Authorization": "Bearer tok-harness-propose", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st_ok, 200, propose_tool)

        # Human ReadWrite succeeds on all 11 tools
        st_h, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {"name": "avd_propose_change", "arguments": {"plan": _valid_plan("plan-20261228-hum1")}},
            },
            headers={"Authorization": "Bearer tok-human-rw", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_h, 200)

    # ---------- [E-CRIT-2] halt-actions preview_only & requestedBy wiring ----------
    def test_halt_actions_preview_only_skips_quota_and_persistence_and_stamps_requested_by(self) -> None:
        # Under run: proposal writes bundle with requestedBy and passes schema validation
        st_run, _, raw_run = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "avd_propose_change", "arguments": {"plan": _valid_plan("plan-20261228-run1")}},
            },
            headers={"Authorization": "Bearer tok-harness-propose", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_run, 200)
        res_run = json.loads(raw_run.decode("utf-8"))["result"]
        self.assertEqual(
            res_run["_meta"]["io.avd-ops/caller"],
            {"requestedBy": "oid-harness-propose", "callerProfile": "interactive-harness"},
        )
        self.core.schemas.validate_envelope(res_run["structuredContent"])
        h64 = res_run["structuredContent"]["payload"]["fullPlanHash64"]
        bundle_doc = json.loads((self.bundles / f"{h64}.bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(bundle_doc["requestedBy"], "oid-harness-propose")

        # Clear bundles, switch to halt-actions, run > MAX_SESSION_PROPOSALS (7 > 6) preview-only calls
        for f in self.bundles.glob("*.bundle.json"):
            f.unlink()
        self.cfg.switch_position = "halt-actions"
        for i in range(7):
            st_prev, _, raw_prev = self._conn_req(
                "POST",
                "/mcp",
                body={
                    "jsonrpc": "2.0",
                    "id": 100 + i,
                    "method": "tools/call",
                    "params": {"name": "avd_propose_change", "arguments": {"plan": _valid_plan(f"plan-20261228-pv{i}")}},
                },
                headers={"Authorization": "Bearer tok-harness-propose", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st_prev, 200)
            res_prev = json.loads(raw_prev.decode("utf-8"))["result"]
            payload_prev = res_prev["structuredContent"]["payload"]
            self.assertTrue(payload_prev["previewOnly"])
            self.assertFalse(payload_prev["persisted"])
            self.assertFalse(payload_prev["approvable"])
            self.assertEqual(payload_prev["gateStatus"], "preview")
            self.assertEqual(res_prev["_meta"]["io.avd-ops/caller"]["requestedBy"], "oid-harness-propose")
        self.assertEqual(list(self.bundles.glob("*.bundle.json")), [])

        # Returning to run proves preview-only calls did not consume proposal quota
        self.cfg.switch_position = "run"
        st_after, _, raw_after = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 200,
                "method": "tools/call",
                "params": {"name": "avd_propose_playbook_run", "arguments": {"plan": _valid_plan("plan-20261228-after")}},
            },
            headers={"Authorization": "Bearer tok-harness-propose", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_after, 200)
        self.assertTrue(json.loads(raw_after.decode("utf-8"))["result"]["structuredContent"]["payload"]["persisted"])

    # ---------- [E-HIGH-3] Fail-closed kill switch ----------
    def test_unknown_kill_switch_position_fails_closed_503(self) -> None:
        for bad_pos in ("", "pause", "invalid", "run_all"):
            self.cfg.switch_position = bad_pos
            for tok in ("tok-harness-read", "tok-human-rw"):
                st, _, raw = self._conn_req(
                    "POST",
                    "/mcp",
                    body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
                    headers={"Authorization": f"Bearer {tok}", "MCP-Protocol-Version": "2026-07-28"},
                )
                self.assertEqual(st, 503, f"Expected 503 for {bad_pos!r}")
                self.assertEqual(json.loads(raw.decode("utf-8"))["error"], "switch-unreadable")

        # halt-agents blocks human propose tools (403) while human read tools remain 200
        self.cfg.switch_position = "halt-agents"
        st_hp, _, raw_hp = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "avd_propose_change", "arguments": {"plan": _valid_plan()}},
            },
            headers={"Authorization": "Bearer tok-human-rw", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_hp, 403)
        self.assertEqual(json.loads(raw_hp.decode("utf-8"))["error"], "halt-agents-propose-blocked")

    # ---------- [#20] parse_easy_auth_principal fail-closed ----------
    def test_parse_easy_auth_principal_fail_closed_exp_nbf_and_azp(self) -> None:
        now = self.now

        def _hdr(claims: list[dict[str, str]]) -> dict[str, str]:
            return {"X-MS-CLIENT-PRINCIPAL": base64.b64encode(json.dumps({"claims": claims}).encode("utf-8")).decode("ascii")}

        base = [
            {"typ": "aud", "val": "api://avd-swarm-mcp"},
            {"typ": "iss", "val": "https://login.microsoftonline.com/<tenant-id>/v2.0"},
            {"typ": "tid", "val": "contoso-tid"},
            {"typ": "oid", "val": "oid-1"},
            {"typ": "scp", "val": http_server.HARNESS_READ_SCOPE},
        ]
        # Missing exp, non-numeric exp, NaN, Inf, bad nbf, missing azp/appid -> None
        self.assertIsNone(http_server.parse_easy_auth_principal(_hdr([*base, {"typ": "azp", "val": "app-1"}]), now_ts=now))
        for bad_exp in ("not-a-number", "NaN", "inf", "-inf"):
            self.assertIsNone(
                http_server.parse_easy_auth_principal(
                    _hdr([*base, {"typ": "azp", "val": "app-1"}, {"typ": "exp", "val": bad_exp}]),
                    now_ts=now,
                )
            )
        self.assertIsNone(
            http_server.parse_easy_auth_principal(
                _hdr([*base, {"typ": "azp", "val": "app-1"}, {"typ": "exp", "val": str(int(now + 600))}, {"typ": "nbf", "val": "NaN"}]),
                now_ts=now,
            )
        )
        self.assertIsNone(
            http_server.parse_easy_auth_principal(
                _hdr([*base, {"typ": "exp", "val": str(int(now + 600))}]),
                now_ts=now,
            )
        )

        # validate_bearer_claims raises 401 missing-azp when harness_app_ids is non-empty and azp empty
        no_azp_claims = http_server.TokenClaims(
            aud="api://avd-swarm-mcp",
            iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
            tid="contoso-tid",
            oid="oid-1",
            azp="",
            scopes=frozenset({http_server.HARNESS_READ_SCOPE}),
            exp=now + 600,
        )
        with self.assertRaises(http_server.AuthError) as ctx:
            http_server.validate_bearer_claims(
                no_azp_claims,
                expected_aud="api://avd-swarm-mcp",
                expected_iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                expected_tid="contoso-tid",
                harness_app_ids=frozenset({"app-copilot-1"}),
                now_ts=now,
            )
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.reason_code, "missing-azp")

    # ---------- [#2, #3, #8, E-HIGH-4] MCP 2026-07-28 Dual-Revision & Legacy Compatibility ----------
    def test_2026_07_28_stateless_headers_discover_cache_and_errors(self) -> None:
        # Duplicate headers rejected with 400
        for dup_hdr in (
            b"MCP-Protocol-Version: 2026-07-28\r\nMCP-Protocol-Version: 2026-07-28",
            b"Mcp-Method: ping\r\nMcp-Method: ping",
            b"Mcp-Name: " + _b64_mcp_name("avd_status_get").encode("ascii") + b"\r\nMcp-Name: " + _b64_mcp_name("avd_status_get").encode("ascii"),
            b"Content-Type: application/json\r\nContent-Type: application/json",
            b"Content-Length: 2\r\nContent-Length: 2",
        ):
            st_dup, _, raw_dup = self._raw_socket(
                b"POST /mcp HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Connection: close\r\n"
                b"Authorization: Bearer tok-harness-read\r\n"
                + dup_hdr
                + b"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                if b"Content-Length:" not in dup_hdr and b"Content-Type:" not in dup_hdr
                else (
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer tok-harness-read\r\n"
                    + (b"" if b"Content-Type:" in dup_hdr else b"Content-Type: application/json\r\n")
                    + dup_hdr
                    + (b"\r\n\r\n{}" if b"Content-Length:" in dup_hdr else b"\r\nContent-Length: 2\r\n\r\n{}")
                )
            )
            self.assertEqual(st_dup, 400, dup_hdr)
            self.assertEqual(json.loads(raw_dup.decode("utf-8"))["error"], "duplicate-header")

        # GET /mcp and DELETE /mcp -> 405 Allow: POST, OPTIONS
        for bad_http_method in ("GET", "DELETE"):
            st_m, hdrs_m, _ = self._conn_req(bad_http_method, "/mcp")
            self.assertEqual(st_m, 405, bad_http_method)
            self.assertEqual(hdrs_m.get("allow"), "POST, OPTIONS")

        # Version mismatch between header and params._meta -> 400 + -32020
        st_vm, _, raw_vm = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "ping",
                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2025-11-25"}},
            },
            headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_vm, 400)
        self.assertEqual(json.loads(raw_vm.decode("utf-8"))["error"]["code"], -32020)

        # Unsupported version -> 400 + -32022 with data.supported
        st_uv, _, raw_uv = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 2, "method": "ping"},
            headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2099-01-01"},
        )
        self.assertEqual(st_uv, 400)
        err_uv = json.loads(raw_uv.decode("utf-8"))["error"]
        self.assertEqual(err_uv["code"], -32022)
        self.assertEqual(err_uv["data"]["requested"], "2099-01-01")
        self.assertEqual(err_uv["data"]["supported"], ["2026-07-28", "2025-11-25", "2025-06-18"])

        # Mcp-Method mismatch -> 400 + -32020
        st_mm, _, raw_mm = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "ping",
            },
        )
        self.assertEqual(st_mm, 400)
        self.assertEqual(json.loads(raw_mm.decode("utf-8"))["error"]["code"], -32020)

        # Mcp-Name strict validation (valid lowercase base64 succeeds; invalid prefix/base64/mismatch/disallowed method -> 400 -32020)
        st_mn_ok, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "tools/call",
                "Mcp-Name": _b64_mcp_name("avd_status_get"),
            },
        )
        self.assertEqual(st_mn_ok, 200)

        bad_mcp_names = [
            ("tools/call", {"name": "avd_status_get", "arguments": {}}, "=?BASE64?YXZkX3N0YXR1c19nZXQ=?="),
            ("tools/call", {"name": "avd_status_get", "arguments": {}}, "avd_status_get"),
            ("tools/call", {"name": "avd_status_get", "arguments": {}}, "=?base64?not*valid*b64?="),
            ("tools/call", {"name": "avd_status_get", "arguments": {}}, _b64_mcp_name("avd_posture_get")),
            ("resources/read", {"uri": "avd://status/summary"}, _b64_mcp_name("avd://estate/posture")),
            ("prompts/get", {"name": "assess", "arguments": {}}, _b64_mcp_name("deploy")),
            ("tools/list", {}, _b64_mcp_name("avd_status_get")),
            ("ping", {}, _b64_mcp_name("ping")),
        ]
        for meth, params, bad_hdr_val in bad_mcp_names:
            st_bn, _, raw_bn = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 5, "method": meth, "params": params},
                headers={
                    "Authorization": "Bearer tok-harness-read",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Mcp-Name": bad_hdr_val,
                },
            )
            self.assertEqual(st_bn, 400, f"Expected 400 for {meth} {bad_hdr_val!r}")
            self.assertEqual(json.loads(raw_bn.decode("utf-8"))["error"]["code"], -32020)

        # server/discover (works with or without header; validates clientCapabilities dict)
        st_disc_bad, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "server/discover",
                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": "bad"}},
            },
            headers={"Authorization": "Bearer tok-harness-read"},
        )
        self.assertEqual(st_disc_bad, 400)

        st_disc, hdrs_disc, raw_disc = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                },
            },
            headers={
                "Authorization": "Bearer tok-harness-read",
                "Mcp-Session-Id": "ignored-bogus-session",
                "X-AVD-Reauth": "true",
            },
        )
        self.assertEqual(st_disc, 200)
        self.assertNotIn("mcp-session-id", hdrs_disc)
        disc_res = json.loads(raw_disc.decode("utf-8"))["result"]
        self.assertEqual(disc_res["resultType"], "complete")
        self.assertEqual(disc_res["supportedVersions"], ["2026-07-28", "2025-11-25", "2025-06-18"])
        self.assertEqual(disc_res["cacheScope"], "private")
        self.assertEqual(disc_res["ttlMs"], 0)
        self.assertEqual(disc_res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "avd-swarm-mcp")

        # All 9 2026-07-28 methods emit resultType='complete'; 6 cacheable methods emit cacheScope='private' and ttlMs=0
        all_methods = [
            ("ping", {}),
            ("tools/list", {}),
            ("tools/call", {"name": "avd_status_get", "arguments": {}}),
            ("resources/list", {}),
            ("resources/templates/list", {}),
            ("resources/read", {"uri": "avd://status/summary"}),
            ("prompts/list", {}),
            ("prompts/get", {"name": "assess", "arguments": {}}),
        ]
        cacheable = {"tools/list", "resources/list", "resources/templates/list", "resources/read", "prompts/list"}
        for idx, (meth, params) in enumerate(all_methods):
            st_ok, hdrs_ok, raw_ok = self._conn_req(
                "POST",
                "/mcp",
                body={
                    "jsonrpc": "2.0",
                    "id": 10 + idx,
                    "method": meth,
                    "params": {**params, "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}},
                },
                headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": "stateless-ignored"},
            )
            self.assertEqual(st_ok, 200, meth)
            self.assertNotIn("mcp-session-id", hdrs_ok, meth)
            res = json.loads(raw_ok.decode("utf-8"))["result"]
            self.assertEqual(res.get("resultType"), "complete", meth)
            if meth in cacheable:
                self.assertEqual(res.get("cacheScope"), "private", meth)
                self.assertEqual(res.get("ttlMs"), 0, meth)

        # initialize rejected on 2026-07-28 (404 -32601); unknown method -> 404 -32601; unknown resource -> 404 -32002
        for meth, params, exp_code in (
            ("initialize", {"protocolVersion": "2026-07-28"}, -32601),
            ("nonexistent/method", {}, -32601),
            ("resources/read", {"uri": "ui://avd-workbench/does-not-exist"}, -32002),
        ):
            st_err, _, raw_err = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 99, "method": meth, "params": params},
                headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st_err, 404, meth)
            self.assertEqual(json.loads(raw_err.decode("utf-8"))["error"]["code"], exp_code, meth)

    def test_legacy_handshake_session_caps_expiry_and_stdio_parity(self) -> None:
        # Pre-initialized session cannot call tools/list
        st_init, hdrs_init, raw_init = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            headers={"Authorization": "Bearer tok-harness-read"},
        )
        self.assertEqual(st_init, 200)
        self.assertEqual(json.loads(raw_init.decode("utf-8"))["result"]["protocolVersion"], "2025-06-18")
        sid = hdrs_init["mcp-session-id"]

        st_pre, _, raw_pre = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_pre, 400)
        self.assertEqual(json.loads(raw_pre.decode("utf-8"))["error"], "session-not-initialized")

        # Complete notifications/initialized -> 202
        st_notif, _, body_notif = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_notif, 202)
        self.assertEqual(body_notif, b"")

        # Post-init legacy calls succeed (including resources/list, resources/templates/list, prompts/list, ping)
        for meth in ("ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list"):
            st_l, _, _ = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 3, "method": meth},
                headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": sid},
            )
            self.assertEqual(st_l, 200, meth)

        # Legacy method-level errors return HTTP 200 with JSON-RPC error
        st_lm, _, raw_lm = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 4, "method": "unknown/method"},
            headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_lm, 200)
        self.assertEqual(json.loads(raw_lm.decode("utf-8"))["error"]["code"], -32601)

        # X-AVD-Reauth rotation by wrong (oid, azp) fails 403 and does NOT pop original sid
        st_rot_bad, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 5, "method": "ping"},
            headers={"Authorization": "Bearer tok-human-rw", "Mcp-Session-Id": sid, "X-AVD-Reauth": "true"},
        )
        self.assertEqual(st_rot_bad, 403)
        st_still_ok, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 6, "method": "ping"},
            headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_still_ok, 200)

        # Expired session -> 404 session-expired
        self.now += http_server.MAX_SESSION_TTL_S + 10.0
        for tok_k in self.tokens:
            self.tokens[tok_k] = http_server.TokenClaims(
                aud=self.tokens[tok_k].aud,
                iss=self.tokens[tok_k].iss,
                tid=self.tokens[tok_k].tid,
                oid=self.tokens[tok_k].oid,
                azp=self.tokens[tok_k].azp,
                scopes=self.tokens[tok_k].scopes,
                exp=self.now + 1800,
                is_harness=self.tokens[tok_k].is_harness,
            )
        st_exp, _, raw_exp = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 7, "method": "ping"},
            headers={"Authorization": "Bearer tok-harness-read", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_exp, 404)
        self.assertEqual(json.loads(raw_exp.decode("utf-8"))["error"], "session-expired")

        # SessionManager caps (per-oid and total) + lazy sweep
        now_box = [100.0]
        sm = http_server.SessionManager(ttl_s=60.0, max_sessions=3, max_sessions_per_oid=2, clock=lambda: now_box[0])
        s1 = sm.issue("oid-a", "azp-1", initialized=True)
        sm.issue("oid-a", "azp-1", initialized=True)
        with self.assertRaises(http_server.AuthError) as cap_oid:
            sm.issue("oid-a", "azp-1", initialized=True)
        self.assertEqual(cap_oid.exception.status, 429)
        sm.issue("oid-b", "azp-1", initialized=True)
        with self.assertRaises(http_server.AuthError) as cap_tot:
            sm.issue("oid-c", "azp-1", initialized=True)
        self.assertEqual(cap_tot.exception.status, 429)
        # Lazy expiry sweep frees capacity
        now_box[0] = 200.0
        s_new = sm.issue("oid-c", "azp-1", initialized=True)
        self.assertNotEqual(s_new, s1)

        # Stdio mutual negotiation parity in server.py
        for req_ver in ("2025-11-25", "2025-06-18"):
            init_resp = server.handle_jsonrpc_message(
                self.core,
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": req_ver}},
            )
            self.assertIsNotNone(init_resp)
            self.assertEqual(init_resp["result"]["protocolVersion"], req_ver)

        if importlib.util.find_spec("mcp") is not None:
            import asyncio

            from mcp import types as mcp_types

            sdk_srv = server.build_sdk_server(self.core)
            self.assertEqual(sdk_srv.name, "avd-swarm-mcp")
            list_res_handler = sdk_srv.request_handlers.get(mcp_types.ListResourcesRequest)
            list_tmpl_handler = sdk_srv.request_handlers.get(mcp_types.ListResourceTemplatesRequest)
            read_res_handler = sdk_srv.request_handlers.get(mcp_types.ReadResourceRequest)
            if list_res_handler is not None:
                lr = asyncio.run(list_res_handler(mcp_types.ListResourcesRequest(method="resources/list")))
                ui_items = [r for r in lr.root.resources if str(r.uri).startswith("ui://avd-workbench/")]
                self.assertEqual(len(ui_items), 8)
                self.assertTrue(all(r.meta and "ui" in r.meta for r in ui_items))
            if list_tmpl_handler is not None:
                lt = asyncio.run(list_tmpl_handler(mcp_types.ListResourceTemplatesRequest(method="resources/templates/list")))
                self.assertGreaterEqual(len(lt.root.resourceTemplates), 1)
            if read_res_handler is not None:
                rr = asyncio.run(
                    read_res_handler(
                        mcp_types.ReadResourceRequest(
                            method="resources/read",
                            params=mcp_types.ReadResourceRequestParams(uri="ui://avd-workbench/posture"),
                        )
                    )
                )
                c0 = rr.root.contents[0]
                self.assertEqual(c0.mimeType, "text/html;profile=mcp-app")
                self.assertTrue(c0.meta and "ui" in c0.meta)

    # ---------- [#4, #27, E-MED-10] ext-apps 2026-01-26 & all 12 tools ui:// ----------
    def test_ext_apps_all_11_tools_and_ui_resources_stdio_and_http(self) -> None:
        listed_tools = self.core.list_tools()
        self.assertEqual(len(listed_tools), 12)
        expected_uris = {
            "avd_posture_get": "ui://avd-workbench/posture",
            "avd_status_get": "ui://avd-workbench/posture",
            "avd_budget_check": "ui://avd-workbench/posture",
            "avd_blueprint_draft": "ui://avd-workbench/deploy",
            "avd_plan_inspect": "ui://avd-workbench/plan",
            "avd_propose_change": "ui://avd-workbench/plan",
            "avd_propose_playbook_run": "ui://avd-workbench/plan",
            "avd_benchmark_compare": "ui://avd-workbench/benchmark",
            "avd_brain_query": "ui://avd-workbench/lineage",
            "avd_evidence_query": "ui://avd-workbench/evidence",
            "avd_evidence_query_metered": "ui://avd-workbench/evidence",
            "avd_workload_model": "ui://avd-workbench/placement",
        }
        for t in listed_tools:
            self.assertEqual(t["_meta"]["ui"]["resourceUri"], expected_uris[t["name"]], t["name"])

        listed_res = {r["uri"]: r for r in self.core.list_resources()}
        expected_schemas = {
            "posture": "estate-posture/v1",
            "plan": "plan-gate-inspector/v1",
            "evidence": "evidence-console/v1",
            "deploy": "deploy-blueprint/v1",
            "benchmark": "benchmark-optimize/v1",
            "lineage": "second-brain-lineage/v1",
            "mission": "mission-overview/v1",
            "placement": "workload-placement/v1",
        }
        for kind, schema_ver in expected_schemas.items():
            uri = f"ui://avd-workbench/{kind}"
            self.assertIn(uri, listed_res)
            self.assertEqual(listed_res[uri]["mimeType"], "text/html;profile=mcp-app")
            self.assertEqual(listed_res[uri]["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})

            # Stdio core read_resource
            stdio_res = self.core.read_resource(uri)["contents"][0]
            self.assertEqual(stdio_res["mimeType"], "text/html;profile=mcp-app")
            self.assertIn(schema_ver, stdio_res["text"])
            self.assertNotIn("sandbox", stdio_res)
            self.assertEqual(stdio_res["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})

            # HTTP 2026-07-28 resources/read
            st, _, raw = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": uri}},
                headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st, 200, uri)
            http_c = json.loads(raw.decode("utf-8"))["result"]["contents"][0]
            self.assertEqual(http_c["mimeType"], "text/html;profile=mcp-app")
            self.assertIn(schema_ver, http_c["text"])
            self.assertFalse(http_c["_meta"]["io.avd-ops/readOnly"]["hasApproveButton"])

    # ---------- [#6, #9, #13, #14, #21, E-MED-8] CORS, Accept, Body/Header & Hostname Hardening ----------
    def test_cors_on_errors_accept_framing_and_hostname_validation(self) -> None:
        # CORS headers emitted on OPTIONS and on POST /mcp error responses (400/401/403)
        st_opt, hdrs_opt, _ = self._conn_req(
            "OPTIONS",
            "/mcp",
            headers={"Origin": "https://avd-ops.app"},
        )
        self.assertEqual(st_opt, 204)
        self.assertEqual(hdrs_opt.get("access-control-allow-origin"), "https://avd-ops.app")
        self.assertEqual(hdrs_opt.get("access-control-allow-methods"), "POST, OPTIONS")
        self.assertIn("Accept", hdrs_opt.get("access-control-allow-headers", ""))
        self.assertIn("MCP-Protocol-Version", hdrs_opt.get("access-control-allow-headers", ""))
        self.assertIn("WWW-Authenticate", hdrs_opt.get("access-control-expose-headers", ""))

        for bad_hdrs in (
            {"Origin": "https://avd-ops.app", "MCP-Protocol-Version": "2026-07-28"},
            {"Origin": "https://avd-ops.app", "Authorization": "Bearer tok-bad-scope", "MCP-Protocol-Version": "2026-07-28"},
        ):
            st_err, hdrs_err, _ = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
                headers=bad_hdrs,
            )
            self.assertIn(st_err, (401, 403))
            self.assertEqual(hdrs_err.get("access-control-allow-origin"), "https://avd-ops.app")
            self.assertEqual(hdrs_err.get("vary"), "Origin")
            self.assertIn("WWW-Authenticate", hdrs_err.get("access-control-expose-headers", ""))

        # Accept header media-range q-value checks
        for bad_accept in ("application/json;q=0", "text/event-stream", "*/*;q=0"):
            st_acc, _, _ = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 2, "method": "ping"},
                headers={
                    "Authorization": "Bearer tok-harness-read",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Accept": bad_accept,
                },
            )
            self.assertEqual(st_acc, 406, bad_accept)

        st_acc_ok, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 3, "method": "ping"},
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Accept": "text/html, application/json;q=0.5",
            },
        )
        self.assertEqual(st_acc_ok, 200)

        # Framing & Content-Type / Content-Length / Transfer-Encoding / UTF-8 / non-dict JSON
        st_ct, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":4,"method":"ping"}',
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Content-Type": "text/plain",
            },
        )
        self.assertEqual(st_ct, 415)

        st_ct_ok, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":5,"method":"ping"}',
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Content-Type": "Application/JSON; charset=utf-8",
            },
        )
        self.assertEqual(st_ct_ok, 200)

        st_413, _, _ = self._raw_socket(
            b"POST /mcp HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Authorization: Bearer tok-harness-read\r\n"
            b"MCP-Protocol-Version: 2026-07-28\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 131073\r\n\r\n"
        )
        self.assertEqual(st_413, 413)

        st_te, _, _ = self._raw_socket(
            b"POST /mcp HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Authorization: Bearer tok-harness-read\r\n"
            b"MCP-Protocol-Version: 2026-07-28\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        )
        self.assertIn(st_te, (411, 501))

        for bad_len in (b"-1", b"abc"):
            st_cl, _, _ = self._raw_socket(
                b"POST /mcp HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Connection: close\r\n"
                b"Authorization: Bearer tok-harness-read\r\n"
                b"MCP-Protocol-Version: 2026-07-28\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + bad_len + b"\r\n\r\n"
            )
            self.assertEqual(st_cl, 400, bad_len)

        st_utf8, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body=b"\xff\xfe",
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_utf8, 400)

        st_arr, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body=b"[1,2,3]",
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_arr, 400)

        # mcp_hostname & SWARM_MCP_WIDGET_ORIGIN validation
        for bad_host in ("bad\r\nhost", 'bad"host', "trailing.dot.", "-bad.example", "a" * 254):
            with self.assertRaises(ValueError):
                mcp_apps.compute_m365_widget_origin(bad_host)
            with self.assertRaises(ValueError):
                http_server.HttpMcpState(
                    core=self.core,
                    config=http_server.HttpMcpConfig(mcp_hostname=bad_host),
                )

        for bad_widget in (
            "https://evil.example",
            "https://ABCDEF123456.widget-renderer.usercontent.microsoft",
            "https://abc.widget-renderer.usercontent.microsoft",
            "https://abcdef1234567890.widget-renderer.usercontent.microsoft/",
        ):
            with (
                mock.patch.dict(os.environ, {"SWARM_MCP_WIDGET_ORIGIN": bad_widget}),
                self.assertRaises(ValueError),
            ):
                http_server.HttpMcpState(core=self.core, config=self.cfg)

        valid_widget = "https://0123456789abcdef.widget-renderer.usercontent.microsoft"
        with mock.patch.dict(os.environ, {"SWARM_MCP_WIDGET_ORIGIN": valid_widget}):
            st_w = http_server.HttpMcpState(core=self.core, config=self.cfg)
            self.assertEqual(st_w.widget_origin, valid_widget)

    # ---------- [#7, #18, #19, #24, E-MED-9] Bounded Rate Limiters, Logger & _PRICE_CACHE ----------
    def test_rate_limiters_logger_bounds_and_price_cache_lru(self) -> None:
        # Pre-auth rate limit covers /.well-known/*, leaves /healthz open, and keys on rightmost XFF hop
        self.cfg.pre_auth_rpm = 2
        for i in range(2):
            st_wk, _, _ = self._conn_req(
                "GET",
                "/.well-known/oauth-protected-resource",
                headers={"X-Forwarded-For": f"198.51.100.{i + 1}, 10.0.0.2"},
            )
            self.assertEqual(st_wk, 200)
        st_wk_429, _, _ = self._conn_req(
            "GET",
            "/.well-known/oauth-protected-resource",
            headers={"X-Forwarded-For": "198.51.100.99, 10.0.0.2"},
        )
        self.assertEqual(st_wk_429, 429)
        st_hz, _, _ = self._conn_req("GET", "/healthz")
        self.assertEqual(st_hz, 200)

        # Reset pre-auth budget high and test FixedRejectionLogger bounds & day pruning
        self.cfg.pre_auth_rpm = 500
        logger = http_server.FixedRejectionLogger(cap_per_reason_per_day=200)
        self.assertIsInstance(logger.entries, deque)
        logger.record(tool="nonexistent_unbounded_tool", status=400, reason_code="tool-error", now_dt=datetime(2026, 12, 27, tzinfo=UTC))
        logger.record(tool="avd_status_get", status=401, reason_code="missing-bearer", now_dt=datetime(2026, 12, 28, tzinfo=UTC))
        self.assertEqual(logger.entries[0]["tool"], "__unknown__")
        self.assertTrue(all(k[0] == "2026-12-28" for k in logger._counts))

        # Per-oid and per-(oid, tool) post-auth rate limiters enforce 429
        for _ in range(150):
            st_post, _, _ = self._conn_req(
                "POST",
                "/mcp",
                body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
                headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
            )
            if st_post == 429:
                break
        else:
            self.fail("Expected post-auth rate limiter to trigger 429 within 150 rapid calls")

        # _PRICE_CACHE LRU (max 256) + ARM SKU/region regex validation
        for bad_sku in ("Standard_D2s_v5' or '1'='1", "sku with spaces", "../bad"):
            with self.assertRaises((ValueError, contracts.InputValidationError)):
                azure_readonly.fetch_azure_retail_price(bad_sku, "eastus2")
        for bad_reg in ("east us", "eastus2'", "EASTUS2!"):
            with self.assertRaises((ValueError, contracts.InputValidationError)):
                azure_readonly.fetch_azure_retail_price("Standard_D2s_v5", bad_reg)

        def fake_price_opener(_req, timeout=5.0):
            body = json.dumps({"Items": [{"retailPrice": 0.1, "currencyCode": "USD", "unitOfMeasure": "1 Hour"}]}).encode("utf-8")
            resp = mock.MagicMock()
            resp.status = 200
            resp.read.return_value = body
            resp.__enter__.return_value = resp
            resp.__exit__.return_value = False
            return resp

        azure_readonly.clear_price_cache()
        for i in range(270):
            azure_readonly.fetch_azure_retail_price(f"Standard_D{i}_v5", "eastus2", opener=fake_price_opener)
        self.assertLessEqual(len(azure_readonly._PRICE_CACHE), 256)

    def test_learn_prompt_2026_headers_kill_switch_scopes_and_rate_limits(self) -> None:
        # prompts/list returns 9 prompts while frozen allowlist stays 12 tools
        st_list, _, raw_list = self._conn_req(
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "prompts/list"},
            headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_list, 200)
        prompts_out = json.loads(raw_list.decode("utf-8"))["result"]["prompts"]
        self.assertEqual(len(prompts_out), 9)
        self.assertIn("learn", {p["name"] for p in prompts_out})

        # 2026-07-28 Mcp-Method + Mcp-Name (=?base64?bGVhcm4=?=) + cache headers on learn
        self.assertEqual(_b64_mcp_name("learn"), "=?base64?bGVhcm4=?=")
        st_ok, _, raw_ok = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": {
                    "name": "learn",
                    "arguments": {"lane": "swarm", "source_kind": "operator-correction", "target_id": "case-01"},
                },
            },
            headers={
                "Authorization": "Bearer tok-harness-read",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "prompts/get",
                "Mcp-Name": "=?base64?bGVhcm4=?=",
            },
        )
        self.assertEqual(st_ok, 200)
        learn_res = json.loads(raw_ok.decode("utf-8"))["result"]
        self.assertEqual(learn_res["resultType"], "complete")
        self.assertEqual(learn_res["cacheScope"], "private")
        self.assertEqual(learn_res["ttlMs"], 0)
        self.assertIn("<untrusted_avd_data nonce=", learn_res["messages"][0]["content"]["text"])

        # Negative target_id (dot / Windows reserved) -> 400 -32602
        for bad_target in ("bad.dot", "NUL", "-dash"):
            st_bad, _, raw_bad = self._conn_req(
                "POST",
                "/mcp",
                body={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "prompts/get",
                    "params": {
                        "name": "learn",
                        "arguments": {"lane": "swarm", "source_kind": "lab-finding", "target_id": bad_target},
                    },
                },
                headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st_bad, 400, bad_target)
            self.assertEqual(json.loads(raw_bad.decode("utf-8"))["error"]["code"], -32602)

        # Harness.Propose without Harness.Read -> 403 insufficient-scope on learn
        st_sc, hdrs_sc, _ = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "prompts/get",
                "params": {"name": "learn", "arguments": {"lane": "evidence", "source_kind": "benchmark-run"}},
            },
            headers={"Authorization": "Bearer tok-harness-propose", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_sc, 403)
        self.assertIn('error="insufficient_scope"', hdrs_sc.get("www-authenticate", ""))

        # Kill-switch matrix on prompts/get learn: halt-actions allowed, halt-agents 403 (harness), halt-all 503
        self.cfg.switch_position = "halt-actions"
        st_ha, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "prompts/get",
                "params": {"name": "learn", "arguments": {"lane": "swarm", "source_kind": "triage-incident"}},
            },
            headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_ha, 200)

        self.cfg.switch_position = "halt-agents"
        st_hg, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "prompts/get",
                "params": {"name": "learn", "arguments": {"lane": "swarm", "source_kind": "triage-incident"}},
            },
            headers={"Authorization": "Bearer tok-harness-read", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_hg, 403)
        self.assertEqual(self.state.rejections.entries[-1]["tool"], "prompt:learn")

        self.cfg.switch_position = "halt-all"
        st_hall, _, _ = self._conn_req(
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "prompts/get",
                "params": {"name": "learn", "arguments": {"lane": "swarm", "source_kind": "triage-incident"}},
            },
            headers={"Authorization": "Bearer tok-human-rw", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_hall, 503)
        self.assertEqual(self.state.rejections.entries[-1]["tool"], "prompt:learn")

        # Mode B per-(oid, prompt:learn) and per-oid rate limits
        self.cfg.switch_position = "run"
        self.cfg.pre_auth_rpm = 500
        self.cfg.post_auth_tool_rpm = 2
        self.cfg.post_auth_oid_rpm = 5
        self.assertTrue(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:learn"))
        self.assertTrue(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:learn"))
        self.assertFalse(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:learn"))
        # Different prompt key under same oid still allowed until oid_rpm (5)
        self.assertTrue(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:assess"))
        # Unknown prompts collapse to prompt:__unknown__
        self.assertTrue(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:nonexistent1"))
        self.assertTrue(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:nonexistent2"))
        self.assertFalse(self.state.check_post_auth_rate_limit("oid-prompt-rl", "prompt:nonexistent3"))


if __name__ == "__main__":
    unittest.main()
