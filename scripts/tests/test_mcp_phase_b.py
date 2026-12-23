# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""MCP Phase B conformance tests covering docs/mcp-server-spec.md section 10 rows 9-12."""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "mcp_server", ROOT / "gate", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import http_server, mcp_apps, tools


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


class McpPhaseBConformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_800_000_000.0
        self.core = tools.AvdSwarmMcpCore(repo_root=ROOT, egress_mode="redacted")
        self.tokens: dict[str, http_server.TokenClaims] = {
            "tok-harness": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-1",
                azp="app-copilot-1",
                scopes=frozenset({http_server.HARNESS_READ_SCOPE, http_server.HARNESS_PROPOSE_SCOPE}),
                exp=self.now + 1800,
                is_harness=True,
            ),
            "tok-harness-rw": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-2",
                azp="app-copilot-1",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=self.now + 1800,
                is_harness=True,
            ),
            "tok-human": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-human-1",
                azp="app-workbench-ui",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=self.now + 1800,
                is_harness=False,
            ),
            "tok-bad-aud": http_server.TokenClaims(
                aud="api://wrong-resource",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-human-1",
                azp="app-workbench-ui",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=self.now + 1800,
            ),
            "tok-expired": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-human-1",
                azp="app-workbench-ui",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=self.now - 10,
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
            pre_auth_rpm=50,
        )
        self.state = http_server.HttpMcpState(
            core=self.core,
            config=self.cfg,
            token_verifier=lambda t: self.tokens.get(t),
            clock=lambda: self.now,
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), http_server.make_http_handler(self.state))
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def test_row9_raw_local_refused_oauth_dcr_scope_origin_and_session_binding(self) -> None:
        # raw-local hard refused on Hosted Mode B
        with self.assertRaises(ValueError):
            http_server.HttpMcpState(
                core=self.core,
                config=http_server.HttpMcpConfig(egress_mode="raw-local"),
            )

        # /healthz works unauthenticated
        st_hz, _, _ = _http_req(self.base_url, "/healthz")
        self.assertEqual(st_hz, 200)

        # OAuth metadata disables DCR (no registration_endpoint) and uses PKCE S256
        st_meta, _, raw_meta = _http_req(self.base_url, "/.well-known/oauth-authorization-server")
        self.assertEqual(st_meta, 200)
        meta = json.loads(raw_meta.decode("utf-8"))
        self.assertNotIn("registration_endpoint", meta)
        self.assertEqual(meta["code_challenge_methods_supported"], ["S256"])

        st_reg, _, _ = _http_req(self.base_url, "/register", method="POST", body={"client_name": "evil"})
        self.assertEqual(st_reg, 403)

        # Bad aud / expired JWT -> 401
        for bad_tok in ("tok-bad-aud", "tok-expired", "missing"):
            st_bad, _, _ = _http_req(
                self.base_url,
                "/mcp",
                method="POST",
                body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
                headers={"Authorization": f"Bearer {bad_tok}"},
            )
            self.assertEqual(st_bad, 401, bad_tok)

        # interactive-harness presenting Mcp.Tools.ReadWrite -> 403
        st_esc, _, raw_esc = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness-rw"},
        )
        self.assertEqual(st_esc, 403)
        self.assertIn("harness-scope-escalation", raw_esc.decode("utf-8"))

        # Bad Origin -> 403, wildcard CORS absent
        st_orig, hdrs_orig, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness", "Origin": "https://evil.example"},
        )
        self.assertEqual(st_orig, 403)
        self.assertNotEqual(hdrs_orig.get("access-control-allow-origin"), "*")

        # Spoofed requestedBy -> 400
        st_sp, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "avd_status_get", "arguments": {"requestedBy": "admin"}},
            },
            headers={"Authorization": "Bearer tok-harness"},
        )
        self.assertEqual(st_sp, 400)

        # Valid call without Origin (allowed with Bearer) issues session bound to (oid, azp)
        st_ok, hdrs_ok, raw_ok = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness"},
        )
        self.assertEqual(st_ok, 200)
        sid = hdrs_ok["mcp-session-id"]
        res_ok = json.loads(raw_ok.decode("utf-8"))["result"]
        self.assertEqual(res_ok["_serverMeta"]["requestedBy"], "oid-harness-1")

        # Session mismatch with different (oid, azp) -> 403
        st_mm, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_mm, 403)

    def test_row10_kill_switch_refusal_matrix(self) -> None:
        # halt-agents refuses interactive-harness while browser-workbench Layer 0 reads stay open
        self.cfg.switch_position = "halt-agents"
        st_h, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness"},
        )
        self.assertEqual(st_h, 403)
        st_p, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 11, "method": "prompts/get", "params": {"name": "assess", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness"},
        )
        self.assertEqual(st_p, 403)
        st_b, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human"},
        )
        self.assertEqual(st_b, 200)

        # halt-actions blocks metered queries
        self.cfg.switch_position = "halt-actions"
        st_m, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "avd_evidence_query_metered", "arguments": {"queryId": "wvd-session-diagnostics-basic-24h"}},
            },
            headers={"Authorization": "Bearer tok-harness"},
        )
        self.assertEqual(st_m, 403)

        # halt-all refuses everyone
        self.cfg.switch_position = "halt-all"
        st_all, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human"},
        )
        self.assertEqual(st_all, 503)

        # unreadable switch refuses everyone
        self.cfg.switch_position = "run"
        self.cfg.switch_unreadable = True
        st_unr, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human"},
        )
        self.assertEqual(st_unr, 503)

    def test_row11_mcp_apps_csp_sandbox_and_m365_widget_origin(self) -> None:
        full_hash = "a" * 64
        app_res = mcp_apps.render_mcp_app_resource(
            "plan",
            {
                "schemaVersion": "plan-gate-inspector/v1",
                "payload": {
                    "fullPlanHash64": full_hash,
                    "approvalRoute": "https://github.com/avd-ops/avd-swarm/actions?plan=p1",
                },
            },
        )
        self.assertEqual(app_res["uri"], "ui://avd-workbench/plan")
        self.assertEqual(app_res["csp"], mcp_apps.MCP_APP_CSP)
        self.assertNotIn("allow-same-origin", app_res["sandbox"])
        self.assertIn(full_hash, app_res["text"])
        self.assertFalse(app_res["meta"]["hasApproveButton"])
        self.assertIsNone(mcp_apps.validate_approval_route("https://evil.example/avd-ops/avd-swarm"))
        self.assertIsNone(mcp_apps.validate_approval_route("https://user:pass@github.com/avd-ops/avd-swarm"))

        # Exact M365 widget origin allowed; wildcard denied
        widget_origin = mcp_apps.compute_m365_widget_origin("mcp.contoso.example")
        st_opt, hdrs_opt, _ = _http_req(self.base_url, "/mcp", method="OPTIONS", headers={"Origin": widget_origin})
        self.assertEqual(st_opt, 204)
        self.assertEqual(hdrs_opt.get("access-control-allow-origin"), widget_origin)

        st_bad_opt, hdrs_bad_opt, _ = _http_req(self.base_url, "/mcp", method="OPTIONS", headers={"Origin": "https://evil.example"})
        self.assertEqual(st_bad_opt, 403)
        self.assertNotIn("access-control-allow-origin", hdrs_bad_opt)

    def test_row12_rejection_log_rate_limit_m365_adapter_and_docker(self) -> None:
        # Fixed rejection log privacy & N=10/reasonCode/day cap
        logger = http_server.FixedRejectionLogger(cap_per_reason_per_day=10)
        for _ in range(15):
            logger.record(tool="avd_status_get", status=401, reason_code="missing-bearer", oid=None)
        self.assertEqual(len(logger.entries), 10)
        for row in logger.entries:
            self.assertEqual(set(row.keys()), {"timestamp", "tool", "status", "reasonCode", "hmacOid", "count"})
            self.assertEqual(row["hmacOid"], "anonymous")

        # Pre-auth rate limit -> 429
        self.cfg.pre_auth_rpm = 2
        self.state._rate_hits = [time.time(), time.time()]
        self.state.clock = time.time
        st_429, hdrs_429, _ = _http_req(self.base_url, "/mcp", method="POST", body={})
        self.assertEqual(st_429, 429)
        self.assertEqual(hdrs_429.get("retry-after"), "60")

        # M365 Copilot Phase A1 adapter pins exact 11 tools with zero tenant knowledge sources
        plugin = json.loads((ROOT / "adapters/m365-copilot/ai-plugin.json").read_text(encoding="utf-8"))
        agent = json.loads((ROOT / "adapters/m365-copilot/declarativeAgent.json").read_text(encoding="utf-8"))
        self.assertFalse(plugin["dynamic_discovery"])
        self.assertEqual(agent["capabilities"], [])
        self.assertEqual({f["name"] for f in plugin["functions"]}, set(tools.TOOL_SPECS.keys()))
        self.assertEqual(len(plugin["functions"]), 11)
        self.assertFalse(plugin["runtimes"][0]["spec"]["dcr_enabled"])

        # Governance configs include interactive-harness
        callers = yaml.safe_load((ROOT / "governance/mcp-callers.yml").read_text(encoding="utf-8"))["callers"]
        self.assertIn("interactive-harness", callers)
        self.assertFalse(callers["interactive-harness"]["isPerson"])
        wd = yaml.safe_load((ROOT / "governance/watchdog.yml").read_text(encoding="utf-8"))["switch"]
        self.assertIn("interactive-harness", wd["nonHumanMcpCallersRefusedAtHaltAgents"])

        # Mode B Dockerfile & Bicep invariants
        df = (ROOT / "mcp_server/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM gcr.io/distroless/python3-debian13:nonroot", df)
        self.assertIn("HEALTHCHECK", df)
        bicep = (ROOT / "templates/mcp-server/main.bicep").read_text(encoding="utf-8")
        self.assertIn("maxReplicas: 1", bicep)
        self.assertIn("APPINSIGHTS_DISABLED", bicep)


if __name__ == "__main__":
    unittest.main()
