# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""MCP Phase B conformance tests covering docs/mcp-server-spec.md section 10 rows 9-12."""

from __future__ import annotations

import base64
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

        # RFC 9728 Protected Resource Metadata on both endpoints; oauth-authorization-server removed (404)
        st_as, _, _ = _http_req(self.base_url, "/.well-known/oauth-authorization-server")
        self.assertEqual(st_as, 404)
        for prm_path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            st_meta, _, raw_meta = _http_req(self.base_url, prm_path)
            self.assertEqual(st_meta, 200, prm_path)
            meta = json.loads(raw_meta.decode("utf-8"))
            self.assertNotIn("registration_endpoint", meta)
            self.assertEqual(meta["resource"], self.cfg.expected_aud)
            self.assertEqual(meta["authorization_servers"], [self.cfg.expected_iss])
            self.assertEqual(meta["bearer_methods_supported"], ["header"])
            self.assertEqual(
                meta["scopes_supported"],
                [
                    f"api://avd-swarm-mcp/{http_server.HARNESS_READ_SCOPE}",
                    f"api://avd-swarm-mcp/{http_server.HARNESS_PROPOSE_SCOPE}",
                ],
            )

        st_reg, _, _ = _http_req(self.base_url, "/register", method="POST", body={"client_name": "evil"})
        self.assertEqual(st_reg, 403)

        # Bad aud / expired JWT -> 401 with RFC 9728 WWW-Authenticate header
        for bad_tok in ("tok-bad-aud", "tok-expired", "missing"):
            st_bad, hdrs_bad, _ = _http_req(
                self.base_url,
                "/mcp",
                method="POST",
                body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
                headers={"Authorization": f"Bearer {bad_tok}", "MCP-Protocol-Version": "2026-07-28"},
            )
            self.assertEqual(st_bad, 401, bad_tok)
            www_auth = hdrs_bad.get("www-authenticate", "")
            self.assertIn('resource_metadata="https://mcp.contoso.example/.well-known/oauth-protected-resource"', www_auth)
            self.assertIn("scope=", www_auth)

        # interactive-harness presenting Mcp.Tools.ReadWrite -> 403
        st_esc, _, raw_esc = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness-rw", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_esc, 403)
        self.assertIn("harness-scope-escalation", raw_esc.decode("utf-8"))

        # Bad Origin -> 403, wildcard CORS absent
        st_orig, hdrs_orig, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={
                "Authorization": "Bearer tok-harness",
                "Origin": "https://evil.example",
                "MCP-Protocol-Version": "2026-07-28",
            },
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
            headers={"Authorization": "Bearer tok-harness", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_sp, 400)

        # Legacy 2025-11-25 handshake issues session bound to (oid, azp)
        st_init, hdrs_init, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            headers={"Authorization": "Bearer tok-harness"},
        )
        self.assertEqual(st_init, 200)
        sid = hdrs_init["mcp-session-id"]
        st_notif, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Authorization": "Bearer tok-harness", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_notif, 202)

        st_ok, _, raw_ok = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_ok, 200)
        res_ok = json.loads(raw_ok.decode("utf-8"))["result"]
        self.assertEqual(res_ok["_meta"]["io.avd-ops/caller"]["requestedBy"], "oid-harness-1")

        # Session mismatch with different (oid, azp) -> 403; unknown session -> 404
        st_mm, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_mm, 403)

        st_unk, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness", "Mcp-Session-Id": "unknown-session-id"},
        )
        self.assertEqual(st_unk, 404)

    def test_row10_kill_switch_refusal_matrix(self) -> None:
        # halt-agents refuses interactive-harness while browser-workbench Layer 0 reads stay open
        self.cfg.switch_position = "halt-agents"
        st_h, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_h, 403)
        st_p, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 11, "method": "prompts/get", "params": {"name": "assess", "arguments": {}}},
            headers={"Authorization": "Bearer tok-harness", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_p, 403)
        st_b, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human", "MCP-Protocol-Version": "2026-07-28"},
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
            headers={"Authorization": "Bearer tok-harness", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_m, 403)

        # halt-all refuses everyone
        self.cfg.switch_position = "halt-all"
        st_all, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"Authorization": "Bearer tok-human", "MCP-Protocol-Version": "2026-07-28"},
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
            headers={"Authorization": "Bearer tok-human", "MCP-Protocol-Version": "2026-07-28"},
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
        self.assertEqual(app_res["mimeType"], "text/html;profile=mcp-app")
        self.assertNotIn("csp", app_res)
        self.assertNotIn("sandbox", app_res)
        self.assertNotIn("meta", app_res)
        self.assertEqual(app_res["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})
        self.assertNotIn("frameDomains", app_res["_meta"]["ui"])
        self.assertIn("script-src 'none'", mcp_apps.MCP_APP_CSP)
        self.assertNotIn("script-src 'self'", mcp_apps.MCP_APP_CSP)
        self.assertFalse(hasattr(mcp_apps, "MCP_APP_SANDBOX"))
        self.assertIn(full_hash, app_res["text"])
        self.assertFalse(app_res["_meta"]["io.avd-ops/readOnly"]["hasApproveButton"])
        self.assertTrue(app_res["_meta"]["io.avd-ops/readOnly"]["untrusted"])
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

        # Pre-auth rate limit -> 429 (black-box HTTP requests)
        self.cfg.pre_auth_rpm = 2
        self.state.clock = time.time
        for _ in range(2):
            _http_req(self.base_url, "/mcp", method="POST", body={})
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
        self.assertIn("Microsoft.App/containerApps/authConfigs@2024-03-01", bicep)
        self.assertIn("AllowAnonymous", bicep)
        self.assertNotIn("Return401", bicep)
        self.assertNotIn("excludedPaths", bicep)
        self.assertIn("SWARM_MCP_TRUST_EASY_AUTH", bicep)
        self.assertIn("enabled: false", bicep)
        self.assertIn("param corsAllowedOrigins array = []", bicep)
        self.assertIn("corsPolicy:", bicep)
        self.assertIn("exposeHeaders:", bicep)
        self.assertIn("'Mcp-Session-Id'", bicep)
        self.assertIn("'WWW-Authenticate'", bicep)
        self.assertIn("'MCP-Protocol-Version'", bicep)
        self.assertIn("'Mcp-Method'", bicep)
        self.assertIn("'Mcp-Name'", bicep)
        self.assertIn("'Accept'", bicep)
        self.assertIn("allowCredentials: false", bicep)
        self.assertIn("budget-avdswarm-mcp-${suffix}", bicep)
        self.assertIn("Microsoft.Consumption/budgets@2023-11-01", bicep)
        self.assertNotIn("'*'", bicep)

    def test_easy_auth_principal_parsing_trust_gate_and_v2_guid_aud(self) -> None:
        # Construct synthetic GUIDs dynamically so check-no-ids.sh stays clean.
        app_guid = f"{'1' * 8}-{'2' * 4}-{'3' * 4}-{'4' * 4}-{'5' * 12}"
        other_guid = f"{'9' * 8}-{'8' * 4}-{'7' * 4}-{'6' * 4}-{'5' * 12}"

        def _b64_principal(claims: list[dict[str, str]]) -> str:
            payload = {"auth_typ": "aad", "claims": claims}
            return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")

        harness_hdr = _b64_principal([
            {"typ": "aud", "val": app_guid},
            {"typ": "iss", "val": "https://login.microsoftonline.com/<tenant-id>/v2.0"},
            {"typ": "http://schemas.microsoft.com/identity/claims/tenantid", "val": "contoso-tid"},
            {"typ": "http://schemas.microsoft.com/identity/claims/objectidentifier", "val": "oid-ea-harness"},
            {"typ": "azp", "val": "app-copilot-1"},
            {"typ": "scp", "val": f"{http_server.HARNESS_READ_SCOPE} {http_server.HARNESS_PROPOSE_SCOPE}"},
            {"typ": "exp", "val": str(int(self.now + 1800))},
        ])
        harness_rw_hdr = _b64_principal([
            {"typ": "aud", "val": app_guid},
            {"typ": "iss", "val": "https://login.microsoftonline.com/<tenant-id>/v2.0"},
            {"typ": "tid", "val": "contoso-tid"},
            {"typ": "oid", "val": "oid-ea-harness-rw"},
            {"typ": "appid", "val": "app-copilot-1"},
            {"typ": "roles", "val": http_server.HUMAN_RW_SCOPE},
            {"typ": "exp", "val": str(int(self.now + 1800))},
        ])
        human_hdr = _b64_principal([
            {"typ": "aud", "val": app_guid},
            {"typ": "iss", "val": "https://login.microsoftonline.com/<tenant-id>/v2.0"},
            {"typ": "tid", "val": "contoso-tid"},
            {"typ": "oid", "val": "oid-ea-human"},
            {"typ": "azp", "val": "app-workbench-ui"},
            {"typ": "roles", "val": http_server.HUMAN_RW_SCOPE},
            {"typ": "exp", "val": str(int(self.now + 1800))},
        ])
        bad_aud_hdr = _b64_principal([
            {"typ": "aud", "val": other_guid},
            {"typ": "iss", "val": "https://login.microsoftonline.com/<tenant-id>/v2.0"},
            {"typ": "tid", "val": "contoso-tid"},
            {"typ": "oid", "val": "oid-ea-human"},
            {"typ": "azp", "val": "app-workbench-ui"},
            {"typ": "roles", "val": http_server.HUMAN_RW_SCOPE},
            {"typ": "exp", "val": str(int(self.now + 1800))},
        ])

        self.cfg.expected_aud = f"api://{app_guid}"

        # 1. Default trust_easy_auth=False ignores spoofed X-MS-CLIENT-PRINCIPAL -> 401
        self.cfg.trust_easy_auth = False
        st, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 20, "method": "tools/list"},
            headers={"X-MS-CLIENT-PRINCIPAL": harness_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st, 401)

        # 2. Enable trust_easy_auth=True
        self.cfg.trust_easy_auth = True

        # Bare X-MS-CLIENT-PRINCIPAL-ID without claims payload still fails closed -> 401
        st, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 21, "method": "tools/list"},
            headers={"X-MS-CLIENT-PRINCIPAL-ID": "oid-bare", "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st, 401)

        # Valid harness principal + Entra v2 bare-GUID aud -> tools/list returns 11 tools
        st, _, raw = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 22, "method": "tools/list"},
            headers={"X-MS-CLIENT-PRINCIPAL": harness_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(raw.decode("utf-8"))["result"]["tools"]), 11)

        # tools/call stamps requestedBy == oid and callerProfile == interactive-harness
        st, _, raw = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"X-MS-CLIENT-PRINCIPAL": harness_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st, 200)
        meta = json.loads(raw.decode("utf-8"))["result"]["_meta"]["io.avd-ops/caller"]
        self.assertEqual(meta["requestedBy"], "oid-ea-harness")
        self.assertEqual(meta["callerProfile"], "interactive-harness")

        # Harness presenting Mcp.Tools.ReadWrite -> 403 harness-scope-escalation
        st, _, raw = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 24, "method": "tools/list"},
            headers={"X-MS-CLIENT-PRINCIPAL": harness_rw_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"], "harness-scope-escalation")

        # Mismatched bare GUID aud -> 401 bad-audience
        st, _, raw = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 25, "method": "tools/list"},
            headers={"X-MS-CLIENT-PRINCIPAL": bad_aud_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"], "bad-audience")

        # halt-agents refuses harness caller (403) while human caller stays 200
        self.cfg.switch_position = "halt-agents"
        st_h, _, raw_h = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 26, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"X-MS-CLIENT-PRINCIPAL": harness_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_h, 403)
        self.assertEqual(json.loads(raw_h.decode("utf-8"))["error"], "halt-agents-harness-blocked")

        st_u, _, _ = _http_req(
            self.base_url,
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 27, "method": "tools/call", "params": {"name": "avd_status_get", "arguments": {}}},
            headers={"X-MS-CLIENT-PRINCIPAL": human_hdr, "MCP-Protocol-Version": "2026-07-28"},
        )
        self.assertEqual(st_u, 200)


if __name__ == "__main__":
    unittest.main()
