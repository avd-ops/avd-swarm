# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit and security tests for ADR 0075 Phase A Mission Overview MCP surfaces."""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for rel in ("mcp_server", "gate"):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

from avd_swarm_mcp import contracts, http_server, mcp_apps, mission_overview, tools

_VALID_MISSION_ID = "msn-0123456789abcdef0123456789abcdef"
_EXPECTED_CSP_DIRECTIVES = (
    "default-src 'none'",
    "style-src 'none'",
    "script-src 'none'",
    "img-src 'none'",
    "font-src 'none'",
    "connect-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
)
_UNTRUSTED_FRAME_RE = re.compile(
    r'<untrusted_avd_data nonce="([0-9a-f]{32})">\n(.*)\n</untrusted_avd_data nonce="\1">',
    re.DOTALL,
)


def _extract_framed_json(text: str) -> dict:
    m = _UNTRUSTED_FRAME_RE.match(text)
    if not m:
        raise AssertionError(f"Expected nonce-framed untrusted data, got: {text[:120]!r}")
    return json.loads(m.group(2))


def _valid_plan(plan_id: str = "plan-20261228-mo01") -> dict:
    return {
        "planId": plan_id,
        "action": "host.drain",
        "targetSurface": "avd",
        "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0001"},
        "rollback": {"restoreAllowNewSession": True},
        "expectedEffect": {"allowNewSession": False, "note": "Drain host cleanly."},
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


class _McpAppHtmlAuditor(HTMLParser):
    """Strict HTML/SVG element & attribute auditor for zero-JS CSP MCP App output."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_svg = False
        self.svg_count = 0
        self.tags: list[tuple[str, dict[str, str | None], bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tl = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        if tl == "svg":
            self.in_svg = True
            self.svg_count += 1
        self.tags.append((tl, attr_map, self.in_svg))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "svg":
            self.in_svg = False

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)


def _assert_zero_js_csp_html(testcase: unittest.TestCase, html_text: str) -> None:
    lower = html_text.lower()
    for forbidden_tok in (
        "<style",
        "style=",
        "<script",
        "<img",
        "<foreignobject",
        "<image",
        "<animate",
        "<form",
        "<base",
        "xlink:href",
    ):
        testcase.assertNotIn(forbidden_tok, lower, f"Forbidden token {forbidden_tok!r} found in MCP App HTML")

    auditor = _McpAppHtmlAuditor()
    auditor.feed(html_text)
    auditor.close()
    testcase.assertEqual(auditor.svg_count, 1, "Expected exactly one static inline <svg> in mission view")

    forbidden_tags = {"style", "script", "img", "foreignobject", "image", "animate", "form", "base", "a"}
    allowed_svg_tags = {"svg", "title", "rect", "line", "text"}
    allowed_svg_attrs = {"role", "viewbox", "width", "height", "aria-label", "x", "y", "x1", "y1", "x2", "y2", "rx", "text-anchor"}

    for tag, attrs, in_svg in auditor.tags:
        testcase.assertNotIn(tag, forbidden_tags, f"Forbidden HTML/SVG tag <{tag}> rendered")
        if in_svg:
            testcase.assertIn(tag, allowed_svg_tags, f"Unexpected SVG element <{tag}>")
        for attr_name, attr_val in attrs.items():
            testcase.assertNotEqual(attr_name, "style", f"Inline style attr on <{tag}>")
            testcase.assertFalse(attr_name.startswith("on"), f"Inline event handler {attr_name!r} on <{tag}>")
            testcase.assertNotIn(attr_name, {"href", "xlink:href", "d", "fill", "stroke", "transform"}, f"Forbidden attr {attr_name!r} on <{tag}>")
            if in_svg:
                testcase.assertIn(attr_name, allowed_svg_attrs, f"Unexpected SVG attr {attr_name!r} on <{tag}>")
            val_low = (attr_val or "").strip().lower()
            testcase.assertFalse(val_low.startswith("javascript:"), f"javascript: URI in {attr_name} on <{tag}>")
            testcase.assertFalse(val_low.startswith("data:"), f"data: URI in {attr_name} on <{tag}>")


class TestMissionOverviewPhaseA(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.vault_dir = self.tmp_path / "vault"
        self.bundle_dir = self.tmp_path / "bundles"
        self.missions_dir = self.vault_dir / "missions"
        self.missions_dir.mkdir(parents=True)
        self.bundle_dir.mkdir(parents=True)
        self.switch_file = self.tmp_path / "kill-switch.txt"
        self.switch_file.write_text("run", encoding="utf-8")

        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault_dir,
            bundle_dir=self.bundle_dir,
            switch_file=self.switch_file,
            egress_mode="redacted",
        )

        self.now = time.time()
        self.tokens = {
            "tok-harness": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-01",
                azp="azp-harness",
                scopes=frozenset({http_server.HARNESS_READ_SCOPE}),
                exp=self.now + 3600,
                is_harness=True,
            ),
            "tok-human": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-human-01",
                azp="azp-web",
                scopes=frozenset({http_server.HUMAN_RW_SCOPE}),
                exp=self.now + 3600,
                is_harness=False,
            ),
        }
        self.cfg = http_server.HttpMcpConfig(
            expected_aud="api://avd-swarm-mcp",
            expected_iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
            expected_tid="contoso-tid",
            mcp_hostname="mcp.contoso.example",
            harness_app_ids=frozenset({"azp-harness"}),
            allowed_origins=frozenset({"https://avd-ops.app"}),
            egress_mode="redacted",
            switch_position="run",
        )
        self.state = http_server.HttpMcpState(
            core=self.core,
            config=self.cfg,
            token_verifier=lambda tok: self.tokens.get(tok),
            clock=lambda: self.now,
        )
        handler = http_server.make_http_handler(self.state)
        self.httpd = http_server.BoundedThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2.0)
        self.tmp.cleanup()

    def _http_post(self, body: dict, *, token: str = "tok-harness") -> tuple[int, dict]:
        raw = json.dumps(body).encode("utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(
                "POST",
                "/mcp",
                body=raw,
                headers={
                    "Authorization": f"Bearer {token}",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(raw)),
                },
            )
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data
        finally:
            conn.close()

    def test_frozen_11_tool_allowlist_and_csp_directives(self) -> None:
        self.assertEqual(len(tools.FROZEN_TOOL_ALLOWLIST), 12)
        self.assertEqual(len(self.core.list_tools()), 12)
        self.assertEqual(len(mcp_apps.SAMPLE_APP_SCHEMA_VERSIONS), 8)
        self.assertEqual(mcp_apps.SAMPLE_APP_SCHEMA_VERSIONS["mission"], "mission-overview/v1")

        directives = [d.strip() for d in mcp_apps.MCP_APP_CSP.split(";") if d.strip()]
        self.assertEqual(len(directives), 10)
        for expected in _EXPECTED_CSP_DIRECTIVES:
            self.assertIn(expected, directives)

    def test_mission_id_decode_before_validate_rejects_traversal(self) -> None:
        bad_ids = (
            "%2e%2e",
            "%2e%2e%2fsecret",
            "%252e%252e",
            "foo%252e",
            "CON",
            "CON.json",
            "NUL",
            "short-id",
            "../../etc/passwd",
            "msn-0123456789abcdef0123/escape",
            "msn-0123456789abcdef0123\\escape",
        )
        for bad_id in bad_ids:
            with self.assertRaises(contracts.InputValidationError, msg=bad_id):
                self.core.read_resource(f"avd://missions/{bad_id}")

    def test_vault_mission_rescrubbed_even_when_redacted_true(self) -> None:
        dirty_vault_doc = {
            "schemaVersion": "mission-overview/v1",
            "artifactId": "mission-dirty-001",
            "layer": 1,
            "runtimeTier": "local",
            "tokenCost": 0.0,
            "generatedAtUtc": "2026-12-28T12:00:00Z",
            "provenance": [{"source": "vault", "ref": "dirty", "sha256Prefix": "0123456789abcdef"}],
            "meta": {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True},
            "redacted": True,
            "_untrusted": True,
            "payload": {
                "missionId": _VALID_MISSION_ID,
                "goal": {
                    "title": "Check user@contoso.com at 10.20.30.40",
                    "line": "Inspect pool?sig=supersecretvalue&sv=2022-11-02",
                },
                "attention": [],
                "threads": [
                    {
                        "id": "th-one",
                        "title": "Host pool check",
                        "outcome": "Contact admin@contoso.com",
                        "status": "active",
                        "specialists": ["readiness"],
                    }
                ],
                "specialists": [{"id": "readiness", "status": "done", "threadId": "th-one", "stepsUsed": 1}],
                "trace": [
                    {
                        "seq": 1,
                        "timestampUtc": "2026-12-28T12:00:00Z",
                        "actor": "readiness",
                        "kind": "fact_ref",
                        "summary": "Saw 192.0.2.55 and user@contoso.com",
                        "refId": "c11.sessionHosts.status@hp-3fa2c1d0",
                        "claimStatus": "supported",
                    },
                    {
                        "seq": 2,
                        "timestampUtc": "2026-12-28T12:00:00Z",
                        "actor": "readiness",
                        "kind": "tool_call",
                        "summary": "Ghost trap canary entry",
                        "ghostTrap": True,
                        "refId": None,
                        "claimStatus": "unsupported",
                    },
                ],
                "droppedCount": 0,
                "closeout": {
                    "status": "completed",
                    "costStatus": "zero_deterministic",
                    "tokenCostUsd": 0.0,
                    "bindingRemainingUsd": 0.0,
                    "claimCounts": {
                        "supported": 99,
                        "citationVerified": 99,
                        "unsupported": 99,
                        "unchecked": 99,
                    },
                    "pendingPlansCount": 0,
                },
            },
        }
        (self.missions_dir / f"{_VALID_MISSION_ID}.json").write_text(
            json.dumps(dirty_vault_doc), encoding="utf-8"
        )
        res = self.core.read_resource(f"avd://missions/{_VALID_MISSION_ID}")
        env = _extract_framed_json(res["contents"][0]["text"])
        serialized = json.dumps(env)
        self.assertNotIn("user@contoso.com", serialized)
        self.assertNotIn("admin@contoso.com", serialized)
        self.assertNotIn("10.20.30.40", serialized)
        self.assertNotIn("192.0.2.55", serialized)
        self.assertNotIn("supersecretvalue", serialized)
        self.assertNotIn("Ghost trap canary", serialized)
        # Claim counts recomputed strictly from scrubbed non-ghost-trap trace.
        self.assertEqual(
            env["payload"]["closeout"]["claimCounts"],
            {"supported": 1, "citationVerified": 0, "unsupported": 0, "unchecked": 0},
        )
        self.assertTrue(env["redacted"])
        self.assertTrue(env["_untrusted"])

    def test_kill_switch_parity_all_three_surfaces(self) -> None:
        env = mission_overview.build_demo_mission_overview(self.core.egress, self.core.schemas)
        env["payload"]["missionId"] = _VALID_MISSION_ID
        (self.missions_dir / f"{_VALID_MISSION_ID}.json").write_text(json.dumps(env), encoding="utf-8")
        uris = (
            "avd://missions/latest",
            f"avd://missions/{_VALID_MISSION_ID}",
            "ui://avd-workbench/mission",
        )
        for open_pos in ("run", "halt-actions"):
            self.switch_file.write_text(open_pos, encoding="utf-8")
            for uri in uris:
                res = self.core.read_resource(uri)
                self.assertIn("contents", res, f"{open_pos} {uri}")

        for blocked_pos in ("halt-agents", "halt-all", "corrupt-value"):
            self.switch_file.write_text(blocked_pos, encoding="utf-8")
            for uri in uris:
                with self.assertRaises(tools.ToolExecutionError, msg=f"{blocked_pos} {uri}"):
                    self.core.read_resource(uri)

        # HTTP kill-switch parity: halt-agents blocks isHarness=True (403), halt-all/unreadable (503).
        self.switch_file.write_text("run", encoding="utf-8")
        self.cfg.switch_position = "halt-agents"
        for uri in uris:
            st, data = self._http_post(
                {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": uri}},
                token="tok-harness",
            )
            self.assertEqual(st, 403, uri)
            self.assertEqual(data["error"], "halt-agents-harness-blocked")

        self.cfg.switch_position = "halt-all"
        for uri in uris:
            st, data = self._http_post(
                {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": uri}},
                token="tok-human",
            )
            self.assertEqual(st, 503, uri)
            self.assertEqual(data["error"], "halt-all")

        self.cfg.switch_position = "run"
        self.cfg.switch_unreadable = True
        st, data = self._http_post(
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "avd://missions/latest"}},
            token="tok-human",
        )
        self.assertEqual(st, 503)
        self.assertEqual(data["error"], "switch-unreadable")

    def test_feature_flag_disable_hides_and_refuses_all_three_surfaces(self) -> None:
        uris = (
            "avd://missions/latest",
            "avd://missions/{missionId}",
            "ui://avd-workbench/mission",
        )
        with mock.patch.dict(os.environ, {"AVD_MISSION_OVERVIEW": "0"}):
            listed = {r["uri"] for r in self.core.list_resources()}
            for uri in uris:
                self.assertNotIn(uri, listed)
            for read_uri in (
                "avd://missions/latest",
                f"avd://missions/{_VALID_MISSION_ID}",
                "ui://avd-workbench/mission",
            ):
                with self.assertRaises(tools.ToolExecutionError) as ctx:
                    self.core.read_resource(read_uri)
                self.assertEqual(ctx.exception.code, -32002)
                st, _ = self._http_post(
                    {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": read_uri}},
                    token="tok-harness",
                )
                self.assertEqual(st, 404, read_uri)

    def test_mission_html_xss_bidi_ctrl_svg_retention_and_no_approval_route(self) -> None:
        poison_env = {
            "schemaVersion": "mission-overview/v1",
            "payload": {
                "missionId": "msn-xss\x00\x07\x85\u202e\u200b<script>alert(1)</script>",
                "fullPlanHash64": "a" * 64,
                "approvalRoute": "https://github.com/avd-ops/avd-swarm/actions?plan=spoofed",
                "goal": {
                    "title": '<script>alert(1)</script><style>body{}</style>\u202e\x00Goal',
                    "line": '<img src=x onerror=alert(1)> javascript:alert(1) data:text/html,hi "quoted"',
                },
                "attention": [
                    {
                        "reasonCode": "replay_truncated",
                        "surface": "mission",
                        "summary": '<svg><foreignObject><a href="https://evil.example">x</a></foreignObject></svg>',
                    }
                ],
                "threads": [
                    {
                        "id": "th-xss",
                        "title": '<form action="https://evil.example"><base href="https://evil.example">',
                        "outcome": '<animate attributeName="x" values="1;2"><image href="x">',
                        "status": "blocked",
                        "specialists": ['readiness" onclick="alert(1)'],
                    }
                ],
                "specialists": [{"id": "readiness", "status": "running", "threadId": "th-xss", "stepsUsed": 2}],
                "trace": [
                    {
                        "seq": 1,
                        "actor": "readiness",
                        "kind": "fact_ref",
                        "summary": '<a href="javascript:alert(1)">bad</a> \x1b\u2066\u200dtext',
                        "refId": '"><script>alert(1)</script>',
                        "claimStatus": "supported",
                    }
                ],
                "droppedCount": 7,
                "closeout": {
                    "status": "partial",
                    "costStatus": "zero_deterministic",
                    "tokenCostUsd": 0.0,
                    "bindingRemainingUsd": 12.5,
                    "claimCounts": {"supported": 1, "citationVerified": 0, "unsupported": 0, "unchecked": 0},
                    "pendingPlansCount": 2,
                },
            },
        }
        rendered = mcp_apps.render_mcp_app_resource("mission", poison_env)
        html_text = rendered["text"]
        _assert_zero_js_csp_html(self, html_text)
        # No raw control/bidi/zero-width chars remain.
        for bad_ch in ("\x00", "\x07", "\x1b", "\x85", "\u200b", "\u200d", "\u202e", "\u2066"):
            self.assertNotIn(bad_ch, html_text)
        # Escaped text, invalid refId suppressed, spoofed approvalRoute ignored.
        self.assertIn("&lt;script&gt;", html_text)
        self.assertNotIn("https://github.com/avd-ops/avd-swarm/actions?plan=spoofed", html_text)
        self.assertIsNone(rendered["_meta"]["io.avd-ops/readOnly"]["approvalRoute"])
        self.assertIsNone(rendered["_meta"]["io.avd-ops/readOnly"]["fullPlanHash64"])
        self.assertFalse(rendered["_meta"]["io.avd-ops/readOnly"]["hasApproveButton"])
        self.assertEqual(rendered["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})
        self.assertNotIn("sandbox", rendered)
        # Desktop on-disk retention notice and replay_truncated notice present.
        self.assertIn("locally on disk", html_text.lower())
        self.assertIn("no-store", html_text.lower())
        self.assertIn("replay_truncated", html_text)
        self.assertIn("7", html_text)
        # All 4 claim badges represented.
        for badge in ("supported", "citation_verified", "unsupported", "unchecked"):
            self.assertIn(badge, html_text)

    def test_http_2026_cache_envelope_and_list_templates(self) -> None:
        st_list, data_list = self._http_post({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        self.assertEqual(st_list, 200)
        static_uris = {r["uri"] for r in data_list["result"]["resources"]}
        self.assertIn("avd://missions/latest", static_uris)
        self.assertIn("ui://avd-workbench/mission", static_uris)

        st_tmpl, data_tmpl = self._http_post({"jsonrpc": "2.0", "id": 2, "method": "resources/templates/list"})
        self.assertEqual(st_tmpl, 200)
        tmpl_uris = {r["uriTemplate"] for r in data_tmpl["result"]["resourceTemplates"]}
        self.assertIn("avd://missions/{missionId}", tmpl_uris)

        env = mission_overview.build_demo_mission_overview(self.core.egress, self.core.schemas)
        env["payload"]["missionId"] = _VALID_MISSION_ID
        (self.missions_dir / f"{_VALID_MISSION_ID}.json").write_text(json.dumps(env), encoding="utf-8")

        for uri in ("avd://missions/latest", f"avd://missions/{_VALID_MISSION_ID}", "ui://avd-workbench/mission"):
            st, data = self._http_post(
                {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": uri}}
            )
            self.assertEqual(st, 200, uri)
            res = data["result"]
            self.assertEqual(res["resultType"], "complete")
            self.assertEqual(res["cacheScope"], "private")
            self.assertEqual(res["ttlMs"], 0)
            if uri == "ui://avd-workbench/mission":
                html_text = res["contents"][0]["text"]
                _assert_zero_js_csp_html(self, html_text)
                self.assertIn("locally on disk", html_text.lower())

    def test_plan_inspect_includes_valid_oversight_and_state_diff(self) -> None:
        res = self.core.call_tool("avd_plan_inspect", {"plan": _valid_plan()})
        env = res["structuredContent"]
        self.core.schemas.validate_envelope(env)
        payload = env["payload"]
        self.assertIn("oversight", payload)
        oversight = payload["oversight"]
        self.assertIn(oversight["level"], ("L0", "L1", "L2", "L3"))
        self.assertIn(oversight["ceilingLevel"], ("L0", "L2", "L3"))
        self.assertIsInstance(oversight["promotionEligible"], bool)
        self.assertIn("securityAndIdentity", oversight["scores"])
        # Preserve authentic 0..3 scores from avd_gate.oversight.evaluate_oversight (not remapped to 1..5).
        self.assertEqual(oversight["scores"]["securityAndIdentity"], 0)
        for score in oversight["scores"].values():
            self.assertGreaterEqual(score, 0)
            self.assertLessEqual(score, 3)

        self.assertIn("stateDiff", payload)
        state_diff = payload["stateDiff"]
        self.assertEqual(state_diff["boundPlanHash64"], payload["fullPlanHash64"])
        self.assertIsInstance(state_diff["rows"], list)
        self.assertGreaterEqual(len(state_diff["rows"]), 1)
        fields = {r["field"]: r for r in state_diff["rows"]}
        self.assertEqual(fields["allowNewSession"]["status"], "changed")
        self.assertTrue(fields["allowNewSession"]["before"])
        self.assertFalse(fields["allowNewSession"]["after"])


if __name__ == "__main__":
    unittest.main()
