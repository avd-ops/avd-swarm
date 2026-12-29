#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for avd-buddy installable web app and Container App server (docs/buddy-app.md section 12, decision 0010)."""

from __future__ import annotations

import base64
import gzip
import http.client
import json
import re
import shutil
import socket
import struct
import subprocess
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

ROOT = Path(__file__).resolve().parent.parent.parent
for folder in (ROOT / "scripts", ROOT / "buddy", ROOT / "runner", ROOT / "spikes/s1a/agent_api"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import build_buddy_icons
import server as buddy_server


def _read_png_ihdr(path: Path) -> tuple[int, int, str]:
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError(f"Not a valid PNG: {path}")
    width, height, _bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
    mode = "RGBA" if color_type == 6 else ("RGB" if color_type == 2 else str(color_type))
    return width, height, mode


class ManifestAndIconsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.icons_dir = build_buddy_icons.build_icons(ROOT)

    def test_manifest_fields_and_token_hex_match(self) -> None:
        manifest_path = ROOT / "buddy/app/manifest.webmanifest"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "AVD Workbench")
        self.assertEqual(manifest["short_name"], "Workbench")
        self.assertEqual(manifest["display"], "standalone")
        self.assertEqual(manifest["start_url"], "/")
        self.assertEqual(manifest["scope"], "/")
        self.assertEqual(manifest["id"], "/")

        # Verify background_color and theme_color match --brand-ink in avd-ops.css, and light meta matches --bg.
        css_text = (ROOT / "buddy/app/assets/avd-ops.css").read_text(encoding="utf-8")
        brand_ink_match = re.search(r"--brand-ink:\s*(#[0-9a-fA-F]{6})", css_text)
        bg_light_match = re.search(r":root\s*\{[^}]*--bg:\s*(#[0-9a-fA-F]{6})", css_text)
        self.assertIsNotNone(brand_ink_match)
        self.assertIsNotNone(bg_light_match)
        brand_ink = brand_ink_match.group(1).lower()
        bg_light = bg_light_match.group(1).lower()

        self.assertEqual(manifest["background_color"].lower(), brand_ink)
        self.assertEqual(manifest["theme_color"].lower(), brand_ink)

        html_text = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        self.assertIn(f'media="(prefers-color-scheme: light)" content="{bg_light}"', html_text)
        self.assertIn(f'media="(prefers-color-scheme: dark)" content="{brand_ink}"', html_text)
        self.assertIn("viewport-fit=cover", html_text)
        self.assertIn("interactive-widget=resizes-content", html_text)

    def test_generated_icons_exist_at_every_size_and_mode(self) -> None:
        expected_pngs = {
            "icon-192.png": (192, 192, "RGBA"),
            "icon-512.png": (512, 512, "RGBA"),
            "icon-maskable-512.png": (512, 512, "RGB"),
            "icon-monochrome-512.png": (512, 512, "RGBA"),
            "apple-touch-icon.png": (180, 180, "RGB"),
            "favicon-32.png": (32, 32, "RGBA"),
        }
        for name, (w, h, mode) in expected_pngs.items():
            path = self.icons_dir / name
            self.assertTrue(path.is_file(), f"Missing generated icon {name}")
            self.assertEqual(_read_png_ihdr(path), (w, h, mode))

        import xml.etree.ElementTree as ET

        for svg_name in ("favicon.svg", "avatar.svg"):
            svg_path = self.icons_dir / svg_name
            self.assertTrue(svg_path.is_file(), f"Missing generated SVG {svg_name}")
            svg_text = svg_path.read_text(encoding="utf-8")
            self.assertIn("<svg", svg_text)
            ET.fromstring(svg_text)

    def test_mascot_fails_when_review_md_is_missing_and_placeholder_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / "buddy/app").mkdir(parents=True)
            (tmp_root / "assets/buddy").mkdir(parents=True)
            shutil.copy(ROOT / "assets/buddy/avd-buddy-icon.svg", tmp_root / "assets/buddy/avd-buddy-icon.svg")
            (tmp_root / "buddy/app/brand.json").write_text('{"icon_source": "mascot"}\n', encoding="utf-8")

            # Missing assets/buddy/REVIEW.md must fail build_icons (docs/buddy-app.md section 6.2)
            with self.assertRaises(RuntimeError):
                build_buddy_icons.build_icons(tmp_root)

            # Switching to placeholder works without REVIEW.md (section 6.1)
            (tmp_root / "buddy/app/brand.json").write_text('{"icon_source": "placeholder"}\n', encoding="utf-8")
            out = build_buddy_icons.build_icons(tmp_root)
            self.assertTrue((out / "icon-512.png").is_file())


class StaticShellAndBudgetTests(unittest.TestCase):
    def test_service_worker_rules(self) -> None:
        sw_text = (ROOT / "buddy/app/sw.js").read_text(encoding="utf-8")
        self.assertIn('pathname.startsWith("/api/")', sw_text)
        self.assertIn('pathname.startsWith("/.auth/")', sw_text)
        self.assertIn("caches.delete", sw_text)
        self.assertIn("SKIP_WAITING", sw_text)

    def test_no_inline_styles_or_scripts_and_colors_only_through_tokens(self) -> None:
        from html.parser import HTMLParser

        class InlineCheckParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.inline_styles: list[str] = []
                self.script_srcs: list[str | None] = []
                self.in_script = False
                self.script_data: list[str] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                attr_map = {k.lower(): v for k, v in attrs}
                if "style" in attr_map:
                    self.inline_styles.append(tag)
                if tag.lower() == "script":
                    self.in_script = True
                    self.script_srcs.append(attr_map.get("src"))

            def handle_endtag(self, tag: str) -> None:
                if tag.lower() == "script":
                    self.in_script = False

            def handle_data(self, data: str) -> None:
                if self.in_script and data.strip():
                    self.script_data.append(data.strip())

        html_text = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        parser = InlineCheckParser()
        parser.feed(html_text)
        self.assertEqual(parser.inline_styles, [])
        self.assertTrue(all(src for src in parser.script_srcs))
        self.assertEqual(parser.script_data, [])

        # app.css must use design system tokens only (no raw hex values)
        css_text = (ROOT / "buddy/app/app.css").read_text(encoding="utf-8")
        css_no_comments = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", css_no_comments))

    def test_no_guids_or_tokens_and_shell_js_within_60kb_compressed_budget(self) -> None:
        guid_re = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
        jwt_re = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

        total_gz = 0
        for rel in ("index.html", "app.css", "app.js", "workbench.js", "fixtures.js", "sw.js", "manifest.webmanifest"):
            path = ROOT / "buddy/app" / rel
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(guid_re.search(text), f"GUID found in {rel}")
            self.assertIsNone(jwt_re.search(text), f"JWT found in {rel}")
            if rel.endswith(".js"):
                total_gz += len(gzip.compress(text.encode("utf-8")))

        # Performance budget (docs/buddy-app.md section 9): shell JS compressed <= 60 KB
        self.assertLessEqual(total_gz, 60 * 1024)

    def test_front_end_only_no_in_app_approve_button_or_endpoint(self) -> None:
        for rel in ("buddy/app/index.html", "buddy/app/app.js", "buddy/server.py"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("/api/approve", text)
            self.assertNotIn("/api/plans/approve", text)
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn("Review and approve in GitHub", app_js)
        self.assertIn('target = "_blank"', app_js)
        self.assertIn('rel = "noopener noreferrer nofollow"', app_js)

    def test_optional_voice_chat_controls_and_default_off(self) -> None:
        html_text = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn('id="setting-voice"', html_text)
        self.assertIn('id="composer-mic"', html_text)
        self.assertIn('voice: "off"', app_js)
        self.assertIn("SpeechRecognition", app_js)
        self.assertIn("speechSynthesis", app_js)
        self.assertIn("msg-speak-btn", app_js)

    def test_dev_mode_controls_and_friendly_contract_names(self) -> None:
        html_text = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        fixtures_js = (ROOT / "buddy/app/fixtures.js").read_text(encoding="utf-8")
        self.assertIn('id="setting-devmode"', html_text)
        self.assertIn('id="menu-devmode-btn"', html_text)
        self.assertIn('"avd-ops-devmode"', app_js)
        self.assertIn("Estate Facts:", fixtures_js)
        self.assertIn("Fact Register", fixtures_js)
        self.assertIn("devLabel", fixtures_js)
        self.assertIn("devText", fixtures_js)


class ServerAndIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def setUp(self) -> None:
        self.state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _request(
        self,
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
        req = urllib.request.Request(self.base_url + path, data=data, headers=req_headers, method=method)
        # Bypass any environment HTTP proxy for localhost server tests
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()

    def test_csp_and_security_headers_present_on_every_route(self) -> None:
        for route in ("/", "/app.js", "/manifest.webmanifest", "/api/status", "/api/history"):
            status, headers, _ = self._request(route)
            self.assertEqual(status, 200, f"Unexpected status {status} on {route}")
            self.assertEqual(headers.get("content-security-policy"), buddy_server.CSP_HEADER)
            self.assertEqual(headers.get("referrer-policy"), "no-referrer")
            self.assertEqual(headers.get("permissions-policy"), "camera=(), microphone=(), geolocation=()")

    def test_status_returns_phase_d_five_plane_estate_posture(self) -> None:
        status, _, raw = self._request("/api/status")
        self.assertEqual(status, 200)
        payload = json.loads(raw.decode("utf-8"))
        self.assertIn("estate", payload)
        estate = payload["estate"]
        self.assertEqual(
            [p["id"] for p in estate["planes"]],
            ["azure", "entra", "intune", "m365", "power-platform"],
        )
        self.assertIn("meterAudit", estate)
        self.assertIn("topFindings", estate)
        html = (buddy_server.APP_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="status-estate-card"', html)

    def test_light_mode_allows_clean_aside_and_humor_off_hides_it(self) -> None:
        status, _, raw = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Which hosts were idle all weekend?", "humor": "light", "idempotencyKey": "light-1"},
        )
        self.assertEqual(status, 200)
        payload = json.loads(raw.decode("utf-8"))
        turn = payload["turn"]
        self.assertEqual(turn["mode"], "light")
        self.assertIsNotNone(turn["aside"])

        # Polling /api/turns/{id} returns the completed turn
        poll_status, _, poll_raw = self._request(f"/api/turns/{ payload['turnId'] }?after=0")
        self.assertEqual(poll_status, 200)
        poll_data = json.loads(poll_raw.decode("utf-8"))
        self.assertTrue(poll_data["done"])
        self.assertEqual(poll_data["turn"]["id"], payload["turnId"])

        # With humor: off, aside is stripped
        self.state.replies_since_aside = 99
        status2, _, raw2 = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Which hosts were idle all weekend?", "humor": "off", "idempotencyKey": "light-2"},
        )
        self.assertEqual(status2, 200)
        turn2 = json.loads(raw2.decode("utf-8"))["turn"]
        self.assertIsNone(turn2["aside"])

    def test_hard_steady_plan_turn_renders_plan_and_strips_aside(self) -> None:
        self.state.replies_since_aside = 99
        status, _, raw = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Drain host 3 and restart its agent", "humor": "light", "idempotencyKey": "plan-1"},
        )
        self.assertEqual(status, 200)
        turn = json.loads(raw.decode("utf-8"))["turn"]
        self.assertEqual(turn["mode"], "hard-steady")
        # Section 12.7: hard-steady never shows an aside even when the fixture has one
        self.assertIsNone(turn["aside"])
        plan = turn["plan"]
        self.assertIsNotNone(plan)
        self.assertEqual(plan["planId"], "plan-20261108-01")
        self.assertEqual(len(plan["planHash"][:12]), 12)
        self.assertTrue(plan["approveUrl"].startswith("https://github.com/"))

    def test_kill_switch_trip_requires_confirmation_and_never_resets(self) -> None:
        # Attempting to reset to 'run' fails (no reset in avd-buddy)
        status, _, _ = self._request(
            "/api/switch/trip",
            method="POST",
            body={"position": "run", "confirm": "run"},
        )
        self.assertEqual(status, 400)

        # Mismatched confirmation fails
        status, _, _ = self._request(
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-agents", "confirm": "wrong"},
        )
        self.assertEqual(status, 400)

        # Matching confirmation trips to halt-agents
        status, _, raw = self._request(
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-agents", "confirm": "halt-agents"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["switchPosition"], "halt-agents")

        # While at halt-agents, new turns are refused (409)
        status, _, _ = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Which hosts were idle?", "humor": "light"},
        )
        self.assertEqual(status, 409)

        # Tripping to halt-all makes /api/status return 503
        status, _, _ = self._request(
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-all", "confirm": "halt-all"},
        )
        self.assertEqual(status, 200)
        status, _, _ = self._request("/api/status")
        self.assertEqual(status, 503)

    def test_easy_auth_principal_enforcement(self) -> None:
        self.state.require_easy_auth = True
        status, _, _ = self._request("/api/status")
        self.assertEqual(status, 401)

        principal_payload = {
            "auth_typ": "aad",
            "claims": [
                {"typ": "preferred_username", "val": "alice@contoso.com"},
                {"typ": "tid", "val": str(uuid.uuid4())},
                {"typ": "oid", "val": str(uuid.uuid4())},
                {"typ": "exp", "val": str(int(time.time()) + 1800)},
            ],
        }
        encoded = base64.b64encode(json.dumps(principal_payload).encode("utf-8")).decode("ascii")
        status, _, raw = self._request("/api/status", headers={"X-MS-CLIENT-PRINCIPAL": encoded})
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["operator"], "alice@contoso.com")


class ContainerAppBicepTests(unittest.TestCase):
    def test_bicep_template_enforces_decision_0010(self) -> None:
        bicep_text = (ROOT / "templates/buddy/main.bicep").read_text(encoding="utf-8")
        self.assertIn("minReplicas: 0", bicep_text)
        self.assertIn("maxReplicas: 1", bicep_text)
        self.assertIn("Microsoft.App/containerApps/authConfigs@2024-03-01", bicep_text)
        self.assertNotIn("clientSecretSettingName", bicep_text)
        self.assertIn("AllowAnonymous", bicep_text)
        self.assertNotIn("RedirectToLoginPage", bicep_text)
        self.assertNotIn("redirectToProvider", bicep_text)
        self.assertNotIn("excludedPaths", bicep_text)
        self.assertIn("tokenStore: {\n        enabled: false\n      }", bicep_text)
        for env_name in (
            "BUDDY_UAMI_CLIENT_ID",
            "MCP_APP_ID",
            "AGENT_IDENTITY_APP_ID",
            "AGENT_MODEL",
            "BUDDY_EXPECTED_AUD",
            "BUDDY_EXPECTED_ISS",
            "BUDDY_EXPECTED_TID",
        ):
            self.assertIn(f"name: '{env_name}'", bicep_text)

        spike_bicep = (ROOT / "spikes/s1a/infra/main.bicep").read_text(encoding="utf-8")
        self.assertIn("param buddyCallerObjectId string", spike_bicep)
        self.assertIn("name: 'BUDDY_CALLER_OID'", spike_bicep)
        self.assertIn("output managedEnvironmentId string", spike_bicep)


class LiveAgentApiRelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def setUp(self) -> None:
        self.agent_jobs: dict[str, dict] = {}
        self.agent_meter = {"spentUsd": 3.75, "capUsd": 5.0, "stopped": False}
        self.last_auth_header = ""
        self.last_operator_oid = ""
        self.stop_reasons: list[str] = []
        test_case = self

        class MockAgentApiHandler(buddy_server.BaseHTTPRequestHandler):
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
                    self._send(200, {"ok": True, "meter": test_case.agent_meter})
                    return
                if self.path.startswith("/ask/"):
                    job_id = self.path.split("/ask/", 1)[1]
                    job = test_case.agent_jobs.get(job_id)
                    if not job:
                        self._send(404, {"detail": "job not found"})
                        return
                    self._send(200, job)
                    return
                self._send(404, {"detail": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
                test_case.last_auth_header = self.headers.get("Authorization", "")
                test_case.last_operator_oid = self.headers.get("X-Avd-Operator-Oid", "")
                if self.path in ("/ask", "/synthesize"):
                    job_id = "job-live-01"
                    test_case.agent_jobs[job_id] = {
                        "status": "running",
                        "question": body.get("question", ""),
                    }
                    self._send(202, {"id": job_id})
                    return
                if self.path == "/stop":
                    test_case.agent_meter["stopped"] = True
                    test_case.stop_reasons.append(str(body.get("reason", "")))
                    self._send(200, {"stopped": True, "meter": test_case.agent_meter})
                    return
                self._send(404, {"detail": "not found"})

        self.agent_httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockAgentApiHandler)
        agent_port = self.agent_httpd.server_address[1]
        self.agent_thread = threading.Thread(target=self.agent_httpd.serve_forever, daemon=True)
        self.agent_thread.start()

        self.state = buddy_server.BuddyState(
            require_easy_auth=False,
            sim_mode=False,
            agent_api_url=f"http://127.0.0.1:{agent_port}",
            token_provider=lambda: "mock-msi-token",
            internal_signing_key="test-internal-signing-key-" + "x" * 32,
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.agent_httpd.shutdown()
        self.agent_httpd.server_close()

    def _request(self, path: str, *, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_allowed_buddy_caller_accepts_operator_or_buddy_uami_only(self) -> None:
        agent_api_dir = ROOT / "spikes/s1a/agent_api"
        if str(agent_api_dir) not in sys.path:
            sys.path.insert(0, str(agent_api_dir))
        import runbook_endpoint

        # Delegated operator token with Mcp.Tools.ReadWrite passes
        self.assertTrue(
            runbook_endpoint.allowed_buddy_caller(
                {"oid": "op-oid-1", "scp": "Mcp.Tools.ReadWrite"},
                operator_oid="op-oid-1",
                buddy_caller_oid="buddy-uami-oid-1",
            )
        )
        # avd-buddy Container App managed identity token (app-only, no scp) passes when buddy_caller_oid matches
        self.assertTrue(
            runbook_endpoint.allowed_buddy_caller(
                {"oid": "buddy-uami-oid-1", "idtyp": "app"},
                operator_oid="op-oid-1",
                buddy_caller_oid="buddy-uami-oid-1",
            )
        )
        # Unknown caller OID is rejected
        self.assertFalse(
            runbook_endpoint.allowed_buddy_caller(
                {"oid": "other-oid", "idtyp": "app"},
                operator_oid="op-oid-1",
                buddy_caller_oid="buddy-uami-oid-1",
            )
        )

    def test_live_relay_polls_running_to_done_and_enforces_voice_check(self) -> None:
        # Omitting "mode" without idempotencyKey MUST return 400 (ADR 0073 §3.1).
        bad_code, bad_data = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Which hosts were idle all weekend?"},
        )
        self.assertEqual(bad_code, 400)
        self.assertEqual(bad_data["error"], "missing-idempotency-key")

        # Recursive case-insensitive rejection of forbidden override keys & unknown keys.
        ov_code, ov_data = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Idle hosts?", "idempotencyKey": "ov-1", "nested": {"ComputeTier": "deep"}},
        )
        self.assertEqual(ov_code, 400)
        self.assertEqual(ov_data["error"], "client-model-override-forbidden")

        unk_code, unk_data = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Idle hosts?", "idempotencyKey": "unk-1", "extra": 1},
        )
        self.assertEqual(unk_code, 400)
        self.assertEqual(unk_data["error"], "unknown-request-key")

        # Unredacted context patterns matching remediate/scripts/server.mjs must return 400.
        unredacted_contexts = {
            "sas": "https://example.blob.core.windows.net/c?sv=" + "2022-11-02&sig=abc123",
            "openai-key": "token=" + "sk-" + "x" * 20,
            "aws-key": "token=" + "AKIA" + "0" * 16,
            "tenant-domain": "tenant contoso.onmicrosoft.com",
            "unc-path": r"share \\fileserver\profiles",
        }
        for label, bad_ctx in unredacted_contexts.items():
            bad_code, bad_data = self._request(
                "/api/turns",
                method="POST",
                body={
                    "question": "Idle hosts?",
                    "idempotencyKey": f"bad-ctx-{label}",
                    "synthesize": True,
                    "context": bad_ctx,
                },
            )
            self.assertEqual(bad_code, 400, f"{label} context should be rejected")
            self.assertEqual(bad_data["error"], "unredacted-context-rejected", label)

        # Clean redacted context is accepted (200 deterministic or 202 running).
        clean_code, _ = self._request(
            "/api/turns",
            method="POST",
            body={
                "question": "Idle hosts?",
                "idempotencyKey": "clean-ctx-1",
                "synthesize": False,
                "context": "Redacted snapshot with <tenant-domain> and <unc-path>.",
            },
        )
        self.assertIn(clean_code, (200, 202))

        # 2. Starting a turn with synthesize=False stays 0 tokens even when "mode" is omitted (F5).
        f5_code, f5_data = self._request(
            "/api/turns",
            method="POST",
            body={"question": "Which hosts were idle all weekend?", "idempotencyKey": "f5-0", "synthesize": False},
        )
        self.assertEqual(f5_code, 200)
        self.assertEqual(f5_data["turn"]["tokenCost"], 0)

        # 3. Verify poll_turn() emits 'spend-alert' (not 'spend-cap') on spend-meter failure.
        spend_turn_id = "turn-spend-test"
        self.state.turns[spend_turn_id] = {
            "id": spend_turn_id,
            "operatorHash": self.state.operator_hash_for({"oid": "sim-operator", "name": "operator@contoso.com"}),
            "jobId": "job-spend-fail",
            "operatorText": "Idle hosts?",
            "humor": "light",
            "stance": "brief",
            "assistantMode": "chief_of_staff",
            "status": "running",
        }
        self.agent_jobs["job-spend-fail"] = {"status": "failed", "error": {"step": "spend-meter", "message": "Cap reached."}}
        sp_code, sp_data = self._request(f"/api/turns/{spend_turn_id}?after=0")
        self.assertEqual(sp_code, 200)
        self.assertIn("spend-alert", sp_data["turn"]["events"])
        self.assertNotIn("spend-cap", sp_data["turn"]["events"])

        # 4. Passive /api/status serves cached spend; explicit ?refresh=1 syncs from agent_api /healthz
        status_code, status_data = self._request("/api/status?refresh=1")
        self.assertEqual(status_code, 200)
        self.assertFalse(status_data["simMode"])
        self.assertAlmostEqual(status_data["tokenSpendUsd"], 3.75)

        # 2. Starting a turn relays POST /ask with Bearer token and operator header, returning 202 running
        post_code, post_data = self._request(
            "/api/turns",
            method="POST",
            body={
                "question": "Which hosts were idle all weekend?",
                "humor": "light",
                "idempotencyKey": "live-1",
                "synthesize": True,
                "context": "Estate snapshot idle host summary.",
            },
        )
        self.assertEqual(post_code, 202)
        self.assertEqual(post_data["status"], "running")
        self.assertEqual(self.last_auth_header, "Bearer mock-msi-token")
        self.assertEqual(self.last_operator_oid, "sim-operator")
        turn_id = post_data["turnId"]

        # 3. First poll while job is still running returns done=False
        poll1_code, poll1_data = self._request(f"/api/turns/{turn_id}?after=0")
        self.assertEqual(poll1_code, 200)
        self.assertFalse(poll1_data["done"])
        self.assertEqual(poll1_data["nextAfter"], 1)

        # 4. Complete the job on agent_api with an aside that carries a forbidden number (must be stripped by voice_check)
        #    and an unsupported claim in evidence.claimCheck (must append "Not confirmed:")
        self.agent_jobs["job-live-01"] = {
            "status": "done",
            "result": {
                "answer": "Two hosts in hp-contoso-sales had zero sessions over the weekend [fact:idle-01].",
                "aside": "Those 2 hosts saved $14 in compute.",
                "evidence": {
                    "citations": {
                        "cited": ["fact:idle-01", "fact:unverified-99"],
                        "verified": ["fact:idle-01"],
                        "unverified": ["fact:unverified-99"],
                        "allVerified": False,
                    },
                    "claimCheck": {
                        "verdicts": [],
                        "supported": [{"claim": "Two hosts idle", "citations": ["fact:idle-01"]}],
                        "unsupported": [{"claim": "Autoscale is disabled", "citations": ["fact:unverified-99"]}],
                        "unchecked": [],
                        "mergeCheck": {"valid": False, "failingSentences": []},
                    },
                    "toolCalls": [{"name": "query_log_analytics"}],
                },
            },
        }
        poll2_code, poll2_data = self._request(f"/api/turns/{turn_id}?after=1")
        self.assertEqual(poll2_code, 200)
        self.assertTrue(poll2_data["done"])
        turn = poll2_data["turn"]
        self.assertEqual(turn["status"], "completed")
        self.assertIn("Two hosts in hp-contoso-sales", turn["answer"])
        self.assertIn("Not confirmed: Autoscale is disabled.", turn["answer"])
        # Aside had digits/currency so voice_check stripped it
        self.assertIsNone(turn["aside"])
        # Only verified citation + toolCall are included in citation chips (not unverified-99)
        self.assertEqual([c["label"] for c in turn["citations"]], ["fact:idle-01", "query_log_analytics"])
        self.assertIsNotNone(turn["claimCheck"])

        # 5. Tripping kill switch to halt-agents relays POST /stop to agent_api
        trip_code, _ = self._request(
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-agents", "confirm": "halt-agents"},
        )
        self.assertEqual(trip_code, 200)
        self.assertEqual(len(self.stop_reasons), 1)
        self.assertIn("halt-agents", self.stop_reasons[0])


class Tier2PostureGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def _make_valid_posture_envelope(self, pool_ref: str = "hp-remote-tier2") -> dict:
        return {
            "schemaVersion": "estate-posture/v1",
            "artifactId": "posture-tier2-remote-01",
            "layer": 0,
            "runtimeTier": "hosted",
            "tokenCost": 0,
            "generatedAtUtc": "2026-12-26T22:00:00Z",
            "provenance": [
                {
                    "source": "agent_api",
                    "ref": "posture/live",
                    "sha256Prefix": "abcdef123456",
                }
            ],
            "meta": {
                "scrubberVersion": "1.0.0",
                "egressMode": "redacted",
                "untrusted": True,
            },
            "redacted": True,
            "_untrusted": True,
            "payload": {
                "planes": [{"id": "azure", "status": "ok", "gapCount": 0}],
                "wafPillars": [{"pillar": "Reliability", "status": "ok", "openFindings": 0}],
                "poolSummaries": [
                    {
                        "poolRef": pool_ref,
                        "hostCount": 2,
                        "healthyCount": 2,
                        "activeSessions": 4,
                        "status": "healthy",
                    }
                ],
                "poolCount": 1,
                "driftItems": [],
                "openGaps": [],
                "activeL1Quarantines": [],
                "quarantineCount": 0,
                "logAnalyticsMeters": {
                    "dailyQuotaGb": 0.05,
                    "billingAccountPaygGb": "unknown",
                    "estimatedBillableIngestionGb": 0.0,
                    "paidScanGb": 0.0,
                    "retentionCostUsd": "unknown",
                    "exportCostUsd": "unknown",
                    "alertCostUsd": "unknown",
                    "overQuotaDetected": False,
                },
                "truncated": False,
            },
        }

    def test_tier2_posture_uses_agent_api_and_fails_closed_without_mcp_core_fallback(self) -> None:
        test_case = self
        self.mode = "valid"
        self.calls = 0

        class MockPostureHandler(buddy_server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.path != "/api/artifacts/posture":
                    self.send_response(404)
                    self.end_headers()
                    return
                test_case.calls += 1
                if test_case.mode == "valid":
                    raw = json.dumps(test_case._make_valid_posture_envelope()).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif test_case.mode == "http-500":
                    raw = json.dumps({"error": "upstream-down"}).encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif test_case.mode == "bad-json":
                    raw = b"{not-json"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif test_case.mode == "wrong-schema":
                    env = test_case._make_valid_posture_envelope()
                    env["schemaVersion"] = "plan-gate-inspector/v1"
                    raw = json.dumps(env).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif test_case.mode == "invalid-envelope":
                    env = test_case._make_valid_posture_envelope()
                    del env["payload"]["poolSummaries"]
                    raw = json.dumps(env).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

        agent_httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockPostureHandler)
        agent_port = agent_httpd.server_address[1]
        agent_thread = threading.Thread(target=agent_httpd.serve_forever, daemon=True)
        agent_thread.start()

        state = buddy_server.BuddyState(
            require_easy_auth=False,
            sim_mode=False,
            agent_api_url=f"http://127.0.0.1:{agent_port}",
            token_provider=lambda: "mock-tier2-token",
            internal_signing_key="test-tier2-signing-key-" + "y" * 32,
        )
        buddy_httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
        buddy_thread = threading.Thread(target=buddy_httpd.serve_forever, daemon=True)
        buddy_thread.start()
        base_url = f"http://127.0.0.1:{buddy_httpd.server_address[1]}"

        def fetch_posture() -> tuple[int, dict[str, str], dict]:
            req = urllib.request.Request(f"{base_url}/api/artifacts/posture", method="GET")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=5) as resp:
                    return (
                        resp.status,
                        {k.lower(): v for k, v in resp.headers.items()},
                        json.loads(resp.read().decode("utf-8")),
                    )
            except urllib.error.HTTPError as err:
                return (
                    err.code,
                    {k.lower(): v for k, v in err.headers.items()},
                    json.loads(err.read().decode("utf-8")),
                )

        try:
            # 1. Valid Tier 2 posture envelope comes from agent_api (not local estate_status)
            st, hdrs, data = fetch_posture()
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            self.assertEqual(data["payload"]["poolSummaries"][0]["poolRef"], "hp-remote-tier2")
            self.assertEqual(self.calls, 1)

            # 2. Failure modes must return 502 tier2-posture-unavailable and never fall back to local mcp_core
            for bad_mode in ("http-500", "bad-json", "wrong-schema", "invalid-envelope"):
                self.mode = bad_mode
                st_err, hdrs_err, data_err = fetch_posture()
                self.assertEqual(st_err, 502, bad_mode)
                self.assertEqual(hdrs_err.get("cache-control"), "no-store", bad_mode)
                self.assertEqual(data_err["error"], "tier2-posture-unavailable", bad_mode)
                self.assertNotIn("hp-pooled-01", json.dumps(data_err), bad_mode)

            # 3. Unreachable agent_api also fails closed with 502
            agent_httpd.shutdown()
            agent_httpd.server_close()
            st_down, hdrs_down, data_down = fetch_posture()
            self.assertEqual(st_down, 502)
            self.assertEqual(hdrs_down.get("cache-control"), "no-store")
            self.assertEqual(data_down["error"], "tier2-posture-unavailable")
        finally:
            buddy_httpd.shutdown()
            buddy_httpd.server_close()
            agent_httpd.shutdown()
            agent_httpd.server_close()

    def test_v1_root_sw_registration_is_disabled_and_guarded(self) -> None:
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn("DISABLE_ROOT_SW_V1 = true", app_js)
        self.assertIn("isRootServiceWorkerScope", app_js)
        self.assertIn("unregisterRootServiceWorkers", app_js)
        self.assertIn('.register(swUrl, { scope: "./" })', app_js)

        node_bin = shutil.which("node")
        if node_bin:
            import subprocess

            script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const code = fs.readFileSync("buddy/app/app.js", "utf8");

function runAt(href) {
  let registerCalls = [];
  let unregisterCalls = 0;
  let domReady = null;
  const noop = () => {};
  const fakeEl = () => {
    const obj = {
      hidden: false,
      textContent: "",
      value: "",
      dataset: {},
      style: {},
      classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
      setAttribute: noop,
      getAttribute: () => "",
      addEventListener: noop,
      querySelector: () => obj,
      querySelectorAll: () => [],
      appendChild: noop,
      replaceChildren: noop,
      focus: noop,
    };
    return obj;
  };
  const ctx = {
    URL,
    URLSearchParams,
    console,
    setTimeout,
    clearTimeout,
    CustomEvent: function CustomEvent(name, detail) { this.type = name; this.detail = detail; },
    navigator: {
      onLine: true,
      serviceWorker: {
        register: (url, opts) => {
          registerCalls.push({ url, opts });
          return Promise.resolve({ addEventListener: noop });
        },
        getRegistrations: () => Promise.resolve([
          { scope: "https://workbench.example/", unregister: () => { unregisterCalls += 1; return Promise.resolve(true); } },
          { scope: "https://workbench.example/workbench/", unregister: () => { unregisterCalls += 100; return Promise.resolve(true); } },
        ]),
      },
    },
    window: {
      location: { href, origin: new URL(href).origin, pathname: new URL(href).pathname, protocol: "https:", search: "", hash: "" },
      localStorage: { getItem: () => null, setItem: noop },
      matchMedia: () => ({ matches: false, addEventListener: noop }),
      setTimeout: () => 0,
      clearTimeout: noop,
      addEventListener: noop,
      dispatchEvent: noop,
      innerWidth: 1280,
    },
    document: {
      hidden: false,
      documentElement: { setAttribute: noop, removeAttribute: noop },
      body: fakeEl(),
      createElement: () => fakeEl(),
      createTextNode: (t) => ({ textContent: t }),
      getElementById: () => fakeEl(),
      querySelector: () => fakeEl(),
      querySelectorAll: () => [],
      addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") domReady = fn; },
    },
    fetch: () => Promise.resolve({ ok: false, status: 503, json: () => Promise.resolve({}) }),
    AVD_BUDDY_FIXTURES: null,
  };
  ctx.window.window = ctx.window;
  vm.runInNewContext(code, ctx);
  assert(typeof domReady === "function");
  domReady();
  return new Promise((resolve) => setTimeout(() => resolve({ registerCalls, unregisterCalls }), 20));
}

(async () => {
  const rootRes = await runAt("https://workbench.example/");
  assert.strictEqual(rootRes.registerCalls.length, 0, "Root scope must not register sw.js in v1");
  assert.strictEqual(rootRes.unregisterCalls, 1, "Existing root SW must be unregistered");

  const subRes = await runAt("https://workbench.example/workbench/");
  assert.strictEqual(subRes.registerCalls.length, 1, "Non-root subpath may register with ./ scope");
  assert.strictEqual(subRes.registerCalls[0].opts && subRes.registerCalls[0].opts.scope, "./");
})();
"""
            proc = subprocess.run(
                [node_bin, "-e", script],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class BuddyHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def setUp(self) -> None:
        self.state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _raw_http(self, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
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

    def test_parse_client_principal_strict_claims_and_no_bare_fallback(self) -> None:
        now = 1_800_000_000.0
        app_guid = "-".join(["11111111", "2222", "3333", "4444", "555555555555"])  # noqa: FLY002

        def _b64(obj: object) -> str:
            return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")

        # Bare X-MS-CLIENT-PRINCIPAL-ID / -NAME must fail closed
        self.assertIsNone(
            buddy_server.parse_client_principal(
                {"X-MS-CLIENT-PRINCIPAL-ID": "oid-1", "X-MS-CLIENT-PRINCIPAL-NAME": "alice@contoso.com"},
                now_ts=now,
            )
        )

        # Invalid base64 / non-dict JSON / missing oid / missing or bad exp / future nbf -> None
        for bad_hdr in (
            "not-valid-base64!!!",
            _b64(["not", "a", "dict"]),
            _b64({"claims": [{"typ": "preferred_username", "val": "alice@contoso.com"}, {"typ": "exp", "val": str(int(now + 600))}]}),
            _b64({"claims": [{"typ": "oid", "val": "oid-1"}]}),
            _b64({"claims": [{"typ": "oid", "val": "oid-1"}, {"typ": "exp", "val": "NaN"}]}),
            _b64({"claims": [{"typ": "oid", "val": "oid-1"}, {"typ": "exp", "val": "inf"}]}),
            _b64({"claims": [{"typ": "oid", "val": "oid-1"}, {"typ": "exp", "val": str(int(now - 5))}]}),
            _b64({"claims": [{"typ": "oid", "val": "oid-1"}, {"typ": "exp", "val": str(int(now + 600))}, {"typ": "nbf", "val": str(int(now + 60))}]}),
        ):
            self.assertIsNone(
                buddy_server.parse_client_principal({"X-MS-CLIENT-PRINCIPAL": bad_hdr}, now_ts=now),
                f"Expected None for {bad_hdr}",
            )

        # Expected aud / iss / tid enforcement (both api://<guid> and bare <guid> accepted)
        valid_claims = [
            {"typ": "oid", "val": "oid-1"},
            {"typ": "preferred_username", "val": "alice@contoso.com"},
            {"typ": "aud", "val": app_guid},
            {"typ": "iss", "val": "https://login.microsoftonline.com/<tenant-id>/v2.0"},
            {"typ": "tid", "val": "contoso-tid"},
            {"typ": "exp", "val": str(int(now + 600))},
            {"typ": "nbf", "val": str(int(now - 10))},
        ]
        hdr = _b64({"claims": valid_claims})
        ok = buddy_server.parse_client_principal(
            {"X-MS-CLIENT-PRINCIPAL": hdr},
            expected_aud=f"api://{app_guid}",
            expected_iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
            expected_tid="contoso-tid",
            now_ts=now,
        )
        self.assertIsNotNone(ok)
        self.assertEqual(ok["oid"], "oid-1")
        self.assertEqual(ok["name"], "alice@contoso.com")

        # Mismatched aud / iss / tid fail closed
        self.assertIsNone(
            buddy_server.parse_client_principal(
                {"X-MS-CLIENT-PRINCIPAL": hdr},
                expected_aud="api://wrong-app",
                now_ts=now,
            )
        )
        self.assertIsNone(
            buddy_server.parse_client_principal(
                {"X-MS-CLIENT-PRINCIPAL": hdr},
                expected_iss="https://evil.example/v2.0",
                now_ts=now,
            )
        )
        self.assertIsNone(
            buddy_server.parse_client_principal(
                {"X-MS-CLIENT-PRINCIPAL": hdr},
                expected_tid="other-tid",
                now_ts=now,
            )
        )

    def test_post_framing_and_body_bounds(self) -> None:
        # Duplicate Content-Length -> 400
        st_dup_cl, _, _ = self._raw_http(
            b"POST /api/turns HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n"
            b"Content-Length: 2\r\n\r\n{}"
        )
        self.assertEqual(st_dup_cl, 400)

        # Duplicate Content-Type -> 400
        st_dup_ct, _, _ = self._raw_http(
            b"POST /api/turns HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n\r\n{}"
        )
        self.assertEqual(st_dup_ct, 400)

        # Transfer-Encoding: chunked -> 411 or 501
        st_te, _, _ = self._raw_http(
            b"POST /api/turns HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        )
        self.assertIn(st_te, (411, 501))

        # Negative / malformed Content-Length -> 400
        for bad_len in (b"-5", b"abc"):
            st_len, _, _ = self._raw_http(
                b"POST /api/turns HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Connection: close\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + bad_len + b"\r\n\r\n"
            )
            self.assertEqual(st_len, 400, bad_len)

        # > 131072 bytes -> 413
        st_413, _, _ = self._raw_http(
            b"POST /api/turns HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 131073\r\n\r\n"
        )
        self.assertEqual(st_413, 413)

        # Invalid UTF-8 -> 400
        st_utf8, _, _ = self._raw_http(
            b"POST /api/turns HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n\r\n\xff\xfe"
        )
        self.assertEqual(st_utf8, 400)

        # Non-dict JSON body -> 400
        st_arr, _, _ = self._raw_http(
            b"POST /api/turns HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 5\r\n\r\n[1,2]"
        )
        self.assertEqual(st_arr, 400)

    def test_static_404_missing_assets_gzip_etag_and_304(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            for missing_path in ("/assets/does-not-exist.css", "/icons/does-not-exist.png"):
                conn.request("GET", missing_path)
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 404, missing_path)
                self.assertEqual(json.loads(body.decode("utf-8")), {"error": "not-found"}, missing_path)

            conn.request("GET", "/app.js", headers={"Accept-Encoding": "gzip"})
            resp_js = conn.getresponse()
            js_gz = resp_js.read()
            self.assertEqual(resp_js.status, 200)
            self.assertEqual(resp_js.getheader("Content-Encoding"), "gzip")
            etag = resp_js.getheader("ETag")
            self.assertIsNotNone(etag)
            self.assertTrue(etag)
            self.assertIn("max-age=", resp_js.getheader("Cache-Control") or "")
            decompressed = gzip.decompress(js_gz)
            self.assertEqual(decompressed, (ROOT / "buddy/app/app.js").read_bytes())

            conn.request("GET", "/app.js", headers={"If-None-Match": etag})
            resp_304 = conn.getresponse()
            body_304 = resp_304.read()
            self.assertEqual(resp_304.status, 304)
            self.assertEqual(body_304, b"")
        finally:
            conn.close()

    def test_buddy_state_bounds_and_pruning(self) -> None:
        st = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True)
        for i in range(1100):
            st.start_turn(
                f"Which hosts were idle {i}?",
                "off",
                {"oid": "op-1", "name": "alice@contoso.com"},
                assistant_mode="buddy",
                idempotency_key=f"k-{i}",
            )
        self.assertLessEqual(len(st.turns), 1024)
        self.assertLessEqual(len(st.idempotency_turns), 2048)

        # Trip audit log bounded & stale timestamps pruned
        handler_cls = buddy_server.make_handler(st)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            st._trip_timestamps["stale-op"] = [time.monotonic() - 120.0]
            st.assistant_daily_spend_usd["1999-01-01:alice@contoso.com:buddy"] = 0.12
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            for _ in range(5):
                payload = json.dumps({"position": "halt-actions", "confirm": "halt-actions"}).encode("utf-8")
                conn.request("POST", "/api/switch/trip", body=payload, headers={"Content-Type": "application/json"})
                r = conn.getresponse()
                r.read()
                self.assertEqual(r.status, 200)
            conn.close()
            self.assertLessEqual(len(st.trip_audit_log), 500)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_buddy_ui_login_redirect_and_401_handling(self) -> None:
        html_text = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        self.assertIn('href="/.auth/login/aad?post_login_redirect_uri=/"', html_text)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

// 1. workbench.js: 401 on /api/status must suppress /api/artifacts/* and DEMO_ARTIFACTS rendering
const wbCode = fs.readFileSync("buddy/app/workbench.js", "utf8");
const postureRoot = { children: [], replaceChildren() { this.children = []; }, appendChild(c) { this.children.push(c); } };
const fetchedUrls = [];
let wbDomReady = null;
const noop = () => {};
const makeEl = () => ({
  hidden: false, textContent: "", value: "", dataset: {}, style: {}, open: false,
  classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
  setAttribute: noop, getAttribute: () => "", addEventListener: noop,
  querySelector: () => makeEl(), querySelectorAll: () => [],
  appendChild: noop, replaceChildren: noop, focus: noop, removeAttribute: noop,
});
const wbCtx = {
  URL, URLSearchParams, Set, Object, Array, Number, String, Boolean, Math, JSON,
  console, setTimeout, clearTimeout,
  HTMLButtonElement: { prototype: {} },
  HTMLDialogElement: { prototype: {} },
  window: {
    location: { href: "https://wb.example/", origin: "https://wb.example", pathname: "/", hostname: "wb.example", protocol: "https:", search: "", hash: "" },
    localStorage: { getItem: () => null, setItem: noop },
    history: { replaceState: noop },
    addEventListener: noop,
  },
  document: {
    documentElement: { setAttribute: noop, removeAttribute: noop },
    getElementById: (id) => (id === "wb-posture-body" ? postureRoot : makeEl()),
    querySelectorAll: () => [],
    createElement: () => makeEl(),
    createTextNode: (t) => ({ textContent: t }),
    addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") wbDomReady = fn; },
  },
  fetch: async (url) => {
    fetchedUrls.push(url);
    return { ok: false, status: 401, json: async () => ({ error: "unauthenticated" }) };
  },
};
wbCtx.window.window = wbCtx.window;
vm.runInNewContext(wbCode, wbCtx);

(async () => {
  await wbDomReady();
  assert.deepStrictEqual(fetchedUrls, ["/api/status"], "Must not call /api/artifacts/posture after 401");
  assert.strictEqual(postureRoot.children.length, 0, "Must not render DEMO_ARTIFACTS after 401");

  // 2. app.js: tripKillSwitch 401 routes to #screen-signin instead of #screen-halted
  const appCode = fs.readFileSync("buddy/app/app.js", "utf8");
  const screens = {
    "screen-chat": { hidden: true },
    "screen-status": { hidden: true },
    "screen-settings": { hidden: true },
    "screen-halted": { hidden: true },
    "screen-signin": { hidden: true },
    "signin-draft-note": { hidden: true, textContent: "" },
  };
  let clickHandler = null;
  let appDomReady = null;
  const appCtx = {
    URL, URLSearchParams, Set, Object, Array, Number, String, Boolean, Math, JSON,
    console, setTimeout, clearTimeout,
    CustomEvent: function CustomEvent(n, d) { this.type = n; this.detail = d; },
    navigator: { onLine: true },
    window: {
      location: { href: "https://wb.example/", origin: "https://wb.example", pathname: "/", protocol: "https:", search: "", hash: "" },
      localStorage: { getItem: () => null, setItem: noop },
      matchMedia: () => ({ matches: false, addEventListener: noop }),
      setTimeout: () => 0, clearTimeout: noop, addEventListener: noop, dispatchEvent: noop, innerWidth: 1280,
    },
    document: {
      hidden: false,
      documentElement: { setAttribute: noop, removeAttribute: noop },
      body: makeEl(),
      createElement: () => makeEl(),
      createTextNode: (t) => ({ textContent: t }),
      getElementById: (id) => {
        if (screens[id]) return screens[id];
        if (id === "confirm-trip-btn") return { ...makeEl(), addEventListener: (ev, fn) => { if (ev === "click") clickHandler = fn; } };
        if (id === "trip-target-select") return { ...makeEl(), value: "halt-actions" };
        if (id === "trip-confirm-input") return { ...makeEl(), value: "halt-actions" };
        return makeEl();
      },
      querySelector: () => makeEl(),
      querySelectorAll: () => [],
      addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") appDomReady = fn; },
    },
    fetch: async (url) => {
      if (url === "/api/switch/trip") return { ok: false, status: 401, json: async () => ({ error: "unauthenticated" }) };
      return { ok: false, status: 401, json: async () => ({ error: "unauthenticated" }) };
    },
    AVD_BUDDY_FIXTURES: null,
  };
  appCtx.window.window = appCtx.window;
  vm.runInNewContext(appCode, appCtx);
  appDomReady();
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(typeof clickHandler, "function", "confirm-trip-btn click handler must be wired");
  screens["screen-signin"].hidden = true;
  screens["screen-halted"].hidden = true;
  await clickHandler();
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(screens["screen-signin"].hidden, false, "401 on tripKillSwitch must show sign-in screen");
  assert.strictEqual(screens["screen-halted"].hidden, true, "401 on tripKillSwitch must not show halted screen");
})();
"""
        proc = subprocess.run(
            [node_bin, "-e", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TranscriptStoreRedactionParityTests(unittest.TestCase):
    def test_redact_text_matches_remediate_patterns(self) -> None:
        from buddy import transcript_store

        sas_url = "https://example.blob.core.windows.net/c?sv=" + "2022-11-02&sig=abc123"
        red_sas = transcript_store.redact_text(sas_url)
        self.assertNotIn("sig=", red_sas)
        self.assertNotIn("sv=", red_sas)
        self.assertIn("<sas-token>", red_sas)

        sk_key = "sk-" + "x" * 20
        akia_key = "AKIA" + "0" * 16
        self.assertEqual(transcript_store.redact_text(f"k={sk_key}"), "k=<api-key>")
        self.assertEqual(transcript_store.redact_text(f"k={akia_key}"), "k=<api-key>")

        self.assertEqual(
            transcript_store.redact_text("tenant contoso.onmicrosoft.com"),
            "tenant <tenant-domain>",
        )
        self.assertEqual(
            transcript_store.redact_text("user alice@contoso.onmicrosoft.com"),
            "user <operator>",
        )
        self.assertEqual(
            transcript_store.redact_text(r"share \\fileserver\profiles"),
            "share <unc-path>",
        )


if __name__ == "__main__":
    unittest.main()
