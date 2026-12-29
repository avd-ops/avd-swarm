# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""AVD Workbench Phase 1 tests covering all P1-tagged rows of docs/workbench-spec.md section 10."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request
from html.parser import HTMLParser
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import assistant_router
import local_bridge
import server as buddy_server
import voice_check
from avd_swarm_mcp import contracts, egress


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


class WorkbenchPhase1StaticTests(unittest.TestCase):
    def test_p1_manifest_notice_devmode_and_breakpoints(self) -> None:
        manifest = json.loads((ROOT / "buddy/app/manifest.webmanifest").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "AVD Workbench")
        self.assertEqual(manifest["short_name"], "Workbench")

        html = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        self.assertIn("wb-notice-bar warn", html)
        self.assertIn("Personal research project", html)
        self.assertIn('id="command-palette"', html)
        self.assertIn('closedby="any"', html)
        self.assertNotIn('role="dialog"', html)
        self.assertNotIn('aria-modal=', html)
        self.assertIn('id="tab-posture"', html)
        self.assertIn('id="tab-plan"', html)
        self.assertIn('id="tab-evidence"', html)
        self.assertIn('id="zero-token-toggle"', html)

        css = (ROOT / "buddy/app/app.css").read_text(encoding="utf-8")
        css_nc = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", css_nc), "Raw hex found in app.css")
        for bp in ("767px", "768px", "1024px", "1200px"):
            self.assertIn(bp, css)

    def test_p1_zero_innerhtml_and_js_budget(self) -> None:
        app_dir = ROOT / "buddy/app"
        for rel in ("app.js", "workbench.js", "fixtures.js", "sw.js"):
            text = (app_dir / rel).read_text(encoding="utf-8")
            # Strip line and block comments before checking for Trusted Types sinks
            code_only = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
            code_only = re.sub(r"//.*", "", code_only)
            self.assertNotIn("innerHTML", code_only, f"innerHTML forbidden under Trusted Types ({rel})")
            self.assertNotIn("outerHTML", code_only, f"outerHTML forbidden under Trusted Types ({rel})")
            self.assertNotIn("eval(", code_only, f"eval forbidden ({rel})")

        def gz_bytes(paths: list[Path]) -> int:
            return sum(len(gzip.compress(p.read_bytes(), mtime=0)) for p in paths)

        zone_b_js_gz = gz_bytes([
            app_dir / "app.js",
            app_dir / "workbench.js",
            app_dir / "fixtures.js",
            app_dir / "assets/theme.js",
        ])
        self.assertLessEqual(zone_b_js_gz, 80 * 1024, f"Zone B initial JS {zone_b_js_gz} > 81920 B")

        zone_a_js_gz = gz_bytes([
            app_dir / "deploy/deploy-theme.js",
            app_dir / "deploy/deploy-data.js",
            app_dir / "deploy/deploy-core.js",
            app_dir / "deploy/deploy-page.js",
            app_dir / "assets/engine/core.js",
            app_dir / "assets/engine/blocks.js",
            app_dir / "assets/engine/runin.js",
            app_dir / "assets/engine/statelines.js",
            app_dir / "assets/engine/redact.js",
        ])
        self.assertLessEqual(zone_a_js_gz, 96 * 1024, f"Zone A initial JS {zone_a_js_gz} > 98304 B")

        combined_paths = [
            *(
                app_dir / rel
                for rel in (
                    "index.html",
                    "app.css",
                    "app.js",
                    "workbench.js",
                    "fixtures.js",
                    "manifest.webmanifest",
                    "assets/avd-ops.css",
                    "assets/avd-ops-portal.css",
                    "assets/avd-ops-shell.css",
                    "assets/adopter-palettes.css",
                    "assets/theme.js",
                    "assets/brand/favicon.svg",
                    "assets/brand/mark.svg",
                    "assets/fonts/inter-latin-400-normal.woff2",
                    "assets/fonts/inter-latin-600-normal.woff2",
                    "assets/fonts/schibsted-grotesk-latin-600-normal.woff2",
                    "assets/fonts/ibm-plex-mono-latin-400-normal.woff2",
                )
            ),
            *(p for p in sorted((app_dir / "deploy").iterdir()) if p.is_file() and p.name != "vendor-manifest.json"),
            *(p for p in sorted((app_dir / "assets/engine").iterdir()) if p.is_file()),
        ]
        combined_gz = gz_bytes(combined_paths)
        self.assertLessEqual(combined_gz, 400 * 1024, f"Combined transfer {combined_gz} > 409600 B")

        wb_js = (app_dir / "workbench.js").read_text(encoding="utf-8")
        self.assertIn('rel = "noopener noreferrer nofollow"', wb_js)
        self.assertIn('u.protocol !== "https:"', wb_js)
        self.assertIn("history.replaceState", wb_js)

    def test_p1_sri_integrity_hashes_and_deploy_manifest(self) -> None:
        app_dir = ROOT / "buddy/app"

        class _SriParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.assets: list[tuple[str, str, str | None]] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                t = tag.lower()
                am = {k.lower(): v for k, v in attrs}
                if t == "script" and am.get("src"):
                    self.assets.append(("script", am["src"] or "", am.get("integrity")))
                elif t == "link" and (am.get("rel") or "").lower() == "stylesheet" and am.get("href"):
                    self.assets.append(("stylesheet", am["href"] or "", am.get("integrity")))

        parser = _SriParser()
        parser.feed((app_dir / "index.html").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(parser.assets), 8)
        for kind, ref, integrity in parser.assets:
            self.assertIsNotNone(integrity, f"Missing SRI integrity on {kind} {ref}")
            self.assertTrue((integrity or "").startswith("sha384-"), f"Expected sha384 SRI on {ref}, got {integrity}")
            rel_path = ref.split("?", 1)[0].split("#", 1)[0]
            disk_path = app_dir / rel_path
            self.assertTrue(disk_path.is_file(), f"SRI asset missing on disk: {rel_path}")
            expected = "sha384-" + base64.b64encode(hashlib.sha384(disk_path.read_bytes()).digest()).decode("ascii")
            self.assertEqual(integrity, expected, f"SRI hash mismatch for {ref}")

        # Verify buddy/app/deploy/ classic scripts and vendor-manifest.json integrity
        deploy_html = (app_dir / "deploy/index.html").read_text(encoding="utf-8")
        deploy_parser = _SriParser()
        deploy_parser.feed(deploy_html)
        self.assertGreaterEqual(len(deploy_parser.assets), 7)
        self.assertNotIn('type="module"', deploy_html.lower())
        vendor_manifest = json.loads((app_dir / "deploy/vendor-manifest.json").read_text(encoding="utf-8"))
        for rel, entry in vendor_manifest["files"].items():
            actual_sha = hashlib.sha256((app_dir / rel).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, entry["vendoredSha256"], f"vendor-manifest SHA mismatch for {rel}")

    def test_p1_zero_ui_write_affordances(self) -> None:
        app_dir = ROOT / "buddy/app"
        wb_html = (app_dir / "index.html").read_text(encoding="utf-8")
        deploy_html = (app_dir / "deploy/index.html").read_text(encoding="utf-8")
        wb_js = (app_dir / "workbench.js").read_text(encoding="utf-8")
        app_js = (app_dir / "app.js").read_text(encoding="utf-8")

        for forbidden in (
            "/api/switch/reset",
            "approve_plan",
            "apply_plan",
            "l1_contain",
            "Approve plan",
            "Apply plan",
            "Reset kill switch",
        ):
            self.assertNotIn(forbidden, wb_html)
            self.assertNotIn(forbidden, deploy_html)
            self.assertNotIn(forbidden, wb_js)
            self.assertNotIn(forbidden, app_js)

        self.assertIn("zero write path in UI", wb_html)
        self.assertIn("AVD Assistant never approves changes inside the app", app_js)
        self.assertIn('id="confirm-trip-btn"', wb_html)
        self.assertNotIn('id="reset-switch-btn"', wb_html)
        self.assertIn('u.hostname !== "github.com"', wb_js)
        self.assertIn('!u.pathname.startsWith("/avd-ops/")', wb_js)

    def test_p1_f1_and_f4_guards(self) -> None:
        # F1: SHA-256 snippet allowlist (fail-closed default) + control/quote/bidi rejection
        allowlist = assistant_router.load_snippet_allowlist(ROOT)
        self.assertIsInstance(allowlist, set)
        sample_cmd = "Get-AzWvdHostPool -ResourceGroupName rg-avd"
        sample_sha = hashlib.sha256(sample_cmd.encode("utf-8")).hexdigest()
        unverified_blocks = assistant_router.format_code_blocks([sample_cmd], allowlist)
        if sample_sha not in allowlist:
            self.assertFalse(unverified_blocks[0]["copyable"])
            self.assertTrue(unverified_blocks[0]["unverified"])
        verified_blocks = assistant_router.format_code_blocks([sample_cmd], {sample_sha})
        self.assertTrue(verified_blocks[0]["copyable"])
        self.assertFalse(verified_blocks[0]["unverified"])

        ok_res = egress.verify_f1_snippet(sample_cmd, sample_sha, {sample_sha})
        self.assertTrue(ok_res["verified"])
        self.assertTrue(ok_res["copyAllowed"])
        self.assertEqual(ok_res["renderedSha256"], sample_sha)
        denied_res = egress.verify_f1_snippet(sample_cmd, sample_sha, set())
        self.assertFalse(denied_res["verified"])
        self.assertFalse(denied_res["copyAllowed"])
        for bad_cmd in (
            "echo 'injected'",
            "echo line1\nline2",
            "echo \u202ebidi",
            "echo \u200bzero",
        ):
            with self.assertRaises(ValueError):
                egress.verify_f1_snippet(bad_cmd, sample_sha, {sample_sha})

        # F4: NFKC + case-folded verdict-phrase guard + voice_check + client aside suppression
        phrases = egress.load_verdict_phrases(ROOT)
        self.assertTrue(phrases, "Expected verdict_phrases in governance/buddy-voice.yml")
        guarded = egress.apply_f4_guard("This plan is \uff33\uff41\uff46\uff45 to approve.", phrases)
        self.assertIn("[verdict-withheld]", guarded)

        import yaml

        voice_cfg = yaml.safe_load((ROOT / "governance/buddy-voice.yml").read_text(encoding="utf-8"))
        self.assertTrue(voice_check.get_verdict_findings("Safe to approve now.", voice_cfg))
        self.assertEqual(
            voice_check.check_reply(
                voice_check.Turn(assistant_mode="buddy", events={"plan-shown"}),
                "Nice work.",
                voice_cfg,
            ),
            ["aside-in-hard-steady"],
        )
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn('resolvedMode === "hard-steady"', app_js)
        self.assertIn(r"\/subscriptions\/", app_js)
        self.assertIn("[0-9a-f]{32}", app_js)

    def test_p1_browser_gate_script_syntax_valid(self) -> None:
        gate_script = ROOT / "scripts/workbench_browser_gate.mjs"
        self.assertTrue(gate_script.is_file(), "Missing scripts/workbench_browser_gate.mjs")
        if shutil.which("node"):
            res = subprocess.run(
                ["node", "--check", str(gate_script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_ds_v31_theme_lock_and_palettes(self) -> None:
        import hashlib

        lock_path = ROOT / "buddy/app/assets/design-system.lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        self.assertEqual(lock["tag"], "ds-v3.1.0")
        self.assertEqual(lock["commit"], "680791f1a1dcfab38ab6621f3b022232a7e84302")
        for rel, expected_sha in lock["files"].items():
            asset = ROOT / "buddy/app/assets" / rel
            self.assertTrue(asset.is_file(), f"Missing vendored asset {rel}")
            actual_sha = hashlib.sha256(asset.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"SHA mismatch for {rel}")

        palettes_css = (ROOT / "buddy/app/assets/adopter-palettes.css").read_text(encoding="utf-8")
        for pal in ("cobalt", "slate", "forest", "amber"):
            self.assertIn(f'[data-palette="{pal}"]', palettes_css)
        for font in ("grotesk-inter", "grotesk-plex", "system-sans", "editorial-serif", "grotesk-sans"):
            self.assertIn(f'[data-font="{font}"]', palettes_css)

        html = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        self.assertIn("assets/adopter-palettes.css", html)
        self.assertIn('id="setting-palette"', html)
        self.assertIn('id="setting-font"', html)
        self.assertIn("prignano.ai", html)

    def test_option_a_header_icon_tools_and_mobile_only_menu(self) -> None:
        html = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        self.assertIn("wb-top-tools", html)
        self.assertIn('id="wb-rail-toggle"', html)
        self.assertIn('id="wb-settings-btn"', html)
        self.assertIn('id="menu-devmode-btn"', html)
        self.assertIn("wb-mobile-only", html)
        self.assertIn('data-cmd="nav:settings"', html)
        self.assertNotIn('<a href="deploy/" class="menu-item">', html)

        css = (ROOT / "buddy/app/app.css").read_text(encoding="utf-8")
        self.assertIn(".wb-icon-btn", css)
        self.assertIn(".wb-mobile-only", css)
        self.assertIn('html[data-dev="on"] .dev-id', css)
        css_nc = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", css_nc), "Raw hex found in app.css")

        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn('ev.key !== "Escape"', app_js)
        self.assertNotIn("menuDevBtn.textContent", app_js)
        self.assertIn('brandBtn.addEventListener("click", () => showScreen("chat"))', app_js)

    def test_hardened_dockerfile_and_bicep_invariants(self) -> None:
        dockerfile = (ROOT / "buddy/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM gcr.io/distroless/python3-debian13:nonroot", dockerfile)
        self.assertIn("USER nonroot", dockerfile)
        self.assertIn("chmod -R a-w /app", dockerfile)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)
        self.assertIn("/healthz", dockerfile)

        bicep = (ROOT / "templates/buddy/main.bicep").read_text(encoding="utf-8")
        self.assertNotIn("codeload.github.com", bicep)
        self.assertNotIn("pip install", bicep)
        self.assertIn("'/healthz'", bicep)
        self.assertIn("name: 'BUDDY_ENFORCE_CSRF'", bicep)
        self.assertIn("type: 'Liveness'", bicep)
        self.assertIn("type: 'Readiness'", bicep)


class WorkbenchPhase1ServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True, enforce_csrf=True)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.schemas = contracts.ArtifactSchemaRegistry(ROOT)

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def test_p1_csp_level3_auth_me_blocked_and_logout_clears_site_data(self) -> None:
        status, hdrs, raw = _http_req(self.base_url, "/api/status")
        self.assertEqual(status, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("require-trusted-types-for 'script'", csp)
        self.assertIn("trusted-types default", csp)
        self.assertNotIn("data:", csp)
        self.assertEqual(hdrs.get("permissions-policy"), "camera=(), microphone=(), geolocation=()")
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        data = json.loads(raw.decode("utf-8"))
        self.assertIn("bindingCap", data)
        csrf = data["csrfToken"]

        # /.auth/me blocked (tokenStore: false)
        st_me, hdrs_me, _ = _http_req(self.base_url, "/.auth/me")
        self.assertEqual(st_me, 403)
        self.assertEqual(hdrs_me.get("cache-control"), "no-store")

        # GET /api/logout refused (POST-only)
        st_get_lo, _, _ = _http_req(self.base_url, "/api/logout")
        self.assertEqual(st_get_lo, 405)

        # POST /api/logout returns Clear-Site-Data header
        st_lo, hdrs_lo, _ = _http_req(
            self.base_url,
            "/api/logout",
            method="POST",
            body={},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf},
        )
        self.assertEqual(st_lo, 200)
        self.assertIn('"cache"', hdrs_lo.get("clear-site-data", ""))
        self.assertIn('"storage"', hdrs_lo.get("clear-site-data", ""))

    def test_p1_csrf_and_origin_enforcement(self) -> None:
        _, _, raw = _http_req(self.base_url, "/api/status")
        csrf = json.loads(raw.decode("utf-8"))["csrfToken"]

        # Missing Origin -> 403
        st1, _, _ = _http_req(self.base_url, "/api/turns", method="POST", body={"question": "/assess", "mode": "chief_of_staff", "idempotencyKey": "c1"}, headers={"X-AVD-CSRF": csrf})
        self.assertEqual(st1, 403)

        # Origin: null -> 403
        st2, _, _ = _http_req(self.base_url, "/api/turns", method="POST", body={"question": "/assess", "mode": "chief_of_staff", "idempotencyKey": "c2"}, headers={"Origin": "null", "X-AVD-CSRF": csrf})
        self.assertEqual(st2, 403)

        # Cross-origin -> 403
        st3, _, _ = _http_req(self.base_url, "/api/turns", method="POST", body={"question": "/assess", "mode": "chief_of_staff", "idempotencyKey": "c3"}, headers={"Origin": "https://evil.example", "X-AVD-CSRF": csrf})
        self.assertEqual(st3, 403)

        # Bad CSRF token -> 403
        st4, _, _ = _http_req(self.base_url, "/api/turns", method="POST", body={"question": "/assess", "mode": "chief_of_staff", "idempotencyKey": "c4"}, headers={"Origin": self.base_url, "X-AVD-CSRF": "bad"})
        self.assertEqual(st4, 403)

        # Valid Origin + CSRF + slash command -> 200, 0 tokens, artifactTab=posture
        st5, _, r5 = _http_req(self.base_url, "/api/turns", method="POST", body={"question": "/assess", "mode": "chief_of_staff", "idempotencyKey": "c5"}, headers={"Origin": self.base_url, "X-AVD-CSRF": csrf})
        self.assertEqual(st5, 200)
        turn = json.loads(r5.decode("utf-8"))["turn"]
        self.assertEqual(turn["tokenCost"], 0)
        self.assertEqual(turn["artifactTab"], "posture")

    def test_p1_slash_command_tab_routing_matches_artifact_tabs(self) -> None:
        _, _, raw = _http_req(self.base_url, "/api/status")
        csrf = json.loads(raw.decode("utf-8"))["csrfToken"]

        expected_tabs = {
            "/assess": "posture",
            "/triage": "posture",
            "/budget": "posture",
            "/rightsize": "placement",
            "/cost": "placement",
            "/place": "placement",
            "/deploy": "deploy",
            "/benchmark": "benchmark",
            "/optimize": "benchmark",
            "/redteam": "plan",
            "/why": "evidence",
            "/halt": "plan",
        }
        for idx, (cmd, expected_tab) in enumerate(expected_tabs.items()):
            st, _, resp = _http_req(
                self.base_url,
                "/api/turns",
                method="POST",
                body={"question": f"{cmd} check", "mode": "chief_of_staff", "idempotencyKey": f"slash-{idx}"},
                headers={"Origin": self.base_url, "X-AVD-CSRF": csrf},
            )
            self.assertEqual(st, 200, cmd)
            turn = json.loads(resp.decode("utf-8"))["turn"]
            self.assertEqual(turn["tokenCost"], 0, cmd)
            self.assertEqual(turn["artifactTab"], expected_tab, cmd)
        # /halt mutates switch_position so subsequent turns return 409.
        self.assertEqual(self.state.switch_position, "halt-agents")
        st_halted, _, _ = _http_req(
            self.base_url,
            "/api/turns",
            method="POST",
            body={"question": "/assess after halt", "idempotencyKey": "slash-after-halt"},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf},
        )
        self.assertEqual(st_halted, 409)

    def test_p1_artifacts_validate_against_executable_schemas(self) -> None:
        for kind, expected_ver in (
            ("posture", "estate-posture/v1"),
            ("plan", "plan-gate-inspector/v1"),
            ("evidence", "evidence-console/v1"),
        ):
            st, hdrs, raw = _http_req(self.base_url, f"/api/artifacts/{kind}")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            env = json.loads(raw.decode("utf-8"))
            self.assertEqual(env["schemaVersion"], expected_ver)
            self.assertTrue(env["_untrusted"])
            self.schemas.validate_envelope(env)
            if kind == "plan":
                self.assertRegex(env["payload"]["fullPlanHash64"], r"^[0-9a-f]{64}$")
                self.assertTrue(env["payload"]["approvalRoute"].startswith("https://github.com/avd-ops/"))

    def test_healthz_unauthenticated_and_under_halt_all(self) -> None:
        self.state.require_easy_auth = True
        self.state.switch_position = "halt-all"
        st, hdrs, raw = _http_req(self.base_url, "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data, {"ok": True, "service": "avd-workbench"})


class WorkbenchTier1LoopbackBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.vault = Path(self._tmp.name) / "vault"
        self.vault.mkdir()
        (self.vault / "note.json").write_text('{"ok":true}', encoding="utf-8")
        self.httpd, self.bridge = local_bridge.start_loopback_server(vault_dir=self.vault, byo_llm_enabled=False)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def test_p1_tier1_host_origin_cors_token_exchange_and_byo_off(self) -> None:
        # 1. Host: localhost rejected (403)
        st_host, _, _ = _http_req(self.base_url, "/api/status", headers={"Host": f"localhost:{self.port}"})
        self.assertEqual(st_host, 403)

        # 2. Query-string ?token= rejected (400)
        st_qs, _, _ = _http_req(self.base_url, "/api/status?token=abc")
        self.assertEqual(st_qs, 400)

        # 3. CORS OPTIONS rejected (403) with zero Access-Control-* headers
        st_opt, hdrs_opt, _ = _http_req(self.base_url, "/api/status", method="OPTIONS", headers={"Origin": "https://evil.example"})
        self.assertEqual(st_opt, 403)
        self.assertFalse(any(k.startswith("access-control-") for k in hdrs_opt))

        # 4. Unauthenticated /api/status returns 401
        st_unauth, _, _ = _http_req(self.base_url, "/api/status")
        self.assertEqual(st_unauth, 401)

        # 5. Exchange single-use fragment token -> HttpOnly; SameSite=Strict cookie + CSRF
        st_ex, hdrs_ex, raw_ex = _http_req(
            self.base_url,
            "/api/local/exchange",
            method="POST",
            body={},
            headers={"Origin": self.base_url, "X-AVD-Bootstrap-Token": self.bridge.bootstrap_token},
        )
        self.assertEqual(st_ex, 200)
        set_cookie = hdrs_ex.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        cookie_pair = set_cookie.split(";", 1)[0]
        csrf = json.loads(raw_ex.decode("utf-8"))["csrfToken"]

        # 6. Replay of single-use token refused (403)
        st_replay, _, _ = _http_req(
            self.base_url,
            "/api/local/exchange",
            method="POST",
            body={},
            headers={"Origin": self.base_url, "X-AVD-Bootstrap-Token": self.bridge.bootstrap_token},
        )
        self.assertEqual(st_replay, 403)

        # 7. Confined vault read works for valid file, refuses traversal and raw packages
        st_vok, _, _ = _http_req(self.base_url, "/api/local/vault/note.json", headers={"Cookie": cookie_pair})
        self.assertEqual(st_vok, 200)
        st_vbad, _, _ = _http_req(self.base_url, "/api/local/vault/current-state-package.zip", headers={"Cookie": cookie_pair})
        self.assertEqual(st_vbad, 403)

        # 8. BYO-LLM defaults OFF (403)
        st_byo, _, _ = _http_req(
            self.base_url,
            "/api/local/byo-check",
            method="POST",
            body={"summary": "hello"},
            headers={"Origin": self.base_url, "Cookie": cookie_pair, "X-AVD-CSRF": csrf},
        )
        self.assertEqual(st_byo, 403)

        # 9. When opted in with OS env key, scrubs secrets and filters non-allowlisted fields
        with mock.patch.dict(os.environ, {"AVD_WORKBENCH_BYO_API_KEY": "test-key-placeholder"}):
            res = local_bridge.evaluate_byo_llm_egress(
                {"summary": "host 10.1.2.3 DefaultEndpointsProtocol=https;AccountKey=abc", "secretField": "drop-me"},
                enabled=True,
            )
        self.assertNotIn("secretField", res["filteredPayload"])
        self.assertNotIn("10.1.2.3", res["filteredPayload"]["summary"])
        self.assertNotIn("AccountKey=abc", res["filteredPayload"]["summary"])

    def test_p1_tier1_expired_bootstrap_token_rejected(self) -> None:
        now = [100.0]
        b = local_bridge.LocalBridgeState(port=55555, bootstrap_ttl_s=60.0, now_fn=lambda: now[0])
        now[0] = 161.0
        ok, err = b.exchange_bootstrap_token(b.bootstrap_token)
        self.assertFalse(ok)
        self.assertEqual(err, "bootstrap-token-expired")


if __name__ == "__main__":
    unittest.main()
