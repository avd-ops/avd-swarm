# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""AVD Workbench Phase 1 tests covering all P1-tagged rows of docs/workbench-spec.md section 10."""

from __future__ import annotations

import gzip
import json
import os
import re
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import local_bridge
import server as buddy_server
from avd_swarm_mcp import contracts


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
        total_gz = 0
        for rel in ("app.js", "workbench.js", "fixtures.js", "sw.js"):
            text = (ROOT / "buddy/app" / rel).read_text(encoding="utf-8")
            # Strip line and block comments before checking for Trusted Types sinks
            code_only = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
            code_only = re.sub(r"//.*", "", code_only)
            self.assertNotIn("innerHTML", code_only, f"innerHTML forbidden under Trusted Types ({rel})")
            self.assertNotIn("outerHTML", code_only, f"outerHTML forbidden under Trusted Types ({rel})")
            self.assertNotIn("eval(", code_only, f"eval forbidden ({rel})")
            total_gz += len(gzip.compress(text.encode("utf-8")))
        self.assertLessEqual(total_gz, 60 * 1024)

        wb_js = (ROOT / "buddy/app/workbench.js").read_text(encoding="utf-8")
        self.assertIn('rel = "noopener noreferrer nofollow"', wb_js)
        self.assertIn('u.protocol !== "https:"', wb_js)
        self.assertIn("history.replaceState", wb_js)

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
            "/cost": "posture",
            "/deploy": "deploy",
            "/benchmark": "benchmark",
            "/optimize": "benchmark",
            "/redteam": "plan",
            "/halt": "plan",
            "/why": "evidence",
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
