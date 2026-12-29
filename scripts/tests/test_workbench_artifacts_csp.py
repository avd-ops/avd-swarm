#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Track B tests: Two-artifact packaging (SWA + classic-script file:// ZIP) and per-route HTTP CSP."""

from __future__ import annotations

import ast
import base64
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
import urllib.error
import urllib.request
import zipfile
from html.parser import HTMLParser
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_artifacts
import build_buddy_icons
import server as buddy_server


def _http_req(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: bytes | dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    req_headers = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(base_url + path, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
        finally:
            err.close()


class _HtmlLinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: list[str] = []
        self.module_scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "script":
            self._in_script = True
            self._chunks = []
            if attr_map.get("type", "").strip().lower() == "module":
                self.module_scripts.append(attr_map.get("src", "<inline>"))
            if "src" in attr_map:
                self.refs.append(attr_map["src"])
        elif tag_l in ("link", "img", "a"):
            key = "src" if tag_l == "img" else "href"
            if key in attr_map:
                self.refs.append(attr_map[key])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            body = "".join(self._chunks).strip()
            if body:
                self.inline_scripts.append(body)
            self._in_script = False
            self._chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._chunks.append(data)


class ArtifactContractUnitTests(unittest.TestCase):
    def test_csp_constants_single_source_of_truth(self) -> None:
        self.assertEqual(buddy_server.CSP_HEADER, build_artifacts.CSP_HEADER)
        self.assertEqual(buddy_server.DEPLOY_CSP_HEADER, build_artifacts.DEPLOY_CSP_HEADER)
        self.assertEqual(buddy_server.REFERRER_POLICY, build_artifacts.REFERRER_POLICY)
        self.assertIn("connect-src 'none'", build_artifacts.DEPLOY_CSP_HEADER)
        self.assertIn("frame-ancestors 'none'", build_artifacts.DEPLOY_CSP_HEADER)
        self.assertIn("form-action 'none'", build_artifacts.DEPLOY_CSP_HEADER)
        self.assertEqual(
            build_artifacts.DEPLOY_CSP_HEADER,
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'none'; object-src 'none'",
        )
        self.assertIn("connect-src 'self'", build_artifacts.CSP_HEADER)
        self.assertIn("require-trusted-types-for 'script'", build_artifacts.CSP_HEADER)
        self.assertIn("trusted-types default", build_artifacts.CSP_HEADER)

    def test_build_artifacts_stdlib_only_and_requires_out_flag(self) -> None:
        tree = ast.parse((ROOT / "buddy/build_artifacts.py").read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        allowed_local = {"build_buddy_icons"}
        non_stdlib = imported - sys.stdlib_module_names - allowed_local
        self.assertEqual(non_stdlib, set(), f"Non-stdlib imports found: {non_stdlib}")

        proc = subprocess.run(
            [sys.executable, str(ROOT / "buddy/build_artifacts.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--out", proc.stderr)

    def test_rewrite_offline_html_rewrites_assets_and_links(self) -> None:
        sample = (
            '<link rel="stylesheet" href="../assets/avd-ops.css" integrity="sha384-abc" crossorigin="anonymous">'
            '<nav><a href="../">Workbench</a><a href="../portal/">Assess</a><a href="./" aria-current="true">Deploy</a></nav>'
            '<a href="../interrogate/">Interrogate</a>'
            '<p><a href="federalavd-deploy-offline.zip" download="federalavd-deploy-offline.zip">download the offline archive (.zip)</a></p>'
            '<a class="btnlink secondary" href="federalavd-deploy-offline.zip" download="federalavd-deploy-offline.zip">Download offline archive (.zip)</a>'
            '<a class="btnlink secondary" href="avd-assess-offline.zip" download="avd-assess-offline.zip">Download offline archive (.zip)</a>'
            '<a class="btnlink secondary" href="avd-status-offline.zip" download="avd-status-offline.zip">Download offline archive (.zip)</a>'
            '<script defer src="../assets/engine/core.js" integrity="sha384-def" crossorigin="anonymous"></script>'
        )
        rewritten = build_artifacts.rewrite_offline_html(sample)
        self.assertNotIn("../assets/", rewritten)
        self.assertNotIn("integrity=", rewritten)
        self.assertNotIn("crossorigin", rewritten)
        self.assertIn('href="assets/avd-ops.css"', rewritten)
        self.assertIn('defer src="assets/engine/core.js"', rewritten)
        self.assertIn('href="https://avd-ops.app/workbench/"', rewritten)
        self.assertIn('href="https://avd-ops.app/assess/"', rewritten)
        self.assertIn('href="https://avd-ops.app/interrogate/"', rewritten)
        self.assertIn('href="index.html"', rewritten)
        self.assertNotIn("federalavd-deploy-offline.zip", rewritten)
        self.assertNotIn("avd-assess-offline.zip", rewritten)
        self.assertNotIn("avd-status-offline.zip", rewritten)

    def test_root_sw_disabled_and_deploy_has_no_sw(self) -> None:
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn("DISABLE_ROOT_SW_V1 = true", app_js)
        self.assertIn("unregisterRootServiceWorkers", app_js)
        deploy_index = ROOT / "buddy/app/deploy/index.html"
        self.assertTrue(deploy_index.is_file(), f"Missing {deploy_index}")
        self.assertNotIn("sw.js", deploy_index.read_text(encoding="utf-8"))


class TwoArtifactPackagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def test_build_artifacts_cli_produces_verified_swa_and_offline_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "buddy/build_artifacts.py"),
                    "--out",
                    str(out_dir),
                    "--verify",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(Path(report["outDir"]), out_dir.resolve())

            swa_dir = out_dir / "swa"
            swa_cfg_path = swa_dir / "staticwebapp.config.json"
            swa_manifest_path = swa_dir / "deploy-manifest.json"
            swa_zip_path = swa_dir / "deploy" / "federalavd-deploy-offline.zip"
            offline_zip_path = out_dir / "federalavd-deploy-offline.zip"

            self.assertTrue(swa_cfg_path.is_file())
            self.assertTrue(swa_manifest_path.is_file())
            self.assertTrue(swa_zip_path.is_file())
            self.assertTrue(offline_zip_path.is_file())

            # Verify /.auth/me 403 and Zone A routes precede Zone B /* in staticwebapp.config.json
            swa_cfg = json.loads(swa_cfg_path.read_text(encoding="utf-8"))
            route_names = [r["route"] for r in swa_cfg["routes"]]
            for required_route in ("/.auth/me", "/.auth/me/*", "/deploy", "/deploy/*", "/assess", "/assess/*", "/status", "/status/*", "/*"):
                self.assertIn(required_route, route_names)
                if required_route != "/*":
                    self.assertLess(route_names.index(required_route), route_names.index("/*"))

            by_route = {r["route"]: r for r in swa_cfg["routes"]}
            for auth_me in ("/.auth/me", "/.auth/me/*"):
                self.assertIs(type(by_route[auth_me]["statusCode"]), int)
                self.assertEqual(by_route[auth_me]["statusCode"], 403)

            for bare in ("/deploy", "/assess", "/status"):
                self.assertEqual(by_route[bare]["statusCode"], 302)
                self.assertEqual(by_route[bare]["redirect"], bare + "/")

            for zone_a_route in ("/deploy", "/deploy/*", "/assess", "/assess/*", "/status", "/status/*"):
                hdrs = by_route[zone_a_route]["headers"]
                self.assertEqual(hdrs["Content-Security-Policy"], build_artifacts.DEPLOY_CSP_HEADER)
                self.assertIn("connect-src 'none'", hdrs["Content-Security-Policy"])
                self.assertIn("form-action 'none'", hdrs["Content-Security-Policy"])
                self.assertEqual(hdrs["X-Frame-Options"], "DENY")
                self.assertEqual(hdrs["Referrer-Policy"], "no-referrer")
                self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
                self.assertEqual(hdrs["Permissions-Policy"], "camera=(), microphone=(), geolocation=()")
                self.assertEqual(hdrs["Cache-Control"], "no-store")

            zone_b_hdrs = by_route["/*"]["headers"]
            self.assertEqual(zone_b_hdrs["Content-Security-Policy"], build_artifacts.CSP_HEADER)
            self.assertIn("connect-src 'self'", zone_b_hdrs["Content-Security-Policy"])
            self.assertIn("require-trusted-types-for 'script'", zone_b_hdrs["Content-Security-Policy"])
            self.assertIn("trusted-types default", zone_b_hdrs["Content-Security-Policy"])
            self.assertEqual(swa_cfg["globalHeaders"]["Content-Security-Policy"], build_artifacts.CSP_HEADER)

            nav_excl = set(swa_cfg["navigationFallback"]["exclude"])
            for required_excl in (
                "/deploy",
                "/deploy/*",
                "/assess",
                "/assess/*",
                "/status",
                "/status/*",
                "/api/*",
                "/assets/*",
                "/icons/*",
                "/sw.js",
                "/manifest.webmanifest",
            ):
                self.assertIn(required_excl, nav_excl)

            manifest = json.loads(swa_manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["tier"], 0)
            self.assertEqual(manifest["trustZone"], "A+B")
            self.assertIn("deploy/federalavd-deploy-offline.zip", manifest["files"])
            self.assertIn("assess/avd-assess-offline.zip", manifest["files"])
            self.assertIn("status/avd-status-offline.zip", manifest["files"])

            # Verify classic-script file:// offline ZIP contents
            with zipfile.ZipFile(offline_zip_path, "r") as zf:
                self.assertIsNone(zf.testzip())
                names = set(zf.namelist())
                self.assertNotIn("vendor-manifest.json", names)
                self.assertNotIn("sw.js", names)
                self.assertNotIn("assets/theme.js", names)
                self.assertNotIn("assets/engine/probe.js", names)
                self.assertFalse(any("axe-core" in n.lower() for n in names))

                html = zf.read("index.html").decode("utf-8")
                extractor = _HtmlLinkExtractor()
                extractor.feed(html)
                self.assertEqual(extractor.module_scripts, [])
                self.assertEqual(extractor.inline_scripts, [])

                html_nc = re.sub(r"<!--.*?-->", "", html, flags=re.DOTALL).lower()
                for forbidden in ("unpkg", "jsdelivr", "cdnjs", "fonts.googleapis.com", "axe-core", "sw.js", "probe.js"):
                    self.assertNotIn(forbidden, html_nc)

                for ref in extractor.refs:
                    if re.match(r"^(?:https?:|mailto:|#|data:|blob:)", ref, flags=re.IGNORECASE):
                        continue
                    clean = ref.split("#", 1)[0].split("?", 1)[0]
                    self.assertIn(clean, names, f"Relative ref {ref!r} missing from offline ZIP")

                offline_ds_css = zf.read("assets/avd-ops.css").decode("utf-8")
                for font_ref in re.findall(r'url\(\s*["\']?([^"\')\s]+)["\']?\s*\)', offline_ds_css):
                    self.assertIn(f"assets/{font_ref}", names, f"CSS url({font_ref}) missing from offline ZIP")


class ServerPerRouteCspTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def setUp(self) -> None:
        self.state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True, enforce_csrf=True)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(self.state))
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def test_live_server_per_route_csp_and_deploy_routing(self) -> None:
        # Zone A: GET /deploy/ -> 200 with DEPLOY_CSP_HEADER (connect-src 'none')
        st, hdrs, body = _http_req(self.base_url, "/deploy/")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
        self.assertIn("connect-src 'none'", hdrs.get("content-security-policy", ""))
        self.assertIn("frame-ancestors 'none'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertIn(b"FederalAVD", body)

        # Zone A: GET /deploy -> 302 Location: /deploy/ with DEPLOY_CSP_HEADER
        st_redir, hdrs_redir, _ = _http_req(self.base_url, "/deploy")
        self.assertIn(st_redir, (301, 302))
        self.assertEqual(hdrs_redir.get("location"), "/deploy/")
        self.assertEqual(hdrs_redir.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)

        # Zone A: GET /deploy/deploy.css -> 200 with DEPLOY_CSP_HEADER
        st_css, hdrs_css, _ = _http_req(self.base_url, "/deploy/deploy.css")
        self.assertEqual(st_css, 200)
        self.assertEqual(hdrs_css.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)

        # Zone A: missing file under /deploy/* -> 404 JSON with DEPLOY_CSP_HEADER (no Zone B HTML fallback)
        st_404, hdrs_404, body_404 = _http_req(self.base_url, "/deploy/does-not-exist.html")
        self.assertEqual(st_404, 404)
        self.assertEqual(hdrs_404.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
        self.assertEqual(hdrs_404.get("cache-control"), "no-store")
        self.assertEqual(json.loads(body_404.decode("utf-8")), {"error": "not-found"})

        # Zone B: GET / and GET /api/status -> 200 with CSP_HEADER (connect-src 'self' + Trusted Types)
        for route in ("/", "/api/status"):
            st_b, hdrs_b, _ = _http_req(self.base_url, route)
            self.assertEqual(st_b, 200, route)
            self.assertEqual(hdrs_b.get("content-security-policy"), buddy_server.CSP_HEADER, route)
            self.assertIn("connect-src 'self'", hdrs_b.get("content-security-policy", ""))
            self.assertIn("require-trusted-types-for 'script'", hdrs_b.get("content-security-policy", ""))

    def test_missing_deploy_route_never_falls_back_to_zone_b_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "app"
            app_dir.mkdir(parents=True)
            (app_dir / "index.html").write_text("<html>zone-b</html>\n", encoding="utf-8")
            state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True, app_dir=app_dir)
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{httpd.server_address[1]}"
                st, hdrs, body = _http_req(base, "/deploy/does-not-exist.html")
                self.assertEqual(st, 404)
                self.assertEqual(hdrs.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
                self.assertEqual(json.loads(body.decode("utf-8")), {"error": "not-found"})
                self.assertNotIn(b"zone-b", body)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_tier2_posture_fails_closed_when_agent_api_url_unconfigured(self) -> None:
        principal = base64.b64encode(
            json.dumps(
                {
                    "claims": [
                        {"typ": "tid", "val": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid"))},
                        {"typ": "oid", "val": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/op-tier2-1"))},
                        {"typ": "preferred_username", "val": "operator@contoso.com"},
                        {"typ": "exp", "val": str(int(time.time()) + 1800)},
                    ]
                }
            ).encode("utf-8")
        ).decode("ascii")

        for require_easy_auth, hdrs_req in (
            (False, None),
            (True, {"X-MS-CLIENT-PRINCIPAL": principal}),
        ):
            state = buddy_server.BuddyState(
                require_easy_auth=require_easy_auth,
                sim_mode=False,
                agent_api_url="",
                runtime_tier="hosted",
            )
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{httpd.server_address[1]}"
                st, hdrs, body = _http_req(base, "/api/artifacts/posture", headers=hdrs_req)
                self.assertEqual(st, 502, require_easy_auth)
                self.assertEqual(hdrs.get("cache-control"), "no-store", require_easy_auth)
                self.assertEqual(
                    json.loads(body.decode("utf-8"))["error"],
                    "tier2-posture-unavailable",
                    require_easy_auth,
                )
            finally:
                httpd.shutdown()
                httpd.server_close()

        for tier in ("demo", "local"):
            local_state = buddy_server.BuddyState(
                require_easy_auth=False,
                sim_mode=False,
                agent_api_url="",
                runtime_tier=tier,
            )
            local_httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(local_state))
            local_thread = threading.Thread(target=local_httpd.serve_forever, daemon=True)
            local_thread.start()
            try:
                base = f"http://127.0.0.1:{local_httpd.server_address[1]}"
                st_ok, _, body_ok = _http_req(base, "/api/artifacts/posture")
                self.assertEqual(st_ok, 200, tier)
                self.assertEqual(json.loads(body_ok.decode("utf-8"))["schemaVersion"], "estate-posture/v1", tier)
            finally:
                local_httpd.shutdown()
                local_httpd.server_close()

    def test_deploy_post_error_responses_enforce_deploy_csp(self) -> None:
        state = buddy_server.BuddyState(require_easy_auth=True, sim_mode=True, enforce_csrf=True)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{httpd.server_address[1]}"

            # 401 unauthenticated POST /deploy/
            st_401, hdrs_401, _ = _http_req(base, "/deploy/", method="POST", body={})
            self.assertEqual(st_401, 401)
            self.assertEqual(hdrs_401.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
            self.assertNotIn("require-trusted-types-for", hdrs_401.get("content-security-policy", ""))

            principal = base64.b64encode(
                json.dumps(
                    {
                        "claims": [
                            {"typ": "tid", "val": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid"))},
                            {"typ": "oid", "val": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/op-deploy-1"))},
                            {"typ": "preferred_username", "val": "operator@contoso.com"},
                            {"typ": "exp", "val": str(int(time.time()) + 1800)},
                        ]
                    }
                ).encode("utf-8")
            ).decode("ascii")
            st_status, _, raw_status = _http_req(
                base,
                "/api/status",
                headers={"X-MS-CLIENT-PRINCIPAL": principal},
            )
            self.assertEqual(st_status, 200)
            csrf = json.loads(raw_status.decode("utf-8"))["csrfToken"]

            # 403 missing Origin / invalid CSRF on POST /deploy/
            st_403, hdrs_403, _ = _http_req(
                base,
                "/deploy/",
                method="POST",
                body={},
                headers={"X-MS-CLIENT-PRINCIPAL": principal, "X-AVD-CSRF": "bad"},
            )
            self.assertEqual(st_403, 403)
            self.assertEqual(hdrs_403.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
            self.assertNotIn("require-trusted-types-for", hdrs_403.get("content-security-policy", ""))

            # 400 invalid JSON on POST /deploy/
            st_400, hdrs_400, _ = _http_req(
                base,
                "/deploy/",
                method="POST",
                body=b"{not-json",
                headers={
                    "X-MS-CLIENT-PRINCIPAL": principal,
                    "Origin": base,
                    "X-AVD-CSRF": csrf,
                },
            )
            self.assertEqual(st_400, 400)
            self.assertEqual(hdrs_400.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
            self.assertNotIn("require-trusted-types-for", hdrs_400.get("content-security-policy", ""))
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
