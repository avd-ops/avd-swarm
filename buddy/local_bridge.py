#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Hardened Tier 1 Local Desktop loopback bridge for AVD Workbench (docs/workbench-spec.md section 6).

- Binds strictly to `127.0.0.1:0` (OS-assigned random high port; never `0.0.0.0`).
- Issues a >=256-bit single-use bootstrap token (60s TTL) delivered ONLY in a URL `#token=` fragment.
- Rejects query-string `?token=`, `Host: localhost`, missing/null/cross-origin `Origin`, and CORS `OPTIONS`.
- Exchanges the single-use bootstrap token once via `POST /api/local/exchange` for an
  `HttpOnly; SameSite=Strict` session cookie plus HMAC-bound `csrfToken`.
- Enforces handle-confined reads via `avd_swarm_mcp.confinement` (no ADS/UNC/device/symlink/hardlink/raw `.zip`).
- Defaults BYO-LLM to OFF; when explicitly opted in per session, reads keys from OS env only (never browser storage)
  and routes payloads through `EgressChokepoint` (`llmEgress: allowed`, secret scrubbing, F1/F4).
"""

from __future__ import annotations

import argparse
import hmac
import http.cookies
import json
import os
import secrets
import sys
import time
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import server as buddy_server
from avd_swarm_mcp import confinement, egress

SESSION_COOKIE_NAME = "avd_wb_session"
BOOTSTRAP_TTL_S = 60.0
BYO_ALLOWED_FIELDS = frozenset({"summary", "poolRef", "status", "count", "actionId", "severity"})


def evaluate_byo_llm_egress(
    payload: dict[str, Any],
    *,
    enabled: bool = False,
    api_key_env: str = "AVD_WORKBENCH_BYO_API_KEY",
    chokepoint: egress.EgressChokepoint | None = None,
) -> dict[str, Any]:
    """Gate and scrub any optional Tier 1 BYO-LLM egress payload (default OFF)."""
    if not enabled:
        raise PermissionError("BYO-LLM is disabled by default (opt in per session only).")
    if not os.environ.get(api_key_env, "").strip():
        raise PermissionError(f"BYO-LLM key not found in OS env var {api_key_env!r} (browser storage never accepted).")
    scrubber = chokepoint or egress.EgressChokepoint(egress_mode="redacted", repo_root=ROOT)
    filtered = scrubber.filter_and_scrub(payload, allow_keys=set(BYO_ALLOWED_FIELDS))
    framed = scrubber.frame_summary(json.dumps(filtered, sort_keys=True))
    return {
        "allowed": True,
        "egressMode": scrubber.egress_mode,
        "filteredPayload": filtered,
        "framedText": framed,
    }


class LocalBridgeState:
    """In-memory single-user loopback session and single-use bootstrap token state."""

    def __init__(
        self,
        *,
        port: int,
        vault_dir: Path | None = None,
        switch_file: Path | None = None,
        byo_llm_enabled: bool = False,
        bootstrap_ttl_s: float = BOOTSTRAP_TTL_S,
        now_fn=time.monotonic,
    ) -> None:
        self.port = int(port)
        self.expected_host = f"127.0.0.1:{self.port}"
        self.expected_origin = f"http://127.0.0.1:{self.port}"
        self.bootstrap_token = secrets.token_urlsafe(32)  # >= 256 bits entropy
        self.bootstrap_expires_at = now_fn() + float(bootstrap_ttl_s)
        self.bootstrap_used = False
        self.session_token = ""
        self.byo_llm_enabled = bool(byo_llm_enabled)
        self._now = now_fn
        self.vault_dir = vault_dir.resolve() if vault_dir else None
        self.buddy = buddy_server.BuddyState(
            require_easy_auth=False,
            sim_mode=False,
            enforce_csrf=True,
            runtime_tier="local",
            vault_dir=self.vault_dir,
            switch_file=switch_file,
        )

    def fragment_url(self) -> str:
        return f"{self.expected_origin}/#token={self.bootstrap_token}"

    def exchange_bootstrap_token(self, token: str) -> tuple[bool, str]:
        if self.bootstrap_used:
            return False, "bootstrap-token-already-used"
        if self._now() > self.bootstrap_expires_at:
            return False, "bootstrap-token-expired"
        if not token or not hmac.compare_digest(token.strip(), self.bootstrap_token):
            return False, "bootstrap-token-invalid"
        self.bootstrap_used = True
        self.session_token = secrets.token_urlsafe(32)
        return True, self.session_token

    def verify_session_cookie(self, cookie_header: str) -> bool:
        if not self.session_token or not cookie_header:
            return False
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(cookie_header)
        except http.cookies.CookieError:
            return False
        morsel = jar.get(SESSION_COOKIE_NAME)
        return bool(morsel and hmac.compare_digest(morsel.value, self.session_token))


def make_local_handler(bridge: LocalBridgeState):
    base_cls = buddy_server.make_handler(bridge.buddy)

    class LocalBridgeHandler(base_cls):  # type: ignore[misc,valid-type]
        def _send_local_json(self, code: int, payload: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _guard_host_and_query(self) -> tuple[bool, urllib.parse.SplitResult]:
            parsed = urllib.parse.urlsplit(self.path)
            host = (self.headers.get("Host") or "").strip().lower()
            if host != bridge.expected_host:
                if self.command == "POST":
                    self._drain_small_body()
                self._send_local_json(403, {"error": "invalid-host"})
                return False, parsed
            qs = urllib.parse.parse_qs(parsed.query)
            if "token" in qs:
                if self.command == "POST":
                    self._drain_small_body()
                self._send_local_json(400, {"error": "query-token-forbidden"})
                return False, parsed
            return True, parsed

        def _guard_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None or origin.strip().lower() != bridge.expected_origin:
                if self.command == "POST":
                    self._drain_small_body()
                self._send_local_json(403, {"error": "origin-rejected"})
                return False
            return True

        def do_OPTIONS(self) -> None:
            # CORS strictly disabled on Tier 1 loopback bridge.
            self._send_local_json(403, {"error": "cors-disabled"})

        def do_GET(self) -> None:
            ok, parsed = self._guard_host_and_query()
            if not ok:
                return
            path = parsed.path
            if path.startswith("/api/"):
                if not bridge.verify_session_cookie(self.headers.get("Cookie", "")):
                    self._send_local_json(401, {"error": "local-session-required"})
                    return
                if path.startswith("/api/local/vault/"):
                    if bridge.vault_dir is None:
                        self._send_local_json(404, {"error": "no-vault-configured"})
                        return
                    rel = urllib.parse.unquote(path[len("/api/local/vault/"):])
                    try:
                        parts = confinement.validate_relative_path(rel)
                        matched_parts: list[str] = []
                        cur_dir = bridge.vault_dir
                        for idx, part in enumerate(parts):
                            matched_name: str | None = None
                            is_last = idx == len(parts) - 1
                            with os.scandir(cur_dir) as entries:
                                for entry in entries:
                                    if entry.name == part:
                                        if entry.is_symlink():
                                            raise confinement.PathConfinementError(f"Symlink refused: {entry.name!r}")
                                        if not is_last and not entry.is_dir(follow_symlinks=False):
                                            raise FileNotFoundError(entry.name)
                                        matched_name = entry.name
                                        break
                            if matched_name is None:
                                raise FileNotFoundError(part)
                            matched_parts.append(matched_name)
                            cur_dir = cur_dir / matched_name
                        safe_rel = "/".join(matched_parts)
                        data = confinement.read_confined_text(bridge.vault_dir, safe_rel)
                    except FileNotFoundError:
                        self._send_local_json(404, {"error": "not-found"})
                        return
                    except confinement.PathConfinementError as exc:
                        self._send_local_json(403, {"error": "path-confined", "detail": str(exc)})
                        return
                    self._send_local_json(200, {"path": safe_rel, "content": data})
                    return
            super().do_GET()

        def do_POST(self) -> None:
            ok, parsed = self._guard_host_and_query()
            if not ok:
                return
            if not self._guard_origin():
                return
            path = parsed.path
            if path == "/api/local/exchange":
                tok = (self.headers.get("X-AVD-Bootstrap-Token") or "").strip()
                self._drain_small_body()
                accepted, result = bridge.exchange_bootstrap_token(tok)
                if not accepted:
                    self._send_local_json(403, {"error": result})
                    return
                csrf = bridge.buddy.issue_csrf_token("sim-operator")
                self._send_local_json(
                    200,
                    {"ok": True, "csrfToken": csrf},
                    extra_headers={
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}={result}; HttpOnly; SameSite=Strict; Path=/"
                    },
                )
                return

            if not bridge.verify_session_cookie(self.headers.get("Cookie", "")):
                self._drain_small_body()
                self._send_local_json(401, {"error": "local-session-required"})
                return

            if path == "/api/local/byo-check":
                csrf_hdr = (self.headers.get("X-AVD-CSRF") or "").strip()
                if not bridge.buddy.verify_csrf_token("sim-operator", csrf_hdr):
                    self._drain_small_body()
                    self._send_local_json(403, {"error": "csrf-invalid"})
                    return
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                    res = evaluate_byo_llm_egress(body, enabled=bridge.byo_llm_enabled)
                except PermissionError as exc:
                    self._send_local_json(403, {"error": "byo-llm-refused", "detail": str(exc)})
                    return
                except ValueError as exc:
                    self._send_local_json(400, {"error": str(exc)})
                    return
                self._send_local_json(200, res)
                return

            super().do_POST()

    return LocalBridgeHandler


def start_loopback_server(
    *,
    vault_dir: Path | None = None,
    switch_file: Path | None = None,
    byo_llm_enabled: bool = False,
) -> tuple[ThreadingHTTPServer, LocalBridgeState]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.BaseHTTPRequestHandler)
    port = httpd.server_address[1]
    bridge = LocalBridgeState(
        port=port,
        vault_dir=vault_dir,
        switch_file=switch_file,
        byo_llm_enabled=byo_llm_enabled,
    )
    httpd.RequestHandlerClass = make_local_handler(bridge)
    return httpd, bridge


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tier 1 local loopback server for AVD Workbench ($0).")
    ap.add_argument("--vault", type=Path, default=None, help="Path to local redacted-export directory.")
    ap.add_argument("--switch-file", type=Path, default=None, help="Path to local kill-switch flag file.")
    ap.add_argument("--enable-byo-llm", action="store_true", help="Opt into BYO-LLM egress checks (default off).")
    args = ap.parse_args(argv)

    httpd, bridge = start_loopback_server(
        vault_dir=args.vault,
        switch_file=args.switch_file,
        byo_llm_enabled=args.enable_byo_llm,
    )
    print(f"AVD Workbench Tier 1 listening on {bridge.fragment_url()}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
