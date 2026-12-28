# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Regression tests for concurrent proposal quota/file collisions and Slowloris socket timeout."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "mcp_server", ROOT / "gate", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import http_server, tools


def _valid_plan(plan_id: str) -> dict:
    return {
        "planId": plan_id,
        "action": "host.restart-agent",
        "cloud": "commercial",
        "targetSurface": "avd",
        "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0047"},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": {
            "targetDigest": "sh-pooled-03-digest",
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


class McpConcurrencyAndTimeoutRegressionTests(unittest.TestCase):
    def _start_server(self, *, bundle_dir: Path, socket_timeout_s: float = 15.0):
        now = time.time()
        core = tools.AvdSwarmMcpCore(repo_root=ROOT, bundle_dir=bundle_dir, egress_mode="redacted")
        cfg = http_server.HttpMcpConfig(
            expected_aud="api://avd-swarm-mcp",
            expected_iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
            expected_tid="contoso-tid",
            mcp_hostname="mcp.contoso.example",
            harness_app_ids=frozenset({"app-copilot-1"}),
            egress_mode="redacted",
            pre_auth_rpm=1000,
            pre_auth_global_rpm=1000,
            post_auth_oid_rpm=1000,
            post_auth_tool_rpm=1000,
        )

        def _verify(tok: str) -> http_server.TokenClaims | None:
            if tok != "tok-propose":
                return None
            return http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-1",
                azp="app-copilot-1",
                scopes=frozenset({http_server.HARNESS_PROPOSE_SCOPE}),
                exp=now + 600,
                is_harness=True,
            )

        state = http_server.HttpMcpState(core=core, config=cfg, token_verifier=_verify)
        srv = http_server.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            http_server.make_http_handler(state),
            max_workers=32,
            socket_timeout_s=socket_timeout_s,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, state, srv.server_address[1]

    def test_concurrent_propose_respects_session_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            bdir = Path(tmpd)
            srv, state, port = self._start_server(bundle_dir=bdir)
            try:
                barrier = threading.Barrier(10)

                def _call(idx: int) -> tuple[int, dict]:
                    barrier.wait()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        body = json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": idx,
                                "method": "tools/call",
                                "params": {
                                    "name": "avd_propose_change",
                                    "arguments": {"plan": _valid_plan(f"plan-race-{idx}")},
                                },
                            }
                        ).encode("utf-8")
                        conn.request(
                            "POST",
                            "/mcp",
                            body=body,
                            headers={
                                "Content-Type": "application/json",
                                "Accept": "application/json",
                                "MCP-Protocol-Version": "2026-07-28",
                                "Authorization": "Bearer tok-propose",
                            },
                        )
                        resp = conn.getresponse()
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                    finally:
                        conn.close()

                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                    outcomes = list(pool.map(_call, range(10)))

                ok_calls = [o for o in outcomes if o[0] == 200 and "result" in o[1]]
                capped_calls = [
                    o for o in outcomes if o[0] == 400 and o[1].get("error", {}).get("code") == -32005
                ]
                bundles = list(bdir.glob("*.bundle.json"))
                self.assertEqual(len(ok_calls), tools.MAX_SESSION_PROPOSALS)
                self.assertEqual(len(capped_calls), 10 - tools.MAX_SESSION_PROPOSALS)
                self.assertEqual(len(bundles), tools.MAX_SESSION_PROPOSALS)
                self.assertEqual(state.core._session_proposals, tools.MAX_SESSION_PROPOSALS)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_concurrent_identical_propose_does_not_crash_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            bdir = Path(tmpd)
            srv, _, port = self._start_server(bundle_dir=bdir)
            try:
                barrier = threading.Barrier(4)

                def _call(idx: int) -> tuple[int, dict]:
                    barrier.wait()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        body = json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": idx,
                                "method": "tools/call",
                                "params": {
                                    "name": "avd_propose_change",
                                    "arguments": {"plan": _valid_plan("plan-dup-01")},
                                },
                            }
                        ).encode("utf-8")
                        conn.request(
                            "POST",
                            "/mcp",
                            body=body,
                            headers={
                                "Content-Type": "application/json",
                                "Accept": "application/json",
                                "MCP-Protocol-Version": "2026-07-28",
                                "Authorization": "Bearer tok-propose",
                            },
                        )
                        resp = conn.getresponse()
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                    finally:
                        conn.close()

                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    outcomes = list(pool.map(_call, range(4)))

                self.assertEqual(len(outcomes), 4)
                self.assertTrue(all(status in (200, 400) for status, _ in outcomes))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_bounded_http_server_socket_timeout_not_overridden_by_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            srv, _, port = self._start_server(bundle_dir=Path(tmpd), socket_timeout_s=0.35)
            try:
                t0 = time.monotonic()
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as slow_sock:
                    slow_sock.sendall(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n")
                    slow_sock.settimeout(1.2)
                    eof = slow_sock.recv(1024)
                elapsed = time.monotonic() - t0
                self.assertEqual(eof, b"")
                self.assertLess(elapsed, 1.1)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
