# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""AVD Workbench Phase 2 tests: simultaneous atomic caps, F0 sub-budget, deploy/benchmark artifacts, and auth guards."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate", ROOT / "gateway"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import server as buddy_server
from avd_gateway import ledger as gw_ledger
from avd_gateway import shield as gw_shield
from avd_gateway.prices import SpendRefused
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


class WorkbenchPhase2GovernanceAndGatewayTests(unittest.TestCase):
    def test_answers_and_model_prices_configs(self) -> None:
        answers = yaml.safe_load((ROOT / "governance/answers.yml").read_text(encoding="utf-8"))
        self.assertFalse(answers["auto_synthesis"])
        self.assertFalse(answers["workbench_auto_fanout"])
        self.assertEqual(answers["prompt_shields_mode"], "enforce")
        self.assertEqual(answers["f0_monthly_limit"], 5000)
        self.assertEqual(answers["secops_triage_reserved_f0"], 1500)
        self.assertEqual(answers["operator_daily_total_cap_usd"], 1.40)

        prices = yaml.safe_load((ROOT / "governance/model-prices.yml").read_text(encoding="utf-8"))
        self.assertEqual(set(prices["assistant_modes"]), {"chief_of_staff", "red_team", "guru", "buddy"})
        fanout = prices["workbench_fanout"]
        self.assertFalse(fanout["prompt_caching"])
        self.assertGreater(fanout["daily_cap_usd"], 0)

        bicep = (ROOT / "templates/buddy/main.bicep").read_text(encoding="utf-8")
        self.assertIn("param tokenSpendCapUsd string = '5.00'", bicep)

    def test_simultaneous_atomic_reservations_and_idempotency(self) -> None:
        store = gw_ledger.MemoryStore()
        base_caps = gw_ledger.Caps(per_run_usd=1.0, daily_usd=5.0, monthly_usd=50.0, callers={"agent-api": 5.0})
        sim_caps = gw_ledger.SimultaneousCaps(
            operator_mode_usd=0.25,
            operator_total_usd=1.40,
            per_run_usd=1.00,
            daily_usd=5.00,
            monthly_usd=50.00,
        )
        now = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
        led = gw_ledger.Ledger(store, base_caps, clock=lambda: now)

        r1 = led.reserve_simultaneous("agent-api", "op-1", "chief_of_staff", "res-1", 0.20, sim_caps)
        self.assertEqual(r1["reservedUsd"], 0.20)
        # Idempotent retry does not double-charge
        r1_dup = led.reserve_simultaneous("agent-api", "op-1", "chief_of_staff", "res-1", 0.20, sim_caps)
        self.assertEqual(r1_dup["reservedUsd"], 0.20)

        bal = led.remaining_allowance("agent-api", "op-1", "chief_of_staff", sim_caps)
        self.assertAlmostEqual(float(bal["bindingRemainingUsd"]), 0.05, places=4)
        self.assertAlmostEqual(float(bal["pendingReservationsUsd"]), 0.20, places=4)

        # Exceeding operator-mode ceiling fails closed
        with self.assertRaises(SpendRefused):
            led.reserve_simultaneous("agent-api", "op-1", "chief_of_staff", "res-2", 0.10, sim_caps)

        # Settle actual cost (0.05) restores remaining headroom
        led.settle_reservation("res-1", 0.05)
        bal_after = led.remaining_allowance("agent-api", "op-1", "chief_of_staff", sim_caps)
        self.assertAlmostEqual(float(bal_after["bindingRemainingUsd"]), 0.20, places=4)
        self.assertEqual(float(bal_after["pendingReservationsUsd"]), 0.0)

        # Broken store fails closed
        store.fail = "table-down"
        with self.assertRaises(SpendRefused):
            led.reserve_simultaneous("agent-api", "op-1", "guru", "res-3", 0.05, sim_caps)

    def test_f0_monthly_subbudget_chunking_and_rescan_fail_closed(self) -> None:
        budget = gw_shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        self.assertEqual(budget.workbench_cap, 3500)

        # Workbench cannot eat into secops-triage reserve
        budget.consume("workbench", 3495)
        with self.assertRaises(gw_shield.ShieldBudgetExhausted):
            budget.consume("workbench", 6)

        # secops-triage can still use its reserved 1500 records
        st_sec = budget.consume("secops-triage", 1000)
        self.assertEqual(st_sec["monthlyRemaining"], 505)

        # 6 KB chunking covers every character in <= 4000-char chunks
        payload_6k = "a" * 6144
        chunks = gw_shield.chunk_for_shield(payload_6k, max_chunk_chars=4000)
        self.assertEqual(len(chunks), 2)
        self.assertTrue(all(len(c) <= 4000 for c in chunks))
        self.assertEqual("".join(chunks), payload_6k)

        # Mid-fan-out rescan enforces 'enforce' mode and fails closed on 429/403 errors
        fresh = gw_shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        refused_mode = gw_shield.rescan_specialist_payload(
            "hello", scan_fn=lambda _: False, budget=fresh, mode="observe"
        )
        self.assertFalse(refused_mode["allowed"])
        self.assertEqual(refused_mode["fallbackStage"], 1)

        def _err_429(_: str) -> bool:
            raise RuntimeError("HTTP 429 Too Many Requests")

        fail_closed = gw_shield.rescan_specialist_payload(
            payload_6k, scan_fn=_err_429, budget=fresh, mode="enforce"
        )
        self.assertFalse(fail_closed["allowed"])
        self.assertEqual(fail_closed["fallbackStage"], 1)
        self.assertIn("shield-error-fail-closed", str(fail_closed["reason"]))

        ok_res = gw_shield.rescan_specialist_payload(
            payload_6k, scan_fn=lambda _: False, budget=fresh, mode="enforce"
        )
        self.assertTrue(ok_res["allowed"])
        self.assertEqual(ok_res["chunksScanned"], 2)


class WorkbenchPhase2ServerTests(unittest.TestCase):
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

    def test_deploy_and_benchmark_artifacts_validate_schemas(self) -> None:
        for kind, expected_ver in (
            ("deploy", "deploy-blueprint/v1"),
            ("benchmark", "benchmark-optimize/v1"),
        ):
            st, hdrs, raw = _http_req(self.base_url, f"/api/artifacts/{kind}")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            env = json.loads(raw.decode("utf-8"))
            self.assertEqual(env["schemaVersion"], expected_ver)
            self.assertTrue(env["_untrusted"])
            self.schemas.validate_envelope(env)

    def test_x_ms_headers_ignored_when_easy_auth_off_and_trip_rate_limited(self) -> None:
        import base64

        spoof = base64.b64encode(json.dumps({"claims": [{"typ": "preferred_username", "val": "evil@contoso.com"}]}).encode()).decode()
        st, _, raw = _http_req(self.base_url, "/api/status", headers={"X-MS-CLIENT-PRINCIPAL": spoof})
        self.assertEqual(st, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["operator"], "operator@contoso.com")
        self.assertEqual(data["bindingCap"]["operatorTotalCapUsd"], 1.40)
        csrf = data["csrfToken"]

        # Trip rate limit allows 5 trips / 60s, returns 429 on 6th
        for i in range(5):
            st_t, _, raw_t = _http_req(
                self.base_url,
                "/api/switch/trip",
                method="POST",
                body={"position": "halt-actions", "confirm": "halt-actions"},
                headers={"Origin": self.base_url, "X-AVD-CSRF": csrf},
            )
            self.assertEqual(st_t, 200, f"trip {i+1} failed")
            self.assertEqual(json.loads(raw_t.decode("utf-8"))["requestedBy"], "operator@contoso.com")

        st_rl, _, _ = _http_req(
            self.base_url,
            "/api/switch/trip",
            method="POST",
            body={"position": "halt-actions", "confirm": "halt-actions"},
            headers={"Origin": self.base_url, "X-AVD-CSRF": csrf},
        )
        self.assertEqual(st_rl, 429)


if __name__ == "__main__":
    unittest.main()
