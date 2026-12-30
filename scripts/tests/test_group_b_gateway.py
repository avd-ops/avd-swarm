# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""ADR 0073 §3.3 Group B (#3, #4, #5, #7) tests: price TTL & non-upward fallback, operator assertions,
atomic reservations/holds/reaping/carryover, F0 EGT budget, and synthesis Prompt Shields scanning."""

from __future__ import annotations

import asyncio
import sys
import threading
import unittest
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gateway"))

from avd_gateway import ledger, operator_assertion, shield  # noqa: E402
from avd_gateway.gateway import Gateway  # noqa: E402
from avd_gateway.prices import PriceBook, PriceExpiredError, SpendRefused  # noqa: E402

PRICES_PATH = ROOT / "governance/model-prices.yml"
KEY_A = "k" * 32
KEY_B = "m" * 36
TID = "11111111-2222-3333-4444-555555555555"
OID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
BASE_DT = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def _base_caps() -> ledger.Caps:
    return ledger.Caps(per_run_usd=1.00, daily_usd=5.00, monthly_usd=50.00, callers={"agent-api": 5.00})


def _gw_config() -> dict:
    return {
        "flag": {"tag": "avd-swarm-switch", "refuseModelCallsAt": ["halt-agents", "halt-all"]},
        "caps": {"perRunUsd": 1.00, "dailyUsd": 5.00, "monthlyUsd": 50.00},
        "callers": {"agent-api": {"dailyUsd": 5.00}},
    }


def _make_sample_prices(*, read_anthropic="2026-12-28", read_azure="2026-12-28") -> dict:
    return {
        "currency": "USD",
        "unit": "per-million-tokens",
        "providers": {
            "anthropic": {
                "read": read_anthropic,
                "models": {
                    "claude-haiku-5-5": {
                        "input": 0.10,
                        "output": 0.50,
                        "cacheRead": 0.01,
                        "cacheWrite": 0.125,
                        "longContext": {
                            "threshold": 100000,
                            "input": 0.50,
                            "output": 2.50,
                            "cacheRead": 0.05,
                            "cacheWrite": 0.625,
                        },
                    },
                    "claude-sonnet-5-5": {
                        "input": 2.00,
                        "output": 10.00,
                        "cacheRead": 0.20,
                        "cacheWrite": 2.50,
                    },
                },
            },
            "azure-openai": {
                "read": read_azure,
                "models": {
                    "gpt-4.1-nano": {"input": 0.10, "output": 0.40, "cacheRead": 0.025, "cacheWrite": 0.10},
                    "gpt-4.1-mini": {"input": 0.40, "output": 1.60, "cacheRead": 0.10, "cacheWrite": 0.40},
                },
            },
        },
    }


class ModelPricesYamlTests(unittest.TestCase):
    def test_refreshed_dates_nano_cache_read_and_provider_maps(self) -> None:
        raw = yaml.safe_load(PRICES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(str(raw["providers"]["anthropic"]["read"]), "2026-12-28")
        self.assertEqual(str(raw["providers"]["azure-openai"]["read"]), "2026-12-28")
        self.assertEqual(raw["providers"]["azure-openai"]["models"]["gpt-4.1-nano"]["cacheRead"], 0.025)
        self.assertFalse(raw["providers"].get("foundry"))

        tiers = raw["compute_tiers"]
        self.assertEqual(
            tiers["fast"]["providers"],
            {"anthropic": "claude-haiku-5-5", "azure-openai": "gpt-4.1-nano"},
        )
        self.assertEqual(
            tiers["deep"]["providers"],
            {"anthropic": "claude-sonnet-5-5", "azure-openai": "gpt-4.1-mini"},
        )
        self.assertEqual(
            raw["workbench_fanout"]["providers"],
            {"anthropic": "claude-sonnet-5-5", "azure-openai": "gpt-4.1-mini"},
        )
        for section in (tiers["fast"], tiers["deep"], raw["workbench_fanout"]):
            for key in ("provider", "model_id", "effort", "max_tokens", "daily_cap_usd", "prompt_caching"):
                self.assertIn(key, section)
        self.assertEqual(set(raw["assistant_modes"]), {"chief_of_staff", "red_team", "guru", "buddy"})


class PriceBookFreshnessAndFallbackTests(unittest.TestCase):
    def test_freshness_ttl_future_missing_malformed_and_post_call_settlement(self) -> None:
        today = [date(2026, 12, 29)]
        book = PriceBook.load(PRICES_PATH, ttl_days=30, clock=lambda: today[0])
        self.assertGreater(book.worst_case_usd("anthropic", "claude-haiku-5-5", 1000, 100), 0.0)

        # Exactly 30 days old is allowed; 31 days old raises PriceExpiredError.
        today[0] = date(2027, 1, 27)
        self.assertGreater(book.worst_case_usd("anthropic", "claude-haiku-5-5", 100, 100), 0.0)
        today[0] = date(2027, 1, 28)
        with self.assertRaises(PriceExpiredError):
            book.row("anthropic", "claude-haiku-5-5", 100)
        with self.assertRaises(PriceExpiredError):
            book.worst_case_usd("anthropic", "claude-haiku-5-5", 100, 100)
        # Post-call settlement does NOT fail when midnight crossed TTL after dispatch.
        cost = book.cost_usd("anthropic", "claude-haiku-5-5", {"input_tokens": 1000, "output_tokens": 500})
        self.assertGreater(cost, 0.0)

        # +1 day ahead of read date (timezone tolerance) is allowed; +2 days fails closed.
        today[0] = date(2026, 12, 27)
        self.assertGreater(book.worst_case_usd("anthropic", "claude-haiku-5-5", 10, 10), 0.0)
        today[0] = date(2026, 12, 26)
        with self.assertRaises(PriceExpiredError):
            book.row("anthropic", "claude-haiku-5-5", 10)

        # Missing or malformed read date fails closed pre-dispatch.
        for bad_read in (None, "not-a-date", "2026/12/28", True):
            bad_book = PriceBook.from_dict(
                _make_sample_prices(read_anthropic=bad_read),
                clock=lambda: date(2026, 12, 29),
            )
            with self.assertRaises(PriceExpiredError):
                bad_book.worst_case_usd("anthropic", "claude-haiku-5-5", 10, 10)

    def test_long_context_threshold_honored_everywhere(self) -> None:
        book = PriceBook.load(PRICES_PATH, clock=lambda: date(2026, 12, 29))
        base_r = book.row("anthropic", "claude-haiku-5-5", 100_000)
        long_r = book.row("anthropic", "claude-haiku-5-5", 100_001)
        self.assertAlmostEqual(base_r.input, 0.10)
        self.assertAlmostEqual(long_r.input, 0.50)
        w_base = book.worst_case_usd("anthropic", "claude-haiku-5-5", 100_000, 100)
        w_long = book.worst_case_usd("anthropic", "claude-haiku-5-5", 100_001, 100)
        self.assertGreater(w_long, w_base * 4)
        c_long = book.cost_usd("anthropic", "claude-haiku-5-5", {"input_tokens": 100_001, "output_tokens": 0})
        self.assertAlmostEqual(c_long, 100_001 * 0.50 / 1_000_000)

    def test_is_non_upward_fallback_checks_input_output_cache_write_and_long_context(self) -> None:
        book = PriceBook.load(PRICES_PATH, clock=lambda: date(2026, 12, 29))
        self.assertTrue(book.is_non_upward_fallback("anthropic", "claude-haiku-5-5", "azure-openai", "gpt-4.1-nano"))
        self.assertTrue(book.is_non_upward_fallback("anthropic", "claude-sonnet-5-5", "azure-openai", "gpt-4.1-mini"))
        self.assertFalse(book.is_non_upward_fallback("azure-openai", "gpt-4.1-nano", "anthropic", "claude-haiku-5-5"))

        # Fallback whose longContext exceeds primary must return False even at prompt_tokens=0.
        data = _make_sample_prices()
        data["providers"]["azure-openai"]["models"]["gpt-4.1-nano"]["longContext"] = {
            "threshold": 50_000,
            "input": 0.60,
            "output": 0.40,
            "cacheRead": 0.025,
            "cacheWrite": 0.10,
        }
        lc_book = PriceBook.from_dict(data, clock=lambda: date(2026, 12, 29))
        self.assertFalse(
            lc_book.is_non_upward_fallback("anthropic", "claude-haiku-5-5", "azure-openai", "gpt-4.1-nano", 0)
        )

        # Missing or expired model raises SpendRefused / PriceExpiredError.
        with self.assertRaises(SpendRefused):
            book.is_non_upward_fallback("anthropic", "nope", "azure-openai", "gpt-4.1-nano")
        expired = PriceBook.load(PRICES_PATH, clock=lambda: date(2027, 3, 1))
        with self.assertRaises(PriceExpiredError):
            expired.is_non_upward_fallback("anthropic", "claude-haiku-5-5", "azure-openai", "gpt-4.1-nano")


class OperatorAssertionTests(unittest.TestCase):
    def test_pure_stdlib_no_azure_import(self) -> None:
        import ast
        source = (ROOT / "gateway/avd_gateway/operator_assertion.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith("azure"))
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(node.module.startswith("azure"))

    def test_sign_verify_rotation_tamper_skew_replay_and_crlf(self) -> None:
        now = 1_798_545_600
        body = b'{"question":"hi"}'
        hdr = operator_assertion.sign_assertion(
            signing_key=KEY_A,
            kid="k1",
            tid=TID,
            oid=OID,
            method="POST",
            path="/api/assistant/ask",
            idempotency_key="idem-1",
            body=body,
            now_ts=now,
        )
        nonces = operator_assertion.MemoryNonceStore(max_entries=2, ttl_seconds=180)
        verified = operator_assertion.verify_assertion(
            hdr,
            key_ring={"k1": KEY_A, "k2": KEY_B},
            method="post",
            path="/api/assistant/ask",
            idempotency_key="idem-1",
            body=body,
            now_ts=now + 10,
            nonce_store=nonces,
        )
        self.assertEqual(verified["kid"], "k1")
        self.assertEqual(verified["tid"], TID)
        self.assertEqual(verified["oid"], OID)

        # Replay rejected.
        with self.assertRaises(operator_assertion.OperatorAssertionError):
            operator_assertion.verify_assertion(
                hdr,
                key_ring={"k1": KEY_A},
                method="POST",
                path="/api/assistant/ask",
                idempotency_key="idem-1",
                body=body,
                now_ts=now + 10,
                nonce_store=nonces,
            )

        # Tampered body, path, method, idempotency_key, CRLF, uppercase UUID, skew, unknown kid, short key.
        for kwargs in (
            {"body": b'{"question":"tampered"}'},
            {"path": "/api/other"},
            {"method": "GET"},
            {"idempotency_key": "idem-2"},
            {"now_ts": now + 61},
            {"now_ts": now - 61},
            {"key_ring": {"k2": KEY_B}},
            {"key_ring": {"k1": "short"}},
        ):
            base = {
                "key_ring": {"k1": KEY_A},
                "method": "POST",
                "path": "/api/assistant/ask",
                "idempotency_key": "idem-1",
                "body": body,
                "now_ts": now,
            }
            base.update(kwargs)
            with self.assertRaises(operator_assertion.OperatorAssertionError):
                operator_assertion.verify_assertion(hdr, **base)

        with self.assertRaises(operator_assertion.OperatorAssertionError):
            operator_assertion.verify_assertion(
                hdr + "\r\n",
                key_ring={"k1": KEY_A},
                method="POST",
                path="/api/assistant/ask",
                idempotency_key="idem-1",
                body=body,
                now_ts=now,
            )
        with self.assertRaises(operator_assertion.OperatorAssertionError):
            operator_assertion.verify_assertion(
                hdr.replace(OID, OID.upper()),
                key_ring={"k1": KEY_A},
                method="POST",
                path="/api/assistant/ask",
                idempotency_key="idem-1",
                body=body,
                now_ts=now,
            )

        # Nonce store capacity fails closed and purges expired entries.
        n1, n2, n3 = "a" * 32, "b" * 32, "c" * 32
        store = operator_assertion.MemoryNonceStore(max_entries=2, ttl_seconds=60)
        self.assertTrue(store.check_and_record(n1, now_ts=100))
        self.assertTrue(store.check_and_record(n2, now_ts=100))
        self.assertFalse(store.check_and_record(n3, now_ts=120))  # full -> fail closed
        self.assertTrue(store.check_and_record(n3, now_ts=161))   # expired purged

    def test_derive_operator_hash(self) -> None:
        h_plain = operator_assertion.derive_operator_hash(TID, OID)
        h_hmac = operator_assertion.derive_operator_hash(TID, OID, signing_key=KEY_A)
        self.assertEqual(len(h_plain), 32)
        self.assertEqual(len(h_hmac), 32)
        self.assertNotEqual(h_plain, h_hmac)
        self.assertEqual(h_plain, operator_assertion.derive_operator_hash(TID.upper(), OID.upper()))
        with self.assertRaises(ValueError):
            operator_assertion.derive_operator_hash("not-a-uuid", OID)
        with self.assertRaises(ValueError):
            operator_assertion.derive_operator_hash("", OID)


class LedgerGroupBTests(unittest.TestCase):
    def test_simultaneous_caps_defaults_keep_deep_at_one_dollar(self) -> None:
        caps = ledger.SimultaneousCaps()
        self.assertEqual(caps.cap_for_tier("fast"), 1.40)
        self.assertEqual(caps.cap_for_tier("deep"), 1.00)
        self.assertEqual(caps.cap_for_tier("workbench_fanout"), 0.50)
        self.assertEqual(caps.operator_total_usd, 1.40)

    def test_carryover_hash_preferred_and_legacy_key_validation(self) -> None:
        store = ledger.MemoryStore()
        res_store = ledger.MemoryEntityStore()
        led = ledger.Ledger(store, _base_caps(), clock=lambda: BASE_DT, reservations_store=res_store)
        op_hash = ledger.hash_operator_id(OID, tenant_id=TID)
        day = BASE_DT.strftime("%Y-%m-%d")
        month = BASE_DT.strftime("%Y-%m")
        store.write(month, {
            f"opmode-{op_hash}-chief_of_staff-{day}": (0.20, None),
            f"opmode-legacy_op-chief_of_staff-{day}": (0.99, None),  # ignored because hashed exists
            f"opmode-legacy_op-buddy-{day}": (0.10, None),           # used because hashed absent
            f"opmode-{op_hash}-unknown-{day}": (0.50, None),         # unmapped -> ignored
        })
        caps = ledger.SimultaneousCaps(operator_fast_usd=0.50, operator_deep_usd=1.00, operator_total_usd=1.40)
        bal = led.remaining_allowance(
            "agent-api", OID, "fast", caps, tenant_id=TID, legacy_op_key="legacy_op"
        )
        # Carryover = 0.20 (hashed chief_of_staff) + 0.10 (unhashed buddy) = 0.30 (NOT 0.99, NOT 0.50).
        self.assertAlmostEqual(float(bal["ceilings"][f"optier-{op_hash}-fast-{day}"]), 0.20, places=4)
        self.assertEqual(bal["bindingCeilingName"], f"optier-{op_hash}-fast-{day}")

        for bad_legacy in ("bad-dash", "bad/slash", "bad\\bs", "bad?q", "bad#h", "bad\n"):
            with self.assertRaises(SpendRefused):
                led.remaining_allowance("agent-api", OID, "fast", caps, tenant_id=TID, legacy_op_key=bad_legacy)

        # Cannot exceed cap when carryover is counted.
        with self.assertRaises(SpendRefused):
            led.reserve_simultaneous(
                "agent-api", OID, "fast", "res-carry-1", 0.25, caps, tenant_id=TID, legacy_op_key="legacy_op"
            )

    def test_concurrent_reservation_race_and_idempotency(self) -> None:
        store = ledger.MemoryStore()
        res_store = ledger.MemoryEntityStore()
        led = ledger.Ledger(store, _base_caps(), clock=lambda: BASE_DT, reservations_store=res_store)
        caps = ledger.SimultaneousCaps(operator_fast_usd=1.00, operator_total_usd=1.00, daily_usd=5.00, monthly_usd=50.00)
        barrier = threading.Barrier(6)
        winners: list[str] = []
        refusals = 0
        lock = threading.Lock()

        def worker(idx: int) -> None:
            nonlocal refusals
            barrier.wait()
            try:
                r = led.reserve_simultaneous("agent-api", OID, "fast", f"race-{idx}", 0.40, caps, tenant_id=TID)
                with lock:
                    winners.append(str(r["reservationId"]))
            except SpendRefused:
                with lock:
                    refusals += 1

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        # With cap 1.00 and each request 0.40, exactly 2 succeed and 4 fail closed.
        self.assertEqual(len(winners), 2)
        self.assertEqual(refusals, 4)

        # Same (op_hash, idempotency_key) with different reservation_id never double-charges.
        other_oid = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/other-op-1"))
        r1 = led.reserve_simultaneous(
            "agent-api", other_oid, "deep", "idem-a", 0.25, caps, tenant_id=TID, idempotency_key="req-99"
        )
        r2 = led.reserve_simultaneous(
            "agent-api", other_oid, "deep", "idem-b", 0.25, caps, tenant_id=TID, idempotency_key="req-99"
        )
        self.assertEqual(r1["reservationId"], r2["reservationId"])
        # Zero raw GUIDs stored in reservation entities.
        for _, ent, _ in res_store.query("res"):
            self.assertNotIn(OID, str(ent))
            self.assertNotIn(other_oid, str(ent))
            self.assertNotIn(TID, str(ent))

    def test_hold_survives_midnight_and_reap_only_releases_expired_open(self) -> None:
        now = [datetime(2026, 12, 31, 23, 58, tzinfo=timezone.utc)]
        store = ledger.MemoryStore()
        res_store = ledger.MemoryEntityStore()
        led = ledger.Ledger(
            store, _base_caps(), clock=lambda: now[0], reservations_store=res_store, reservation_ttl_seconds=120
        )
        caps = ledger.SimultaneousCaps()
        led.reserve_simultaneous("agent-api", OID, "fast", "r-open-exp", 0.20, caps, tenant_id=TID)
        led.reserve_simultaneous("agent-api", OID, "fast", "r-held", 0.30, caps, tenant_id=TID)
        led.hold_reservation("r-held")

        # Advance past midnight and >72h; reap releases ONLY expired open row.
        now[0] = now[0] + timedelta(hours=80)
        reaped = led.reap_expired_open_reservations(now[0])
        self.assertEqual(reaped, ["r-open-exp"])

        day_key = "day-2026-12-31"
        self.assertAlmostEqual(store.read("2026-12", [day_key])[day_key][0], 0.30, places=4)

        # Reconcile held reservation against actual cost in its original month partition.
        rec = led.reconcile_held_reservation("r-held", 0.12)
        self.assertEqual(rec["status"], "settled")
        self.assertAlmostEqual(store.read("2026-12", [day_key])[day_key][0], 0.12, places=4)

    def test_pending_scope_filtering_and_gateway_failed(self) -> None:
        now = [BASE_DT]
        store = ledger.MemoryStore()
        res_store = ledger.MemoryEntityStore()
        led = ledger.Ledger(
            store, _base_caps(), clock=lambda: now[0], reservations_store=res_store, reservation_ttl_seconds=60
        )
        caps = ledger.SimultaneousCaps(operator_fast_usd=1.40, operator_deep_usd=1.00, operator_total_usd=1.40)
        led.reserve_simultaneous("agent-api", OID, "fast", "res-a", 0.10, caps, tenant_id=TID)
        led.reserve_simultaneous("agent-api", OID, "deep", "res-b", 0.15, caps, tenant_id=TID)
        other_oid = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/other-op-2"))
        led.reserve_simultaneous("agent-api", other_oid, "fast", "res-c", 0.20, caps, tenant_id=TID)

        bal = led.remaining_allowance("agent-api", OID, "fast", caps, tenant_id=TID)
        # Only res-a matches (op_hash, fast, day); res-b is deep; res-c is another operator.
        self.assertAlmostEqual(float(bal["pendingReservationsUsd"]), 0.10, places=4)
        self.assertEqual(bal["pendingReservationsByScope"], {
            "tierDay": 0.10,
            "operatorDay": 0.25,
            "day": 0.45,
            "month": 0.45,
        })
        # Counter already incremented (0.10 + 0.15 = 0.25 on op_total), NOT double-subtracted.
        op_hash = ledger.hash_operator_id(OID, tenant_id=TID)
        self.assertAlmostEqual(float(bal["ceilings"][f"op-{op_hash}-2026-12-29"]), 1.15, places=4)

        # Gateway.failed with definitive_refusal=False holds; definitive_refusal=True releases.
        book = PriceBook.load(PRICES_PATH, clock=lambda: date(2026, 12, 29))
        gw = Gateway(book, _gw_config(), led, lambda: "run")
        gw.failed("res-a", definitive_refusal=False)
        ent_a, _ = res_store.get("res", "res-res-a")
        self.assertEqual(ent_a["status"], "held")
        gw.failed("res-b", definitive_refusal=True)
        ent_b, _ = res_store.get("res", "res-res-b")
        self.assertEqual(ent_b["status"], "released")
        self.assertAlmostEqual(store.read("2026-12", [f"op-{op_hash}-2026-12-29"])[f"op-{op_hash}-2026-12-29"][0], 0.10, places=4)


class ShieldGroupBTests(unittest.TestCase):
    def test_f0_budget_consumers_and_atomic_entity_store_race(self) -> None:
        ent_store = ledger.MemoryEntityStore()
        budget = shield.F0MonthlyBudget(monthly_limit=100, secops_reserved=30, store=ent_store, month="2026-12")
        with self.assertRaises(ValueError):
            budget.consume("assistant_synthesis", 1)

        barrier = threading.Barrier(8)
        ok_wb = 0
        ok_sec = 0
        lock = threading.Lock()

        def worker(idx: int) -> None:
            nonlocal ok_wb, ok_sec
            consumer = "workbench" if idx % 2 == 0 else "secops-triage"
            b = shield.F0MonthlyBudget(monthly_limit=100, secops_reserved=30, store=ent_store, month="2026-12")
            barrier.wait()
            try:
                b.consume(consumer, 25)
                with lock:
                    if consumer == "workbench":
                        ok_wb += 1
                    else:
                        ok_sec += 1
            except shield.ShieldBudgetExhausted:
                pass

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        total_ent, _ = ent_store.get("2026-12", "f0-total")
        wb_ent, _ = ent_store.get("2026-12", "f0-workbench")
        wb_records = int(wb_ent["records"]) if wb_ent is not None else 0
        self.assertLessEqual(int(total_ent["records"]), 100)
        self.assertLessEqual(wb_records, 70)
        self.assertEqual(wb_records, ok_wb * 25)
        self.assertEqual(int(total_ent["records"]), (ok_wb + ok_sec) * 25)

    def test_rescan_bills_exact_shield_chunk_count(self) -> None:
        budget = shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        payload = "a" * 6144
        res = shield.rescan_specialist_payload(payload, scan_fn=lambda _: False, budget=budget, mode="enforce")
        self.assertTrue(res["allowed"])
        self.assertEqual(res["chunksScanned"], 2)
        expected_billed = sum(len(shield.Shield.chunk(c)) for c in shield.chunk_for_shield(payload, max_chunk_chars=4000))
        self.assertEqual(expected_billed, 8)
        self.assertEqual(res["recordsBilled"], 8)
        self.assertEqual(budget.total_used, 8)

    def test_scan_synthesis_inputs_typing_bounds_enforce_billing_and_fail_closed(self) -> None:
        async def tok():
            return "tok"

        def make_post(attack: str = "BAD", fail: bool = False):
            async def _post(url, headers, body):
                if fail:
                    raise RuntimeError("HTTP 503")
                return {
                    "userPromptAnalysis": {"attackDetected": attack in body["userPrompt"]},
                    "documentsAnalysis": [{"attackDetected": attack in d} for d in body["documents"]],
                }
            return _post

        budget = shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        s = shield.Shield(endpoint="https://cs.example.test", token=tok, post=make_post(), mode="enforce")

        # Strict typing and mode/endpoint enforcement.
        with self.assertRaises(TypeError):
            asyncio.run(s.scan_synthesis_inputs(123, budget=budget))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            asyncio.run(s.scan_synthesis_inputs("ok", window=["a", 2], budget=budget))  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            asyncio.run(s.scan_synthesis_inputs("ok", context={"k": 1}, budget=budget))  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            asyncio.run(s.scan_synthesis_inputs("x" * 16001, budget=budget))
        obs = shield.Shield(endpoint="https://cs.example.test", token=tok, post=make_post(), mode="observe")
        with self.assertRaises(ValueError):
            asyncio.run(obs.scan_synthesis_inputs("hi", budget=budget))
        off = shield.Shield(endpoint="", token=tok, post=make_post(), mode="enforce")
        with self.assertRaises(ValueError):
            asyncio.run(off.scan_synthesis_inputs("hi", budget=budget))

        # Clean multi-part scan bills exact Shield.chunk count.
        res_ok = asyncio.run(
            s.scan_synthesis_inputs(
                "How are the host pools?",
                window=["a" * 1500],
                context={"summary": "healthy"},
                budget=budget,
            )
        )
        self.assertTrue(res_ok["allowed"])
        expected = len(shield.Shield.chunk("How are the host pools?")) + len(shield.Shield.chunk("a" * 1500)) + len(shield.Shield.chunk("summary: healthy"))
        self.assertEqual(res_ok["recordsBilled"], expected)
        self.assertEqual(budget.total_used, expected)

        # Injection detected fails closed.
        res_hit = asyncio.run(
            s.scan_synthesis_inputs("ok", context={"note": "BAD payload"}, budget=budget)
        )
        self.assertFalse(res_hit["allowed"])
        self.assertEqual(res_hit["fallbackStage"], 1)

        # Service error fails closed.
        s_err = shield.Shield(endpoint="https://cs.example.test", token=tok, post=make_post(fail=True), mode="enforce")
        res_err = asyncio.run(s_err.scan_synthesis_inputs("ok", budget=budget))
        self.assertFalse(res_err["allowed"])
        self.assertIn("shield-error-fail-closed", str(res_err["reason"]))


if __name__ == "__main__":
    unittest.main()
