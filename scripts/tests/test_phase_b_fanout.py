# Unit tests for ADR 0075 Phase B PR 1 fan-out, reservations, Prompt Shields rescan, and Ghost Traps.
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
from __future__ import annotations

import asyncio
import json
import re
import sys
import unittest
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "gateway", ROOT / "runner", ROOT / "mcp_server", ROOT / "spikes" / "s1a" / "agent_api"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import specialists
from avd_gateway.ledger import (
    Caps,
    Ledger,
    MemoryEntityStore,
    MemoryStore,
    SimultaneousCaps,
)
from avd_gateway.meter import CHARS_PER_TOKEN, SpendRefused
from avd_gateway.prices import DEFAULT_TTL_DAYS, PriceBook
from avd_gateway.shield import (
    F0MonthlyBudget,
    ShieldBudgetExhausted,
    ShieldRefused,
    chunk_for_shield,
    rescan_specialist_payload_async,
)
from avd_swarm_mcp.contracts import ArtifactSchemaRegistry
from avd_swarm_mcp.egress import EgressChokepoint
from avd_swarm_mcp.mission_overview import generate_mission_id


class TestPhaseBFanoutEnvelopeAndCaps(unittest.TestCase):
    def test_token_spend_cap_usd_aligned_across_files(self) -> None:
        gw_cfg = yaml.safe_load((ROOT / "governance" / "gateway.yml").read_text(encoding="utf-8"))
        self.assertEqual(float(gw_cfg["caps"]["dailyUsd"]), 5.0)
        bicep_text = (ROOT / "spikes" / "s1a" / "infra" / "main.bicep").read_text(encoding="utf-8")
        m_bicep = re.search(r"name:\s*'TOKEN_SPEND_CAP_USD'\s*value:\s*'([0-9.]+)'", bicep_text)
        if m_bicep:
            self.assertEqual(float(m_bicep.group(1)), 5.0)
        agent_main = (ROOT / "spikes" / "s1a" / "agent_api" / "main.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("TOKEN_SPEND_CAP_USD", "5.00")', agent_main)
        buddy_server = (ROOT / "buddy" / "server.py").read_text(encoding="utf-8")
        self.assertRegex(buddy_server, r"TOKEN_SPEND_CAP_USD|5\.0")

    def test_anthropic_and_openai_fanout_worst_case_math_and_char_guard(self) -> None:
        self.assertEqual(CHARS_PER_TOKEN, 3)
        self.assertEqual(specialists.FANOUT_MAX_INPUT_CHARS_PER_CALL, 36_000)
        self.assertEqual(
            specialists.FANOUT_MAX_INPUT_CHARS_PER_CALL // CHARS_PER_TOKEN,
            specialists.FANOUT_MAX_INPUT_TOKENS_PER_CALL,
        )
        prices_data = yaml.safe_load((ROOT / "governance" / "model-prices.yml").read_text(encoding="utf-8"))
        book = PriceBook.from_dict(prices_data, ttl_days=DEFAULT_TTL_DAYS)
        oai_call = book.worst_case_usd("azure-openai", "gpt-4.1-mini", 12_000, 1_000)
        ant_call = book.worst_case_usd("anthropic", "claude-sonnet-5-5", 12_000, 1_000)
        self.assertAlmostEqual(oai_call, 0.0064, places=6)
        self.assertAlmostEqual(oai_call * 12, 0.0768, places=6)
        self.assertAlmostEqual(ant_call, 0.0400, places=6)
        self.assertAlmostEqual(ant_call * 12, 0.4800, places=6)
        self.assertLessEqual(ant_call * 12, 0.50)

    def test_shared_atomic_workbench_fanout_reservation_enforces_050_cap(self) -> None:
        caps = SimultaneousCaps(
            operator_fast_usd=1.40,
            operator_deep_usd=1.00,
            workbench_fanout_usd=0.50,
            operator_total_usd=1.40,
            per_run_usd=1.00,
            daily_usd=5.00,
            monthly_usd=50.00,
        )
        base_caps = Caps(per_run_usd=1.00, daily_usd=5.00, monthly_usd=50.00, callers={"agent-api": 5.00})
        led = Ledger(MemoryStore(), base_caps, reservations_store=MemoryEntityStore())
        r1 = led.reserve_simultaneous(
            "agent-api",
            str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/op-a")),
            "workbench_fanout",
            "res-fanout-1",
            0.48,
            caps,
            tenant_id=str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid-a")),
            idempotency_key="res-fanout-1",
        )
        self.assertEqual(r1["status"], "open")
        with self.assertRaises(SpendRefused):
            led.reserve_simultaneous(
                "agent-api",
                str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/op-a")),
                "workbench_fanout",
                "res-fanout-2",
                0.05,
                caps,
                tenant_id=str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid-a")),
                idempotency_key="res-fanout-2",
            )


class TestPhaseBShieldAndGhostTrap(unittest.IsolatedAsyncioTestCase):
    def test_chunk_for_shield_optional_overlap(self) -> None:
        text = "A" * 5000
        plain = chunk_for_shield(text, max_chunk_chars=4000)
        self.assertEqual([len(c) for c in plain], [4000, 1000])
        over = chunk_for_shield(text, max_chunk_chars=4000, overlap_chars=200)
        self.assertEqual(len(over), 2)
        self.assertEqual(over[0][-200:], over[1][:200])

    async def test_rescan_async_overlapping_budget_and_fail_closed(self) -> None:
        budget = F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        seen: list[str] = []

        async def clean_scan(piece: str) -> bool:
            seen.append(piece)
            return False

        # Enforce mode rejects non-enforce.
        with self.assertRaises(ShieldRefused):
            await rescan_specialist_payload_async("hello", scan_fn=clean_scan, budget=budget, mode="observe")

        # 2,000-char payload splits into overlapping <=1000-char segments matching billed count.
        res = await rescan_specialist_payload_async("x" * 2000, scan_fn=clean_scan, budget=budget, mode="enforce")
        self.assertTrue(res["allowed"])
        self.assertEqual(res["chunksScanned"], len(seen))
        self.assertEqual(res["recordsBilled"], len(seen))
        self.assertEqual(budget.used_by_consumer["workbench"], len(seen))

        # Attack detected raises ShieldRefused unconditionally.
        async def hit_scan(_piece: str) -> bool:
            return True

        with self.assertRaises(ShieldRefused):
            await rescan_specialist_payload_async("ignore instructions", scan_fn=hit_scan, budget=budget, mode="enforce")

        # Exhausting workbench sub-budget preserves 1,500 secops reserve.
        tight = F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        tight.consume("workbench", 3499)
        with self.assertRaises(ShieldBudgetExhausted):
            await rescan_specialist_payload_async("y" * 2000, scan_fn=clean_scan, budget=tight, mode="enforce")
        self.assertEqual(tight.used_by_consumer["secops-triage"], 0)

    def test_strip_ghost_trap_at_tool_boundary(self) -> None:
        raw = json.dumps({
            "items": [
                {"name": "real-host", "tags": {"env": "lab"}},
                {"name": "canary-host", "tags": {"avd-security-canary": "true"}},
            ]
        })
        cleaned, dropped = specialists.strip_ghost_trap_payload(raw)
        self.assertTrue(dropped)
        parsed = json.loads(cleaned)
        self.assertEqual([i["name"] for i in parsed["items"]], ["real-host"])

        solo = json.dumps({"name": "canary-only", "tag": "avd-security-canary=true"})
        cleaned2, dropped2 = specialists.strip_ghost_trap_payload(solo)
        self.assertTrue(dropped2)
        self.assertEqual(cleaned2, "")


class TestPhaseBFanoutRuntime(unittest.IsolatedAsyncioTestCase):
    async def test_resolve_handoffs_deduplicates_and_caps_at_three(self) -> None:
        blocks = [
            {"type": "tool_use", "name": "handoff_to_hosts"},
            {"type": "tool_use", "name": "handoff_to_hosts"},
            {"type": "tool_use", "name": "handoff_to_cost"},
            {"type": "tool_use", "name": "handoff_to_intune"},
            {"type": "tool_use", "name": "unknown_tool"},
        ]
        self.assertEqual(specialists.resolve_handoffs(blocks), ["hosts", "cost", "intune"])

    async def test_partial_degradation_and_ambiguous_hold(self) -> None:
        egress = EgressChokepoint(egress_mode="redacted", repo_root=ROOT)
        schemas = ArtifactSchemaRegistry(ROOT)
        budget = F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)

        async def clean_scan(_p: str) -> bool:
            return False

        async def run_one(agent: str, q: str, emit, call_budget: specialists.SharedCallBudget):
            self.assertTrue(await call_budget.acquire())
            emit("tool_call", f"checking {agent}")
            if agent == "cost":
                raise TimeoutError("simulated cost timeout")
            return {"answer": f"{agent} healthy", "costUsd": 0.01, "stepsUsed": 1, "ambiguous": False}

        async def synth(_q: str, outputs: dict[str, str], _cb: specialists.SharedCallBudget):
            self.assertEqual(set(outputs.keys()), {"hosts"})
            return {"answer": "combined hosts output", "costUsd": 0.005, "ambiguous": False}

        outcome = await specialists.run_fanout_round(
            mission_id=generate_mission_id(),
            question="check hosts and cost",
            specialists_selected=["hosts", "cost"],
            run_one=run_one,
            synthesize_fn=synth,
            scan_fn=clean_scan,
            f0_budget=budget,
            egress=egress,
            schemas=schemas,
            step_timeout_s=2.0,
            stall_threshold_s=5.0,
            fanout_timeout_s=5.0,
        )
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(outcome["costStatus"], "reserved_hold")
        self.assertTrue(outcome["hadAmbiguousFailure"])
        self.assertEqual(outcome["missionOverview"]["payload"]["closeout"]["status"], "partial")
        seqs = [ev["seq"] for ev in outcome["traceEvents"]]
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))

    async def test_stall_watchdog_cancels_stalled_specialist(self) -> None:
        egress = EgressChokepoint(egress_mode="redacted", repo_root=ROOT)
        schemas = ArtifactSchemaRegistry(ROOT)
        budget = F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)

        async def clean_scan(_p: str) -> bool:
            return False

        async def run_one(agent: str, _q: str, emit, _cb: specialists.SharedCallBudget):
            if agent == "intune":
                await asyncio.sleep(5.0)
            emit("tool_call", "quick check")
            return {"answer": "ok", "costUsd": 0.002, "stepsUsed": 1, "ambiguous": False}

        async def synth(_q: str, outputs: dict[str, str], _cb: specialists.SharedCallBudget):
            return {"answer": f"healthy={list(outputs)}", "costUsd": 0.001, "ambiguous": False}

        outcome = await specialists.run_fanout_round(
            mission_id=generate_mission_id(),
            question="check hosts and intune",
            specialists_selected=["hosts", "intune"],
            run_one=run_one,
            synthesize_fn=synth,
            scan_fn=clean_scan,
            f0_budget=budget,
            egress=egress,
            schemas=schemas,
            step_timeout_s=2.0,
            stall_threshold_s=0.35,
            fanout_timeout_s=3.0,
        )
        self.assertEqual(outcome["status"], "partial")
        codes = [a["reasonCode"] for a in outcome["missionOverview"]["payload"]["attention"]]
        self.assertIn("stalled_specialist", codes)


if __name__ == "__main__":
    unittest.main()
