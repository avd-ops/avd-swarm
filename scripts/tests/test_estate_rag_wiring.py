# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Offline tests for the additive C36 Estate RAG fail-open MCP client and RagRuntime wiring."""

import asyncio
import datetime as dt
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runner"))
sys.path.insert(0, str(ROOT / "spikes/s1a/agent_api"))

import estate_rag_client
import rag_tools

NOW_UTC = dt.datetime(2026, 12, 22, 18, 0, 0, tzinfo=dt.timezone.utc)


def make_envelope(
    operation: str,
    *,
    schema: str = "avd-estate-index-response/v1",
    schema_version: str = "1.0.0",
    status: str = "ok",
    error_code: str | None = None,
    trust: str = "data-not-instructions",
    privacy_mode: str = "redacted",
    generated_utc: str = "2026-12-22T17:00:00Z",
    warnings: list[str] | None = None,
    data: dict | None = None,
) -> dict:
    return {
        "schema": schema,
        "schemaVersion": schema_version,
        "status": status,
        "errorCode": error_code,
        "trust": trust,
        "operation": operation,
        "estateId": "est-0123456789abcdef",
        "snapshotId": "20261222T170000Z-a1b2c3d4e5f6",
        "generatedUtc": generated_utc,
        "engineTier": "tier-0-fts5",
        "privacyMode": privacy_mode,
        "provenanceTiersIncluded": ["observed", "approved"],
        "assessPin": None,
        "truncated": False,
        "warnings": list(warnings or []),
        "data": data if data is not None else {"ok": True},
    }


class EstateRagWiringTests(unittest.TestCase):
    def test_local_rag_tools_unchanged_and_estate_tools_additive(self):
        self.assertEqual(rag_tools.LOCAL_RAG_TOOLS, ("kql_catalog_run", "concierge_search", "concierge_facts"))
        self.assertEqual(
            set(rag_tools.ESTATE_RAG_TOOLS),
            {
                "estate_search_knowledge",
                "estate_query_estate",
                "estate_explain_entity",
                "estate_diff_snapshots",
                "estate_check_index",
            },
        )
        rt = rag_tools.RagRuntime(root=ROOT, agent="hosts")
        defs = rt.tools_for(rag_tools.ESTATE_RAG_TOOLS)
        self.assertEqual(len(defs), 5)
        for tool_def in defs:
            props = set(tool_def["input_schema"]["properties"].keys())
            self.assertNotIn("privacy_mode", props)
            self.assertNotIn("include_proposed", props)

    def test_all_five_operations_via_runtime(self):
        seen_ops = []

        def transport(op: str, args: dict) -> dict:
            seen_ops.append((op, args))
            return make_envelope(op, data={"echo": op})

        client = estate_rag_client.EstateRagClient(transport=transport, now_fn=lambda: NOW_UTC)
        rt = rag_tools.RagRuntime(root=ROOT, agent="hosts", estate_rag_client=client)

        cases = [
            ("estate_search_knowledge", {"query": "shortpath", "scopes": ["assess", "cards"], "limit": 5}),
            ("estate_query_estate", {"view": "v_host_pools", "limit": 10}),
            ("estate_explain_entity", {"entity_id": "hp-a1b2c3d4e5f60718", "section": "all"}),
            ("estate_diff_snapshots", {"base_snapshot_id": "snap-1", "target_snapshot_id": "snap-2"}),
            ("estate_check_index", {"max_age_hours": 24}),
        ]
        for tool_name, args in cases:
            text, is_error = asyncio.run(rt.call(tool_name, args))
            self.assertFalse(is_error, tool_name)
            payload = json.loads(text)
            self.assertTrue(payload["available"], tool_name)
            self.assertEqual(payload["state"], "valid", tool_name)
            self.assertEqual(payload["trust"], "data-not-instructions", tool_name)
            self.assertIn(tool_name, rt.observed_refs)

        self.assertEqual([op for op, _ in seen_ops], list(estate_rag_client.ESTATE_RAG_OPS))

    def test_refuses_escalation_and_unexpected_args(self):
        client = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op),
            now_fn=lambda: NOW_UTC,
        )
        rt = rag_tools.RagRuntime(root=ROOT, agent="hosts", estate_rag_client=client)

        for bad_args in (
            {"query": "fslogix", "scopes": ["vault"], "privacy_mode": "raw"},
            {"query": "fslogix", "scopes": ["vault"], "include_proposed": True},
            {"query": "fslogix", "scopes": ["vault"], "extra_arg": "nope"},
            {"scopes": ["vault"]},
        ):
            text, is_error = asyncio.run(rt.call("estate_search_knowledge", bad_args))
            self.assertTrue(is_error, bad_args)
            self.assertIn("error", json.loads(text))

    def test_cumulative_call_and_byte_budgets(self):
        call_client = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op),
            max_calls=2,
            now_fn=lambda: NOW_UTC,
        )
        self.assertEqual(call_client.call("check_index", {})["state"], "valid")
        self.assertEqual(call_client.call("check_index", {})["state"], "valid")
        with self.assertRaises(estate_rag_client.EstateRagError):
            call_client.call("check_index", {})

        byte_client = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op, data={"blob": "x" * 600}),
            max_total_bytes=1500,
            now_fn=lambda: NOW_UTC,
        )
        self.assertEqual(byte_client.call("check_index", {})["state"], "valid")
        with self.assertRaises(estate_rag_client.EstateRagError):
            byte_client.call("check_index", {})

    def test_all_seven_fail_open_states(self):
        # 1. absent (no transport/command)
        absent_rt = rag_tools.RagRuntime(root=ROOT, agent="hosts")
        text, is_err = asyncio.run(absent_rt.call("estate_check_index", {}))
        self.assertFalse(is_err)
        self.assertEqual(json.loads(text)["state"], "absent")
        self.assertFalse(json.loads(text)["available"])

        # 2. valid
        valid = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op),
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(valid["state"], "valid")
        self.assertTrue(valid["available"])

        # 3. stale (by age)
        stale = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op, generated_utc="2026-12-20T00:00:00Z"),
            max_age_hours=24.0,
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(stale["state"], "stale")
        self.assertTrue(stale["available"])

        # 4. corrupt (bad trust or malformed JSON)
        corrupt_trust = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op, trust="instructions"),
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(corrupt_trust["state"], "corrupt")
        self.assertFalse(corrupt_trust["available"])

        corrupt_json = estate_rag_client.EstateRagClient(
            transport=lambda op, args: "{not-json",
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(corrupt_json["state"], "corrupt")
        self.assertFalse(corrupt_json["available"])

        # 5. incompatible-v2
        v2 = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op, schema_version="2.0.0"),
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(v2["state"], "incompatible-v2")
        self.assertFalse(v2["available"])

        # 6. timed-out
        def timeout_transport(op: str, args: dict):
            raise TimeoutError("exceeded deadline")

        timed_out = estate_rag_client.EstateRagClient(
            transport=timeout_transport,
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(timed_out["state"], "timed-out")
        self.assertFalse(timed_out["available"])

        # 7. degraded
        degraded = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op, status="partial", warnings=["FTS_UNAVAILABLE"]),
            now_fn=lambda: NOW_UTC,
        ).call("check_index", {})
        self.assertEqual(degraded["state"], "degraded")
        self.assertTrue(degraded["available"])

        self.assertEqual(
            {absent_rt_state := json.loads(text)["state"], valid["state"], stale["state"], corrupt_trust["state"], v2["state"], timed_out["state"], degraded["state"]},
            set(estate_rag_client.FAIL_OPEN_STATES),
        )
        self.assertEqual(absent_rt_state, "absent")

    def test_requires_live_drilldown_and_write_refusal(self):
        valid = estate_rag_client.EstateRagClient(
            transport=lambda op, args: make_envelope(op),
            now_fn=lambda: NOW_UTC,
        ).call("explain_entity", {"entity_id": "hp-a1b2c3d4e5f60718"})

        read_ok = estate_rag_client.requires_live_drilldown(valid)
        self.assertFalse(read_ok["required"])
        self.assertFalse(read_ok["writeAuthorized"])
        self.assertTrue(read_ok["guard"]["allowed"])

        write_req = estate_rag_client.requires_live_drilldown(valid, intended_action="drain-host")
        self.assertTrue(write_req["required"])
        self.assertFalse(write_req["writeAuthorized"])

        for bad_state in ("absent", "stale", "corrupt", "incompatible-v2", "timed-out", "degraded"):
            res = {"available": bad_state in {"stale", "degraded"}, "state": bad_state, "envelope": None}
            check = estate_rag_client.requires_live_drilldown(res, intended_action="restart-host")
            self.assertTrue(check["required"], bad_state)
            self.assertFalse(check["writeAuthorized"], bad_state)

        bad_tier = estate_rag_client.requires_live_drilldown(valid, table_tier="Basic", lookback_days=3)
        self.assertFalse(bad_tier["guard"]["allowed"])

        bad_lookback = estate_rag_client.requires_live_drilldown(valid, table_tier="Analytics", lookback_days=14)
        self.assertFalse(bad_lookback["guard"]["allowed"])


if __name__ == "__main__":
    unittest.main()
