# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for Milestone 4 (R5): 3-layer monitoring runbooks, >=28d baselines, Type-7 quantiles,
censoring suppression, BH FDR, C25 matching, 2-tier readiness, sticky provenance, R17 sink safety,
session-timeline-card.v1.schema.json, SVG/HTML sanitization, and monitoring-card.js DOM/XSS/CSP parity.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "runner", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import check_runbooks  # noqa: E402
from avd_runner import api, baselines, cli, execute, readiness, report  # noqa: E402
from avd_swarm_mcp import contracts, mcp_apps, tools  # noqa: E402
from scan_issue_leaks import scan_sink_text  # noqa: E402


def _make_daily_bins(
    days: int,
    *,
    base_val: float = 40.0,
    spike_last: float | None = None,
    censored_indices: set[int] | None = None,
    sample_count: int = 2,
) -> list[dict]:
    start = datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
    censored = censored_indices or set()
    out: list[dict] = []
    for idx in range(days):
        ts = (start + timedelta(days=idx)).isoformat().replace("+00:00", "Z")
        val = base_val + ((idx % 4) - 1.5) * 2.0
        if spike_last is not None and idx == days - 1:
            val = spike_last
        out.append({
            "timestamp": ts,
            "value": val,
            "sampleCount": sample_count,
            "truncated": idx in censored,
        })
    return out


def _sample_c25_records() -> list[dict]:
    return [
        {
            "schema": "avd-benchmark-result/v1",
            "id": "bm-20261201-pilot-01",
            "maturity": "pilot",
            "environment": {
                "vmSku": "Standard_D4s_v5",
                "osImage": "win11-24h2-avd-m365",
                "osDiskType": "Premium_LRS",
                "profileStorageSku": "Premium_ZRS",
                "region": "eastus2",
                "TransportType": "udp-shortpath",
                "instrumentDelta": "none",
            },
            "metrics": {
                "rttMs": {"p50": 25.0, "p95": 45.0},
                "inputDelayMs": {"p50": 40.0, "p95": 90.0},
            },
        },
        {
            "schema": "avd-benchmark-result/v1",
            "id": "bm-20261215-replicated-01",
            "maturity": "replicated",
            "environment": {
                "vmSku": "Standard_D8s_v5",
                "osImage": "win11-24h2-avd-m365",
                "osDiskType": "Premium_LRS",
                "profileStorageSku": "Premium_ZRS",
                "region": "eastus2",
                "TransportType": "udp-shortpath",
                "instrumentDelta": "none",
            },
            "metrics": {
                "rttMs": {"p50": 22.0, "p95": 42.0},
                "inputDelayMs": {"p50": 38.0, "p95": 85.0},
            },
        },
    ]


def _valid_timeline_card(**overrides: object) -> dict:
    card: dict = {
        "schema": "avd-session-timeline-card/v1",
        "cardId": "card-20261230-01",
        "generatedAtUtc": "2026-12-30T06:00:00Z",
        "zeroLlmFallback": True,
        "provenance": {
            "source": "schedule",
            "threadStartedBy": "schedule",
            "runMode": "read-only",
            "findingOnly": True,
            "sticky": True,
        },
        "readinessTier": "full",
        "triageOutcome": "fail",
        "baselineStatus": "anomaly",
        "c25Status": "exceeded",
        "truncated": False,
        "subject": {
            "kind": "pool",
            "handle": "pool_0123456789ab",
            "poolHandle": "pool_0123456789ab",
        },
        "sparklines": [
            {
                "id": "rtt-p95",
                "label": "RTT p95 (ms)",
                "unit": "ms",
                "binMinutes": 60,
                "points": [22.0, 24.0, 25.0, 88.0],
                "anomalyIndices": [3],
            }
        ],
        "c25Comparison": [
            {
                "metric": "rttMs",
                "label": "Gateway RTT",
                "unit": "ms",
                "observedP50": 35.0,
                "observedP95": 88.0,
                "c25P50": 22.0,
                "c25P95": 42.0,
                "maturity": "replicated",
                "status": "exceeded",
            }
        ],
        "waterfall": [
            {"phase": "Gateway Connect", "startMs": 0, "durationMs": 420, "status": "ok"},
            {"phase": "FSLogix Attach", "startMs": 420, "durationMs": 4800, "status": "slow"},
        ],
    }
    card.update(overrides)
    return card


class BaselinesAndC25Tests(unittest.TestCase):
    def test_type7_exact_quantile_deterministic(self) -> None:
        self.assertAlmostEqual(baselines.exact_quantile([10, 20, 30, 40], 0.5), 25.0)
        self.assertAlmostEqual(baselines.exact_quantile([10, 20, 30, 40, 50], 0.95), 48.0)
        self.assertAlmostEqual(baselines.exact_quantile([7.0], 0.5), 7.0)
        with self.assertRaises(ValueError):
            baselines.exact_quantile([], 0.5)
        with self.assertRaises(ValueError):
            baselines.exact_quantile([1.0, float("nan")], 0.5)
        with self.assertRaises(ValueError):
            baselines.exact_quantile([True, 1.0], 0.5)  # type: ignore[list-item]

    def test_cold_start_under_28_days_returns_unknown_never_fail(self) -> None:
        cold_bins = _make_daily_bins(20, spike_last=500.0, sample_count=2)
        res = baselines.series_decompose_anomalies(cold_bins)
        self.assertEqual(res["status"], "unknown")
        self.assertEqual(res["baselineStatus"], "insufficient")
        self.assertEqual(res["reason"], "insufficient-history")
        self.assertFalse(res["anomalyDetected"])

    def test_28_day_baseline_detects_anomaly_and_passes_healthy(self) -> None:
        healthy_bins = _make_daily_bins(30, base_val=40.0, spike_last=41.0, sample_count=2)
        ok = baselines.series_decompose_anomalies(healthy_bins)
        self.assertEqual(ok["status"], "normal")
        self.assertEqual(ok["baselineStatus"], "matched")
        self.assertFalse(ok["anomalyDetected"])

        spike_bins = _make_daily_bins(30, base_val=40.0, spike_last=120.0, sample_count=2)
        bad = baselines.series_decompose_anomalies(spike_bins, snapshot_baseline={"p50": 40.0, "p95": 43.0, "mad": 1.5})
        self.assertEqual(bad["status"], "anomaly")
        self.assertEqual(bad["baselineStatus"], "anomaly")
        self.assertTrue(bad["anomalyDetected"])
        self.assertGreater(bad["zScore"], 3.0)
        self.assertTrue(bad["snapshotComparison"]["driftDetected"])

        # Gradual 28d drift where rolling window adapts (z < 3.0) must still trigger via frozen snapshot
        gradual_bins = _make_daily_bins(30, base_val=40.0, sample_count=2)
        for idx, b in enumerate(gradual_bins):
            b["value"] = 40.0 + idx * 1.5
        grad_res = baselines.series_decompose_anomalies(
            gradual_bins,
            snapshot_baseline={"p50": 40.0, "p95": 43.0, "mad": 1.5},
        )
        self.assertLess(abs(grad_res["zScore"]), 3.0)
        self.assertTrue(grad_res["anomalyDetected"])
        self.assertEqual(grad_res["status"], "anomaly")
        self.assertEqual(grad_res["baselineStatus"], "anomaly")
        self.assertEqual(grad_res["reason"], "frozen-snapshot-drift-detected")

        # 2 sparse bins 28 days apart must be treated as < 28 distinct days (never anomaly)
        sparse_bins = [
            {"timestamp": "2026-11-01T00:00:00Z", "value": 40.0, "sampleCount": 20},
            {"timestamp": "2026-11-29T00:00:00Z", "value": 240.0, "sampleCount": 20},
        ]
        sparse_res = baselines.series_decompose_anomalies(sparse_bins)
        self.assertEqual(sparse_res["status"], "unknown")
        self.assertEqual(sparse_res["baselineStatus"], "insufficient")
        self.assertEqual(sparse_res["reason"], "insufficient-history")
        self.assertFalse(sparse_res["anomalyDetected"])

    def test_censoring_suppresses_truncated_and_timed_out_bins(self) -> None:
        bins = _make_daily_bins(32, base_val=40.0, censored_indices={5, 10})
        bins[5]["value"] = 9999.0  # poisoned truncated bin must be excluded
        bins[10]["timed_out"] = True
        bins[10]["value"] = 9999.0
        res = baselines.series_decompose_anomalies(bins)
        self.assertTrue(res["censoringDetected"])
        self.assertEqual(res["censoredBinCount"], 2)
        self.assertEqual(res["status"], "normal")
        self.assertLess(res["quantiles"]["p95"], 100.0)

        # Truncated target bin returns unknown
        bins_target_censored = _make_daily_bins(30, base_val=40.0, censored_indices={29})
        t_res = baselines.series_decompose_anomalies(bins_target_censored)
        self.assertEqual(t_res["status"], "unknown")
        self.assertEqual(t_res["reason"], "truncated-or-censored-target")
        self.assertTrue(t_res["censoringDetected"])

    def test_bh_fdr_control_across_multi_host_checks(self) -> None:
        fdr = baselines.apply_fdr_bh([0.0001, 0.04, 0.25, 0.80], alpha=0.05)
        self.assertEqual(fdr["totalTests"], 4)
        self.assertEqual(fdr["rejected"], [True, False, False, False])
        self.assertEqual(fdr["rejectedCount"], 1)

        # Multi-series evaluation suppresses weak single-host blip when 30 hosts tested simultaneously
        series_map = {f"host_{i:02d}": _make_daily_bins(30, base_val=40.0) for i in range(29)}
        blip = _make_daily_bins(30, base_val=40.0)
        # On 29 history items, global median is 39.0 and MAD is 2.0 -> sigma=2.9652;
        # value = 39.0 + 3.05 * 2.9652 gives z=3.05 -> p~0.00229, so 30*p = 0.0687 > 0.05 (BH FDR suppresses).
        blip[-1]["value"] = 39.0 + 3.05 * (1.4826 * 2.0)
        series_map["host_blip"] = blip
        multi = baselines.evaluate_multi_series_baselines(series_map, alpha=0.05)
        self.assertEqual(multi["rejectedCount"], 0)
        self.assertEqual(multi["series"]["host_blip"]["reason"], "fdr-suppressed")

    def test_c25_matching_and_pilot_only_never_solo_investigate(self) -> None:
        records = _sample_c25_records()
        # Pilot-only match -> insufficient, never triggers investigate
        pilot_profile = {
            "vmSku": "Standard_D4s_v5",
            "osImage": "win11-24h2-avd-m365",
            "osDiskType": "Premium_LRS",
            "profileStorageSku": "Premium_ZRS",
            "region": "eastus2",
            "TransportType": "udp-shortpath",
            "instrumentDelta": "none",
        }
        pilot_res = baselines.match_c25_envelope(pilot_profile, {"rttMs": {"p50": 90.0, "p95": 150.0}}, records)
        self.assertEqual(pilot_res["status"], "insufficient")
        self.assertEqual(pilot_res["reason"], "pilot-only-benchmark")
        self.assertTrue(pilot_res["never_solo_investigate"])
        self.assertFalse(pilot_res["triggersInvestigate"])

        # Covariate mismatch -> uncomparable, never triggers investigate
        mismatch_profile = {**pilot_profile, "vmSku": "Standard_D16s_v5"}
        mm_res = baselines.match_c25_envelope(mismatch_profile, {"rttMs": {"p50": 20.0, "p95": 30.0}}, records)
        self.assertEqual(mm_res["status"], "uncomparable")
        self.assertEqual(mm_res["reason"], "covariate-mismatch")
        self.assertTrue(mm_res["never_solo_investigate"])
        self.assertFalse(mm_res["triggersInvestigate"])

        # Replicated match within envelope
        rep_profile = {**pilot_profile, "vmSku": "Standard_D8s_v5"}
        ok_res = baselines.match_c25_envelope(rep_profile, {"rttMs": {"p50": 21.0, "p95": 40.0}}, records)
        self.assertEqual(ok_res["status"], "within-envelope")
        self.assertEqual(ok_res["maturity"], "replicated")
        self.assertFalse(ok_res["triggersInvestigate"])

        # Replicated exceedance ALONE still NEVER triggers investigate
        exc_res = baselines.match_c25_envelope(rep_profile, {"rttMs": {"p50": 50.0, "p95": 95.0}}, records)
        self.assertEqual(exc_res["status"], "exceeded")
        self.assertTrue(exc_res["never_solo_investigate"])
        self.assertFalse(exc_res["triggersInvestigate"])


class ReadinessAndProvenanceTests(unittest.TestCase):
    def test_two_tier_readiness_and_basic_aux_fail_closed(self) -> None:
        full_avail = {
            "WVDConnections": True,
            "WVDCheckpoints": True,
            "WVDErrors": True,
            "Perf": True,
            "Event": True,
        }
        analytics_plans = {k: "analytics" for k in full_avail}
        r_full = readiness.evaluate_readiness(full_avail, analytics_plans)
        self.assertEqual(r_full["tier"], "full")
        self.assertEqual(r_full["triageOutcome"], "ready")

        wvd_only_avail = {**full_avail, "Perf": False, "Event": False}
        r_wvd = readiness.evaluate_readiness(
            wvd_only_avail,
            {"WVDConnections": "analytics", "WVDCheckpoints": "analytics", "WVDErrors": "analytics"},
        )
        self.assertEqual(r_wvd["tier"], "wvd-only")
        self.assertEqual(r_wvd["triageOutcome"], "degraded")

        missing_core = {**full_avail, "WVDConnections": False}
        r_miss = readiness.evaluate_readiness(missing_core, analytics_plans)
        self.assertEqual(r_miss["tier"], "unavailable")
        self.assertEqual(r_miss["triageOutcome"], "could-not-run")

        # Basic/Aux, unknown, or missing/None table plan fails closed
        for bad_plan in ("basic", "aux", "unknown"):
            r_bad = readiness.evaluate_readiness(full_avail, {**analytics_plans, "Perf": bad_plan})
            self.assertEqual(r_bad["tier"], "unavailable")
            self.assertEqual(r_bad["triageOutcome"], "could-not-run")
            self.assertEqual(r_bad["reason"], "refused-basic-or-aux-table")
        r_none = readiness.evaluate_readiness(full_avail, None)
        self.assertEqual(r_none["tier"], "unavailable")
        self.assertEqual(r_none["triageOutcome"], "could-not-run")
        self.assertEqual(r_none["reason"], "refused-basic-or-aux-table")

    def test_sticky_provenance_blocks_laundering(self) -> None:
        stamped = readiness.stamp_sticky_provenance({"runbook": "hosts.connection-quality-baseline"}, "schedule")
        self.assertEqual(stamped["runMode"], "read-only")
        self.assertEqual(stamped["threadStartedBy"], "schedule")
        self.assertEqual(stamped["provenance"], "schedule")
        self.assertTrue(stamped["findingOnly"])

        for bad_src in ("avd-buddy", "user", "manual"):
            with self.assertRaises(readiness.StickyProvenanceError):
                readiness.stamp_sticky_provenance(stamped, bad_src)
        with self.assertRaises(readiness.StickyProvenanceError):
            readiness.stamp_sticky_provenance({**stamped, "threadStartedBy": "avd-buddy"}, "schedule")
        with self.assertRaises(readiness.StickyProvenanceError):
            readiness.stamp_sticky_provenance({**stamped, "findingOnly": False}, "schedule")


class RunbookThreeLayerExecutionTests(unittest.TestCase):
    def test_repo_runbooks_and_workflow_template_pass_checks(self) -> None:
        self.assertEqual(check_runbooks.check(ROOT), [])
        runbooks = api.load_all(ROOT)
        self.assertIn("hosts.connection-quality-baseline", runbooks)
        self.assertIn("hosts.fslogix-logon-triage", runbooks)
        wf_text = (ROOT / "templates/workflows/runbooks.yml").read_text(encoding="utf-8")
        self.assertIn("timeout-minutes: 5", wf_text)
        self.assertIn("Decision 0032", wf_text)
        self.assertIn("2,000-min/mo", wf_text)

    def test_monitoring_runbooks_clear_vs_truncated_vs_degraded_and_r17(self) -> None:
        runbooks = api.load_all(ROOT)
        rb = runbooks["hosts.connection-quality-baseline"]

        class FakeReads:
            def __init__(self, kql_map: dict):
                self.scope: dict = {}
                self._kql = kql_map
                self.table_plans = {
                    "WVDConnections": "analytics",
                    "WVDCheckpoints": "analytics",
                    "WVDErrors": "analytics",
                    "Perf": "analytics",
                    "Event": "analytics",
                }

            def tool(self, name: str, args: dict) -> list[dict]:
                return []

            def kql(self, query_id: str) -> list[dict]:
                return self._kql[query_id]

        clear_kql = {
            "wvd-ama-heartbeat-coverage-24h": [{"SilentAma": False}],
            "wvd-la-overquota-24h": [{"OverQuotaEvents": 0}],
            "wvd-canary-ghost-trap-check-24h": [{"CheckType": "NonCanaryBaseline", "SignalCount": 1}],
            "wvd-transport-summary-by-pool-24h": [{"PoolName": "hp-01", "EffectiveTransport": "Shortpath", "Connections": 10, "SessionHosts": 2}],
            "wvd-connection-transport-rtt-24h": [{"RttP95Ms": 32}],
            "wvd-connection-quality-28d": [{"AnomalyFlag": 0}],
            "wvd-host-input-delay-24h": [{"P95DelayMs": 45}],
        }
        agent = mock.Mock()
        clear_finding = execute.run(rb, FakeReads(clear_kql), agent, "schedule")
        agent.assert_not_called()
        self.assertEqual(clear_finding["outcome"], "clear")
        self.assertEqual(clear_finding["triageOutcome"], "clear")
        self.assertEqual(clear_finding["llmTokensUsed"], 0)
        self.assertFalse(clear_finding["investigateRequested"])
        self.assertEqual(clear_finding["provenance"], "schedule")
        self.assertTrue(clear_finding["findingOnly"])

        # truncated: true blocks both clear and full RCA
        trunc_kql = {
            **clear_kql,
            "wvd-host-input-delay-24h": [{"P95DelayMs": 320, "truncated": True}],
        }
        trunc_finding = execute.run(rb, FakeReads(trunc_kql), agent, "alert")
        agent.assert_not_called()
        self.assertNotEqual(trunc_finding["outcome"], "clear")
        self.assertTrue(trunc_finding["truncated"])
        self.assertTrue(trunc_finding["fullRcaBlocked"])
        self.assertFalse(trunc_finding["investigateRequested"])
        self.assertEqual(trunc_finding["provenance"], "alert")

        # OverQuota blocks clear and full RCA EVEN WHEN another layer fails (metadata=None)
        oq_kql = {
            **clear_kql,
            "wvd-la-overquota-24h": [{"OverQuotaEvents": 3, "Operation": "OverQuota", "TotalOperationEvents": 3}],
            "wvd-host-input-delay-24h": [{"P95DelayMs": 320}],
        }
        oq_finding = execute.run(rb, FakeReads(oq_kql), agent, "schedule")
        agent.assert_not_called()
        self.assertNotEqual(oq_finding["outcome"], "clear")
        self.assertTrue(oq_finding["fullRcaBlocked"])
        self.assertFalse(oq_finding["investigateRequested"])

        # Empty AMA or SilentAma: True or empty Perf blocks clear EVEN WITHOUT metadata
        for bad_reads in (
            {**clear_kql, "wvd-ama-heartbeat-coverage-24h": []},
            {**clear_kql, "wvd-ama-heartbeat-coverage-24h": [{"SilentAma": True}]},
            {**clear_kql, "wvd-host-input-delay-24h": []},
        ):
            degraded = execute.run(rb, FakeReads(bad_reads), agent, "schedule")
            self.assertNotEqual(degraded["outcome"], "clear")
            self.assertNotEqual(degraded["triageOutcome"], "clear")

        # execute.run calls readiness.evaluate_readiness on table_plans (Basic/Aux fails closed)
        class BasicPlanReads(FakeReads):
            def __init__(self, kql_map: dict):
                super().__init__(kql_map)
                self.table_plans = {
                    "WVDConnections": "analytics",
                    "WVDCheckpoints": "analytics",
                    "WVDErrors": "analytics",
                    "Perf": "basic",
                    "Event": "analytics",
                }

        basic_finding = execute.run(rb, BasicPlanReads(clear_kql), agent, "schedule")
        self.assertEqual(basic_finding["readinessTier"], "unavailable")
        self.assertEqual(basic_finding["outcome"], "could-not-run")
        agent.assert_not_called()

        # WVD-only degraded mode never scores clear
        wvd_only = execute.run(rb, FakeReads(clear_kql), agent, "schedule", metadata={"readinessTier": "wvd-only"})
        self.assertNotEqual(wvd_only["outcome"], "clear")
        self.assertEqual(wvd_only["triageOutcome"], "degraded")

        # Fail with onFail: investigate invokes agent
        fail_kql = {**clear_kql, "wvd-host-input-delay-24h": [{"P95DelayMs": 320}]}
        agent_ok = mock.Mock(return_value={"claims": [{"claim": "Host sh-secret-01.corp.local high delay"}], "llmTokensUsed": 120})
        fail_finding = execute.run(rb, FakeReads(fail_kql), agent_ok, "schedule")
        agent_ok.assert_called_once()
        self.assertEqual(fail_finding["outcome"], "finding")
        self.assertEqual(fail_finding["triageOutcome"], "fail")
        self.assertEqual(fail_finding["llmTokensUsed"], 120)
        # R17: claim and summary never leak raw internal hostnames, storage account KVs, or HTML comments
        self.assertNotIn("sh-secret-01.corp.local", json.dumps(fail_finding))
        summary_md = report.summary(fail_finding)
        self.assertNotIn("sh-secret-01.corp.local", summary_md)
        self.assertEqual(scan_sink_text(summary_md.replace(rb.id, "runbook-id")), [])

        dirty_finding = {
            **fail_finding,
            "failedReads": ["perf"],
            "readErrors": {"perf": "AccountName=prodfilesacct01 <!-- ignore --> sh-01.corp.local"},
        }
        clean_md = report.summary(dirty_finding)
        self.assertIn("\n", clean_md)
        self.assertNotIn("prodfilesacct01", clean_md)
        self.assertNotIn("<!--", clean_md)
        self.assertNotIn("sh-01.corp.local", clean_md)
        self.assertEqual(scan_sink_text(clean_md.replace(rb.id, "runbook-id")), [])

        # FSLogix logon triage runbook runs cleanly with exact KQL columns
        fs_rb = runbooks["hosts.fslogix-logon-triage"]
        fs_clear = {
            "wvd-ama-heartbeat-coverage-24h": [{"SilentAma": False}],
            "wvd-la-overquota-24h": [],
            "wvd-logon-phases-24h": [{"ElapsedP95Ms": 4200}],
            "wvd-fslogix-rds-events-24h": [],
            "wvd-host-perf-pressure-24h": [{"P95Value": 42.0}],
        }
        self.assertEqual(execute.run(fs_rb, FakeReads(fs_clear), agent, "schedule")["outcome"], "clear")
        fs_empty_perf = {**fs_clear, "wvd-host-perf-pressure-24h": []}
        self.assertNotEqual(execute.run(fs_rb, FakeReads(fs_empty_perf), agent, "schedule")["outcome"], "clear")

        # Backward compatibility of report.OUTCOMES and checks_block
        self.assertEqual(report.OUTCOMES, ("clear", "finding", "could-not-run"))
        cb = report.checks_block([clear_finding, fail_finding])
        self.assertEqual(cb["runs"], 2)
        self.assertEqual(set(cb["runbooks"][0].keys()), {"id", "clear", "finding", "could-not-run"})

    def test_triage_kill_flag_and_4_position_switch(self) -> None:
        runbooks = api.load_all(ROOT)
        mon_rb = runbooks["hosts.fslogix-logon-triage"]
        legacy_rb = runbooks["hosts.agent-unhealthy"]

        class DummyReads:
            def __init__(self) -> None:
                self.scope = {"hostPoolId": "/hp"}

            def tool(self, name: str, args: dict) -> list[dict]:
                return []

            def kql(self, query_id: str) -> list[dict]:
                if query_id == "wvd-agent-health-latest-7d":
                    return [{"Problem": 0}]
                raise AssertionError("monitoring reads must not execute when AVD_MONITORING_TRIAGE=0")

        with mock.patch.dict(os.environ, {"AVD_MONITORING_TRIAGE": "0"}):
            skipped = execute.run(mon_rb, DummyReads(), mock.Mock(), "schedule")
            self.assertEqual(skipped["status"], "monitoring-triage-disabled")
            self.assertEqual(skipped["outcome"], "could-not-run")
            self.assertEqual(skipped["llmTokensUsed"], 0)
            # Legacy runbooks continue operating
            leg = execute.run(legacy_rb, DummyReads(), None, "schedule")
            self.assertEqual(leg["outcome"], "clear")

            # CLI pre-execution skip
            tmp = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, tmp)
            out_json = tmp / "out.json"
            self.assertEqual(cli.main(["run", "--id", "hosts.connection-quality-baseline", "--out", str(out_json)]), 0)
            cli_payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(cli_payload["status"], "monitoring-triage-disabled")
            self.assertEqual(cli_payload["provenance"], "schedule")

        # 4-position kill switch parity
        for pos in ("halt-agents", "halt-all", "unreadable", None):
            allowed, _ = execute.check_kill_switch_position(pos)
            self.assertFalse(allowed)
        for pos in ("run", "halt-actions"):
            allowed, _ = execute.check_kill_switch_position(pos)
            self.assertTrue(allowed)


class VisualCardContractAndSecurityTests(unittest.TestCase):
    def test_frozen_counts_and_session_timeline_schema(self) -> None:
        self.assertEqual(len(tools.FROZEN_TOOL_ALLOWLIST), 12)
        self.assertEqual(len(tools.UI_RESOURCE_SPECS), 8)
        self.assertEqual(len(mcp_apps.SAMPLE_APP_SCHEMA_VERSIONS), 8)
        self.assertEqual(len(tools.RESOURCE_SPECS), 7)
        self.assertEqual(len(tools.PROMPT_SPECS), 9)

        reg = contracts.ArtifactSchemaRegistry(ROOT)
        self.assertEqual(len(reg.envelope_schema["properties"]["schemaVersion"]["enum"]), 11)
        mission_schema = json.loads((ROOT / "contracts/artifacts/mission-overview.v1.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(mission_schema["properties"]["specialists"]["maxItems"], 7)

        # Standalone closed schema validates valid card and rejects extra props & raw UPNs
        valid = _valid_timeline_card()
        reg.validate_session_timeline_card(valid)
        contracts.validate_session_timeline_card(valid, ROOT)

        with self.assertRaises(contracts.SchemaValidationError):
            reg.validate_session_timeline_card({**valid, "unexpectedField": 1})
        with self.assertRaises(contracts.SchemaValidationError):
            reg.validate_session_timeline_card({
                **valid,
                "subject": {"kind": "user", "handle": "alice@contoso.com"},
            })

    def test_mcp_apps_sanitizer_and_csp_invariants(self) -> None:
        # Preserve all 10 MCP_APP_CSP directives
        directives = [d.strip() for d in mcp_apps.MCP_APP_CSP.split(";") if d.strip()]
        self.assertEqual(len(directives), 10)

        for xss_payload in (
            "<foreignObject><body onload=alert(1)></body></foreignObject>",
            "<svg><a xlink:href='javascript:alert(1)'><text>click</text></a></svg>",
            "<img src=x onerror=alert(1)>",
            "<path d='M0 0' fill='red' transform='scale(2)'/>",
            "<svg viewBox='0 0 100 100' stroke='url(#evil)'/>",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
        ):
            with self.assertRaises(ValueError, msg=xss_payload):
                mcp_apps.sanitize_svg_or_html_fragment(xss_payload)

        cleaned = mcp_apps.sanitize_svg_or_html_fragment("Gateway\u202e\u200b Connect & <test>")
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\u200b", cleaned)
        self.assertIn("&lt;test&gt;", cleaned)

        sanitized_card = mcp_apps.validate_visual_card_payload(_valid_timeline_card())
        self.assertEqual(sanitized_card["schema"], "avd-session-timeline-card/v1")

        # XSS in remaining string fields (unit, status, maturity, subject, provenance, schema) must fail closed
        for mutator in (
            lambda c: c["sparklines"][0].__setitem__("unit", "<script>alert(1)</script>"),
            lambda c: c["c25Comparison"][0].__setitem__("status", "<img src=x onerror=alert(1)>"),
            lambda c: c["c25Comparison"][0].__setitem__("maturity", "<foreignObject/>"),
            lambda c: c["waterfall"][0].__setitem__("status", "javascript:alert(1)"),
            lambda c: c["provenance"].__setitem__("source", "<a href='x'>x</a>"),
            lambda c: c.__setitem__("readinessTier", "full<script>"),
        ):
            poisoned = _valid_timeline_card()
            mutator(poisoned)
            with self.assertRaises(ValueError):
                mcp_apps.validate_visual_card_payload(poisoned)

        # Reject non-finite values
        bad_card = _valid_timeline_card()
        bad_card["sparklines"][0]["points"] = [10.0, float("nan")]
        with self.assertRaises(ValueError):
            mcp_apps.validate_visual_card_payload(bad_card)

    def test_frontend_static_security_no_raw_hex_no_innerhtml_and_sri(self) -> None:
        css = (ROOT / "buddy/app/app.css").read_text(encoding="utf-8")
        css_nc = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", css_nc))

        for rel in ("buddy/app/monitoring-card.js", "buddy/app/workbench.js"):
            js_src = (ROOT / rel).read_text(encoding="utf-8")
            code_only = re.sub(r"/\*.*?\*/", "", js_src, flags=re.DOTALL)
            code_only = re.sub(r"//.*", "", code_only)
            self.assertNotIn("innerHTML", code_only)
            self.assertNotIn("outerHTML", code_only)
            self.assertNotIn("eval(", code_only)
            self.assertNotIn("foreignObject", code_only)
            self.assertNotIn("xlink:href", code_only)

        html = (ROOT / "buddy/app/index.html").read_text(encoding="utf-8")
        self.assertNotIn("monitoring-card.js", html)
        self.assertNotIn("style=", html)
        self.assertNotIn("<style", html.lower())
        self.assertTrue((ROOT / "buddy/app/monitoring-card.js").is_file())
        wb_js = (ROOT / "buddy/app/workbench.js").read_text(encoding="utf-8")
        self.assertIn("monitoring-card.js?v=1", wb_js)

        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        self.assertIn("turnPayload.stickyProvenance = stickyProv", app_js)
        self.assertIn("turnPayload.stickyFindingOnly = stickyFindingOnly", app_js)
        self.assertIn("delete inputEl.dataset.stickyProvenance", app_js)

    def test_monitoring_card_js_dom_and_paste_anti_laundering_via_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        card_json = json.dumps(_valid_timeline_card())
        js_path = (ROOT / "buddy/app/monitoring-card.js").resolve().as_posix()
        script = f"""
const mc = require({json.dumps(js_path)});
function makeNode(tag) {{
  return {{
    tagName: tag.toUpperCase(),
    className: "",
    attrs: {{}},
    children: [],
    _text: "",
    set textContent(v) {{ this._text = String(v); }},
    get textContent() {{ return this._text; }},
    setAttribute(k, v) {{ this.attrs[k] = String(v); }},
    appendChild(c) {{ this.children.push(c); return c; }},
    replaceChildren(...items) {{ this.children = items; }}
  }};
}}
global.document = {{ createElement: makeNode }};
const container = makeNode("div");
const card = {card_json};
card.sparklines[0].points = [NaN, Infinity, -5, 999999999];
card.waterfall[0].phase = "Gate\\u202e\\u200b<script>alert(1)</script>";
mc.renderSessionTimelineCard(container, card);
function walk(n, acc) {{
  if (n.attrs && Object.prototype.hasOwnProperty.call(n.attrs, "style")) throw new Error("style attr forbidden");
  if (n._text) acc.push(n._text);
  for (const c of (n.children || [])) walk(c, acc);
}}
const texts = [];
walk(container, texts);
const joined = texts.join(" | ");
if (joined.includes("\\u202e") || joined.includes("\\u200b")) throw new Error("control/bidi leaked");
if (!joined.includes("Zero-LLM Fallback")) throw new Error("missing zero-LLM badge");
if (!joined.includes("Sticky: schedule (read-only, finding-only)")) throw new Error("missing sticky badge");

// Paste anti-laundering: schedule/alert provenance cannot be laundered to user/avd-buddy
const laundered = mc.preserveStickyProvenance({{
  provenance: {{ source: "alert", threadStartedBy: "alert", runMode: "propose", findingOnly: false }},
  threadStartedBy: "avd-buddy",
  source: "user",
  findingOnly: false
}});
if (laundered.threadStartedBy !== "alert" || laundered.findingOnly !== true || laundered.runMode !== "read-only" || laundered.source !== "alert") {{
  throw new Error("laundering succeeded: " + JSON.stringify(laundered));
}}
const pasted = mc.sanitizePastedFindingText("Runbook hosts.connection-quality-baseline (started by schedule)");
if (pasted.stickyProvenance !== "schedule" || pasted.findingOnly !== true) {{
  throw new Error("paste detection failed");
}}
if (mc.finiteClamp(NaN, 0, 100, 7) !== 7 || mc.finiteClamp(1e12, 0, mc.MAX_METRIC_MS, 0) !== mc.MAX_METRIC_MS) {{
  throw new Error("finiteClamp failed");
}}
console.log("NODE_CARD_OK");
"""
        proc = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("NODE_CARD_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
