# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline tests for Milestone 1: KQL catalog, MIT attribution, allowlists, and LA REST v1 validator (ADR 0082)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
for _rel in ("mcp_server", "scripts"):
    _p = str(ROOT / _rel)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from avd_swarm_mcp import kql_validator

NOTICE_LINE = "Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft."
APP_INSIGHTS_SHA = "1f382f0a5138ab55be8b7cfb3d81c92ed10959df"
AZMON_COMMUNITY_SHA = "cd43026ede6e873754e747b5fead43d7e0370ed6"

PHASE1_QUERY_IDS = (
    "wvd-host-input-delay-24h",
    "wvd-host-input-delay-per-process-24h",
    "wvd-host-perf-pressure-24h",
    "wvd-fslogix-rds-events-24h",
    "wvd-host-utilization-autoscale-24h",
    "wvd-ama-heartbeat-coverage-24h",
    "wvd-la-overquota-24h",
    "wvd-la-ingestion-audit-7d",
    "wvd-logon-phases-24h",
    "wvd-session-timeline-24h",
    "wvd-connection-quality-28d",
    "wvd-canary-ghost-trap-check-24h",
)

# Public synthetic GUIDs registered in scripts/public-ids.txt
PLACEHOLDER_GUID = "00000000-0000-0000-0000-000000000000"
WORKSPACE_GUID = "11111111-1111-1111-1111-111111111111"


class KqlCatalogAndAllowlistsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog_dir = ROOT / "catalog" / "kql"
        self.catalog_data = yaml.safe_load((self.catalog_dir / "catalog.yml").read_text(encoding="utf-8"))
        self.entries = {q["id"]: q for q in self.catalog_data["queries"]}

    def test_license_and_notice_attribution(self) -> None:
        lic = (self.catalog_dir / "LICENSE").read_text(encoding="utf-8")
        notice = (self.catalog_dir / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)
        self.assertIn(NOTICE_LINE, notice)
        self.assertIn(APP_INSIGHTS_SHA, notice)
        self.assertIn(AZMON_COMMUNITY_SHA, notice)
        self.assertIn("Workbooks/Windows Virtual Desktop/", notice)

    def test_catalog_schema_preserves_file_key_and_phase1_metadata(self) -> None:
        for q in self.catalog_data["queries"]:
            self.assertIn("file", q)
            self.assertNotIn("path", q, f"Catalog entry {q['id']} must use 'file:', never 'path:'")
            self.assertTrue((self.catalog_dir / q["file"]).is_file(), f"Missing KQL file for {q['id']}")

        for qid in PHASE1_QUERY_IDS:
            self.assertIn(qid, self.entries)
            entry = self.entries[qid]
            self.assertEqual(entry["tablePlan"], "analytics")
            self.assertLessEqual(float(entry["maxScanGb"]), 0.5)
            self.assertLessEqual(int(entry["rowCap"]), 200)
            self.assertEqual(entry["singleUser"], qid == "wvd-session-timeline-24h")
            self.assertEqual(entry["optIn"], qid == "wvd-host-input-delay-per-process-24h")
            sha = entry["upstreamSha"]
            if sha is not None:
                self.assertRegex(str(sha), r"\A[0-9a-f]{40}\Z")

        self.assertTrue(self.entries["wvd-signins-without-ca-24h"].get("optionalAddOn"))
        self.assertTrue(self.entries["wvd-fslogix-external-access-24h"].get("optionalAddOn"))

    def test_all_phase1_kql_files_have_notice_sha_ghost_trap_and_row_cap(self) -> None:
        for qid in PHASE1_QUERY_IDS:
            entry = self.entries[qid]
            kql_text = (self.catalog_dir / entry["file"]).read_text(encoding="utf-8")
            with self.subTest(qid=qid):
                self.assertIn(NOTICE_LINE, kql_text)
                if entry["upstreamSha"]:
                    self.assertIn(entry["upstreamSha"], kql_text)
                else:
                    self.assertIn("Authoring: native avd-swarm (MIT)", kql_text)
                self.assertIn('avd-security-canary=true', kql_text)
                self.assertIn("canary", kql_text.lower())
                self.assertIn(f"| take {entry['rowCap']}", kql_text)
                self.assertIn("ago(", kql_text)

    def test_phase1_query_domain_invariants(self) -> None:
        perf = (self.catalog_dir / "wvd-host-perf-pressure-24h.kql").read_text(encoding="utf-8")
        for counter in ("% Processor Time", "Processor Queue Length", "Available MBytes", "Avg. Disk sec/Read", "Avg. Disk sec/Write"):
            self.assertIn(counter, perf)

        delay = (self.catalog_dir / "wvd-host-input-delay-24h.kql").read_text(encoding="utf-8")
        self.assertIn("User Input Delay per Session", delay)

        delay_proc = (self.catalog_dir / "wvd-host-input-delay-per-process-24h.kql").read_text(encoding="utf-8")
        self.assertIn("User Input Delay per Process", delay_proc)

        fs_ev = (self.catalog_dir / "wvd-fslogix-rds-events-24h.kql").read_text(encoding="utf-8")
        self.assertIn("FSLogix", fs_ev)
        self.assertIn("TerminalServices", fs_ev)
        # RenderedDescription and EventData may only be referenced in comments explaining omission, never projected
        non_comment_lines = "\n".join(ln for ln in fs_ev.splitlines() if not ln.lstrip().startswith("//"))
        self.assertNotIn("RenderedDescription", non_comment_lines)
        self.assertNotIn("EventData", non_comment_lines)

        ama = (self.catalog_dir / "wvd-ama-heartbeat-coverage-24h.kql").read_text(encoding="utf-8")
        self.assertIn("Heartbeat", ama)
        self.assertIn("CheckAMAConfiguration", ama)

        overq = (self.catalog_dir / "wvd-la-overquota-24h.kql").read_text(encoding="utf-8")
        self.assertIn("_LogOperation", overq)
        self.assertIn("OverQuota", overq)

        ingest = (self.catalog_dir / "wvd-la-ingestion-audit-7d.kql").read_text(encoding="utf-8")
        self.assertIn("Usage", ingest)
        self.assertIn("IsBillable", ingest)

        q28 = (self.catalog_dir / "wvd-connection-quality-28d.kql").read_text(encoding="utf-8")
        self.assertIn("ago(28d)", q28)
        self.assertIn("series_decompose_anomalies", q28)
        self.assertEqual(self.entries["wvd-connection-quality-28d"]["maxTimespan"], "P28D")

        canary = (self.catalog_dir / "wvd-canary-ghost-trap-check-24h.kql").read_text(encoding="utf-8")
        canary_body = "\n".join(ln for ln in canary.splitlines() if not ln.lstrip().startswith("//"))
        self.assertIn("| project CheckType, SignalCount, LastSeen", canary_body)
        self.assertNotIn("SessionHostName", canary_body)
        self.assertNotIn("UserName", canary_body)

        timeline = (self.catalog_dir / "wvd-session-timeline-24h.kql").read_text(encoding="utf-8")
        timeline_body = "\n".join(ln for ln in timeline.splitlines() if not ln.lstrip().startswith("//"))
        self.assertNotIn("Source = SessionHostName", timeline_body)
        self.assertIn('Source = "WVDConnections"', timeline_body)
        self.assertIn("SessionHostName", timeline_body)

    def test_governance_allowlists_and_cost_aggregate_only(self) -> None:
        allow_dir = ROOT / "governance" / "allowlists"
        hosts = yaml.safe_load((allow_dir / "hosts.yml").read_text(encoding="utf-8"))
        cost = yaml.safe_load((allow_dir / "cost.yml").read_text(encoding="utf-8"))
        users = yaml.safe_load((allow_dir / "users.yml").read_text(encoding="utf-8"))
        intune = yaml.safe_load((allow_dir / "intune.yml").read_text(encoding="utf-8"))

        self.assertEqual(intune["kql"], [])

        for doc in (hosts, cost, users):
            for qid in doc["kql"]:
                self.assertIn(qid, self.entries)

        self.assertNotIn("wvd-session-timeline-24h", hosts["kql"])
        self.assertIn("wvd-host-input-delay-24h", hosts["kql"])
        self.assertIn("wvd-canary-ghost-trap-check-24h", hosts["kql"])

        self.assertEqual(
            set(cost["kql"]),
            {
                "wvd-hosts-without-connections-7d",
                "wvd-host-utilization-autoscale-24h",
                "wvd-la-ingestion-audit-7d",
                "wvd-la-overquota-24h",
            },
        )
        for qid in cost["kql"]:
            entry = self.entries[qid]
            self.assertFalse(entry.get("singleUser", False))
            self.assertTrue(set(entry["tables"]).isdisjoint({"Event", "SigninLogs", "SecurityEvent"}))

        self.assertIn("wvd-session-timeline-24h", users["kql"])
        self.assertIn("wvd-logon-phases-24h", users["kql"])
        self.assertIn("wvd-fslogix-rds-events-24h", users["kql"])


class KqlValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog_dir = ROOT / "catalog" / "kql"
        catalog_data = yaml.safe_load((self.catalog_dir / "catalog.yml").read_text(encoding="utf-8"))
        self.entries = {q["id"]: q for q in catalog_data["queries"]}
        self.timeline_entry = self.entries["wvd-session-timeline-24h"]
        self.timeline_kql = (self.catalog_dir / self.timeline_entry["file"]).read_text(encoding="utf-8")

    def test_validate_kql_params_accepts_valid_and_rejects_injections(self) -> None:
        clean = kql_validator.validate_kql_params(
            {
                "UserPrincipalName": "ａｌｉｃｅ.smith+avd@contoso.com",
                "UserAlias": "alice_01",
                "CorrelationId": PLACEHOLDER_GUID.upper(),
            },
            self.timeline_entry,
        )
        self.assertEqual(clean["UserPrincipalName"], "alice.smith+avd@contoso.com")
        self.assertEqual(clean["UserAlias"], "alice_01")
        self.assertEqual(clean["CorrelationId"], PLACEHOLDER_GUID)

        bad_cases = [
            {"ExtraParam": "foo"},
            {"UserPrincipalName": "not-a-upn"},
            {"UserPrincipalName": "alice' | take 1 // @contoso.com"},
            {"UserPrincipalName": 'alice"@contoso.com'},
            {"UserPrincipalName": "alice\\bob@contoso.com"},
            {"UserPrincipalName": "alice;drop@contoso.com"},
            {"UserPrincipalName": "alice|where@contoso.com"},
            {"UserPrincipalName": "alice`id`@contoso.com"},
            {"UserPrincipalName": "alice\nbob@contoso.com"},
            {"UserPrincipalName": "alice\rbob@contoso.com"},
            {"UserPrincipalName": "alice\u202ebob@contoso.com"},
            {"UserPrincipalName": "alice\u200bbob@contoso.com"},
            {"UserPrincipalName": "alice\x00bob@contoso.com"},
            {"UserPrincipalName": "alice\U000e0041@contoso.com"},
            {"UserAlias": "bad/alias"},
            {"UserAlias": "bad/*comment*/"},
            {"CorrelationId": "not-a-guid"},
            {"CorrelationId": f"{PLACEHOLDER_GUID}'; take 1"},
            {"UserPrincipalName": 123},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad), self.assertRaises(kql_validator.KqlValidationError):
                kql_validator.validate_kql_params(bad, self.timeline_entry)

    def test_encode_kql_string_literal(self) -> None:
        self.assertEqual(kql_validator.encode_kql_string_literal("alice@contoso.com"), "'alice@contoso.com'")
        self.assertEqual(kql_validator.encode_kql_string_literal("a'b\\c\nd"), r"'a\'b\\c\nd'")
        for bad in ("a\x00b", "a\u202eb", "a\u200bb", "a\x7fb"):
            with self.assertRaises(kql_validator.KqlValidationError):
                kql_validator.encode_kql_string_literal(bad)

    def test_render_catalog_kql_and_la_rest_v1_validation(self) -> None:
        params = {"UserPrincipalName": "alice@contoso.com", "CorrelationId": PLACEHOLDER_GUID}
        rendered = kql_validator.render_catalog_kql(self.timeline_entry, self.timeline_kql, params=params)
        self.assertIn("let targetUpn = 'alice@contoso.com';", rendered)
        self.assertIn("let targetAlias = '';", rendered)
        self.assertIn(f"let targetCorrId = '{PLACEHOLDER_GUID}';", rendered)
        self.assertNotIn("{{", rendered)

        valid_req = {
            "query": rendered,
            "timespan": "PT12H",
            "workspaces": [WORKSPACE_GUID],
        }
        validated = kql_validator.validate_la_rest_request(
            valid_req,
            self.timeline_entry,
            kql_text=None,
            params=params,
        )
        self.assertEqual(validated["timespan"], "PT12H")
        self.assertEqual(validated["workspaces"], [WORKSPACE_GUID])

        # Extra LA REST v1 keys (e.g., Prefer) refused
        with self.assertRaises(kql_validator.KqlValidationError):
            kql_validator.validate_la_rest_request(
                {**valid_req, "Prefer": "wait=600"},
                self.timeline_entry,
                kql_text=self.timeline_kql,
                params=params,
            )

        # Missing required key refused
        with self.assertRaises(kql_validator.KqlValidationError):
            kql_validator.validate_la_rest_request(
                {"query": rendered, "timespan": "PT12H"},
                self.timeline_entry,
                kql_text=self.timeline_kql,
                params=params,
            )

        # Timespan exceeding maxTimespan or invalid ISO 8601 refused
        for bad_ts in ("PT25H", "P2D", "P0D", "P", "PT", "24h", "P1D/P2D"):
            with self.subTest(bad_ts=bad_ts), self.assertRaises(kql_validator.KqlValidationError):
                kql_validator.validate_la_rest_request(
                    {**valid_req, "timespan": bad_ts},
                    self.timeline_entry,
                    kql_text=self.timeline_kql,
                    params=params,
                )

        # Workspace validation: empty, > 5, or injection chars refused
        for bad_ws in ([], [WORKSPACE_GUID] * 6, ["ws;drop"], ["ws/../other"], ["ws\u202e"]):
            with self.subTest(bad_ws=bad_ws), self.assertRaises(kql_validator.KqlValidationError):
                kql_validator.validate_la_rest_request(
                    {**valid_req, "workspaces": bad_ws},
                    self.timeline_entry,
                    kql_text=self.timeline_kql,
                    params=params,
                )

        # Inline / tampered query (including non-ASCII payloads) refused with KqlValidationError
        for bad_query in (rendered + "\n| where 1 == 1", rendered + "\n// café"):
            with self.subTest(bad_query=bad_query[-12:]), self.assertRaises(kql_validator.KqlValidationError):
                kql_validator.validate_la_rest_request(
                    {**valid_req, "query": bad_query},
                    self.timeline_entry,
                    kql_text=self.timeline_kql,
                    params=params,
                )

    def test_enforce_query_caps_sets_truncated_on_rows_timeout_or_scan(self) -> None:
        rows = [{"i": i} for i in range(5)]
        out_ok, trunc_ok = kql_validator.enforce_query_caps(rows, row_cap=5, timed_out=False, scan_gb=0.4, max_scan_gb=0.5)
        self.assertEqual(len(out_ok), 5)
        self.assertFalse(trunc_ok)

        out_row_cap, trunc_row_cap = kql_validator.enforce_query_caps(rows, row_cap=3)
        self.assertEqual(len(out_row_cap), 3)
        self.assertTrue(trunc_row_cap)

        out_to, trunc_to = kql_validator.enforce_query_caps(rows[:2], row_cap=5, timed_out=True)
        self.assertEqual(len(out_to), 2)
        self.assertTrue(trunc_to)

        out_scan, trunc_scan = kql_validator.enforce_query_caps(rows[:2], row_cap=5, scan_gb=0.6, max_scan_gb=0.5)
        self.assertEqual(len(out_scan), 2)
        self.assertTrue(trunc_scan)

    def test_check_table_plan_allowed_fail_closed_basic_aux_and_unknown(self) -> None:
        perf_entry = self.entries["wvd-host-input-delay-24h"]
        basic_entry = self.entries["wvd-session-diagnostics-basic-24h"]

        self.assertTrue(kql_validator.check_table_plan_allowed(perf_entry)[0])
        self.assertTrue(kql_validator.check_table_plan_allowed(perf_entry, {"Perf": "analytics"})[0])

        # Basic/Aux refused unless metered_explicit=True
        self.assertFalse(kql_validator.check_table_plan_allowed(basic_entry)[0])
        self.assertTrue(kql_validator.check_table_plan_allowed(basic_entry, {"ContainerLogV2": "basic"}, metered_explicit=True)[0])

        # Workspace table overrides and missing/unknown plans fail closed
        for bad_ws in ({}, {"Perf": "basic"}, {"Perf": "aux"}, {"Perf": "unknown"}, {"Perf": None}):
            self.assertFalse(kql_validator.check_table_plan_allowed(perf_entry, bad_ws)[0], bad_ws)

        # Even metered_explicit refuses unknown/missing workspace table plans
        self.assertFalse(kql_validator.check_table_plan_allowed(perf_entry, {"Perf": "unknown"}, metered_explicit=True)[0])

    def test_is_monitoring_triage_enabled(self) -> None:
        self.assertTrue(kql_validator.is_monitoring_triage_enabled({}))
        self.assertTrue(kql_validator.is_monitoring_triage_enabled({"AVD_MONITORING_TRIAGE": "1"}))
        self.assertTrue(kql_validator.is_monitoring_triage_enabled({"AVD_MONITORING_TRIAGE": "true"}))
        for off in ("0", "false", "FALSE", "off", " Off "):
            self.assertFalse(kql_validator.is_monitoring_triage_enabled({"AVD_MONITORING_TRIAGE": off}), off)


if __name__ == "__main__":
    unittest.main()
