# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for docs/standing-cost-ledger.json, docs/workbench-parity-checklist.md, and templates/buddy/main.bicep invariants."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LEDGER_PATH = ROOT / "docs/standing-cost-ledger.json"
CHECKLIST_PATH = ROOT / "docs/workbench-parity-checklist.md"
BICEP_PATH = ROOT / "templates/buddy/main.bicep"
PUBLIC_IDS_PATH = ROOT / "scripts/public-ids.txt"

GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LOCAL_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[A-Za-z0-9._-]+|/(?:Users|home)/[A-Za-z0-9._-]+/)")


class StandingCostLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        self.bicep = BICEP_PATH.read_text(encoding="utf-8")
        self.checklist = CHECKLIST_PATH.read_text(encoding="utf-8")

    def test_ledger_metadata_and_priced_items(self) -> None:
        self.assertEqual(self.ledger["schemaVersion"], "standing-cost-ledger/v1")
        self.assertEqual(self.ledger["pricingDate"], "2026-12-26")
        self.assertEqual(self.ledger["region"], "centralus")
        self.assertEqual(self.ledger["currency"], "USD")
        self.assertLessEqual(self.ledger["idleMonthlyTotalUsd"], 1.00)
        self.assertLessEqual(self.ledger["postGrantWorstCaseMonthlyUsd"], 1.00)
        self.assertEqual(self.ledger["maxAllowedIdleMonthlyUsd"], 1.00)

        items = self.ledger["items"]
        self.assertGreaterEqual(len(items), 5)
        required_item_keys = {
            "resource",
            "region",
            "sku",
            "quantity",
            "unitPriceUsd",
            "billingUnit",
            "monthlyRecurringUsd",
            "pricingTimestamp",
            "freeGrantAssumptions",
            "status",
        }
        for item in items:
            self.assertTrue(required_item_keys.issubset(item.keys()), f"Missing keys in {item}")
            self.assertEqual(item["status"], "priced")
            self.assertEqual(item["region"], "centralus")
            self.assertEqual(item["pricingTimestamp"], "2026-12-26")
            self.assertIsInstance(item["unitPriceUsd"], (int, float))
            self.assertIsInstance(item["monthlyRecurringUsd"], (int, float))
            self.assertTrue(str(item["freeGrantAssumptions"]).strip())

    def test_centralus_2026_12_26_rates_addons_and_free_grant(self) -> None:
        rates = self.ledger["unitRates"]
        self.assertAlmostEqual(rates["standardVcpuActivePerSec"], 0.000024, places=9)
        self.assertAlmostEqual(rates["standardVcpuIdlePerSec"], 0.000003, places=9)
        self.assertAlmostEqual(rates["standardMemoryActivePerGibSec"], 0.000003, places=9)
        self.assertAlmostEqual(rates["standardMemoryIdlePerGibSec"], 0.000003, places=9)
        self.assertAlmostEqual(rates["standardRequestsPerMillion"], 0.40, places=6)

        addons = self.ledger["disabledAddonMeters"]
        expected_addons = {
            "Environment Private Endpoint",
            "Environment Planned Maintenance Hour",
            "Environment Management Hour",
            "Dedicated Plan Management",
        }
        self.assertEqual(set(addons.keys()), expected_addons)
        for name, cfg in addons.items():
            self.assertFalse(cfg["enabled"], f"{name} must be disabled")
            self.assertEqual(cfg["monthlyUsd"], 0.0, f"{name} must be $0.00")

        grant = self.ledger["subscriptionFreeGrant"]
        self.assertEqual(grant["vcpuSecondsPerMonth"], 180000)
        self.assertEqual(grant["gibSecondsPerMonth"], 360000)
        self.assertEqual(grant["requestsPerMonth"], 2000000)
        self.assertTrue(grant["sharedAcrossSubscription"])
        self.assertIn("shared", grant["caveat"].lower())

    def test_scanner_noise_math_free_grant_and_post_grant_worst_case(self) -> None:
        rates = self.ledger["unitRates"]
        grant = self.ledger["subscriptionFreeGrant"]
        model = self.ledger["scannerNoiseModel"]

        vcpu = float(model["replicaVcpu"])
        mem = float(model["replicaMemoryGib"])
        cooldown = float(model["cooldownWindowSeconds"])
        wakeups = float(model["wakeupsPerMonth"])
        reqs = float(model["requestsPerMonth"])

        self.assertEqual(vcpu, 0.25)
        self.assertEqual(mem, 0.5)
        self.assertEqual(cooldown, 300)

        vcpu_secs = wakeups * vcpu * cooldown
        gib_secs = wakeups * mem * cooldown
        cons = model["monthlyConsumption"]
        self.assertAlmostEqual(cons["vcpuSeconds"], vcpu_secs, places=6)
        self.assertAlmostEqual(cons["gibSeconds"], gib_secs, places=6)
        self.assertEqual(cons["requests"], reqs)

        # Scenario 1: Within shared subscription free grant -> $0.00
        self.assertLessEqual(vcpu_secs, grant["vcpuSecondsPerMonth"])
        self.assertLessEqual(gib_secs, grant["gibSecondsPerMonth"])
        self.assertLessEqual(reqs, grant["requestsPerMonth"])
        within = model["withinFreeGrant"]
        self.assertEqual(within["monthlyUsd"], 0.0)
        self.assertEqual(self.ledger["idleMonthlyTotalUsd"], 0.0)

        # Scenario 2: Post-grant exhausted worst-case (entire cooldown at active rate) <= $1.00/mo
        worst = model["postGrantWorstCase"]
        expected_vcpu_usd = round(vcpu_secs * rates["standardVcpuActivePerSec"], 6)
        expected_mem_usd = round(gib_secs * rates["standardMemoryActivePerGibSec"], 6)
        expected_req_usd = round((reqs / 1_000_000.0) * rates["standardRequestsPerMillion"], 6)
        expected_worst_total = round(expected_vcpu_usd + expected_mem_usd + expected_req_usd, 6)

        self.assertAlmostEqual(worst["vcpuUsd"], expected_vcpu_usd, places=6)
        self.assertAlmostEqual(worst["memoryUsd"], expected_mem_usd, places=6)
        self.assertAlmostEqual(worst["requestsUsd"], expected_req_usd, places=6)
        self.assertAlmostEqual(worst["totalMonthlyUsd"], expected_worst_total, places=6)
        self.assertAlmostEqual(self.ledger["postGrantWorstCaseMonthlyUsd"], expected_worst_total, places=6)
        self.assertLessEqual(expected_worst_total, 1.00)

        # Scenario 3: Post-grant active + idle split <= $1.00/mo
        split = model["postGrantActiveIdleSplit"]
        active_s = float(split["activeSecondsPerWake"])
        idle_s = float(split["idleSecondsPerWake"])
        self.assertEqual(active_s + idle_s, cooldown)
        exp_active_vcpu = round(wakeups * vcpu * active_s * rates["standardVcpuActivePerSec"], 6)
        exp_idle_vcpu = round(wakeups * vcpu * idle_s * rates["standardVcpuIdlePerSec"], 6)
        exp_split_mem = round(
            wakeups * mem * (active_s * rates["standardMemoryActivePerGibSec"] + idle_s * rates["standardMemoryIdlePerGibSec"]),
            6,
        )
        exp_split_total = round(exp_active_vcpu + exp_idle_vcpu + exp_split_mem + expected_req_usd, 6)
        self.assertAlmostEqual(split["activeVcpuUsd"], exp_active_vcpu, places=6)
        self.assertAlmostEqual(split["idleVcpuUsd"], exp_idle_vcpu, places=6)
        self.assertAlmostEqual(split["memoryUsd"], exp_split_mem, places=6)
        self.assertAlmostEqual(split["requestsUsd"], expected_req_usd, places=6)
        self.assertAlmostEqual(split["totalMonthlyUsd"], exp_split_total, places=6)
        self.assertLessEqual(exp_split_total, 1.00)

    def test_bicep_standing_cost_and_security_invariants(self) -> None:
        assertions = self.ledger["bicepAssertions"]
        self.assertEqual(assertions["templatePath"], "templates/buddy/main.bicep")
        self.assertEqual(assertions["minReplicas"], 0)
        self.assertEqual(assertions["maxReplicas"], 1)
        self.assertEqual(assertions["cpu"], 0.25)
        self.assertEqual(assertions["memory"], "0.5Gi")
        self.assertFalse(assertions["privateEndpointEnabled"])
        self.assertFalse(assertions["plannedMaintenanceEnabled"])
        self.assertTrue(assertions["appInsightsDisabled"])
        self.assertFalse(assertions["tokenStoreEnabled"])

        self.assertRegex(self.bicep, r"minReplicas:\s*0\b")
        self.assertRegex(self.bicep, r"maxReplicas:\s*1\b")
        self.assertIn("cpu: json('0.25')", self.bicep)
        self.assertIn("memory: '0.5Gi'", self.bicep)
        self.assertRegex(self.bicep, r"name:\s*'APPINSIGHTS_DISABLED',\s*value:\s*'true'")
        self.assertRegex(self.bicep, r"tokenStore:\s*\{\s*enabled:\s*false\s*\}")
        self.assertNotIn("Microsoft.Network/privateEndpoints", self.bicep)
        self.assertNotIn("plannedMaintenance", self.bicep)
        self.assertNotIn("workloadProfiles", self.bicep)

        # Verify ca-avdswarm-mcp is priced in the standing cost ledger alongside Buddy
        ledger_text = json.dumps(self.ledger)
        self.assertIn("ca-avdswarm-mcp", ledger_text)
        mcp_items = [i for i in self.ledger["items"] if "ca-avdswarm-mcp" in str(i.get("resource", ""))]
        self.assertGreaterEqual(len(mcp_items), 1)
        for item in mcp_items:
            self.assertEqual(item["region"], "centralus")
            self.assertEqual(item["pricingTimestamp"], "2026-12-26")
            self.assertEqual(item["status"], "priced")

    def test_parity_checklist_required_gates_and_headers(self) -> None:
        self.assertIn("Personal research project", self.checklist)
        self.assertIn("not affiliated with", self.checklist.lower())
        self.assertIn("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'", self.checklist)
        self.assertIn("require-trusted-types-for 'script'; trusted-types default", self.checklist)
        self.assertIn("<= 80 KB", self.checklist)
        self.assertIn("<= 350 KB", self.checklist)
        self.assertIn("file://", self.checklist)
        self.assertIn("axe-core", self.checklist)
        self.assertIn("never", self.checklist.lower())
        self.assertIn("HTTP 502", self.checklist)
        self.assertIn("tier2-posture-unavailable", self.checklist)
        self.assertIn("7-Point Workbench Fold Gate", self.checklist)
        for tool in ("Benchmark", "Linecheck", "Customizer", "Interrogate", "Second Brain Lineage"):
            self.assertIn(tool, self.checklist)
            self.assertIn("Separate", self.checklist)

    def test_group_b_active_scenarios_table_storage_and_notes(self) -> None:
        self.assertEqual(self.ledger["pricingDate"], "2026-12-26")
        self.assertEqual(self.ledger["groupBPricingDate"], "2026-12-28")
        for item in self.ledger["items"]:
            self.assertEqual(item["monthlyRecurringUsd"], 0.0)
            self.assertEqual(item["pricingTimestamp"], "2026-12-26")

        scenarios = self.ledger["groupBActiveScenarios"]
        self.assertEqual(scenarios["pricingDate"], "2026-12-28")

        table = scenarios["tableStorageStandardLrs"]
        self.assertEqual(table["pricingSource"], "azure-mcp/pricing_get")
        self.assertEqual(table["region"], "centralus")
        self.assertEqual(table["pricingDate"], "2026-12-28")
        self.assertEqual(
            table["tables"],
            ["ledger", "reservations", "f0budget", "nonces", "jobs", "state"],
        )

        meters = table["meters"]
        self.assertAlmostEqual(meters["lrsDataStoredPerGbMonth"], 0.045, places=6)
        for op_key in (
            "readOperationsPer10k",
            "writeOperationsPer10k",
            "batchWriteOperationsPer10k",
            "listOperationsPer10k",
            "scanOperationsPer10k",
            "deleteOperationsPer10k",
        ):
            self.assertAlmostEqual(meters[op_key], 0.00036, places=6)

        model = table["activeOpsModel"]
        expected_ops = round(model["turns"] * model["tableOpsPerTurn"] * model["retryFactor"])
        self.assertEqual(model["totalOperations"], expected_ops)
        self.assertEqual(expected_ops, 16800)
        expected_ops_usd = round((expected_ops / 10000.0) * meters["readOperationsPer10k"], 4)
        expected_storage_usd = round(model["storageGb"] * meters["lrsDataStoredPerGbMonth"], 4)
        self.assertAlmostEqual(model["operationsCostUsd"], expected_ops_usd, places=6)
        self.assertAlmostEqual(model["storageCostUsd"], expected_storage_usd, places=6)
        self.assertAlmostEqual(model["totalMonthlyUsd"], round(expected_ops_usd + expected_storage_usd, 4), places=6)
        self.assertAlmostEqual(model["totalMonthlyUsd"], 0.0456, places=6)

        apps = scenarios["companionContainerApps"]
        self.assertIn("ca-avdswarm-agents", apps["apps"])
        self.assertIn("ca-avdswarm-mcp-spike", apps["apps"])
        self.assertIn("eastus2", apps["regions"])
        self.assertIn("centralus", apps["regions"])
        self.assertEqual(apps["maxReplicas1CombinedFreeGrantWakesPerMonth"], 342)
        self.assertEqual(apps["maxReplicas2CombinedFreeGrantWakesPerMonth"], 171)
        self.assertIn("scaleToZero: false", apps["scaleToZeroFalseNote"])
        self.assertLessEqual(apps["isolatedBuddyMonthlyCeilingUsd"], 1.0)

        cs = scenarios["contentSafetyF0"]
        self.assertEqual(cs["sku"], "F0")
        self.assertEqual(cs["maxResourcesPerSubscription"], 1)
        self.assertEqual(cs["throttleRps"], 5)
        self.assertEqual(cs["overageUsd"], 0.0)

        la = scenarios["logAnalytics"]
        self.assertIs(la["enableKqlLogsDefault"], False)
        self.assertEqual(la["disabledMonthlyUsd"], 0.0)
        self.assertEqual(la["enabledSku"], "PerGB2018")

        budgets = scenarios["budgetAlerts"]
        self.assertEqual(budgets["s1aMonthlyBudgetUsd"], 50)
        self.assertEqual(budgets["buddyMonthlyBudgetUsd"], 1)
        self.assertEqual(budgets["mcpMonthlyBudgetUsd"], 1)

    def test_phase_b_active_scenarios_blob_networking_and_f0(self) -> None:
        self.assertEqual(self.ledger["phaseBPricingDate"], "2026-12-28")
        pb = self.ledger["phaseBActiveScenarios"]
        self.assertEqual(pb["pricingDate"], "2026-12-28")

        blob = pb["missionsBlobHotLrs"]
        self.assertEqual(blob["pricingSource"], "azure-mcp/pricing_get")
        self.assertAlmostEqual(blob["capacityPerGbMonthUsd"], 0.0184, places=6)
        self.assertEqual(blob["globalCapMiB"], 512)
        self.assertAlmostEqual(
            blob["maxCapacityMonthlyUsd"],
            round(blob["globalCapGb"] * blob["capacityPerGbMonthUsd"], 4),
            places=6,
        )
        self.assertEqual(blob["retentionDays"], 90)
        self.assertAlmostEqual(blob["transactions"]["writePer10kUsd"], 0.05, places=6)
        self.assertAlmostEqual(blob["transactions"]["readPer10kUsd"], 0.004, places=6)
        self.assertAlmostEqual(blob["transactions"]["listPer10kUsd"], 0.05, places=6)

        net = pb["storageNetworking"]
        self.assertEqual(net["defaultMode"], "service-endpoint")
        self.assertEqual(net["serviceEndpointDefault"]["monthlyRecurringUsd"], 0.0)
        pe = net["privateEndpointOptIn"]
        self.assertEqual(pe["privateEndpointCount"], 2)
        self.assertEqual(pe["privateDnsZoneCount"], 2)
        exp_pe_mo = round(pe["privateEndpointCount"] * pe["privateEndpointHourlyUsd"] * pe["hoursPerMonth"], 2)
        exp_dns_mo = round(pe["privateDnsZoneCount"] * pe["privateDnsZoneMonthlyUsd"], 2)
        self.assertAlmostEqual(pe["privateEndpointsMonthlyUsd"], exp_pe_mo, places=2)
        self.assertAlmostEqual(pe["privateDnsZonesMonthlyUsd"], exp_dns_mo, places=2)
        self.assertAlmostEqual(pe["fixedMonthlyTotalUsd"], round(exp_pe_mo + exp_dns_mo, 2), places=2)

        aca = pb["combinedAcaFreeGrant"]
        self.assertEqual(len(aca["apps"]), 4)
        self.assertIn("ca-avdswarm-agents", aca["apps"])
        rates = self.ledger["unitRates"]
        exp_wake = round(0.5 * 300 * rates["standardVcpuActivePerSec"] + 1.0 * 300 * rates["standardMemoryActivePerGibSec"], 6)
        self.assertAlmostEqual(aca["agentsWakeActiveCostUsd"], exp_wake, places=6)

        f0 = pb["promptShieldsF0MonthlyBurn"]
        self.assertEqual(f0["monthlyRecordLimit"], 5000)
        self.assertEqual(f0["secopsReservedRecords"], 1500)
        self.assertEqual(f0["workbenchAvailableRecords"], 3500)
        self.assertEqual(f0["rpsCeiling"], 5)
        self.assertEqual(f0["overageUsd"], 0.0)

    def test_encoding_and_public_safety_isolation(self) -> None:
        allowed_ids = {
            line.split()[0].lower()
            for line in PUBLIC_IDS_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for path in (LEDGER_PATH, CHECKLIST_PATH, Path(__file__)):
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM forbidden in {path}")
            self.assertNotIn(b"\r\n", raw, f"CRLF forbidden in {path}")
            text = raw.decode("utf-8")
            self.assertEqual(LOCAL_USER_PATH_RE.findall(text), [], f"Local user path forbidden in {path}")
            for guid in GUID_RE.findall(text):
                self.assertIn(guid.lower(), allowed_ids, f"Unallowlisted GUID {guid} in {path}")
            self.assertEqual(EMAIL_RE.findall(text), [], f"Email address forbidden in {path}")


if __name__ == "__main__":
    unittest.main()
