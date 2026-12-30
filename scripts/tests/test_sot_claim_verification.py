# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline deterministic Phase 2 tests for avd-ops/docs/sot-claim-verification-spec.md sections 4-5.

Pure Python standard library only; zero network calls, zero third-party deps, zero non-ASCII bytes.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import itertools
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gate"))

import claim_check as cc
from avd_gate import apply as gate_apply
from avd_gate import evidence as gate_evidence
from sot_tools import ingest_pin_status
from sot_tools import verify_sot_claims as sot

NOW_UTC = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
NOW_ISO = "2026-12-22T12:00:00Z"
TEST_COMMIT = "a" * 40


def _synthetic_bundle() -> tuple[dict, dict, dict]:
    index_doc = {
        "schema": "avd-assess-index/v1",
        "references": [
            {
                "id": "pub-ref",
                "title": "Public Ref",
                "url": "https://learn.microsoft.com/en-us/azure/virtual-desktop/overview",
                "pin": f"Learn git_commit_id {TEST_COMMIT}, updated_at 2026-12-01",
                "clouds": ["commercial", "usgov"],
                "claims": [
                    {
                        "id": "pub-claim",
                        "kind": "published",
                        "says": "Published canonical statement.",
                    },
                    {
                        "id": "comm-only",
                        "kind": "published",
                        "clouds": ["commercial"],
                        "says": "Commercial-only canonical statement.",
                    },
                    {
                        "id": "prior-claim",
                        "kind": "prior",
                        "says": "Prior unverified hypothesis.",
                    },
                    {
                        "id": "disagreed-claim",
                        "kind": "published",
                        "says": "Original statement contradicted by obs.",
                    },
                    {
                        "id": "extended-claim",
                        "kind": "published",
                        "says": "Original statement extended by obs.",
                    },
                ],
            },
            {
                "id": "dep-ref",
                "title": "Deprecated Ref",
                "url": "https://learn.microsoft.com/en-us/azure/virtual-desktop/legacy",
                "pin": f"Learn git_commit_id {TEST_COMMIT}, updated_at 2026-10-01",
                "deprecated": {"replacedBy": "ref:pub-ref#pub-claim"},
                "clouds": ["commercial", "usgov"],
                "claims": [
                    {
                        "id": "old-claim",
                        "kind": "published",
                        "deprecated": {"replacedBy": "ref:pub-ref#pub-claim"},
                        "says": "Deprecated canonical statement.",
                    }
                ],
            },
        ],
        "observations": [
            {
                "id": "obs-disagrees",
                "claim": "ref:pub-ref#disagreed-claim",
                "verdict": "disagrees",
                "clouds": ["commercial"],
                "observed": "Lab measurement contradicted the claim.",
                "evidence": [
                    f"https://github.com/avd-ops/avd-assess/blob/{TEST_COMMIT}/README.md"
                ],
            },
            {
                "id": "obs-extends",
                "claim": "ref:pub-ref#extended-claim",
                "verdict": "extends",
                "clouds": ["commercial", "usgov"],
                "observed": "Lab measurement adds a sovereign caveat.",
                "evidence": [
                    f"https://github.com/avd-ops/avd-assess/blob/{TEST_COMMIT}/README.md"
                ],
            },
        ],
        "gaps": [
            {
                "id": "sample-gap",
                "title": "Sample Gap",
                "summary": "No upstream source yet.",
            }
        ],
    }
    cloud_envs_doc = {
        "schema": "avd-cloud-environments/v1",
        "version": 1,
        "environments": [
            {
                "id": "commercial",
                "capabilities": {
                    "win365Supported": True,
                    "win365RequiresAnc": False,
                    "win365Frontline": True,
                    "entraKerberosAzureFiles": True,
                    "experimentalFeature": "unknown",
                },
            },
            {
                "id": "usgov",
                "capabilities": {
                    "win365Supported": True,
                    "win365RequiresAnc": True,
                    "win365Frontline": False,
                    "entraKerberosAzureFiles": True,
                    "experimentalFeature": "unknown",
                },
            },
        ],
        "clouds": {
            "commercial": {
                "capabilities": {
                    "win365Supported": True,
                    "win365RequiresAnc": False,
                    "win365Frontline": True,
                    "entraKerberosAzureFiles": True,
                    "experimentalFeature": "unknown",
                }
            },
            "usgov": {
                "capabilities": {
                    "win365Supported": True,
                    "win365RequiresAnc": True,
                    "win365Frontline": False,
                    "entraKerberosAzureFiles": True,
                    "experimentalFeature": "unknown",
                }
            },
        },
    }
    bindings_doc = {
        "schema": "avd-c26-bindings/v1",
        "version": 1,
        "bindings": {
            "commercial": {
                "win365Supported": ["ref:pub-ref#pub-claim"],
                "win365RequiresAnc": ["ref:pub-ref#pub-claim"],
                "win365Frontline": ["ref:pub-ref#pub-claim"],
                "entraKerberosAzureFiles": ["ref:pub-ref#pub-claim"],
                "experimentalFeature": ["ref:pub-ref#pub-claim"],
            },
            "usgov": {
                "win365Supported": ["ref:pub-ref#pub-claim"],
                "win365RequiresAnc": ["ref:pub-ref#pub-claim"],
                "win365Frontline": ["ref:pub-ref#pub-claim"],
                "entraKerberosAzureFiles": ["ref:pub-ref#pub-claim"],
                "experimentalFeature": ["ref:pub-ref#pub-claim"],
            },
        },
    }
    return index_doc, cloud_envs_doc, bindings_doc


def _write_trusted_store(store_dir: Path, index_doc: dict, status_by_slug: dict, checked_at: str = NOW_ISO) -> None:
    eligible = sorted(ingest_pin_status.eligible_ref_ids(index_doc))
    pin_status = {
        "schema": "avd-assess-pin-status/v1",
        "checkedAtUtc": checked_at,
        "sourceCommit": TEST_COMMIT,
        "eligibleRefCount": len(eligible),
        "references": {slug: status_by_slug[slug] for slug in eligible},
    }
    raw_bytes = json.dumps(pin_status, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    record = {
        "schema": ingest_pin_status.STORE_SCHEMA,
        "sourceCommit": TEST_COMMIT,
        "checkedAtUtc": checked_at,
        "verifiedAtUtc": NOW_ISO,
        "sha256": digest,
        "pinStatusBytesB64": base64.b64encode(raw_bytes).decode("ascii"),
        "provenance": {
            "repo": ingest_pin_status.EXPECTED_REPO,
            "workflow": ingest_pin_status.EXPECTED_WORKFLOW,
            "ref": ingest_pin_status.EXPECTED_REF,
            "predicateType": ingest_pin_status.EXPECTED_PREDICATE,
        },
    }
    store_dir.mkdir(parents=True, exist_ok=True)
    target = store_dir / f"{TEST_COMMIT}.store.json"
    target.write_text(json.dumps(record), encoding="utf-8")


def _valid_c26_plan(cloud: str = "commercial", **extra) -> dict:
    plan = {
        "planId": "plan-sot-test-01",
        "action": "host.drain",
        "cloud": cloud,
        "targetSurface": "avd",
        "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
        "why": {"kind": "fix", "decision": "dec-0001", "cloud": cloud},
        "rollback": {"restoreAllowNewSession": True},
        "preconditionState": {
            "cloud": cloud,
            "targetDigest": "host-digest-01",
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
    plan.update(extra)
    return plan


class PinsAndStoreTests(unittest.TestCase):
    def test_vendored_pins_verify_with_pure_stdlib(self) -> None:
        self.assertNotIn("yaml", sys.modules.get("claim_check", object()).__dict__)
        ok, errs = cc.verify_pins(ROOT)
        self.assertTrue(ok, errs)
        self.assertEqual(errs, [])

        pins = json.loads((ROOT / "contracts/PINS.json").read_text(encoding="utf-8"))
        tampered = copy.deepcopy(pins)
        tampered["sources"]["avd-assess"]["files"]["index.json"] = "0" * 64
        ok_bad, bad_errs = cc.verify_pins(ROOT, pins_doc=tampered)
        self.assertFalse(ok_bad)
        self.assertIn("hash-mismatch:index.json", bad_errs)

        turn = {
            "claims": [
                {
                    "claim_type": "sot_citation",
                    "consequence": "advisory",
                    "sot_citations": ["ref:bastion#admin-path"],
                }
            ]
        }
        res = cc.verify_sot_turn(turn, "commercial", ROOT, pins_doc=tampered)
        self.assertFalse(res["bundleHashOk"])
        self.assertEqual(res["verdicts"][0]["verdict"], cc.UNSUPPORTED)
        self.assertIn("sot-bundle-hash-mismatch", res["verdicts"][0]["reasons"])

    def test_missing_file_in_pins_fails_closed(self) -> None:
        pins = {"files": {"does-not-exist.json": "1" * 64}}
        ok, errs = cc.verify_pins(ROOT, pins_doc=pins)
        self.assertFalse(ok)
        self.assertIn("missing-file:does-not-exist.json", errs)

    def test_trusted_store_rejects_absent_stale_incomplete_and_caller_digest(self) -> None:
        idx, ce, cb = _synthetic_bundle()
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            # Absent store -> pin-status-unavailable
            status, err = ingest_pin_status.load_trusted_pin_status(str(store), TEST_COMMIT, idx, now_utc=NOW_UTC)
            self.assertIsNone(status)
            self.assertTrue(err.startswith("pin-status-unavailable"), err)

            # Stale (>14 days) -> rejected
            _write_trusted_store(
                store,
                idx,
                {"pub-ref": {"status": "ok"}, "dep-ref": {"status": "ok"}},
                checked_at="2026-11-01T00:00:00Z",
            )
            status_stale, err_stale = ingest_pin_status.load_trusted_pin_status(
                str(store), TEST_COMMIT, idx, now_utc=NOW_UTC
            )
            self.assertIsNone(status_stale)
            self.assertTrue(err_stale.startswith("pin-status-unavailable"), err_stale)

            # Incomplete (missing deprecated ref dep-ref) -> rejected
            bad_status = {
                "schema": "avd-assess-pin-status/v1",
                "checkedAtUtc": NOW_ISO,
                "sourceCommit": TEST_COMMIT,
                "eligibleRefCount": 1,
                "references": {"pub-ref": {"status": "ok"}},
            }
            raw = json.dumps(bad_status, sort_keys=True).encode("utf-8")
            rec = {
                "schema": ingest_pin_status.STORE_SCHEMA,
                "sourceCommit": TEST_COMMIT,
                "checkedAtUtc": NOW_ISO,
                "verifiedAtUtc": NOW_ISO,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "pinStatusBytesB64": base64.b64encode(raw).decode("ascii"),
                "provenance": {
                    "repo": ingest_pin_status.EXPECTED_REPO,
                    "workflow": ingest_pin_status.EXPECTED_WORKFLOW,
                    "ref": ingest_pin_status.EXPECTED_REF,
                    "predicateType": ingest_pin_status.EXPECTED_PREDICATE,
                },
            }
            (store / f"{TEST_COMMIT}.store.json").write_text(json.dumps(rec), encoding="utf-8")
            st_inc, err_inc = ingest_pin_status.load_trusted_pin_status(
                str(store), TEST_COMMIT, idx, now_utc=NOW_UTC
            )
            self.assertIsNone(st_inc)
            self.assertTrue(err_inc.startswith("pin-status-unavailable"), err_inc)

            # Valid record with deprecated ref marked unavailable preserves failureCategory
            _write_trusted_store(
                store,
                idx,
                {
                    "pub-ref": {"status": "ok"},
                    "dep-ref": {"status": "unavailable", "failureCategory": "timeout"},
                },
                checked_at=NOW_ISO,
            )
            turn = {
                "claims": [
                    {
                        "claim_type": "sot_citation",
                        "consequence": "advisory",
                        "sot_citations": ["ref:dep-ref#old-claim"],
                    }
                ]
            }
            res = sot.verify_turn(
                turn,
                estate_cloud="commercial",
                index_doc=idx,
                cloud_envs_doc=ce,
                c26_bindings_doc=cb,
                store_dir=str(store),
                expected_commit=TEST_COMMIT,
                now_utc=NOW_UTC,
            )
            v = res["verdicts"][0]
            self.assertEqual(v["verdict"], cc.UNCHECKED)
            self.assertIn("deprecated-sot-ref", v["reasons"])
            self.assertIn("pin-check-unavailable", v["reasons"])
            self.assertEqual(v["failureCategories"].get("dep-ref"), "timeout")


class EvidenceC26WriteGateTests(unittest.TestCase):
    def test_canonical_c26_mapping_and_storage_url_builder(self) -> None:
        comm = gate_evidence.resolve_cloud_environment("commercial")
        self.assertEqual(comm["resourceManager"], "https://management.azure.com")
        self.assertEqual(comm["mgGraphEnvironment"], "Global")
        self.assertEqual(comm["logAnalyticsEndpoint"], "https://api.loganalytics.io")
        self.assertEqual(comm["storageEndpointSuffix"], "core.windows.net")
        self.assertIs(comm["capabilities"]["win365Supported"], True)
        self.assertIs(comm["capabilities"]["win365RequiresAnc"], False)
        self.assertIs(comm["capabilities"]["win365Frontline"], True)
        self.assertIs(comm["capabilities"]["win365FrontlineShared"], True)

        gov = gate_evidence.resolve_cloud_environment("usgov")
        self.assertEqual(gov["resourceManager"], "https://management.usgovcloudapi.net")
        self.assertEqual(gov["mgGraphEnvironment"], "USGov")
        self.assertEqual(gov["logAnalyticsEndpoint"], "https://api.loganalytics.us")
        self.assertEqual(gov["storageEndpointSuffix"], "core.usgovcloudapi.net")
        self.assertIs(gov["capabilities"]["win365RequiresAnc"], False)
        self.assertIs(gov["capabilities"]["win365Frontline"], True)
        self.assertIs(gov["capabilities"]["win365FrontlineSupported"], True)
        self.assertIs(gov["capabilities"]["win365FrontlineShared"], False)
        self.assertIs(gov["capabilities"]["confidentialVms"], False)
        self.assertIs(gov["capabilities"]["bastionDeveloperSku"], False)

        self.assertEqual(
            gate_evidence.build_storage_service_url("stcontoso01", "queue", gov["storageEndpointSuffix"]),
            "https://stcontoso01.queue.core.usgovcloudapi.net",
        )
        with self.assertRaises(ValueError):
            gate_evidence.build_storage_service_url("BAD-NAME", "blob", "core.windows.net")
        with self.assertRaises(ValueError):
            gate_evidence.build_storage_service_url("stcontoso01", "ftp", "core.windows.net")
        with self.assertRaises(ValueError):
            gate_evidence.build_storage_service_url("stcontoso01", "blob", "evil.example")

    def test_missing_cloud_and_three_state_unknown_block_writes(self) -> None:
        missing_cloud = _valid_c26_plan()
        del missing_cloud["cloud"]
        self.assertTrue(any("missing required 'cloud'" in r for r in gate_evidence.cloud_refusals(missing_cloud)))
        self.assertEqual(gate_apply.check_plan(missing_cloud)["status"], "refused")

        # Unknown win365RequiresAnc MUST block MHN writes (never default to False)
        custom_envs = copy.deepcopy(gate_evidence.CLOUD_ENVIRONMENTS)
        custom_envs["commercial"]["capabilities"]["win365RequiresAnc"] = "unknown"
        mhn_plan = _valid_c26_plan("commercial", targetSurface="win365", networkConnectionType="mhn")
        reasons = gate_evidence.cloud_refusals(mhn_plan, cloud_envs=custom_envs)
        self.assertTrue(any("win365RequiresAnc='unknown'" in r for r in reasons), reasons)

        # Unknown win365Supported blocks win365 writes
        custom_envs2 = copy.deepcopy(gate_evidence.CLOUD_ENVIRONMENTS)
        custom_envs2["commercial"]["capabilities"]["win365Supported"] = "unknown"
        r2 = gate_evidence.cloud_refusals(
            _valid_c26_plan("commercial", targetSurface="win365"), cloud_envs=custom_envs2
        )
        self.assertTrue(any("win365Supported='unknown'" in r for r in r2), r2)

        # Unknown entraKerberosAzureFiles blocks Kerberos-dependent writes
        custom_envs3 = copy.deepcopy(gate_evidence.CLOUD_ENVIRONMENTS)
        custom_envs3["usgov"]["capabilities"]["entraKerberosAzureFiles"] = "unknown"
        r3 = gate_evidence.cloud_refusals(
            _valid_c26_plan("usgov", requiresEntraKerberosAzureFiles=True), cloud_envs=custom_envs3
        )
        self.assertTrue(any("entraKerberosAzureFiles='unknown'" in r for r in r3), r3)

        # Unknown win365Frontline blocks Frontline writes
        custom_envs4 = copy.deepcopy(gate_evidence.CLOUD_ENVIRONMENTS)
        custom_envs4["commercial"]["capabilities"]["win365Frontline"] = "unknown"
        custom_envs4["commercial"]["capabilities"]["win365FrontlineSupported"] = "unknown"
        r4 = gate_evidence.cloud_refusals(
            _valid_c26_plan("commercial", targetSurface="win365", provisioningMode="frontline"),
            cloud_envs=custom_envs4,
        )
        self.assertTrue(any("win365Frontline='unknown'" in r for r in r4), r4)

        # win365FrontlineShared passes when True in commercial and fails closed when False, 'unknown', or missing
        self.assertEqual(
            gate_evidence.cloud_refusals(
                _valid_c26_plan("commercial", targetSurface="win365", provisioningMode="frontlineShared")
            ),
            [],
        )
        for bad_shared_val in (False, "unknown", "__MISSING__"):
            custom_shared = copy.deepcopy(gate_evidence.CLOUD_ENVIRONMENTS)
            if bad_shared_val == "__MISSING__":
                custom_shared["commercial"]["capabilities"].pop("win365FrontlineShared", None)
            else:
                custom_shared["commercial"]["capabilities"]["win365FrontlineShared"] = bad_shared_val
            r_shared = gate_evidence.cloud_refusals(
                _valid_c26_plan("commercial", targetSurface="win365", provisioningMode="frontlineShared"),
                cloud_envs=custom_shared,
            )
            self.assertTrue(
                any("win365FrontlineShared" in r and "commercial" in r for r in r_shared),
                (bad_shared_val, r_shared),
            )

        # Generic requiredCapabilities blocks False and 'unknown'
        r5 = gate_evidence.cloud_refusals(
            _valid_c26_plan("usgov", requiredCapabilities=["confidentialVms"]),
        )
        self.assertTrue(any("confidentialVms" in r for r in r5), r5)


class GrammarBoundsAndKernelTests(unittest.TestCase):
    def test_corpus_round_trip_and_invalid_token_sanitization(self) -> None:
        idx = json.loads((ROOT / "contracts/index.json").read_text(encoding="utf-8"))
        ce = json.loads((ROOT / "contracts/cloud-environments.json").read_text(encoding="utf-8"))
        for ref in idx["references"]:
            for claim in ref.get("claims") or []:
                token = f"ref:{ref['id']}#{claim['id']}"
                kind, out = sot.classify_citation(token)
                self.assertEqual((kind, out), ("ref", token))
        for obs in idx.get("observations") or []:
            token = f"obs:{obs['id']}"
            self.assertEqual(sot.classify_citation(token), ("obs", token))
        for gap in idx.get("gaps") or []:
            token = f"gap:{gap['id']}"
            self.assertEqual(sot.classify_citation(token), ("gap", token))
        for env in ce["environments"]:
            for cap in env["capabilities"]:
                token = f"c26:{env['id']}.{cap}"
                self.assertEqual(sot.classify_citation(token), ("c26", token))
        self.assertEqual(sot.sanitize_citation_token("ref:BAD/TOKEN"), "<invalid-id>")

    def test_real_vendored_c26_win365_frontline_shared_claims(self) -> None:
        idx, ce, cb = cc._load_sot_bundle(ROOT)
        fresh_ok = {"references": {r["id"]: {"status": "ok"} for r in idx["references"] if "id" in r}}

        gov_neg = {
            "claim_type": "negative_claim",
            "consequence": "advisory",
            "sot_citations": ["c26:usgov.win365FrontlineShared"],
            "c26_assertion": {"cloud": "usgov", "capability": "win365FrontlineShared", "asserted_bool": False},
        }
        v_gov_neg = sot.verify_claim(gov_neg, "usgov", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_gov_neg["verdict"], cc.SUPPORTED, v_gov_neg)

        gov_wrong = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["c26:usgov.win365FrontlineShared"],
            "c26_assertion": {"cloud": "usgov", "capability": "win365FrontlineShared", "asserted_bool": True},
        }
        v_gov_wrong = sot.verify_claim(gov_wrong, "usgov", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_gov_wrong["verdict"], cc.UNSUPPORTED, v_gov_wrong)
        self.assertIn("c26-polarity-mismatch", v_gov_wrong["reasons"])

        comm_pos = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["c26:commercial.win365FrontlineShared"],
            "c26_assertion": {"cloud": "commercial", "capability": "win365FrontlineShared", "asserted_bool": True},
        }
        v_comm_pos = sot.verify_claim(comm_pos, "commercial", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_comm_pos["verdict"], cc.SUPPORTED, v_comm_pos)

    def test_resource_bounds(self) -> None:
        with self.assertRaises(ValueError):
            sot.parse_bounded_input({"claims": [{"sot_citations": []}] * 26})
        with self.assertRaises(ValueError):
            sot.parse_bounded_input({"claims": [{"sot_citations": ["gap:a"] * 11}]})
        with self.assertRaises(ValueError):
            sot.parse_bounded_input(b"{" + b" " * (64 * 1024) + b"}")
        nested: dict = {"a": 1}
        for _ in range(9):
            nested = {"x": nested}
        with self.assertRaises(ValueError):
            sot.parse_bounded_input({"claims": [nested]})

    def test_c26_polarity_obs_standing_and_order_independence(self) -> None:
        idx, ce, cb = _synthetic_bundle()
        fresh_ok = {"references": {"pub-ref": {"status": "ok"}, "dep-ref": {"status": "ok"}}}

        # C26 polarity mismatch (both directions) and cloud mismatch
        wrong_bool = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["c26:usgov.win365Frontline"],
            "c26_assertion": {"cloud": "usgov", "capability": "win365Frontline", "asserted_bool": True},
        }
        v_pol = sot.verify_claim(wrong_bool, "usgov", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_pol["verdict"], cc.UNSUPPORTED)
        self.assertIn("c26-polarity-mismatch", v_pol["reasons"])

        wrong_cloud = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["c26:commercial.win365Frontline"],
            "c26_assertion": {"cloud": "commercial", "capability": "win365Frontline", "asserted_bool": True},
        }
        v_cloud = sot.verify_claim(wrong_cloud, "usgov", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_cloud["verdict"], cc.UNSUPPORTED)
        self.assertIn("c26-cloud-mismatch", v_cloud["reasons"])

        # 3-state unknown -> unchecked: c26-unknown
        unk = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["c26:commercial.experimentalFeature"],
            "c26_assertion": {"cloud": "commercial", "capability": "experimentalFeature", "asserted_bool": True},
        }
        v_unk = sot.verify_claim(unk, "commercial", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_unk["verdict"], cc.UNCHECKED)
        self.assertIn("c26-unknown", v_unk["reasons"])

        # disagrees obs blocks unqualified assertion
        dis = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["ref:pub-ref#disagreed-claim"],
        }
        v_dis = sot.verify_claim(dis, "commercial", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_dis["verdict"], cc.UNSUPPORTED)
        self.assertIn("overridden-by-disagrees-obs", v_dis["reasons"])

        # extends obs attaches both ref.says and obs.observed verbatim
        ext = {
            "claim_type": "sot_citation",
            "consequence": "advisory",
            "sot_citations": ["ref:pub-ref#extended-claim"],
        }
        v_ext = sot.verify_claim(ext, "commercial", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_ext["verdict"], cc.CITATION_VERIFIED)
        self.assertIn("obs:obs-extends", v_ext["attachedObservations"])
        kinds = {e["kind"] for e in v_ext["renderedEvidence"]}
        self.assertEqual(kinds, {"ref", "obs"})

        # Per-proposition standing: published citation cannot elevate prior/gap
        stand = {
            "claim_type": "sot_citation",
            "consequence": "write_precondition",
            "sot_citations": ["ref:pub-ref#pub-claim", "ref:pub-ref#prior-claim"],
        }
        v_stand = sot.verify_claim(stand, "commercial", idx, ce, cb, fresh_ok, None, True)
        self.assertEqual(v_stand["verdict"], cc.UNSUPPORTED)
        self.assertIn("standing-violation", v_stand["reasons"])

        # Order-independent precedence: unsupported > unchecked > citation_verified
        fresh_mixed = {"references": {"pub-ref": {"status": "ok"}, "dep-ref": {"status": "drifted"}}}
        cites = ["ref:pub-ref#pub-claim", "ref:dep-ref#old-claim", "ref:pub-ref#disagreed-claim"]
        results = []
        for perm in itertools.permutations(cites):
            r = sot.verify_claim(
                {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": list(perm)},
                "commercial",
                idx,
                ce,
                cb,
                fresh_mixed,
                None,
                True,
            )
            results.append((r["verdict"], r["reasons"]))
        self.assertEqual(len({tuple(x[1]) for x in results}), 1)
        self.assertTrue(all(x[0] == cc.UNSUPPORTED for x in results))
        self.assertIn("overridden-by-disagrees-obs", results[0][1])
        self.assertIn("drifted-pin-unverified", results[0][1])
        self.assertIn("deprecated-sot-ref", results[0][1])


class MergeEscapingAndExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verdicts = [
            {
                "claimId": "c-1",
                "claimType": "sot_citation",
                "consequence": "advisory",
                "verdict": cc.CITATION_VERIFIED,
                "reasons": [],
                "standingCaveats": [],
                "renderedEvidence": [
                    {
                        "kind": "ref",
                        "id": "ref:pub-ref#pub-claim",
                        "says": "Canonical verbatim text.",
                        "pin": f"Learn git_commit_id {TEST_COMMIT}",
                        "sourceUrl": "https://learn.microsoft.com/en-us/azure/virtual-desktop/overview",
                        "sourceType": "learn",
                    }
                ],
                "attachedObservations": [],
                "deprecatedPointers": {},
            },
            {
                "claimId": "c-2",
                "claimType": "sot_citation",
                "consequence": "write_precondition",
                "verdict": cc.UNSUPPORTED,
                "reasons": ["c26-polarity-mismatch"],
                "standingCaveats": [],
                "renderedEvidence": [],
                "attachedObservations": [],
                "deprecatedPointers": {},
            },
            {
                "claimId": "c-3",
                "claimType": "sot_citation",
                "consequence": "advisory",
                "verdict": cc.UNCHECKED,
                "reasons": ["pin-status-unavailable"],
                "standingCaveats": [],
                "renderedEvidence": [
                    {
                        "kind": "ref",
                        "id": "ref:dep-ref#old-claim",
                        "says": "Deprecated statement.",
                        "pin": f"Learn git_commit_id {TEST_COMMIT}",
                        "sourceUrl": "http://insecure.example/page",
                        "sourceType": "untrusted",
                    }
                ],
                "attachedObservations": [],
                "deprecatedPointers": {"ref:dep-ref#old-claim": "ref:pub-ref#pub-claim"},
            },
        ]

    def test_valid_structured_merge_and_zero_retry_fallbacks(self) -> None:
        good = {
            "blocks": [
                {"type": "transition", "heading": "Summary"},
                {"type": "claim_summary", "claimId": "c-1"},
                {"type": "unsupported", "claimId": "c-2"},
                {"type": "unchecked", "claimId": "c-3"},
            ]
        }
        res = cc.merge_structured_answer(good, self.verdicts, sink="buddy")
        self.assertTrue(res["valid"])
        self.assertFalse(res["fallbackUsed"])
        self.assertEqual(res["retries"], 0)
        self.assertTrue(res["richTextDisabled"])
        summary = next(b for b in res["blocks"] if b["type"] == "claim_summary")
        self.assertIn("Canonical verbatim text.", summary["text"])
        unchecked = next(b for b in res["blocks"] if b["type"] == "unchecked")
        self.assertEqual(unchecked["sourceUrl"], cc.NO_APPROVED_URL_TEXT)

        # Every violation triggers immediate deterministic fallback with 0 retries
        bad_cases = {
            "omitted-unsupported": {"blocks": [{"type": "claim_summary", "claimId": "c-1"}, {"type": "unchecked", "claimId": "c-3"}]},
            "omitted-unchecked": {"blocks": [{"type": "claim_summary", "claimId": "c-1"}, {"type": "unsupported", "claimId": "c-2"}]},
            "duplicate-claim-id": {
                "blocks": [
                    {"type": "claim_summary", "claimId": "c-1"},
                    {"type": "claim_summary", "claimId": "c-1"},
                    {"type": "unsupported", "claimId": "c-2"},
                    {"type": "unchecked", "claimId": "c-3"},
                ]
            },
            "reclassified-claim": {
                "blocks": [
                    {"type": "claim_summary", "claimId": "c-1"},
                    {"type": "claim_summary", "claimId": "c-2"},
                    {"type": "unchecked", "claimId": "c-3"},
                ]
            },
            "disallowed-transition": {
                "blocks": [
                    {"type": "transition", "heading": "Therefore you should deploy now"},
                    {"type": "claim_summary", "claimId": "c-1"},
                    {"type": "unsupported", "claimId": "c-2"},
                    {"type": "unchecked", "claimId": "c-3"},
                ]
            },
            "too-many-transitions": {
                "blocks": [
                    {"type": "transition", "heading": "Summary"},
                    {"type": "transition", "heading": "Verified Evidence"},
                    {"type": "transition", "heading": "Unverified Items"},
                    {"type": "claim_summary", "claimId": "c-1"},
                    {"type": "unsupported", "claimId": "c-2"},
                    {"type": "unchecked", "claimId": "c-3"},
                ]
            },
            "unexpected-block-fields": {
                "blocks": [
                    {"type": "claim_summary", "claimId": "c-1", "prose": "Injected free-form prose"},
                    {"type": "unsupported", "claimId": "c-2"},
                    {"type": "unchecked", "claimId": "c-3"},
                ]
            },
            "malformed-json": "{not valid json",
        }
        for reason, payload in bad_cases.items():
            fb = cc.merge_structured_answer(payload, self.verdicts, sink="buddy")
            self.assertTrue(fb["fallbackUsed"], reason)
            self.assertEqual(fb["retries"], 0, reason)
            self.assertIn(reason, fb["fallbackReasons"], reason)
            self.assertEqual({b["claimId"] for b in fb["blocks"]}, {"c-1", "c-2", "c-3"})

    def test_per_sink_escaping_ansi_bidi_urls_and_lengths(self) -> None:
        noisy = copy.deepcopy(self.verdicts)
        noisy[0]["renderedEvidence"][0]["says"] = (
            "\x1b[31mRED\x1b[0m \u202eevil\u202c \x07" + ("A" * 2500)
        )
        noisy[0]["renderedEvidence"][0]["sourceUrl"] = "https://user:pass" + "@" + "learn.microsoft.com/en-us/azure/"
        res = cc.render_deterministic_fallback(noisy, sink="buddy")
        c1_blk = next(b for b in res["blocks"] if b["claimId"] == "c-1")
        self.assertNotIn("\x1b", c1_blk["text"])
        self.assertNotIn("\u202e", c1_blk["text"])
        self.assertNotIn("\x07", c1_blk["text"])
        self.assertLessEqual(len(c1_blk["text"]), cc.MAX_BUDDY_BLOCK_CHARS)
        self.assertEqual(c1_blk["evidence"][0]["sourceUrl"], cc.NO_APPROVED_URL_TEXT)

        # Approval card emits warnings for unsupported, unchecked, and deprecated write_precondition/blocking
        dep_write = {
            "claimId": "c-4",
            "consequence": "blocking",
            "verdict": cc.CITATION_VERIFIED,
            "reasons": ["deprecated-sot-ref"],
        }
        card = cc.format_for_sink([], [*self.verdicts, dep_write], sink="approval_card")
        self.assertEqual(card["layout"], "fixed-approval-v1")
        self.assertTrue(card["richTextDisabled"])
        self.assertEqual({w["claimId"] for w in card["warnings"]}, {"c-2", "c-3", "c-4"})

        # Log/CLI sink: single-line, ANSI/BiDi stripped, closed reason codes only
        log_vs = [{"claimId": "c-1\nINJECT", "verdict": cc.UNCHECKED, "reasons": ["pin-status-unavailable", "not-a-closed-code"]}]
        logs = cc.format_for_sink([], log_vs, sink="log")
        self.assertEqual(logs["entries"][0]["reasons"], ["pin-status-unavailable"])
        self.assertNotIn("\n", logs["lines"][0])

    def test_closed_public_export_contract(self) -> None:
        idx, _, _ = _synthetic_bundle()
        exported = cc.build_public_sot_export(self.verdicts, idx)
        self.assertEqual(exported["schema"], cc.PUBLIC_EXPORT_SCHEMA)
        ok, errs = cc.validate_public_sot_export(exported, idx)
        self.assertTrue(ok, errs)
        self.assertTrue(any(i["id"] == "ref:dep-ref#old-claim" and i["reason"] == "pin-status-unavailable" for i in exported["items"]))

        bad_payloads = [
            {"schema": cc.PUBLIC_EXPORT_SCHEMA, "items": [], "cloud": "usgov"},
            {"schema": cc.PUBLIC_EXPORT_SCHEMA, "items": [], "timestampUtc": NOW_ISO},
            {"schema": cc.PUBLIC_EXPORT_SCHEMA, "items": [{"id": "ref:private#x", "reason": "pin-status-unavailable", "count": 1}]},
            {"schema": cc.PUBLIC_EXPORT_SCHEMA, "items": [{"id": "ref:pub-ref#pub-claim", "reason": "free-text", "count": 1}]},
            {"schema": cc.PUBLIC_EXPORT_SCHEMA, "items": [{"id": "ref:pub-ref#pub-claim", "reason": "pin-status-unavailable", "count": 1, "diagnostic": "raw"}]},
        ]
        for bad in bad_payloads:
            is_ok, _ = cc.validate_public_sot_export(bad, idx)
            self.assertFalse(is_ok, bad)


if __name__ == "__main__":
    unittest.main()
