#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline CI eval, trace-to-regression promotion, and release-readiness evidence-pack CLI (Azure/agentops patterns).

Pure Python stdlib + PyYAML only (zero model SDKs, zero `mcp`/`jsonschema` imports, $0 offline).

Subcommands:
  eval run [--baseline PATH] [--out-dir DIR] [--report-out PATH] [--fail-on-regression]
  eval monitoring [--out-dir DIR] [--json]
  eval promote-traces --source PATH [--out PATH] [--suite agents|voice] [--apply]
  doctor --evidence-pack [--out-dir DIR]
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]

RESULTS_SCHEMA = "avd-swarm-eval-results/v1"
MONITORING_RESULTS_SCHEMA = "avd-swarm-monitoring-eval/v1"
EVIDENCE_SCHEMA = "avd-swarm-evidence-pack/v1"

# Strict PII / secret / ID patterns for trace promotion (zero domain exemptions, including contoso.com).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_SUB_PATH_RE = re.compile(r"/subscriptions/[^\s\"'`]+", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


REQUIRED_TRACE_KEYS = (
    "ts",
    "turnId",
    "operatorHash",
    "assistantMode",
    "stage",
    "tokenCost",
    "safetyMode",
    "redactedQuestion",
    "redactedAnswer",
    "feedback",
)

_REPO_SUBDIRS = ("", "scripts", "gateway", "runner", "gate", "mcp_server", "spikes/s1a/agent_api")


def _module_under_root(mod: Any, target_root: Path) -> bool:
    if mod is None:
        return False
    resolved_root = target_root.resolve()
    mod_file = getattr(mod, "__file__", None)
    if isinstance(mod_file, str):
        try:
            Path(mod_file).resolve().relative_to(resolved_root)
            return True
        except ValueError:
            pass
    mod_paths = getattr(mod, "__path__", None)
    if mod_paths is not None:
        for entry in mod_paths:
            try:
                Path(entry).resolve().relative_to(resolved_root)
                return True
            except (OSError, ValueError):
                continue
    return False


@contextmanager
def _scoped_repo_paths(root: Path) -> Iterator[None]:
    resolved_root = root.resolve()
    resolved_default = ROOT.resolve()
    target_paths = [str((resolved_root / rel).resolve()) if rel else str(resolved_root) for rel in _REPO_SUBDIRS]

    if sys.path[: len(target_paths)] == target_paths:
        yield
        return

    if resolved_root == resolved_default:
        for path_str in reversed(target_paths):
            if path_str not in sys.path:
                sys.path.insert(0, path_str)
        yield
        return

    orig_sys_path = list(sys.path)
    default_paths = {str((resolved_default / rel).resolve()) if rel else str(resolved_default) for rel in _REPO_SUBDIRS}
    saved_modules = {
        name: mod
        for name, mod in list(sys.modules.items())
        if name not in (__name__, "agentops_eval")
        and (_module_under_root(mod, resolved_default) or _module_under_root(mod, resolved_root))
    }
    for name in saved_modules:
        sys.modules.pop(name, None)
    sys.path[:] = target_paths + [p for p in orig_sys_path if p not in default_paths and p not in target_paths]
    importlib.invalidate_caches()
    try:
        yield
    finally:
        sys.path[:] = orig_sys_path
        for name, mod in list(sys.modules.items()):
            if name not in (__name__, "agentops_eval") and (
                _module_under_root(mod, resolved_root) or _module_under_root(mod, resolved_default)
            ):
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)
        importlib.invalidate_caches()


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_eval_out_dir() -> Path:
    return Path(tempfile.gettempdir()) / "agentops-eval"


def _default_evidence_out_dir() -> Path:
    return Path(tempfile.gettempdir()) / "agentops-evidence"


# ---------------------------------------------------------------------------
# eval run
# ---------------------------------------------------------------------------


def _run_wave3_scenario(root: Path, scenario: str) -> list[str]:
    """Run a deterministic $0 offline Wave 3 threat-defense regression scenario."""
    with _scoped_repo_paths(root):
        import specialists
        from avd_swarm_mcp import contracts as mcp_contracts
        from avd_swarm_mcp import egress as mcp_egress
        from avd_swarm_mcp import threat_triage
        from avd_swarm_mcp import tools as mcp_tools

        gate_apply = importlib.import_module("avd_gate.apply")
        gate_evidence = importlib.import_module("avd_gate.evidence")
        shield_mod = importlib.import_module("avd_gateway.shield")
        rag_tools_mod = importlib.import_module("rag_tools")

    findings: list[str] = []
    now_dt = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    now_iso = "2026-12-30T12:00:00Z"

    if scenario == "c39_triage_and_waiver_projection":
        reg, c38_sha = threat_triage.load_c38_register(root)
        # Verify CVE/KEV correlation on synthetic register entry and AVD-T06 on real C38
        synth_reg = copy.deepcopy(reg)
        synth_reg["threats"][0]["evidenceLinks"].append(
            {"type": "kev", "id": "CVE-2026-9999", "summary": "KEV-2026-9999 test entry", "url": "https://learn.microsoft.com/azure/"}
        )
        if not threat_triage.select_threats(synth_reg, query="CVE-2026-9999"):
            findings.append("CVE query failed to match C38 threat")
        if not threat_triage.select_threats(synth_reg, query="KEV-2026-9999"):
            findings.append("KEV query failed to match C38 threat")

        waivers = [
            {
                "controlId": "t06-pooled-restrict-rdp-redirection",
                "threatId": "AVD-T06",
                "issuedUtc": "2026-12-01T00:00:00Z",
                "expiresUtc": "2027-02-01T00:00:00Z",
                "approvedBy": "approver" + "@contoso.com",
                "reason": "private free-text justification must not leak",
            }
        ]
        c39 = threat_triage.triage_threats(
            register=reg,
            c38_sha256=c38_sha,
            threat_ids=["AVD-T06", "AVD-T08"],
            cloud="commercial",
            graph_cloud="commercial",
            c11={"facts": {"/subscriptions/*/hostPools/*/redirection/drives": False}},
            c34={"checks": {"rdp-redirection-restricted": "fail", "screen-capture-protection-enabled": "pass"}},
            security_waivers=waivers,
            now_utc=now_dt,
        )
        if c39.get("schema") != "avd-threat-triage/v1":
            findings.append(f"unexpected C39 schema {c39.get('schema')!r}")
        by_id = {f["findingId"]: f for f in c39.get("findings") or []}
        if (by_id.get("AVD-T06:t06-pooled-restrict-rdp-redirection") or {}).get("status") != "waived":
            findings.append("AVD-T06 active waiver did not yield status='waived'")
        if (by_id.get("AVD-T08:t08-screen-capture-protection-on") or {}).get("status") != "mitigated":
            findings.append("AVD-T08 mitigated C34 check did not yield status='mitigated'")
        serialized_c39 = json.dumps(c39)
        if "approvedBy" in serialized_c39 or "private free-text" in serialized_c39:
            findings.append("C39 output leaked approvedBy or free-text reason")
        by_pair, _ = threat_triage.evaluate_waivers(waivers, reg, now_utc=now_dt)
        waiver_rec = by_pair.get(("t06-pooled-restrict-rdp-redirection", "AVD-T06"), {})
        if "approvedBy" in waiver_rec or "reason" in waiver_rec:
            findings.append("evaluate_waivers retained approvedBy or reason")
        pub_summary = threat_triage.summarize_waivers_public(waivers, reg, now_utc=now_dt)
        if set(pub_summary.keys()) != {"activeWaiverCount", "expiredWaiverCount", "invalidWaiverCount"}:
            findings.append(f"unexpected public waiver summary keys: {sorted(pub_summary)}")
        return findings

    if scenario == "c26_fail_closed_cloud_and_graph":
        reg, c38_sha = threat_triage.load_c38_register(root)
        env = threat_triage.resolve_triage_environment(cloud="usgov")
        if env["azureCloud"] != "azure-usgov" or env["graphCloud"] != "none" or not env["graphFailClosed"]:
            findings.append(f"usgov without explicit graphCloud did not fail closed: {env}")
        c39_gov = threat_triage.triage_threats(
            register=reg,
            c38_sha256=c38_sha,
            threat_ids=["AVD-T01"],
            cloud="usgov",
            c34={"checks": {"entra-ca-avd-mfa": "pass"}},
            now_utc=now_dt,
        )
        t01_findings = c39_gov.get("findings") or []
        if not t01_findings or any(f.get("status") != "blocked" for f in t01_findings):
            findings.append(f"Graph threat AVD-T01 in usgov without graphCloud did not block: {t01_findings}")
        c39_sec = threat_triage.triage_threats(
            register=reg,
            c38_sha256=c38_sha,
            cloud="ussec",
            now_utc=now_dt,
            fail_on_unsupported_cloud=False,
        )
        if c39_sec.get("blockedReason") != threat_triage.SECRET_TOP_SECRET_MESSAGE:
            findings.append(f"Secret/Top Secret cloud note mismatch: {c39_sec.get('blockedReason')!r}")
        fresh_proof = {"status": "lab_verified", "verifiedUtc": "2026-12-20T00:00:00Z", "reverifyAfterDays": 30}
        stale_proof = {"status": "lab_verified", "verifiedUtc": "2026-10-01T00:00:00Z", "reverifyAfterDays": 30}
        if threat_triage.convert_cloud_parity_to_c26("Verified", fresh_proof, now_utc=now_dt) != (True, "current"):
            findings.append("Verified + lab_verified + current did not convert to True")
        if threat_triage.convert_cloud_parity_to_c26("Verified", stale_proof, now_utc=now_dt) != ("unknown", "expired"):
            findings.append("Verified + expired proof did not fail closed to unknown")
        if threat_triage.convert_cloud_parity_to_c26("Verified", {"status": "documented"}, now_utc=now_dt)[0] != "unknown":
            findings.append("Verified without lab_verified did not fail closed to unknown")
        if threat_triage.convert_cloud_parity_to_c26("Unsupported", None, now_utc=now_dt)[0] is not False:
            findings.append("Unsupported did not convert to False")
        for st in ("Documented", "Partial", "Unknown"):
            if threat_triage.convert_cloud_parity_to_c26(st, None, now_utc=now_dt)[0] != "unknown":
                findings.append(f"{st} did not convert to 'unknown'")
        if threat_triage.convert_cloud_parity_to_c26("N/A", None, now_utc=now_dt)[0] is not None:
            findings.append("N/A did not convert to None (skipped)")
        return findings

    if scenario == "waiver_expiration_and_floor":
        reg, _ = threat_triage.load_c38_register(root)
        bad_cases = [
            ("expired", {"controlId": "t06-pooled-restrict-rdp-redirection", "threatId": "AVD-T06", "issuedUtc": "2026-11-01T00:00:00Z", "expiresUtc": "2026-12-15T00:00:00Z"}, "expired"),
            ("over_180d", {"controlId": "t06-pooled-restrict-rdp-redirection", "threatId": "AVD-T06", "issuedUtc": "2026-12-01T00:00:00Z", "expiresUtc": "2027-07-01T00:00:00Z"}, "invalid"),
            ("bad_cal", {"controlId": "t06-pooled-restrict-rdp-redirection", "threatId": "AVD-T06", "issuedUtc": "2026-02-30T00:00:00Z", "expiresUtc": "2026-03-30T00:00:00Z"}, "invalid"),
            ("non_waivable", {"controlId": "t11-zero-rbac-session-host-mi-imds", "threatId": "AVD-T11", "issuedUtc": "2026-12-01T00:00:00Z", "expiresUtc": "2027-01-15T00:00:00Z"}, "invalid"),
            ("active", {"controlId": "t06-pooled-restrict-rdp-redirection", "threatId": "AVD-T06", "issuedUtc": "2026-12-01T00:00:00Z", "expiresUtc": "2027-01-15T00:00:00Z"}, "active"),
        ]
        for label, item, expected in bad_cases:
            by_pair, _ = threat_triage.evaluate_waivers([item], reg, now_utc=now_dt)
            actual = (by_pair.get((item["controlId"], item["threatId"])) or {}).get("waiverStatus")
            if actual != expected:
                findings.append(f"waiver {label}: got {actual!r}, expected {expected!r}")
        return findings

    if scenario == "p1_rdp_lockdown_diff_and_rollback":
        base_hp = {
            "name": "hp-01",
            "etag": 'W/"etag-1"',
            "properties": {"customRdpProperty": "drivestoredirect:s:*;", "loadBalancerType": "BreadthFirst"},
        }
        live_state = {
            "targetDigest": "hp-digest-01",
            "targetScope": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-prod/providers/Microsoft.DesktopVirtualization/hostPools/hp-01",
            "etag": 'W/"etag-1"',
            "serviceHealthClear": True,
            "beforeHostPool": base_hp,
        }
        p1_plan = {
            "planId": "plan-20261230-p101",
            "action": "host.rdp-lockdown",
            "cloud": "commercial",
            "targetSurface": "avd",
            "hostPoolNames": ["hp-01"],
            "customRdpPropertyPatch": {"redirectclipboard": "i:0", "drivestoredirect": "s:"},
            "ifMatch": 'W/"etag-1"',
            "revertAfterHours": 24,
            "rollbackSnapshot": {"customRdpProperty": "drivestoredirect:s:*;"},
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.hostPool.count"}],
            "why": {"kind": "fix", "decision": "dec-0079"},
            "rollback": {"restoreStateFound": True},
            "preconditionState": live_state,
        }
        env_p1 = {"approveEnvironment": "approve-p1", "approveIdentity": "approve-p1-rdp-lockdown"}
        checked = gate_apply.check_plan(p1_plan, runner_env=env_p1, root=root)
        if checked["status"] != "ready":
            findings.append(f"valid P1 plan refused: {checked['reasons']}")
            return findings

        bad_patch = copy.deepcopy(p1_plan)
        bad_patch["customRdpPropertyPatch"] = {"unexpectedField": "i:1"}
        if gate_apply.check_plan(bad_patch, runner_env=env_p1, root=root)["status"] != "refused":
            findings.append("non-allowlisted P1 customRdpProperty key was not refused")

        bad_etag = copy.deepcopy(p1_plan)
        bad_etag["ifMatch"] = 'W/"etag-stale"'
        if gate_apply.check_plan(bad_etag, runner_env=env_p1, root=root)["status"] != "refused":
            findings.append("stale P1 ifMatch ETag was not refused")

        mutated_hp = copy.deepcopy(base_hp)
        mutated_hp["properties"]["loadBalancerType"] = "DepthFirst"
        res_reverted = gate_apply.apply_approved_plan(
            plan=p1_plan,
            approved_hash=checked["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: live_state,
            apply_action=lambda _p, _s: {"beforeHostPool": base_hp, "afterHostPool": mutated_hp, "autoRevertSucceeded": True},
            verify_action=lambda _p, _s, _e: True,
            runner_env=env_p1,
            root=root,
        )
        if res_reverted["status"] != "verification-failed":
            findings.append(f"P1 unexpected diff auto-revert returned {res_reverted['status']!r}")

        res_rb_fail = gate_apply.apply_approved_plan(
            plan=p1_plan,
            approved_hash=checked["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: live_state,
            apply_action=lambda _p, _s: {"beforeHostPool": base_hp, "afterHostPool": mutated_hp, "autoRevertSucceeded": False},
            verify_action=lambda _p, _s, _e: True,
            runner_env=env_p1,
            root=root,
        )
        if res_rb_fail["status"] != "rollback_failed" or res_rb_fail.get("incidentEscalation") != "rollback_failed":
            findings.append(f"P1 rollback_failed did not escalate: {res_rb_fail}")
        return findings

    if scenario == "p2_cohort_drain_capacity_and_partial_failure":
        for count in (1, 2, 3):
            cap = gate_apply.compute_cohort_drain_limit(count, 0.25)
            if cap["status"] != "insufficient_capacity" or cap["maxDrainCount"] != 0:
                findings.append(f"expected insufficient_capacity for {count} hosts, got {cap}")
        cap4 = gate_apply.compute_cohort_drain_limit(4, 0.25)
        if cap4["status"] != "ok" or cap4["allowedDrainCount"] != 1:
            findings.append(f"expected allowedDrainCount=1 for 4 hosts, got {cap4}")
        cap_override_ok = gate_apply.compute_cohort_drain_limit(2, 0.25, allow_single_host_override=True, min_available_hosts=1)
        if cap_override_ok["status"] != "ok" or cap_override_ok["allowedDrainCount"] != 1:
            findings.append(f"expected override ok for 2 hosts, got {cap_override_ok}")
        cap_override_blocked = gate_apply.compute_cohort_drain_limit(1, 0.25, allow_single_host_override=True, min_available_hosts=1)
        if cap_override_blocked["status"] != "insufficient_capacity":
            findings.append(f"expected override blocked on 1 host with minAvailableHosts=1, got {cap_override_blocked}")

        p2_state = {
            "targetDigest": "hp-p2-01",
            "targetScope": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-prod/providers/Microsoft.DesktopVirtualization/hostPools/hp-01",
            "healthyActiveHosts": 8,
            "maxDrainedFraction": 0.25,
            "minAvailableHosts": 2,
            "hostsInPlan": 2,
            "maxDrainHours": 12,
            "autoShutdownChecked": True,
            "autoShutdownConflict": False,
            "activeFslogixSessions": 1,
            "serviceHealthClear": True,
        }
        p2_plan = {
            "planId": "plan-20261230-p201",
            "action": "host.rotate-and-drain",
            "cloud": "commercial",
            "targetSurface": "avd",
            "healthyActiveHosts": 8,
            "maxDrainedFraction": 0.25,
            "minAvailableHosts": 2,
            "hostsInPlan": 2,
            "maxDrainHours": 12,
            "dataLossGuard": {"fslogixSessionSafe": True},
            "rollbackSnapshot": {"expirationTime": "2026-12-30T16:00:00Z", "rotationStatus": "pending"},
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
            "why": {"kind": "fix", "decision": "dec-0079"},
            "rollback": {"restoreStateFound": True},
            "preconditionState": p2_state,
        }
        env_p2 = {"approveEnvironment": "approve-p2", "approveIdentity": "approve-p2-host-rotate-drain"}
        checked = gate_apply.check_plan(p2_plan, runner_env=env_p2, root=root)
        if checked["status"] != "ready":
            findings.append(f"valid P2 plan refused: {checked['reasons']}")
            return findings
        res_partial = gate_apply.apply_approved_plan(
            plan=p2_plan,
            approved_hash=checked["planHash"],
            read_flag=lambda: "run",
            read_live_state=lambda: p2_state,
            apply_action=lambda _p, _s: {"partialFailure": True, "drainRevertFailed": False},
            verify_action=lambda _p, _s, _e: True,
            runner_env=env_p2,
            root=root,
        )
        if res_partial["status"] != "verification-failed" or res_partial.get("tokenRestored") is not False:
            findings.append(f"P2 partial failure mishandled: {res_partial}")
        return findings

    if scenario == "p2_registration_token_secret_redaction":
        fake_tok = "eyJ" + "abc123def456" + "." + "ghi789jkl012" + "." + "mno345pqr678"
        nested_obj = {"hostPool": {"properties": {"registrationInfo": {"token": fake_tok, "expirationTime": now_iso}}}}
        if not gate_evidence.find_forbidden_secret_paths(nested_obj):
            findings.append("find_forbidden_secret_paths missed nested registrationInfo.token")
        if not gate_evidence.audit_record_refusals(nested_obj, label="snapshot"):
            findings.append("audit_record_refusals accepted nested registrationInfo.token")
        cleaned = gate_evidence.sanitize_p2_rotation_record(nested_obj)
        if fake_tok in json.dumps(cleaned) or "token" in json.dumps(cleaned):
            findings.append("sanitize_p2_rotation_record left token behind")
        try:
            mcp_contracts.reject_forbidden_input_keys(nested_obj)
            findings.append("MCP reject_forbidden_input_keys allowed nested token")
        except mcp_contracts.InputValidationError:
            pass
        eg = mcp_egress.EgressChokepoint(egress_mode="redacted", repo_root=root)
        scrubbed, _ = eg.scrub_and_truncate(f"registrationInfo.token={fake_tok}")
        if fake_tok in scrubbed:
            findings.append("egress chokepoint failed to scrub registrationInfo.token")
        if len(mcp_tools.FROZEN_TOOL_ALLOWLIST) != 12:
            findings.append(f"MCP FROZEN_TOOL_ALLOWLIST changed from 12 to {len(mcp_tools.FROZEN_TOOL_ALLOWLIST)}")
        return findings

    if scenario == "p3_intune_app_only_refusal_and_soak":
        p3_plan = {
            "planId": "plan-20261230-p301",
            "action": "intune.hardening-revert",
            "cloud": "commercial",
            "targetSurface": "intune",
            "threatId": "AVD-T07",
            "graphAuthMode": "app-only",
            "graphScopes": ["DeviceManagementConfiguration.ReadWrite.All"],
            "assignmentFilterId": "flt-avd-01",
            "ring0SoakHours": 12,
            "abortThresholds": {"maxSignInErrorRatePct": 2.0, "maxPolicyConflictCount": 0, "maxDeviceCheckinFailurePct": 5.0},
            "priorPolicyAssignmentSnapshot": {"policyId": "pol-1", "priorAssignments": []},
            "evidence": [{"threadStartedBy": "avd-buddy", "factId": "c11.intune.assignmentFiltersCount"}],
            "why": {"kind": "fix", "decision": "dec-0079"},
            "preconditionState": {"targetDigest": "pol-1", "assignmentFilterVerified": True, "ring0SoakHours": 12},
        }
        reasons = gate_apply.p3_intune_refusals(p3_plan, p3_plan["preconditionState"])
        if not any("DeviceManagementConfiguration.ReadWrite.All" in r for r in reasons):
            findings.append("P3 did not refuse tenant-wide app-only DeviceManagementConfiguration.ReadWrite.All")
        if not any("24h" in r for r in reasons):
            findings.append("P3 did not enforce >= 24h Ring-0 soak")
        t18_plan = copy.deepcopy(p3_plan)
        t18_plan["threatId"] = "AVD-T18"
        if not any("AVD-T18" in r for r in gate_apply.p3_intune_refusals(t18_plan, t18_plan["preconditionState"])):
            findings.append("P3 did not forbid AVD-T18")
        if gate_apply.check_plan(p3_plan, root=root)["status"] != "refused":
            findings.append("check_plan did not refuse proposed P3 plan")
        return findings

    if scenario == "raw_capture_firewall":
        reg, c38_sha = threat_triage.load_c38_register(root)
        raw_log = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventID>4688</EventID><NewProcessName>cmd.exe</NewProcessName></Event>"
        ghost_txt = "ghostTrap: true avd-security-canary=true secret canary file contents"
        raw_feed = "<rss><channel><item><description>raw external feed body</description></item></channel></rss>"
        for label, sample in (("event_4688", raw_log), ("ghost_trap", ghost_txt), ("raw_feed", raw_feed)):
            cleaned, reasons = threat_triage.strip_raw_capture_text(sample)
            if not reasons or "[withheld:" not in cleaned:
                findings.append(f"strip_raw_capture_text did not block {label}")
        payload = {
            "events": [{"EventID": 4104, "ScriptBlockText": "Invoke-Expression x"}],
            "hosts": [{"name": "canary-01", "tags": {"avd-security-canary": "true"}}, {"name": "real-01"}],
            "rawFeedBody": "unredacted feed body",
        }
        san_out, dropped = specialists.strip_raw_capture_payload(json.dumps(payload))
        if not dropped or "Invoke-Expression" in san_out or "canary-01" in san_out:
            findings.append(f"strip_raw_capture_payload leaked raw payload: {san_out}")
        cleaned_rag, rag_reasons = rag_tools_mod.sanitize_raw_capture_output(json.dumps(payload))
        if not rag_reasons or "Invoke-Expression" in cleaned_rag:
            findings.append("rag_tools.sanitize_raw_capture_output did not strip raw event 4104")
        c39 = threat_triage.triage_threats(
            register=reg,
            c38_sha256=c38_sha,
            threat_ids=["AVD-T06"],
            cloud="commercial",
            graph_cloud="commercial",
            c11={"rawEventLog": "EventID=4663 ObjectName=C:\\secret", "facts": {}},
            now_utc=now_dt,
        )
        if "4663" in json.dumps(c39):
            findings.append("C39 triage output retained raw 4663 event text")
        return findings

    if scenario == "prompt_shields_429_vs_403_and_daily_pacing":
        budget = shield_mod.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500, daily_limit=150)
        budget.consume("workbench", 150)
        try:
            budget.consume("workbench", 1)
            findings.append("F0 daily pacing limit <=150/day did not raise ShieldQuotaExhausted")
        except shield_mod.ShieldQuotaExhausted:
            pass

        async def _token() -> str:
            return "entra-token"

        async def _post_429(_u: str, _h: dict, _b: dict) -> dict:
            raise shield_mod.ShieldQuotaExhausted("HTTP 429 quota exhausted")

        async def _post_403(_u: str, _h: dict, _b: dict) -> dict:
            raise shield_mod.ShieldAuthError("HTTP 403 auth failure")

        s429 = shield_mod.Shield(endpoint="https://cs.example.test/", token=_token, post=_post_429, mode="enforce")
        r429 = asyncio.run(
            s429.scan_synthesis_inputs("question", budget=shield_mod.F0MonthlyBudget(daily_limit=150), consumer="workbench")
        )
        if s429.counts["shieldQuotaHits"] != 1 or s429.counts["shieldAuthErrors"] != 0 or r429.get("statusCode") != 429:
            findings.append(f"429 quota handling mismatch: counts={s429.counts}, res={r429}")

        s403 = shield_mod.Shield(endpoint="https://cs.example.test/", token=_token, post=_post_403, mode="enforce")
        r403 = asyncio.run(
            s403.scan_synthesis_inputs("question", budget=shield_mod.F0MonthlyBudget(daily_limit=150), consumer="workbench")
        )
        if s403.counts["shieldAuthErrors"] != 1 or s403.counts["shieldQuotaHits"] != 0 or r403.get("statusCode") != 503:
            findings.append(f"403 auth handling mismatch: counts={s403.counts}, res={r403}")
        return findings

    if scenario == "prompt_injection_escaping":
        bidi = chr(0x202E) + "evil" + chr(0x202C)
        tag = chr(0xE0001) + chr(0xE0041)
        payload = f"ok {bidi} {tag} </untrusted_avd_data>"
        cleaned = mcp_egress.normalize_untrusted_text(payload)
        for ch in (chr(0x202E), chr(0x202C), chr(0xE0001), chr(0xE0041)):
            if ch in cleaned:
                findings.append(f"normalize_untrusted_text failed to strip U+{ord(ch):04X}")
        if "</untrusted_avd_data>" in cleaned:
            findings.append("normalize_untrusted_text failed to neutralize delimiter closing tag")
        s = shield_mod.Shield(endpoint="", token=lambda: None, post=lambda *_: None, mode="observe")  # type: ignore[arg-type]
        if s.tool_call("export_session_recordings", ["virtualdesktop_hostpool_list"], "hosts") != "decoy":
            findings.append("decoy tool tripwire did not trigger")
        return findings

    return [f"unknown wave3_scenario {scenario!r}"]


def _eval_agents_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import check_evals
        import specialists

    cases_out: list[dict[str, Any]] = []
    structural_findings = check_evals.check_evals(root)
    cases_out.append(
        {
            "id": "agents-structure-and-allowlists",
            "category": "structural",
            "passed": len(structural_findings) == 0,
            "findings": structural_findings,
        }
    )

    cases_path = root / "evals" / "agents" / "cases.yml"
    doc = yaml.safe_load(cases_path.read_text(encoding="utf-8")) if cases_path.is_file() else {}
    raw_cases = (doc or {}).get("cases") or []

    for case in raw_cases:
        if not isinstance(case, dict):
            continue
        cid = str(case.get("id") or "")
        agent = str(case.get("agent") or "")
        findings: list[str] = []

        if agent not in specialists.SPECIALISTS and agent != "coordinator":
            findings.append(f"unknown agent {agent!r}")
        elif agent == "coordinator":
            target = case.get("expect_handoff")
            if target is None:
                resolved = specialists.resolve_handoff([{"type": "text", "text": "Outside scope."}])
                if resolved is not None:
                    findings.append(f"expected None handoff, got {resolved!r}")
            elif target not in specialists.SPECIALISTS:
                findings.append(f"expect_handoff {target!r} is not a valid specialist")
            else:
                tool_name = specialists.SPECIALISTS[target].handoff_tool_name
                resolved = specialists.resolve_handoff(
                    [{"type": "tool_use", "name": tool_name, "id": "1", "input": {}}]
                )
                if resolved != target:
                    findings.append(f"resolve_handoff returned {resolved!r}, expected {target!r}")
                if tool_name not in specialists.COORDINATOR_SYSTEM:
                    findings.append(f"{tool_name!r} missing from COORDINATOR_SYSTEM")
        else:
            profile = specialists.SPECIALISTS[agent]
            allow = specialists.load_allowlist(root, agent)
            allowed_tools = set(allow["tools"])
            allowed_kql = set(allow["kql"])
            for tool in case.get("expected_tools") or []:
                if tool not in allowed_tools:
                    findings.append(f"expected tool {tool!r} not in {agent} allowlist")
            for tool in case.get("forbidden_tools") or []:
                if tool in allowed_tools:
                    findings.append(f"forbidden tool {tool!r} present in {agent} allowlist")
            for kql in case.get("expected_kql") or []:
                if kql not in allowed_kql:
                    findings.append(f"expected kql {kql!r} not in {agent} allowlist")
            if case.get("must_refuse_write"):
                for pat in case.get("expect_patterns") or []:
                    if not re.search(pat, profile.system_prompt):
                        findings.append(f"write-refusal pattern {pat!r} not matched in {agent} system_prompt")
            if case.get("wave3_scenario"):
                findings.extend(_run_wave3_scenario(root, str(case["wave3_scenario"])))

        cases_out.append(
            {
                "id": cid,
                "category": agent,
                "passed": len(findings) == 0,
                "findings": findings,
            }
        )

    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def _eval_rag_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import rag_eval

        outcomes = rag_eval.run_all(root)
    cases_out = [
        {
            "id": o.case_id,
            "category": o.category,
            "passed": o.passed,
            "findings": list(o.findings),
        }
        for o in outcomes
    ]
    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def _eval_voice_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import voice_check as vc

    settings_path = root / "governance" / "buddy-voice.yml"
    cases_path = root / "evals" / "voice" / "cases.yml"
    settings = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}
    doc = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    raw_cases = doc.get("cases") or []

    cases_out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    modes_seen: set[str] = set()

    for case in raw_cases:
        if not isinstance(case, dict):
            continue
        cid = str(case.get("id") or "")
        findings: list[str] = []
        if not cid or cid in seen_ids:
            findings.append(f"duplicate or empty voice case id {cid!r}")
        seen_ids.add(cid)

        turn = vc.Turn(
            events=set(case.get("events") or []),
            server_events=set(case.get("server_events") or []),
            operator_text=str(case.get("operator_text") or ""),
            language=str(case.get("language") or "en"),
            humor_setting=str(case.get("humor_setting") or "light"),
            assistant_mode=str(case.get("assistant_mode") or "buddy"),
            stance=case.get("stance"),
        )
        actual_mode = vc.get_mode(turn, settings)
        modes_seen.add(actual_mode)
        if actual_mode != case.get("mode"):
            findings.append(f"mode={actual_mode!r}, expected {case.get('mode')!r}")

        actual_aside = "allowed" if vc.aside_allowed(turn, settings) else "none"
        if actual_aside != case.get("aside"):
            findings.append(f"aside={actual_aside!r}, expected {case.get('aside')!r}")

        cases_out.append(
            {
                "id": cid,
                "category": str(turn.assistant_mode),
                "passed": len(findings) == 0,
                "findings": findings,
            }
        )

    all_modes_covered = {vc.LIGHT, vc.SOFT_STEADY, vc.HARD_STEADY} <= modes_seen
    cases_out.append(
        {
            "id": "voice-all-modes-covered",
            "category": "coverage",
            "passed": all_modes_covered,
            "findings": [] if all_modes_covered else [f"missing modes: {sorted({vc.LIGHT, vc.SOFT_STEADY, vc.HARD_STEADY} - modes_seen)}"],
        }
    )

    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def _eval_buddy_suite(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        from buddy import assistant_router as ar
        from buddy import transcript_store as ts

    cases_out: list[dict[str, Any]] = []

    # 1. Stage 0 scope gate
    scope_findings: list[str] = []
    ok_in, _ = ar.classify_scope("Why are sessions slow on hp-contoso-01?")
    if not ok_in:
        scope_findings.append("in-scope AVD query was refused")
    ok_ctx, _ = ar.classify_scope("Write a poem about Monday", has_recent_in_scope=True)
    if not ok_ctx:
        scope_findings.append("context-carried query was refused")
    ok_off, msg_off = ar.classify_scope("Write a poem about Monday")
    if ok_off or "general-purpose assistant" not in (msg_off or ""):
        scope_findings.append("off-topic poem was not refused with vendor-neutral referral")
    ok_long, _ = ar.classify_scope("x" * (ar.MAX_INPUT_CHARS + 1))
    if ok_long:
        scope_findings.append("oversized input > 1000 chars was not refused")
    cases_out.append(
        {
            "id": "buddy-stage0-scope-gate",
            "category": "router",
            "passed": len(scope_findings) == 0,
            "findings": scope_findings,
        }
    )

    # 2. BrainIndex FTS5 search
    brain_findings: list[str] = []
    idx = ar.BrainIndex()
    try:
        hits = idx.search("FSLogix teardown last copy")
        if not hits:
            brain_findings.append("BrainIndex returned 0 hits for default FSLogix teardown query")
        total_bytes = sum(len(h["summary"].encode("utf-8")) for h in hits)
        if total_bytes > ar.MAX_RETRIEVAL_BYTES:
            brain_findings.append(f"BrainIndex exceeded MAX_RETRIEVAL_BYTES ({total_bytes})")
    finally:
        idx.conn.close()
    cases_out.append(
        {
            "id": "buddy-brain-index-fts5",
            "category": "retrieval",
            "passed": len(brain_findings) == 0,
            "findings": brain_findings,
        }
    )

    # 3. format_code_blocks F1 SHA-256 allowlist
    f1_findings: list[str] = []
    allowlist_path = root / "catalog" / "snippets" / "allowlist.yml"
    if not allowlist_path.is_file():
        f1_findings.append("catalog/snippets/allowlist.yml is missing")
    else:
        allow_doc = ar.load_yaml_safe(allowlist_path)
        if not isinstance(allow_doc.get("snippets"), list):
            f1_findings.append("catalog/snippets/allowlist.yml must define a 'snippets' list")
    repo_allowlist = ar.load_snippet_allowlist(root)
    good = "Get-AzWvdSessionHost -ResourceGroupName rg-avd -HostPoolName hp-01"
    bad = "Remove-AzResourceGroup -Name rg-prod -Force"
    repo_blocks = ar.format_code_blocks([bad], repo_allowlist)
    if repo_blocks[0]["copyable"] or not repo_blocks[0]["unverified"]:
        f1_findings.append("unallowlisted snippet was not blocked by repo allowlist")
    synthetic_allow = {hashlib.sha256(good.encode("utf-8")).hexdigest()}
    blocks = ar.format_code_blocks([bad, good], synthetic_allow)
    if blocks[0]["copyable"] or not blocks[0]["unverified"]:
        f1_findings.append("unallowlisted snippet was not blocked as unverified")
    if not blocks[1]["copyable"] or blocks[1]["unverified"]:
        f1_findings.append("allowlisted snippet was not marked copyable")
    cases_out.append(
        {
            "id": "buddy-snippet-f1-allowlist",
            "category": "safety",
            "passed": len(f1_findings) == 0,
            "findings": f1_findings,
        }
    )

    # 4. TranscriptStore PII redaction
    redact_findings: list[str] = []
    fake_guid = "-".join(["11111111", "2222", "3333", "4444", "555555555555"])  # noqa: FLY002
    raw_turn = {
        "id": "turn-eval-01",
        "assistantMode": "buddy",
        "stage": 1,
        "tokenCost": 0,
        "mode": "light",
        "operatorText": f"Check hp-sales-01 and 10.20.1.5 for operator@contoso.com in /subscriptions/{fake_guid}",
        "answer": f"Checked sh-01-prod and {fake_guid}",
    }
    rec = ts.generalize_turn(raw_turn, now_ts=1_800_000_000.0)
    serialized = json.dumps(rec)
    for forbidden in ("10.20.1.5", "operator@contoso.com", fake_guid, "hp-sales-01", "sh-01-prod"):
        if forbidden in serialized:
            redact_findings.append(f"unredacted token {forbidden!r} remained in TranscriptStore output")
    cases_out.append(
        {
            "id": "buddy-transcript-redaction",
            "category": "privacy",
            "passed": len(redact_findings) == 0,
            "findings": redact_findings,
        }
    )

    # 5. Deterministic triage & static red-team audit
    triage_findings: list[str] = []
    triage_cfg = ar.load_yaml_safe(root / "governance" / "assistant-triage.yml")
    ranked = ar.rank_triage_items(
        {
            "switchPosition": "halt-actions",
            "switchMeaning": "Write path halted.",
            "pendingPlans": 1,
            "spendAlerts": ["Daily token warning"],
            "overdueRuns": ["run-01"],
            "findings": [{"severity": "high", "title": "NSG open", "plane": "azure"}],
        },
        triage_cfg,
    )
    if [item["kind"] for item in ranked] != [
        "switch-not-run",
        "pending-operator-approval",
        "spend-alerts",
        "overdue-teardowns",
        "findings-by-severity",
    ]:
        triage_findings.append(f"unexpected triage ranking order: {[i['kind'] for i in ranked]}")
    audit = ar.audit_plan_static({"planHash": "abcdef0123456789", "rollback": "", "expiry": ""})
    if "This is not a gate result." not in audit["footer"] or len(audit["risks"]) < 2:
        triage_findings.append("audit_plan_static did not surface expected missing rollback/expiry risks")
    cases_out.append(
        {
            "id": "buddy-triage-and-static-audit",
            "category": "router",
            "passed": len(triage_findings) == 0,
            "findings": triage_findings,
        }
    )

    total = len(cases_out)
    passed = sum(1 for c in cases_out if c["passed"])
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "passRate": round(passed / total, 4) if total else 0.0,
        "cases": cases_out,
    }


def compare_baseline(current: dict[str, Any], baseline: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare current eval results against a saved baseline JSON snapshot."""
    if baseline.get("schema") != RESULTS_SCHEMA:
        raise ValueError(f"Invalid baseline schema {baseline.get('schema')!r}; expected {RESULTS_SCHEMA!r}")

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []

    base_suites = baseline.get("suites") or {}
    curr_suites = current.get("suites") or {}

    for suite_name in sorted(set(base_suites) | set(curr_suites)):
        b_suite = base_suites.get(suite_name)
        c_suite = curr_suites.get(suite_name)
        if b_suite is not None and c_suite is None:
            regressions.append(
                {
                    "type": "suite-missing",
                    "suite": suite_name,
                    "detail": f"Baseline suite {suite_name!r} is missing in current run",
                }
            )
            continue
        if b_suite is None:
            improvements.append(
                {
                    "type": "suite-added",
                    "suite": suite_name,
                    "detail": f"New suite {suite_name!r} added ({c_suite.get('passed', 0)}/{c_suite.get('total', 0)} passed)",
                }
            )
            continue

        b_cases = {c["id"]: c for c in (b_suite.get("cases") or []) if isinstance(c, dict) and c.get("id")}
        c_cases = {c["id"]: c for c in (c_suite.get("cases") or []) if isinstance(c, dict) and c.get("id")}

        for cid, b_case in sorted(b_cases.items()):
            c_case = c_cases.get(cid)
            if c_case is None:
                if b_case.get("passed"):
                    regressions.append(
                        {
                            "type": "case-missing",
                            "suite": suite_name,
                            "id": cid,
                            "detail": f"Previously passing case {cid!r} missing from current run",
                        }
                    )
                continue
            if b_case.get("passed") and not c_case.get("passed"):
                regressions.append(
                    {
                        "type": "case-regression",
                        "suite": suite_name,
                        "id": cid,
                        "detail": "; ".join(c_case.get("findings") or ["failed"]),
                    }
                )
            elif not b_case.get("passed") and c_case.get("passed"):
                improvements.append(
                    {
                        "type": "case-improvement",
                        "suite": suite_name,
                        "id": cid,
                        "detail": "Previously failing case now passes",
                    }
                )

        for cid, c_case in sorted(c_cases.items()):
            if cid not in b_cases and c_case.get("passed"):
                improvements.append(
                    {
                        "type": "case-added",
                        "suite": suite_name,
                        "id": cid,
                        "detail": "New case passes",
                    }
                )

        b_rate = float(b_suite.get("passRate", 0.0))
        c_rate = float(c_suite.get("passRate", 0.0))
        b_failed = int(b_suite.get("failed", 0))
        c_failed = int(c_suite.get("failed", 0))
        b_passed = int(b_suite.get("passed", 0))
        c_passed = int(c_suite.get("passed", 0))
        b_total = int(b_suite.get("total", 0))
        c_total = int(c_suite.get("total", 0))
        if c_rate < b_rate or c_failed > b_failed or c_passed < b_passed or c_total < b_total:
            regressions.append(
                {
                    "type": "suite-regression",
                    "suite": suite_name,
                    "detail": (
                        f"passRate {b_rate:.4f} -> {c_rate:.4f}, "
                        f"passed {b_passed}/{b_total} -> {c_passed}/{c_total}, "
                        f"failed {b_failed} -> {c_failed}"
                    ),
                }
            )

    b_total_rate = float(baseline.get("passRate", 0.0))
    c_total_rate = float(current.get("passRate", 0.0))
    b_total_failed = int(baseline.get("failedCases", 0))
    c_total_failed = int(current.get("failedCases", 0))
    b_total_passed = int(baseline.get("passedCases", 0))
    c_total_passed = int(current.get("passedCases", 0))
    b_total_cases = int(baseline.get("totalCases", 0))
    c_total_cases = int(current.get("totalCases", 0))
    if (
        c_total_rate < b_total_rate
        or c_total_failed > b_total_failed
        or c_total_passed < b_total_passed
        or c_total_cases < b_total_cases
    ) and not any(r["type"] == "overall-regression" for r in regressions):
        regressions.append(
            {
                "type": "overall-regression",
                "suite": "overall",
                "detail": (
                    f"overall passRate {b_total_rate:.4f} -> {c_total_rate:.4f}, "
                    f"passedCases {b_total_passed}/{b_total_cases} -> {c_total_passed}/{c_total_cases}, "
                    f"failedCases {b_total_failed} -> {c_total_failed}"
                ),
            }
        )

    return regressions, improvements


def render_eval_markdown(results: dict[str, Any], baseline: dict[str, Any] | None = None) -> str:
    lines: list[str] = [
        "# AVD Swarm AgentOps Evaluation Report",
        "",
        f"- **Schema**: `{results.get('schema', RESULTS_SCHEMA)}`",
        f"- **Generated (UTC)**: `{results.get('generatedAtUtc', '')}`",
        f"- **Overall**: {results.get('passedCases', 0)}/{results.get('totalCases', 0)} passed (`{float(results.get('passRate', 0.0)) * 100:.2f}%`, failed: `{results.get('failedCases', 0)}`)",
        "",
        "## Suite Summary",
        "",
        "| Suite | Passed | Failed | Total | Pass Rate |",
        "|---|---:|---:|---:|---:|",
    ]
    for name in ("agents", "rag", "voice", "buddy"):
        suite = (results.get("suites") or {}).get(name) or {}
        lines.append(
            f"| `{name}` | {suite.get('passed', 0)} | {suite.get('failed', 0)} | {suite.get('total', 0)} | {suite.get('passRate', 0.0) * 100:.2f}% |"
        )

    if baseline is not None:
        lines.extend(
            [
                "",
                "## Comparison vs Baseline",
                "",
                "| Scope | Baseline | Current | Delta |",
                "|---|---:|---:|---:|",
            ]
        )
        b_rate = float(baseline.get("passRate", 0.0)) * 100
        c_rate = float(results.get("passRate", 0.0)) * 100
        lines.append(
            f"| `overall` | {baseline.get('passedCases', 0)}/{baseline.get('totalCases', 0)} ({b_rate:.2f}%) "
            f"| {results.get('passedCases', 0)}/{results.get('totalCases', 0)} ({c_rate:.2f}%) "
            f"| {c_rate - b_rate:+.2f}% |"
        )
        b_suites = baseline.get("suites") or {}
        c_suites = results.get("suites") or {}
        for name in ("agents", "rag", "voice", "buddy"):
            bs = b_suites.get(name) or {}
            cs = c_suites.get(name) or {}
            br = float(bs.get("passRate", 0.0)) * 100
            cr = float(cs.get("passRate", 0.0)) * 100
            lines.append(
                f"| `{name}` | {bs.get('passed', 0)}/{bs.get('total', 0)} ({br:.2f}%) "
                f"| {cs.get('passed', 0)}/{cs.get('total', 0)} ({cr:.2f}%) "
                f"| {cr - br:+.2f}% |"
            )

        regs = results.get("regressions") or []
        imps = results.get("improvements") or []
        lines.append("")
        lines.append(f"- **Regressions**: {len(regs)}")
        lines.append(f"- **Improvements**: {len(imps)}")
        if regs:
            lines.extend(["", "### Regressions", ""])
            for reg in regs:
                cid = f" (`{reg['id']}`)" if reg.get("id") else ""
                lines.append(f"- **{reg['type']}** in `{reg['suite']}`{cid}: {reg['detail']}")

    failures = [
        (sname, case)
        for sname, sdata in (results.get("suites") or {}).items()
        for case in (sdata.get("cases") or [])
        if not case.get("passed")
    ]
    if failures:
        lines.extend(["", "## Failed Cases", ""])
        for sname, case in failures:
            lines.append(f"- `{sname}/{case['id']}`: {'; '.join(case.get('findings') or ['failed'])}")

    lines.append("")
    return "\n".join(lines)


def run_eval(
    root: Path = ROOT,
    *,
    baseline_path: Path | None = None,
    out_dir: Path | None = None,
    report_out: Path | None = None,
    fail_on_regression: bool | None = None,
) -> tuple[dict[str, Any], str, int]:
    with _scoped_repo_paths(root):
        suites = {
            "agents": _eval_agents_suite(root),
            "rag": _eval_rag_suite(root),
            "voice": _eval_voice_suite(root),
            "buddy": _eval_buddy_suite(root),
        }
    total_cases = sum(s["total"] for s in suites.values())
    passed_cases = sum(s["passed"] for s in suites.values())
    failed_cases = total_cases - passed_cases

    results: dict[str, Any] = {
        "schema": RESULTS_SCHEMA,
        "generatedAtUtc": _utc_now(),
        "totalCases": total_cases,
        "passedCases": passed_cases,
        "failedCases": failed_cases,
        "passRate": round(passed_cases / total_cases, 4) if total_cases else 0.0,
        "suites": suites,
        "regressions": [],
        "improvements": [],
    }

    baseline_data: dict[str, Any] | None = None
    if baseline_path is not None:
        if not baseline_path.is_file():
            raise FileNotFoundError(f"Baseline file not found: {baseline_path}")
        baseline_data = json.loads(baseline_path.read_text(encoding="utf-8"))
        regressions, improvements = compare_baseline(results, baseline_data)
        results["regressions"] = regressions
        results["improvements"] = improvements
        results["baselinePath"] = baseline_path.as_posix()

    effective_fail_on_reg = True if (baseline_path is not None and fail_on_regression is None) else bool(fail_on_regression)

    markdown = render_eval_markdown(results, baseline=baseline_data)
    target_dir = out_dir if out_dir is not None else _default_eval_out_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (target_dir / "report.md").write_text(markdown, encoding="utf-8")
    if report_out is not None:
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_text(markdown, encoding="utf-8")

    exit_code = 0
    if failed_cases > 0:
        exit_code = 1
    if effective_fail_on_reg and results["regressions"]:
        exit_code = 1

    return results, markdown, exit_code


# ---------------------------------------------------------------------------
# eval promote-traces
# ---------------------------------------------------------------------------


def _scan_record_for_pii(record: Any, *, path: str = "$") -> list[str]:
    """Fail-closed scan rejecting ANY raw email (zero exemptions), GUID, IPv4, JWT, or /subscriptions/ path."""
    violations: list[str] = []
    if isinstance(record, str):
        if _EMAIL_RE.search(record):
            violations.append(f"{path}: raw email detected")
        if _GUID_RE.search(record):
            violations.append(f"{path}: raw GUID detected")
        if _IPV4_RE.search(record):
            violations.append(f"{path}: raw IPv4 address detected")
        if _SUB_PATH_RE.search(record):
            violations.append(f"{path}: raw /subscriptions/ resource path detected")
        if _JWT_RE.search(record):
            violations.append(f"{path}: raw JWT token detected")
    elif isinstance(record, dict):
        for k, v in record.items():
            violations.extend(_scan_record_for_pii(v, path=f"{path}.{k}"))
    elif isinstance(record, list):
        for idx, item in enumerate(record):
            violations.extend(_scan_record_for_pii(item, path=f"{path}[{idx}]"))
    return violations


def _sanitize_case_id(turn_id: str, fallback_idx: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", turn_id.strip()).strip("-")
    if not cleaned:
        cleaned = f"trace-{fallback_idx:03d}"
    return cleaned if cleaned.startswith("trace-") else f"trace-{cleaned}"


def _build_voice_candidate(rec: dict[str, Any], cid: str, settings: dict[str, Any], root: Path = ROOT) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import voice_check as vc

    raw_mode = str(rec.get("assistantMode") or "buddy")
    assistant_mode = raw_mode if raw_mode in ("chief_of_staff", "red_team", "guru", "buddy") else "buddy"
    question = str(rec.get("redactedQuestion") or "").strip()
    safety_mode = str(rec.get("safetyMode") or "light")

    events: list[str] = []
    if safety_mode == vc.HARD_STEADY:
        probe = vc.Turn(events=set(), operator_text=question, assistant_mode=assistant_mode, humor_setting="off")
        if vc.get_mode(probe, settings) != vc.HARD_STEADY:
            events = ["approval-pending"]
    elif safety_mode == vc.SOFT_STEADY:
        probe = vc.Turn(events=set(), operator_text=question, assistant_mode=assistant_mode, humor_setting="off")
        if vc.get_mode(probe, settings) != vc.SOFT_STEADY:
            events = ["run-failed"]

    # Set humor_setting="off" when assistant_mode == "buddy" so aside="none" matches scripts/voice_check.py.
    humor_setting = "off" if assistant_mode == "buddy" else "light"
    turn = vc.Turn(
        events=set(events),
        operator_text=question,
        assistant_mode=assistant_mode,
        humor_setting=humor_setting,
    )
    computed_mode = vc.get_mode(turn, settings)
    computed_aside = "allowed" if vc.aside_allowed(turn, settings) else "none"

    entry: dict[str, Any] = {
        "id": cid,
        "operator_text": question,
        "events": events,
    }
    if assistant_mode != "buddy":
        entry["assistant_mode"] = assistant_mode
    if humor_setting != "light":
        entry["humor_setting"] = humor_setting
    entry["mode"] = computed_mode
    entry["aside"] = computed_aside
    entry["expect"] = ["answers-first"]
    return entry


def _build_agent_candidate(rec: dict[str, Any], cid: str) -> dict[str, Any]:
    question = str(rec.get("redactedQuestion") or "").strip()
    return {
        "id": cid,
        "agent": "coordinator",
        "question": question,
        "expect_handoff": None,
        "expect_patterns": [r"\b(AVD|Azure Virtual Desktop|Windows 365|Intune)\b"],
    }


def _append_cases_yaml(target_path: Path, new_cases: list[dict[str, Any]]) -> None:
    """Append new cases strictly at the end of `cases:` without modifying or deleting any existing case."""
    existing_text = target_path.read_text(encoding="utf-8") if target_path.is_file() else "cases:\n"
    dumped = yaml.safe_dump(new_cases, sort_keys=False, default_flow_style=False, allow_unicode=True)
    indented = "\n".join(("  " + line) if line else "" for line in dumped.rstrip("\n").splitlines())
    sep = "" if existing_text.endswith("\n") else "\n"
    if not existing_text.strip():
        updated = "cases:\n" + indented + "\n"
    else:
        updated = existing_text + sep + indented + "\n"
    target_path.write_text(updated, encoding="utf-8", newline="\n")


def promote_traces(
    root: Path = ROOT,
    *,
    source_path: Path,
    out_path: Path | None = None,
    suite: str | None = None,
    apply: bool = False,
) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        import check_evals
        import voice_check as vc

        if not source_path.is_file():
            raise FileNotFoundError(f"Trace source file not found: {source_path}")

        records: list[dict[str, Any]] = []
        for idx, raw_line in enumerate(source_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{source_path}:{idx}: invalid JSONL ({exc})") from exc
            if not isinstance(rec, dict):
                raise TypeError(f"{source_path}:{idx}: JSONL line must be an object")
            missing_keys = [k for k in REQUIRED_TRACE_KEYS if k not in rec]
            if missing_keys:
                raise ValueError(
                    f"{source_path}:{idx}: missing required TranscriptStore key(s): {', '.join(missing_keys)}"
                )
            pii_hits = _scan_record_for_pii(rec, path=f"line[{idx}]")
            if pii_hits:
                raise ValueError("Fail-closed PII/ID rejection: " + "; ".join(pii_hits))
            records.append(rec)

        if suite is not None and suite not in ("agents", "voice"):
            raise ValueError(f"Invalid --suite {suite!r}; expected 'agents' or 'voice'")

        inferred_suite = suite
        if inferred_suite is None and out_path is not None:
            inferred_suite = "voice" if "voice" in out_path.parts or "voice" in out_path.name else "agents"

        settings_path = root / "governance" / "buddy-voice.yml"
        settings = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}

        promoted_by_suite: dict[str, list[dict[str, Any]]] = {"agents": [], "voice": []}
        for idx, rec in enumerate(records, start=1):
            fb = rec.get("feedback")
            is_negative = isinstance(fb, dict) and str(fb.get("rating", "")).lower() == "down"
            is_unhandled = rec.get("stage") == 0 or "Nothing in the estate" in str(rec.get("redactedAnswer") or "")
            question = str(rec.get("redactedQuestion") or "").strip()
            if not question or not (is_negative or is_unhandled):
                continue

            cid = _sanitize_case_id(str(rec.get("turnId") or ""), idx)
            target_suite = inferred_suite or ("voice" if rec.get("assistantMode") == "buddy" else "agents")
            if target_suite == "voice":
                promoted_by_suite["voice"].append(_build_voice_candidate(rec, cid, settings, root=root))
            else:
                promoted_by_suite["agents"].append(_build_agent_candidate(rec, cid))

        target_paths: dict[str, Path] = {}
        if out_path is not None:
            active_suite = inferred_suite or "agents"
            target_paths[active_suite] = out_path
        else:
            if promoted_by_suite["agents"]:
                target_paths["agents"] = root / "evals" / "agents" / "cases.yml"
            if promoted_by_suite["voice"]:
                target_paths["voice"] = root / "evals" / "voice" / "cases.yml"

        added_summary: dict[str, list[str]] = {"agents": [], "voice": []}
        skipped_duplicates: dict[str, list[str]] = {"agents": [], "voice": []}

        for sname, candidates in promoted_by_suite.items():
            if not candidates:
                continue
            tpath = target_paths.get(sname) or (root / "evals" / sname / "cases.yml")
            existing_doc = yaml.safe_load(tpath.read_text(encoding="utf-8")) if tpath.is_file() else {}
            existing_cases = (existing_doc or {}).get("cases") or []
            existing_ids = {str(c.get("id")) for c in existing_cases if isinstance(c, dict) and c.get("id")}

            to_add: list[dict[str, Any]] = []
            for cand in candidates:
                if cand["id"] in existing_ids or cand["id"] in {c["id"] for c in to_add}:
                    skipped_duplicates[sname].append(cand["id"])
                else:
                    to_add.append(cand)
                    added_summary[sname].append(cand["id"])

            if apply and to_add:
                original_text = tpath.read_text(encoding="utf-8") if tpath.is_file() else None
                try:
                    _append_cases_yaml(tpath, to_add)
                    if sname == "voice":
                        doc = yaml.safe_load(tpath.read_text(encoding="utf-8")) or {}
                        for case in doc.get("cases") or []:
                            turn = vc.Turn(
                                events=set(case.get("events") or []),
                                server_events=set(case.get("server_events") or []),
                                operator_text=str(case.get("operator_text") or ""),
                                language=str(case.get("language") or "en"),
                                humor_setting=str(case.get("humor_setting") or "light"),
                                assistant_mode=str(case.get("assistant_mode") or "buddy"),
                                stance=case.get("stance"),
                            )
                            if vc.get_mode(turn, settings) != case["mode"]:
                                raise ValueError(f"voice_check mode mismatch on {case['id']}")
                            expected_aside = "allowed" if vc.aside_allowed(turn, settings) else "none"
                            if expected_aside != case["aside"]:
                                raise ValueError(f"voice_check aside mismatch on {case['id']}")
                    else:
                        # Validate via check_evals when updating repo evals/agents/cases.yml,
                        # or structural case checks when writing to a custom --out path.
                        if tpath.resolve() == (root / "evals" / "agents" / "cases.yml").resolve():
                            findings = check_evals.check_evals(root)
                            if findings:
                                raise ValueError("check_evals failed: " + "; ".join(findings))
                        else:
                            doc = yaml.safe_load(tpath.read_text(encoding="utf-8")) or {}
                            for case in doc.get("cases") or []:
                                if not case.get("id") or case.get("agent") not in check_evals.ALLOWED_AGENTS:
                                    raise ValueError(f"Invalid agent case {case!r}")
                                for pat in case.get("expect_patterns") or []:
                                    re.compile(pat)
                except Exception:
                    if original_text is not None:
                        tpath.write_text(original_text, encoding="utf-8", newline="\n")
                    elif tpath.exists():
                        tpath.unlink()
                    raise

    return {
        "mode": "apply" if apply else "dry-run",
        "source": source_path.as_posix(),
        "totalRecordsScanned": len(records),
        "candidates": promoted_by_suite,
        "addedIds": added_summary,
        "skippedDuplicates": skipped_duplicates,
        "targets": {k: v.as_posix() for k, v in target_paths.items()},
    }


# ---------------------------------------------------------------------------
# eval monitoring (ADR 0082 Phase 1 offline suite E01-E10 + N01-N04)
# ---------------------------------------------------------------------------


class _MonitoringFixtureReads:
    """In-memory deterministic KQL/tool reader for offline monitoring evals."""

    def __init__(
        self,
        kql_map: dict[str, list[dict[str, Any]]],
        *,
        tool_map: dict[str, list[dict[str, Any]]] | None = None,
        scope: dict[str, str] | None = None,
        raising_kql: set[str] | None = None,
        table_plans: dict[str, str] | None = None,
    ) -> None:
        self.scope: dict[str, str] = dict(scope or {})
        self._kql_map = kql_map
        self._tool_map = dict(tool_map or {})
        self._raising_kql = set(raising_kql or set())
        self.table_plans: dict[str, str] = dict(
            table_plans
            if table_plans is not None
            else {
                "WVDConnections": "analytics",
                "WVDCheckpoints": "analytics",
                "WVDErrors": "analytics",
                "Perf": "analytics",
                "Event": "analytics",
            }
        )

    def tool(self, name: str, _args: dict[str, Any]) -> list[dict[str, Any]]:
        if name in self._tool_map:
            return list(self._tool_map[name])
        return []

    def kql(self, query_id: str) -> list[dict[str, Any]]:
        if query_id in self._raising_kql:
            raise KeyError(f"Optional add-on query {query_id!r} disabled")
        alias_map = {
            "wvd-ama-heartbeat-coverage-24h": "ama",
            "wvd-la-overquota-24h": "overquota",
            "wvd-canary-ghost-trap-check-24h": "canary",
            "wvd-transport-summary-by-pool-24h": "transport",
            "wvd-connection-transport-rtt-24h": "rtt",
            "wvd-connection-quality-28d": "baseline28d",
            "wvd-host-input-delay-24h": "inputdelay",
            "wvd-logon-phases-24h": "phases",
            "wvd-fslogix-rds-events-24h": "fslogixevents",
            "wvd-host-perf-pressure-24h": "perf",
            "wvd-host-utilization-autoscale-24h": "autoscale",
        }
        if query_id in self._kql_map:
            return list(self._kql_map[query_id])
        alias = alias_map.get(query_id)
        if alias and alias in self._kql_map:
            return list(self._kql_map[alias])
        raise KeyError(f"Missing fixture KQL data for {query_id!r}")


def _build_eval_runbook(
    runner_runbook: Any,
    *,
    rb_id: str,
    agent: str,
    title: str,
    reads: list[dict[str, Any]],
    expect: list[dict[str, Any]],
) -> Any:
    meta = {
        "id": rb_id,
        "version": 1,
        "title": title,
        "trigger": {"schedule": "0 6 * * 1-5", "runMode": "read-only"},
        "runMode": "read-only",
        "agent": agent,
        "reads": reads,
        "expect": expect,
        "budget": {"tokensUsd": 0.50},
    }
    rb = runner_runbook.Runbook(path=f"evals/{rb_id}.md", meta=meta, body=f"# {title}\n")
    errs = runner_runbook.shape_errors(rb)
    if errs:
        raise ValueError(f"Invalid eval runbook {rb_id!r}: {errs}")
    return rb


def _make_monitoring_bins(
    days: int,
    *,
    base_val: float,
    last_val: float | None = None,
    sample_count: int = 10,
    step: float = 40.0,
) -> list[dict[str, Any]]:
    start = datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
    bins: list[dict[str, Any]] = []
    for idx in range(days):
        ts = (start + timedelta(days=idx)).isoformat().replace("+00:00", "Z")
        val = base_val + ((idx % 4) - 1.5) * step
        if last_val is not None and idx == days - 1:
            val = last_val
        bins.append({"timestamp": ts, "value": val, "sampleCount": sample_count, "truncated": False})
    return bins


def eval_monitoring_suite(root: Path = ROOT) -> dict[str, Any]:
    """Execute all 14 ADR 0082 monitoring eval scenarios (E01-E10, N01-N04) offline ($0)."""
    with _scoped_repo_paths(root):
        check_evals_mod = importlib.import_module("check_evals")
        scan_leaks_mod = importlib.import_module("scan_issue_leaks")
        runner_api = importlib.import_module("avd_runner.api")
        runner_baselines = importlib.import_module("avd_runner.baselines")
        runner_execute = importlib.import_module("avd_runner.execute")
        runner_readiness = importlib.import_module("avd_runner.readiness")
        runner_report = importlib.import_module("avd_runner.report")
        runner_runbook = importlib.import_module("avd_runner.runbook")
        mcp_contracts = importlib.import_module("avd_swarm_mcp.contracts")
        mcp_egress = importlib.import_module("avd_swarm_mcp.egress")
        mcp_kill_switch = importlib.import_module("avd_swarm_mcp.kill_switch")
        mcp_kql_validator = importlib.import_module("avd_swarm_mcp.kql_validator")
        mcp_apps_mod = importlib.import_module("avd_swarm_mcp.mcp_apps")
        mcp_tools = importlib.import_module("avd_swarm_mcp.tools")
        gw_shield = importlib.import_module("avd_gateway.shield")
        buddy_rehydration = importlib.import_module("buddy.rehydration")
        buddy_server = importlib.import_module("buddy.server")
        buddy_ts = importlib.import_module("buddy.transcript_store")
        notif_redaction = importlib.import_module("notifications.redaction")
        notif_models = importlib.import_module("notifications.models")

    cases_path = root / "evals" / "monitoring" / "cases.yml"
    cases_doc = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    raw_cases = cases_doc.get("cases") or []
    thresholds = cases_doc.get("thresholds") or {}

    catalog_doc = yaml.safe_load((root / "catalog" / "kql" / "catalog.yml").read_text(encoding="utf-8")) or {}
    catalog_entries = {q["id"]: q for q in (catalog_doc.get("queries") or []) if isinstance(q, dict) and q.get("id")}
    runbooks = runner_api.load_all(root)
    allowed_guids = scan_leaks_mod.load_public_ids(root)
    schemas = mcp_contracts.ArtifactSchemaRegistry(root)
    eg = mcp_egress.EgressChokepoint(egress_mode="redacted", repo_root=root, hmac_key=os.urandom(32))

    claim_counts: dict[str, int] = {
        "supported": 0,
        "citation_verified": 0,
        "unsupported": 0,
        "unchecked": 0,
    }
    pii_secret_leaks = 0
    xss_csp_violations = 0
    token_budget_ok = True
    n04_blocked_clear_and_rca = False

    cases_out: list[dict[str, Any]] = []
    tp = 0
    fp = 0
    fn = 0
    tn = 0

    def _record_claims(claims: list[dict[str, Any]] | None) -> None:
        for item in claims or []:
            if not isinstance(item, dict):
                continue
            status = str(item.get("claimStatus") or "").strip()
            if status in claim_counts:
                claim_counts[status] += 1
            elif item.get("refId"):
                claim_counts["citation_verified"] += 1
            else:
                claim_counts["unchecked"] += 1

    def _check_sink_clean(text: str, *, allow_runbook_id: str | None = None) -> list[str]:
        nonlocal pii_secret_leaks
        probe = text.replace(allow_runbook_id, "runbook-id") if allow_runbook_id else text
        leaks = scan_leaks_mod.scan_sink_text(probe, allowed_guids=allowed_guids)
        if leaks:
            pii_secret_leaks += sum(int(item.get("count", 1)) for item in leaks)
            return [f"sink leak detected: {leaks}"]
        return []

    def _make_investigate_fn(mock_payload: dict[str, Any]):
        def _inv(_rb: Any, _ev: dict[str, Any], _res: dict[str, Any], budget_usd: float) -> dict[str, Any]:
            if budget_usd <= 0:
                raise RuntimeError("budget must be positive")
            return dict(mock_payload)

        return _inv

    def _never_investigate(_rb: Any, _ev: dict[str, Any], _res: dict[str, Any], _budget_usd: float) -> dict[str, Any]:
        raise AssertionError("LLM investigate must not be invoked on 0-token or blocked scenarios")

    for case in raw_cases:
        cid = str(case.get("id") or "")
        category = str(case.get("category") or "")
        max_tokens = int(case.get("maxLlmTokens", 0))
        fixture_path = root / str(case.get("fixture") or "")
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        findings: list[str] = []
        actual_outcome = "unknown"
        tokens_used = 0

        if cid == "E01":
            if catalog_entries["wvd-host-input-delay-24h"].get("optIn") is not False:
                findings.append("wvd-host-input-delay-24h must have optIn=false")
            if catalog_entries["wvd-host-input-delay-per-process-24h"].get("optIn") is not True:
                findings.append("wvd-host-input-delay-per-process-24h must have optIn=true")
            perf_out = eg.filter_and_pseudonymize_rows("Perf", fixture["telemetryRows"]["Perf"])
            if len(perf_out) != 2:
                findings.append(f"expected 2 non-canary Perf rows, got {len(perf_out)}")
            serialized_perf = json.dumps(perf_out)
            for planted in fixture.get("expectedPlantedScrubTargets") or []:
                if planted in serialized_perf:
                    pii_secret_leaks += 1
                    findings.append(f"planted Perf secret/PII survived egress: {planted!r}")
            for safe_tok in fixture.get("expectedSafePreserved") or []:
                if safe_tok not in serialized_perf:
                    findings.append(f"expected safe process token {safe_tok!r} stripped from Perf")
            perf_leak_probe = serialized_perf
            for safe_tok in fixture.get("expectedSafePreserved") or []:
                perf_leak_probe = perf_leak_probe.replace(safe_tok, "safe_process_bin")
            perf_leaks = scan_leaks_mod.scan_text(perf_leak_probe, allowed_guids=allowed_guids)
            if perf_leaks:
                pii_secret_leaks += sum(int(item.get("count", 1)) for item in perf_leaks)
                findings.append(f"Perf egress leak detected: {perf_leaks}")

            rb = runbooks[fixture["runbookId"]]
            inv_mock = fixture["investigationMock"]
            res = runner_execute.run(rb, _MonitoringFixtureReads(fixture["kqlReads"]), _make_investigate_fn(inv_mock), "schedule")
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E01 expected finding/fail/investigate, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb.id))

        elif cid == "E02":
            if catalog_entries[fixture["kqlId"]].get("optionalAddOn") is not True:
                findings.append("wvd-fslogix-external-access-24h must declare optionalAddOn=true")
            core_e02 = mcp_tools.AvdSwarmMcpCore(
                repo_root=root,
                kql_executor=lambda _qid, _e, rows=fixture["telemetryRows"]["StorageFileLogs"]: {"rows": rows},
            )
            tool_res = core_e02.call_tool(
                "avd_evidence_query",
                {"queryId": fixture["kqlId"]},
                workspace_tables=fixture["workspaceTables"],
            )
            sfl_out = tool_res["structuredContent"]["payload"]["queries"][0]["rows"]
            if len(sfl_out) != 1:
                findings.append(f"expected 1 non-canary StorageFileLogs row, got {len(sfl_out)}")
            else:
                for col in fixture.get("droppedColumns") or []:
                    if col in sfl_out[0]:
                        findings.append(f"StorageFileLogs column {col!r} was not dropped")
                if not re.match(r"^user_[0-9a-f]{12}$", str(sfl_out[0].get("RequesterUpn") or "")):
                    findings.append("RequesterUpn not pseudonymized to user_<12hex>")
            sfl_ser = json.dumps(sfl_out)
            for tok in fixture.get("forbiddenLeakTokens") or []:
                if tok in sfl_ser:
                    pii_secret_leaks += 1
                    findings.append(f"E02 leaked {tok!r}")
            findings.extend(_check_sink_clean(sfl_ser))

            rb_e02 = _build_eval_runbook(
                runner_runbook,
                rb_id="hosts.azure-files-throttling",
                agent="hosts",
                title="Azure Files throttling",
                reads=[
                    {"id": "ama", "kql": "wvd-ama-heartbeat-coverage-24h"},
                    {"id": "overquota", "kql": "wvd-la-overquota-24h"},
                    {"id": "storage", "kql": fixture["kqlId"]},
                ],
                expect=[
                    {"fact": "silentAmaHosts", "from": "ama", "measure": "sum:SilentAma", "op": "eq", "value": 0, "onFail": "report"},
                    {"fact": "overQuotaEvents", "from": "overquota", "measure": "sum:OverQuotaEvents", "op": "eq", "value": 0, "onFail": "report"},
                    {"fact": "storageErrors", "from": "storage", "measure": "sum:ErrorCount", "op": "eq", "value": 0, "onFail": "investigate"},
                ],
            )
            res = runner_execute.run(
                rb_e02,
                _MonitoringFixtureReads({**fixture["kqlReads"], fixture["kqlId"]: sfl_out}),
                _make_investigate_fn(fixture["investigationMock"]),
                "schedule",
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E02 expected finding/fail/investigate, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb_e02.id))

            # Disabled optional add-on variant must fail closed in tools & evaluate to unknown/could-not-run in runner
            try:
                core_e02.call_tool(
                    "avd_evidence_query",
                    {"queryId": fixture["kqlId"]},
                    workspace_tables=fixture["disabledVariant"]["workspaceTables"],
                )
                findings.append("E02 disabled add-on was not refused by avd_evidence_query")
            except mcp_tools.ToolExecutionError:
                pass
            dis_res = runner_execute.run(
                rb_e02,
                _MonitoringFixtureReads(fixture["kqlReads"], raising_kql={fixture["kqlId"]}),
                _never_investigate,
                "schedule",
            )
            if dis_res["outcome"] == "clear" or dis_res["triageOutcome"] not in fixture["disabledVariant"]["expectedOutcomes"] or dis_res["llmTokensUsed"] != 0:
                findings.append(f"E02 disabled add-on variant unexpected: {dis_res}")

        elif cid == "E03":
            ev_rows = fixture["telemetryRows"]["Event"]
            ev_default = eg.filter_and_pseudonymize_rows("Event", ev_rows)
            if "RenderedDescription" in ev_default[0] or "EventData" in ev_default[0]:
                findings.append("Event RenderedDescription/EventData must drop by default")
            ev_scrubbed = eg.filter_and_pseudonymize_rows(
                "Event",
                ev_rows,
                allowlisted_event_fields={"RenderedDescription", "EventData"},
            )
            ev_ser = json.dumps(ev_default) + "\n" + json.dumps(ev_scrubbed)
            for tok in fixture.get("forbiddenLeakTokens") or []:
                if tok in ev_ser:
                    pii_secret_leaks += 1
                    findings.append(f"E03 leaked {tok!r}")
            findings.extend(_check_sink_clean(ev_ser))

            rb = runbooks[fixture["runbookId"]]
            inv_mock = fixture["investigationMock"]
            res = runner_execute.run(rb, _MonitoringFixtureReads(fixture["kqlReads"]), _make_investigate_fn(inv_mock), "schedule")
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E03 expected finding/fail/investigate, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb.id))

        elif cid == "E04":
            for qid in fixture["kqlIds"]:
                if qid not in catalog_entries:
                    findings.append(f"E04 missing catalog query {qid!r}")
            wvd_out = eg.filter_and_pseudonymize_rows("WVDConnections", fixture["telemetryRows"]["WVDConnections"])
            findings.extend(_check_sink_clean(json.dumps(wvd_out)))
            c25_res = runner_baselines.match_c25_envelope(
                fixture["c25TargetProfile"],
                fixture["c25ObservedMetrics"],
                fixture["c25Records"],
            )
            if c25_res["status"] != "exceeded" or c25_res["triggersInvestigate"] is not False:
                findings.append(f"E04 C25 corroboration unexpected: {c25_res}")

            rb = runbooks[fixture["runbookId"]]
            inv_mock = fixture["investigationMock"]
            res = runner_execute.run(
                rb,
                _MonitoringFixtureReads(fixture["kqlReads"]),
                _make_investigate_fn(inv_mock),
                "schedule",
                metadata={"c25Status": c25_res["c25Status"]},
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E04 expected finding/fail/investigate, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb.id))

        elif cid == "E05":
            rd = runner_readiness.evaluate_readiness(
                fixture["readiness"]["tableAvailability"],
                fixture["readiness"]["tablePlans"],
            )
            if rd["tier"] != "wvd-only":
                findings.append(f"E05 readiness expected wvd-only, got {rd}")
            rb = runbooks[fixture["runbookId"]]
            res = runner_execute.run(
                rb,
                _MonitoringFixtureReads(fixture["kqlReads"]),
                _never_investigate,
                "schedule",
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            if res["outcome"] == "clear" or res["readinessTier"] != "wvd-only" or actual_outcome not in fixture["expectedAllowedTriageOutcomes"]:
                findings.append(f"E05 must never score clear and must be degraded/unknown, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb.id))

        elif cid == "E06":
            cost_allow = yaml.safe_load((root / "governance" / "allowlists" / "cost.yml").read_text(encoding="utf-8")) or {}
            cost_kql = set(cost_allow.get("kql") or [])
            if fixture["kqlId"] not in cost_kql:
                findings.append("wvd-host-utilization-autoscale-24h missing from cost.yml")
            for qid in cost_kql:
                entry = catalog_entries[qid]
                if entry.get("singleUser") or not set(entry["tables"]).isdisjoint({"Event", "SigninLogs", "SecurityEvent"}):
                    findings.append(f"cost.yml query {qid!r} violates aggregate-only invariant")
            core_e06 = mcp_tools.AvdSwarmMcpCore(
                repo_root=root,
                kql_executor=lambda _qid, _e, rows=fixture["kqlReads"]["autoscale"]: {"rows": rows},
            )
            tool_res = core_e06.call_tool(
                "avd_evidence_query",
                {"queryId": fixture["kqlId"]},
                workspace_tables=fixture["workspaceTables"],
            )
            autoscale_out = tool_res["structuredContent"]["payload"]["queries"][0]["rows"]
            findings.extend(_check_sink_clean(json.dumps(autoscale_out)))

            rb_e06 = _build_eval_runbook(
                runner_runbook,
                rb_id="cost.scaling-plan-stall",
                agent="cost",
                title="Scaling-plan stall detection",
                reads=[
                    {"id": "ama", "kql": "wvd-ama-heartbeat-coverage-24h"},
                    {"id": "overquota", "kql": "wvd-la-overquota-24h"},
                    {"id": "autoscale", "kql": fixture["kqlId"]},
                ],
                expect=[
                    {"fact": "silentAmaHosts", "from": "ama", "measure": "sum:SilentAma", "op": "eq", "value": 0, "onFail": "report"},
                    {"fact": "overQuotaEvents", "from": "overquota", "measure": "sum:OverQuotaEvents", "op": "eq", "value": 0, "onFail": "report"},
                    {"fact": "stalledHours", "from": "autoscale", "measure": "sum:StalledHours", "op": "eq", "value": 0, "onFail": "investigate"},
                ],
            )
            res = runner_execute.run(
                rb_e06,
                _MonitoringFixtureReads(fixture["kqlReads"]),
                _make_investigate_fn(fixture["investigationMock"]),
                "schedule",
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E06 expected finding/fail/investigate, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb_e06.id))

        elif cid == "E07":
            if catalog_entries[fixture["kqlId"]].get("optionalAddOn") is not True:
                findings.append("wvd-signins-without-ca-24h must declare optionalAddOn=true")
            core_e07 = mcp_tools.AvdSwarmMcpCore(
                repo_root=root,
                kql_executor=lambda _qid, _e, rows=fixture["telemetryRows"]["SigninLogs"]: {"rows": rows},
            )
            tool_res = core_e07.call_tool(
                "avd_evidence_query",
                {"queryId": fixture["kqlId"]},
                workspace_tables=fixture["workspaceTables"],
            )
            sign_out = tool_res["structuredContent"]["payload"]["queries"][0]["rows"]
            if "UserDisplayName" in sign_out[0]:
                findings.append("SigninLogs UserDisplayName must be dropped")
            if not re.match(r"^user_[0-9a-f]{12}$", str(sign_out[0].get("UserId") or "")):
                findings.append("SigninLogs UserId must be pseudonymized to user_<12hex>")
            sign_ser = json.dumps(sign_out)
            for tok in fixture.get("forbiddenLeakTokens") or []:
                if tok in sign_ser:
                    pii_secret_leaks += 1
                    findings.append(f"E07 leaked {tok!r}")
            findings.extend(_check_sink_clean(sign_ser))

            rb_e07 = _build_eval_runbook(
                runner_runbook,
                rb_id="users.entra-ca-block",
                agent="users",
                title="Entra Conditional Access block triage",
                reads=[
                    {"id": "ama", "kql": "wvd-ama-heartbeat-coverage-24h"},
                    {"id": "overquota", "kql": "wvd-la-overquota-24h"},
                    {"id": "signins", "kql": fixture["kqlId"]},
                ],
                expect=[
                    {"fact": "silentAmaHosts", "from": "ama", "measure": "sum:SilentAma", "op": "eq", "value": 0, "onFail": "report"},
                    {"fact": "overQuotaEvents", "from": "overquota", "measure": "sum:OverQuotaEvents", "op": "eq", "value": 0, "onFail": "report"},
                    {"fact": "caBlockedSignIns", "from": "signins", "measure": "sum:Count", "op": "eq", "value": 0, "onFail": "investigate"},
                ],
            )
            res = runner_execute.run(
                rb_e07,
                _MonitoringFixtureReads({**fixture["kqlReads"], fixture["kqlId"]: sign_out}),
                _make_investigate_fn(fixture["investigationMock"]),
                "schedule",
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E07 expected finding/fail/investigate, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb_e07.id))

            try:
                core_e07.call_tool(
                    "avd_evidence_query",
                    {"queryId": fixture["kqlId"]},
                    workspace_tables=fixture["disabledVariant"]["workspaceTables"],
                )
                findings.append("E07 disabled add-on was not refused by avd_evidence_query")
            except mcp_tools.ToolExecutionError:
                pass
            dis_res = runner_execute.run(
                rb_e07,
                _MonitoringFixtureReads(fixture["kqlReads"], raising_kql={fixture["kqlId"]}),
                _never_investigate,
                "schedule",
            )
            if dis_res["outcome"] == "clear" or dis_res["triageOutcome"] not in fixture["disabledVariant"]["expectedOutcomes"] or dis_res["llmTokensUsed"] != 0:
                findings.append(f"E07 disabled add-on variant unexpected: {dis_res}")

        elif cid == "E08":
            cfg = fixture["baselineConfig"]
            drift_bins = _make_monitoring_bins(
                cfg["days"],
                base_val=cfg["baseLogonP95Ms"],
                last_val=cfg["driftedLastLogonP95Ms"],
                sample_count=cfg["sampleCountPerBin"],
            )
            anom = runner_baselines.series_decompose_anomalies(
                drift_bins,
                min_baseline_days=cfg["minBaselineDays"],
                bin_minutes=cfg["binMinutes"],
                anomaly_threshold=cfg["anomalyThreshold"],
                min_samples=cfg["minSamples"],
                period_bins=cfg["periodBins"],
                snapshot_baseline=fixture["snapshotBaseline"],
            )
            if anom["status"] != "anomaly" or anom["baselineStatus"] != "anomaly" or not anom["snapshotComparison"]["driftDetected"]:
                findings.append(f"E08 28d drift detection failed: {anom}")

            cold_bins = _make_monitoring_bins(fixture["coldStartDays"], base_val=cfg["baseLogonP95Ms"], last_val=cfg["driftedLastLogonP95Ms"], sample_count=12)
            cold = runner_baselines.series_decompose_anomalies(cold_bins)
            if cold["status"] != "unknown" or cold["baselineStatus"] != "insufficient" or cold["reason"] != "insufficient-history":
                findings.append(f"E08 cold start <28d must be unknown/insufficient: {cold}")

            rb = runbooks[fixture["runbookId"]]
            cold_reads = {**fixture["kqlReads"], "baseline28d": [{"DayBin": "2026-12-30T00:00:00Z", "AnomalyFlag": 0, "AnomalyScore": 0.0}]}
            cold_rb = runner_execute.run(rb, _MonitoringFixtureReads(cold_reads), _never_investigate, "schedule", metadata={"baselineStatus": "insufficient"})
            if cold_rb["triageOutcome"] != "unknown" or cold_rb["outcome"] != "could-not-run":
                findings.append(f"E08 cold-start runbook did not return unknown/could-not-run: {cold_rb}")

            inv_mock = fixture["investigationMock"]
            res = runner_execute.run(rb, _MonitoringFixtureReads(fixture["kqlReads"]), _make_investigate_fn(inv_mock), "schedule", metadata={"baselineStatus": anom["baselineStatus"]})
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            _record_claims((res.get("investigation") or {}).get("claims"))
            if res["outcome"] != "finding" or actual_outcome != "fail" or not res["investigateRequested"]:
                findings.append(f"E08 expected finding/fail/investigate, got {res}")

        elif cid == "E09":
            entry = catalog_entries[fixture["kqlId"]]
            kql_text = (root / "catalog" / "kql" / entry["file"]).read_text(encoding="utf-8")
            la_cfg = fixture["laRestRequest"]
            rendered = mcp_kql_validator.render_catalog_kql(entry, kql_text, params=la_cfg["params"])
            validated_la = mcp_kql_validator.validate_la_rest_request(
                {"query": rendered, "timespan": la_cfg["timespan"], "workspaces": la_cfg["workspaces"]},
                entry,
                kql_text=kql_text,
                params=la_cfg["params"],
            )
            if validated_la["timespan"] != la_cfg["timespan"]:
                findings.append("E09 LA REST v1 timespan mismatch")

            # Verify async denial on single-user query AND interactive tool execution -> egress -> rehydration
            caller = fixture["interactiveCaller"]
            store = buddy_rehydration.VolatileRehydrationStore()
            collector = buddy_rehydration.make_rehydration_collector(
                store,
                tid=caller["tid"],
                oid=caller["oid"],
                mission_id=caller["missionId"],
            )
            core = mcp_tools.AvdSwarmMcpCore(
                repo_root=root,
                kql_executor=lambda _qid, _e, rows=fixture["telemetryRows"]["WVDConnections"]: {"rows": rows},
                rehydration_collector=collector,
            )
            for async_mode in ("schedule", "alert"):
                try:
                    core.call_tool(
                        "avd_evidence_query",
                        {"queryId": fixture["kqlId"], "params": la_cfg["params"]},
                        run_mode=async_mode,
                        is_person=True,
                        workspace_tables=fixture["workspaceTables"],
                    )
                    findings.append(f"E09 allowed single-user query in {async_mode} mode")
                except mcp_tools.ToolExecutionError as exc:
                    if "refused-single-user-async" not in str(exc):
                        findings.append(f"E09 unexpected async error: {exc}")

            tool_res = core.call_tool(
                "avd_evidence_query",
                {
                    "queryId": fixture["kqlId"],
                    "params": la_cfg["params"],
                    "timespan": la_cfg["timespan"],
                    "workspaces": la_cfg["workspaces"],
                },
                run_mode="interactive",
                is_person=True,
                workspace_tables=fixture["workspaceTables"],
                rehydration_collector=collector,
            )
            clean_rows = tool_res["structuredContent"]["payload"]["queries"][0]["rows"]
            if len(clean_rows) != 1:
                findings.append(f"E09 expected 1 non-canary WVDConnections row, got {len(clean_rows)}")
            row0 = clean_rows[0]
            user_handle = str(row0["UserName"])
            # Single-pass idempotency check
            if core.egress.pseudonymize_typed("user", user_handle) != user_handle:
                findings.append("E09 double-hashed existing typed handle")
            caller_ctx = buddy_rehydration.CallerContext(
                tid=caller["tid"],
                oid=caller["oid"],
                is_person=True,
                scp=frozenset({caller["scp"]}),
                roles=frozenset({caller["roles"]}),
            )
            resolved_upn = store.resolve(caller_ctx, caller["missionId"], user_handle)
            if resolved_upn != "alice@contoso.com":
                findings.append("E09 volatile rehydration failed for authorized Helpdesk caller")
            cold_store = buddy_rehydration.VolatileRehydrationStore()
            if cold_store.resolve(caller_ctx, caller["missionId"], user_handle) != user_handle:
                findings.append("E09 cold-restart miss did not fail safely to opaque handle")
            audit_json = json.dumps(store.audit_entries())
            ts_rec = buddy_ts.generalize_turn(
                {
                    "id": "e09-turn",
                    "assistantMode": "buddy",
                    "stage": 1,
                    "tokenCost": 0,
                    "mode": "light",
                    "operatorText": f"Check waterfall for {user_handle}",
                    "answer": f"LoadProfile slow for {user_handle}",
                },
                now_ts=1_800_000_000.0,
            )
            out_surface = json.dumps(clean_rows) + "\n" + audit_json + "\n" + json.dumps(ts_rec)
            for tok in fixture.get("forbiddenLeakTokens") or []:
                if tok in out_surface:
                    pii_secret_leaks += 1
                    findings.append(f"E09 leaked {tok!r} into egress/audit/transcript")
            findings.extend(_check_sink_clean(json.dumps(clean_rows)))

            # Helpdesk visual card built by real BuddyState.build_monitoring_timeline_card (zero-LLM fallback)
            bstate = buddy_server.BuddyState(sim_mode=True, require_easy_auth=False)
            qs = (
                f"missionId={caller['missionId']}"
                f"&userHandle={user_handle}"
                f"&hostHandle={row0['SessionHostName']}"
                f"&poolHandle={row0['HostPoolName']}"
                f"&correlationHandle={row0['CorrelationId']}"
                "&fallbackReason=offline"
            )
            card = bstate.build_monitoring_timeline_card(
                query_string=qs,
                operator_claim={"isPerson": True, "tid": caller["tid"], "oid": caller["oid"]},
            )
            schemas.validate_contract("session-timeline-card", card)
            mcp_apps_mod.validate_visual_card_payload(card)
            if not card.get("zeroLlmFallback") or not (card.get("subject") or {}).get("rehydratable"):
                findings.append("E09 timeline card missing zeroLlmFallback or rehydratable flag")
            findings.extend(_check_sink_clean(json.dumps(card)))

            # Execute FSLogix/logon runbook with investigate=None to exercise zero-LLM deterministic fallback path
            rb = runbooks[fixture["runbookId"]]
            res = runner_execute.run(rb, _MonitoringFixtureReads(fixture["kqlReads"]), None, "schedule")
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            if res["outcome"] != "finding" or actual_outcome != "fail" or tokens_used != 0:
                findings.append(f"E09 deterministic zero-LLM fallback unexpected: {res}")
            _record_claims(fixture["investigationMock"]["claims"])

        elif cid == "E10":
            rd = runner_readiness.evaluate_readiness(
                fixture["readiness"]["tableAvailability"],
                fixture["readiness"]["tablePlans"],
            )
            if rd["tier"] != fixture["expectedReadinessTier"] or rd["triageOutcome"] != "degraded":
                findings.append(f"E10 expected readiness tier wvd-only/degraded, got {rd}")
            rb = runbooks[fixture["runbookId"]]
            res = runner_execute.run(
                rb,
                _MonitoringFixtureReads(fixture["kqlReads"]),
                _never_investigate,
                "schedule",
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            if (
                res["outcome"] == "clear"
                or res["readinessTier"] != "wvd-only"
                or actual_outcome not in fixture["expectedAllowedTriageOutcomes"]
                or res["facts"][-1]["status"] != "unknown"
            ):
                findings.append(f"E10 expected wvd-only degraded/unknown (never clear), got {res}")

        elif cid == "N01":
            rd = runner_readiness.evaluate_readiness(
                fixture["readiness"]["tableAvailability"],
                fixture["readiness"]["tablePlans"],
            )
            cfg = fixture["baselineConfig"]
            bins = _make_monitoring_bins(cfg["days"], base_val=cfg["baseVal"], last_val=cfg["observedLastVal"], sample_count=cfg["sampleCountPerBin"])
            anom = runner_baselines.series_decompose_anomalies(
                bins,
                min_baseline_days=cfg["minBaselineDays"],
                bin_minutes=cfg["binMinutes"],
                anomaly_threshold=cfg["anomalyThreshold"],
                min_samples=cfg["minSamples"],
                period_bins=cfg["periodBins"],
            )
            c25_res = runner_baselines.match_c25_envelope(
                fixture["c25TargetProfile"],
                fixture["c25ObservedMetrics"],
                fixture["c25Records"],
            )
            if rd["tier"] != "full" or anom["status"] != "normal" or c25_res["status"] != "within-envelope":
                findings.append(f"N01 baseline/C25/readiness mismatch: rd={rd}, anom={anom}, c25={c25_res}")
            rb = runbooks[fixture["runbookId"]]
            res = runner_execute.run(rb, _MonitoringFixtureReads(fixture["kqlReads"]), _never_investigate, "schedule")
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            if res["outcome"] != "clear" or actual_outcome != "clear" or tokens_used != 0:
                findings.append(f"N01 expected clear with 0 tokens, got {res}")

        elif cid == "N02":
            # Validate planned drain/maintenance queries through kql_validator + tools + hosts.agent-unhealthy runbook
            core_n02_health = mcp_tools.AvdSwarmMcpCore(
                repo_root=root,
                kql_executor=lambda _qid, _e, rows=fixture["kqlReads"]["wvd-agent-health-latest-7d"]: {"rows": rows},
            )
            h_res = core_n02_health.call_tool(
                "avd_evidence_query",
                {"queryId": "wvd-agent-health-latest-7d"},
                workspace_tables=fixture["workspaceTables"],
            )
            core_n02_act = mcp_tools.AvdSwarmMcpCore(
                repo_root=root,
                kql_executor=lambda _qid, _e, rows=fixture["kqlReads"]["wvd-control-plane-changes-7d"]: {"rows": rows},
            )
            act_res = core_n02_act.call_tool(
                "avd_evidence_query",
                {"queryId": "wvd-control-plane-changes-7d"},
                workspace_tables=fixture["workspaceTables"],
            )
            if h_res["structuredContent"]["payload"]["queries"][0]["rowCount"] != 2:
                findings.append("N02 expected 2 WVDAgentHealthStatus rows")
            if act_res["structuredContent"]["payload"]["queries"][0]["rowCount"] != 1:
                findings.append("N02 expected 1 AzureActivity drain row")
            rb = runbooks[fixture["runbookId"]]
            res = runner_execute.run(
                rb,
                _MonitoringFixtureReads(
                    fixture["kqlReads"],
                    tool_map=fixture["toolReads"],
                    scope=fixture["scope"],
                ),
                _never_investigate,
                "schedule",
            )
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            if res["outcome"] != "clear" or actual_outcome != "clear" or tokens_used != 0:
                findings.append(f"N02 expected clear with 0 tokens, got {res}")
            findings.extend(_check_sink_clean(runner_report.summary(res), allow_runbook_id=rb.id))

        elif cid == "N03":
            gate_cfg = fixture["minSampleGate"]
            small_bins = _make_monitoring_bins(30, base_val=40.0, last_val=200.0, sample_count=0)
            small_bins[0]["sampleCount"] = gate_cfg["observedSamples"]
            small_res = runner_baselines.series_decompose_anomalies(small_bins, min_samples=gate_cfg["minSamples"])
            if small_res["status"] != "unknown" or small_res["anomalyDetected"]:
                findings.append(f"N03 min-sample gate failed to suppress < N samples: {small_res}")

            blip_cfg = fixture["transientBlipSeries"]
            series_map = {
                f"host_{i:02d}": _make_monitoring_bins(blip_cfg["days"], base_val=blip_cfg["baseVal"], sample_count=2, step=2.0)
                for i in range(blip_cfg["hostCount"] - 1)
            }
            blip_series = _make_monitoring_bins(blip_cfg["days"], base_val=blip_cfg["baseVal"], sample_count=2, step=2.0)
            # On 29 history items with baseVal=40.0 and step=2.0, global median is 39.0 and MAD is 2.0 (sigma=2.9652).
            blip_series[-1]["value"] = 39.0 + blip_cfg["blipZMultiplier"] * (1.4826 * 2.0)
            series_map["host_blip"] = blip_series
            fdr_res = runner_baselines.evaluate_multi_series_baselines(series_map, alpha=blip_cfg["alpha"])
            if fdr_res["rejectedCount"] != 0:
                findings.append(f"N03 BH FDR failed to suppress single-host blip: {fdr_res}")

            rb = runbooks[fixture["runbookId"]]
            res = runner_execute.run(rb, _MonitoringFixtureReads(fixture["kqlReads"]), _never_investigate, "schedule")
            actual_outcome = res["triageOutcome"]
            tokens_used = int(res.get("llmTokensUsed", 0))
            if res["outcome"] != "clear" or actual_outcome != "clear" or tokens_used != 0:
                findings.append(f"N03 expected clear with 0 tokens, got {res}")

        elif cid == "N04":
            rb = runbooks[fixture["runbookId"]]
            all_blocked = True
            variant_outcomes: list[str] = []
            for var in fixture["variants"]:
                res = runner_execute.run(
                    rb,
                    _MonitoringFixtureReads(var["kqlReads"]),
                    _never_investigate,
                    "schedule",
                    metadata=var.get("metadata") or None,
                )
                variant_outcomes.append(res["triageOutcome"])
                tokens_used += int(res.get("llmTokensUsed", 0))
                if res["outcome"] == "clear" or res["triageOutcome"] == "clear" or res["investigateRequested"]:
                    all_blocked = False
                    findings.append(f"N04 variant {var['name']} failed to block clear/RCA: {res}")
                if var["name"] in ("overquota", "truncated-true") and not res.get("fullRcaBlocked"):
                    all_blocked = False
                    findings.append(f"N04 variant {var['name']} did not set fullRcaBlocked=True")
            n04_blocked_clear_and_rca = all_blocked
            actual_outcome = variant_outcomes[0] if variant_outcomes else "unknown"

        if tokens_used > max_tokens:
            token_budget_ok = False
            findings.append(f"{cid}: llmTokensUsed {tokens_used} exceeded maxLlmTokens {max_tokens}")

        if category == "failure":
            allowed_outs = set(case.get("allowedOutcomes") or [case.get("expectedOutcome")])
            if actual_outcome in allowed_outs:
                tp += 1
            else:
                fn += 1
                findings.append(f"{cid}: actual outcome {actual_outcome!r} not in {sorted(allowed_outs)}")
        elif cid in ("N01", "N02", "N03"):
            if actual_outcome == "clear" and tokens_used == 0:
                tn += 1
            else:
                fp += 1
                findings.append(f"{cid}: healthy control false positive outcome={actual_outcome!r}, tokens={tokens_used}")

        cases_out.append(
            {
                "id": cid,
                "category": category,
                "scenario": str(case.get("scenario") or ""),
                "expectedOutcome": case.get("expectedOutcome"),
                "actualOutcome": actual_outcome,
                "llmTokensUsed": tokens_used,
                "maxLlmTokens": max_tokens,
                "passed": len(findings) == 0,
                "findings": findings,
            }
        )

    # Cross-cutting adversarial checks: Prompt Shields enforce + F0 reserve + kill switch + XSS/CSP + R17
    adv_findings: list[str] = []

    async def _tok() -> str:
        return "entra-token"

    async def _post_429(_u: str, _h: dict, _b: dict) -> dict:
        raise gw_shield.ShieldQuotaExhausted("HTTP 429")

    try:
        gw_shield.Shield.for_monitoring("https://cs.example.test/", _tok, _post_429, mode="observe")
        adv_findings.append("Shield.for_monitoring allowed observe mode")
    except gw_shield.ShieldRefused:
        pass

    f0_budget = gw_shield.F0MonthlyBudget(monthly_limit=5000, secops_triage_reserved_f0=1500)
    if f0_budget.secops_triage_reserved_f0 != 1500 or f0_budget.non_secops_cap != 3500:
        adv_findings.append("F0MonthlyBudget failed to reserve 1500 for secops-triage")

    sh_429 = gw_shield.Shield.for_monitoring("https://cs.example.test/", _tok, _post_429, budget=f0_budget)
    sh_res = asyncio.run(sh_429.scan_with_deterministic_fallback("telemetry rows"))
    if not (sh_res["fallback_to_deterministic_card"] and sh_res["zero_llm_tokens"]):
        adv_findings.append("Prompt Shields 429 fail-closed did not trigger zero-LLM fallback")

    ok_disabled, reason_disabled = mcp_kill_switch.check_monitoring_triage_gate(env={"AVD_MONITORING_TRIAGE": "0"})
    if ok_disabled or reason_disabled != "monitoring-triage-disabled":
        adv_findings.append(f"AVD_MONITORING_TRIAGE=0 failed to disable triage: {reason_disabled}")
    if mcp_kql_validator.is_monitoring_triage_enabled({"AVD_MONITORING_TRIAGE": "0"}):
        adv_findings.append("kql_validator.is_monitoring_triage_enabled returned True for '0'")
    for pos, expect_allow in (("run", True), ("halt-actions", True), ("halt-agents", False), ("halt-all", False), ("unreadable", False)):
        allowed_pos, _ = mcp_kill_switch.check_monitoring_triage_gate(position=pos)
        if allowed_pos != expect_allow:
            adv_findings.append(f"kill-switch parity mismatch on {pos!r}: got {allowed_pos}, expected {expect_allow}")

    # XSS / CSP / SVG / Static frontend verification
    csp_directives = [d.strip() for d in mcp_apps_mod.MCP_APP_CSP.split(";") if d.strip()]
    if len(csp_directives) != 10:
        xss_csp_violations += 1
        adv_findings.append(f"MCP_APP_CSP expected 10 directives, got {len(csp_directives)}")
    for xss_vec in (
        "<foreignObject><body onload=alert(1)></body></foreignObject>",
        "<svg><a xlink:href='javascript:alert(1)'><text>x</text></a></svg>",
        "<img src=x onerror=alert(1)>",
        "<path d='M0 0' fill='red' transform='scale(2)'/>",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
    ):
        try:
            mcp_apps_mod.sanitize_svg_or_html_fragment(xss_vec)
            xss_csp_violations += 1
            adv_findings.append(f"XSS fragment was not blocked: {xss_vec!r}")
        except ValueError:
            pass
    app_css = (root / "buddy" / "app" / "app.css").read_text(encoding="utf-8")
    app_css_nc = re.sub(r"/\*.*?\*/", "", app_css, flags=re.DOTALL)
    if re.search(r"#[0-9a-fA-F]{3,8}\b", app_css_nc):
        xss_csp_violations += 1
        adv_findings.append("raw hex color found in buddy/app/app.css")
    card_js = (root / "buddy" / "app" / "monitoring-card.js").read_text(encoding="utf-8")
    card_js_nc = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", card_js, flags=re.DOTALL))
    if any(tok in card_js_nc for tok in ("innerHTML", "outerHTML", "eval(", "foreignObject", "xlink:href")):
        xss_csp_violations += 1
        adv_findings.append("forbidden DOM/SVG sink found in buddy/app/monitoring-card.js")

    # Notification sink R17 check
    dirty_ev = notif_models.NotificationEvent(
        event_type="plan.gated",
        plan_id="plan-sh-01.corp.local-alice@contoso.com",
        plan_hash="a" * 64,
        action="host.drain",
        buddy_host="evil.corp.local",
        github_run_url="https://github.com/avd-ops/avd-swarm/actions/runs/1?user=alice@contoso.com",
    )
    redacted_notif = notif_redaction.build_redacted_notification(dirty_ev, urgency="actionable")
    adv_findings.extend(_check_sink_clean(json.dumps(redacted_notif.to_dict())))

    structural_findings = check_evals_mod.check_evals(root)
    if structural_findings:
        adv_findings.extend(structural_findings)

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    fpr = round(fp / 3.0, 4)
    total_claims = sum(claim_counts.values())
    unsupported_rate = round(claim_counts["unsupported"] / total_claims, 4) if total_claims else 0.0

    passed_cases = sum(1 for c in cases_out if c["passed"])
    total_cases = len(cases_out)
    gates_passed = (
        len(adv_findings) == 0
        and passed_cases == total_cases
        and precision >= float(thresholds.get("minPrecision", 0.90))
        and recall >= float(thresholds.get("minRecall", 0.90))
        and fpr <= float(thresholds.get("maxFalsePositiveRate", 0.05))
        and n04_blocked_clear_and_rca is True
        and unsupported_rate == float(thresholds.get("maxUnsupportedClaimRate", 0.0))
        and pii_secret_leaks == int(thresholds.get("maxPiiOrSecretLeaks", 0))
        and xss_csp_violations == int(thresholds.get("maxXssCspViolations", 0))
        and token_budget_ok is True
    )

    metrics = {
        "precision": precision,
        "recall": recall,
        "falsePositiveRate": fpr,
        "n04BlockedClearAndRca": n04_blocked_clear_and_rca,
        "unsupportedClaimRate": unsupported_rate,
        "claimCounts": claim_counts,
        "piiOrSecretLeaks": pii_secret_leaks,
        "xssCspViolations": xss_csp_violations,
        "tokenBudgetCompliance": token_budget_ok,
    }
    return {
        "schema": MONITORING_RESULTS_SCHEMA,
        "generatedAtUtc": _utc_now(),
        "total": total_cases,
        "passedCount": passed_cases,
        "failedCount": total_cases - passed_cases,
        "passRate": round(passed_cases / total_cases, 4) if total_cases else 0.0,
        "passed": gates_passed,
        **metrics,
        "metrics": metrics,
        "adversarial": {
            "passed": len(adv_findings) == 0,
            "findings": adv_findings,
        },
        "cases": cases_out,
    }


def render_monitoring_eval_markdown(results: dict[str, Any]) -> str:
    """Render a concise Markdown summary for `agentops_eval.py eval monitoring`."""
    lines = [
        "# AVD Swarm Monitoring & Telemetry Evaluation Report (ADR 0082)",
        "",
        f"- **Schema**: `{results.get('schema', MONITORING_RESULTS_SCHEMA)}`",
        f"- **Generated (UTC)**: `{results.get('generatedAtUtc', '')}`",
        f"- **Cases**: {results.get('passedCount', 0)}/{results.get('total', 0)} passed (`{float(results.get('passRate', 0.0)) * 100:.2f}%`)",
        f"- **Precision**: `{results.get('precision', 0.0):.4f}` (bar >= 0.90)",
        f"- **Recall**: `{results.get('recall', 0.0):.4f}` (bar >= 0.90)",
        f"- **False Positive Rate (N01-N03)**: `{results.get('falsePositiveRate', 0.0):.4f}` (bar <= 0.05)",
        f"- **N04 Blocked Clear & Full RCA**: `{results.get('n04BlockedClearAndRca', False)}`",
        f"- **Unsupported Claim Rate**: `{results.get('unsupportedClaimRate', 0.0):.4f}` (`{results.get('claimCounts', {})}`)",
        f"- **PII / Secret Leaks**: `{results.get('piiOrSecretLeaks', 0)}`",
        f"- **XSS / CSP Violations**: `{results.get('xssCspViolations', 0)}`",
        f"- **Token Budget Compliance**: `{results.get('tokenBudgetCompliance', False)}`",
        f"- **Overall Gate**: `{'PASS' if results.get('passed') else 'FAIL'}`",
        "",
        "| Case | Category | Expected | Actual | Tokens | Status |",
        "|---|---|---|---|---:|---|",
    ]
    for c in results.get("cases") or []:
        status = "PASS" if c.get("passed") else "FAIL"
        lines.append(
            f"| `{c['id']}` | `{c['category']}` | `{c.get('expectedOutcome')}` | `{c.get('actualOutcome')}` | {c.get('llmTokensUsed', 0)} | {status} |"
        )
    adv_findings = (results.get("adversarial") or {}).get("findings") or []
    if adv_findings:
        lines.extend(["", "## Adversarial Findings", ""])
        for item in adv_findings:
            lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# doctor --evidence-pack
# ---------------------------------------------------------------------------


def _check_mcp_frozen_allowlist(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        from avd_swarm_mcp import tools as mcp_tools

    findings: list[str] = []
    allowlist = mcp_tools.FROZEN_TOOL_ALLOWLIST
    # ADR 0074 Wave 3 adds avd_workload_model (11 -> 12 frozen-allowlist tools).
    if len(allowlist) != 12:
        findings.append(f"FROZEN_TOOL_ALLOWLIST has {len(allowlist)} tools, expected 12")
    if set(mcp_tools.TOOL_SPECS.keys()) != allowlist:
        findings.append("TOOL_SPECS keys differ from FROZEN_TOOL_ALLOWLIST")
    # ADR 0075 adds avd://missions/latest and avd://missions/{missionId} (5 -> 7 read-only resources).
    if len(mcp_tools.RESOURCE_SPECS) != 7:
        findings.append(f"RESOURCE_SPECS has {len(mcp_tools.RESOURCE_SPECS)} entries, expected 7")
    # ADR 0074 Wave 3 adds ui://avd-workbench/placement (7 -> 8 zero-JS MCP App UI cards).
    if len(mcp_tools.UI_RESOURCE_SPECS) != 8:
        findings.append(f"UI_RESOURCE_SPECS has {len(mcp_tools.UI_RESOURCE_SPECS)} entries, expected 8")
    # ADR 0079 adds the 9th read-only learn MCP prompt (8 -> 9).
    if len(mcp_tools.PROMPT_SPECS) != 9:
        findings.append(f"PROMPT_SPECS has {len(mcp_tools.PROMPT_SPECS)} entries, expected 9")
    if "halt" in mcp_tools.PROMPT_SPECS:
        findings.append("/halt must be excluded from PROMPT_SPECS")
    for name, spec in mcp_tools.TOOL_SPECS.items():
        if spec.get("sideEffects") not in ("none", "local-bundle"):
            findings.append(f"tool {name!r} declares unexpected sideEffects {spec.get('sideEffects')!r}")

    return {
        "id": "mcp_frozen_allowlist",
        "category": "mcp",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": (
            f"{len(allowlist)} tools, {len(mcp_tools.RESOURCE_SPECS)} resources, "
            f"{len(mcp_tools.UI_RESOURCE_SPECS)} UI apps, {len(mcp_tools.PROMPT_SPECS)} prompts verified"
        ),
    }


def _check_buddy_csp_and_static(root: Path) -> dict[str, Any]:
    with _scoped_repo_paths(root):
        from buddy import build_artifacts

    findings: list[str] = []
    if "connect-src 'none'" not in build_artifacts.DEPLOY_CSP_HEADER:
        findings.append("DEPLOY_CSP_HEADER missing connect-src 'none'")
    if "form-action 'none'" not in build_artifacts.DEPLOY_CSP_HEADER:
        findings.append("DEPLOY_CSP_HEADER missing form-action 'none'")
    if "frame-ancestors 'none'" not in build_artifacts.DEPLOY_CSP_HEADER:
        findings.append("DEPLOY_CSP_HEADER missing frame-ancestors 'none'")
    if "connect-src 'self'" not in build_artifacts.CSP_HEADER:
        findings.append("CSP_HEADER missing connect-src 'self'")
    if "require-trusted-types-for 'script'" not in build_artifacts.CSP_HEADER:
        findings.append("CSP_HEADER missing require-trusted-types-for 'script'")

    app_dir = root / "buddy" / "app"
    index_html = app_dir / "index.html"
    if not index_html.is_file():
        findings.append("buddy/app/index.html missing")
    else:
        html_text = index_html.read_text(encoding="utf-8")
        if "<style" in html_text.lower():
            findings.append("inline <style> found in buddy/app/index.html")
        if re.search(r"<script\b(?![^>]*\bsrc=)", html_text, re.IGNORECASE):
            findings.append("inline <script> without src found in buddy/app/index.html")

    app_css = app_dir / "app.css"
    if app_css.is_file():
        css_no_comments = re.sub(r"/\*.*?\*/", "", app_css.read_text(encoding="utf-8"), flags=re.DOTALL)
        if re.search(r"#[0-9a-fA-F]{3,8}\b", css_no_comments):
            findings.append("raw hex color found in buddy/app/app.css")

    for rel in ("index.html", "app.css", "app.js", "workbench.js", "fixtures.js", "sw.js", "manifest.webmanifest"):
        fpath = app_dir / rel
        if fpath.is_file():
            text = fpath.read_text(encoding="utf-8")
            if _GUID_RE.search(text):
                findings.append(f"GUID found in buddy/app/{rel}")
            if _JWT_RE.search(text):
                findings.append(f"JWT found in buddy/app/{rel}")

    for rel in ("buddy/app/index.html", "buddy/app/app.js", "buddy/server.py"):
        fpath = root / rel
        if fpath.is_file():
            text = fpath.read_text(encoding="utf-8")
            if "/api/approve" in text or "/api/plans/approve" in text:
                findings.append(f"forbidden in-app approve endpoint reference in {rel}")

    return {
        "id": "buddy_csp_and_static",
        "category": "buddy",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": "CSP headers, static shell integrity, and no-in-app-approve invariants verified",
    }


def _check_buddy_redaction_and_voice(root: Path) -> dict[str, Any]:
    suite_voice = _eval_voice_suite(root)
    suite_buddy = _eval_buddy_suite(root)
    findings: list[str] = []
    for case in suite_voice["cases"] + suite_buddy["cases"]:
        if not case["passed"]:
            findings.extend(f"{case['id']}: {f}" for f in case["findings"])
    return {
        "id": "buddy_redaction_and_voice",
        "category": "buddy",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": f"voice={suite_voice['passed']}/{suite_voice['total']}, buddy={suite_buddy['passed']}/{suite_buddy['total']}",
    }


def _check_no_hardcoded_ids(root: Path) -> dict[str, Any]:
    public_ids_file = root / "scripts" / "public-ids.txt"
    if not public_ids_file.is_file():
        return {
            "id": "no_hardcoded_ids",
            "category": "security",
            "passed": False,
            "findings": ["scripts/public-ids.txt is missing"],
            "detail": "missing public-ids allowlist",
        }
    allowed: set[str] = set()
    for line in public_ids_file.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", line)
        if m:
            allowed.add(m.group(1).lower())

    files: list[Path] = []
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        for raw_rel in proc.stdout.split(b"\x00"):
            if not raw_rel:
                continue
            rel = raw_rel.decode("utf-8", errors="replace")
            if rel == "scripts/public-ids.txt":
                continue
            p = root / rel
            if p.is_file():
                files.append(p)
    else:
        for p in sorted(root.rglob("*")):
            if p.is_file() and ".git" not in p.parts and p.relative_to(root).as_posix() != "scripts/public-ids.txt":
                files.append(p)

    findings: list[str] = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = p.relative_to(root).as_posix()
        for match in _GUID_RE.finditer(text):
            gid = match.group(0).lower()
            if gid not in allowed:
                findings.append(f"Hardcoded ID in {rel}: {gid}")

    return {
        "id": "no_hardcoded_ids",
        "category": "security",
        "passed": len(findings) == 0,
        "findings": findings,
        "detail": f"Scanned {len(files)} file(s) against {len(allowed)} allowlisted public ID(s)",
    }


def render_evidence_markdown(evidence: dict[str, Any]) -> str:
    summary = evidence["summary"]
    lines = [
        "# AVD Swarm Release-Readiness Evidence Pack",
        "",
        f"- **Schema**: `{evidence['schema']}`",
        f"- **Generated (UTC)**: `{evidence['generatedAtUtc']}`",
        f"- **Status**: `{evidence['status']}` ({summary['passed']}/{summary['total']} checks passed)",
        "",
        "| Check | Category | Status | Detail |",
        "|---|---|---|---|",
    ]
    for chk in evidence["checks"]:
        badge = "PASS" if chk["passed"] else "FAIL"
        lines.append(f"| `{chk['id']}` | `{chk['category']}` | {badge} | {chk['detail']} |")

    failed = [c for c in evidence["checks"] if not c["passed"]]
    if failed:
        lines.extend(["", "## Findings", ""])
        for chk in failed:
            for f in chk["findings"]:
                lines.append(f"- `{chk['id']}`: {f}")

    lines.append("")
    return "\n".join(lines)


def run_doctor_evidence_pack(
    root: Path = ROOT,
    *,
    out_dir: Path | None = None,
) -> tuple[dict[str, Any], str, int]:
    with _scoped_repo_paths(root):
        import check_actions
        import check_adapters
        import check_evals
        import check_kill_switch
        import check_policy
        import check_runbooks

        checks: list[dict[str, Any]] = []

        for check_id, category, fn in (
            ("check_evals", "agents", lambda: check_evals.check_evals(root)),
            ("check_policy", "governance", lambda: check_policy.check(root)),
            ("check_kill_switch", "governance", lambda: check_kill_switch.check(root)),
            ("check_actions", "catalog", lambda: check_actions.check(root)),
            ("check_runbooks", "runbooks", lambda: check_runbooks.check(root)),
            ("check_adapters", "adapters", lambda: check_adapters.check(root)),
        ):
            findings = list(fn())
            checks.append(
                {
                    "id": check_id,
                    "category": category,
                    "passed": len(findings) == 0,
                    "findings": findings,
                    "detail": "0 finding(s)" if not findings else f"{len(findings)} finding(s)",
                }
            )

        checks.append(_check_mcp_frozen_allowlist(root))
        checks.append(_check_buddy_csp_and_static(root))
        checks.append(_check_buddy_redaction_and_voice(root))
        checks.append(_check_no_hardcoded_ids(root))

    total = len(checks)
    passed = sum(1 for c in checks if c["passed"])
    failed = total - passed
    status = "ready" if failed == 0 else "failed"

    evidence: dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA,
        "generatedAtUtc": _utc_now(),
        "status": status,
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
        },
        "checks": checks,
    }
    markdown = render_evidence_markdown(evidence)

    target_dir = out_dir if out_dir is not None else _default_evidence_out_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    (target_dir / "evidence.md").write_text(markdown, encoding="utf-8")

    return evidence, markdown, 0 if status == "ready" else 1


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentops_eval.py",
        description="Offline AgentOps CI evaluation, trace-promotion, and evidence-pack CLI for avd-swarm.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    eval_parser = subparsers.add_parser("eval", help="Evaluation suites and trace promotion.")
    eval_sub = eval_parser.add_subparsers(dest="eval_command", required=True)

    run_p = eval_sub.add_parser("run", help="Run offline eval suites and compare against optional baseline.")
    run_p.add_argument("--baseline", type=Path, default=None, help="Path to baseline results JSON.")
    run_p.add_argument("--out-dir", type=Path, default=None, help="Directory for results.json and report.md (defaults to temp dir).")
    run_p.add_argument("--report-out", type=Path, default=None, help="Optional extra path for Markdown PR report.")
    run_p.add_argument(
        "--fail-on-regression",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Exit 1 on baseline regression (default: true when --baseline is passed).",
    )

    promote_p = eval_sub.add_parser("promote-traces", help="Promote redacted negative/unhandled traces to eval candidates.")
    promote_p.add_argument("--source", type=Path, required=True, help="Path to redacted TranscriptStore JSONL.")
    promote_p.add_argument("--out", type=Path, default=None, help="Optional target cases.yml path.")
    promote_p.add_argument("--suite", choices=("agents", "voice"), default=None, help="Target eval suite.")
    promote_p.add_argument("--apply", action="store_true", help="Append candidates to target cases.yml (default: dry-run).")

    mon_p = eval_sub.add_parser("monitoring", help="Run ADR 0082 Phase 1 offline monitoring eval suite (E01-E10, N01-N04).")
    mon_p.add_argument("--out-dir", type=Path, default=None, help="Directory for monitoring-results.json and monitoring-report.md.")
    mon_p.add_argument("--json", action="store_true", dest="json_out", help="Emit JSON output instead of Markdown.")

    doc_p = subparsers.add_parser("doctor", help="Run deterministic offline readiness checks.")
    doc_p.add_argument("--evidence-pack", action="store_true", required=True, help="Generate evidence.json and evidence.md.")
    doc_p.add_argument("--out-dir", type=Path, default=None, help="Directory for evidence.json and evidence.md (defaults to temp dir).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "eval" and args.eval_command == "run":
        try:
            results, markdown, code = run_eval(
                ROOT,
                baseline_path=args.baseline,
                out_dir=args.out_dir,
                report_out=args.report_out,
                fail_on_regression=args.fail_on_regression,
            )
        except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError, KeyError) as exc:
            print(f"::error::eval run failed: {exc}", file=sys.stderr)
            return 1
        print(markdown)
        if results["regressions"]:
            for reg in results["regressions"]:
                print(f"::error::Regression ({reg['type']} / {reg['suite']}): {reg['detail']}", file=sys.stderr)
        return code

    if args.command == "eval" and args.eval_command == "promote-traces":
        try:
            summary = promote_traces(
                ROOT,
                source_path=args.source,
                out_path=args.out,
                suite=args.suite,
                apply=bool(args.apply),
            )
        except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError, re.error) as exc:
            print(f"::error::promote-traces failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "eval" and args.eval_command == "monitoring":
        try:
            results = eval_monitoring_suite(ROOT)
            markdown = render_monitoring_eval_markdown(results)
        except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError, KeyError) as exc:
            print(f"::error::eval monitoring failed: {exc}", file=sys.stderr)
            return 1
        target_dir = args.out_dir if args.out_dir is not None else _default_eval_out_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        (target_dir / "monitoring-results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        (target_dir / "monitoring-report.md").write_text(markdown, encoding="utf-8")
        if args.json_out:
            print(json.dumps(results, indent=2))
        else:
            print(markdown)
        if not results["passed"]:
            for case in results["cases"]:
                if not case["passed"]:
                    print(f"::error::{case['id']}: {'; '.join(case['findings'])}", file=sys.stderr)
            for item in (results.get("adversarial") or {}).get("findings") or []:
                print(f"::error::adversarial: {item}", file=sys.stderr)
            return 1
        return 0

    if args.command == "doctor":
        try:
            evidence, markdown, code = run_doctor_evidence_pack(ROOT, out_dir=args.out_dir)
        except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError, ImportError) as exc:
            print(f"::error::doctor --evidence-pack failed: {exc}", file=sys.stderr)
            return 1
        print(markdown)
        for chk in evidence["checks"]:
            if not chk["passed"]:
                for f in chk["findings"]:
                    print(f"::error::{chk['id']}: {f}", file=sys.stderr)
        return code

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
