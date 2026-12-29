#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Track C tests for ADR 0073 §3.3 Group B (#6, #8, #9, #10): buddy ownership, redaction, allowlisting, /cost & UI."""

from __future__ import annotations

import ast
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_buddy_icons
from buddy import assistant_router as ar
from buddy import server as buddy_server
from gateway.avd_gateway import operator_assertion

_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_FORBIDDEN_SYNTH_KEYS = {"tools", "model", "maxTokens", "effort", "computeTier", "identity", "cache_control"}


def _easy_auth_header(tid: str, oid: str, name: str = "op@contoso.com") -> str:
    payload = {
        "auth_typ": "aad",
        "claims": [
            {"typ": "tid", "val": tid},
            {"typ": "oid", "val": oid},
            {"typ": "preferred_username", "val": name},
            {"typ": "exp", "val": str(int(time.time()) + 1800)},
        ],
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


def _http(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class ZeroRbacAndDefaultsTests(unittest.TestCase):
    def test_buddy_server_zero_rbac_imports(self) -> None:
        src = (ROOT / "buddy" / "server.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.append(node.module)
                for alias in node.names:
                    imported.append(alias.name)
        for bad in ("Ledger", "TableStore", "azure.data.tables", "azure_data_tables", "ledger"):
            self.assertNotIn(bad, imported, f"Forbidden RBAC/storage import {bad!r} in buddy/server.py")

    def test_learn_search_default_zero_and_token_cap_default_five(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AVD_LEARN_SEARCH", None)
            os.environ.pop("TOKEN_SPEND_CAP_USD", None)
            st = buddy_server.BuddyState(sim_mode=True)
            self.assertFalse(st.learn_search)
            self.assertEqual(st.token_cap_usd, 5.0)
            cap = st.binding_cap_summary("chief_of_staff")
            self.assertEqual(cap["operatorTotalCapUsd"], 1.40)
            self.assertEqual(cap["dailyCapUsd"], 5.0)
            self.assertEqual(cap["source"], "offline")


class RouterAndRedactionTests(unittest.TestCase):
    def test_resolve_compute_tier_providers_and_fail_closed(self) -> None:
        # String model_id map format (matches governance/model-prices.yml)
        cfg = {
            "providers": {
                "anthropic": {"models": {"claude-haiku-5-5": {}, "claude-sonnet-5-5": {}}},
                "azure-openai": {"models": {"gpt-4.1-nano": {}, "gpt-4.1-mini": {}}},
            },
            "compute_tiers": {
                "fast": {
                    "effort": "low",
                    "max_tokens": 400,
                    "daily_cap_usd": 1.40,
                    "providers": {
                        "anthropic": "claude-haiku-5-5",
                        "azure-openai": "gpt-4.1-nano",
                    },
                },
                "deep": {
                    "effort": "medium",
                    "max_tokens": 1000,
                    "daily_cap_usd": 1.00,
                    "providers": {
                        "anthropic": "claude-sonnet-5-5",
                    },
                },
            },
        }
        t_name, t_cfg = ar.resolve_compute_tier("brief", "default", cfg, provider="azure-openai")
        self.assertEqual(t_name, "fast")
        self.assertEqual(t_cfg["model_id"], "gpt-4.1-nano")
        self.assertEqual(t_cfg["provider"], "azure-openai")

        t_name2, t_cfg2 = ar.resolve_compute_tier(
            "challenge", "server-lock", cfg, has_server_plan=True, provider="anthropic"
        )
        self.assertEqual(t_name2, "deep")
        self.assertEqual(t_cfg2["model_id"], "claude-sonnet-5-5")

        # Unknown / unpriced provider MUST fail closed
        with self.assertRaises(ValueError):
            ar.resolve_compute_tier("brief", "default", cfg, provider="foundry")
        with self.assertRaises(ValueError):
            ar.resolve_compute_tier("challenge", "server-lock", cfg, has_server_plan=True, provider="azure-openai")

        # Real governance/model-prices.yml format resolves anthropic & azure-openai, rejects foundry
        real_cfg = ar.load_yaml_safe(ROOT / "governance" / "model-prices.yml")
        tier, lcfg = ar.resolve_compute_tier("brief", "default", real_cfg)
        self.assertEqual(tier, "fast")
        self.assertEqual(lcfg["model_id"], "claude-haiku-5-5")
        tier_ao, lcfg_ao = ar.resolve_compute_tier("brief", "default", real_cfg, provider="azure-openai")
        self.assertEqual(tier_ao, "fast")
        self.assertEqual(lcfg_ao["model_id"], "gpt-4.1-nano")
        with self.assertRaises(ValueError):
            ar.resolve_compute_tier("brief", "default", real_cfg, provider="foundry")

        # Legacy format without "providers" dict falls back to model_id
        legacy_cfg = {
            "compute_tiers": {
                "fast": {"provider": "anthropic", "model_id": "claude-haiku-5-5", "max_tokens": 400},
                "deep": {"provider": "anthropic", "model_id": "claude-sonnet-5-5", "max_tokens": 1000},
            }
        }
        leg_tier, leg_cfg = ar.resolve_compute_tier("brief", "default", legacy_cfg)
        self.assertEqual(leg_tier, "fast")
        self.assertEqual(leg_cfg["model_id"], "claude-haiku-5-5")
        with self.assertRaises(ValueError):
            ar.resolve_compute_tier("brief", "default", legacy_cfg, provider="foundry")

    def test_redact_query_for_learn_strips_secrets_and_identifiers(self) -> None:
        g = str(uuid.uuid4())
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_-xyz"
        raw = (
            f"\u202eFSLogix\u200b help {fake_jwt} Bearer secretToken123 "
            "AccountKey=superSecretKey== DefaultEndpointsProtocol=https;AccountName=sttest; "
            "https://st.blob.core.windows.net/c?sv=2024-01-01&se=2026-12-31&sig=deadbeef "
            f"sk-{'a'*20} AKIA{'0'*16} /subscriptions/{g}/resourceGroups/rg-prod "
            r"\\fs01.contoso.local\profiles "
            f"{g} 10.20.30.40 fe80::1 alice@contoso.onmicrosoft.com "
            "hp-prod-01 sh-pool-02 rg-avd-01"
        )
        cleaned = ar.redact_query_for_learn(raw)
        for leak in (
            "eyJhbGci",
            "secretToken123",
            "superSecretKey",
            "DefaultEndpointsProtocol",
            "deadbeef",
            "sv=2024",
            "se=2026",
            "sk-",
            "AKIA",
            "/subscriptions/",
            "fs01.contoso.local",
            g,
            "10.20.30.40",
            "fe80::1",
            "onmicrosoft.com",
            "hp-prod-01",
            "sh-pool-02",
            "rg-avd-01",
            "\u202e",
            "\u200b",
        ):
            self.assertNotIn(leak, cleaned, f"Leak {leak!r} survived in {cleaned!r}")
        self.assertIn("FSLogix", cleaned)

        # Length cap at 240 chars
        self.assertLessEqual(len(ar.redact_query_for_learn("word " * 200)), 240)

    def test_is_safe_learn_url_edge_cases(self) -> None:
        self.assertTrue(ar.is_safe_learn_url("https://learn.microsoft.com/en-us/azure/virtual-desktop/"))
        self.assertTrue(ar.is_safe_learn_url("https://learn.microsoft.com/azure/fslogix?tabs=azure"))
        for bad in (
            "",
            "http://learn.microsoft.com/en-us/azure/",
            "javascript:alert(1)",
            "https://learn.microsoft.com.evil.example/x",
            "https://evil.example/learn.microsoft.com",
            "https://learn.microsoft.com:443/en-us/",
            "https://learn.microsoft.com:/en-us/",
            "https://user:pass@learn.microsoft.com/en-us/",
            "https://@learn.microsoft.com/en-us/",
            r"https://learn.microsoft.com\evil.example/",
            "https://learn.microsoft.com/en-us/\nheader",
            "https://learn.microsoft.com/en-us/ with space",
        ):
            self.assertFalse(ar.is_safe_learn_url(bad), f"Expected unsafe: {bad!r}")


class OwnershipIsolationAndAssertionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (ROOT / "buddy/app/icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def test_cross_operator_isolation_and_zero_raw_guids_in_jsonl(self) -> None:
        signing_key = "k" * 40
        state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=True,
            internal_signing_key=signing_key,
        )
        srv = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            tid = str(uuid.uuid4())
            oid_a = str(uuid.uuid4())
            oid_b = str(uuid.uuid4())
            hdr_a = {"X-MS-CLIENT-PRINCIPAL": _easy_auth_header(tid, oid_a, "alice@contoso.com")}
            hdr_b = {"X-MS-CLIENT-PRINCIPAL": _easy_auth_header(tid, oid_b, "bob@contoso.com")}

            # Non-UUID tid/oid must be rejected with 401 in hosted mode
            st_bad, _ = _http(base, "/api/status", headers={"X-MS-CLIENT-PRINCIPAL": _easy_auth_header("not-uuid", "also-bad")})
            self.assertEqual(st_bad, 401)

            # /api/status exposes ephemeralStateDisclosure & maxReplicas=1
            st_s, data_s = _http(base, "/api/status", headers=hdr_a)
            self.assertEqual(st_s, 200)
            self.assertEqual(data_s["maxReplicas"], 1)
            self.assertEqual(
                data_s["ephemeralStateDisclosure"],
                "maxReplicas=1; in-memory transcripts and idempotency reset on cold restart.",
            )

            # Operator A creates a turn with idempotencyKey="shared-key"
            c_a, d_a = _http(
                base,
                "/api/turns",
                method="POST",
                headers=hdr_a,
                body={"question": "Show status summary", "idempotencyKey": "shared-key"},
            )
            self.assertEqual(c_a, 200)
            turn_a = d_a["turnId"]

            # Operator B reusing the exact same idempotencyKey MUST get a distinct turn
            c_b, d_b = _http(
                base,
                "/api/turns",
                method="POST",
                headers=hdr_b,
                body={"question": "Show status summary", "idempotencyKey": "shared-key"},
            )
            self.assertEqual(c_b, 200)
            turn_b = d_b["turnId"]
            self.assertNotEqual(turn_a, turn_b)

            # Cross-operator GET /api/turns/{id} -> 404 non-enumerably
            self.assertEqual(_http(base, f"/api/turns/{turn_a}", headers=hdr_b)[0], 404)
            self.assertEqual(_http(base, f"/api/turns/{turn_a}", headers=hdr_a)[0], 200)

            # Cross-operator POST /api/feedback -> 404 non-enumerably
            fb_b, _ = _http(base, "/api/feedback", method="POST", headers=hdr_b, body={"turnId": turn_a, "rating": "up"})
            self.assertEqual(fb_b, 404)
            fb_a, _ = _http(base, "/api/feedback", method="POST", headers=hdr_a, body={"turnId": turn_a, "rating": "up"})
            self.assertEqual(fb_a, 200)

            # Inject a legacy row lacking operatorHash; must never leak via export or accept feedback
            state.transcript_store.records.append({"ts": int(time.time()), "turnId": "legacy-turn-01", "redactedQuestion": "legacy"})
            self.assertFalse(
                state.transcript_store.record_feedback(
                    "legacy-turn-01", "down", "old", operator_hash=state.operator_hash_for({"tid": tid, "oid": oid_a})
                )
            )
            exp_code, exp_a = _http(base, "/api/transcripts/export", headers=hdr_a)
            self.assertEqual(exp_code, 200)
            jsonl_a = exp_a["jsonl"]
            self.assertIn(turn_a, jsonl_a)
            self.assertNotIn(turn_b, jsonl_a)
            self.assertNotIn("legacy-turn-01", jsonl_a)
            # Zero raw GUIDs in exported JSONL
            self.assertIsNone(_GUID_RE.search(jsonl_a))
            self.assertNotIn(tid, jsonl_a)
            self.assertNotIn(oid_a, jsonl_a)

            # export_jsonl(require_owner=True) fails closed when owner is empty
            with self.assertRaises(ValueError):
                state.transcript_store.export_jsonl(require_owner=True)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_synthesize_payload_headers_signing_key_fail_closed_and_live_cost(self) -> None:
        signing_key = "s" * 40
        captured: dict = {}

        class MockAgent(buddy_server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def _send(self, code: int, payload: dict) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/cost":
                    self._send(
                        200,
                        {
                            "bindingRemainingUsd": 0.87,
                            "operatorTotalCapUsd": 1.40,
                            "dailyCapUsd": 5.0,
                            "modeDailyCapUsd": 1.40,
                            "modeSpentUsd": 0.53,
                        },
                    )
                    return
                if self.path == "/healthz":
                    self._send(200, {"ok": True, "meter": {"spentUsd": 0.53, "capUsd": 5.0, "stopped": False}})
                    return
                self._send(404, {"error": "not-found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                captured["path"] = self.path
                captured["headers"] = {k.lower(): v for k, v in self.headers.items()}
                captured["raw_body"] = raw_body
                captured["body"] = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                self._send(202, {"id": "synth-job-1"})

        agent_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockAgent)
        threading.Thread(target=agent_srv.serve_forever, daemon=True).start()
        agent_url = f"http://127.0.0.1:{agent_srv.server_address[1]}"

        # 1. Missing or short signing key MUST fail closed with 503
        for bad_key in ("", "too-short-key"):
            bad_state = buddy_server.BuddyState(
                require_easy_auth=False,
                sim_mode=False,
                agent_api_url=agent_url,
                internal_signing_key=bad_key,
            )
            bad_srv = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(bad_state))
            threading.Thread(target=bad_srv.serve_forever, daemon=True).start()
            try:
                st_503, data_503 = _http(
                    f"http://127.0.0.1:{bad_srv.server_address[1]}",
                    "/api/turns",
                    method="POST",
                    body={"question": "Idle hosts?", "idempotencyKey": "k-503", "synthesize": True, "context": "Clean summary."},
                )
                self.assertEqual(st_503, 503)
                self.assertEqual(data_503["error"], "internal-signing-key-missing")
            finally:
                bad_srv.shutdown()
                bad_srv.server_close()

        # 2. Valid key: POST /synthesize omits forbidden keys, sends Idempotency-Key + valid signed assertion,
        #    ignores local shadow assistant_daily_spend_usd, and wires live GET /cost bindingRemainingUsd.
        tid = str(uuid.uuid4())
        oid = str(uuid.uuid4())
        hdr = {"X-MS-CLIENT-PRINCIPAL": _easy_auth_header(tid, oid, "alice@contoso.com")}
        state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=False,
            agent_api_url=agent_url,
            internal_signing_key=signing_key,
            internal_signing_kid="k1",
        )
        # Seed huge local shadow spend — must NOT block when AGENT_API_URL is configured!
        today = time.strftime("%Y-%m-%d", time.gmtime())
        state.assistant_daily_spend_usd[f"{today}:{oid}:fast"] = 999.0
        state.assistant_daily_spend_usd[f"{today}:{oid}:deep"] = 999.0

        srv = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            st_post, post_data = _http(
                base,
                "/api/turns",
                method="POST",
                headers=hdr,
                body={"question": "Idle hosts?", "idempotencyKey": "syn-1", "synthesize": True, "context": "Clean summary."},
            )
            self.assertEqual(st_post, 202)
            self.assertEqual(post_data["status"], "running")
            self.assertEqual(captured["path"], "/synthesize")

            # Omit ALL forbidden keys
            self.assertEqual(set(captured["body"].keys()) & _FORBIDDEN_SYNTH_KEYS, set())

            # Idempotency-Key header is a valid UUID
            idem = captured["headers"].get("idempotency-key", "")
            self.assertEqual(str(uuid.UUID(idem)), idem)

            # X-Avd-Operator-Assertion verifies cleanly against Track A v2 contract
            assertion = captured["headers"].get(operator_assertion.ASSERTION_HEADER.lower(), "")
            verified = operator_assertion.verify_assertion(
                assertion,
                key_ring={"k1": signing_key},
                method="POST",
                path="/synthesize",
                idempotency_key=idem,
                body=captured["raw_body"],
                require_v2=True,
            )
            self.assertEqual(verified["version"], "v2")
            self.assertEqual(verified["caller_class"], "person")
            self.assertEqual(verified["tid"], tid)
            self.assertEqual(verified["oid"], oid)
            self.assertEqual(verified["kid"], "k1")

            # /budget command returns live bindingRemainingUsd ($0.87) from agent_api GET /cost
            st_budget, budget_data = _http(
                base,
                "/api/turns",
                method="POST",
                headers=hdr,
                body={"question": "/budget", "idempotencyKey": "budget-1"},
            )
            self.assertEqual(st_budget, 200)
            self.assertEqual(budget_data["turn"]["artifactTab"], "posture")
            self.assertIn("$0.87", budget_data["turn"]["answer"])

            # /cost routes to placement and fails closed in Tier 2 when /api/artifacts/workload-placement is unavailable
            st_cost, cost_data = _http(
                base,
                "/api/turns",
                method="POST",
                headers=hdr,
                body={"question": "/cost", "idempotencyKey": "cost-1"},
            )
            self.assertEqual(st_cost, 200)
            self.assertEqual(cost_data["turn"]["artifactTab"], "placement")
            self.assertIn("tier2-placement-unavailable", cost_data["turn"]["answer"])

            # With AVD_WORKLOAD_PLACEMENT=0, /cost falls back to /budget live bindingRemainingUsd ($0.87)
            with mock.patch.dict(os.environ, {"AVD_WORKLOAD_PLACEMENT": "0"}):
                st_cost_off, cost_off_data = _http(
                    base,
                    "/api/turns",
                    method="POST",
                    headers=hdr,
                    body={"question": "/cost", "idempotencyKey": "cost-off-1"},
                )
            self.assertEqual(st_cost_off, 200)
            self.assertEqual(cost_off_data["turn"]["artifactTab"], "posture")
            self.assertIn("$0.87", cost_off_data["turn"]["answer"])
        finally:
            srv.shutdown()
            srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()


class BuddyUiSafetyHelperTests(unittest.TestCase):
    def test_app_js_safe_href_and_full_64hex_plan_hash(self) -> None:
        app_js = (ROOT / "buddy/app/app.js").read_text(encoding="utf-8")
        app_js_nc = re.sub(r"/\*.*?\*/", "", app_js, flags=re.DOTALL)
        app_js_nc = re.sub(r"//.*", "", app_js_nc)
        self.assertIn("safeLearnHref", app_js_nc)
        self.assertIn("safeApprovalHref", app_js_nc)
        self.assertIn("noopener noreferrer nofollow", app_js_nc)
        self.assertNotIn("innerHTML", app_js_nc)
        self.assertNotIn("outerHTML", app_js_nc)
        self.assertNotIn("insertAdjacentHTML", app_js_nc)
        self.assertNotIn("document.write", app_js_nc)
        self.assertIn('meta.textContent = "ID: " + String(plan.planId || "") + " · Hash: " + fullHash;', app_js_nc)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const code = fs.readFileSync("buddy/app/app.js", "utf8");
const m = code.match(/const _LEARN_HOSTS[\s\S]*?const safeApprovalHref = [^;]+;/);
assert(m, "safe href helpers not found");
const helpers = vm.runInNewContext(m[0] + "\n({ safeLearnHref, safeApprovalHref });", { URL, Set });
assert.strictEqual(helpers.safeLearnHref("https://learn.microsoft.com/en-us/azure/"), "https://learn.microsoft.com/en-us/azure/");
assert.strictEqual(helpers.safeLearnHref("http://learn.microsoft.com/en-us/"), "");
assert.strictEqual(helpers.safeLearnHref("https://learn.microsoft.com:443/en-us/"), "");
assert.strictEqual(helpers.safeLearnHref("https://user@learn.microsoft.com/en-us/"), "");
assert.strictEqual(helpers.safeLearnHref("https://learn.microsoft.com.evil.example/"), "");
assert.strictEqual(helpers.safeApprovalHref("/workbench/plans/1"), "/workbench/plans/1");
assert.strictEqual(helpers.safeApprovalHref("/workbench/../admin"), "");
assert.strictEqual(helpers.safeApprovalHref("https://github.com/avd-ops/avd-swarm/actions"), "https://github.com/avd-ops/avd-swarm/actions");
assert.strictEqual(helpers.safeApprovalHref("https://avd-ops.dev/plans"), "https://avd-ops.dev/plans");
assert.strictEqual(helpers.safeApprovalHref("https://avd-ops.app/plans"), "https://avd-ops.app/plans");
assert.strictEqual(helpers.safeApprovalHref("https://evil.example/plans"), "");
assert.strictEqual(helpers.safeApprovalHref("https://github.com:443/avd-ops/avd-swarm"), "");
"""
        proc = subprocess.run([node_bin, "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
