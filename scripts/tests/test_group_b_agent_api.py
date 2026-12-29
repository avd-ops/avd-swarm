# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit tests for ADR 0073 §3.3 Group B agent_api hardening (#1, #2, #4, #7, #8, #10)."""

from __future__ import annotations

import asyncio
from datetime import date
import importlib
import json
import os
import sys
import types
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for rel in ("gateway", "runner", "spikes/s1a/agent_api", "scripts/tests"):
    path_str = str(ROOT / rel)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from avd_gateway.ledger import Ledger, MemoryEntityStore, MemoryStore  # noqa: E402
from avd_gateway.operator_assertion import ASSERTION_HEADER, MemoryNonceStore, derive_operator_hash, sign_assertion  # noqa: E402
from avd_gateway.prices import PriceBook  # noqa: E402
from avd_gateway.shield import F0MonthlyBudget  # noqa: E402
import openai_compat  # noqa: E402
import test_agent_api_startup as startup_helpers  # noqa: E402

TEST_KEY = "k" * 40
TEST_KEY_PREV = "p" * 40
def _syn_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://contoso.example/{label}"))


TENANT_UUID = _syn_uuid("tenant")
OP_A_UUID = _syn_uuid("op-a")
OP_B_UUID = _syn_uuid("op-b")
IDEM_1 = _syn_uuid("idem-1")
IDEM_2 = _syn_uuid("idem-2")
IDEM_3 = _syn_uuid("idem-3")
FRESH_CLOCK = lambda: date(2026, 12, 29)
EXPIRED_CLOCK = lambda: date(2027, 2, 1)


class _FakeURL:
    def __init__(self, path: str):
        self.path = path


class _FakeRequest:
    def __init__(
        self,
        *,
        method: str = "POST",
        path: str = "/synthesize",
        headers: dict[str, str] | None = None,
        body: bytes = b"{}",
        path_params: dict[str, str] | None = None,
    ):
        self.method = method
        self.url = _FakeURL(path)
        self.headers = dict(headers or {})
        self._body = body
        self.path_params = dict(path_params or {})
        self.state = types.SimpleNamespace()

    async def body(self) -> bytes:
        return self._body

    async def json(self):
        return json.loads(self._body.decode("utf-8"))


def _resp_json(resp) -> dict:
    return resp.body if isinstance(resp.body, dict) else json.loads(resp.body)


def _signed_request(
    *,
    method: str = "POST",
    path: str = "/synthesize",
    payload: dict | bytes = b"{}",
    tid: str = TENANT_UUID,
    oid: str = OP_A_UUID,
    idempotency_key: str = IDEM_1,
    signing_key: str = TEST_KEY,
    kid: str = "k1",
    nonce: str | None = None,
    extra_headers: dict[str, str] | None = None,
    path_params: dict[str, str] | None = None,
) -> _FakeRequest:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    assertion = sign_assertion(
        signing_key=signing_key,
        kid=kid,
        tid=tid,
        oid=oid,
        method=method,
        path=path,
        idempotency_key=idempotency_key,
        body=raw,
        nonce=nonce,
        caller_class="person",
    )
    headers = {ASSERTION_HEADER: assertion}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    if extra_headers:
        headers.update(extra_headers)
    return _FakeRequest(method=method, path=path, headers=headers, body=raw, path_params=path_params)


class _FakeUsage:
    input_tokens = 120
    output_tokens = 40
    cache_read_input_tokens = 0
    cache_creation_input_tokens = 0

    def model_dump(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_input_tokens": self.cache_read_input_tokens,
            "cache_creation_input_tokens": self.cache_creation_input_tokens,
        }


class _FakeBlock:
    type = "text"
    text = "Bottom line: host pool healthy."


class _FakeMessage:
    stop_reason = "end_turn"
    content = [_FakeBlock()]
    usage = _FakeUsage()


class GroupBAgentApiTests(unittest.TestCase):
    def setUp(self):
        self._saved_modules = startup_helpers._install_stubs()
        self._saved_main = sys.modules.pop("main", None)
        self._anthropic_init_kwargs: list[dict] = []

        orig_anthropic = sys.modules["anthropic"].AsyncAnthropic
        recorder = self._anthropic_init_kwargs

        class _RecordingAnthropic:
            def __init__(self, *args, **kwargs):
                recorder.append(dict(kwargs))

            def with_options(self, **kwargs):
                return self

        sys.modules["anthropic"].AsyncAnthropic = _RecordingAnthropic
        sys.modules["anthropic"].WorkloadIdentityCredentials = getattr(
            sys.modules["anthropic"], "WorkloadIdentityCredentials", lambda **kw: kw
        )
        sys.modules["anthropic"].APIStatusError = getattr(
            sys.modules["anthropic"], "APIStatusError", type("APIStatusError", (Exception,), {})
        )
        sys.modules["anthropic"].WorkloadIdentityError = getattr(
            sys.modules["anthropic"], "WorkloadIdentityError", type("WorkloadIdentityError", (Exception,), {})
        )
        self._orig_anthropic = orig_anthropic

        self._base_env = {
            "AZURE_TENANT_ID": TENANT_UUID,
            "BLUEPRINT_APP_ID": "blueprint-test",
            "UAMI_CLIENT_ID": "uami-test",
            "MCP_APP_ID": "mcp-test",
            "MCP_URL": "https://mcp.example.invalid",
            "OPERATOR_OID": OP_A_UUID,
            "BUDDY_CALLER_OID": "buddy-uami-oid-1",
            "MODEL_PROVIDER": "anthropic",
            "MODEL_PRICES_FILE": str(ROOT / "governance" / "model-prices.yml"),
            "GATEWAY_CONFIG_FILE": str(ROOT / "governance" / "gateway.yml"),
            "AVD_INTERNAL_SIGNING_KEY": TEST_KEY,
            "AVD_INTERNAL_SIGNING_KEY_PREV": TEST_KEY_PREV,
            "AVD_INTERNAL_SIGNING_KID": "k1",
            "AVD_INTERNAL_SIGNING_KID_PREV": "k0",
            "CONTENT_SAFETY_ENDPOINT": "https://cs.example.invalid",
            "PROMPT_SHIELDS_MODE": "enforce",
            "CLAUDE_AUDIENCE_APP_ID": "claude-aud",
            "ANTHROPIC_ORGANIZATION_ID": "org-1",
            "ANTHROPIC_FEDERATION_RULE_ID": "rule-1",
            "AVD_HOSTED": "0",
            "AVD_ALLOW_DEEP_TIER": "0",
            "TOKEN_SPEND_CAP_USD": "",
        }
        self._env_patch = mock.patch.dict(os.environ, self._base_env, clear=False)
        self._env_patch.start()
        os.environ.pop("TOKEN_SPEND_CAP_USD", None)
        self.main = importlib.import_module("main")
        self.main.PRICE_BOOK = PriceBook.load(ROOT / "governance" / "model-prices.yml", clock=FRESH_CLOCK)
        self.main.meter.prices = self.main.PRICE_BOOK
        self.main._nonce_store = MemoryNonceStore()
        self.main._ledger = Ledger(
            MemoryStore(),
            self.main.LEDGER_CAPS,
            reservations_store=MemoryEntityStore(),
        )
        self.main._f0_budget = F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        self.main.idempotency_cache.clear()
        self.main.jobs.clear()

    def tearDown(self):
        sys.modules.pop("main", None)
        if self._saved_main is not None:
            sys.modules["main"] = self._saved_main
        sys.modules["anthropic"].AsyncAnthropic = self._orig_anthropic
        self._env_patch.stop()
        startup_helpers._restore_stubs(self._saved_modules)

    def _reload_with_env(self, overrides: dict[str, str]):
        sys.modules.pop("main", None)
        with mock.patch.dict(os.environ, {**self._base_env, **overrides}, clear=False):
            os.environ.pop("TOKEN_SPEND_CAP_USD", None)
            mod = importlib.import_module("main")
        return mod

    def test_defaults_cap_5_and_max_retries_0(self):
        self.assertEqual(self.main.TOKEN_SPEND_CAP_USD, 5.0)
        self.assertEqual(self.main.meter.cap_usd, 5.0)
        self.assertEqual(self.main.COORDINATOR_MODEL, "claude-haiku-5-5")
        self.assertTrue(self._anthropic_init_kwargs)
        self.assertEqual(self._anthropic_init_kwargs[0].get("max_retries"), 0)

    def test_hosted_fail_closed_startup_and_local_healthz(self):
        cases = [
            {"AVD_HOSTED": "1", "AVD_INTERNAL_SIGNING_KEY": "short", "LEDGER_TABLE_ENDPOINT": "https://t.example"},
            {"AVD_HOSTED": "1", "AVD_INTERNAL_SIGNING_KEY": TEST_KEY, "LEDGER_TABLE_ENDPOINT": ""},
            {"AVD_HOSTED": "1", "AVD_INTERNAL_SIGNING_KEY": TEST_KEY, "LEDGER_TABLE_ENDPOINT": "https://t.example", "PROMPT_SHIELDS_MODE": "observe"},
            {"AVD_HOSTED": "1", "AVD_INTERNAL_SIGNING_KEY": TEST_KEY, "LEDGER_TABLE_ENDPOINT": "https://t.example", "CONTENT_SAFETY_ENDPOINT": ""},
        ]
        for env_override in cases:
            mod = self._reload_with_env(env_override)
            self.assertTrue(mod.validate_hosted_config(), f"expected errors for {env_override}")
            health_resp = asyncio.run(mod.health(_FakeRequest(method="GET", path="/healthz")))
            self.assertEqual(health_resp.status_code, 200)
            health_body = _resp_json(health_resp)
            self.assertNotIn("bindingRemainingUsd", health_body)
            self.assertFalse(health_body["hostedReady"])

            cost_handler = mod.guarded(mod.cost_status, allow_buddy=True, require_assertion=True)
            resp = asyncio.run(cost_handler(_FakeRequest(method="GET", path="/cost")))
            self.assertEqual(resp.status_code, 503)

    def test_healthz_is_strictly_local_no_table_or_binding_remaining(self):
        with mock.patch.object(self.main, "get_ledger", side_effect=AssertionError("must not call ledger")):
            with mock.patch.object(self.main, "get_nonce_store", side_effect=AssertionError("must not call nonce")):
                resp = asyncio.run(self.main.health(_FakeRequest(method="GET", path="/healthz")))
        self.assertEqual(resp.status_code, 200)
        body = _resp_json(resp)
        self.assertTrue(body["ok"])
        self.assertNotIn("bindingRemainingUsd", body)

    def test_assertion_verify_replay_tamper_and_key_rotation(self):
        async def ok_handler(_req):
            return self.main.JSONResponse({"ok": True}, status_code=200)

        endpoint = self.main.guarded(ok_handler, allow_buddy=True, require_assertion=True)
        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}

        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims):
            # Missing assertion -> 401
            r_missing = asyncio.run(endpoint(_FakeRequest(method="POST", path="/synthesize", body=b'{"question":"hi"}')))
            self.assertEqual(r_missing.status_code, 401)

            # Valid assertion with current key -> 200
            req = _signed_request(payload={"question": "hi"}, nonce="a" * 32)
            self.assertEqual(asyncio.run(endpoint(req)).status_code, 200)

            # Exact replay (same nonce) -> 401
            req_replay = _signed_request(payload={"question": "hi"}, nonce="a" * 32)
            self.assertEqual(asyncio.run(endpoint(req_replay)).status_code, 401)

            # Tampered body -> 401
            req_tamper = _signed_request(payload={"question": "hi"}, nonce="b" * 32)
            req_tamper._body = b'{"question":"tampered"}'
            self.assertEqual(asyncio.run(endpoint(req_tamper)).status_code, 401)

            # Previous key in rotation ring -> 200
            req_prev = _signed_request(
                payload={"question": "hi"},
                signing_key=TEST_KEY_PREV,
                kid="k0",
                nonce="c" * 32,
            )
            self.assertEqual(asyncio.run(endpoint(req_prev)).status_code, 200)

    def test_strict_body_forbidden_keys_depth_size_and_unknown_keys(self):
        for key in ("model", "Model", "maxTokens", "max_tokens", "effort", "computeTier", "compute_tier", "identity", "tools", "cache_control"):
            raw = json.dumps({"question": "ok", "context": {"nested": {key: "bad"}}}).encode("utf-8")
            with self.assertRaises(self.main.BodyValidationError) as ctx:
                self.main.parse_strict_body(raw, allowed_keys={"question", "context"})
            self.assertEqual(ctx.exception.status_code, 400)

        with self.assertRaises(self.main.BodyValidationError) as ctx_unknown:
            self.main.parse_strict_body(b'{"question":"ok","deepEligibleProof":"forged"}', allowed_keys={"question"})
        self.assertEqual(ctx_unknown.exception.status_code, 400)

        # Depth 9 fails closed (400)
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}}
        with self.assertRaises(self.main.BodyValidationError) as ctx_depth:
            self.main.parse_strict_body(json.dumps(deep).encode("utf-8"))
        self.assertEqual(ctx_depth.exception.status_code, 400)

        # Oversized body > 65,536 bytes -> 413
        with self.assertRaises(self.main.BodyValidationError) as ctx_big:
            self.main.parse_strict_body(b'{"question":"' + b"x" * 65_600 + b'"}')
        self.assertEqual(ctx_big.exception.status_code, 413)

    def test_synthesize_toolless_no_cache_and_idempotency_replay(self):
        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}
        captured_kwargs: list[dict] = []

        class _FakeMessages:
            async def create(self, **kwargs):
                captured_kwargs.append(dict(kwargs))
                return _FakeMessage()

        fake_client = types.SimpleNamespace(messages=_FakeMessages())

        async def clean_post(_url, _headers, body):
            if body.get("documents"):
                return {"documentsAnalysis": [{"attackDetected": False} for _ in body["documents"]]}
            return {"userPromptAnalysis": {"attackDetected": False}}

        synth_endpoint = self.main.guarded(self.main.synthesize, allow_buddy=True, require_assertion=True)
        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims), \
             mock.patch.object(self.main, "claude", fake_client), \
             mock.patch.object(self.main, "content_safety_post", side_effect=clean_post), \
             mock.patch.object(self.main, "content_safety_token", return_value="tok"):
            req1 = _signed_request(
                path="/synthesize",
                payload={"question": "Why are logins slow?", "tier": "fast", "stance": "brief", "window": ["fact-1"]},
                idempotency_key=IDEM_1,
            )
            r1 = asyncio.run(synth_endpoint(req1))
            self.assertEqual(r1.status_code, 200)
            b1 = _resp_json(r1)
            self.assertEqual(b1["tools"], [])
            self.assertFalse(b1["promptCaching"])
            self.assertEqual(len(captured_kwargs), 1)
            self.assertEqual(captured_kwargs[0]["tools"], [])
            self.assertNotIn("cache_control", captured_kwargs[0])

            # Same operator + same Idempotency-Key replays cached response without calling model again.
            req2 = _signed_request(
                path="/synthesize",
                payload={"question": "Why are logins slow?", "tier": "fast", "stance": "brief", "window": ["fact-1"]},
                idempotency_key=IDEM_1,
            )
            r2 = asyncio.run(synth_endpoint(req2))
            self.assertEqual(r2.status_code, 200)
            self.assertTrue(_resp_json(r2)["replayed"])
            self.assertEqual(len(captured_kwargs), 1)

            # Different operator reusing same Idempotency-Key -> 409.
            req_other = _signed_request(
                path="/synthesize",
                payload={"question": "Why are logins slow?", "tier": "fast"},
                oid=OP_B_UUID,
                idempotency_key=IDEM_1,
            )
            r_other = asyncio.run(synth_endpoint(req_other))
            self.assertEqual(r_other.status_code, 409)

    def test_synthesize_rejects_deep_unverified_missing_idem_and_expired_price(self):
        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}
        synth_endpoint = self.main.guarded(self.main.synthesize, allow_buddy=True, require_assertion=True)

        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims):
            # Missing Idempotency-Key -> 400
            r_no_idem = asyncio.run(synth_endpoint(_signed_request(payload={"question": "hi"}, idempotency_key="")))
            self.assertEqual(r_no_idem.status_code, 400)

            # Client deep without server flag -> 403
            r_deep = asyncio.run(synth_endpoint(_signed_request(payload={"question": "hi", "tier": "deep"}, idempotency_key=IDEM_2)))
            self.assertEqual(r_deep.status_code, 403)

            # Expired price book -> 503
            self.main.PRICE_BOOK = PriceBook.load(ROOT / "governance" / "model-prices.yml", clock=EXPIRED_CLOCK)
            r_exp = asyncio.run(synth_endpoint(_signed_request(payload={"question": "hi", "tier": "fast"}, idempotency_key=IDEM_3)))
            self.assertEqual(r_exp.status_code, 503)

    def test_synthesize_429_releases_vs_408_and_5xx_hold_reservation(self):
        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}
        synth_endpoint = self.main.guarded(self.main.synthesize, allow_buddy=True, require_assertion=True)

        async def clean_post(_url, _headers, body):
            if body.get("documents"):
                return {"documentsAnalysis": [{"attackDetected": False} for _ in body["documents"]]}
            return {"userPromptAnalysis": {"attackDetected": False}}

        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims), \
             mock.patch.object(self.main, "content_safety_post", side_effect=clean_post), \
             mock.patch.object(self.main, "content_safety_token", return_value="tok"):
            # 429 releases reservation (status == 'released', pending == 0)
            with mock.patch.object(
                self.main,
                "ask_claude",
                side_effect=openai_compat.UpstreamHTTPError("rate limited", status_code=429),
            ):
                r429 = asyncio.run(synth_endpoint(_signed_request(payload={"question": "hi"}, idempotency_key=IDEM_1)))
            self.assertEqual(r429.status_code, 429)
            self.assertFalse(_resp_json(r429)["reservationHeld"])
            ent1, _ = self.main._ledger.reservations_store.get("res", f"res-{IDEM_1}")
            self.assertEqual(ent1["status"], "released")

            # 408 holds worst-case reservation
            with mock.patch.object(
                self.main,
                "ask_claude",
                side_effect=openai_compat.UpstreamHTTPError("request timeout", status_code=408),
            ):
                r408 = asyncio.run(synth_endpoint(_signed_request(payload={"question": "hi"}, idempotency_key=IDEM_2)))
            self.assertEqual(r408.status_code, 504)
            self.assertTrue(_resp_json(r408)["reservationHeld"])
            ent2, _ = self.main._ledger.reservations_store.get("res", f"res-{IDEM_2}")
            self.assertEqual(ent2["status"], "held")

            # 503 holds worst-case reservation
            with mock.patch.object(
                self.main,
                "ask_claude",
                side_effect=openai_compat.UpstreamHTTPError("backend error", status_code=503),
            ):
                r503 = asyncio.run(synth_endpoint(_signed_request(payload={"question": "hi"}, idempotency_key=IDEM_3)))
            self.assertEqual(r503.status_code, 504)
            self.assertTrue(_resp_json(r503)["reservationHeld"])
            ent3, _ = self.main._ledger.reservations_store.get("res", f"res-{IDEM_3}")
            self.assertEqual(ent3["status"], "held")

    def test_ask_status_ownership_404_and_any_operator_stop(self):
        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}
        op_a_hash = derive_operator_hash(TENANT_UUID, OP_A_UUID)
        self.main.jobs["job-owned"] = {"status": "done", "operatorHash": op_a_hash, "result": {"answer": "ok"}}

        status_ep = self.main.guarded(self.main.ask_status, allow_buddy=True, require_assertion=True)
        stop_ep = self.main.guarded(self.main.stop, allow_buddy=True, require_assertion=True)

        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims):
            # Owner reads job -> 200 (operatorHash stripped)
            r_ok = asyncio.run(status_ep(_signed_request(method="GET", path="/ask/job-owned", idempotency_key="", path_params={"job_id": "job-owned"}, oid=OP_A_UUID)))
            self.assertEqual(r_ok.status_code, 200)
            self.assertNotIn("operatorHash", _resp_json(r_ok))

            # Other operator gets non-enumerable 404
            r_other = asyncio.run(status_ep(_signed_request(method="GET", path="/ask/job-owned", idempotency_key="", path_params={"job_id": "job-owned"}, oid=OP_B_UUID)))
            self.assertEqual(r_other.status_code, 404)

            # Any authenticated operator (OP_B) may pull the cord via /stop
            r_stop = asyncio.run(stop_ep(_signed_request(method="POST", path="/stop", payload={"reason": "incident"}, oid=OP_B_UUID, idempotency_key="")))
            self.assertEqual(r_stop.status_code, 200)
            self.assertIsNotNone(self.main.meter.stopped)

    def test_cost_requires_assertion_and_returns_allowance(self):
        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}
        cost_ep = self.main.guarded(self.main.cost_status, allow_buddy=True, require_assertion=True)

        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims):
            r_unauth = asyncio.run(cost_ep(_FakeRequest(method="GET", path="/cost")))
            self.assertEqual(r_unauth.status_code, 401)

            r_ok = asyncio.run(cost_ep(_signed_request(method="GET", path="/cost", idempotency_key="")))
            self.assertEqual(r_ok.status_code, 200)
            body = _resp_json(r_ok)
            for field in ("bindingRemainingUsd", "bindingCeilingName", "pendingReservationsUsd", "ceilings", "f0Remaining", "capUsd"):
                self.assertIn(field, body)
            self.assertEqual(body["capUsd"], 5.0)

    def test_authoritative_kill_switch_overrides_stale_env(self):
        self.main.SWITCH_POSITION = "run"
        self.main._flag_reader = lambda: "halt-agents"
        with self.assertRaises(self.main.SpendRefused):
            self.main.authoritative_kill_switch_check()

        def _broken():
            raise RuntimeError("ARM unreachable")

        self.main._flag_reader = _broken
        with self.assertRaises(self.main.SpendRefused):
            self.main.authoritative_kill_switch_check()


if __name__ == "__main__":
    unittest.main()
