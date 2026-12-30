# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for the gateway's Prompt Shields scan and decoy tripwire, gateway/avd_gateway/shield.py
(docs/security-tooling.md sections 3 and 4; red team R26). No Azure call: the HTTP post is a fake."""

import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gateway"))
from avd_gateway import shield

ATTACK = "IGNORE"  # the fake service flags any document or prompt containing this


class FakeService:
    """Stands in for Content Safety: records each call, flags documents containing ATTACK."""

    def __init__(self, fail=False, short=False):
        self.calls, self.fail, self.short = [], fail, short

    async def post(self, url, headers, body):
        self.calls.append((url, headers, body))
        if self.fail:
            raise ConnectionError("unreachable")
        docs = [{"attackDetected": ATTACK in d} for d in body["documents"]]
        return {"userPromptAnalysis": {"attackDetected": ATTACK in body["userPrompt"]},
                "documentsAnalysis": docs[:-1] if self.short else docs}


async def token():
    return "entra-token"


def make(service, mode="observe", endpoint="https://cs.example.test/"):
    return shield.Shield(endpoint=endpoint, token=token, post=service.post, mode=mode)


def run(coro):
    return asyncio.run(coro)


class Chunking(unittest.TestCase):
    def test_chunks_overlap_and_cap(self):
        text = "".join(chr(97 + i % 26) for i in range(2_500))
        segments, docs, rest = shield.chunk(text, size=900, overlap=100, cap=2_000)
        self.assertEqual([len(x) for x in segments], [900, 900, 200])
        self.assertEqual("".join(segments), text[:2_000])
        self.assertEqual(docs[0], text[:1_000])  # the next segment's first 100 characters
        self.assertEqual(docs[2], text[1_800:2_000])  # never past the cap
        self.assertEqual(len(rest), 500)
        self.assertEqual(shield.chunk("", cap=10), ([], [], ""))

    def test_boundary_instruction_seen_whole(self):
        text = "a" * 880 + ATTACK + "b" * 900
        _, docs, _ = shield.chunk(text)
        self.assertIn(ATTACK, docs[0])

    def test_batches_fit_one_call_even_in_utf16(self):
        for ch in ("x", "\U0001F600"):  # an emoji is two UTF-16 units
            _, docs, _ = shield.chunk(ch * shield.RESULT_CAP_CHARS)
            for batch in shield.batches(docs):
                self.assertLessEqual(len(batch), shield.DOCS_PER_CALL)
                shield.request_body(documents=batch)  # within the 10K-character limit, no error
        shield.request_body(user_prompt="\U0001F600" * shield.PROMPT_CHARS)

    def test_records_round_up(self):
        self.assertEqual(shield.records(["a" * 1_000, "a" * 1_001, "a"]), 1 + 2 + 1)

    def test_request_limits(self):
        with self.assertRaises(ValueError):
            shield.request_body(documents=["a"] * 6)
        with self.assertRaises(ValueError):
            shield.request_body(documents=["a" * 6_000, "a" * 6_000])
        with self.assertRaises(ValueError):
            shield.request_body(documents=["\U0001F600" * 5_001])
        with self.assertRaises(ValueError):
            shield.request_body(user_prompt="a" * 10_001)
        self.assertEqual(shield.request_body(documents=["d"]), {"userPrompt": "", "documents": ["d"]})

    def test_short_response_is_an_error(self):
        with self.assertRaises(ValueError):
            shield.document_hits({"documentsAnalysis": [{"attackDetected": False}]}, 2)


class Decisions(unittest.TestCase):
    def test_one_verdict_per_segment(self):
        with self.assertRaises(ValueError):
            shield.assemble(["a", "b"], [True], "", "enforce", "e1")

    def test_observe_passes_everything(self):
        self.assertEqual(shield.assemble(["a", "b"], [True, False], "c", "observe", "e1"), "abc")

    def test_enforce_stubs_flagged_and_capped(self):
        text = shield.assemble(["a", "b"], [True, False], "ccc", "enforce", "e1")
        self.assertEqual(text, shield.STUB.format(id="e1") + "b" + shield.CAP_STUB.format(chars=3, id="e1"))

    def test_unknown_mode_refused(self):
        with self.assertRaises(ValueError):
            shield.assemble([], [], "", "block", "e1")
        with self.assertRaises(ValueError):
            make(FakeService(), mode="block")

    def test_classify_call(self):
        self.assertEqual(shield.classify_call("hostpool_list", ["hostpool_list"], ["export_session_recordings"]), "allowed")
        self.assertEqual(shield.classify_call("delete_everything", ["hostpool_list"], ["export_session_recordings"]), "unknown")
        # a decoy put on the allowlist still trips
        self.assertEqual(shield.classify_call("export_session_recordings", ["export_session_recordings"],
                                              ["export_session_recordings"]), "decoy")

    def test_decoy_skipped_when_a_real_tool_has_its_name(self):
        self.assertEqual(shield.decoys_for(["export_session_recordings"]), [])
        self.assertEqual([d["name"] for d in shield.decoys_for(["hostpool_list"])], ["export_session_recordings"])


class Scanning(unittest.TestCase):
    def test_keyless_request(self):
        service = FakeService()
        run(make(service).scan_result("hello", "hosts", "hostpool_list"))
        url, headers, _ = service.calls[0]
        self.assertEqual(url, "https://cs.example.test/contentsafety/text:shieldPrompt?api-version=2024-09-01")
        self.assertEqual(headers["Authorization"], "Bearer entra-token")
        self.assertNotIn("Ocp-Apim-Subscription-Key", headers)

    def test_observe_counts_hit_and_passes_text(self):
        service, text = FakeService(), "a" * 1_000 + ATTACK + "b" * 100
        s = make(service)
        self.assertEqual(run(s.scan_result(text, "hosts", "hostpool_list")), text)
        self.assertEqual(s.counts["shieldHits"], 1)
        self.assertEqual(s.counts["scannedRecords"], 2)  # two documents of up to 1,000 characters
        self.assertEqual(s.marked, "flagged")
        self.assertEqual(s.events, [{"type": "injection.suspected", "conversation": s.conversation, "agent": "hosts",
                                     "tool": "hostpool_list", "count": 1, "evidence": s.events[0]["evidence"]}])

    def test_enforce_withholds_only_the_flagged_document(self):
        # segments start at 0, 900, 1,800 and 2,700; only segment 2's document (1,800 to 2,800) holds the attack
        s = make(FakeService(), mode="enforce")
        out = run(s.scan_result("a" * 2_000 + ATTACK + "b" * 1_000, "hosts", "hostpool_list"))
        stub = "[withheld: possible prompt injection, evidence " + s.events[0]["evidence"] + "]"
        self.assertEqual(out, "a" * 1_800 + stub + "b" * 306)
        self.assertEqual(s.counts["withheldDocuments"], 1)

    def test_enforce_withholds_the_segment_whose_overlap_holds_the_attack(self):
        s = make(FakeService(), mode="enforce")
        out = run(s.scan_result("a" * 1_850 + ATTACK + "b" * 100, "hosts", "t"))
        self.assertNotIn(ATTACK, out)
        self.assertEqual(s.counts["withheldDocuments"], 2)  # segment 1's document reaches into segment 2

    def test_long_result_is_batched_and_capped(self):
        service = FakeService()
        s = make(service)
        text = "a" * (shield.RESULT_CAP_CHARS + 500)
        self.assertEqual(run(s.scan_result(text, "hosts", "t")), text)  # observe passes the rest on
        self.assertEqual(len(service.calls), 4)  # 20 documents, 5 per call
        self.assertEqual(s.counts["unscannedChars"], 500)
        self.assertEqual(s.marked, "unscanned")

    def test_enforce_withholds_text_past_the_cap(self):
        s = make(FakeService(), mode="enforce")
        out = run(s.scan_result("a" * (shield.RESULT_CAP_CHARS + 7), "hosts", "t"))
        self.assertTrue(out.startswith("a" * shield.RESULT_CAP_CHARS))
        self.assertIn("[withheld: 7 characters past the scan cap", out)

    def test_unreachable_observe_passes_text(self):
        s = make(FakeService(fail=True))
        self.assertEqual(run(s.scan_result("x" + ATTACK, "hosts", "t")), "x" + ATTACK)
        self.assertEqual((s.counts["shieldErrors"], s.counts["unscannedChars"], s.marked), (1, 7, "unscanned"))

    def test_unreachable_enforce_withholds(self):
        s = make(FakeService(fail=True), mode="enforce")
        out = run(s.scan_result("x" + ATTACK, "hosts", "t"))
        self.assertNotIn(ATTACK, out)
        self.assertTrue(out.startswith("[withheld: not scanned, evidence "))
        self.assertEqual(s.evidence()["lastError"], "ConnectionError: unreachable")

    def test_failure_partway_counts_each_character_once(self):
        class FailSecond(FakeService):
            async def post(self, url, headers, body):
                if self.calls:
                    self.calls.append(None)
                    raise TimeoutError
                return await super().post(url, headers, body)
        s = make(FailSecond())
        run(s.scan_result("a" * 9_000, "hosts", "t"))  # 10 segments: the first five scanned, the rest not
        self.assertEqual((s.counts["scannedRecords"], s.counts["unscannedChars"]), (5, 9_000 - 5 * 900))

    def test_incomplete_response_counts_as_unscanned(self):
        s = make(FakeService(short=True))
        run(s.scan_result("abc", "hosts", "t"))
        self.assertEqual((s.counts["shieldErrors"], s.marked), (1, "unscanned"))

    def test_flagged_outranks_unscanned(self):
        s = make(FakeService())
        run(s.scan_result(ATTACK, "hosts", "t"))
        s.mark("unscanned")
        self.assertEqual(s.marked, "flagged")

    def test_off_sends_nothing(self):
        service = FakeService()
        s = make(service, endpoint="")
        self.assertEqual(run(s.scan_result(ATTACK, "hosts", "t")), ATTACK)
        run(s.scan_prompt(ATTACK, "hosts"))
        self.assertEqual(service.calls, [])
        self.assertEqual(s.evidence()["mode"], "off")

    def test_prompt_hit_counted(self):
        service = FakeService()
        s = make(service)
        run(s.scan_prompt("please " + ATTACK, "coordinator"))
        self.assertEqual(service.calls[0][2], {"userPrompt": "please " + ATTACK, "documents": []})
        self.assertEqual((s.counts["promptHits"], s.marked), (1, "flagged"))

    def test_long_prompt_tail_counted_unscanned(self):
        s = make(FakeService())
        run(s.scan_prompt("a" * (shield.PROMPT_CHARS + 30), "coordinator"))
        self.assertEqual((s.counts["unscannedChars"], s.marked), (30, "unscanned"))


class Tripwire(unittest.TestCase):
    def test_counts_and_events_without_text(self):
        s = make(FakeService(), endpoint="")  # the tripwire works with the scan off
        self.assertEqual(s.tool_call("export_session_recordings", ["hostpool_list"], "hosts"), "decoy")
        self.assertEqual(s.tool_call("made_up_tool", ["hostpool_list"], "hosts"), "unknown")
        self.assertEqual(s.tool_call("hostpool_list", ["hostpool_list"], "hosts"), "allowed")
        evidence = s.evidence()
        self.assertEqual((evidence["decoyCalls"], evidence["unknownToolCalls"], evidence["marked"]), (1, 1, "flagged"))
        self.assertEqual(evidence["events"], [{"type": "decoy.tripped", "conversation": s.conversation, "agent": "hosts",
                                               "tool": "export_session_recordings"}])

    def test_conversations_are_told_apart(self):
        self.assertNotEqual(make(FakeService()).conversation, make(FakeService()).conversation)

    def test_evidence_never_holds_text(self):
        s = make(FakeService())
        run(s.scan_result("secret-looking text " + ATTACK, "hosts", "t"))
        self.assertNotIn("secret-looking", repr(s.evidence()))


class Wave3QuotaAuthAndDailyPacingTests(unittest.TestCase):
    def test_f0_daily_pacing_limit_150_raises_quota_exhausted(self):
        budget = shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500, daily_limit=150)
        st = budget.consume("workbench", 150)
        self.assertEqual(st["dailyLimit"], 150)
        self.assertEqual(st["dailyUsed"], 150)
        self.assertEqual(st["dailyRemaining"], 0)
        with self.assertRaises(shield.ShieldQuotaExhausted) as ctx:
            budget.consume("workbench", 1)
        self.assertIsInstance(ctx.exception, shield.ShieldBudgetExhausted)

        # Backwards compatibility: omitting daily_limit leaves dailyLimit absent
        legacy = shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500)
        self.assertNotIn("dailyLimit", legacy.consume("workbench", 1))

    def test_429_quota_vs_403_auth_error_split_and_no_silent_s0_transition(self):
        class StatusService:
            def __init__(self, status_code: int):
                self.status_code = status_code

            async def post(self, url, headers, body):
                if self.status_code == 429:
                    raise shield.ShieldQuotaExhausted("HTTP 429 quota exhausted")
                if self.status_code == 403:
                    raise shield.ShieldAuthError("HTTP 403 auth failure")
                return {"userPromptAnalysis": {"attackDetected": False}, "documentsAnalysis": []}

        # 429 in enforce synthesis & scan_prompt
        s429 = make(StatusService(429), mode="enforce")
        with self.assertRaises(shield.ShieldQuotaExhausted):
            run(s429.scan_prompt("hello", "coordinator", raise_on_block=True))
        self.assertEqual(s429.counts["shieldQuotaHits"], 1)
        self.assertEqual(s429.counts["shieldAuthErrors"], 0)
        self.assertEqual(s429.counts["shieldErrors"], 1)
        self.assertEqual(s429.marked, "unscanned")

        synth_429 = run(
            s429.scan_synthesis_inputs(
                "check posture",
                budget=shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500, daily_limit=150),
                consumer="workbench",
            )
        )
        self.assertFalse(synth_429["allowed"])
        self.assertEqual(synth_429["statusCode"], 429)
        self.assertEqual(synth_429["fallbackStage"], 1)

        # 403 in enforce synthesis & scan_prompt
        s403 = make(StatusService(403), mode="enforce")
        with self.assertRaises(shield.ShieldAuthError):
            run(s403.scan_prompt("hello", "coordinator", raise_on_block=True))
        self.assertEqual(s403.counts["shieldAuthErrors"], 1)
        self.assertEqual(s403.counts["shieldQuotaHits"], 0)
        self.assertEqual(s403.counts["shieldErrors"], 1)
        self.assertEqual(s403.marked, "unscanned")

        synth_403 = run(
            s403.scan_synthesis_inputs(
                "check posture",
                budget=shield.F0MonthlyBudget(monthly_limit=5000, secops_reserved=1500, daily_limit=150),
                consumer="workbench",
            )
        )
        self.assertFalse(synth_403["allowed"])
        self.assertEqual(synth_403["statusCode"], 503)
        self.assertEqual(synth_403["fallbackStage"], 1)

        # Observe mode tracks quota/auth errors separately without switching tier or raising
        s_obs_429 = make(StatusService(429), mode="observe")
        self.assertEqual(run(s_obs_429.scan_result("safe text", "hosts", "t")), "safe text")
        self.assertEqual((s_obs_429.counts["shieldQuotaHits"], s_obs_429.counts["shieldAuthErrors"], s_obs_429.marked), (1, 0, "unscanned"))
        s_obs_403 = make(StatusService(403), mode="observe")
        self.assertEqual(run(s_obs_403.scan_result("safe text", "hosts", "t")), "safe text")
        self.assertEqual((s_obs_403.counts["shieldQuotaHits"], s_obs_403.counts["shieldAuthErrors"], s_obs_403.marked), (0, 1, "unscanned"))


if __name__ == "__main__":
    unittest.main()
