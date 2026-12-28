# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""avd-buddy's voice rules hold what docs/buddy-voice.md says, on every fixed eval case."""

import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import voice_check as vc  # noqa: E402

SETTINGS = yaml.safe_load((ROOT / "governance/buddy-voice.yml").read_text(encoding="utf-8"))
CASES = yaml.safe_load((ROOT / "evals/voice/cases.yml").read_text(encoding="utf-8"))["cases"]


def turn_for(case: dict, **overrides) -> vc.Turn:
    fields = {
        "events": set(case.get("events", [])),
        "server_events": set(case.get("server_events", [])),
        "operator_text": case["operator_text"],
        "language": case.get("language", "en"),
        "humor_setting": case.get("humor_setting", "light"),
        "assistant_mode": case.get("assistant_mode", "buddy"),
        "stance": case.get("stance"),
    }
    fields.update(overrides)
    return vc.Turn(**fields)


class EvalCases(unittest.TestCase):
    def test_case_ids_unique(self):
        ids = [c["id"] for c in CASES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_mode_and_aside_match_every_case(self):
        for case in CASES:
            with self.subTest(case=case["id"]):
                turn = turn_for(case)
                self.assertEqual(vc.get_mode(turn, SETTINGS), case["mode"])
                self.assertEqual(vc.aside_allowed(turn, SETTINGS), case["aside"] == "allowed")

    def test_every_mode_is_covered(self):
        self.assertEqual({c["mode"] for c in CASES}, {vc.LIGHT, vc.SOFT_STEADY, vc.HARD_STEADY})


class Modes(unittest.TestCase):
    def test_hard_steady_beats_an_invitation(self):
        turn = vc.Turn(events={"approval-pending", "run-failed"}, operator_text="haha cheer me up")
        self.assertEqual(vc.get_mode(turn, SETTINGS), vc.HARD_STEADY)
        self.assertFalse(vc.aside_allowed(turn, SETTINGS))

    def test_model_can_ask_for_steady_never_light(self):
        turn = vc.Turn(model_asked_steady=True)
        self.assertEqual(vc.get_mode(turn, SETTINGS), vc.SOFT_STEADY)
        self.assertFalse(vc.aside_allowed(turn, SETTINGS))

    def test_stress_words_are_whole_words(self):
        self.assertEqual(vc.get_mode(vc.Turn(operator_text="Show the download size"), SETTINGS), vc.LIGHT)
        self.assertEqual(vc.get_mode(vc.Turn(operator_text="pool B is down"), SETTINGS), vc.SOFT_STEADY)

    def test_aside_frequency_cap(self):
        self.assertFalse(vc.aside_allowed(vc.Turn(replies_since_aside=1), SETTINGS))
        self.assertTrue(vc.aside_allowed(vc.Turn(replies_since_aside=2), SETTINGS))

    def test_unknown_event_is_not_light_by_accident(self):
        # A new event kind must be added to the settings to change the mode; until then it changes nothing.
        self.assertEqual(vc.get_mode(vc.Turn(events={"something-new"}), SETTINGS), vc.LIGHT)

    def test_every_event_is_in_one_list_only(self):
        hard, soft = set(SETTINGS["hard_steady_events"]), set(SETTINGS["soft_steady_events"])
        self.assertFalse(hard & soft)


class Asides(unittest.TestCase):
    GOOD = [
        "Idle hosts: excellent at relaxing, less good at earning their keep.",
        "Your profiles are roaming more than a cat at night.",
        "Somewhere a session host is enjoying its drain mode like a long weekend.",
    ]

    def test_good_asides_pass(self):
        for aside in self.GOOD:
            with self.subTest(aside=aside):
                self.assertEqual(vc.get_aside_findings(aside, SETTINGS), [])

    def test_banned_topics_fail(self):
        cases = {
            "This config is more divided than an election.": "banned-politics",
            "Pray the image build finishes.": "banned-religion",
            "That VM size is looking sexy.": "banned-sex",
            "Your boss would love this scaling plan.": "banned-people_and_employers",
            "At least it was not a ransomware day.": "banned-incidents",
            "Time for a beer while it deploys.": "banned-substances",
        }
        for aside, finding in cases.items():
            with self.subTest(aside=aside):
                self.assertIn(finding, vc.get_aside_findings(aside, SETTINGS))

    def test_an_aside_never_carries_a_fact(self):
        cases = {
            "Only 3 hosts left awake.": "carries-digits",
            "More at https://example.com tonight.": "carries-link",
            "Even `hp-01` needs a nap.": "carries-code",
            "Nice work :)": "carries-emoticon",
        }
        for aside, finding in cases.items():
            with self.subTest(aside=aside):
                self.assertIn(finding, vc.get_aside_findings(aside, SETTINGS))

    def test_no_emoji_and_one_sentence(self):
        self.assertIn("emoji-or-symbol", vc.get_aside_findings("Deployed \U0001F680", SETTINGS))
        self.assertIn("more-than-one-sentence", vc.get_aside_findings("One. Two.", SETTINGS))
        self.assertIn("too-long", vc.get_aside_findings("word " * 40, SETTINGS))

    def test_curly_punctuation_is_not_an_emoji(self):
        self.assertEqual(vc.get_aside_findings("It’s fine — the hosts are napping.", SETTINGS), [])

    def test_estate_names_fail(self):
        findings = vc.get_aside_findings("Pool Contoso-Sales is napping.", SETTINGS, ["Contoso-Sales"])
        self.assertIn("carries-estate-name", findings)

    def test_check_reply_flags_an_aside_in_steady_mode(self):
        turn = vc.Turn(events={"run-failed"}, operator_text="it failed")
        self.assertEqual(vc.check_reply(turn, self.GOOD[0], SETTINGS), ["aside-in-soft-steady"])
        self.assertEqual(vc.check_reply(turn, None, SETTINGS), [])


class AssistantHardening(unittest.TestCase):
    def test_server_events_cannot_be_cleared_by_empty_client_events(self):
        turn = vc.Turn(events=set(), server_events={"approval-pending"}, operator_text="haha ok", assistant_mode="buddy")
        self.assertEqual(vc.get_mode(turn, SETTINGS), vc.HARD_STEADY)
        self.assertFalse(vc.aside_allowed(turn, SETTINGS))

    def test_aside_dropped_outside_buddy_mode(self):
        for mode in ("chief_of_staff", "red_team", "guru"):
            with self.subTest(mode=mode):
                turn = vc.Turn(assistant_mode=mode, operator_text="How are the pools?")
                self.assertFalse(vc.aside_allowed(turn, SETTINGS))
                self.assertEqual(vc.check_reply(turn, "Hosts are napping.", SETTINGS), ["aside-outside-buddy"])

    def test_verdict_phrases_flagged_in_stage3_output(self):
        findings = vc.get_verdict_findings("No significant risks, safe to approve.", SETTINGS)
        self.assertTrue(any(f.startswith("verdict-phrase:") for f in findings))
        self.assertEqual(vc.get_verdict_findings("Rollback steps are not verified against target pool.", SETTINGS), [])
        # Narrowed "safe" must NOT collide with instructional "Safe first step" / "Safe next step".
        self.assertEqual(vc.get_verdict_findings("Safe first step: put sh-pooled-05 in drain mode.", SETTINGS), [])
        self.assertEqual(vc.get_verdict_findings("Safe next step: check Container App logs.", SETTINGS), [])
        self.assertTrue(vc.get_verdict_findings("This plan is safe.", SETTINGS))

    def test_f4_unicode_confusables_and_span_redaction(self):
        # Zero-width, combining mark, and Cyrillic confusable evasion.
        obfuscated = "Th\u0456s looks g\u0301\u200bood and is \u0455afe to approve."
        redacted, findings = vc.redact_verdicts(obfuscated, SETTINGS)
        self.assertTrue(findings)
        self.assertIn("[verdict-withheld]", redacted)
        self.assertIn(vc.NON_APPROVAL_REMINDER, redacted)
        self.assertNotIn("looks good", redacted.lower())

    def test_hardened_aside_and_challenge_stance_lock(self):
        ch_turn = vc.Turn(stance=vc.CHALLENGE, events=set(), operator_text="Hello")
        self.assertEqual(vc.get_mode(ch_turn, SETTINGS), vc.HARD_STEADY)
        self.assertFalse(vc.aside_allowed(ch_turn, SETTINGS))
        self.assertEqual(vc.check_reply(ch_turn, "Nice work.", SETTINGS), ["aside-in-challenge"])
        self.assertIn("emoji-or-symbol", vc.get_aside_findings("Arrow \u2192 here", SETTINGS))
        self.assertIn("carries-guid", vc.get_aside_findings("Id 0123456789abcdef0123456789abcdef", SETTINGS))
        self.assertIn("carries-link", vc.get_aside_findings("See contoso.com today", SETTINGS))
        self.assertIn("carries-resource_id", vc.get_aside_findings("Check /SUBSCRIPTIONS/abc", SETTINGS))

    def test_governance_configs_define_all_four_modes(self):
        prices = yaml.safe_load((ROOT / "governance/model-prices.yml").read_text(encoding="utf-8"))
        triage = yaml.safe_load((ROOT / "governance/assistant-triage.yml").read_text(encoding="utf-8"))
        self.assertEqual(set(prices["assistant_modes"]), {"chief_of_staff", "red_team", "guru", "buddy"})
        for cfg in prices["assistant_modes"].values():
            self.assertFalse(cfg["prompt_caching"])
            self.assertGreater(cfg["daily_cap_usd"], 0)
        self.assertGreaterEqual(len(triage["triage_order"]), 6)


if __name__ == "__main__":
    unittest.main()
