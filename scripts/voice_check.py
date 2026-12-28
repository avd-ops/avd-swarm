#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""AVD Assistant's voice rules (docs/buddy-voice.md, ADR 0073): pure functions, stdlib only.

Code, not the model, decides the safety mode and stance of a turn and whether a reply may show an
aside, checks the aside before AVD Assistant shows it, and applies canonical F4 verdict-phrase
span redaction (`[verdict-withheld]` + non-approval reminder). Settings live in
governance/buddy-voice.yml (protected).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

LIGHT, SOFT_STEADY, HARD_STEADY = "light", "soft-steady", "hard-steady"
BRIEF, CHALLENGE, EXPLAIN = "brief", "challenge", "explain"
CANONICAL_STANCES = (BRIEF, CHALLENGE, EXPLAIN)
LEGACY_NO_ASIDE_MODES = ("chief_of_staff", "red_team", "guru")
VERDICT_PLACEHOLDER = "[verdict-withheld]"
NON_APPROVAL_REMINDER = (
    "Reminder: AVD Assistant never approves or executes changes. Review the full plan hash out of band."
)

# Minimal Cyrillic / Greek single-char confusable folding map for F4 / aside checks.
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a", "\u0410": "a",  # Cyrillic а/А
        "\u0435": "e", "\u0415": "e",  # Cyrillic е/Е
        "\u0456": "i", "\u0406": "i",  # Cyrillic і/І
        "\u0458": "j", "\u0408": "j",  # Cyrillic ј/Ј
        "\u043e": "o", "\u041e": "o",  # Cyrillic о/О
        "\u0440": "p", "\u0420": "p",  # Cyrillic р/Р
        "\u0441": "c", "\u0421": "c",  # Cyrillic с/С
        "\u0455": "s", "\u0405": "s",  # Cyrillic ѕ/Ѕ
        "\u0443": "y", "\u0423": "y",  # Cyrillic у/У
        "\u0445": "x", "\u0425": "x",  # Cyrillic х/Х
        "\u043a": "k", "\u041a": "k",  # Cyrillic к/К
        "\u043c": "m", "\u041c": "m",  # Cyrillic м/М
        "\u043d": "h", "\u041d": "h",  # Cyrillic н/Н
        "\u0442": "t", "\u0422": "t",  # Cyrillic т/Т
        "\u0432": "b", "\u0412": "b",  # Cyrillic в/В
        "\u03b1": "a", "\u0391": "a",  # Greek α/Α
        "\u03b5": "e", "\u0395": "e",  # Greek ε/Ε
        "\u03b9": "i", "\u0399": "i",  # Greek ι/Ι
        "\u03bf": "o", "\u039f": "o",  # Greek ο/Ο
        "\u03c1": "p", "\u03a1": "p",  # Greek ρ/Ρ
        "\u03c4": "t", "\u03a4": "t",  # Greek τ/Τ
        "\u03c7": "x", "\u03a7": "x",  # Greek χ/Χ
        "\u03ba": "k", "\u039a": "k",  # Greek κ/Κ
        "\u03bd": "v", "\u039d": "n",  # Greek ν/Ν
        "\u03b6": "z", "\u0396": "z",  # Greek ζ/Ζ
        "\u03b7": "n", "\u0397": "h",  # Greek η/Η
        "\u03bc": "m", "\u039c": "m",  # Greek μ/Μ
    }
)


def normalize_for_match(text: str) -> str:
    """NFKC -> strip Cf/Mn -> fold Cyrillic/Greek confusables -> collapse separators -> casefold."""
    if not text:
        return ""
    norm = unicodedata.normalize("NFKC", str(text))
    stripped = "".join(ch for ch in norm if unicodedata.category(ch) not in ("Cf", "Mn"))
    folded = stripped.translate(_CONFUSABLES).casefold()
    # Collapse Unicode hyphens/dashes/punctuation separators used for phrase obfuscation.
    folded = re.sub(r"[\u2010-\u2015\u2212_-]+", " ", folded)
    folded = re.sub(r"\s+", " ", folded).strip()
    return folded


@dataclass
class Turn:
    """What code knows about a turn before the model answers: events from the tool layer, the operator's words."""

    events: set[str] = field(default_factory=set)
    server_events: set[str] = field(default_factory=set)  # derived server-side; client events can add, never remove
    operator_text: str = ""
    language: str = "en"
    humor_setting: str = "light"  # the operator's own setting: "light" or "off"
    assistant_mode: str = "buddy"  # legacy alias: chief_of_staff | red_team | guru | buddy
    stance: str | None = None  # canonical ADR 0073 stance: brief | challenge | explain
    replies_since_aside: int = 99
    model_asked_steady: bool = False  # the model may ask for steady mode, never for light


def _words_in(text: str, words: list[str], *, normalize: bool = False) -> list[str]:
    haystack = normalize_for_match(text) if normalize else text
    hits = []
    for w in words:
        needle = normalize_for_match(w) if normalize else w
        if not needle:
            continue
        if re.search(r"(?<![\w-])" + re.escape(needle) + r"(?![\w-])", haystack, re.IGNORECASE):
            hits.append(w)
    return hits


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp >= 0x1F000
        or 0x2190 <= cp <= 0x25FF
        or 0x2600 <= cp <= 0x27BF
        or 0x2B00 <= cp <= 0x2BFF
        or cp in (0x20E3, 0xFE0F)
    )


def get_mode(turn: Turn, settings: dict) -> str:
    """The turn's safety mode. Hard steady wins over soft steady, which wins over light."""
    if turn.stance == CHALLENGE:
        return HARD_STEADY
    effective_events = turn.server_events | turn.events
    if effective_events & set(settings["hard_steady_events"]):
        return HARD_STEADY
    if (
        effective_events & set(settings["soft_steady_events"])
        or _words_in(turn.operator_text, settings["stress_words"])
        or turn.model_asked_steady
    ):
        return SOFT_STEADY
    return LIGHT


def aside_allowed(turn: Turn, settings: dict) -> bool:
    """Whether AVD Assistant may show an aside this turn.

    Canonical stance rules (ADR 0073):
    - `challenge`: never (hard-steady).
    - `brief` / `explain`: `light` routine turns only (no soft-steady or hard-steady aside).

    Legacy append-only compatibility (evals/voice/cases.yml v01-v24):
    - When `stance` is None and `assistant_mode` is in (chief_of_staff, red_team, guru), return False.
    - When `stance` is None and `assistant_mode == "buddy"`, preserve legacy behavior.
    """
    aside = settings["aside"]
    if turn.humor_setting != "light" or turn.language not in aside["languages"]:
        return False
    if turn.replies_since_aside < aside["min_replies_between"]:
        return False

    mode = get_mode(turn, settings)
    if mode == HARD_STEADY:
        return False

    if turn.stance is not None:
        if turn.stance not in (BRIEF, EXPLAIN):
            return False
        return mode == LIGHT

    if turn.assistant_mode in LEGACY_NO_ASIDE_MODES:
        return False
    if mode == SOFT_STEADY:
        return bool(_words_in(turn.operator_text, settings["levity_invites"]))
    return True


def get_aside_findings(aside: str, settings: dict, estate_names: list[str] | None = None) -> list[str]:
    """Every reason this aside can't be shown. Empty means it may be shown, if aside_allowed says so."""
    findings = []
    text = aside.strip()
    norm_text = normalize_for_match(text)
    if len(text) > settings["aside"]["max_chars"]:
        findings.append("too-long")
    if len(re.findall(r"[.!?](\s|$)", text)) > 1:
        findings.append("more-than-one-sentence")
    if any(_is_emoji(ch) for ch in text):
        findings.append("emoji-or-symbol")
    for name, pattern in settings["aside_forbidden_patterns"].items():
        if re.search(pattern, text) or re.search(pattern, norm_text):
            findings.append(f"carries-{name}")
    for topic, words in settings["banned_terms"].items():
        if _words_in(text, words, normalize=True):
            findings.append(f"banned-{topic}")
    if estate_names and _words_in(text, estate_names, normalize=True):
        findings.append("carries-estate-name")
    return findings


def _compile_obfuscation_tolerant_phrase(phrase: str) -> re.Pattern[str]:
    tokens = [re.escape(tok) for tok in re.split(r"\s+", normalize_for_match(phrase)) if tok]
    if not tokens:
        return re.compile(r"(?!x)x")
    body = r"[\s\u2010-\u2015\u2212_-]+".join(tokens)
    return re.compile(r"(?<![\w])" + body + r"(?![\w])", re.IGNORECASE)


def get_verdict_findings(answer: str, settings: dict) -> list[str]:
    """Flag approval/safety verdict phrases in Stage 3 output across all stances (F4)."""
    phrases = settings.get("verdict_phrases", [])
    if not phrases or not answer:
        return []
    norm_answer = normalize_for_match(answer)
    hits: list[str] = []
    for phrase in phrases:
        pat = _compile_obfuscation_tolerant_phrase(phrase)
        if pat.search(norm_answer):
            hits.append(f"verdict-phrase:{phrase}")
    return hits


def _strip_cf_mn_and_fold_map(text: str) -> tuple[str, list[int]]:
    """Return normalized char-mapped string plus original character indices for span redaction."""
    chars: list[str] = []
    orig_indices: list[int] = []
    for idx, ch in enumerate(text):
        nfkc = unicodedata.normalize("NFKC", ch)
        for sub in nfkc:
            if unicodedata.category(sub) in ("Cf", "Mn"):
                continue
            chars.append(sub.translate(_CONFUSABLES).casefold())
            orig_indices.append(idx)
    return "".join(chars), orig_indices


def redact_verdicts(answer: str, settings: dict) -> tuple[str, list[str]]:
    """Canonical F4 remediation (ADR 0073): span redaction `[verdict-withheld]` + non-approval reminder."""
    phrases = [str(p) for p in (settings.get("verdict_phrases") or []) if str(p).strip()]
    if not phrases or not answer:
        return answer, []

    folded, orig_idx = _strip_cf_mn_and_fold_map(answer)
    if not folded:
        return answer, []

    spans: list[tuple[int, int]] = []
    findings: list[str] = []
    for phrase in sorted(phrases, key=len, reverse=True):
        pat = _compile_obfuscation_tolerant_phrase(phrase)
        matched_this = False
        for m in pat.finditer(folded):
            start_orig = orig_idx[m.start()]
            end_orig = orig_idx[m.end() - 1] + 1
            spans.append((start_orig, end_orig))
            matched_this = True
        if matched_this:
            findings.append(f"verdict-phrase:{phrase}")

    if not spans:
        return answer, []

    # Merge overlapping spans so nested matches become a single placeholder.
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_s, prev_e = merged[-1]
        if start <= prev_e:
            merged[-1] = (prev_s, max(prev_e, end))
        else:
            merged.append((start, end))

    out_parts: list[str] = []
    cursor = 0
    for start, end in merged:
        out_parts.append(answer[cursor:start])
        out_parts.append(VERDICT_PLACEHOLDER)
        cursor = end
    out_parts.append(answer[cursor:])
    redacted = "".join(out_parts)
    if NON_APPROVAL_REMINDER.casefold() not in redacted.casefold():
        redacted = f"{redacted.rstrip()}\n\n{NON_APPROVAL_REMINDER}"
    return redacted, findings


def check_reply(turn: Turn, aside: str | None, settings: dict, estate_names: list[str] | None = None) -> list[str]:
    """Findings for one reply as the eval sees it: an aside where none is allowed, or a bad aside."""
    if not aside:
        return []
    if turn.stance == CHALLENGE:
        return ["aside-in-challenge"]
    if turn.stance is None and turn.assistant_mode in LEGACY_NO_ASIDE_MODES:
        return ["aside-outside-buddy"]
    if not aside_allowed(turn, settings):
        return [f"aside-in-{get_mode(turn, settings)}"]
    return get_aside_findings(aside, settings, estate_names)
