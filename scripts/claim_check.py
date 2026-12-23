#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Section 4a deterministic code claim check and merge check (docs/spec.md section 4a): pure functions, stdlib only.

Verifies structured specialist claims (`{claim, value, unit, citations}`) against saved tool outputs and
the pinned C15 fact register (`contracts/fact-register.json`) before the coordinator merges them, and
checks that every fact-stating sentence in the merged answer cites a `supported` claim.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
from sot_tools import verify_sot_claims as _sot

SUPPORTED = "supported"
CITATION_VERIFIED = "citation_verified"
UNSUPPORTED = "unsupported"
UNCHECKED = "unchecked"

NO_APPROVED_URL_TEXT = "No approved source URL available"
PUBLIC_EXPORT_SCHEMA = "avd-swarm-sot-export/v1"
MAX_TRANSITION_BLOCKS = 2
MAX_BUDDY_BLOCK_CHARS = 2000
MAX_APPROVAL_WARNING_CHARS = 300
MAX_LOG_LINE_CHARS = 400
ALLOWED_SINKS = frozenset({"buddy", "approval_card", "log", "cli"})
ALLOWED_TRANSITIONS = frozenset({
    "Summary",
    "Verified Evidence",
    "Cloud Constraints",
    "Unsupported Claims",
    "Unverified Items",
    "Next Verification Steps",
})
ALLOWED_EXPORT_REASONS = _sot.ALL_REASON_CODES
FORBIDDEN_EXPORT_KEYS = frozenset({
    "cloud",
    "estateCloud",
    "estate",
    "diagnostic",
    "diagnostics",
    "runtimeContext",
    "timestamp",
    "timestampUtc",
    "checkedAtUtc",
    "toolOutput",
    "toolOutputs",
    "rawOutput",
    "claim",
    "prompt",
    "tenant",
    "subscription",
    "resourceId",
    "note",
    "text",
})
_ANSI_ESC_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_BIDI_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_CTRL_MULTILINE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_CTRL_SINGLELINE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LEARN_URL_PATH_RE = re.compile(
    r"^/(?:[a-z]{2}-[a-z]{2}/)?"
    r"(?:azure|entra|intune|mem|windows-server|windows-365|power-platform|microsoft-365|troubleshoot|security|compliance)/"
)
_GITHUB_ALLOWLIST_PREFIXES = (
    "/avd-ops/",
    "/Azure/review-checklists/",
    "/Azure/Azure-Proactive-Resiliency-Library-v2/",
    "/Azure/Well-Architected-Reliability-Assessment/",
    "/MicrosoftDocs/azure-docs/",
    "/MicrosoftDocs/windowsserverdocs/",
    "/The-Virtual-Desktop-Team/Windows-Desktop-Optimization-Tool/",
)
_AVD_OPS_HOSTS = frozenset({"assess.avd-ops.dev", "avd-ops.dev"})

FACT_ID_RE = re.compile(r"\bc1[12]\.[A-Za-z0-9_.]+(?:@[A-Za-z0-9_.-]+)?")
BRACKET_CITATION_RE = re.compile(r"\[([^\[\]]+)\]")
NUMBER_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_.-])-?\d+(?:\.\d+)?(?![A-Za-z0-9_.-])")
FACTUAL_SENTENCE_RE = re.compile(
    r"(?:\b\d+(?:\.\d+)?\b|`[^`]+`|\b(?:sh|hp|rg|vnet|snet|ws|dag|cpc)-[A-Za-z0-9_-]+|\bc1[12]\.[A-Za-z0-9_.]+)"
)

CANONICAL_UNITS: dict[str, str] = {
    "usd": "usd",
    "$": "usd",
    "dollars": "usd",
    "%": "percent",
    "pct": "percent",
    "percent": "percent",
    "ms": "ms",
    "milliseconds": "ms",
    "s": "s",
    "sec": "s",
    "seconds": "s",
    "m": "min",
    "min": "min",
    "minutes": "min",
    "h": "hours",
    "hr": "hours",
    "hrs": "hours",
    "hours": "hours",
    "gb": "gb",
    "gib": "gib",
    "mb": "mb",
    "tb": "tb",
    "count": "count",
    "hosts": "count",
    "sessions": "count",
    "users": "count",
}


@dataclass(frozen=True)
class Claim:
    """One structured claim returned by a specialist in step 3 (fan-out)."""

    claim: str
    value: Any = None
    unit: str = ""
    citations: tuple[str, ...] = field(default_factory=tuple)

    @staticmethod
    def from_obj(obj: Claim | dict[str, Any]) -> Claim:
        if isinstance(obj, Claim):
            return obj
        if not isinstance(obj, dict):
            raise TypeError(f"Expected Claim or dict, got {type(obj).__name__}")
        raw_cites = obj.get("citations") or []
        cites = tuple(str(c).strip() for c in raw_cites if str(c).strip())
        return Claim(
            claim=str(obj.get("claim", "")).strip(),
            value=obj.get("value"),
            unit=str(obj.get("unit") or "").strip(),
            citations=cites,
        )


@dataclass(frozen=True)
class ClaimVerdict:
    """Step 4 verdict for a single claim."""

    claim: Claim
    status: str
    reasons: tuple[str, ...] = field(default_factory=tuple)
    matched_citations: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim": self.claim.claim,
            "value": self.claim.value,
            "unit": self.claim.unit,
            "citations": list(self.claim.citations),
            "status": self.status,
            "reasons": list(self.reasons),
            "matchedCitations": list(self.matched_citations),
        }


def load_fact_register(root: Path) -> dict[str, dict[str, Any]]:
    """Loads contracts/fact-register.json (C15) indexed by fact ID."""
    path = root / "contracts/fact-register.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    return {f["id"]: f for f in (data.get("facts") or [])}


def _normalize_unit(unit: str) -> str:
    clean = unit.strip().lower()
    return CANONICAL_UNITS.get(clean, clean)


def _extract_fact_ids(claim: Claim) -> list[str]:
    found: list[str] = []
    for source in (claim.claim, *claim.citations):
        for match in FACT_ID_RE.finditer(source):
            token = match.group(0)
            if token not in found:
                found.append(token)
        if source.startswith(("c11.", "c12.")) and source not in found:
            found.append(source)
    return found


def _parse_iso_utc(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _check_snapshot_freshness(
    cid: str,
    output: Any,
    now_dt: datetime | None,
    max_age_days: int,
) -> list[str]:
    if not isinstance(output, dict):
        return []
    reasons: list[str] = []
    if output.get("confidence") == "low-confidence":
        reasons.append(f"low-confidence-snapshot:{cid}")
    if now_dt is not None:
        for key in ("windowEndUtc", "generatedUtc", "timestampUtc"):
            raw_ts = output.get(key)
            if isinstance(raw_ts, str):
                snap_dt = _parse_iso_utc(raw_ts)
                if snap_dt is not None:
                    age_days = (now_dt - snap_dt).total_seconds() / 86400.0
                    if age_days > max_age_days:
                        reasons.append(f"stale-snapshot-cited:{cid}")
                        break
    return reasons


def _collect_scalars_and_units(obj: Any, scalars: list[Any], units: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_lower = str(k).lower()
            if k_lower in ("unit", "currency", "billingcurrency") and isinstance(v, str) and v.strip():
                units.add(_normalize_unit(v))
            _collect_scalars_and_units(v, scalars, units)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _collect_scalars_and_units(item, scalars, units)
    else:
        scalars.append(obj)


def _as_decimal(val: Any) -> Decimal | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return Decimal(val)
    if isinstance(val, float):
        return Decimal(str(val))
    if isinstance(val, str):
        clean = val.strip().replace(",", "")
        if clean.startswith("$"):
            clean = clean[1:].strip()
        if clean.endswith("%"):
            clean = clean[:-1].strip()
        if not clean:
            return None
        try:
            return Decimal(clean)
        except InvalidOperation:
            return None
    return None


def _number_matches_output(claimed: Decimal, output: Any) -> bool:
    scalars: list[Any] = []
    units: set[str] = set()
    _collect_scalars_and_units(output, scalars, units)

    exponent = claimed.as_tuple().exponent
    decimals = max(0, -int(exponent)) if isinstance(exponent, int) else 0
    tolerance = Decimal(10) ** (-decimals) * Decimal("0.5")

    candidates: list[Decimal] = []
    for item in scalars:
        dec = _as_decimal(item)
        if dec is not None:
            candidates.append(dec)
        elif isinstance(item, str):
            for match in NUMBER_TOKEN_RE.finditer(item):
                try:
                    candidates.append(Decimal(match.group(0)))
                except InvalidOperation:
                    pass

    if isinstance(output, str):
        for match in NUMBER_TOKEN_RE.finditer(output):
            try:
                candidates.append(Decimal(match.group(0)))
            except InvalidOperation:
                pass

    for actual in candidates:
        if actual == claimed:
            return True
        # Allow standard half-to-even or half-up rounding to the claimed precision when actual has finer precision
        actual_exp = actual.as_tuple().exponent
        actual_decimals = max(0, -int(actual_exp)) if isinstance(actual_exp, int) else 0
        if actual_decimals > decimals and abs(actual - claimed) <= tolerance:
            return True
    return False


def _value_matches_output(value: Any, unit: str, output: Any) -> tuple[bool, str | None]:
    scalars: list[Any] = []
    output_units: set[str] = set()
    _collect_scalars_and_units(output, scalars, output_units)

    # Also detect explicit unit markers in raw string outputs
    serialized = output if isinstance(output, str) else json.dumps(output, sort_keys=True)
    if "$" in serialized or "USD" in serialized:
        output_units.add("usd")
    if "%" in serialized:
        output_units.add("percent")

    norm_unit = _normalize_unit(unit) if unit else ""
    if norm_unit and output_units and norm_unit not in output_units:
        # If the output explicitly declares a unit and the claim declares a different incompatible unit, flag unit-mismatch
        return False, "unit-mismatch"

    if isinstance(value, bool):
        for item in scalars:
            if isinstance(item, bool) and item is value:
                return True, None
        return False, "value-not-in-output"

    claimed_dec = _as_decimal(value)
    if claimed_dec is not None and not (isinstance(value, str) and any(c.isalpha() for c in value)):
        if _number_matches_output(claimed_dec, output):
            return True, None
        return False, "value-not-in-output"

    target = str(value).strip()
    if not target:
        return False, "empty-value"

    for item in scalars:
        if isinstance(item, str) and item.strip() == target:
            return True, None
    # Exact token match inside serialized output (case-sensitive so swapped host/pool names fail)
    pattern = r"(?<![A-Za-z0-9_.-])" + re.escape(target) + r"(?![A-Za-z0-9_.-])"
    if re.search(pattern, serialized):
        return True, None
    return False, "value-not-in-output"


def check_claim(
    claim_input: Claim | dict[str, Any],
    tool_outputs: dict[str, Any],
    fact_register: dict[str, dict[str, Any]] | None = None,
    *,
    now_utc: str | None = None,
    max_snapshot_age_days: int = 90,
) -> ClaimVerdict:
    """Runs the section 4a deterministic code check on one specialist claim."""
    claim = Claim.from_obj(claim_input)
    reasons: list[str] = []

    if not claim.citations:
        return ClaimVerdict(claim=claim, status=UNSUPPORTED, reasons=("uncited",))

    missing = [cid for cid in claim.citations if cid not in tool_outputs]
    if missing:
        reasons.extend(f"missing-tool-call:{cid}" for cid in missing)

    if fact_register is not None:
        for fid in _extract_fact_ids(claim):
            base_id = fid.split("@", 1)[0]
            spec = fact_register.get(base_id)
            if spec is None:
                reasons.append(f"unregistered-fact:{base_id}")
            elif spec.get("status") != "built":
                reasons.append(f"unbuilt-fact:{base_id}")

    now_dt = _parse_iso_utc(now_utc) if now_utc else None
    for cid in claim.citations:
        if cid in tool_outputs:
            reasons.extend(_check_snapshot_freshness(cid, tool_outputs[cid], now_dt, max_snapshot_age_days))

    if reasons:
        return ClaimVerdict(claim=claim, status=UNSUPPORTED, reasons=tuple(reasons))

    # Inference claims (value is None) cannot be settled by code alone and wait for the step 4 model verifier.
    if claim.value is None:
        return ClaimVerdict(
            claim=claim,
            status=UNCHECKED,
            reasons=("inference-needs-verifier",),
            matched_citations=claim.citations,
        )

    matched: list[str] = []
    mismatch_reasons: list[str] = []
    for cid in claim.citations:
        ok, err = _value_matches_output(claim.value, claim.unit, tool_outputs[cid])
        if ok:
            matched.append(cid)
        elif err and err not in mismatch_reasons:
            mismatch_reasons.append(err)

    if matched and "unit-mismatch" not in mismatch_reasons:
        return ClaimVerdict(claim=claim, status=SUPPORTED, matched_citations=tuple(matched))

    return ClaimVerdict(
        claim=claim,
        status=UNSUPPORTED,
        reasons=tuple(mismatch_reasons or ["value-not-in-output"]),
    )


def check_claims(
    claims: Iterable[Claim | dict[str, Any]],
    tool_outputs: dict[str, Any],
    fact_register: dict[str, dict[str, Any]] | None = None,
    *,
    now_utc: str | None = None,
    max_snapshot_age_days: int = 90,
) -> list[ClaimVerdict]:
    """Checks a list of specialist claims in order."""
    return [
        check_claim(
            c,
            tool_outputs,
            fact_register,
            now_utc=now_utc,
            max_snapshot_age_days=max_snapshot_age_days,
        )
        for c in claims
    ]


def check_merged_answer(answer: str, verdicts: Iterable[ClaimVerdict]) -> dict[str, Any]:
    """Section 4a step 5: every sentence in the merged answer that states a fact must carry a citation
    to a `supported` claim, and must not cite an `unsupported` claim."""
    verdict_list = list(verdicts)
    supported_cites: set[str] = set()
    unsupported_cites: set[str] = set()
    for v in verdict_list:
        if v.status == SUPPORTED:
            supported_cites.update(v.claim.citations)
        elif v.status == UNSUPPORTED:
            unsupported_cites.update(v.claim.citations)

    raw_sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", (answer or "").strip()) if s.strip()]
    failing: list[str] = []
    for sentence in raw_sentences:
        # Sentences explicitly marking unconfirmed items ("not confirmed:") are allowed by spec section 4a step 5.
        if re.search(r"\bnot confirmed\b", sentence, re.IGNORECASE):
            continue
        is_factual = bool(FACTUAL_SENTENCE_RE.search(sentence) or BRACKET_CITATION_RE.search(sentence))
        if not is_factual:
            continue
        cited_in_sentence: list[str] = []
        for match in BRACKET_CITATION_RE.finditer(sentence):
            for part in re.split(r"[,;\s]+", match.group(1).strip()):
                if part:
                    cited_in_sentence.append(part)
        if not cited_in_sentence:
            failing.append(sentence)
            continue
        has_supported = any(c in supported_cites for c in cited_in_sentence)
        has_only_unsupported = any(c in unsupported_cites and c not in supported_cites for c in cited_in_sentence)
        if not has_supported or has_only_unsupported:
            failing.append(sentence)

    return {
        "valid": len(failing) == 0,
        "failingSentences": failing,
        "supportedCitations": sorted(supported_cites),
    }


def verify_pins(root: Path, pins_doc: dict[str, Any] | None = None) -> tuple[bool, list[str]]:
    """Pure-stdlib SHA-256 verification of contracts/PINS.json (zero yaml import)."""
    contracts_dir = Path(root) / "contracts"
    if pins_doc is None:
        pins_path = contracts_dir / "PINS.json"
        if not pins_path.is_file():
            return False, ["missing-pins-file"]
        try:
            pins_doc = json.loads(pins_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False, ["invalid-pins-json"]
    if not isinstance(pins_doc, dict):
        return False, ["sot-bundle-hash-mismatch"]

    if "files" in pins_doc and isinstance(pins_doc["files"], dict):
        return _sot.verify_pins(pins_doc, contracts_dir)

    sources = pins_doc.get("sources")
    if not isinstance(sources, dict) or not sources:
        return False, ["sot-bundle-hash-mismatch"]
    merged_files: dict[str, Any] = {}
    for src in sources.values():
        if not isinstance(src, dict) or not isinstance(src.get("files"), dict):
            return False, ["sot-bundle-hash-mismatch"]
        merged_files.update(src["files"])
    return _sot.verify_pins({"files": merged_files}, contracts_dir)


def _load_sot_bundle(root: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    contracts_dir = Path(root) / "contracts"
    index_doc = json.loads((contracts_dir / "index.json").read_text(encoding="utf-8"))
    cloud_envs_doc = json.loads((contracts_dir / "cloud-environments.json").read_text(encoding="utf-8"))
    c26_bindings_doc = json.loads((contracts_dir / "c26-bindings.json").read_text(encoding="utf-8"))
    return index_doc, cloud_envs_doc, c26_bindings_doc


def strip_unsafe_chars(text: Any, *, single_line: bool = False) -> str:
    """Strips ANSI escape sequences, Unicode BiDi controls, and control characters."""
    clean = str(text if text is not None else "")
    clean = _ANSI_ESC_RE.sub("", clean)
    clean = _BIDI_RE.sub("", clean)
    if single_line:
        clean = clean.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        clean = _CTRL_SINGLELINE_RE.sub("", clean)
        clean = " ".join(clean.split())
    else:
        clean = clean.replace("\r\n", "\n").replace("\r", "\n")
        clean = _CTRL_MULTILINE_RE.sub("", clean)
    return clean


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3] + "..."


def validate_approved_url(url: Any) -> str | None:
    """Returns URL string iff https:// allowlisted, traversal-free, userinfo-free, and control-free."""
    if not isinstance(url, str) or not url:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        return None
    if "@" in url or ".." in url or "%2e%2e" in url.lower():
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    if parts.port not in (None, 443):
        return None
    host = parts.hostname.lower()
    path = parts.path or "/"
    if host == "learn.microsoft.com":
        return url if _LEARN_URL_PATH_RE.match(path) else None
    if host == "github.com":
        return url if any(path.startswith(p) for p in _GITHUB_ALLOWLIST_PREFIXES) else None
    if host in _AVD_OPS_HOSTS:
        return url
    return None


def verify_sot_turn(
    turn_input: dict[str, Any] | str | bytes,
    estate_cloud: str,
    root: Path,
    *,
    index_doc: dict[str, Any] | None = None,
    cloud_envs_doc: dict[str, Any] | None = None,
    c26_bindings_doc: dict[str, Any] | None = None,
    pins_doc: dict[str, Any] | None = None,
    store_dir: str | Path | None = None,
    expected_commit: str | None = None,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Runs the pure-stdlib offline SOT verifier against vendored contracts/ with PINS.json checking."""
    if index_doc is None or cloud_envs_doc is None or c26_bindings_doc is None:
        loaded_idx, loaded_ce, loaded_cb = _load_sot_bundle(root)
        index_doc = loaded_idx if index_doc is None else index_doc
        cloud_envs_doc = loaded_ce if cloud_envs_doc is None else cloud_envs_doc
        c26_bindings_doc = loaded_cb if c26_bindings_doc is None else c26_bindings_doc

    bundle_ok, pin_errors = verify_pins(root, pins_doc=pins_doc)
    result = _sot.verify_turn(
        turn_input,
        estate_cloud=estate_cloud,
        index_doc=index_doc,
        cloud_envs_doc=cloud_envs_doc,
        c26_bindings_doc=c26_bindings_doc,
        bundle_dir=None,
        pins_doc=None,
        store_dir=str(store_dir) if store_dir else None,
        expected_commit=expected_commit,
        now_utc=now_utc,
    )
    if not bundle_ok:
        # Re-run per-claim with bundle_hash_ok=False so every claim fails closed deterministically.
        parsed = _sot.parse_bounded_input(
            turn_input if isinstance(turn_input, (bytes, str)) else json.dumps(turn_input)
        )
        verdicts: list[dict[str, Any]] = []
        for idx, claim in enumerate(parsed["claims"], 1):
            v = _sot.verify_claim(
                claim,
                estate_cloud=estate_cloud,
                index_doc=index_doc,
                cloud_envs_doc=cloud_envs_doc,
                c26_bindings_doc=c26_bindings_doc,
                fresh_status=None,
                fresh_err="pin-status-unavailable",
                bundle_hash_ok=False,
            )
            v["claimId"] = f"c-{idx}"
            verdicts.append(v)
        result["bundleHashOk"] = False
        result["pinErrors"] = list(pin_errors)
        result["verdicts"] = verdicts
    return result


def evaluate_turn_claims(
    turn_input: dict[str, Any] | str | bytes,
    estate_cloud: str,
    root: Path,
    *,
    tool_outputs: dict[str, Any] | None = None,
    fact_register: dict[str, dict[str, Any]] | None = None,
    index_doc: dict[str, Any] | None = None,
    cloud_envs_doc: dict[str, Any] | None = None,
    c26_bindings_doc: dict[str, Any] | None = None,
    pins_doc: dict[str, Any] | None = None,
    store_dir: str | Path | None = None,
    expected_commit: str | None = None,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Unified Step 4 evaluator: assigns server-generated claimIds and routes estate measurements
    to check_claim() and SOT claims to verify_sot_claims (runtime-injected cloud, zero free-form trust)."""
    raw_in = turn_input if isinstance(turn_input, (bytes, str)) else json.dumps(turn_input)
    parsed = _sot.parse_bounded_input(raw_in)
    if index_doc is None or cloud_envs_doc is None or c26_bindings_doc is None:
        loaded_idx, loaded_ce, loaded_cb = _load_sot_bundle(root)
        index_doc = loaded_idx if index_doc is None else index_doc
        cloud_envs_doc = loaded_ce if cloud_envs_doc is None else cloud_envs_doc
        c26_bindings_doc = loaded_cb if c26_bindings_doc is None else c26_bindings_doc

    bundle_ok, pin_errors = verify_pins(root, pins_doc=pins_doc)
    fresh_status = None
    fresh_err = "pin-status-unavailable"
    if store_dir and expected_commit:
        fresh_status, fresh_err = _sot.ingest_pin_status.load_trusted_pin_status(
            str(store_dir), expected_commit, index_doc, now_utc=now_utc
        )

    outputs = tool_outputs if tool_outputs is not None else {}
    verdicts: list[dict[str, Any]] = []
    for idx, raw_claim in enumerate(parsed["claims"], 1):
        claim_id = f"c-{idx}"
        claim_type = raw_claim.get("claim_type") or "sot_citation"
        consequence = raw_claim.get("consequence") or "advisory"
        if claim_type == "estate_measurement":
            legacy_v = check_claim(raw_claim, outputs, fact_register, now_utc=now_utc)
            item = {
                "claimId": claim_id,
                "claimType": claim_type,
                "consequence": consequence,
                "verdict": legacy_v.status,
                "reasons": list(legacy_v.reasons),
                "failureCategories": {},
                "deprecatedPointers": {},
                "standingCaveats": [],
                "renderedEvidence": [
                    {
                        "kind": "estate_measurement",
                        "value": legacy_v.claim.value,
                        "unit": legacy_v.claim.unit,
                        "matchedCitations": list(legacy_v.matched_citations),
                    }
                ]
                if legacy_v.status == SUPPORTED
                else [],
                "attachedObservations": [],
            }
        else:
            # Always inject runtime estate_cloud; never trust prompt-supplied cloud field.
            sot_claim = dict(raw_claim)
            sot_claim["cloud"] = estate_cloud
            v = _sot.verify_claim(
                sot_claim,
                estate_cloud=estate_cloud,
                index_doc=index_doc,
                cloud_envs_doc=cloud_envs_doc,
                c26_bindings_doc=c26_bindings_doc,
                fresh_status=fresh_status,
                fresh_err=fresh_err,
                bundle_hash_ok=bundle_ok,
            )
            item = {
                "claimId": claim_id,
                "claimType": claim_type,
                "consequence": consequence,
                **v,
            }
        verdicts.append(item)

    out: dict[str, Any] = {
        "schema": _sot.VERIFIER_SCHEMA,
        "grammarVersion": _sot.GRAMMAR_VERSION,
        "estateCloud": estate_cloud,
        "bundleHashOk": bundle_ok,
        "pinErrors": list(pin_errors),
        "verdicts": verdicts,
    }
    encoded = json.dumps(out, ensure_ascii=True).encode("utf-8")
    if len(encoded) > _sot.MAX_OUTPUT_BYTES:
        raise ValueError(f"rendered output exceeds {_sot.MAX_OUTPUT_BYTES} byte limit")
    return out


def _source_fields(item: dict[str, Any]) -> tuple[str, str]:
    raw_url = item.get("sourceUrl")
    safe_url = validate_approved_url(raw_url)
    if safe_url:
        src_type = strip_unsafe_chars(item.get("sourceType") or "source", single_line=True)
        return safe_url, src_type
    return NO_APPROVED_URL_TEXT, "none"


def render_canonical_evidence_item(item: dict[str, Any]) -> dict[str, Any]:
    """Renders one canonical Step 4 evidence record verbatim with validated URL or explicit fallback."""
    kind = strip_unsafe_chars(item.get("kind") or "sot", single_line=True)
    safe_url, src_type = _source_fields(item)
    if kind == "ref":
        text = strip_unsafe_chars(f"{item.get('id', '')}: {item.get('says', '')}")
    elif kind == "obs":
        verdict = strip_unsafe_chars(item.get("verdict") or "", single_line=True)
        text = strip_unsafe_chars(f"{item.get('id', '')} ({verdict}): {item.get('observed', '')}")
    elif kind == "c26":
        text = strip_unsafe_chars(f"{item.get('id', '')} = {item.get('value')!r}")
    elif kind == "estate_measurement":
        cites = ", ".join(strip_unsafe_chars(c, single_line=True) for c in (item.get("matchedCitations") or []))
        unit = strip_unsafe_chars(item.get("unit") or "", single_line=True)
        suffix = f" {unit}" if unit else ""
        text = strip_unsafe_chars(f"measured value {item.get('value')}{suffix} [{cites}]")
    else:
        text = strip_unsafe_chars(f"{item.get('id', '')}: {item.get('says', item.get('observed', ''))}")
    return {
        "kind": kind,
        "id": strip_unsafe_chars(item.get("id") or "", single_line=True),
        "text": text,
        "pin": strip_unsafe_chars(item.get("pin") or "", single_line=True),
        "sourceUrl": safe_url,
        "sourceType": src_type,
    }


def _render_verdict_block(block_type: str, verdict: dict[str, Any]) -> dict[str, Any]:
    cid = strip_unsafe_chars(verdict.get("claimId") or "", single_line=True)
    status = strip_unsafe_chars(verdict.get("verdict") or UNCHECKED, single_line=True)
    reasons = [strip_unsafe_chars(r, single_line=True) for r in (verdict.get("reasons") or [])]
    caveats = [strip_unsafe_chars(c, single_line=True) for c in (verdict.get("standingCaveats") or [])]
    evidence = [render_canonical_evidence_item(e) for e in (verdict.get("renderedEvidence") or [])]

    if block_type == "claim_summary":
        parts = [e["text"] for e in evidence if e["text"]]
        if caveats:
            parts.append("Caveats: " + "; ".join(caveats))
        summary_text = " | ".join(parts) if parts else f"{cid}: {status}"
        return {
            "type": "claim_summary",
            "claimId": cid,
            "status": status,
            "text": strip_unsafe_chars(summary_text),
            "standingCaveats": caveats,
            "evidence": evidence,
        }

    # unsupported / unchecked blocks carry validated sourceUrl + sourceType or explicit fallback.
    if evidence:
        first_url = evidence[0]["sourceUrl"]
        first_type = evidence[0]["sourceType"]
    else:
        first_url, first_type = NO_APPROVED_URL_TEXT, "none"
    reason_text = ", ".join(reasons) if reasons else status
    return {
        "type": block_type,
        "claimId": cid,
        "status": status,
        "reasons": reasons,
        "text": strip_unsafe_chars(f"{cid} [{status}]: {reason_text}. Source: {first_url}"),
        "sourceUrl": first_url,
        "sourceType": first_type,
        "evidence": evidence,
    }


def format_for_sink(
    rendered_blocks: list[dict[str, Any]],
    verdicts: list[dict[str, Any]],
    *,
    sink: str = "buddy",
) -> dict[str, Any]:
    """Applies per-sink escaping and layout rules at the final rendering boundary."""
    if sink not in ALLOWED_SINKS:
        raise ValueError(f"unsupported sink {sink!r}; expected one of {sorted(ALLOWED_SINKS)}")

    if sink == "buddy":
        out_blocks: list[dict[str, Any]] = []
        for blk in rendered_blocks:
            btype = blk["type"]
            if btype == "transition":
                out_blocks.append({
                    "type": "transition",
                    "heading": _truncate(strip_unsafe_chars(blk["heading"], single_line=True), 120),
                })
                continue
            item = dict(blk)
            item["text"] = _truncate(strip_unsafe_chars(item.get("text", "")), MAX_BUDDY_BLOCK_CHARS)
            if "sourceUrl" in item:
                safe = validate_approved_url(item["sourceUrl"])
                item["sourceUrl"] = safe if safe else NO_APPROVED_URL_TEXT
                if not safe:
                    item["sourceType"] = "none"
            cleaned_ev = []
            for ev in item.get("evidence") or []:
                ev_safe = validate_approved_url(ev.get("sourceUrl"))
                cleaned_ev.append({
                    **ev,
                    "text": _truncate(strip_unsafe_chars(ev.get("text", "")), MAX_BUDDY_BLOCK_CHARS),
                    "sourceUrl": ev_safe if ev_safe else NO_APPROVED_URL_TEXT,
                    "sourceType": ev.get("sourceType", "none") if ev_safe else "none",
                })
            if "evidence" in item:
                item["evidence"] = cleaned_ev
            out_blocks.append(item)
        return {"sink": "buddy", "richTextDisabled": True, "blocks": out_blocks}

    if sink == "approval_card":
        warnings: list[dict[str, Any]] = []
        for v in verdicts:
            status = v.get("verdict")
            reasons = [r for r in (v.get("reasons") or []) if r in _sot.ALL_REASON_CODES or isinstance(r, str)]
            consequence = v.get("consequence") or "advisory"
            needs_warn = (
                status in (UNSUPPORTED, UNCHECKED)
                or "c26-unknown" in reasons
                or ("deprecated-sot-ref" in reasons and consequence in ("write_precondition", "blocking"))
            )
            if needs_warn:
                safe_reasons = [r for r in reasons if r in _sot.ALL_REASON_CODES] or [str(status)]
                msg = f"{v.get('claimId', '')} ({status}): {', '.join(safe_reasons)}"
                warnings.append({
                    "claimId": strip_unsafe_chars(v.get("claimId", ""), single_line=True),
                    "severity": "block" if status == UNSUPPORTED else "warn",
                    "text": _truncate(strip_unsafe_chars(msg, single_line=True), MAX_APPROVAL_WARNING_CHARS),
                })
        return {
            "sink": "approval_card",
            "layout": "fixed-approval-v1",
            "richTextDisabled": True,
            "warnings": warnings,
        }

    # sink in ("log", "cli"): single-line escaped, closed reason-code enum only.
    lines: list[str] = []
    entries: list[dict[str, Any]] = []
    for v in verdicts:
        cid = strip_unsafe_chars(v.get("claimId", ""), single_line=True)
        status = strip_unsafe_chars(v.get("verdict", ""), single_line=True)
        closed_reasons = sorted(r for r in (v.get("reasons") or []) if r in _sot.ALL_REASON_CODES)
        entries.append({"claimId": cid, "status": status, "reasons": closed_reasons})
        line = f"claimId={cid} status={status} reasons={','.join(closed_reasons) or 'none'}"
        lines.append(_truncate(strip_unsafe_chars(line, single_line=True), MAX_LOG_LINE_CHARS))
    return {"sink": sink, "entries": entries, "lines": lines}


def render_deterministic_fallback(
    verdicts: list[dict[str, Any]],
    *,
    sink: str = "buddy",
    fallback_reasons: list[str] | None = None,
) -> dict[str, Any]:
    """Builds the total deterministic fallback directly from Step 4 verdicts (zero model retries)."""
    blocks: list[dict[str, Any]] = []
    supported_vs = [v for v in verdicts if v.get("verdict") in (SUPPORTED, CITATION_VERIFIED)]
    unsupported_vs = [v for v in verdicts if v.get("verdict") == UNSUPPORTED]
    unchecked_vs = [v for v in verdicts if v.get("verdict") == UNCHECKED]

    for v in supported_vs:
        blocks.append(_render_verdict_block("claim_summary", v))
    for v in unsupported_vs:
        blocks.append(_render_verdict_block("unsupported", v))
    for v in unchecked_vs:
        blocks.append(_render_verdict_block("unchecked", v))

    formatted = format_for_sink(blocks, verdicts, sink=sink)
    out = {
        "valid": True,
        "fallbackUsed": True,
        "retries": 0,
        "fallbackReasons": sorted(set(fallback_reasons or ["deterministic-fallback"])),
        **formatted,
    }
    encoded = json.dumps(out, ensure_ascii=True).encode("utf-8")
    if len(encoded) > _sot.MAX_OUTPUT_BYTES:
        raise ValueError(f"rendered output exceeds {_sot.MAX_OUTPUT_BYTES} byte limit")
    return out


def merge_structured_answer(
    coordinator_output: str | bytes | dict[str, Any],
    verdicts: list[dict[str, Any]],
    *,
    sink: str = "buddy",
) -> dict[str, Any]:
    """Validates coordinator structured merge blocks with exact disjoint coverage over Step 4 IDs.
    On any violation or malformed JSON, immediately invokes deterministic fallback with 0 retries."""
    by_id: dict[str, dict[str, Any]] = {}
    for v in verdicts:
        cid = v.get("claimId")
        if isinstance(cid, str) and cid and cid not in by_id:
            by_id[cid] = v

    if isinstance(coordinator_output, (bytes, str)):
        raw = coordinator_output.encode("utf-8") if isinstance(coordinator_output, str) else coordinator_output
        if len(raw) > _sot.MAX_INPUT_BYTES:
            return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=["input-too-large"])
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=["malformed-json"])
    elif isinstance(coordinator_output, dict):
        doc = coordinator_output
    else:
        return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=["malformed-json"])

    if not isinstance(doc, dict) or _sot._json_depth(doc) > _sot.MAX_JSON_DEPTH:
        return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=["invalid-merge-shape"])

    raw_blocks = doc.get("blocks")
    if not isinstance(raw_blocks, list):
        return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=["invalid-merge-shape"])

    reasons: list[str] = []
    seen_ids: set[str] = set()
    transitions = 0
    rendered_blocks: list[dict[str, Any]] = []

    for blk in raw_blocks:
        if not isinstance(blk, dict):
            reasons.append("invalid-block-shape")
            continue
        btype = blk.get("type")
        if btype == "transition":
            transitions += 1
            if transitions > MAX_TRANSITION_BLOCKS:
                reasons.append("too-many-transitions")
                continue
            if set(blk.keys()) != {"type", "heading"} or blk.get("heading") not in ALLOWED_TRANSITIONS:
                reasons.append("disallowed-transition")
                continue
            rendered_blocks.append({"type": "transition", "heading": blk["heading"]})
            continue

        if btype not in ("claim_summary", "unsupported", "unchecked"):
            reasons.append("invalid-block-type")
            continue
        if set(blk.keys()) != {"type", "claimId"}:
            reasons.append("unexpected-block-fields")
            continue
        cid = blk.get("claimId")
        if not isinstance(cid, str) or cid not in by_id:
            reasons.append("unknown-claim-id")
            continue
        if cid in seen_ids:
            reasons.append("duplicate-claim-id")
            continue
        seen_ids.add(cid)

        v = by_id[cid]
        vstatus = v.get("verdict")
        if btype == "claim_summary" and vstatus not in (SUPPORTED, CITATION_VERIFIED):
            reasons.append("reclassified-claim")
            continue
        if btype == "unsupported" and vstatus != UNSUPPORTED:
            reasons.append("reclassified-claim")
            continue
        if btype == "unchecked" and vstatus != UNCHECKED:
            reasons.append("reclassified-claim")
            continue

        rendered_blocks.append(_render_verdict_block(btype, v))

    missing = set(by_id.keys()) - seen_ids
    if missing:
        for mid in sorted(missing):
            ms = by_id[mid].get("verdict")
            if ms == UNSUPPORTED:
                reasons.append("omitted-unsupported")
            elif ms == UNCHECKED:
                reasons.append("omitted-unchecked")
            else:
                reasons.append("omitted-claim")

    if reasons:
        return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=reasons)

    formatted = format_for_sink(rendered_blocks, verdicts, sink=sink)
    out = {
        "valid": True,
        "fallbackUsed": False,
        "retries": 0,
        "fallbackReasons": [],
        **formatted,
    }
    encoded = json.dumps(out, ensure_ascii=True).encode("utf-8")
    if len(encoded) > _sot.MAX_OUTPUT_BYTES:
        return render_deterministic_fallback(verdicts, sink=sink, fallback_reasons=["output-too-large"])
    return out


def _public_sot_id_set(index_doc: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for ref in (index_doc or {}).get("references") or []:
        if not isinstance(ref, dict) or not isinstance(ref.get("id"), str):
            continue
        rid = ref["id"]
        for c in ref.get("claims") or []:
            if isinstance(c, dict) and isinstance(c.get("id"), str):
                ids.add(f"ref:{rid}#{c['id']}")
    for obs in (index_doc or {}).get("observations") or []:
        if isinstance(obs, dict) and isinstance(obs.get("id"), str):
            ids.add(f"obs:{obs['id']}")
    for gap in (index_doc or {}).get("gaps") or []:
        if isinstance(gap, dict) and isinstance(gap.get("id"), str):
            ids.add(f"gap:{gap['id']}")
    return ids


def _scan_forbidden_keys(node: Any, bad: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k in FORBIDDEN_EXPORT_KEYS:
                bad.append(f"forbidden-key:{k}")
            _scan_forbidden_keys(v, bad)
    elif isinstance(node, list):
        for item in node:
            _scan_forbidden_keys(item, bad)


def validate_public_sot_export(payload: Any, index_doc: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validates the closed public export contract (avd-swarm-sot-export/v1) for C8/C7/issues."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return False, ["export-not-object"]
    _scan_forbidden_keys(payload, errors)
    if set(payload.keys()) != {"schema", "items"}:
        errors.append("unexpected-top-level-keys")
    if payload.get("schema") != PUBLIC_EXPORT_SCHEMA:
        errors.append("invalid-export-schema")
    items = payload.get("items")
    if not isinstance(items, list):
        errors.append("invalid-items-list")
        return False, sorted(set(errors))

    public_ids = _public_sot_id_set(index_doc)
    for item in items:
        if not isinstance(item, dict):
            errors.append("invalid-item-shape")
            continue
        if set(item.keys()) != {"id", "reason", "count"}:
            errors.append("unexpected-item-keys")
            continue
        sid = item.get("id")
        reason = item.get("reason")
        count = item.get("count")
        if not isinstance(sid, str) or sid not in public_ids:
            errors.append("non-public-or-unknown-id")
        if not isinstance(reason, str) or reason not in ALLOWED_EXPORT_REASONS:
            errors.append("invalid-reason-code")
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            errors.append("invalid-count")

    return (len(errors) == 0), sorted(set(errors))


def build_public_sot_export(verdicts: Iterable[dict[str, Any]], index_doc: dict[str, Any]) -> dict[str, Any]:
    """Deterministically aggregates verified public avd-assess IDs + closed reason codes only."""
    public_ids = _public_sot_id_set(index_doc)
    counts: dict[tuple[str, str], int] = {}
    for v in verdicts:
        if not isinstance(v, dict):
            continue
        reasons = [r for r in (v.get("reasons") or []) if r in ALLOWED_EXPORT_REASONS]
        if not reasons:
            continue
        v_ids: set[str] = set()
        for ev in v.get("renderedEvidence") or []:
            if isinstance(ev, dict) and isinstance(ev.get("id"), str) and ev["id"] in public_ids:
                v_ids.add(ev["id"])
        for ptr_id in v.get("deprecatedPointers") or {}:
            if isinstance(ptr_id, str) and ptr_id in public_ids:
                v_ids.add(ptr_id)
        for obs_id in v.get("attachedObservations") or []:
            if isinstance(obs_id, str) and obs_id in public_ids:
                v_ids.add(obs_id)
        for sid in sorted(v_ids):
            for r in sorted(set(reasons)):
                counts[(sid, r)] = counts.get((sid, r), 0) + 1

    payload = {
        "schema": PUBLIC_EXPORT_SCHEMA,
        "items": [
            {"id": sid, "reason": r, "count": cnt}
            for (sid, r), cnt in sorted(counts.items())
        ],
    }
    ok, errs = validate_public_sot_export(payload, index_doc)
    if not ok:
        raise ValueError(f"built export failed validation: {errs}")
    return payload
