"""Canonical rounding, Unicode NFC, RFC 8785 JCS, k-anonymity, and egress guards.

Pure Python 3 standard library only (Guardrail 6).
Implements spec §1.4, §6.1.1, and §6.2.1.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import secrets
import stat
import unicodedata
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path
from typing import Any

MAX_SAFE_INT = (2**53) - 1
MAX_JSON_BYTES = 524288
MAX_JSON_DEPTH = 12
MIN_SALT_BYTES = 16
RESERVED_KEYS = frozenset({"__proto__", "constructor", "prototype"})

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

EXACT_DOLLAR_KEYS = frozenset(
    {
        "currentMonthlyTco",
        "rightsizedMonthlyTco",
        "monthlySavingsUsd",
        "costBreakdown",
        "costModels",
        "estateSummary",
        "breakEvenUsdPerUserMonth",
        "pricedCompleteTotalUsd",
        "partialSubtotalUsd",
        "forStandingLandingZoneMonthlyUsd",
        "dualRunPeakMonthUsd",
        "recurringMonthlyTco",
        "monthlyUsd",
        "annualUsd",
        "costPerGoodUserHour",
        "costPerModeledUserHour",
        "deltaMonthlyUsd",
        "breakEvenPerUnitUsd",
        "monthlyCostUsd",
        "floorDeltaUsd",
        "effectiveHourlyUsd",
        "commitmentHourlyUsd",
        "partialMinActiveCommitmentMonthlyUsd",
        "breakEvenUtilizationPct",
        "forStandingAllocatedInfo",
    }
)
OVERRIDE_DOLLAR_PROSE_RE = re.compile(r"\$\s*\d")
OVERRIDE_DOLLAR_AMOUNT_RE = re.compile(r"[+-]?\$\s*\d[\d,]*(?:\.\d+)?")


class OverrideEgressError(ValueError):
    """Raised when local-only override data or exact override dollars would egress."""


class BoundedJsonError(ValueError):
    """Raised when untrusted JSON violates size, depth, key, or numeric bounds."""


def _to_decimal(val: float | Decimal | str) -> Decimal:
    if isinstance(val, bool):
        raise TypeError("Boolean is not a valid numeric value")
    if isinstance(val, Decimal):
        dec = val
    elif isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError(f"Non-finite float rejected: {val!r}")
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"Float exceeds safe integer range: {val!r}")
        dec = Decimal(str(val))
    elif isinstance(val, int):
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"Integer exceeds safe integer range: {val!r}")
        dec = Decimal(val)
    elif isinstance(val, str):
        try:
            dec = Decimal(val)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid decimal string: {val!r}") from exc
    else:
        raise TypeError(f"Unsupported numeric type: {type(val).__name__}")

    if not dec.is_finite():
        raise ValueError(f"Non-finite decimal rejected: {dec!r}")
    return dec


def round_half_away(val: float | Decimal | str, places: int) -> Decimal:
    """Round using ROUND_HALF_UP (half away from zero — never banker's rounding)."""
    dec = _to_decimal(val)
    quant = Decimal(1) if places == 0 else Decimal(1).scaleb(-places)
    return dec.quantize(quant, rounding=ROUND_HALF_UP)


def round_usd(val: float | Decimal | str) -> float:
    """Round USD amounts to 2 decimal places half away from zero."""
    return float(round_half_away(val, 2))


def round_unit_hour(val: float | Decimal | str) -> float:
    """Round unit-hour rates ($/good-user-hour) to 4 decimal places half away from zero."""
    return float(round_half_away(val, 4))


def to_cents(val: float | Decimal | str) -> int:
    """Convert a USD amount to integer cents using half-away-from-zero rounding."""
    return int(round_half_away(_to_decimal(val) * Decimal(100), 0))


def from_cents(cents: int) -> float:
    """Convert integer cents back to a 2-decimal USD float."""
    if isinstance(cents, bool) or not isinstance(cents, int):
        raise TypeError("cents must be an integer")
    return float(Decimal(cents) / Decimal(100))


def add_usd(*vals: float | Decimal | str) -> float:
    """Add USD amounts via integer cents to eliminate binary float drift."""
    total_cents = sum(to_cents(v) for v in vals)
    return from_cents(total_cents)


def mul_usd(amount: float | Decimal | str, factor: float | Decimal | str) -> float:
    """Multiply a rate/amount by a quantity using Decimal and round half-away to 2 decimals."""
    return round_usd(_to_decimal(amount) * _to_decimal(factor))


def validate_safe_number(val: Any, field: str = "value") -> int | float:
    """Reject bool, NaN, Infinity, -Infinity, and |n| > 2^53 - 1."""
    if isinstance(val, bool):
        raise TypeError(f"{field}: boolean rejected as numeric value")
    if isinstance(val, int):
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"{field}: integer exceeds 2^53 - 1 ({val})")
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError(f"{field}: non-finite number rejected ({val!r})")
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"{field}: float exceeds 2^53 - 1 ({val!r})")
        return val
    raise ValueError(f"{field}: unsupported numeric type {type(val).__name__}")


def validate_tree_numbers(obj: Any, path: str = "$") -> None:
    """Recursively validate all numbers in a JSON-compatible tree."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, (int, float)):
        validate_safe_number(obj, field=path)
        return
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            validate_tree_numbers(item, f"{path}[{idx}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            validate_tree_numbers(v, f"{path}.{k}")
        return
    raise ValueError(f"{path}: unsupported JSON value type {type(obj).__name__}")


def _reject_lone_surrogates(s: str, label: str = "string") -> None:
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise BoundedJsonError(f"Lone UTF-16 surrogate rejected in {label}: U+{cp:04X}")


def normalize_nfc(obj: Any) -> Any:
    """Recursively normalize dict keys/strings to Unicode NFC, rejecting lone surrogates and key collisions."""
    if isinstance(obj, str):
        _reject_lone_surrogates(obj, "string value")
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            raw_k = str(k)
            _reject_lone_surrogates(raw_k, "object key")
            norm_k = unicodedata.normalize("NFC", raw_k)
            if norm_k in out:
                raise BoundedJsonError(f"Post-NFC duplicate JSON object key rejected: {norm_k!r}")
            out[norm_k] = normalize_nfc(v)
        return out
    if isinstance(obj, list):
        return [normalize_nfc(item) for item in obj]
    if isinstance(obj, tuple):
        return [normalize_nfc(item) for item in obj]
    return obj


def _jcs_escape_string(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x09:
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_number(val: float) -> str:
    validate_safe_number(val)
    if isinstance(val, int):
        return str(val)
    if val == 0.0:
        return "0"
    abs_val = abs(val)
    if abs_val.is_integer() and abs_val < 1e21:
        return str(int(val))
    sign = "-" if val < 0 else ""
    if 1e-6 <= abs_val < 1e21:
        # Use Python's shortest round-trip representation formatted without scientific notation.
        s = repr(abs_val)
        if "e" not in s and "E" not in s:
            if "." in s:
                s = s.rstrip("0").rstrip(".")
            return sign + s
        mant_s, exp_s = s.lower().split("e")
        exp = int(exp_s)
        digits = mant_s.replace(".", "")
        dot_pos = mant_s.find(".")
        frac_len = 0 if dot_pos == -1 else len(mant_s) - dot_pos - 1
        shift = exp - frac_len
        if shift >= 0:
            return sign + digits + ("0" * shift)
        split = len(digits) + shift
        if split > 0:
            res = digits[:split] + "." + digits[split:]
            return sign + res.rstrip("0").rstrip(".")
        return sign + "0." + ("0" * (-split)) + digits.rstrip("0")
    s = repr(abs_val)
    if "e" not in s and "E" not in s:
        dec = Decimal(s).normalize()
        s = format(dec, "e")
    mant_s, exp_s = s.lower().split("e")
    if "." in mant_s:
        mant_s = mant_s.rstrip("0").rstrip(".")
    exp = int(exp_s)
    exp_sign = "+" if exp >= 0 else "-"
    return f"{sign}{mant_s}e{exp_sign}{abs(exp)}"


def _jcs_encode(obj: Any) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _jcs_format_number(obj)
    if isinstance(obj, str):
        return _jcs_escape_string(obj)
    if isinstance(obj, list):
        return "[" + ",".join(_jcs_encode(item) for item in obj) + "]"
    if isinstance(obj, dict):
        # RFC 8785 §3.2.3: sort object keys by UTF-16 code units.
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(
            f"{_jcs_escape_string(k)}:{_jcs_encode(v)}" for k, v in items
        ) + "}"
    raise ValueError(f"Unsupported type for JCS serialization: {type(obj).__name__}")


def jcs_dumps(obj: Any) -> bytes:
    """Serialize obj as RFC 8785 JCS canonical UTF-8 bytes (no BOM, LF-clean)."""
    normalized = normalize_nfc(obj)
    validate_tree_numbers(normalized)
    return _jcs_encode(normalized).encode("utf-8")


def compute_plan_fingerprint(plan_dict: dict[str, Any]) -> str:
    """Compute sha256:<64-hex> over visible surviving exported projection of plan_dict."""
    projection = copy.deepcopy(plan_dict)
    projection.pop("planFingerprint", None)
    if isinstance(projection.get("cohorts"), list):
        visible: list[Any] = []
        for cohort in projection["cohorts"]:
            if not isinstance(cohort, dict):
                visible.append(cohort)
                continue
            if cohort.get("_suppressed") or cohort.get("suppressed"):
                continue
            user_count = cohort.get("userCount")
            if (
                isinstance(user_count, (int, float))
                and not isinstance(user_count, bool)
                and user_count < 10
            ):
                continue
            visible.append(cohort)
        projection["cohorts"] = visible
    raw = jcs_dumps(projection)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def apply_k_anonymity_and_complementary_suppression(
    cohorts: list[dict[str, Any]],
    k: int = 10,
) -> tuple[list[dict[str, Any]], bool]:
    """Suppress cohorts with userCount < k and apply complementary suppression.

    Returns (visible_cohorts, has_suppressed_small_cohorts).
    Never returns an integer count of suppressed cohorts.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("k must be a positive integer")

    visible: list[dict[str, Any]] = []
    any_suppressed = False

    for cohort in cohorts:
        raw_count = cohort.get("userCount", cohort.get("user_count"))
        if raw_count is None or isinstance(raw_count, bool) or not isinstance(raw_count, (int, float)):
            # Fail closed: cohort without valid count is suppressed.
            any_suppressed = True
            continue
        if raw_count < k:
            any_suppressed = True
            continue
        visible.append(cohort)

    # Complementary suppression: if removing small cohorts leaves a single remaining
    # cohort derivable by subtraction against an estate total, suppress it too.
    if any_suppressed and len(visible) == 1:
        visible = []

    return visible, any_suppressed


def generate_salted_cohort_id(raw_key: str, salt_bytes: bytes | None = None) -> str:
    """Generate an 8-char lowercase hex pseudonymous cohortId using >= 128-bit salt."""
    if salt_bytes is None:
        salt = secrets.token_bytes(MIN_SALT_BYTES)
    else:
        if not isinstance(salt_bytes, (bytes, bytearray)) or len(salt_bytes) < MIN_SALT_BYTES:
            raise ValueError(f"salt_bytes must be at least {MIN_SALT_BYTES} bytes (128 bits)")
        salt = bytes(salt_bytes)
    payload = salt + b":" + unicodedata.normalize("NFC", raw_key).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:8]


def _scan_for_pii(obj: Any, path: str = "$") -> None:
    if isinstance(obj, str):
        if UUID_RE.search(obj):
            raise ValueError(f"{path}: UUID/GUID forbidden in exported plan")
        if EMAIL_RE.search(obj):
            raise ValueError(f"{path}: email/UPN forbidden in exported plan")
        if IPV4_RE.search(obj):
            raise ValueError(f"{path}: IPv4 address forbidden in exported plan")
        return
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_for_pii(item, f"{path}[{idx}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                if UUID_RE.search(k):
                    raise ValueError(f"{path}.{k}: UUID/GUID key forbidden in exported plan")
                if EMAIL_RE.search(k):
                    raise ValueError(f"{path}.{k}: email/UPN key forbidden in exported plan")
                if IPV4_RE.search(k):
                    raise ValueError(f"{path}.{k}: IPv4 key forbidden in exported plan")
            _scan_for_pii(v, f"{path}.{k}")


def _has_exact_override_dollars(obj: Any) -> bool:
    if isinstance(obj, str):
        return bool(OVERRIDE_DOLLAR_PROSE_RE.search(obj))
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in EXACT_DOLLAR_KEYS and v is not None:
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    return True
                if isinstance(v, (dict, list)) and _contains_numeric_value(v):
                    return True
            if _has_exact_override_dollars(v):
                return True
        return False
    if isinstance(obj, list):
        return any(_has_exact_override_dollars(item) for item in obj)
    return False


def _contains_numeric_value(obj: Any) -> bool:
    if isinstance(obj, bool) or obj is None:
        return False
    if isinstance(obj, (int, float)):
        return True
    if isinstance(obj, dict):
        return any(_contains_numeric_value(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_numeric_value(item) for item in obj)
    return False


def strip_override_dollars(plan: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of plan with override-derived exact dollar fields omitted."""
    cleaned = copy.deepcopy(plan)
    cleaned["exportable"] = False
    cleaned["customOverridesApplied"] = True
    cleaned["pricingBasis"] = "local-override"

    def _strip(obj: Any) -> Any:
        if isinstance(obj, str):
            if OVERRIDE_DOLLAR_PROSE_RE.search(obj):
                scrubbed = OVERRIDE_DOLLAR_AMOUNT_RE.sub("[omitted-override-amount]", obj)
                return OVERRIDE_DOLLAR_PROSE_RE.sub("[omitted-override-amount]", scrubbed)
            return obj
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if k in EXACT_DOLLAR_KEYS or k == "quoteRequiredAlternatives":
                    continue
                if k == "runnerUpSimplicityCallouts":
                    out[k] = []
                    continue
                out[k] = _strip(v)
            return out
        if isinstance(obj, list):
            return [_strip(item) for item in obj]
        return obj

    cleaned = _strip(cleaned)
    cleaned["planFingerprint"] = compute_plan_fingerprint(cleaned)
    return cleaned


def enforce_export_policy(
    plan: dict[str, Any],
    export_mode: str = "public-redacted",
) -> dict[str, Any]:
    """Enforce override-egress and identifier-redaction policy on an exported plan."""
    if export_mode not in ("local-attach", "public-redacted"):
        raise ValueError(f"Unsupported exportMode: {export_mode!r}")

    out = copy.deepcopy(plan)
    out["exportMode"] = export_mode

    if out.get("customOverridesApplied") is True or out.get("exportable") is False:
        out["exportable"] = False
        if export_mode == "public-redacted" and _has_exact_override_dollars(out):
            raise OverrideEgressError(
                "Plan with customOverridesApplied=true or exportable=false cannot export exact "
                "dollar breakdowns in public-redacted mode; use strip_override_dollars() or "
                "recompute on retail-list"
            )

    if export_mode == "public-redacted":
        _scan_for_pii(out)

    return out


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise BoundedJsonError(
                    f"JSON nesting depth exceeds maximum allowed ({max_depth})"
                )
        elif ch in "}]":
            depth -= 1


def assert_no_symlink_ancestors(path: str | Path, *, label: str = "path") -> Path:
    """Reject symlinks on the target path or any existing ancestor BEFORE calling .resolve()."""
    raw_p = Path(os.path.abspath(str(path)))
    for candidate in (raw_p, *raw_p.parents):
        if candidate == candidate.anchor or str(candidate) == candidate.anchor:
            continue
        if candidate.is_symlink() or os.path.islink(str(candidate)):
            raise BoundedJsonError(f"Symlink rejected for {label}: {candidate}")
    return raw_p


def assert_safe_regular_file(path: str | Path, max_bytes: int, *, label: str = "file") -> int:
    """Verify no symlinks, regular file via lstat(), and st_size <= max_bytes BEFORE read_bytes()."""
    raw_p = assert_no_symlink_ancestors(path, label=label)
    try:
        st = raw_p.lstat()
    except OSError as exc:
        raise BoundedJsonError(f"Cannot stat {label} {raw_p}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise BoundedJsonError(f"Non-regular file rejected for {label}: {raw_p}")
    if st.st_size > max_bytes:
        raise BoundedJsonError(
            f"File size {st.st_size} exceeds max_bytes={max_bytes} for {label}: {raw_p}"
        )
    return st.st_size


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        key_l = key.lower()
        if key_l in RESERVED_KEYS or key_l.startswith("ps"):
            raise BoundedJsonError(f"Forbidden key rejected: {key!r}")
        if key in obj:
            raise BoundedJsonError(f"Duplicate JSON object key rejected: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise BoundedJsonError(f"Non-finite JSON constant rejected: {token!r}")


def load_bounded_json(
    path_or_bytes: str | Path | bytes | bytearray,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Safely load untrusted JSON with symlink, byte, depth, duplicate-key, and key-name guards."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        raw = bytes(path_or_bytes)
    else:
        path = Path(path_or_bytes)
        assert_safe_regular_file(path, max_bytes, label=str(path.name or path))
        raw = path.read_bytes()

    if len(raw) > max_bytes:
        raise BoundedJsonError(
            f"JSON payload size {len(raw)} exceeds max_bytes={max_bytes}"
        )
    if raw.startswith(b"\xef\xbb\xbf"):
        raise BoundedJsonError("UTF-8 BOM rejected in JSON payload")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BoundedJsonError(f"Invalid UTF-8 in JSON payload: {exc}") from exc

    _check_json_depth(text, max_depth)

    try:
        data = json.loads(
            text,
            object_pairs_hook=_strict_pairs_hook,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise BoundedJsonError(f"Malformed JSON payload: {exc}") from exc

    validate_tree_numbers(data)
    return data
