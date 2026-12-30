# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Log Analytics REST API v1 pre-query allowlist validation, KQL template rendering, and cap enforcement (ADR 0082)."""

from __future__ import annotations

import hmac
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ALLOWED_LA_REST_KEYS: frozenset[str] = frozenset({"query", "timespan", "workspaces"})
MAX_WORKSPACES = 5

_GUID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_UPN_RE = re.compile(
    r"\A[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}\Z"
)
_ALIAS_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
_WORKSPACE_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
_WORKSPACE_ARM_ID_RE = re.compile(
    r"\A/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"/resourcegroups/[A-Za-z0-9._()-]{1,90}"
    r"/providers/microsoft\.operationalinsights/workspaces/[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z",
    re.IGNORECASE,
)
_ISO_DURATION_RE = re.compile(
    r"\AP(?:(?P<weeks>\d+)W|(?:(?P<days>\d+)D)?(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?)\Z"
)
_PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z0-9_]+)\}\}")

_FORBIDDEN_CTRL_RE = re.compile(
    "["
    "\x00-\x1f"
    "\x7f-\x9f"
    "\u00ad"
    "\u034f"
    "\u180e"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\u061c"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)
_KQL_METACHAR_TOKENS: tuple[str, ...] = ("|", ";", "//", "/*", "*/", "'", '"', "\\", "`", "\n", "\r", "\t")
_MONITORING_TRIAGE_DISABLED_VALUES = frozenset({"0", "false", "off"})


class KqlValidationError(ValueError):
    """Raised when KQL parameters, templates, or LA REST v1 request payloads fail allowlist validation."""


def _has_forbidden_control_chars(text: str) -> bool:
    if _FORBIDDEN_CTRL_RE.search(text):
        return True
    return any(unicodedata.category(ch) == "Cf" for ch in text)


def _normalize_strict_param(raw_val: Any, *, field: str) -> str:
    if not isinstance(raw_val, str):
        raise KqlValidationError(f"Parameter {field!r} must be a string.")
    if _has_forbidden_control_chars(raw_val):
        raise KqlValidationError(f"Parameter {field!r} contains forbidden control, bidi, or zero-width characters.")
    norm = unicodedata.normalize("NFKC", raw_val)
    if _has_forbidden_control_chars(norm):
        raise KqlValidationError(f"Parameter {field!r} contains forbidden control, bidi, or zero-width characters after NFKC.")
    if not norm:
        raise KqlValidationError(f"Parameter {field!r} must not be empty.")
    for tok in _KQL_METACHAR_TOKENS:
        if tok in norm:
            raise KqlValidationError(f"Parameter {field!r} contains forbidden KQL metacharacter {tok!r}.")
    return norm


def _is_valid_upn(value: str) -> bool:
    if not _UPN_RE.fullmatch(value):
        return False
    local, _, domain = value.partition("@")
    if not local or not domain or ".." in value:
        return False
    labels = domain.split(".")
    return all(lbl and not lbl.startswith("-") and not lbl.endswith("-") for lbl in labels)


def parse_iso8601_duration_seconds(duration: str) -> int:
    """Parse a bounded ISO 8601 duration (e.g. `PT24H`, `P7D`, `P28D`) into positive integer seconds."""
    if not isinstance(duration, str):
        raise KqlValidationError("timespan must be an ISO 8601 duration string.")
    text = unicodedata.normalize("NFKC", duration).strip()
    if not text or _has_forbidden_control_chars(text):
        raise KqlValidationError(f"Invalid timespan {duration!r}.")
    match = _ISO_DURATION_RE.fullmatch(text)
    if match is None or text in ("P", "PT"):
        raise KqlValidationError(f"Invalid ISO 8601 duration {duration!r}.")
    if "T" in text and not any(match.group(k) is not None for k in ("hours", "minutes", "seconds")):
        raise KqlValidationError(f"Invalid ISO 8601 duration {duration!r}: trailing 'T' without time component.")
    weeks = int(match.group("weeks") or 0)
    days = int(match.group("days") or 0)
    hours = int(match.group("hours") or 0)
    minutes = int(match.group("minutes") or 0)
    seconds = int(match.group("seconds") or 0)
    total = (((weeks * 7 + days) * 24 + hours) * 60 + minutes) * 60 + seconds
    if total <= 0:
        raise KqlValidationError(f"timespan must be greater than zero seconds, got {duration!r}.")
    return total


def validate_kql_params(
    params: Mapping[str, Any] | None,
    entry: Mapping[str, Any],
) -> dict[str, str]:
    """Validate parameterized catalog KQL inputs against `entry['allowedParams']` with strict allowlist regexes."""
    if params is None:
        raw_params: Mapping[str, Any] = {}
    elif isinstance(params, Mapping):
        raw_params = params
    else:
        raise KqlValidationError("KQL params must be a mapping.")

    allowed = entry.get("allowedParams")
    if allowed is None:
        allowed_map: Mapping[str, Any] = {}
    elif isinstance(allowed, Mapping):
        allowed_map = allowed
    else:
        raise KqlValidationError("Catalog entry allowedParams must be a mapping.")

    for key in raw_params:
        if not isinstance(key, str) or key not in allowed_map:
            raise KqlValidationError(f"Undeclared KQL parameter {key!r} (not in allowedParams).")

    for key, spec in allowed_map.items():
        if isinstance(spec, Mapping) and spec.get("required") is True and key not in raw_params:
            raise KqlValidationError(f"Missing required KQL parameter {key!r}.")

    validated: dict[str, str] = {}
    for key, raw_val in raw_params.items():
        norm = _normalize_strict_param(raw_val, field=key)
        spec = allowed_map.get(key)
        declared_type = str(spec.get("type") or "").strip().lower() if isinstance(spec, Mapping) else ""
        if not declared_type:
            if key == "CorrelationId":
                declared_type = "guid"
            elif key == "UserPrincipalName":
                declared_type = "upn"
            elif key == "UserAlias":
                declared_type = "alias"

        if declared_type == "guid":
            if not _GUID_RE.fullmatch(norm):
                raise KqlValidationError(f"Parameter {key!r} must be a canonical GUID.")
            validated[key] = norm.lower()
        elif declared_type == "upn":
            if not _is_valid_upn(norm):
                raise KqlValidationError(f"Parameter {key!r} failed strict UPN allowlist.")
            validated[key] = norm
        elif declared_type == "alias":
            if not _ALIAS_RE.fullmatch(norm):
                raise KqlValidationError(f"Parameter {key!r} failed strict user-alias allowlist.")
            validated[key] = norm
        elif declared_type == "upn_or_alias":
            if not (_is_valid_upn(norm) or _ALIAS_RE.fullmatch(norm)):
                raise KqlValidationError(f"Parameter {key!r} failed strict UPN/alias allowlist.")
            validated[key] = norm
        else:
            raise KqlValidationError(f"Parameter {key!r} has unsupported parameter type {declared_type!r}.")
    return validated


def encode_kql_string_literal(value: str) -> str:
    """Defense-in-depth KQL single-quoted string-literal encoder."""
    if not isinstance(value, str):
        raise KqlValidationError("KQL string literal value must be a string.")
    norm = unicodedata.normalize("NFKC", value)
    if "\x00" in norm:
        raise KqlValidationError("KQL string literal must not contain NUL bytes.")
    for ch in norm:
        code = ord(ch)
        if ch in ("\n", "\r", "\t"):
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) == "Cf" or 0xE0000 <= code <= 0xE007F:
            raise KqlValidationError("KQL string literal contains forbidden control, bidi, or zero-width characters.")

    escaped = (
        norm.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f"'{escaped}'"


def render_catalog_kql(
    entry: Mapping[str, Any],
    kql_text: str,
    params: Mapping[str, Any] | None = None,
) -> str:
    """Render a catalog KQL template solely from validated parameters (inline KQL is never accepted)."""
    if not isinstance(entry, Mapping):
        raise KqlValidationError("Catalog entry must be a mapping.")
    for req_field in ("id", "file", "tablePlan", "maxTimespan", "rowCap", "maxScanGb"):
        if req_field not in entry or entry[req_field] in (None, ""):
            raise KqlValidationError(f"Catalog entry missing required metadata {req_field!r}.")
    if not isinstance(kql_text, str) or not kql_text.strip():
        raise KqlValidationError("Catalog KQL template text must be a non-empty string.")

    validated = validate_kql_params(params, entry)
    allowed = entry.get("allowedParams")
    allowed_keys = set(allowed.keys()) if isinstance(allowed, Mapping) else set()

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in allowed_keys:
            raise KqlValidationError(f"Template placeholder {{{{{name}}}}} is not declared in allowedParams.")
        return encode_kql_string_literal(validated.get(name, ""))

    rendered = _PLACEHOLDER_RE.sub(_replace, kql_text)
    if "{{" in rendered or "}}" in rendered:
        raise KqlValidationError("Rendered KQL template contains unrendered or malformed placeholder braces.")
    return rendered


def _validate_workspace_id(raw_ws: Any) -> str:
    if not isinstance(raw_ws, str):
        raise KqlValidationError("Each workspace entry must be a string.")
    if _has_forbidden_control_chars(raw_ws):
        raise KqlValidationError("Workspace identifier contains forbidden control, bidi, or zero-width characters.")
    ws = unicodedata.normalize("NFKC", raw_ws).strip()
    if not ws or any(tok in ws for tok in _KQL_METACHAR_TOKENS) or ".." in ws or any(c.isspace() for c in ws):
        raise KqlValidationError(f"Invalid workspace identifier {raw_ws!r}.")
    if _GUID_RE.fullmatch(ws):
        return ws.lower()
    if _WORKSPACE_SLUG_RE.fullmatch(ws) or _WORKSPACE_ARM_ID_RE.fullmatch(ws):
        return ws
    raise KqlValidationError(f"Workspace identifier {raw_ws!r} failed allowlist format.")


def validate_la_rest_request(
    payload: Mapping[str, Any],
    entry: Mapping[str, Any],
    kql_text: str | None = None,
    params: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a Log Analytics REST API v1 request body before submission."""
    if not isinstance(payload, Mapping):
        raise KqlValidationError("LA REST v1 payload must be a JSON object.")

    keys = set(payload.keys())
    extra_keys = keys - ALLOWED_LA_REST_KEYS
    if extra_keys:
        raise KqlValidationError(f"Disallowed LA REST v1 keys: {sorted(extra_keys)!r}.")
    missing_keys = ALLOWED_LA_REST_KEYS - keys
    if missing_keys:
        raise KqlValidationError(f"Missing required LA REST v1 keys: {sorted(missing_keys)!r}.")

    timespan_raw = payload.get("timespan")
    req_seconds = parse_iso8601_duration_seconds(timespan_raw)  # type: ignore[arg-type]
    max_seconds = parse_iso8601_duration_seconds(str(entry.get("maxTimespan") or ""))
    if req_seconds > max_seconds:
        raise KqlValidationError(
            f"Requested timespan {timespan_raw!r} exceeds catalog maxTimespan {entry.get('maxTimespan')!r}."
        )

    workspaces_raw = payload.get("workspaces")
    if not isinstance(workspaces_raw, (list, tuple)) or not (1 <= len(workspaces_raw) <= MAX_WORKSPACES):
        raise KqlValidationError(f"workspaces must be a list of 1..{MAX_WORKSPACES} workspace identifiers.")
    workspaces = [_validate_workspace_id(w) for w in workspaces_raw]

    template_text = kql_text
    if template_text is None:
        rel_file = str(entry.get("file") or "").strip()
        if not rel_file or "/" in rel_file or "\\" in rel_file or ".." in rel_file:
            raise KqlValidationError(f"Invalid catalog KQL filename {rel_file!r}.")
        catalog_path = Path(__file__).resolve().parents[2] / "catalog" / "kql" / rel_file
        if not catalog_path.is_file():
            raise KqlValidationError(f"Catalog KQL file not found: {catalog_path.name}.")
        template_text = catalog_path.read_text(encoding="utf-8")

    expected_query = render_catalog_kql(entry, template_text, params=params)
    submitted_query = payload.get("query")
    if not isinstance(submitted_query, str) or not submitted_query.strip():
        raise KqlValidationError("LA REST v1 'query' must be a non-empty string.")
    if not hmac.compare_digest(submitted_query.strip().encode("utf-8"), expected_query.strip().encode("utf-8")):
        raise KqlValidationError("LA REST v1 'query' does not match the rendered catalog KQL template (inline KQL refused).")

    return {
        "query": expected_query,
        "timespan": unicodedata.normalize("NFKC", str(timespan_raw)).strip(),
        "workspaces": workspaces,
    }


def enforce_query_caps(
    rows: Sequence[Any],
    *,
    row_cap: int,
    timed_out: bool = False,
    scan_gb: float | None = None,
    max_scan_gb: float | None = None,
) -> tuple[list[Any], bool]:
    """Enforce rowCap, timeout, and maxScanGb bounds, returning `(sliced_rows, truncated)`."""
    if isinstance(row_cap, bool) or not isinstance(row_cap, int) or row_cap <= 0:
        raise KqlValidationError(f"row_cap must be a positive integer, got {row_cap!r}.")
    if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence):
        raise KqlValidationError("rows must be a sequence.")

    rows_list = list(rows)
    over_rows = len(rows_list) > row_cap
    over_scan = False
    if scan_gb is not None and max_scan_gb is not None:
        if isinstance(scan_gb, bool) or isinstance(max_scan_gb, bool):
            raise KqlValidationError("scan_gb and max_scan_gb must be numeric.")
        over_scan = float(scan_gb) > float(max_scan_gb)
    truncated = bool(over_rows or timed_out or over_scan)
    return rows_list[:row_cap], truncated


def check_table_plan_allowed(
    entry: Mapping[str, Any],
    workspace_tables: Mapping[str, Any] | None = None,
    *,
    metered_explicit: bool = False,
) -> tuple[bool, str]:
    """Fail closed against Basic/Aux or unknown/unreadable workspace table plans unless `metered_explicit=True`."""
    if not isinstance(entry, Mapping):
        return False, "catalog entry invalid (fail closed)"
    plan = str(entry.get("tablePlan") or "").strip().lower()
    if plan not in ("analytics", "basic", "aux"):
        return False, f"tablePlan {plan!r} unknown or missing (fail closed)"
    if plan != "analytics" and not metered_explicit:
        return False, f"tablePlan {plan!r} refused on standard query; requires avd_evidence_query_metered (fail closed)"

    tables = entry.get("tables")
    if not isinstance(tables, (list, tuple)) or not tables:
        return False, "catalog entry missing tables list (fail closed)"

    if workspace_tables is not None:
        if not isinstance(workspace_tables, Mapping):
            return False, "workspace table metadata unreadable (fail closed)"
        ws_lower = {str(k).strip().lower(): v for k, v in workspace_tables.items() if isinstance(k, str)}
        for tbl in tables:
            tkey = str(tbl).strip().lower()
            if tkey not in ws_lower or ws_lower[tkey] is None:
                return False, f"workspace table {tbl!r} plan missing or unknown (fail closed)"
            ws_plan = str(ws_lower[tkey]).strip().lower()
            if ws_plan == "analytics":
                continue
            if ws_plan in ("basic", "aux"):
                if not metered_explicit:
                    return False, f"workspace table {tbl!r} is on {ws_plan} plan (fail closed)"
                continue
            return False, f"workspace table {tbl!r} has unknown/unreadable plan {ws_plan!r} (fail closed)"

    return True, ("metered-explicit" if metered_explicit and plan in ("basic", "aux") else "analytics-allowed")


def is_monitoring_triage_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return False when `AVD_MONITORING_TRIAGE` is explicitly disabled (`0`, `false`, `off`)."""
    source = env if env is not None else os.environ
    raw = source.get("AVD_MONITORING_TRIAGE")
    if raw is None:
        return True
    return str(raw).strip().lower() not in _MONITORING_TRIAGE_DISABLED_VALUES
