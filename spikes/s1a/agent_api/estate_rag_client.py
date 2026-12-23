# avd-swarm S1a spike agent API: C36 Estate RAG fail-open MCP client. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Fail-open stdlib client for the locked redacted-only C36 Estate RAG stdio MCP server.

Implements the 5 typed read-only C36 operations (`search_knowledge`, `query_estate`,
`explain_entity`, `diff_snapshots`, `check_index`) with:
  - Client-side refusal of `privacy_mode`, `include_proposed`, or any unexpected argument.
  - Cumulative session call and UTF-8 response byte budgets.
  - Strict C36 envelope validation (`avd-estate-index-response/v1`, major version 1,
    `trust == "data-not-instructions"`, `privacyMode == "redacted"`).
  - Fail-open classification across all 7 states:
    `absent`, `valid`, `stale`, `corrupt`, `incompatible-v2`, `timed-out`, `degraded`.
  - Live ARG/KQL drill-down enforcement helper (`Analytics` tier only, <= 7d lookback).
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
from collections.abc import Callable
from typing import Any

ESTATE_RAG_SCHEMA = "avd-estate-index-response/v1"
ESTATE_RAG_TRUST = "data-not-instructions"
ESTATE_RAG_PRIVACY_MODE = "redacted"
ESTATE_RAG_PROTOCOL_VERSION = "2024-11-05"

ESTATE_RAG_OPS: tuple[str, ...] = (
    "search_knowledge",
    "query_estate",
    "explain_entity",
    "diff_snapshots",
    "check_index",
)

ALLOWED_ARGS: dict[str, frozenset[str]] = {
    "search_knowledge": frozenset({"query", "scopes", "limit", "snapshot_id"}),
    "query_estate": frozenset({"view", "filters", "limit", "offset", "snapshot_id"}),
    "explain_entity": frozenset({"entity_id", "section", "section_limit", "offset", "snapshot_id"}),
    "diff_snapshots": frozenset({
        "base_snapshot_id",
        "target_snapshot_id",
        "restrict_to_common_scope",
        "limit",
        "offset",
    }),
    "check_index": frozenset({"max_age_hours"}),
}

REQUIRED_ARGS: dict[str, tuple[str, ...]] = {
    "search_knowledge": ("query", "scopes"),
    "query_estate": ("view",),
    "explain_entity": ("entity_id",),
    "diff_snapshots": ("base_snapshot_id", "target_snapshot_id"),
    "check_index": (),
}

FORBIDDEN_ESCALATION_ARGS = frozenset({"privacy_mode", "include_proposed"})

FAIL_OPEN_STATES: tuple[str, ...] = (
    "absent",
    "valid",
    "stale",
    "corrupt",
    "incompatible-v2",
    "timed-out",
    "degraded",
)

DEFAULT_MAX_CALLS = 20
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024
DEFAULT_TIMEOUT_S = 5.0
DEFAULT_MAX_AGE_HOURS = 24.0
MAX_LOOKBACK_DAYS = 7


class EstateRagError(ValueError):
    """Raised when caller arguments violate C36 read-only boundaries or session budgets."""


def validate_estate_rag_args(operation: str, arguments: Any) -> dict[str, Any]:
    """Validate operation name and arguments; reject escalation and unexpected keys."""
    if operation not in ALLOWED_ARGS:
        raise EstateRagError(f"Unsupported C36 Estate RAG operation: {operation}")
    if arguments is None:
        args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = dict(arguments)
    else:
        raise EstateRagError(f"C36 operation '{operation}' arguments must be a JSON object")

    escalation = sorted(set(args.keys()) & FORBIDDEN_ESCALATION_ARGS)
    if escalation:
        raise EstateRagError(
            f"C36 client is locked to redacted-only mode; forbidden argument(s): {', '.join(escalation)}"
        )

    extra = sorted(set(args.keys()) - ALLOWED_ARGS[operation])
    if extra:
        raise EstateRagError(
            f"C36 operation '{operation}' rejected unexpected argument(s): {', '.join(extra)}"
        )

    missing = [key for key in REQUIRED_ARGS[operation] if key not in args or args[key] is None]
    if missing:
        raise EstateRagError(
            f"C36 operation '{operation}' missing required argument(s): {', '.join(missing)}"
        )

    return args


def _fail_open_result(
    state: str,
    *,
    available: bool = False,
    envelope: dict[str, Any] | None = None,
    warning: str | None = None,
) -> dict[str, Any]:
    return {
        "available": available,
        "state": state,
        "trust": ESTATE_RAG_TRUST,
        "envelope": envelope,
        "warning": warning,
    }


def _parse_utc_timestamp(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _classify_error_code(error_code: Any) -> str:
    code = str(error_code or "").upper()
    if code in {"STALE", "INDEX_STALE"}:
        return "stale"
    if code in {"NOT_FOUND", "INDEX_MISSING", "ABSENT"}:
        return "absent"
    if code in {"SCHEMA_MISMATCH", "VERSION_MISMATCH", "INCOMPATIBLE_VERSION", "INCOMPATIBLE_SCHEMA"}:
        return "incompatible-v2"
    if code in {"TIMEOUT", "TIMED_OUT", "DEADLINE_EXCEEDED"}:
        return "timed-out"
    if code in {"CORRUPT", "INTEGRITY_FAILED", "SENTINEL_FAILED", "TAMPERED"}:
        return "corrupt"
    return "degraded"


def _classify_envelope(
    envelope: Any,
    *,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        return _fail_open_result("corrupt", warning="C36 response is not a JSON object.")

    schema = envelope.get("schema")
    version = envelope.get("schemaVersion")
    if schema != ESTATE_RAG_SCHEMA:
        if isinstance(schema, str) and schema.startswith("avd-estate-index-response/v"):
            return _fail_open_result(
                "incompatible-v2",
                warning=f"Unsupported C36 response schema '{schema}' (expected '{ESTATE_RAG_SCHEMA}').",
            )
        return _fail_open_result("corrupt", warning="Missing or invalid C36 response schema.")

    if not isinstance(version, str) or not version.strip():
        return _fail_open_result("corrupt", warning="Missing or invalid C36 schemaVersion.")

    major = version.split(".", 1)[0]
    if major != "1":
        return _fail_open_result(
            "incompatible-v2",
            warning=f"Unsupported C36 schemaVersion '{version}' (expected major version 1).",
        )

    if envelope.get("trust") != ESTATE_RAG_TRUST:
        return _fail_open_result("corrupt", warning="C36 envelope missing trust='data-not-instructions'.")

    if envelope.get("privacyMode") != ESTATE_RAG_PRIVACY_MODE:
        return _fail_open_result("corrupt", warning="C36 envelope is not locked to privacyMode='redacted'.")

    status = envelope.get("status")
    if status == "error":
        state = _classify_error_code(envelope.get("errorCode"))
        return _fail_open_result(
            state,
            available=False,
            envelope=envelope,
            warning=f"C36 returned error status ({envelope.get('errorCode') or 'unknown'}).",
        )

    if status not in {"ok", "partial"}:
        return _fail_open_result("corrupt", warning=f"Invalid C36 envelope status '{status}'.")

    warnings = envelope.get("warnings") if isinstance(envelope.get("warnings"), list) else []
    upper_warnings = [str(w).upper() for w in warnings]
    if any("STALE" in w for w in upper_warnings):
        return _fail_open_result(
            "stale",
            available=True,
            envelope=envelope,
            warning="C36 index reported stale snapshot data.",
        )

    gen_dt = _parse_utc_timestamp(envelope.get("generatedUtc"))
    if gen_dt is not None and max_age_hours > 0:
        ref_now = now_utc if now_utc is not None else dt.datetime.now(dt.timezone.utc)
        age_hours = (ref_now - gen_dt).total_seconds() / 3600.0
        if age_hours > max_age_hours:
            return _fail_open_result(
                "stale",
                available=True,
                envelope=envelope,
                warning=f"C36 snapshot age ({age_hours:.1f}h) exceeds max_age_hours ({max_age_hours:.1f}h).",
            )

    if status == "partial" or bool(warnings):
        return _fail_open_result(
            "degraded",
            available=True,
            envelope=envelope,
            warning="C36 index returned partial or warned results.",
        )

    return _fail_open_result("valid", available=True, envelope=envelope, warning=None)


class EstateRagClient:
    """Bounded, fail-open client for the locked redacted-only C36 stdio MCP server."""

    def __init__(
        self,
        *,
        command: list[str] | None = None,
        transport: Callable[[str, dict[str, Any]], Any] | None = None,
        max_calls: int = DEFAULT_MAX_CALLS,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
        now_fn: Callable[[], dt.datetime] | None = None,
    ) -> None:
        self.command = list(command) if command else None
        self.transport = transport
        self.max_calls = max_calls
        self.max_total_bytes = max_total_bytes
        self.timeout_s = timeout_s
        self.max_age_hours = max_age_hours
        self._now_fn = now_fn
        self.call_count = 0
        self.total_bytes = 0

    def _invoke_stdio(self, operation: str, arguments: dict[str, Any]) -> Any:
        assert self.command is not None
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": ESTATE_RAG_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "avd-swarm-estate-rag", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": operation, "arguments": arguments},
            },
        ]
        stdin_payload = "".join(json.dumps(m, ensure_ascii=True) + "\n" for m in messages)
        proc = subprocess.run(
            self.command,
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=self.timeout_s,
            check=False,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            raise RuntimeError(f"C36 MCP exited with code {proc.returncode}")

        call_resp: dict[str, Any] | None = None
        for line in proc.stdout.splitlines():
            raw = line.strip()
            if not raw:
                continue
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("id") == 2:
                call_resp = parsed
                break

        if call_resp is None:
            raise ValueError("C36 MCP did not return a JSON-RPC response for tools/call.")
        if "error" in call_resp:
            raise RuntimeError(str(call_resp["error"].get("message", "C36 MCP JSON-RPC error")))

        content = (call_resp.get("result") or {}).get("content") or []
        if not content or not isinstance(content[0], dict) or "text" not in content[0]:
            raise ValueError("C36 MCP tools/call result missing text content.")
        return json.loads(content[0]["text"])

    def call(self, operation: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute one validated C36 operation and return a fail-open result dict."""
        clean_args = validate_estate_rag_args(operation, arguments)

        if self.call_count >= self.max_calls:
            raise EstateRagError(
                f"C36 session call budget exceeded ({self.call_count}/{self.max_calls})."
            )
        self.call_count += 1

        if self.transport is None and not self.command:
            return _fail_open_result(
                "absent",
                warning="C36 Estate RAG index is not configured; continuing fail-open.",
            )

        try:
            if self.transport is not None:
                raw_envelope = self.transport(operation, clean_args)
            else:
                raw_envelope = self._invoke_stdio(operation, clean_args)
        except (TimeoutError, subprocess.TimeoutExpired):
            return _fail_open_result(
                "timed-out",
                warning=f"C36 operation '{operation}' timed out after {self.timeout_s:.1f}s.",
            )
        except FileNotFoundError:
            return _fail_open_result(
                "absent",
                warning="C36 Estate RAG executable or index path was not found.",
            )
        except (ValueError, json.JSONDecodeError) as exc:
            return _fail_open_result(
                "corrupt",
                warning=f"C36 response could not be parsed: {exc}",
            )
        except Exception as exc:  # noqa: BLE001 - fail-open boundary must convert transport failures to degraded state
            return _fail_open_result(
                "degraded",
                warning=f"C36 operation '{operation}' failed: {exc}",
            )

        if isinstance(raw_envelope, str):
            try:
                raw_envelope = json.loads(raw_envelope)
            except ValueError as exc:
                return _fail_open_result(
                    "corrupt",
                    warning=f"C36 string response is not valid JSON: {exc}",
                )

        try:
            encoded = json.dumps(raw_envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        except (TypeError, ValueError) as exc:
            return _fail_open_result("corrupt", warning=f"C36 response is not JSON-serializable: {exc}")

        if self.total_bytes + len(encoded) > self.max_total_bytes:
            raise EstateRagError(
                f"C36 session byte budget exceeded ({self.total_bytes + len(encoded)}/{self.max_total_bytes} bytes)."
            )
        self.total_bytes += len(encoded)

        now_utc = self._now_fn() if self._now_fn is not None else None
        return _classify_envelope(raw_envelope, max_age_hours=self.max_age_hours, now_utc=now_utc)


def requires_live_drilldown(
    result: dict[str, Any] | None,
    intended_action: str | None = None,
    *,
    lookback_days: int = MAX_LOOKBACK_DAYS,
    table_tier: str = "Analytics",
) -> dict[str, Any]:
    """Enforce live ARG/KQL re-read before acting on offline, stale, partial, or degraded RAG output."""
    state = (result or {}).get("state", "absent")
    envelope = (result or {}).get("envelope") if isinstance(result, dict) else None
    env_status = envelope.get("status") if isinstance(envelope, dict) else None

    is_clean_valid = state == "valid" and env_status == "ok"
    has_action = bool(intended_action and str(intended_action).strip())
    required = has_action or not is_clean_valid

    if not is_clean_valid:
        reason = f"C36 state is '{state}' (envelope status={env_status}); live ARG/KQL re-read is required."
    elif has_action:
        reason = f"Intended action '{intended_action}' requires budgeted live ARG/KQL verification."
    else:
        reason = "Read-only query answered from valid C36 snapshot."

    tier_ok = table_tier == "Analytics"
    lookback_ok = isinstance(lookback_days, int) and not isinstance(lookback_days, bool) and 1 <= lookback_days <= MAX_LOOKBACK_DAYS
    guard_allowed = tier_ok and lookback_ok

    return {
        "required": required,
        "reason": reason,
        "writeAuthorized": False,
        "guard": {
            "tableTier": "Analytics",
            "requestedTableTier": table_tier,
            "maxLookbackDays": MAX_LOOKBACK_DAYS,
            "lookbackDays": lookback_days,
            "allowed": guard_allowed,
        },
    }
