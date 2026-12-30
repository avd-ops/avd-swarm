# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Local stdio kill-switch enforcement (mcp-server-spec.md section 3).

Mode A (`stdio`) ALWAYS treats the caller as `interactive-harness` (`isPerson: false`).
- `halt-all` or unreadable/invalid flag: refuses ALL Tools, Resources, and Prompts (fail closed).
- `halt-agents`: refuses ALL Tools, Resources, and Prompts (`isPerson: false`).
- `halt-actions`: allows L0 read tools, Resources, and Prompts; refuses `avd_evidence_query_metered`;
  `avd_propose_change` and `avd_propose_playbook_run` return preview only (NOT persisted; `approvable: false`).
- `run`: allows reads, Resources, Prompts, and local non-approvable proposal bundles (`approvable: false` in stdio).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

VALID_POSITIONS = ("run", "halt-actions", "halt-agents", "halt-all")
METERED_QUERY_TOOL = "avd_evidence_query_metered"
PROPOSE_TOOLS = frozenset({"avd_propose_change", "avd_propose_playbook_run"})
MONITORING_TRIAGE_DISABLED_VALUES = frozenset({"0", "false", "off"})
ASYNC_RUN_MODES = frozenset({"schedule", "alert", "async"})


class KillSwitchRefused(PermissionError):
    """Raised when the kill switch blocks an MCP tool, resource, or prompt call."""


def is_monitoring_triage_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return False when `AVD_MONITORING_TRIAGE` is explicitly disabled (`0`, `false`, `off`)."""
    source = env if env is not None else os.environ
    raw = source.get("AVD_MONITORING_TRIAGE")
    if raw is None:
        return True
    return str(raw).lstrip("\ufeff").strip().lower() not in MONITORING_TRIAGE_DISABLED_VALUES


def read_local_switch_position(switch_file: Path | None) -> str:
    """Read the local kill-switch flag file. Defaults to `run` only when no switch file is configured.

    When a switch file IS configured, any missing, unreadable, empty, or unknown value returns `"unreadable"`
    so callers fail closed.
    """
    if switch_file is None:
        return "run"
    try:
        raw = switch_file.read_text(encoding="utf-8").strip().lower()
    except (OSError, UnicodeDecodeError):
        return "unreadable"
    return raw if raw in VALID_POSITIONS else "unreadable"


def enforce_switch(
    position: str,
    *,
    kind: str,
    name: str = "",
    is_person: bool = False,
) -> tuple[bool, bool, str]:
    """Evaluate kill-switch rules for an MCP request.

    Returns `(allowed, preview_only, reason)`.
    - `kind`: `"tool" | "resource" | "prompt"`
    """
    pos = (position or "").strip().lower()
    if pos not in VALID_POSITIONS:
        return False, False, "kill-switch: flag unreadable or invalid; refusing call (fail closed)"
    if pos == "halt-all":
        return False, False, "kill-switch: halt-all refuses all MCP calls"
    if pos == "halt-agents":
        if not is_person:
            return False, False, f"kill-switch: halt-agents refuses interactive-harness {kind} call {name!r} (V1-3)"
        if kind == "tool" and name in PROPOSE_TOOLS:
            return False, False, "kill-switch: halt-agents refuses proposal tools"
    if pos == "halt-actions" and kind == "tool":
        if name == METERED_QUERY_TOOL:
            return False, False, "kill-switch: halt-actions refuses avd_evidence_query_metered"
        if name in PROPOSE_TOOLS:
            return True, True, "halt-actions: preview only (not persisted; approvable: false)"
    return True, False, "ok"


def check_monitoring_triage_gate(
    *,
    switch_file: Path | None = None,
    position: str | None = None,
    env: Mapping[str, str] | None = None,
    is_person: bool = False,
    allow_read_only_card: bool = False,
    single_user: bool = False,
    run_mode: str = "interactive",
) -> tuple[bool, str]:
    """Enforce `AVD_MONITORING_TRIAGE=0`, 4-position fail-closed kill switch, and async single-user denial."""
    if not is_monitoring_triage_enabled(env):
        return False, "monitoring-triage-disabled"

    pos = (
        position.strip().lower()
        if position is not None
        else read_local_switch_position(switch_file)
    )
    if pos not in VALID_POSITIONS:
        return False, "kill-switch: flag unreadable or invalid; refusing call (fail closed)"
    if pos == "halt-all":
        return False, "kill-switch: halt-all refuses monitoring triage"
    if pos == "halt-agents" and not allow_read_only_card:
        return False, "kill-switch: halt-agents refuses monitoring triage dispatch"

    mode_norm = str(run_mode or "interactive").strip().lower()
    if single_user and (mode_norm in ASYNC_RUN_MODES or not is_person):
        return False, "refused-single-user-async"

    return True, "ok"
