# avd-swarm runner: 2-tier readiness and sticky provenance enforcement. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""2-tier telemetry readiness evaluator (full vs. wvd-only degraded, Basic/Aux fail-closed)
and sticky Step 2 provenance builder/validator (`schedule` / `alert` cannot be laundered into `avd-buddy` / `user`).

Pure Python stdlib only.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

CORE_WVD_TABLES: tuple[str, ...] = ("WVDConnections", "WVDCheckpoints", "WVDErrors")
FULL_HOST_TABLES: tuple[str, ...] = ("Perf", "Event")
READINESS_TIERS: tuple[str, ...] = ("full", "wvd-only", "unavailable")
STICKY_PROVENANCE_SOURCES: tuple[str, ...] = ("schedule", "alert")
FORBIDDEN_LAUNDER_SOURCES: frozenset[str] = frozenset({"avd-buddy", "buddy", "user", "operator"})


class StickyProvenanceError(ValueError):
    """Raised when an attempt is made to launder sticky schedule/alert provenance into avd-buddy/user."""


def _is_available(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value > 0
    if isinstance(value, Mapping):
        if "available" in value:
            return bool(value["available"])
        if "rows" in value and isinstance(value["rows"], int):
            return value["rows"] > 0
    return False


def _lookup_case_insensitive(mapping: Mapping[str, Any], key: str) -> Any:
    if key in mapping:
        return mapping[key]
    kl = key.lower()
    for mk, mv in mapping.items():
        if str(mk).strip().lower() == kl:
            return mv
    return None


def evaluate_readiness(
    table_availability: Mapping[str, Any],
    table_plans: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate 2-tier telemetry readiness (`full` vs. `wvd-only` degraded) with Basic/Aux fail-closed.

    - Tier 1 (`full`): `WVDConnections`, `WVDCheckpoints`, `WVDErrors`, `Perf`, `Event` on `analytics` plan.
    - Tier 2 (`wvd-only`, degraded): `WVD*` on `analytics` plan, `Perf` or `Event` missing.
    - Missing core `WVD*` -> `unavailable` (`could-not-run`).
    - Any available/target table on `basic`, `aux`, or unknown/unreadable plan fails closed (`refused-basic-or-aux-table`).
    """
    if not isinstance(table_availability, Mapping):
        return {
            "tier": "unavailable",
            "readinessTier": "unavailable",
            "triageOutcome": "could-not-run",
            "reason": "table-availability-unreadable",
            "missingCoreTables": list(CORE_WVD_TABLES),
            "missingHostTables": list(FULL_HOST_TABLES),
            "blockedTables": [],
            "perfAvailable": False,
            "eventAvailable": False,
        }

    if table_plans is not None and not isinstance(table_plans, Mapping):
        return {
            "tier": "unavailable",
            "readinessTier": "unavailable",
            "triageOutcome": "could-not-run",
            "reason": "refused-basic-or-aux-table",
            "missingCoreTables": [],
            "missingHostTables": [],
            "blockedTables": ["*"],
            "perfAvailable": False,
            "eventAvailable": False,
        }

    # Fail closed on any Basic, Aux, or unknown/unreadable table plan.
    if table_plans is not None:
        blocked: list[str] = []
        for tbl_raw, plan_raw in table_plans.items():
            plan = str(plan_raw or "").strip().lower()
            if plan in ("basic", "aux") or plan != "analytics":
                blocked.append(str(tbl_raw))
        # Also verify every available core/host table is declared on analytics plan.
        for tbl in CORE_WVD_TABLES + FULL_HOST_TABLES:
            avail = _is_available(_lookup_case_insensitive(table_availability, tbl))
            if avail:
                p_val = _lookup_case_insensitive(table_plans, tbl)
                if str(p_val or "").strip().lower() != "analytics" and tbl not in blocked:
                    blocked.append(tbl)
        if blocked:
            return {
                "tier": "unavailable",
                "readinessTier": "unavailable",
                "triageOutcome": "could-not-run",
                "reason": "refused-basic-or-aux-table",
                "missingCoreTables": [],
                "missingHostTables": [],
                "blockedTables": sorted(set(blocked)),
                "perfAvailable": False,
                "eventAvailable": False,
            }

    missing_core = [
        tbl for tbl in CORE_WVD_TABLES if not _is_available(_lookup_case_insensitive(table_availability, tbl))
    ]
    perf_ok = _is_available(_lookup_case_insensitive(table_availability, "Perf"))
    event_ok = _is_available(_lookup_case_insensitive(table_availability, "Event"))
    missing_host = [tbl for tbl, ok in (("Perf", perf_ok), ("Event", event_ok)) if not ok]

    if missing_core:
        return {
            "tier": "unavailable",
            "readinessTier": "unavailable",
            "triageOutcome": "could-not-run",
            "reason": "missing-core-wvd-tables",
            "missingCoreTables": missing_core,
            "missingHostTables": missing_host,
            "blockedTables": [],
            "perfAvailable": perf_ok,
            "eventAvailable": event_ok,
        }

    if missing_host:
        return {
            "tier": "wvd-only",
            "readinessTier": "wvd-only",
            "triageOutcome": "degraded",
            "reason": "wvd-only-degraded",
            "missingCoreTables": [],
            "missingHostTables": missing_host,
            "blockedTables": [],
            "perfAvailable": perf_ok,
            "eventAvailable": event_ok,
        }

    return {
        "tier": "full",
        "readinessTier": "full",
        "triageOutcome": "ready",
        "reason": "full-telemetry-ready",
        "missingCoreTables": [],
        "missingHostTables": [],
        "blockedTables": [],
        "perfAvailable": True,
        "eventAvailable": True,
    }


def stamp_sticky_provenance(payload: Mapping[str, Any], source: str) -> dict[str, Any]:
    """Stamp sticky Step 2 unattended provenance (`schedule` or `alert`) and block laundering.

    Enforces `runMode: "read-only"`, `threadStartedBy: source`, `provenance: source`,
    and `findingOnly: True`. Refuses any attempt to overwrite sticky provenance into
    `"avd-buddy"` or `"user"`, or to set `findingOnly: False`.
    """
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a mapping")
    src = str(source or "").strip().lower()
    if src not in STICKY_PROVENANCE_SOURCES:
        raise StickyProvenanceError(
            f"sticky provenance source must be one of {STICKY_PROVENANCE_SOURCES}, cannot stamp {source!r}"
        )

    for key in ("threadStartedBy", "provenance", "source"):
        existing = payload.get(key)
        if existing is not None:
            ex_norm = str(existing).strip().lower()
            if ex_norm in FORBIDDEN_LAUNDER_SOURCES:
                raise StickyProvenanceError(
                    f"cannot launder sticky provenance via {key}={existing!r}"
                )
            if ex_norm in STICKY_PROVENANCE_SOURCES and ex_norm != src:
                raise StickyProvenanceError(
                    f"cannot overwrite existing sticky provenance {key}={existing!r} with {src!r}"
                )

    if payload.get("findingOnly") is False:
        raise StickyProvenanceError("sticky unattended findings must keep findingOnly=True")

    existing_mode = payload.get("runMode")
    if existing_mode is not None and str(existing_mode).strip().lower() != "read-only":
        raise StickyProvenanceError(f"sticky unattended findings require runMode='read-only', got {existing_mode!r}")

    out = dict(payload)
    out["runMode"] = "read-only"
    out["threadStartedBy"] = src
    out["provenance"] = src
    out["findingOnly"] = True
    return out
