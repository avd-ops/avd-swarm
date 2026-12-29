# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Layer 0 read-only workload placement engine wrapper (`avd_workload_model` / `workload-placement/v1`).

Pure Python stdlib wrapper around the vendored `sizing_engine` implementing ADR 0074 Wave 3:
- Pre-parse `rawLfSha256` catalog integrity check with injectable UTC clock.
- Recursive `FORBIDDEN_WORKLOAD_INPUT_KEYS` and smuggling-character rejection.
- Confined `mode: "estate"` reads over fixed filenames only (`c11-facts.json`, `c27-measured-usage.json`,
  `workload-plan.json`) with bounded JSON parsing, positive-equality export checks, Ghost Trap exclusion,
  `k >= 10` + complementary suppression, and `planFingerprint` / `pricingCatalogSha256` verification.
- Unconditional `apply_f4_guard()` on prose strings and `EgressChokepoint.filter_and_scrub()`.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import math
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .confinement import read_confined_bytes
from .contracts import (
    FORBIDDEN_INPUT_KEYS,
    ArtifactSchemaRegistry,
    InputValidationError,
    reject_forbidden_input_keys,
)
from .egress import (
    EgressChokepoint,
    apply_f4_guard,
    exclude_ghost_traps,
    is_ghost_trap_record,
)
from .vendor.sizing_engine.autoscale import DEFAULT_HOURLY_CONCURRENCY_24
from .vendor.sizing_engine.canonical import (
    MAX_JSON_BYTES,
    MAX_JSON_DEPTH,
    BoundedJsonError,
    apply_k_anonymity_and_complementary_suppression,
    compute_plan_fingerprint,
    load_bounded_json,
    normalize_nfc,
)
from .vendor.sizing_engine.placement import build_workload_plan
from .vendor.sizing_engine.pricing import (
    CatalogIntegrityError,
    PricingError,
    verify_and_load_catalog,
)

WORKLOAD_PLACEMENT_SCHEMA = "workload-placement/v1"
_SIZING_ENGINE_DIR = Path(__file__).resolve().parent / "vendor" / "sizing_engine"

VALID_CLOUD_ENVIRONMENTS: tuple[str, ...] = (
    "commercial",
    "gcc",
    "gcch",
    "dod",
    "ussec",
    "usnat",
)
VALID_FOR_PRESETS: tuple[str, ...] = (
    "none",
    "nz_clean",
    "nz_clean_with_jit_dr",
    "ent_std_q3_floor",
    "ent_std_q4_e5",
    "ent_full_q4_e5_anf",
    "nz_leaked",
)
VALID_TARGET_FOCUSES: tuple[str, ...] = ("all", "rightsize", "cost", "place")
VALID_SHIFT_PATTERNS: tuple[str, ...] = ("office", "shifts", "follow-the-sun", "seasonal")
REGION_RE = re.compile(r"\A[a-z0-9]{2,32}\Z")

# Exact 7 use-cases.yaml persona IDs + sizing_cost_engine (6/4/2/1 u/vCPU) priors.
PERSONA_PRIORS: dict[str, dict[str, Any]] = {
    "task-worker": {
        "cpuP95PerUser": 0.1667,
        "memP99PerUser": 1.5,
        "profileP95GiB": 5.0,
    },
    "knowledge-worker": {
        "cpuP95PerUser": 0.25,
        "memP99PerUser": 2.0,
        "profileP95GiB": 10.0,
    },
    "developer": {
        "cpuP95PerUser": 0.50,
        "memP99PerUser": 4.0,
        "profileP95GiB": 20.0,
        "defaultNeedsLocalAdmin": True,
    },
    "graphics-power": {
        "cpuP95PerUser": 1.0,
        "memP99PerUser": 8.0,
        "profileP95GiB": 30.0,
        "defaultGpuRequired": True,
        "vramPerUserGiB": 2.0,
    },
    "contact-center": {
        "cpuP95PerUser": 0.25,
        "memP99PerUser": 2.0,
        "profileP95GiB": 10.0,
    },
    "external-contractor": {
        "cpuP95PerUser": 0.25,
        "memP99PerUser": 2.0,
        "profileP95GiB": 10.0,
        "defaultExternalUsers": True,
    },
    "external-customer": {
        "cpuP95PerUser": 0.25,
        "memP99PerUser": 2.0,
        "profileP95GiB": 5.0,
        "defaultExternalUsers": True,
    },
}
VALID_PERSONA_IDS: tuple[str, ...] = tuple(PERSONA_PRIORS.keys())

_SHIFT_CURVES: dict[str, tuple[float, ...]] = {
    "office": DEFAULT_HOURLY_CONCURRENCY_24,
    "shifts": (
        0.0, 0.0, 0.0, 0.0, 0.0, 0.10, 0.60, 0.85,
        0.90, 0.90, 0.85, 0.85, 0.85, 0.90, 0.90, 0.85,
        0.80, 0.75, 0.70, 0.60, 0.45, 0.20, 0.0, 0.0,
    ),
    "follow-the-sun": (0.65,) * 24,
    "seasonal": DEFAULT_HOURLY_CONCURRENCY_24,
}

# Hard input bans checked recursively at ANY nesting depth BEFORE serialization/execution.
FORBIDDEN_WORKLOAD_INPUT_KEYS: frozenset[str] = FORBIDDEN_INPUT_KEYS | frozenset(
    {
        "schema",
        "overrides",
        "pricingOverrides",
        "avd-pricing-overrides/v1",
        "vmRates",
        "ahbHourly",
        "windowsPaygHourly",
        "deviceCostUsd",
        "accessoriesUsd",
        "supportMonthlyUsd",
        "refreshMonths",
        "diskRates",
        "storageRates",
        "win365Rates",
        "windows365Monthly",
        "hybridAndLocal",
        "azureLocalPhysicalCoreMonthly",
        "azureLocalActiveVcpuMonthly",
        "physicalPcBaseline",
        "licensingDeltaMonthly",
        "exportMode",
        "exportable",
        "customOverridesApplied",
        "pricingBasis",
        "seedRef",
        "writtenCostEstimateCeiling744Ref",
        "vaultDir",
        "dir",
        "tenantId",
        "subscriptionId",
        "path",
        "filePath",
        "file",
        "url",
        "uri",
        "requestedBy",
        "catalogPath",
        "lockPath",
    }
)
_FORBIDDEN_WORKLOAD_KEYS_LOWER: frozenset[str] = frozenset(k.lower() for k in FORBIDDEN_WORKLOAD_INPUT_KEYS)

# Smuggling chars: C0/C1 control, bidi controls, zero-width, BOM, Unicode Tag block.
_SMUGGLING_CHAR_RE = re.compile(
    "["
    "\x00-\x1f"
    "\x7f-\x9f"
    "\u00ad"
    "\u034f"
    "\u061c"
    "\u180e"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)

_PROSE_STRING_KEYS: frozenset[str] = frozenset(
    {
        "reason",
        "rationale",
        "guidance",
        "callout",
        "statusReason",
        "sovereignNotice",
        "aiBudgetNote",
    }
)
_PROSE_LIST_KEYS: frozenset[str] = frozenset(
    {
        "notes",
        "reasons",
        "uxBlockReasons",
        "remediationActions",
        "teardownDependencies",
        "billingResiduals",
    }
)

AI_BUDGET_NOTE_TEXT = (
    "AI token spend caps moved to /budget; this workload placement view models Azure desktop TCO only."
)

_EXACT_ALLOWED_METER_IDS: frozenset[str] = frozenset(
    {
        "windowsPaygHourly",
        "ahbHourly",
        "retain-physical-pc",
        "windows365.enterprise",
        "windows365.flex-dedicated",
        "windows365.flex-shared",
        "windows365.reserve",
        "hybrid.azure-local",
        "hybrid.avd-hybrid",
        "anf.standard",
        "anf.premium",
        "anf.ultra",
        "anf.flexible",
        "backup:not-modeled",
        "automatedHostPool:helperVm",
        "automatedHostPool:managedHsm",
        "automatedHostPool:keepOneOrphanHosts",
    }
)
_ALLOWED_DOTTED_METER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\A(?:windows365\.(?:enterprise|flex-dedicated|flex-shared|reserve))\Z"),
    re.compile(r"\A(?:hybrid\.(?:azure-local|avd-hybrid))\Z"),
    re.compile(r"\A(?:anf\.(?:standard|premium|ultra|flexible))\Z"),
    re.compile(r"\A(?:azure_local|premium_ssd|standard_ssd|fslogix)(?:\.[a-z0-9_-]+)?\Z"),
)


def _is_allowlisted_meter_id(val: Any) -> bool:
    if not isinstance(val, str) or not val:
        return False
    if val in _EXACT_ALLOWED_METER_IDS:
        return True
    return any(pat.match(val) for pat in _ALLOWED_DOTTED_METER_PATTERNS)


def _safe_compute_plan_fingerprint(plan: dict[str, Any], *, context: str = "plan") -> str:
    try:
        return compute_plan_fingerprint(plan)
    except (BoundedJsonError, ValueError, TypeError) as exc:
        raise InputValidationError(f"{context}: invalid plan structure ({exc})") from exc


def workload_placement_enabled() -> bool:
    """Return True unless `AVD_WORKLOAD_PLACEMENT` is explicitly disabled (`0`)."""
    return os.environ.get("AVD_WORKLOAD_PLACEMENT", "1").strip().lower() not in ("0", "false", "off", "no")


def _has_smuggling_or_surrogate(text: str) -> bool:
    if _SMUGGLING_CHAR_RE.search(text):
        return True
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def reject_smuggling_chars(obj: Any, *, path: str = "$") -> None:
    """Recursively reject C0/C1 control, bidi, zero-width, and Unicode-Tag chars in keys and strings."""
    if isinstance(obj, str):
        if _has_smuggling_or_surrogate(obj):
            raise InputValidationError(f"Smuggling or control character rejected at {path}")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise InputValidationError(f"Non-string key rejected at {path}")
            if _has_smuggling_or_surrogate(k):
                raise InputValidationError(f"Smuggling or control character rejected in key at {path}.{k!r}")
            reject_smuggling_chars(v, path=f"{path}.{k}")
        return
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            reject_smuggling_chars(item, path=f"{path}[{idx}]")


def reject_forbidden_workload_inputs(obj: Any, *, path: str = "$") -> None:
    """Recursively reject forbidden workload pricing/override/path/provenance keys at ANY depth."""
    reject_forbidden_input_keys(obj, path=path)
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise InputValidationError(f"Non-string key at {path}")
            if key in FORBIDDEN_WORKLOAD_INPUT_KEYS or key.lower() in _FORBIDDEN_WORKLOAD_KEYS_LOWER:
                raise InputValidationError(
                    f"Forbidden workload input key {key!r} at {path}.{key} (server-owned or override/path field)"
                )
            reject_forbidden_workload_inputs(value, path=f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            reject_forbidden_workload_inputs(item, path=f"{path}[{idx}]")


def load_verified_catalog(
    *,
    workload_clock: Callable[[], datetime] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Verify retail-catalog.lock.json rawLfSha256 pre-parse and enforce injectable UTC clock checks."""
    clock = workload_clock or (lambda: datetime.now(UTC))
    now_dt = clock()
    catalog_path = _SIZING_ENGINE_DIR / "retail-catalog.snapshot.json"
    lock_path = _SIZING_ENGINE_DIR / "retail-catalog.lock.json"
    try:
        catalog = verify_and_load_catalog(
            catalog_path,
            lock_path,
            now_utc=now_dt,
            strict_stale=False,
        )
    except CatalogIntegrityError:
        raise
    except (BoundedJsonError, PricingError, OSError, ValueError) as exc:
        raise CatalogIntegrityError(f"Pricing catalog verification failed: {exc}") from exc
    return catalog, bool(catalog.get("_stalePriceSnapshot", False))


def _apply_f4_to_prose_fields(obj: Any, verdict_phrases: list[str], *, parent_key: str = "") -> Any:
    """Apply F4 verdict-phrase guard strictly to prose string fields without mutating enum/numeric tokens."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in _PROSE_STRING_KEYS and isinstance(v, str):
                out[k] = apply_f4_guard(v, verdict_phrases)
            elif k in _PROSE_LIST_KEYS and isinstance(v, list):
                out[k] = [
                    apply_f4_guard(item, verdict_phrases) if isinstance(item, str) else item
                    for item in v
                ]
            else:
                out[k] = _apply_f4_to_prose_fields(v, verdict_phrases, parent_key=k)
        return out
    if isinstance(obj, list):
        if parent_key in _PROSE_LIST_KEYS:
            return [
                apply_f4_guard(item, verdict_phrases) if isinstance(item, str) else item
                for item in obj
            ]
        return [_apply_f4_to_prose_fields(item, verdict_phrases, parent_key=parent_key) for item in obj]
    return obj


def _extract_ux_and_ri_summaries(
    plan: dict[str, Any],
    *,
    target_focus: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
    cohorts = plan.get("cohorts") if isinstance(plan.get("cohorts"), list) else []
    blocked_count = 0
    reason_set: list[str] = []
    ri_traps: list[dict[str, Any]] = []
    seen_ri: set[tuple[str, str]] = set()

    for idx, cohort in enumerate(cohorts):
        if not isinstance(cohort, dict):
            continue
        cohort_id = str(cohort.get("cohortId") or f"cohort-{idx}")
        cohort_blocked = False
        cohort_reasons: list[str] = []

        cvr = cohort.get("currentVsRightsized")
        if isinstance(cvr, dict) and cvr.get("uxGateBlocked") is True:
            cohort_blocked = True
            for r in cvr.get("uxBlockReasons") or []:
                if isinstance(r, str) and r:
                    cohort_reasons.append(r[:240])

        rec = cohort.get("recommendation") if isinstance(cohort.get("recommendation"), dict) else {}
        primary_id = rec.get("primaryCandidateId")
        cands = cohort.get("candidates") if isinstance(cohort.get("candidates"), list) else []

        if rec.get("rationale") == "deferred-pending-ux-fix":
            cohort_blocked = True

        for cand in cands:
            if not isinstance(cand, dict):
                continue
            cand_id = str(cand.get("candidateId") or "")
            is_primary_or_pareto = (cand_id == primary_id) or bool(cand.get("isParetoOptimal"))

            ux = cand.get("uxGate")
            if isinstance(ux, dict) and ux.get("uxGateBlocked") is True and (cand_id == primary_id or primary_id is None):
                cohort_blocked = True
                for r in ux.get("uxBlockReasons") or []:
                    if isinstance(r, str) and r:
                        cohort_reasons.append(r[:240])

            cm = cand.get("costModels")
            if is_primary_or_pareto and isinstance(cm, dict):
                duty = cm.get("autoscaleDutyCyclePct")
                models = cm.get("models") if isinstance(cm.get("models"), dict) else {}
                for term_key in ("ri1y", "ri3y"):
                    row = models.get(term_key)
                    if (
                        isinstance(row, dict)
                        and row.get("riTrapDetected") is True
                        and isinstance(duty, (int, float))
                        and not isinstance(duty, bool)
                        and isinstance(row.get("breakEvenUtilizationPct"), (int, float))
                        and not isinstance(row.get("breakEvenUtilizationPct"), bool)
                    ):
                        pair = (cohort_id, cand_id)
                        if pair not in seen_ri:
                            seen_ri.add(pair)
                            ri_traps.append(
                                {
                                    "cohortId": cohort_id[:64],
                                    "candidateId": cand_id[:128],
                                    "autoscaleDutyCyclePct": float(duty),
                                    "breakEvenUtilizationPct": float(row["breakEvenUtilizationPct"]),
                                }
                            )
                        break

        if cohort_blocked:
            blocked_count += 1
            for r in cohort_reasons:
                if r not in reason_set:
                    reason_set.append(r)

    ux_summary = {
        "blockedCohortCount": blocked_count,
        "reasons": reason_set,
    }
    ai_budget_note = AI_BUDGET_NOTE_TEXT if target_focus == "cost" else None
    return ux_summary, ri_traps, ai_budget_note


def _empty_fail_closed_plan(
    catalog: dict[str, Any],
    *,
    stale_price_snapshot: bool,
    for_preset: str = "none",
    ahub_eligible_attested: bool = False,
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "schema": "avd-workload-plan/v1",
        "exportMode": "public-redacted",
        "exportable": True,
        "pricingCatalogSha256": str(catalog.get("_catalogSha256") or ("sha256:" + "0" * 64)),
        "pricedAtUtc": str(catalog.get("pricedAtUtc") or "2026-12-28T00:00:00Z"),
        "stalePriceSnapshot": bool(stale_price_snapshot),
        "pricingBasis": "retail-list",
        "customOverridesApplied": False,
        "hasSuppressedSmallCohorts": False,
        "cloudEnvironment": "commercial",
        "region": "centralus",
        "designPhilosophy": {
            "forStandingPreset": for_preset,
            "ahubEligibleAttested": bool(ahub_eligible_attested),
        },
        "inputConfidence": "prior",
        "tcoDisclosure": {
            "includedForPreset": for_preset,
            "includedLicensingLayer": False,
            "includedDualRunLayer": False,
            "includedPhysicalPcBaseline": False,
            "excludedMeters": [],
            "unknownMeters": [],
            "ceilingGateSeparate": True,
            "survivingCohortsOnly": True,
            "forStandingScope": "landing-zone-estate",
        },
        "cohorts": [],
        "estateSummary": {
            "pricedCompleteTotalUsd": None,
            "partialSubtotalUsd": 0.0,
            "unpricedCohortCount": 0,
            "forStandingLandingZoneMonthlyUsd": None,
            "hasQuoteRequiredTargets": False,
            "hasUnknownMeters": True,
        },
    }
    plan["planFingerprint"] = compute_plan_fingerprint(plan)
    return plan


def _map_intake_to_engine(args: dict[str, Any]) -> dict[str, Any]:
    cloud_env = str(args["cloudEnvironment"]).strip().lower()
    region = str(args["region"]).strip().lower()
    if cloud_env not in VALID_CLOUD_ENVIRONMENTS:
        raise InputValidationError(f"Unsupported cloudEnvironment: {cloud_env!r}")
    if not REGION_RE.match(region):
        raise InputValidationError(f"Invalid region: {region!r}")

    for_preset = str(args.get("forPreset") or "none").strip()
    if for_preset not in VALID_FOR_PRESETS:
        raise InputValidationError(f"Unsupported forPreset: {for_preset!r}")
    ahub_attested = bool(args.get("ahubEligibleAttested", False))

    raw_cohorts = args.get("cohorts")
    if not isinstance(raw_cohorts, list) or not (1 <= len(raw_cohorts) <= 10):
        raise InputValidationError("cohorts must be a list of 1..10 cohort objects.")

    mapped_cohorts: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_cohorts):
        if not isinstance(item, dict):
            raise InputValidationError(f"cohorts[{idx}] must be an object.")
        persona_id = str(item.get("personaId") or "").strip()
        if persona_id not in PERSONA_PRIORS:
            raise InputValidationError(f"cohorts[{idx}].personaId invalid: {persona_id!r}")
        prior = PERSONA_PRIORS[persona_id]

        user_count = item.get("userCount")
        if isinstance(user_count, bool) or not isinstance(user_count, int) or not (10 <= user_count <= 1_000_000):
            raise InputValidationError(f"cohorts[{idx}].userCount must be integer 10..1000000.")

        pct = item.get("peakConcurrencyPct")
        if isinstance(pct, bool) or not isinstance(pct, (int, float)) or not math.isfinite(pct) or not (0.05 <= pct <= 1.0):
            raise InputValidationError(f"cohorts[{idx}].peakConcurrencyPct must be in [0.05, 1.0].")

        needs_local_admin = (
            bool(item["needsLocalAdmin"])
            if "needsLocalAdmin" in item
            else bool(prior.get("defaultNeedsLocalAdmin", False))
        )
        strict_1to1 = bool(item.get("strict1to1", False))
        gpu_required = (
            bool(item["gpuRequired"])
            if "gpuRequired" in item
            else bool(prior.get("defaultGpuRequired", False))
        )
        remote_app_only = bool(item.get("remoteAppOnly", False))
        external_users = (
            bool(item["externalUsers"])
            if "externalUsers" in item
            else bool(prior.get("defaultExternalUsers", False))
        )

        if "hourlyConcurrency" in item:
            raw_curve = item["hourlyConcurrency"]
            if not isinstance(raw_curve, list) or len(raw_curve) != 24:
                raise InputValidationError(f"cohorts[{idx}].hourlyConcurrency must have length 24.")
            hourly_curve: list[float] = []
            for h_idx, h_val in enumerate(raw_curve):
                if (
                    isinstance(h_val, bool)
                    or not isinstance(h_val, (int, float))
                    or not math.isfinite(h_val)
                    or not (0.0 <= h_val <= 1.0)
                ):
                    raise InputValidationError(
                        f"cohorts[{idx}].hourlyConcurrency[{h_idx}] must be a finite number in [0.0, 1.0]."
                    )
                hourly_curve.append(float(h_val))
        else:
            shift_pattern = str(item.get("shiftPattern") or "office").strip()
            if shift_pattern not in VALID_SHIFT_PATTERNS:
                raise InputValidationError(f"cohorts[{idx}].shiftPattern invalid: {shift_pattern!r}")
            hourly_curve = list(_SHIFT_CURVES[shift_pattern])

        peak_concurrent = max(1, math.ceil(user_count * float(pct)))
        cohort_dict: dict[str, Any] = {
            "rawId": f"{persona_id}-{idx}",
            "personaId": persona_id,
            "userCount": user_count,
            "peakConcurrentUsers": peak_concurrent,
            "cpuP95PerUser": prior["cpuP95PerUser"],
            "memP99PerUser": prior["memP99PerUser"],
            "profileP95GiB": prior["profileP95GiB"],
            "needsLocalAdmin": needs_local_admin,
            "strict1to1Isolation": strict_1to1,
            "gpuRequired": gpu_required,
            "vramPerUserGiB": prior.get("vramPerUserGiB", 2.0) if gpu_required else 0.0,
            "fullDesktopRequired": not remote_app_only,
            "remoteAppOnly": remote_app_only,
            "externalUserAccessTier": "desktopsAndApps" if external_users else None,
            "hourlyConcurrency": hourly_curve,
        }
        mapped_cohorts.append(cohort_dict)

    return {
        "cloudEnvironment": cloud_env,
        "region": region,
        "inputConfidence": "prior",
        "designPhilosophy": {
            "forStandingPreset": for_preset,
            "ahubEligibleAttested": ahub_attested,
        },
        "cohorts": mapped_cohorts,
    }


def _read_confined_estate_json(vault_dir: Path, filename: str) -> dict[str, Any] | None:
    try:
        raw_bytes = read_confined_bytes(vault_dir, filename, max_bytes=MAX_JSON_BYTES, allow_raw_name=False)
    except FileNotFoundError:
        return None
    try:
        doc = load_bounded_json(raw_bytes, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH)
        reject_smuggling_chars(doc, path=filename)
        normalize_nfc(doc)
    except BoundedJsonError as exc:
        raise InputValidationError(f"Invalid bounded JSON in {filename}: {exc}") from exc
    if not isinstance(doc, dict):
        raise InputValidationError(f"{filename} must be a JSON object.")
    return doc


def _assert_positive_export_checks(doc: dict[str, Any], *, filename: str, require_all: bool) -> None:
    if (require_all or "exportable" in doc) and doc.get("exportable") is not True:
        raise InputValidationError(f"{filename}: non-exportable input rejected (exportable must be true).")
    if (require_all or "exportMode" in doc) and doc.get("exportMode") != "public-redacted":
        raise InputValidationError(f"{filename}: exportMode must be 'public-redacted'.")
    if (require_all or "customOverridesApplied" in doc) and doc.get("customOverridesApplied") is not False:
        raise InputValidationError(f"{filename}: customOverridesApplied must be false.")
    if doc.get("pricingBasis") == "local-override":
        raise InputValidationError(f"{filename}: pricingBasis 'local-override' rejected.")


def _strip_ghost_traps_from_c11(c11: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(c11, dict):
        return None
    out = copy.deepcopy(c11)
    pools = out.get("hostPools")
    if isinstance(pools, dict):
        out["hostPools"] = {
            k: v
            for k, v in pools.items()
            if not is_ghost_trap_record(v) and str(k).strip().lower() != "avd-security-canary"
        }
    elif isinstance(pools, list):
        out["hostPools"] = exclude_ghost_traps(pools)
    return out


def _normalize_precomputed_plan(
    raw_plan: dict[str, Any],
    catalog: dict[str, Any],
    *,
    stale_price_snapshot: bool,
) -> dict[str, Any]:
    if raw_plan.get("schema") != "avd-workload-plan/v1":
        raise InputValidationError("workload-plan.json: schema must be 'avd-workload-plan/v1'.")
    _assert_positive_export_checks(raw_plan, filename="workload-plan.json", require_all=True)

    expected_catalog_sha = str(catalog.get("_catalogSha256") or "")
    actual_catalog_sha = str(raw_plan.get("pricingCatalogSha256") or "")
    if not actual_catalog_sha or not hmac.compare_digest(actual_catalog_sha, expected_catalog_sha):
        raise InputValidationError("workload-plan.json: pricingCatalogSha256 does not match verified catalog.")

    supplied_fp = raw_plan.get("planFingerprint")
    expected_fp = _safe_compute_plan_fingerprint(raw_plan, context="workload-plan.json")
    if not isinstance(supplied_fp, str) or not hmac.compare_digest(supplied_fp, expected_fp):
        raise InputValidationError("workload-plan.json: planFingerprint verification failed.")

    plan = copy.deepcopy(raw_plan)
    raw_cohorts = list(plan.get("cohorts") or [])
    non_canary_cohorts = exclude_ghost_traps(raw_cohorts)
    ghost_removed = len(non_canary_cohorts) != len(raw_cohorts)

    has_user_counts = any(
        isinstance(c, dict) and ("userCount" in c or "user_count" in c)
        for c in non_canary_cohorts
    )
    k_suppressed = False
    if has_user_counts:
        surviving, k_suppressed = apply_k_anonymity_and_complementary_suppression(non_canary_cohorts, k=10)
    else:
        surviving = [
            c for c in non_canary_cohorts
            if not (isinstance(c, dict) and (c.get("_suppressed") or c.get("suppressed")))
        ]
        if len(surviving) != len(non_canary_cohorts):
            k_suppressed = True
            if len(surviving) == 1:
                surviving = []

    persona_remapped = False
    for cohort in surviving:
        if isinstance(cohort, dict) and cohort.get("personaId") == "heavy":
            cohort["personaId"] = "developer"
            persona_remapped = True

    if ghost_removed or k_suppressed or persona_remapped:
        plan["cohorts"] = surviving
        if k_suppressed:
            plan["hasSuppressedSmallCohorts"] = True
        if not surviving and (ghost_removed or k_suppressed):
            summary = plan.get("estateSummary")
            if isinstance(summary, dict):
                summary["pricedCompleteTotalUsd"] = None
                summary["partialSubtotalUsd"] = 0.0
                summary["unpricedCohortCount"] = 0
                summary["forStandingLandingZoneMonthlyUsd"] = None
                summary["hasUnknownMeters"] = True
        plan["planFingerprint"] = _safe_compute_plan_fingerprint(plan, context="workload-plan.json")

    plan["stalePriceSnapshot"] = bool(stale_price_snapshot or plan.get("stalePriceSnapshot", False))
    if stale_price_snapshot and isinstance(plan.get("estateSummary"), dict):
        plan["estateSummary"].pop("writtenCostEstimateCeiling744Ref", None)
    return plan


def _build_intake_from_c11_c27(
    c11: dict[str, Any] | None,
    c27: dict[str, Any] | None,
    *,
    for_preset: str,
    ahub_attested: bool,
) -> dict[str, Any] | None:
    src_env = (c27 or {}).get("cloudEnvironment") or (c11 or {}).get("cloudEnvironment") or "commercial"
    cloud_env = str(src_env).strip().lower()
    if cloud_env not in VALID_CLOUD_ENVIRONMENTS:
        cloud_env = "commercial"

    src_region = (c27 or {}).get("region") or (c11 or {}).get("region") or "centralus"
    region = str(src_region).strip().lower()
    if not REGION_RE.match(region):
        region = "centralus"

    cohorts_out: list[dict[str, Any]] = []
    if c27:
        raw_list = c27.get("cohorts") or c27.get("hostPools") or c27.get("pools") or []
        if isinstance(raw_list, dict):
            raw_items = [{"rawId": k, **v} for k, v in raw_list.items() if isinstance(v, dict)]
        elif isinstance(raw_list, list):
            raw_items = [x for x in raw_list if isinstance(x, dict)]
        else:
            raw_items = []

        gate_obj = c27.get("measurementGate") if isinstance(c27.get("measurementGate"), dict) else {}
        default_gate_passed = gate_obj.get("passed")

        for idx, item in enumerate(exclude_ghost_traps(raw_items)):
            raw_persona = str(item.get("personaId") or "knowledge-worker").strip()
            persona_id = "developer" if raw_persona == "heavy" else raw_persona
            if persona_id not in PERSONA_PRIORS:
                persona_id = "knowledge-worker"
            prior = PERSONA_PRIORS[persona_id]

            uc_raw = item.get("userCount", item.get("user_count"))
            if isinstance(uc_raw, bool) or not isinstance(uc_raw, (int, float)):
                uc = 0
            else:
                uc = int(uc_raw)

            peak_raw = item.get("peakConcurrentUsers")
            if isinstance(peak_raw, (int, float)) and not isinstance(peak_raw, bool) and peak_raw > 0:
                peak_concurrent = int(peak_raw)
            else:
                pct = float(item.get("peakConcurrencyPct", 0.8))
                peak_concurrent = max(1, math.ceil(max(0, uc) * max(0.05, min(1.0, pct))))

            cohort_entry: dict[str, Any] = {
                "rawId": str(item.get("rawId") or item.get("cohortId") or item.get("poolId") or f"estate-{idx}"),
                "personaId": persona_id,
                "userCount": uc,
                "peakConcurrentUsers": peak_concurrent,
                "cpuP95PerUser": float(item.get("cpuP95PerUser", prior["cpuP95PerUser"])),
                "memP99PerUser": float(item.get("memP99PerUser", prior["memP99PerUser"])),
                "profileP95GiB": float(item.get("profileP95GiB", prior["profileP95GiB"])),
                "inputConfidence": "observed",
            }
            for opt_key in (
                "currentPoolId",
                "logonDurationP95Seconds",
                "inputDelayP95Ms",
                "observedHostRamP99Pct",
                "observedHostCpuP95Pct",
                "needsLocalAdmin",
                "strict1to1Isolation",
                "gpuRequired",
                "vramPerUserGiB",
                "hourlyConcurrency",
            ):
                if opt_key in item:
                    cohort_entry[opt_key] = item[opt_key]
            if "measurementGatePassed" in item:
                cohort_entry["measurementGatePassed"] = bool(item["measurementGatePassed"])
            elif default_gate_passed is not None:
                cohort_entry["measurementGatePassed"] = bool(default_gate_passed)
            cohorts_out.append(cohort_entry)
    elif c11 and isinstance(c11.get("hostPools"), dict):
        for pool_id, pool_obj in c11["hostPools"].items():
            if not isinstance(pool_obj, dict) or is_ghost_trap_record(pool_obj):
                continue
            uc_raw = pool_obj.get("userCount")
            if isinstance(uc_raw, bool) or not isinstance(uc_raw, (int, float)):
                continue
            uc = int(uc_raw)
            prior = PERSONA_PRIORS["knowledge-worker"]
            cohorts_out.append(
                {
                    "rawId": str(pool_id),
                    "currentPoolId": str(pool_id),
                    "personaId": "knowledge-worker",
                    "userCount": uc,
                    "peakConcurrentUsers": max(1, math.ceil(max(0, uc) * 0.8)),
                    "cpuP95PerUser": prior["cpuP95PerUser"],
                    "memP99PerUser": prior["memP99PerUser"],
                    "profileP95GiB": prior["profileP95GiB"],
                    "inputConfidence": "prior",
                }
            )

    if not cohorts_out:
        return None

    return {
        "cloudEnvironment": cloud_env,
        "region": region,
        "inputConfidence": "observed" if c27 else "prior",
        "designPhilosophy": {
            "forStandingPreset": for_preset,
            "ahubEligibleAttested": ahub_attested,
        },
        "cohorts": cohorts_out,
    }


def build_workload_placement_envelope(
    args: dict[str, Any],
    *,
    egress: EgressChokepoint,
    schemas: ArtifactSchemaRegistry,
    vault_dir: Path | None = None,
    workload_clock: Callable[[], datetime] | None = None,
    runtime_tier: str = "local",
) -> dict[str, Any]:
    """Validate inputs, verify pricing catalog, run intake/estate placement, scrub, and validate envelope."""
    if not isinstance(args, dict):
        raise InputValidationError("Tool arguments must be a JSON object.")

    reject_forbidden_workload_inputs(args)
    reject_smuggling_chars(args)

    mode = str(args.get("mode") or "").strip()
    if mode not in ("intake", "estate"):
        raise InputValidationError("avd_workload_model: mode must be 'intake' or 'estate'.")

    target_focus = str(args.get("targetFocus") or "all").strip()
    if target_focus not in VALID_TARGET_FOCUSES:
        raise InputValidationError(f"avd_workload_model: invalid targetFocus {target_focus!r}.")

    for_preset = str(args.get("forPreset") or "none").strip()
    if for_preset not in VALID_FOR_PRESETS:
        raise InputValidationError(f"avd_workload_model: invalid forPreset {for_preset!r}.")
    ahub_attested = bool(args.get("ahubEligibleAttested", False))

    if mode == "estate" and "cohorts" in args:
        raise InputValidationError("avd_workload_model: mode='estate' does not accept 'cohorts'.")

    catalog, stale_price_snapshot = load_verified_catalog(workload_clock=workload_clock)

    source_warnings: list[str] = []
    if stale_price_snapshot:
        source_warnings.append("stale-price-snapshot")

    source_status = "stale-price-snapshot" if stale_price_snapshot else "ok"
    provenance: list[dict[str, str]] = []

    if mode == "intake":
        for req_key in ("cloudEnvironment", "region", "cohorts"):
            if req_key not in args:
                raise InputValidationError(f"avd_workload_model: mode='intake' requires {req_key!r}.")
        intake = _map_intake_to_engine(args)
        plan = build_workload_plan(
            intake,
            catalog,
            export_mode="public-redacted",
            k_anonymity=10,
        )
        if stale_price_snapshot and isinstance(plan.get("estateSummary"), dict):
            plan["estateSummary"].pop("writtenCostEstimateCeiling744Ref", None)
        provenance.append(
            {
                "source": "sizing-engine-intake",
                "ref": f"{intake['cloudEnvironment']}:{intake['region']}",
                "sha256Prefix": str(plan.get("planFingerprint", "sha256:" + "0" * 12)).removeprefix("sha256:")[:16],
            }
        )
    else:
        c11_raw = _read_confined_estate_json(vault_dir, "c11-facts.json") if vault_dir else None
        c27_raw = _read_confined_estate_json(vault_dir, "c27-measured-usage.json") if vault_dir else None
        plan_raw = _read_confined_estate_json(vault_dir, "workload-plan.json") if vault_dir else None

        if c11_raw is not None:
            _assert_positive_export_checks(c11_raw, filename="c11-facts.json", require_all=False)
        if c27_raw is not None:
            _assert_positive_export_checks(c27_raw, filename="c27-measured-usage.json", require_all=False)

        c11_clean = _strip_ghost_traps_from_c11(c11_raw)

        if plan_raw is not None:
            plan = _normalize_precomputed_plan(
                plan_raw,
                catalog,
                stale_price_snapshot=stale_price_snapshot,
            )
            provenance.append(
                {
                    "source": "confined-workload-plan",
                    "ref": "workload-plan.json",
                    "sha256Prefix": str(plan.get("planFingerprint", "sha256:" + "0" * 12)).removeprefix("sha256:")[:16],
                }
            )
        elif c11_clean is not None or c27_raw is not None:
            intake_est = _build_intake_from_c11_c27(
                c11_clean,
                c27_raw,
                for_preset=for_preset,
                ahub_attested=ahub_attested,
            )
            if intake_est is None:
                source_status = "missing-estate-telemetry"
                if "missing-estate-telemetry" not in source_warnings:
                    source_warnings.append("missing-estate-telemetry")
                plan = _empty_fail_closed_plan(
                    catalog,
                    stale_price_snapshot=stale_price_snapshot,
                    for_preset=for_preset,
                    ahub_eligible_attested=ahub_attested,
                )
            else:
                plan = build_workload_plan(
                    intake_est,
                    catalog,
                    c11=c11_clean,
                    c27=c27_raw,
                    export_mode="public-redacted",
                    k_anonymity=10,
                )
                if plan.get("hasSuppressedSmallCohorts") is True and not plan.get("cohorts"):
                    summary = plan.get("estateSummary")
                    if isinstance(summary, dict):
                        summary["pricedCompleteTotalUsd"] = None
                        summary["partialSubtotalUsd"] = 0.0
                        summary["forStandingLandingZoneMonthlyUsd"] = None
                        summary["hasUnknownMeters"] = True
                    plan["planFingerprint"] = _safe_compute_plan_fingerprint(plan, context="estate-plan")
                if stale_price_snapshot and isinstance(plan.get("estateSummary"), dict):
                    plan["estateSummary"].pop("writtenCostEstimateCeiling744Ref", None)
                provenance.append(
                    {
                        "source": "confined-estate-telemetry",
                        "ref": "c27-measured-usage.json" if c27_raw else "c11-facts.json",
                        "sha256Prefix": str(plan.get("planFingerprint", "sha256:" + "0" * 12)).removeprefix("sha256:")[:16],
                    }
                )
        else:
            source_status = "missing-estate-telemetry"
            if "missing-estate-telemetry" not in source_warnings:
                source_warnings.append("missing-estate-telemetry")
            plan = _empty_fail_closed_plan(
                catalog,
                stale_price_snapshot=stale_price_snapshot,
                for_preset=for_preset,
                ahub_eligible_attested=ahub_attested,
            )
            provenance.append(
                {
                    "source": "confined-estate-telemetry",
                    "ref": "missing-estate-telemetry",
                    "sha256Prefix": hashlib.sha256(b"missing-estate-telemetry").hexdigest()[:16],
                }
            )

    ux_summary, ri_traps, ai_budget_note = _extract_ux_and_ri_summaries(plan, target_focus=target_focus)
    raw_payload: dict[str, Any] = {
        "mode": mode,
        "sourceStatus": source_status,
        "sourceWarnings": source_warnings,
        "targetFocus": target_focus,
        "plan": plan,
        "uxGateSummary": ux_summary,
        "riTrapCohorts": ri_traps,
        "aiBudgetNote": ai_budget_note,
    }
    return _finalize_placement_envelope(
        raw_payload,
        egress=egress,
        schemas=schemas,
        provenance=provenance,
        runtime_tier=runtime_tier,
        artifact_id=f"art-wp-{str(plan.get('planFingerprint', ''))[-8:] or '00000000'}",
    )


def build_demo_workload_placement(
    egress: EgressChokepoint,
    schemas: ArtifactSchemaRegistry,
    *,
    target_focus: str = "all",
    runtime_tier: str = "demo",
    workload_clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Build deterministic Tier 0 / `?sim=1` / `SAMPLE_APP_DATA` `workload-placement/v1` envelope."""
    focus = target_focus if target_focus in VALID_TARGET_FOCUSES else "all"
    clock = workload_clock or (lambda: datetime(2026, 12, 29, 0, 0, 0, tzinfo=UTC))
    catalog, stale_price_snapshot = load_verified_catalog(workload_clock=clock)

    demo_intake = {
        "cloudEnvironment": "commercial",
        "region": "centralus",
        "inputConfidence": "prior",
        "designPhilosophy": {
            "forStandingPreset": "ent_std_q4_e5",
            "ahubEligibleAttested": False,
        },
        "cohorts": [
            {
                "rawId": "demo-kw",
                "personaId": "knowledge-worker",
                "userCount": 120,
                "peakConcurrentUsers": 96,
                "cpuP95PerUser": 0.25,
                "memP99PerUser": 2.0,
                "profileP95GiB": 10.0,
                "hourlyConcurrency": list(DEFAULT_HOURLY_CONCURRENCY_24),
            },
            {
                "rawId": "demo-dev",
                "personaId": "developer",
                "userCount": 30,
                "peakConcurrentUsers": 27,
                "cpuP95PerUser": 0.50,
                "memP99PerUser": 4.0,
                "profileP95GiB": 20.0,
                "needsLocalAdmin": True,
                "hourlyConcurrency": list(DEFAULT_HOURLY_CONCURRENCY_24),
            },
        ],
    }
    plan = build_workload_plan(
        demo_intake,
        catalog,
        export_mode="public-redacted",
        salt_bytes=b"avd-swarm-demo-salt-v1",
        k_anonymity=10,
    )
    if stale_price_snapshot and isinstance(plan.get("estateSummary"), dict):
        plan["estateSummary"].pop("writtenCostEstimateCeiling744Ref", None)
        plan["planFingerprint"] = _safe_compute_plan_fingerprint(plan, context="demo-plan")
    ux_summary, ri_traps, ai_budget_note = _extract_ux_and_ri_summaries(plan, target_focus=focus)
    raw_payload: dict[str, Any] = {
        "mode": "demo",
        "sourceStatus": "stale-price-snapshot" if stale_price_snapshot else "ok",
        "sourceWarnings": ["stale-price-snapshot"] if stale_price_snapshot else [],
        "targetFocus": focus,
        "plan": plan,
        "uxGateSummary": ux_summary,
        "riTrapCohorts": ri_traps,
        "aiBudgetNote": ai_budget_note,
    }
    provenance = [
        {
            "source": "demo-workload-placement",
            "ref": "commercial:centralus",
            "sha256Prefix": str(plan.get("planFingerprint", "sha256:" + "0" * 12)).removeprefix("sha256:")[:16],
        }
    ]
    return _finalize_placement_envelope(
        raw_payload,
        egress=egress,
        schemas=schemas,
        provenance=provenance,
        runtime_tier=runtime_tier,
        artifact_id="art-wp-demo0001",
    )


def _restore_null_fields(original: Any, scrubbed: Any) -> Any:
    """Preserve explicit JSON null fields that EgressChokepoint.filter_and_scrub omits."""
    if isinstance(original, dict) and isinstance(scrubbed, dict):
        out: dict[str, Any] = {}
        for k, v in original.items():
            if k == "llmEgress":
                continue
            if v is None:
                out[k] = None
            elif k in scrubbed:
                out[k] = _restore_null_fields(v, scrubbed[k])
        return out
    if isinstance(original, list) and isinstance(scrubbed, list):
        non_traps = [item for item in original if not is_ghost_trap_record(item) and not (isinstance(item, dict) and item.get("llmEgress") == "deny")]
        if len(non_traps) == len(scrubbed):
            return [_restore_null_fields(o, s) for o, s in zip(non_traps, scrubbed, strict=True)]
        return scrubbed
    return scrubbed


def _snapshot_allowlisted_meters(payload: dict[str, Any]) -> dict[str, Any]:
    """Capture exact allowlisted catalog meter IDs from structured plan fields before egress scrubbing."""
    plan = payload.get("plan")
    if not isinstance(plan, dict):
        return {}
    snap: dict[str, Any] = {}
    disc = plan.get("tcoDisclosure")
    if isinstance(disc, dict):
        for list_key in ("unknownMeters", "excludedMeters"):
            vals = disc.get(list_key)
            if isinstance(vals, list):
                snap[list_key] = {
                    idx: val for idx, val in enumerate(vals) if _is_allowlisted_meter_id(val)
                }
    cohorts = plan.get("cohorts")
    if isinstance(cohorts, list):
        cohort_meters: dict[str, dict[str, dict[str, str]]] = {}
        for cohort in exclude_ghost_traps(cohorts):
            if not isinstance(cohort, dict):
                continue
            cid = str(cohort.get("cohortId") or "")
            cands = cohort.get("candidates")
            if not cid or not isinstance(cands, list):
                continue
            cand_map: dict[str, dict[str, str]] = {}
            for cand in exclude_ghost_traps(cands):
                if not isinstance(cand, dict):
                    continue
                kid = str(cand.get("candidateId") or "")
                cb = cand.get("costBreakdown")
                if not kid or not isinstance(cb, dict):
                    continue
                saved_cb: dict[str, str] = {}
                for field in ("computeMeterName", "storageMeterName"):
                    if _is_allowlisted_meter_id(cb.get(field)):
                        saved_cb[field] = cb[field]
                if saved_cb:
                    cand_map[kid] = saved_cb
            if cand_map:
                cohort_meters[cid] = cand_map
        if cohort_meters:
            snap["cohorts"] = cohort_meters
    return snap


def _restore_allowlisted_meters(payload: dict[str, Any], snap: dict[str, Any]) -> None:
    """Restore ONLY allowlisted catalog meter IDs to structured fields after egress scrubbing."""
    if not snap:
        return
    plan = payload.get("plan")
    if not isinstance(plan, dict):
        return
    disc = plan.get("tcoDisclosure")
    if isinstance(disc, dict):
        for list_key in ("unknownMeters", "excludedMeters"):
            saved_idx_map = snap.get(list_key)
            vals = disc.get(list_key)
            if isinstance(saved_idx_map, dict) and isinstance(vals, list):
                for idx, orig_val in saved_idx_map.items():
                    if 0 <= idx < len(vals):
                        vals[idx] = orig_val
    cohort_meters = snap.get("cohorts")
    cohorts = plan.get("cohorts")
    if isinstance(cohort_meters, dict) and isinstance(cohorts, list):
        for cohort in cohorts:
            if not isinstance(cohort, dict):
                continue
            cid = str(cohort.get("cohortId") or "")
            cand_map = cohort_meters.get(cid)
            cands = cohort.get("candidates")
            if not isinstance(cand_map, dict) or not isinstance(cands, list):
                continue
            for cand in cands:
                if not isinstance(cand, dict):
                    continue
                kid = str(cand.get("candidateId") or "")
                saved_cb = cand_map.get(kid)
                cb = cand.get("costBreakdown")
                if isinstance(saved_cb, dict) and isinstance(cb, dict):
                    for field, orig_val in saved_cb.items():
                        if field in cb:
                            cb[field] = orig_val


def _finalize_placement_envelope(
    raw_payload: dict[str, Any],
    *,
    egress: EgressChokepoint,
    schemas: ArtifactSchemaRegistry,
    provenance: list[dict[str, str]],
    runtime_tier: str,
    artifact_id: str,
) -> dict[str, Any]:
    guarded = _apply_f4_to_prose_fields(raw_payload, egress.verdict_phrases)
    meter_snap = _snapshot_allowlisted_meters(guarded)
    # Unconditionally run EgressChokepoint.filter_and_scrub() even if caller passed raw-local/pre-redacted data.
    if egress.egress_mode == "redacted":
        raw_scrubbed = egress.filter_and_scrub(guarded)
    else:
        redacted_egress = EgressChokepoint(egress_mode="redacted", repo_root=None)
        redacted_egress.verdict_phrases = list(egress.verdict_phrases)
        raw_scrubbed = redacted_egress.filter_and_scrub(guarded)
    scrubbed_payload = _restore_null_fields(guarded, raw_scrubbed)
    if isinstance(scrubbed_payload, dict):
        _restore_allowlisted_meters(scrubbed_payload, meter_snap)
    if isinstance(scrubbed_payload, dict) and isinstance(scrubbed_payload.get("plan"), dict):
        plan_obj = scrubbed_payload["plan"]
        if "planFingerprint" in plan_obj:
            plan_obj["planFingerprint"] = _safe_compute_plan_fingerprint(plan_obj, context="final-plan")

    envelope: dict[str, Any] = {
        "schemaVersion": WORKLOAD_PLACEMENT_SCHEMA,
        "artifactId": artifact_id,
        "layer": 0,
        "runtimeTier": runtime_tier,
        "tokenCost": 0,
        "generatedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provenance": provenance,
        "meta": egress.envelope_meta(),
        "redacted": True,
        "_untrusted": True,
        "payload": scrubbed_payload,
    }
    schemas.validate_envelope(envelope)
    return envelope
