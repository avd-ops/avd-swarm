# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Deterministic, offline L0-L3 oversight rubric and earned-autonomy engine (avd-ops thesis section 5, RQ4).

This module lives outside `governance/policy.yml` so the V1-6 policy engine stays strictly
`allow` / `deny` only with zero network calls. It evaluates every proposed action across seven
factors scored 0-3, defaults missing or invalid scores to 2 (L2 fail-safe), independently
re-scores factors from authoritative gate evidence (catalog, Activity Log / target checks,
budget gate, and verified outcome history) so an agent cannot lower its own oversight level,
and applies earned-autonomy promotion (N=10 consecutive verified successes lowers Novelty only)
and instant demotion to L2 on any failed verification, rollback, revert failure, or observer trip.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import apply as gate_apply
from . import policy as gate_policy

FACTORS: tuple[str, ...] = (
    "reversibility",
    "blastRadius",
    "securityAndIdentity",
    "cost",
    "userImpact",
    "confidence",
    "novelty",
)
STRUCTURAL_FACTORS: tuple[str, ...] = (
    "reversibility",
    "blastRadius",
    "securityAndIdentity",
    "cost",
    "userImpact",
)

DEFAULT_UNSCORED = 2
PROMOTION_STREAK_N = 10
L1_AUTO_REVERT_MINUTES = 15

_REVERSIBILITY_MAP: dict[str, int] = {
    "auto_zero_residual": 0,
    "scripted_tested_in_place": 1,
    "manual_or_untested_or_meter": 2,
    "irreversible": 3,
}

_BLAST_RADIUS_MAP: dict[str, int] = {
    "non_user_facing": 0,
    "single_host": 1,
    "whole_pool": 2,
    "multi_pool": 3,
    "subscription": 3,
    "tenant": 3,
}

_SECURITY_MAP: dict[str, int] = {
    "none": 0,
    "read_only": 1,
    "scoped_non_identity": 2,
    "identity_or_governance": 3,
}

_USER_IMPACT_MAP: dict[str, int] = {
    "none": 0,
    "off_hours_drained": 1,
    "business_hours_disruption": 2,
    "data_loss_or_sign_in_outage": 3,
}

_EVIDENCE_QUALITY_MAP: dict[str, int] = {
    "fresh_deterministic": 0,
    "fresh_single_cause": 1,
    "stale_or_ambiguous": 2,
    "no_evidence_or_model_only": 3,
}

_HIGH_RISK_TARGET_MARKERS: tuple[str, ...] = (
    "/roleassignments/",
    "/policyassignments/",
    "/rg-swarm",
    "rg-*-swarm",
    "-swarm",
    "-runstore",
    "/governance/",
    "kill-switch",
    "killswitch",
    "/groups/",
    "conditionalaccess",
    "microsoft.authorization/",
)


def _valid_score(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if 0 <= value <= 3:
        return value
    return None


def _target_type_for(plan: dict[str, Any], catalog: dict[str, dict[str, Any]]) -> str:
    explicit = plan.get("targetType")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    action = str(plan.get("action") or "")
    manifest = catalog.get(action)
    if isinstance(manifest, dict) and isinstance(manifest.get("kind"), str) and manifest["kind"].strip():
        return manifest["kind"].strip()
    return "unknown"


def _targets_match_high_risk(targets: list[Any]) -> bool:
    for raw in targets:
        text = str(raw or "").lower()
        if any(marker in text for marker in _HIGH_RISK_TARGET_MARKERS):
            return True
    return False


def count_consecutive_verified_successes(
    history: list[dict[str, Any]] | None,
    *,
    action: str,
    target_type: str,
) -> tuple[int, bool]:
    """Count trailing consecutive verified successes for `(action, target_type)`.

    Any record with `verified == False`, `rollbackTriggered == True`, `revertFailed == True`,
    or `observerTripped == True` resets the streak to 0 and marks `demoted = True`.
    """
    if not history:
        return 0, False

    indexed: list[tuple[str, int, dict[str, Any]]] = []
    for idx, item in enumerate(history):
        if not isinstance(item, dict):
            continue
        if str(item.get("action") or "") != action:
            continue
        item_target = str(item.get("targetType") or "")
        if item_target != target_type:
            continue
        ts = str(item.get("generatedUtc") or item.get("timestampUtc") or "")
        indexed.append((ts, idx, item))

    if not indexed:
        return 0, False

    if any(ts for ts, _, _ in indexed):
        indexed.sort(key=lambda entry: (entry[0], entry[1]))

    streak = 0
    demoted = False
    for _, _, item in indexed:
        failed = (
            item.get("verified") is not True
            or item.get("rollbackTriggered") is True
            or item.get("revertFailed") is True
            or item.get("observerTripped") is True
        )
        if failed:
            streak = 0
            demoted = True
        else:
            streak += 1
            demoted = False
    return streak, demoted


def rescore_factors(
    plan: dict[str, Any],
    *,
    agent_scores: dict[str, Any] | None = None,
    gate_evidence: dict[str, Any] | None = None,
    history: list[dict[str, Any]] | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
    budget_gate: dict[str, Any] | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Independently re-score all 7 oversight factors from authoritative gate evidence.

    Any missing or invalid factor defaults to `DEFAULT_UNSCORED` (2). For each factor, the gate
    takes `max(gate_score, valid_agent_score)` so an agent cannot lower its own risk level, and
    records every factor where the gate overrode a lower agent-supplied score.
    """
    plan_dict = plan if isinstance(plan, dict) else {}
    ev = gate_evidence if isinstance(gate_evidence, dict) else {}
    raw_agent = agent_scores if isinstance(agent_scores, dict) else {}

    resolved_catalog = catalog if catalog is not None else gate_apply.load_action_catalog(root)
    if budget_gate is not None:
        resolved_budget = budget_gate
    else:
        policy_doc = gate_policy.load_policy(root)
        resolved_budget = policy_doc.get("budgetGate", {}) if isinstance(policy_doc, dict) else {}

    action = str(plan_dict.get("action") or "")
    target_type = _target_type_for(plan_dict, resolved_catalog)
    manifest = resolved_catalog.get(action)
    out_of_catalog = manifest is None

    targets = plan_dict.get("targets")
    target_list = targets if isinstance(targets, list) else []
    reasons: list[str] = []

    # 1. Reversibility
    rev_key = ev.get("reversibility")
    if isinstance(rev_key, str) and rev_key in _REVERSIBILITY_MAP:
        gate_rev = _REVERSIBILITY_MAP[rev_key]
    elif isinstance(manifest, dict):
        rollback = manifest.get("rollback")
        if isinstance(rollback, dict) and rollback.get("restoreStateFound") is True:
            gate_rev = 1
        else:
            gate_rev = DEFAULT_UNSCORED
    else:
        gate_rev = DEFAULT_UNSCORED

    # 2. Blast radius
    blast_key = ev.get("blastRadius")
    if isinstance(blast_key, str) and blast_key in _BLAST_RADIUS_MAP:
        gate_blast = _BLAST_RADIUS_MAP[blast_key]
    elif len(target_list) > 1:
        gate_blast = 2
    elif len(target_list) == 1:
        gate_blast = 1
    else:
        gate_blast = DEFAULT_UNSCORED

    if len(target_list) > 1 and gate_blast < 2:
        gate_blast = 2

    # 3. Security and identity
    touches_governance = bool(ev.get("touchesGovernanceOrKillSwitch")) or _targets_match_high_risk(target_list)
    sec_key = ev.get("securityAndIdentity")
    if touches_governance:
        gate_sec = 3
        if ev.get("touchesGovernanceOrKillSwitch"):
            reasons.append("touches-governance-or-kill-switch")
        else:
            reasons.append("target-matches-protected-security-scope")
    elif isinstance(sec_key, str) and sec_key in _SECURITY_MAP:
        gate_sec = _SECURITY_MAP[sec_key]
    elif isinstance(manifest, dict) and manifest.get("complianceEffect") == "none":
        gate_sec = 0
    else:
        gate_sec = DEFAULT_UNSCORED

    # 4. Cost (dynamically grounded in budget_gate caps)
    per_run_cap = float(resolved_budget.get("perRunCapUsd", 20.0))
    monthly_cap = float(resolved_budget.get("monthlyCapUsd", 150.0))
    unpriced = bool(ev.get("unpriced"))
    recurring = bool(ev.get("recurringCommitment"))
    pre_approved_batch = bool(ev.get("preApprovedBatch"))
    starts_new_meter = bool(ev.get("startsNewMeter"))
    raw_est = ev.get("estimatedUsd")
    est_usd: float | None = None
    if not isinstance(raw_est, bool) and isinstance(raw_est, (int, float)) and raw_est >= 0:
        est_usd = float(raw_est)
    raw_rem = ev.get("batchEnvelopeRemainingUsd")
    rem_usd: float | None = None
    if not isinstance(raw_rem, bool) and isinstance(raw_rem, (int, float)):
        rem_usd = float(raw_rem)

    if unpriced or recurring:
        gate_cost = 3
        reasons.append("cost-unpriced-or-recurring")
    elif est_usd is None:
        gate_cost = DEFAULT_UNSCORED
    elif est_usd > 0 and not pre_approved_batch:
        gate_cost = 3
        reasons.append("cost-unapproved-spend")
    elif est_usd > per_run_cap:
        gate_cost = 3
        reasons.append("cost-exceeds-per-run-cap")
    elif rem_usd is not None and est_usd > rem_usd:
        gate_cost = 3
        reasons.append("cost-exceeds-batch-envelope")
    elif est_usd == 0 and not starts_new_meter:
        gate_cost = 0
    elif pre_approved_batch and est_usd < (0.01 * monthly_cap) and not starts_new_meter:
        gate_cost = 1
    elif pre_approved_batch and est_usd <= per_run_cap:
        gate_cost = 2
    else:
        gate_cost = DEFAULT_UNSCORED

    # 5. User impact
    ui_key = ev.get("userImpact")
    if isinstance(ui_key, str) and ui_key in _USER_IMPACT_MAP:
        gate_user_impact = _USER_IMPACT_MAP[ui_key]
    else:
        gate_user_impact = DEFAULT_UNSCORED

    # 6. Confidence (inverted; ALWAYS evaluated fresh per incident, never lowered by history)
    ev_quality = ev.get("evidenceQuality")
    if isinstance(ev_quality, str) and ev_quality in _EVIDENCE_QUALITY_MAP:
        gate_confidence = _EVIDENCE_QUALITY_MAP[ev_quality]
    else:
        gate_confidence = DEFAULT_UNSCORED

    # 7. Novelty (inverted; lowered only by verified outcome streak inside catalog)
    streak, demoted = count_consecutive_verified_successes(
        history,
        action=action,
        target_type=target_type,
    )
    if out_of_catalog:
        gate_novelty = 3
        reasons.append("out-of-catalog-action")
    elif bool(ev.get("neverRunAnywhere")):
        gate_novelty = 3
        reasons.append("never-run-anywhere")
    elif streak >= PROMOTION_STREAK_N:
        gate_novelty = 0
    elif streak >= 1:
        gate_novelty = 1
    else:
        gate_novelty = 2
        if demoted:
            reasons.append("demoted-by-recent-failure-or-observer")

    gate_scores: dict[str, int] = {
        "reversibility": gate_rev,
        "blastRadius": gate_blast,
        "securityAndIdentity": gate_sec,
        "cost": gate_cost,
        "userImpact": gate_user_impact,
        "confidence": gate_confidence,
        "novelty": gate_novelty,
    }

    final_scores: dict[str, int] = {}
    overridden: list[str] = []
    for factor in FACTORS:
        g_score = gate_scores[factor]
        a_score = _valid_score(raw_agent.get(factor))
        if a_score is None:
            final_scores[factor] = g_score
        else:
            if g_score > a_score:
                overridden.append(factor)
            final_scores[factor] = max(g_score, a_score)

    if overridden:
        reasons.append("gate-overrode-lower-agent-scores")

    return {
        "action": action,
        "targetType": target_type,
        "scores": final_scores,
        "gateScores": gate_scores,
        "overriddenFactors": overridden,
        "touchesGovernance": touches_governance,
        "outOfCatalog": out_of_catalog,
        "consecutiveVerifiedSuccesses": streak,
        "demoted": demoted,
        "reasons": reasons,
    }


def classify_oversight_level(
    scores: dict[str, Any],
    *,
    touches_governance: bool = False,
    out_of_catalog: bool = False,
) -> dict[str, Any]:
    """Map the 7 factor scores to exactly one oversight level (checked L3 down)."""
    normalized: dict[str, int] = {}
    for factor in FACTORS:
        parsed = _valid_score(scores.get(factor) if isinstance(scores, dict) else None)
        normalized[factor] = parsed if parsed is not None else DEFAULT_UNSCORED

    # 1. L3: Person only (structural factor == 3 or governance / kill-switch change)
    if touches_governance or any(normalized[f] >= 3 for f in STRUCTURAL_FACTORS):
        return {
            "level": "L3",
            "name": "person-only",
            "gateDecision": "reject-to-human",
            "autoRevertMinutes": None,
            "operatorOverrideLevel": "L3",
            "scores": normalized,
        }

    # 2. Out-of-catalog rejection (thesis section 5.2: rejected by gate; explicit operator override is L3)
    if out_of_catalog:
        return {
            "level": "L3",
            "name": "person-only",
            "gateDecision": "reject-out-of-catalog",
            "autoRevertMinutes": None,
            "operatorOverrideLevel": "L3",
            "scores": normalized,
        }

    # 3. L2: Propose, person approves (any remaining factor >= 2, including confidence == 3 or novelty == 3)
    if any(normalized[f] >= 2 for f in FACTORS):
        return {
            "level": "L2",
            "name": "propose-person-approves",
            "gateDecision": "require-human-approval",
            "autoRevertMinutes": None,
            "operatorOverrideLevel": None,
            "scores": normalized,
        }

    # 4. L0: Autonomous (all factors 0 or 1, with cost == 0, confidence == 0, novelty == 0)
    if normalized["cost"] == 0 and normalized["confidence"] == 0 and normalized["novelty"] == 0:
        return {
            "level": "L0",
            "name": "autonomous",
            "gateDecision": "allow-autonomous",
            "autoRevertMinutes": None,
            "operatorOverrideLevel": None,
            "scores": normalized,
        }

    # 5. L1: Act, notify, auto-revert (all factors 0 or 1, at least one of cost/confidence/novelty == 1)
    return {
        "level": "L1",
        "name": "act-notify-auto-revert",
        "gateDecision": "allow-with-auto-revert",
        "autoRevertMinutes": L1_AUTO_REVERT_MINUTES,
        "operatorOverrideLevel": None,
        "scores": normalized,
    }


def evaluate_oversight(
    plan: dict[str, Any],
    *,
    agent_scores: dict[str, Any] | None = None,
    gate_evidence: dict[str, Any] | None = None,
    history: list[dict[str, Any]] | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
    budget_gate: dict[str, Any] | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a proposed plan under the L0-L3 oversight rubric and return a redacted record.

    Never includes target resource IDs, hostnames, or raw parameters in the returned record.
    """
    plan_dict = plan if isinstance(plan, dict) else {}
    rescored = rescore_factors(
        plan_dict,
        agent_scores=agent_scores,
        gate_evidence=gate_evidence,
        history=history,
        catalog=catalog,
        budget_gate=budget_gate,
        root=root,
    )
    classified = classify_oversight_level(
        rescored["scores"],
        touches_governance=rescored["touchesGovernance"],
        out_of_catalog=rescored["outOfCatalog"],
    )

    scores = classified["scores"]
    max_structural = max(scores[f] for f in STRUCTURAL_FACTORS)
    if classified["level"] == "L3":
        ceiling = "L3"
    elif max_structural >= 2:
        ceiling = "L2"
    else:
        ceiling = "L0"

    promotion_eligible = (
        ceiling == "L0"
        and not rescored["outOfCatalog"]
        and not rescored["touchesGovernance"]
        and scores["novelty"] > 0
        and rescored["consecutiveVerifiedSuccesses"] >= PROMOTION_STREAK_N
    )

    return {
        "planId": str(plan_dict.get("planId") or ""),
        "action": rescored["action"],
        "targetType": rescored["targetType"],
        "level": classified["level"],
        "name": classified["name"],
        "gateDecision": classified["gateDecision"],
        "operatorOverrideLevel": classified["operatorOverrideLevel"],
        "scores": scores,
        "overriddenFactors": rescored["overriddenFactors"],
        "autoRevertMinutes": classified["autoRevertMinutes"],
        "outOfCatalog": rescored["outOfCatalog"],
        "consecutiveVerifiedSuccesses": rescored["consecutiveVerifiedSuccesses"],
        "demoted": rescored["demoted"],
        "ceilingLevel": ceiling,
        "promotionEligible": promotion_eligible,
        "reasons": rescored["reasons"],
    }
