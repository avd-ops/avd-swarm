# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Bounded RSI ring-promotion, anti-oscillation, and Digital Twin pre-flight checks (avd-ops ADR 0030, C35)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

HYSTERESIS = 0.05
DEFAULT_COOLDOWN_DAYS = 7

LOWER_IS_BETTER = {
    "logonDurationP95Sec",
    "userInputDelayP95Ms",
    "fslogixErrorRate",
    "idleHostHours",
}
HIGHER_IS_BETTER = {
    "linecheckScore",
    "c21PassRate",
    "securityPostureScore",
}


def _parse_utc(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _relative_delta(metric: str, pre_val: float, post_val: float) -> float:
    if pre_val == 0:
        if post_val == 0:
            return 0.0
        return -1.0 if metric in LOWER_IS_BETTER else 1.0
    raw = (post_val - pre_val) / abs(pre_val)
    return -raw if metric in LOWER_IS_BETTER else raw


def evaluate_c35_verdict(
    pre_fitness: dict[str, float],
    post_fitness: dict[str, float],
    *,
    target_metric: str | None = None,
    external_health_degraded: bool = False,
    rollback_triggered: bool = False,
) -> str:
    """Return 'improved', 'neutral', or 'regressed' using +/-5% hysteresis and Pareto non-regression."""
    if external_health_degraded:
        return "neutral"

    metrics = [
        m
        for m in set(pre_fitness) & set(post_fitness)
        if (m in LOWER_IS_BETTER or m in HIGHER_IS_BETTER)
        and isinstance(pre_fitness[m], (int, float))
        and isinstance(post_fitness[m], (int, float))
    ]

    any_regressed = False
    target_improved = False
    for m in metrics:
        delta = _relative_delta(m, float(pre_fitness[m]), float(post_fitness[m]))
        if delta < -HYSTERESIS:
            any_regressed = True
        if target_metric:
            if m == target_metric and delta > HYSTERESIS:
                target_improved = True
        elif delta > HYSTERESIS:
            target_improved = True

    if any_regressed or rollback_triggered:
        return "regressed"
    if target_improved:
        return "improved"
    return "neutral"


def check_rsi_proposal(
    *,
    plan: dict,
    ring: str,
    change_variable: str,
    live_state: dict | None = None,
    outcome_history: list[dict] | None = None,
    digital_twin_verdict: str = "provable-pass",
    ephemeral_twin_approved: bool = False,
    circuit_breaker_reset: bool = False,
    cooldown_days: int = DEFAULT_COOLDOWN_DAYS,
    now_utc: str | None = None,
) -> dict:
    """Validate a bounded RSI proposal against rollback, Digital Twin, pool mutex, cooldown, circuit breaker, and ring rules."""
    reasons: list[str] = []
    live = live_state or {}
    history = [h for h in (outcome_history or []) if h.get("changeVariable") == change_variable]
    history.sort(key=lambda h: str(h.get("generatedUtc", "")))

    if not plan.get("rollback"):
        reasons.append("missing-rollback-plan")

    if live.get("inFlightPlanOnPool"):
        reasons.append("pool-mutex-active")

    if live.get("serviceHealthClear") is False:
        reasons.append("external-health-degraded")

    if ring == "ring-0":
        if digital_twin_verdict == "rejected":
            reasons.append("digital-twin-rejected")
        elif digital_twin_verdict == "requires-ephemeral-twin" and not ephemeral_twin_approved:
            reasons.append("requires-ephemeral-twin-approval")

    # 2-strike consecutive regression circuit breaker
    consecutive_regressions = 0
    for item in history:
        if item.get("verdict") == "regressed" or item.get("rollbackTriggered"):
            consecutive_regressions += 1
        elif item.get("verdict") == "improved":
            consecutive_regressions = 0
    if consecutive_regressions >= 2 and not circuit_breaker_reset:
        reasons.append("circuit-breaker-tripped")

    # Cooldown after most recent regression/rollback
    now_dt = _parse_utc(now_utc) if now_utc else datetime.now(timezone.utc)
    regressions = [h for h in history if h.get("verdict") == "regressed" or h.get("rollbackTriggered")]
    if regressions and now_dt is not None:
        last_dt = _parse_utc(str(regressions[-1].get("generatedUtc", "")))
        if last_dt is not None and (now_dt - last_dt) < timedelta(days=cooldown_days):
            reasons.append("cooldown-active")

    # Ring promotion prerequisites
    if ring == "ring-1":
        ring0_ok = any(
            h.get("ring") == "ring-0"
            and h.get("verdict") == "improved"
            and not h.get("rollbackTriggered")
            and h.get("soakStage") in ("t-plus-24h", "final")
            for h in history
        )
        if not ring0_ok:
            reasons.append("ring-0-soak-required")
    elif ring == "ring-2":
        ring1_ok = any(
            h.get("ring") == "ring-1"
            and h.get("verdict") == "improved"
            and not h.get("rollbackTriggered")
            for h in history
        )
        if not ring1_ok:
            reasons.append("ring-1-soak-required")
    elif ring != "ring-0":
        reasons.append("invalid-ring")

    return {
        "allowed": len(reasons) == 0,
        "ring": ring,
        "changeVariable": change_variable,
        "reasons": reasons,
    }
