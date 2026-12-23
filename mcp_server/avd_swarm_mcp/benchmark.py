# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Deterministic Decision 0041 statistical benchmark evaluator (`avd_benchmark_compare`).

Enforces:
- `curveMode`: `ramp-to-knee` (>= 2 steady-state runs/step) vs `paired-ab`.
- Pilot floor (>= 3 runs) + confirmatory floor (2x6 pairs).
- Conservative upper-CI pilot SD bound (Wilson-Hilferty chi-square approximation) ->
  paired-difference sample-size calculation targeting >= 80% power.
- Returns `verdict: "inconclusive"` when required pairs exceed approved budget/runs.
- Multiplicity-adjusted alpha (Bonferroni over comparisons).
- Explicit attempted-step & completion denominators per arm/workload (`taskCompletionRatePct >= 95%`).
- Censoring-aware rule: suppresses latency recommendations when timeout rate >= 1%.
- `source: "estate"` 7-QI `k >= 3` / `l >= 2` quarantine check.
- Bans `-Mode ExistingHostPool` for production runs.
- `T+3d` cost settlement lag halt (`costSettled: false` -> `costVerdictAllowed: false`).
- `maxRetries <= 2`.
"""

from __future__ import annotations

import math
from statistics import mean, stdev
from typing import Any


def _normal_quantile(p: float) -> float:
    """Acklam approximation for the standard normal inverse CDF (stdlib only)."""
    if not 0.0 < p < 1.0:
        raise ValueError("p must be strictly between 0 and 1")
    a = (-39.6968302866538, 220.946098424521, -275.928510446969, 138.357751867269, -30.6647980661472, 2.50662827745924)
    b = (-54.4760987982241, 161.585836858041, -155.698979859887, 66.8013118877197, -13.2806815528857)
    c = (-0.00778489400243029, -0.322396458041136, -2.40075827716184, -2.54973253934373, 4.37466414146497, 2.93816398269878)
    d = (0.00778469570904146, 0.32246712907004, 2.445134137143, 3.75440866190742)
    plow, phigh = 0.02425, 1.0 - 0.02425
    if p < plow:
        q = math.sqrt(-2.0 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0)
    if p <= phigh:
        q = p - 0.5
        r = q * q
        return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)
    q = math.sqrt(-2.0 * math.log(1.0 - p))
    return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0)


def upper_ci_pilot_sd(pilot_diffs: list[float], confidence: float = 0.90) -> float:
    """One-sided upper confidence bound on pilot SD using Wilson-Hilferty chi-square quantile."""
    n = len(pilot_diffs)
    if n < 2:
        raise ValueError("pilot_diffs requires at least 2 observations")
    s = stdev(pilot_diffs)
    df = n - 1
    z_low = _normal_quantile(1.0 - confidence)
    # Wilson-Hilferty approximation for lower tail chi-square quantile chi2_{df, 1-conf}
    term = 1.0 - 2.0 / (9.0 * df) + z_low * math.sqrt(2.0 / (9.0 * df))
    chi2_low = max(df * (term ** 3), 0.1)
    return float(s * math.sqrt(df / chi2_low))


def required_paired_samples(upper_sd: float, mde: float, *, alpha: float = 0.05, power: float = 0.80, two_sided: bool = True) -> int:
    """Paired-difference sample size calculation targeting `power` (default 80%)."""
    if mde <= 0:
        raise ValueError("mde must be > 0")
    if upper_sd <= 0:
        return 6
    z_alpha = _normal_quantile(1.0 - (alpha / 2.0 if two_sided else alpha))
    z_beta = _normal_quantile(power)
    n = ((z_alpha + z_beta) * upper_sd / mde) ** 2
    return max(6, math.ceil(n))


def evaluate_benchmark(params: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a benchmark comparison payload strictly under Decision 0041 rules."""
    curve_mode = str(params.get("curveMode") or "paired-ab")
    source = str(params.get("source") or "synthetic")
    reasons: list[str] = []

    attempted = int(params.get("attemptedSteps", 0))
    completed = int(params.get("completedSteps", 0))
    timeouts = int(params.get("timeoutCount", 0))
    max_retries = int(params.get("maxRetries", 0))
    cost_settled = bool(params.get("costSettled", False))
    existing_host_pool_prod = bool(params.get("existingHostPoolMode") is True and params.get("environment") == "prod")

    completion_pct = round((completed / attempted) * 100.0, 2) if attempted > 0 else 0.0
    timeout_pct = round((timeouts / attempted) * 100.0, 2) if attempted > 0 else 0.0
    censored = timeout_pct >= 1.0
    latency_allowed = True
    cost_allowed = bool(cost_settled)

    if not cost_settled:
        reasons.append("T+3d cost settlement lag: Cost Management actuals are not settled yet; cost verdict held.")
    if max_retries > 2:
        reasons.append(f"maxRetries={max_retries} exceeds Decision 0041 cap of 2.")
    if existing_host_pool_prod:
        reasons.append("Refused: -Mode ExistingHostPool is banned for production benchmark runs (Decision 0041).")
        return _result(
            curve_mode=curve_mode, source=source, verdict="refused",
            latency_allowed=False, cost_allowed=False, reasons=reasons,
            pilot_runs=0, conf_pairs=0, req_pairs=None, upper_sd=None,
            alpha_adj=0.05, attempted=attempted, completed=completed,
            completion_pct=completion_pct, timeout_pct=timeout_pct,
            censored=censored, quarantined=False, cost_settled=cost_settled,
            max_retries=max_retries,
        )

    quarantined = False
    if source == "estate":
        k_val = int(params.get("kAnonymity", 0))
        l_val = int(params.get("lDiversity", 0))
        if k_val < 3 or l_val < 2:
            quarantined = True
            reasons.append(f"7-QI estate quarantine triggered: k={k_val} (min 3), l={l_val} (min 2).")
            return _result(
                curve_mode=curve_mode, source=source, verdict="quarantined",
                latency_allowed=False, cost_allowed=False, reasons=reasons,
                pilot_runs=0, conf_pairs=0, req_pairs=None, upper_sd=None,
                alpha_adj=0.05, attempted=attempted, completed=completed,
                completion_pct=completion_pct, timeout_pct=timeout_pct,
                censored=censored, quarantined=True, cost_settled=cost_settled,
                max_retries=max_retries,
            )

    if completion_pct < 95.0:
        latency_allowed = False
        reasons.append(f"taskCompletionRatePct={completion_pct}% is below the 95% Decision 0041 gate.")
    if censored:
        latency_allowed = False
        reasons.append(f"timeoutRatePct={timeout_pct}% >= 1%: censoring suppresses latency recommendations.")

    if curve_mode == "ramp-to-knee":
        steps = list(params.get("rampSteps") or [])
        min_runs = min((int(s.get("steadyStateRuns", 0)) for s in steps), default=0) if steps else 0
        if not steps or min_runs < 2:
            reasons.append("ramp-to-knee requires >= 2 steady-state runs per step.")
            verdict = "inconclusive"
            knee_idx = None
        else:
            knee_idx = None
            for idx, step in enumerate(steps):
                if float(step.get("latencyP95Ms", 0.0)) > float(step.get("kneeThresholdMs", 1e9)):
                    knee_idx = idx
                    break
            verdict = "inconclusive" if (not latency_allowed or max_retries > 2) else "equivalent"
        return _result(
            curve_mode=curve_mode, source=source, verdict=verdict,
            latency_allowed=latency_allowed, cost_allowed=cost_allowed, reasons=reasons,
            pilot_runs=0, conf_pairs=0, req_pairs=None, upper_sd=None,
            alpha_adj=0.05, attempted=attempted, completed=completed,
            completion_pct=completion_pct, timeout_pct=timeout_pct,
            censored=censored, quarantined=quarantined, cost_settled=cost_settled,
            max_retries=max_retries, step_count=len(steps), knee_index=knee_idx,
        )

    # paired-ab mode
    pilot_diffs = [float(x) for x in (params.get("pilotDiffs") or [])]
    conf_diffs = [float(x) for x in (params.get("confirmatoryDiffs") or [])]
    mde = float(params.get("mde", 10.0))
    alpha = float(params.get("alpha", 0.05))
    comparisons = max(1, int(params.get("comparisonCount", 1)))
    alpha_adj = round(alpha / comparisons, 6)
    budget_max_pairs = int(params.get("budgetMaxPairs", 12))

    if len(pilot_diffs) < 3:
        reasons.append(f"Pilot floor not met: {len(pilot_diffs)} run(s) < 3 required.")
        return _result(
            curve_mode=curve_mode, source=source, verdict="inconclusive",
            latency_allowed=False, cost_allowed=cost_allowed, reasons=reasons,
            pilot_runs=len(pilot_diffs), conf_pairs=len(conf_diffs), req_pairs=None,
            upper_sd=None, alpha_adj=alpha_adj, attempted=attempted, completed=completed,
            completion_pct=completion_pct, timeout_pct=timeout_pct,
            censored=censored, quarantined=quarantined, cost_settled=cost_settled,
            max_retries=max_retries,
        )

    upper_sd = round(upper_ci_pilot_sd(pilot_diffs), 4)
    req_pairs = required_paired_samples(upper_sd, mde, alpha=alpha_adj, power=0.80)

    if req_pairs > budget_max_pairs:
        reasons.append(
            f"Required N={req_pairs} pairs for >=80% power (upper-CI pilot SD={upper_sd}) "
            f"exceeds approved budgetMaxPairs={budget_max_pairs}."
        )
        return _result(
            curve_mode=curve_mode, source=source, verdict="inconclusive",
            latency_allowed=False, cost_allowed=cost_allowed, reasons=reasons,
            pilot_runs=len(pilot_diffs), conf_pairs=len(conf_diffs), req_pairs=req_pairs,
            upper_sd=upper_sd, alpha_adj=alpha_adj, attempted=attempted, completed=completed,
            completion_pct=completion_pct, timeout_pct=timeout_pct,
            censored=censored, quarantined=quarantined, cost_settled=cost_settled,
            max_retries=max_retries,
        )

    if len(conf_diffs) < 6 or len(conf_diffs) < req_pairs:
        reasons.append(f"Insufficient confirmatory pairs: {len(conf_diffs)} < max(6, {req_pairs}).")
        return _result(
            curve_mode=curve_mode, source=source, verdict="inconclusive",
            latency_allowed=False, cost_allowed=cost_allowed, reasons=reasons,
            pilot_runs=len(pilot_diffs), conf_pairs=len(conf_diffs), req_pairs=req_pairs,
            upper_sd=upper_sd, alpha_adj=alpha_adj, attempted=attempted, completed=completed,
            completion_pct=completion_pct, timeout_pct=timeout_pct,
            censored=censored, quarantined=quarantined, cost_settled=cost_settled,
            max_retries=max_retries,
        )

    diff_mean = round(mean(conf_diffs), 4)
    if not latency_allowed or max_retries > 2:
        verdict = "inconclusive"
    elif abs(diff_mean) < mde:
        verdict = "equivalent"
    elif diff_mean < 0:
        verdict = "improved"
    else:
        verdict = "regressed"

    return _result(
        curve_mode=curve_mode, source=source, verdict=verdict,
        latency_allowed=latency_allowed, cost_allowed=cost_allowed, reasons=reasons,
        pilot_runs=len(pilot_diffs), conf_pairs=len(conf_diffs), req_pairs=req_pairs,
        upper_sd=upper_sd, alpha_adj=alpha_adj, attempted=attempted, completed=completed,
        completion_pct=completion_pct, timeout_pct=timeout_pct,
        censored=censored, quarantined=quarantined, cost_settled=cost_settled,
        max_retries=max_retries, mean_diff=diff_mean,
    )


def _result(
    *,
    curve_mode: str,
    source: str,
    verdict: str,
    latency_allowed: bool,
    cost_allowed: bool,
    reasons: list[str],
    pilot_runs: int,
    conf_pairs: int,
    req_pairs: int | None,
    upper_sd: float | None,
    alpha_adj: float,
    attempted: int,
    completed: int,
    completion_pct: float,
    timeout_pct: float,
    censored: bool,
    quarantined: bool,
    cost_settled: bool,
    max_retries: int,
    mean_diff: float | None = None,
    step_count: int | None = None,
    knee_index: int | None = None,
) -> dict[str, Any]:
    return {
        "curveMode": curve_mode,
        "source": source,
        "verdict": verdict,
        "latencyRecommendationAllowed": latency_allowed,
        "costVerdictAllowed": cost_allowed,
        "reasons": reasons,
        "pilotRuns": pilot_runs,
        "confirmatoryPairs": conf_pairs,
        "requiredPairsFor80Power": req_pairs,
        "upperCiPilotSd": upper_sd,
        "alphaAdjusted": alpha_adj,
        "attemptedSteps": attempted,
        "completedSteps": completed,
        "taskCompletionRatePct": completion_pct,
        "timeoutRatePct": timeout_pct,
        "censored": censored,
        "quarantined": quarantined,
        "costSettled": cost_settled,
        "maxRetries": max_retries,
        "meanPairedDiff": mean_diff,
        "stepCount": step_count,
        "kneeIndex": knee_index,
    }
