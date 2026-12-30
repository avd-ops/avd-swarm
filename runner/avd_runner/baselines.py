# avd-swarm runner: statistical self-baselines and C25 covariate matching. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Rolling self-baseline engine (>= 28d seasonal/residual decomposition, Type-7 quantiles,
timeout/censoring suppression, Benjamini-Hochberg FDR control) and C25 covariate envelope matching (ADR 0082).

Pure Python stdlib only. Zero randomness. Cold start (< 28 days or < min_samples) returns
status="unknown" / reason="insufficient-history" and never triggers fail.
C25 mismatches, pilot-only benchmarks, or C25 exceedances alone NEVER trigger onFail: investigate.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

MIN_BASELINE_DAYS = 28
DEFAULT_BIN_MINUTES = 60
DEFAULT_ANOMALY_THRESHOLD = 3.0
DEFAULT_MIN_SAMPLES = 30
DEFAULT_FDR_ALPHA = 0.05

C25_MATURITY_TIERS: tuple[str, ...] = ("pilot", "measured", "replicated")
C25_COMPARABLE_MATURITIES: frozenset[str] = frozenset({"measured", "replicated"})
C25_REQUIRED_COVARIATES: tuple[str, ...] = (
    "vmSku",
    "osImage",
    "osDiskType",
    "profileStorageSku",
    "region",
    "TransportType",
    "instrumentDelta",
)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def exact_quantile(values: Sequence[float], q: float) -> float:
    """Deterministic Hyndman-Fan Type 7 linear-interpolated quantile estimator (zero randomness)."""
    if not _is_finite_number(q) or not (0.0 <= float(q) <= 1.0):
        raise ValueError(f"quantile q must be finite in [0.0, 1.0], got {q!r}")
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise TypeError("values must be a sequence of finite numbers")
    if not values:
        raise ValueError("cannot compute quantile of an empty sequence")
    cleaned: list[float] = []
    for item in values:
        if not _is_finite_number(item):
            raise ValueError(f"non-finite or non-numeric value in quantile input: {item!r}")
        cleaned.append(float(item))
    xs = sorted(cleaned)
    n = len(xs)
    if n == 1:
        return xs[0]
    h = (n - 1) * float(q)
    lo = math.floor(h)
    hi = math.ceil(h)
    frac = h - lo
    return xs[lo] + frac * (xs[hi] - xs[lo])


def normal_two_sided_p_value(z_score: float) -> float:
    """Two-sided normal tail p-value via exact stdlib math.erfc."""
    if not _is_finite_number(z_score):
        raise ValueError(f"z_score must be finite, got {z_score!r}")
    p = math.erfc(abs(float(z_score)) / math.sqrt(2.0))
    return min(1.0, max(0.0, p))


def apply_fdr_bh(p_values: Sequence[float], alpha: float = DEFAULT_FDR_ALPHA) -> dict[str, Any]:
    """Benjamini-Hochberg FDR multiple-testing control across simultaneous multi-host/multi-metric checks."""
    if not _is_finite_number(alpha) or not (0.0 < float(alpha) <= 1.0):
        raise ValueError(f"alpha must be finite in (0.0, 1.0], got {alpha!r}")
    m = len(p_values)
    if m == 0:
        return {
            "alpha": float(alpha),
            "totalTests": 0,
            "rejectedCount": 0,
            "rejected": [],
            "adjustedPValues": [],
        }
    validated: list[float] = []
    for p in p_values:
        if not _is_finite_number(p) or not (0.0 <= float(p) <= 1.0):
            raise ValueError(f"p-value must be finite in [0.0, 1.0], got {p!r}")
        validated.append(float(p))

    order = sorted(range(m), key=lambda idx: validated[idx])
    sorted_q = [0.0] * m
    running_min = 1.0
    for rev_pos in range(m - 1, -1, -1):
        rank = rev_pos + 1
        raw_q = validated[order[rev_pos]] * m / rank
        running_min = min(running_min, raw_q, 1.0)
        sorted_q[rev_pos] = running_min

    max_k = -1
    for pos in range(m):
        rank = pos + 1
        threshold = (rank / m) * float(alpha)
        if validated[order[pos]] <= threshold:
            max_k = pos

    rejected = [False] * m
    adjusted = [0.0] * m
    for pos, orig_idx in enumerate(order):
        adjusted[orig_idx] = sorted_q[pos]
        if pos <= max_k:
            rejected[orig_idx] = True

    return {
        "alpha": float(alpha),
        "totalTests": m,
        "rejectedCount": sum(1 for flag in rejected if flag),
        "rejected": rejected,
        "adjustedPValues": adjusted,
    }


def _is_censored_bin(entry: Mapping[str, Any]) -> bool:
    return bool(
        entry.get("truncated") is True
        or entry.get("timed_out") is True
        or entry.get("timedOut") is True
        or entry.get("censored") is True
    )


def _extract_bin_timestamp(entry: Mapping[str, Any]) -> datetime | None:
    raw = entry.get("timestamp") or entry.get("Timestamp") or entry.get("binStart") or entry.get("BucketStart")
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _compute_baseline_days(
    valid_bins: Sequence[Mapping[str, Any]],
    bin_minutes: int,
) -> float:
    timestamps = [dt for dt in (_extract_bin_timestamp(b) for b in valid_bins) if dt is not None]
    if len(timestamps) >= 2:
        span_days = (max(timestamps) - min(timestamps)).total_seconds() / 86400.0 + (bin_minutes / 1440.0)
        distinct_days = float(len({dt.date() for dt in timestamps}))
        return min(span_days, distinct_days)
    if len(timestamps) == 1:
        return max(1.0, bin_minutes / 1440.0)
    return len(valid_bins) * (bin_minutes / 1440.0)


def _extract_sample_count(entry: Mapping[str, Any]) -> int:
    raw = entry.get("sampleCount")
    if raw is None:
        raw = entry.get("count")
    if raw is None:
        return 1
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ValueError(f"sampleCount must be a non-negative integer, got {raw!r}")
    return raw


def _compare_snapshot_baseline(
    target_val: float,
    snapshot_baseline: Mapping[str, Any] | None,
    anomaly_threshold: float,
) -> dict[str, Any] | None:
    if snapshot_baseline is None:
        return None
    if not isinstance(snapshot_baseline, Mapping):
        raise TypeError("snapshot_baseline must be a mapping when provided")
    snap_p50 = snapshot_baseline.get("p50", snapshot_baseline.get("median"))
    snap_p95 = snapshot_baseline.get("p95")
    snap_std = snapshot_baseline.get("std")
    snap_mad = snapshot_baseline.get("mad")
    delta = (target_val - float(snap_p50)) if _is_finite_number(snap_p50) else None
    ratio = (
        (target_val / float(snap_p95))
        if _is_finite_number(snap_p95) and float(snap_p95) > 0.0
        else None
    )
    snap_z = None
    scale = None
    if _is_finite_number(snap_mad) and float(snap_mad) > 0.0:
        scale = 1.4826 * float(snap_mad)
    elif _is_finite_number(snap_std) and float(snap_std) > 0.0:
        scale = float(snap_std)
    if scale is not None and delta is not None:
        snap_z = delta / scale
    drift = bool(
        (snap_z is not None and abs(snap_z) >= anomaly_threshold)
        or (ratio is not None and ratio > 1.0 and snap_z is None)
    )
    return {
        "p50": float(snap_p50) if _is_finite_number(snap_p50) else None,
        "p95": float(snap_p95) if _is_finite_number(snap_p95) else None,
        "deltaFromP50": delta,
        "ratioToP95": ratio,
        "zScore": snap_z,
        "driftDetected": drift,
    }


def series_decompose_anomalies(
    bins: Sequence[Mapping[str, Any]],
    *,
    min_baseline_days: int = MIN_BASELINE_DAYS,
    bin_minutes: int = DEFAULT_BIN_MINUTES,
    anomaly_threshold: float = DEFAULT_ANOMALY_THRESHOLD,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    period_bins: int = 24,
    snapshot_baseline: Mapping[str, Any] | None = None,
    baseline_days_override: float | None = None,
) -> dict[str, Any]:
    """Deterministic seasonal + residual z-score anomaly detector (>= 28d self-baseline).

    Censored (`truncated: true` or `timed_out: true`) bins are excluded from baseline updates.
    Cold start (< min_baseline_days or < min_samples) returns status="unknown" and
    baselineStatus="insufficient" with reason="insufficient-history" and NEVER triggers fail.
    """
    if isinstance(min_baseline_days, bool) or not isinstance(min_baseline_days, int) or min_baseline_days < MIN_BASELINE_DAYS:
        raise ValueError(f"min_baseline_days must be >= {MIN_BASELINE_DAYS}, got {min_baseline_days!r}")
    if isinstance(bin_minutes, bool) or not isinstance(bin_minutes, int) or bin_minutes <= 0:
        raise ValueError(f"bin_minutes must be a positive integer, got {bin_minutes!r}")
    if not _is_finite_number(anomaly_threshold) or float(anomaly_threshold) <= 0.0:
        raise ValueError(f"anomaly_threshold must be > 0, got {anomaly_threshold!r}")
    if isinstance(min_samples, bool) or not isinstance(min_samples, int) or min_samples < DEFAULT_MIN_SAMPLES:
        raise ValueError(f"min_samples must be >= {DEFAULT_MIN_SAMPLES}, got {min_samples!r}")
    if isinstance(period_bins, bool) or not isinstance(period_bins, int) or period_bins < 1:
        raise ValueError(f"period_bins must be >= 1, got {period_bins!r}")

    if not bins:
        return {
            "status": "unknown",
            "baselineStatus": "insufficient",
            "reason": "insufficient-history",
            "anomalyDetected": False,
            "zScore": 0.0,
            "pValue": 1.0,
            "binMinutes": bin_minutes,
            "anomalyThreshold": float(anomaly_threshold),
            "minBaselineDays": min_baseline_days,
            "minSamples": min_samples,
            "baselineDays": 0.0,
            "sampleCount": 0,
            "censoringDetected": False,
            "censoredBinCount": 0,
            "quantiles": None,
            "snapshotComparison": None,
        }

    # Check if the latest bin itself is truncated/censored before excluding censored history.
    last_entry = bins[-1]
    censored_count = 0
    valid_bins: list[Mapping[str, Any]] = []
    valid_values: list[float] = []
    total_samples = 0
    for entry in bins:
        if not isinstance(entry, Mapping):
            raise TypeError("each bin must be a mapping")
        if _is_censored_bin(entry):
            censored_count += 1
            continue
        raw_val = entry.get("value")
        if not _is_finite_number(raw_val):
            censored_count += 1
            continue
        total_samples += _extract_sample_count(entry)
        valid_bins.append(entry)
        valid_values.append(float(raw_val))

    censoring_detected = censored_count > 0
    if _is_censored_bin(last_entry):
        baseline_days = (
            float(baseline_days_override)
            if baseline_days_override is not None
            else _compute_baseline_days(valid_bins, bin_minutes)
        )
        return {
            "status": "unknown",
            "baselineStatus": "insufficient",
            "reason": "truncated-or-censored-target",
            "anomalyDetected": False,
            "zScore": 0.0,
            "pValue": 1.0,
            "binMinutes": bin_minutes,
            "anomalyThreshold": float(anomaly_threshold),
            "minBaselineDays": min_baseline_days,
            "minSamples": min_samples,
            "baselineDays": round(baseline_days, 4),
            "sampleCount": total_samples,
            "censoringDetected": True,
            "censoredBinCount": censored_count,
            "quantiles": (
                {
                    "p50": exact_quantile(valid_values, 0.50),
                    "p90": exact_quantile(valid_values, 0.90),
                    "p95": exact_quantile(valid_values, 0.95),
                    "p99": exact_quantile(valid_values, 0.99),
                }
                if valid_values
                else None
            ),
            "snapshotComparison": None,
        }

    baseline_days = (
        float(baseline_days_override)
        if baseline_days_override is not None
        else _compute_baseline_days(valid_bins, bin_minutes)
    )
    if len(valid_bins) < 2 or baseline_days < min_baseline_days:
        return {
            "status": "unknown",
            "baselineStatus": "insufficient",
            "reason": "insufficient-history",
            "anomalyDetected": False,
            "zScore": 0.0,
            "pValue": 1.0,
            "binMinutes": bin_minutes,
            "anomalyThreshold": float(anomaly_threshold),
            "minBaselineDays": min_baseline_days,
            "minSamples": min_samples,
            "baselineDays": round(baseline_days, 4),
            "sampleCount": total_samples,
            "censoringDetected": censoring_detected,
            "censoredBinCount": censored_count,
            "quantiles": (
                {
                    "p50": exact_quantile(valid_values, 0.50),
                    "p90": exact_quantile(valid_values, 0.90),
                    "p95": exact_quantile(valid_values, 0.95),
                    "p99": exact_quantile(valid_values, 0.99),
                }
                if valid_values
                else None
            ),
            "snapshotComparison": None,
        }

    if total_samples < min_samples:
        return {
            "status": "unknown",
            "baselineStatus": "insufficient",
            "reason": "insufficient-samples",
            "anomalyDetected": False,
            "zScore": 0.0,
            "pValue": 1.0,
            "binMinutes": bin_minutes,
            "anomalyThreshold": float(anomaly_threshold),
            "minBaselineDays": min_baseline_days,
            "minSamples": min_samples,
            "baselineDays": round(baseline_days, 4),
            "sampleCount": total_samples,
            "censoringDetected": censoring_detected,
            "censoredBinCount": censored_count,
            "quantiles": {
                "p50": exact_quantile(valid_values, 0.50),
                "p90": exact_quantile(valid_values, 0.90),
                "p95": exact_quantile(valid_values, 0.95),
                "p99": exact_quantile(valid_values, 0.99),
            },
            "snapshotComparison": None,
        }

    history_vals = valid_values[:-1]
    target_val = valid_values[-1]
    global_median = exact_quantile(history_vals, 0.50)

    # Seasonal + trend decomposition over history bins.
    slot_values: dict[int, list[float]] = {}
    if period_bins > 1 and len(history_vals) >= period_bins * 2:
        for idx, val in enumerate(history_vals):
            slot_values.setdefault(idx % period_bins, []).append(val)
    slot_medians = {
        slot: exact_quantile(vals, 0.50) for slot, vals in slot_values.items() if len(vals) >= 2
    }

    residuals: list[float] = []
    for idx, val in enumerate(history_vals):
        expected = slot_medians.get(idx % period_bins, global_median)
        residuals.append(val - expected)

    residual_median = exact_quantile(residuals, 0.50)
    abs_devs = [abs(r - residual_median) for r in residuals]
    mad = exact_quantile(abs_devs, 0.50)
    sigma = 1.4826 * mad
    if sigma <= 1e-12:
        iqr = exact_quantile(residuals, 0.75) - exact_quantile(residuals, 0.25)
        sigma = iqr / 1.349
    if sigma <= 1e-12:
        mean_r = sum(residuals) / len(residuals)
        var_r = sum((r - mean_r) ** 2 for r in residuals) / len(residuals)
        sigma = math.sqrt(var_r)

    target_slot = (len(valid_values) - 1) % period_bins
    expected_target = slot_medians.get(target_slot, global_median)
    target_residual = target_val - expected_target

    if sigma > 1e-12:
        z_score = target_residual / sigma
    elif abs(target_residual) <= 1e-12:
        z_score = 0.0
    else:
        z_score = math.copysign(float(anomaly_threshold) + 1.0, target_residual)

    p_value = normal_two_sided_p_value(z_score)
    snap_cmp = _compare_snapshot_baseline(target_val, snapshot_baseline, float(anomaly_threshold))
    rolling_anomaly = abs(z_score) >= float(anomaly_threshold)
    snapshot_drift = bool(snap_cmp is not None and snap_cmp.get("driftDetected") is True)
    if snapshot_drift and snap_cmp is not None and _is_finite_number(snap_cmp.get("zScore")):
        p_value = min(p_value, normal_two_sided_p_value(float(snap_cmp["zScore"])))
    anomaly_detected = bool(rolling_anomaly or snapshot_drift)
    if rolling_anomaly:
        reason = "anomaly-detected"
    elif snapshot_drift:
        reason = "frozen-snapshot-drift-detected"
    else:
        reason = "within-baseline"

    return {
        "status": "anomaly" if anomaly_detected else "normal",
        "baselineStatus": "anomaly" if anomaly_detected else "matched",
        "reason": reason,
        "anomalyDetected": anomaly_detected,
        "zScore": round(z_score, 6),
        "pValue": p_value,
        "expectedValue": round(expected_target, 6),
        "observedValue": target_val,
        "binMinutes": bin_minutes,
        "anomalyThreshold": float(anomaly_threshold),
        "minBaselineDays": min_baseline_days,
        "minSamples": min_samples,
        "baselineDays": round(baseline_days, 4),
        "sampleCount": total_samples,
        "censoringDetected": censoring_detected,
        "censoredBinCount": censored_count,
        "quantiles": {
            "p50": exact_quantile(history_vals, 0.50),
            "p90": exact_quantile(history_vals, 0.90),
            "p95": exact_quantile(history_vals, 0.95),
            "p99": exact_quantile(history_vals, 0.99),
        },
        "snapshotComparison": snap_cmp,
    }


def evaluate_multi_series_baselines(
    series_map: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    alpha: float = DEFAULT_FDR_ALPHA,
    **kwargs: Any,
) -> dict[str, Any]:
    """Run rolling baseline checks across multiple hosts/metrics with Benjamini-Hochberg FDR control."""
    series_results: dict[str, dict[str, Any]] = {}
    tested_keys: list[str] = []
    tested_p_values: list[float] = []

    for key in sorted(series_map.keys()):
        res = series_decompose_anomalies(series_map[key], **kwargs)
        series_results[key] = res
        if res["status"] in ("normal", "anomaly"):
            tested_keys.append(key)
            tested_p_values.append(float(res["pValue"]))

    fdr = apply_fdr_bh(tested_p_values, alpha=alpha)
    confirmed_anomalies: list[str] = []
    for idx, key in enumerate(tested_keys):
        adj_p = fdr["adjustedPValues"][idx]
        is_fdr_rejected = fdr["rejected"][idx] and series_results[key]["anomalyDetected"]
        series_results[key]["adjustedPValue"] = adj_p
        series_results[key]["fdrRejected"] = is_fdr_rejected
        if is_fdr_rejected:
            confirmed_anomalies.append(key)
        elif series_results[key]["anomalyDetected"]:
            # Suppressed by multiple-testing FDR control
            series_results[key]["status"] = "normal"
            series_results[key]["baselineStatus"] = "matched"
            series_results[key]["reason"] = "fdr-suppressed"
            series_results[key]["anomalyDetected"] = False

    return {
        "alpha": float(alpha),
        "totalSeries": len(series_map),
        "testedSeries": len(tested_keys),
        "rejectedCount": len(confirmed_anomalies),
        "confirmedAnomalies": confirmed_anomalies,
        "fdr": fdr,
        "series": series_results,
    }


def _covariate_value(mapping: Mapping[str, Any], key: str) -> Any:
    if key in mapping:
        return mapping.get(key)
    lower = key.lower()
    for mk, mv in mapping.items():
        if str(mk).lower() == lower:
            return mv
    env = mapping.get("environment")
    if isinstance(env, Mapping):
        if key in env:
            return env.get(key)
        for mk, mv in env.items():
            if str(mk).lower() == lower:
                return mv
    ext = mapping.get("extensions")
    if isinstance(ext, Mapping):
        for ns in ext.values():
            if isinstance(ns, Mapping):
                for mk, mv in ns.items():
                    if str(mk).lower() == lower:
                        return mv
    return None


def _norm_covariate(key: str, val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (bool, int, float)):
        return val
    return str(val).strip().lower()


def _extract_maturity(record: Mapping[str, Any]) -> str:
    raw = record.get("maturity")
    if raw is None and isinstance(record.get("profile"), Mapping):
        raw = record["profile"].get("maturity")
    if raw is None and isinstance(record.get("extensions"), Mapping):
        for ns in record["extensions"].values():
            if isinstance(ns, Mapping) and ns.get("maturity") is not None:
                raw = ns.get("maturity")
                break
    return str(raw or "").strip().lower()


def match_c25_envelope(
    target_profile: Mapping[str, Any],
    observed_metrics: Mapping[str, Any],
    c25_records: Sequence[Mapping[str, Any]],
    *,
    tolerance_ratio: float = 0.0,
) -> dict[str, Any]:
    """Match target host pool covariates against C25 benchmark records (ADR 0059 + ADR 0082).

    Non-negotiable invariant: C25 mismatch, pilot-only, or C25 exceedance ALONE NEVER
    triggers `onFail: investigate` (`never_solo_investigate=True`, `triggersInvestigate=False`).
    """
    if not isinstance(target_profile, Mapping):
        raise TypeError("target_profile must be a mapping")
    if not isinstance(observed_metrics, Mapping):
        raise TypeError("observed_metrics must be a mapping")

    records = [r for r in (c25_records or []) if isinstance(r, Mapping)]
    if not records:
        return {
            "status": "uncomparable",
            "c25Status": "uncomparable",
            "reason": "no-c25-records",
            "maturity": None,
            "matchedRecordId": None,
            "mismatchedFields": list(C25_REQUIRED_COVARIATES),
            "exceededMetrics": [],
            "never_solo_investigate": True,
            "triggersInvestigate": False,
        }

    covariate_matched: list[Mapping[str, Any]] = []
    closest_mismatches: list[str] = list(C25_REQUIRED_COVARIATES)
    for rec in records:
        mismatches: list[str] = []
        for cov in C25_REQUIRED_COVARIATES:
            t_val = _norm_covariate(cov, _covariate_value(target_profile, cov))
            r_val = _norm_covariate(cov, _covariate_value(rec, cov))
            if t_val is None or r_val is None or t_val != r_val:
                mismatches.append(cov)
        if not mismatches:
            covariate_matched.append(rec)
        elif len(mismatches) < len(closest_mismatches):
            closest_mismatches = mismatches

    if not covariate_matched:
        return {
            "status": "uncomparable",
            "c25Status": "uncomparable",
            "reason": "covariate-mismatch",
            "maturity": None,
            "matchedRecordId": None,
            "mismatchedFields": closest_mismatches,
            "exceededMetrics": [],
            "never_solo_investigate": True,
            "triggersInvestigate": False,
        }

    comparable = [r for r in covariate_matched if _extract_maturity(r) in C25_COMPARABLE_MATURITIES]
    if not comparable:
        pilot_found = any(_extract_maturity(r) == "pilot" for r in covariate_matched)
        return {
            "status": "insufficient",
            "c25Status": "insufficient",
            "reason": "pilot-only-benchmark" if pilot_found else "missing-maturity-tier",
            "maturity": "pilot" if pilot_found else "unknown",
            "matchedRecordId": str(covariate_matched[0].get("id") or ""),
            "mismatchedFields": [],
            "exceededMetrics": [],
            "never_solo_investigate": True,
            "triggersInvestigate": False,
        }

    # Prefer replicated over measured.
    comparable.sort(key=lambda r: 0 if _extract_maturity(r) == "replicated" else 1)
    chosen = comparable[0]
    maturity = _extract_maturity(chosen)
    rec_metrics = chosen.get("metrics") if isinstance(chosen.get("metrics"), Mapping) else {}

    exceeded: list[dict[str, Any]] = []
    compared_count = 0
    for metric_name, obs_val in observed_metrics.items():
        if metric_name not in rec_metrics:
            continue
        ref_val = rec_metrics[metric_name]
        if isinstance(obs_val, Mapping) and isinstance(ref_val, Mapping):
            for pct_key in ("p50", "p95", "p90", "p99", "max"):
                if pct_key in obs_val and pct_key in ref_val:
                    ov = obs_val[pct_key]
                    rv = ref_val[pct_key]
                    if _is_finite_number(ov) and _is_finite_number(rv):
                        compared_count += 1
                        limit = float(rv) * (1.0 + max(0.0, float(tolerance_ratio)))
                        if float(ov) > limit:
                            exceeded.append(
                                {
                                    "metric": f"{metric_name}.{pct_key}",
                                    "observed": float(ov),
                                    "envelope": float(rv),
                                }
                            )
        elif _is_finite_number(obs_val) and _is_finite_number(ref_val):
            compared_count += 1
            limit = float(ref_val) * (1.0 + max(0.0, float(tolerance_ratio)))
            if float(obs_val) > limit:
                exceeded.append(
                    {
                        "metric": str(metric_name),
                        "observed": float(obs_val),
                        "envelope": float(ref_val),
                    }
                )

    if compared_count == 0:
        return {
            "status": "insufficient",
            "c25Status": "insufficient",
            "reason": "no-overlapping-metrics",
            "maturity": maturity,
            "matchedRecordId": str(chosen.get("id") or ""),
            "mismatchedFields": [],
            "exceededMetrics": [],
            "never_solo_investigate": True,
            "triggersInvestigate": False,
        }

    if exceeded:
        return {
            "status": "exceeded",
            "c25Status": "exceeded",
            "reason": "c25-envelope-exceeded",
            "maturity": maturity,
            "matchedRecordId": str(chosen.get("id") or ""),
            "mismatchedFields": [],
            "exceededMetrics": exceeded,
            "never_solo_investigate": True,
            "triggersInvestigate": False,
        }

    return {
        "status": "within-envelope",
        "c25Status": "within-envelope",
        "reason": "within-c25-envelope",
        "maturity": maturity,
        "matchedRecordId": str(chosen.get("id") or ""),
        "mismatchedFields": [],
        "exceededMetrics": [],
        "never_solo_investigate": True,
        "triggersInvestigate": False,
    }
