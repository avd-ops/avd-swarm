/**
 * C35 (avd-fitness-outcome/v1) fitness vector computation and bounded RSI outcome evaluation.
 * Implements the Pareto non-regression rule, +/-5% hysteresis band, and external-health guard
 * from avd-ops bounded-rsi-spec.md and avd-assess fitness-outcome.schema.json.
 */

const LOWER_IS_BETTER = new Set([
  'logonDurationP95Sec',
  'userInputDelayP95Ms',
  'fslogixErrorRate',
  'idleHostHours',
]);

const HIGHER_IS_BETTER = new Set([
  'linecheckScore',
  'c21PassRate',
  'securityPostureScore',
]);

const HYSTERESIS = 0.05;

/**
 * Extract a redacted C35 fitnessVector from C11, C21, C25, host telemetry, and optional scores.
 */
export function computeFitnessVector({
  c21 = null,
  c25 = null,
  telemetry = null,
  linecheckScore = null,
  idleHostHours = null,
  securityPostureScore = null,
} = {}) {
  const vec = {};

  const logon = telemetry?.logonDurationP95Sec ?? c25?.metrics?.logonDurationP95Sec ?? c25?.logonDurationP95Sec;
  if (typeof logon === 'number' && logon >= 0) vec.logonDurationP95Sec = logon;

  const uid = telemetry?.userInputDelayP95Ms ?? c25?.metrics?.userInputDelayP95Ms ?? c25?.userInputDelayP95Ms;
  if (typeof uid === 'number' && uid >= 0) vec.userInputDelayP95Ms = uid;

  if (typeof linecheckScore === 'number' && linecheckScore >= 0 && linecheckScore <= 100) {
    vec.linecheckScore = linecheckScore;
  }

  const fslogix = telemetry?.fslogixErrorRate;
  if (typeof fslogix === 'number' && fslogix >= 0) vec.fslogixErrorRate = fslogix;

  if (c21 && Array.isArray(c21.checks) && c21.checks.length > 0) {
    const passed = c21.checks.filter((c) => String(c.status || '').toLowerCase() === 'pass').length;
    vec.c21PassRate = Number((passed / c21.checks.length).toFixed(4));
  } else if (typeof c21?.passRate === 'number' && c21.passRate >= 0 && c21.passRate <= 1) {
    vec.c21PassRate = c21.passRate;
  }

  if (typeof idleHostHours === 'number' && idleHostHours >= 0) vec.idleHostHours = idleHostHours;
  if (typeof securityPostureScore === 'number' && securityPostureScore >= 0 && securityPostureScore <= 100) {
    vec.securityPostureScore = securityPostureScore;
  }

  return vec;
}

function relativeDelta(metric, preVal, postVal) {
  if (typeof preVal !== 'number' || typeof postVal !== 'number') return 0;
  if (preVal === 0) {
    if (postVal === 0) return 0;
    return LOWER_IS_BETTER.has(metric) ? -1 : 1;
  }
  const raw = (postVal - preVal) / Math.abs(preVal);
  // Positive normalized delta means improvement; negative means regression.
  return LOWER_IS_BETTER.has(metric) ? -raw : raw;
}

/**
 * Evaluate preFitness vs postFitness and emit a C35 avd-fitness-outcome/v1 payload.
 */
export function evaluateFitnessOutcome({
  planId,
  sourceContract = 'C24',
  ring = 'ring-0',
  changeVariable,
  soakStage = 't-plus-24h',
  digitalTwinVerdict = 'skipped',
  externalHealthDegraded = false,
  preFitness = {},
  simulatedFitness = null,
  postFitness = {},
  rollbackTriggered = false,
  targetMetric = null,
  notes = '',
  generatedUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
} = {}) {
  if (!planId || !changeVariable) {
    throw new Error('planId and changeVariable are required for C35 fitness outcome evaluation.');
  }

  let verdict = 'neutral';
  if (!externalHealthDegraded) {
    const metrics = [...new Set([...Object.keys(preFitness), ...Object.keys(postFitness)])].filter(
      (m) => (LOWER_IS_BETTER.has(m) || HIGHER_IS_BETTER.has(m))
        && typeof preFitness[m] === 'number'
        && typeof postFitness[m] === 'number',
    );

    let anyRegressed = false;
    let targetImproved = false;

    for (const m of metrics) {
      const delta = relativeDelta(m, preFitness[m], postFitness[m]);
      if (delta < -HYSTERESIS) anyRegressed = true;
      if (targetMetric ? m === targetMetric && delta > HYSTERESIS : delta > HYSTERESIS) {
        targetImproved = true;
      }
    }

    if (anyRegressed || rollbackTriggered) verdict = 'regressed';
    else if (targetImproved) verdict = 'improved';
  }

  const out = {
    schema: 'avd-fitness-outcome/v1',
    planId,
    sourceContract,
    ring,
    changeVariable,
    generatedUtc,
    soakStage,
    digitalTwinVerdict,
    externalHealthDegraded: Boolean(externalHealthDegraded),
    preFitness,
    postFitness,
    verdict,
    rollbackTriggered: Boolean(rollbackTriggered),
  };
  if (simulatedFitness && Object.keys(simulatedFitness).length > 0) {
    out.simulatedFitness = simulatedFitness;
  }
  if (notes) out.notes = String(notes).slice(0, 500);
  return out;
}
