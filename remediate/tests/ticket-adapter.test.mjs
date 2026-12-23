import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { createTicketAdapter, triageTicket } from '../scripts/ticket-adapter.mjs';
import { computeFitnessVector, evaluateFitnessOutcome } from '../scripts/c35-fitness.mjs';

const require = createRequire(import.meta.url);
const ROOT = fileURLToPath(new URL('../', import.meta.url));
const Core = require(path.join(ROOT, 'site/portal/remediate-core.js'));

test('buildC24Plan and buildSwarmHandoff attach normalized ticketRef without breaking schema', () => {
  const ref = { provider: 'jira-jsm', ticketId: 'AVD-101', correlationId: 'corr-101' };
  const c24 = Core.buildC24Plan([Core.PLAYBOOKS[0]], { ticketRef: ref });
  assert.equal(c24.extensions['avd-ops-ticket'].schema, 'avd-ticket-ref/v1');
  assert.equal(c24.extensions['avd-ops-ticket'].ticketId, 'AVD-101');

  const handoff = Core.buildSwarmHandoff(Core.PLAYBOOKS[0], [], { ticketRef: ref });
  assert.equal(handoff.ticketRef.provider, 'jira-jsm');
  assert.equal(handoff.ticketRef.ticketId, 'AVD-101');
});

test('triageTicket diagnoses ticket, posts internal work note, and transitions to awaiting_approval', async () => {
  const adapter = createTicketAdapter({ provider: 'mock' });
  const created = await adapter.createTicket({
    title: 'FSLogix temporary profile on pooled desktop',
    description: 'User received Event ID 26 temporary profile after reconnect.',
  });

  const result = await triageTicket(adapter, created.id);
  assert.equal(result.ticketRef.ticketId, created.id);
  assert.equal(result.c24Plan.extensions['avd-ops-ticket'].ticketId, created.id);
  assert.equal(result.swarmHandoff.ticketRef.ticketId, created.id);

  const updated = await adapter.getTicket(created.id);
  assert.equal(updated.status, 'awaiting_approval');
  assert.equal(updated.comments.length, 1);
  assert.equal(updated.comments[0].internal, true);
  assert.match(updated.comments[0].body, /\[avd-remediate triage\]/);
});

test('servicenow provider is reserved for avd-servicenow', () => {
  assert.throws(() => createTicketAdapter({ provider: 'servicenow' }), /avd-servicenow/);
});

test('C35 computeFitnessVector and evaluateFitnessOutcome enforce Pareto, hysteresis, and health guards', () => {
  const pre = computeFitnessVector({
    c21: { checks: [{ status: 'pass' }, { status: 'pass' }, { status: 'fail' }, { status: 'pass' }] },
    c25: { logonDurationP95Sec: 40, userInputDelayP95Ms: 90 },
    telemetry: { fslogixErrorRate: 3.0 },
    linecheckScore: 92,
    idleHostHours: 4.0,
    securityPostureScore: 88,
  });
  assert.equal(pre.c21PassRate, 0.75);
  assert.equal(pre.logonDurationP95Sec, 40);

  // Improved when target improves >5% and no other metric regresses >5%
  const improved = evaluateFitnessOutcome({
    planId: 'ring0-fslogix-20261128-01',
    changeVariable: 'fslogix.vhdCompactPolicy',
    preFitness: pre,
    postFitness: { ...pre, logonDurationP95Sec: 28, fslogixErrorRate: 0.5 },
    targetMetric: 'logonDurationP95Sec',
  });
  assert.equal(improved.schema, 'avd-fitness-outcome/v1');
  assert.equal(improved.verdict, 'improved');

  // Hysteresis: +/-5% change is neutral
  const neutral = evaluateFitnessOutcome({
    planId: 'ring0-fslogix-20261128-02',
    changeVariable: 'fslogix.vhdCompactPolicy',
    preFitness: pre,
    postFitness: { ...pre, logonDurationP95Sec: 39 },
    targetMetric: 'logonDurationP95Sec',
  });
  assert.equal(neutral.verdict, 'neutral');

  // Pareto non-regression (Goodhart guard): idleHostHours improves but logonDurationP95Sec regresses >5%
  const regressed = evaluateFitnessOutcome({
    planId: 'ring0-autoscale-20261128-03',
    changeVariable: 'autoscale.minHosts',
    preFitness: pre,
    postFitness: { ...pre, idleHostHours: 1.0, logonDurationP95Sec: 55 },
    targetMetric: 'idleHostHours',
  });
  assert.equal(regressed.verdict, 'regressed');

  // External health degraded forces neutral
  const degraded = evaluateFitnessOutcome({
    planId: 'ring0-fslogix-20261128-04',
    changeVariable: 'fslogix.vhdCompactPolicy',
    externalHealthDegraded: true,
    preFitness: pre,
    postFitness: { ...pre, logonDurationP95Sec: 70 },
  });
  assert.equal(degraded.verdict, 'neutral');
});

test('5+2 adapter supports isInChangeWindow, recordOutcome, and scrubs outbound tenant data', async () => {
  const adapter = createTicketAdapter({
    provider: 'mock',
    initialTickets: [{ id: 'AVD-200', title: 'Slow logon', description: 'Check pool', status: 'awaiting_approval', inChangeWindow: true, comments: [] }],
  });
  assert.equal(await adapter.isInChangeWindow('AVD-200'), true);

  // Outbound redaction scrubs GUIDs/IPs
  await adapter.addWorkNote('AVD-200', 'Host 10.20.30.40 in 11111111-2222-3333-4444-555555555555 failed');
  const afterNote = await adapter.getTicket('AVD-200');
  assert.doesNotMatch(afterNote.comments[0].body, /10\.20\.30\.40/);
  assert.doesNotMatch(afterNote.comments[0].body, /11111111-2222-3333-4444-555555555555/);

  const c35 = evaluateFitnessOutcome({
    planId: 'ring0-fslogix-20261128-05',
    changeVariable: 'fslogix.vhdCompactPolicy',
    preFitness: { logonDurationP95Sec: 40 },
    postFitness: { logonDurationP95Sec: 28 },
  });
  await adapter.recordOutcome('AVD-200', c35);
  const afterOutcome = await adapter.getTicket('AVD-200');
  assert.equal(afterOutcome.lastOutcome.verdict, 'improved');
  assert.match(afterOutcome.comments[1].body, /\[avd-remediate C35 outcome\]/);
});
