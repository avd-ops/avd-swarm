import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

import {
  THREAT_TRIAGE_SCHEMA,
  SECRET_TOP_SECRET_MESSAGE,
  loadC38Register,
  stripRawCaptureText,
  sanitizeRawCapture,
  resolveTriageEnvironment,
  computeEvidenceFreshness,
  convertCloudParityToC26,
  evaluateWaivers,
  summarizeWaiversPublic,
  triageThreats
} from '../scripts/threat-triage.mjs';

const require = createRequire(import.meta.url);
const REMEDIATE_ROOT = fileURLToPath(new URL('../', import.meta.url));
const REPO_ROOT = path.resolve(REMEDIATE_ROOT, '..');
const Core = require(path.join(REMEDIATE_ROOT, 'site/portal/remediate-core.js'));

const NOW_ISO = '2026-12-30T12:00:00Z';

test('loadC38Register verifies pinned avd-assess@v5.11.0 SHA-256 and register schema', () => {
  const { register, sha256 } = loadC38Register(REPO_ROOT);
  assert.equal(register.schema, 'avd-threat-register/v1');
  assert.equal(sha256, '35a56ac348a3341a1cbeb1de73d443655646dac2a0720232196c57dc235ba5eb');
  assert.ok(Array.isArray(register.threats) && register.threats.length >= 18);
});

test('C39 triageThreats correlates AVD-Txx/CVE/C34/waivers and omits approvedBy and reason', () => {
  const { register, sha256 } = loadC38Register(REPO_ROOT);
  const waivers = [
    {
      controlId: 't06-pooled-restrict-rdp-redirection',
      threatId: 'AVD-T06',
      issuedUtc: '2026-12-01T00:00:00Z',
      expiresUtc: '2027-02-01T00:00:00Z',
      approvedBy: 'approver' + '@contoso.com',
      reason: 'private internal waiver text that must never be projected'
    }
  ];

  const c39 = triageThreats({
    repoRoot: REPO_ROOT,
    register,
    c38Sha256: sha256,
    threatIds: ['AVD-T06', 'AVD-T08'],
    cloud: 'commercial',
    graphCloud: 'commercial',
    c34: { checks: { 'rdp-redirection-restricted': 'fail', 'screen-capture-protection-enabled': 'pass' } },
    securityWaivers: waivers,
    nowUtc: NOW_ISO
  });

  assert.equal(c39.schema, THREAT_TRIAGE_SCHEMA);
  const byId = Object.fromEntries(c39.findings.map((f) => [f.findingId, f]));
  assert.equal(byId['AVD-T06:t06-pooled-restrict-rdp-redirection'].status, 'waived');
  assert.equal(byId['AVD-T06:t06-pooled-restrict-rdp-redirection'].waiverStatus, 'active');
  assert.equal(byId['AVD-T08:t08-screen-capture-protection-on'].status, 'mitigated');

  const serialized = JSON.stringify(c39);
  assert.equal(serialized.includes('approvedBy'), false);
  assert.equal(serialized.includes('private internal waiver text'), false);

  const pubSummary = summarizeWaiversPublic(waivers, register, NOW_ISO);
  assert.deepEqual(pubSummary, { activeWaiverCount: 1, expiredWaiverCount: 0, invalidWaiverCount: 0 });
});

test('C26 split cloud/graph resolution fails closed on usgov without graphCloud and Secret/Top Secret', () => {
  const { register, sha256 } = loadC38Register(REPO_ROOT);
  const govEnv = resolveTriageEnvironment({ cloud: 'usgov' });
  assert.equal(govEnv.azureCloud, 'azure-usgov');
  assert.equal(govEnv.graphCloud, 'none');
  assert.equal(govEnv.graphFailClosed, true);

  const govTriage = triageThreats({
    repoRoot: REPO_ROOT,
    register,
    c38Sha256: sha256,
    threatIds: ['AVD-T01'],
    cloud: 'usgov',
    c34: { checks: { 'entra-ca-avd-mfa': 'pass' } },
    nowUtc: NOW_ISO
  });
  assert.ok(govTriage.findings.length > 0);
  for (const f of govTriage.findings) {
    assert.equal(f.status, 'blocked');
    assert.match(f.blockedReason, /graphCloud/i);
  }

  for (const secretCloud of ['ussec', 'usnat', 'secret', 'top-secret']) {
    assert.throws(
      () => triageThreats({ repoRoot: REPO_ROOT, register, c38Sha256: sha256, cloud: secretCloud, nowUtc: NOW_ISO }),
      new RegExp(SECRET_TOP_SECRET_MESSAGE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    );
    const soft = triageThreats({
      repoRoot: REPO_ROOT,
      register,
      c38Sha256: sha256,
      cloud: secretCloud,
      nowUtc: NOW_ISO,
      failOnUnsupportedCloud: false
    });
    assert.equal(soft.blockedReason, SECRET_TOP_SECRET_MESSAGE);
  }

  const freshProof = { status: 'lab_verified', verifiedUtc: '2026-12-20T00:00:00Z', reverifyAfterDays: 30 };
  const expiredProof = { status: 'lab_verified', verifiedUtc: '2026-10-01T00:00:00Z', reverifyAfterDays: 30 };
  assert.equal(computeEvidenceFreshness(freshProof, NOW_ISO), 'current');
  assert.equal(computeEvidenceFreshness(expiredProof, NOW_ISO), 'expired');
  assert.deepEqual(convertCloudParityToC26('Verified', freshProof, NOW_ISO), { c26Value: true, evidenceFreshness: 'current' });
  assert.deepEqual(convertCloudParityToC26('Verified', expiredProof, NOW_ISO), { c26Value: 'unknown', evidenceFreshness: 'expired' });
  assert.deepEqual(convertCloudParityToC26('Unsupported', freshProof, NOW_ISO), { c26Value: false, evidenceFreshness: 'current' });
  assert.deepEqual(convertCloudParityToC26('Documented', freshProof, NOW_ISO), { c26Value: 'unknown', evidenceFreshness: 'current' });
  assert.deepEqual(convertCloudParityToC26('N/A', null, NOW_ISO), { c26Value: null, evidenceFreshness: 'none' });
});

test('evaluateWaivers enforces expiration, >180d, calendar dates, duplicates, and non-waivable floor', () => {
  const { register } = loadC38Register(REPO_ROOT);
  const cases = [
    ['expired', { controlId: 't06-pooled-restrict-rdp-redirection', threatId: 'AVD-T06', issuedUtc: '2026-11-01T00:00:00Z', expiresUtc: '2026-12-15T00:00:00Z' }, 'expired'],
    ['over180d', { controlId: 't06-pooled-restrict-rdp-redirection', threatId: 'AVD-T06', issuedUtc: '2026-12-01T00:00:00Z', expiresUtc: '2027-07-01T00:00:00Z' }, 'invalid'],
    ['feb30', { controlId: 't06-pooled-restrict-rdp-redirection', threatId: 'AVD-T06', issuedUtc: '2026-02-30T00:00:00Z', expiresUtc: '2026-03-30T00:00:00Z' }, 'invalid'],
    ['nonWaivable', { controlId: 't11-zero-rbac-session-host-mi-imds', threatId: 'AVD-T11', issuedUtc: '2026-12-01T00:00:00Z', expiresUtc: '2027-01-15T00:00:00Z' }, 'invalid'],
    ['active', { controlId: 't06-pooled-restrict-rdp-redirection', threatId: 'AVD-T06', issuedUtc: '2026-12-01T00:00:00Z', expiresUtc: '2027-01-15T00:00:00Z' }, 'active']
  ];

  for (const [label, item, expected] of cases) {
    const res = evaluateWaivers([item], register, NOW_ISO);
    assert.equal(res.byPair[`${item.controlId}|${item.threatId}`].waiverStatus, expected, label);
  }
});

test('raw-capture firewall blocks guest event logs, Ghost Trap contents, and raw external feeds', () => {
  const rawSamples = [
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventID>4688</EventID><NewProcessName>cmd.exe</NewProcessName></Event>",
    'EventID=4104 ScriptBlockText=Write-Host pwn',
    '4663 ObjectName=C:\\Windows\\System32 AccessMask=0x1 SecurityEvent',
    'ghostTrap: true avd-security-canary=true canary file contents',
    '<rss><channel><item><description>raw feed item</description></item></channel></rss>'
  ];
  for (const sample of rawSamples) {
    const out = stripRawCaptureText(sample);
    assert.equal(out.blocked, true, sample);
    assert.match(out.text, /^\[withheld:/);
  }

  const mixed = {
    rows: [
      { EventID: '4688', CommandLine: 'whoami' },
      { name: 'trap-host', tags: { 'avd-security-canary': 'true' } },
      { name: 'healthy-host', status: 'Available' }
    ],
    rawFeedBody: 'unredacted external body'
  };
  const san = sanitizeRawCapture(mixed, { rejectRaw: false });
  assert.equal(san.blocked, true);
  const json = JSON.stringify(san.payload);
  assert.equal(json.includes('whoami'), false);
  assert.equal(json.includes('trap-host'), false);
  assert.equal(json.includes('unredacted external body'), false);
  assert.equal(json.includes('healthy-host'), true);

  assert.throws(() => sanitizeRawCapture(mixed, { rejectRaw: true }), /raw-capture firewall/);
});

test('remediate-core.js preserves PLAYBOOKS, DOMAINS, and C24 parity untouched', () => {
  const catalog = JSON.parse(fs.readFileSync(path.join(REMEDIATE_ROOT, 'playbooks/catalog.json'), 'utf8'));
  assert.deepEqual(Core.PLAYBOOKS, catalog.playbooks);
  assert.deepEqual(Core.DOMAINS, catalog.domains);
});

test('DoD parity normalization, spaced Top Secret cloud, and C11 negative-counter / wildcard triage parity', () => {
  const { register } = loadC38Register(REPO_ROOT);
  const dodReg = structuredClone(register);
  const t06 = dodReg.threats.find((t) => t.id === 'AVD-T06');
  t06.cloudParity.dod = 'Verified';
  t06.proofByCloud.dod = { status: 'lab_verified', verifiedUtc: '2026-12-20T00:00:00Z', reverifyAfterDays: 30 };
  const t01 = dodReg.threats.find((t) => t.id === 'AVD-T01');
  t01.cloudParity.dod = 'Unsupported';

  const dodRes = triageThreats({
    repoRoot: REPO_ROOT,
    register: dodReg,
    threatIds: ['AVD-T06', 'AVD-T01'],
    azureCloud: 'azure-dod',
    graphCloud: 'm365-dod',
    c34: { checks: { 'rdp-redirection-restricted': 'pass', 'entra-ca-avd-mfa': 'pass' } },
    nowUtc: NOW_ISO
  });
  const byId = Object.fromEntries(dodRes.findings.map((f) => [f.findingId, f]));
  assert.equal(byId['AVD-T06:t06-pooled-restrict-rdp-redirection'].status, 'mitigated');
  assert.equal(byId['AVD-T06:t06-pooled-restrict-rdp-redirection'].evidenceFreshness, 'current');
  assert.equal(byId['AVD-T01:t01-ca-avd-report-only'].status, 'blocked');
  assert.match(byId['AVD-T01:t01-ca-avd-report-only'].blockedReason, /Unsupported/i);

  // Spaced "Top Secret" fails closed with SECRET_TOP_SECRET_MESSAGE
  const spEnv = resolveTriageEnvironment({ cloud: 'Top Secret' });
  assert.equal(spEnv.supported, false);
  assert.equal(spEnv.blockedReason, SECRET_TOP_SECRET_MESSAGE);
  const spSoft = triageThreats({
    repoRoot: REPO_ROOT,
    register,
    cloud: 'Top Secret',
    nowUtc: NOW_ISO,
    failOnUnsupportedCloud: false
  });
  assert.equal(spSoft.blockedReason, SECRET_TOP_SECRET_MESSAGE);

  // C11 negative counters & wildcard matching without C34
  const c11Mitigated = {
    subscriptions: [{
      id: 'sub-01',
      hostPools: [{
        id: 'hp-01',
        sessionHosts: { trustedLaunch: 4, notTrustedLaunch: 0 }
      }],
      storageAccounts: [{
        id: 'stg-01',
        privateEndpoint: true,
        networkDefaultAction: 'Deny',
        sharedKeyAccess: false
      }]
    }],
    entra: { kerberosStoragePrincipalsReady: true },
    intune: { win365: { localAdminDisabled: true } }
  };
  const resMitigated = triageThreats({
    repoRoot: REPO_ROOT,
    register,
    threatIds: ['AVD-T09', 'AVD-T15'],
    cloud: 'commercial',
    graphCloud: 'commercial',
    c11: c11Mitigated,
    nowUtc: NOW_ISO
  });
  assert.equal(resMitigated.sourceSnapshots.collectionStatus, 'collected_nonempty');
  const mitMap = Object.fromEntries(resMitigated.findings.map((f) => [f.findingId, f]));
  assert.equal(mitMap['AVD-T09:t09-trusted-launch-secure-boot-vtpm'].status, 'mitigated');
  assert.equal(mitMap['AVD-T15:t15-storage-disable-shared-key'].status, 'mitigated');

  const c11Affected = {
    subscriptions: [{
      id: 'sub-01',
      hostPools: [{
        id: 'hp-01',
        sessionHosts: { notTrustedLaunch: 2 }
      }]
    }]
  };
  const resAffected = triageThreats({
    repoRoot: REPO_ROOT,
    register,
    threatIds: ['AVD-T09'],
    cloud: 'commercial',
    graphCloud: 'commercial',
    c11: c11Affected,
    nowUtc: NOW_ISO
  });
  const affMap = Object.fromEntries(resAffected.findings.map((f) => [f.findingId, f]));
  assert.equal(affMap['AVD-T09:t09-trusted-launch-secure-boot-vtpm'].status, 'affected');
});

test('parsed KEV/MSRC JSON, Trojan Source bidi stripping, and buildRedactedLlmPrompt firewall', () => {
  const parsedKev = {
    catalogVersion: '2026.12.30',
    vulnerabilities: [{ cveID: 'CVE-2026-0001', shortDescription: 'KEV raw body' }]
  };
  const parsedMsrc = {
    DocumentTitle: 'MSRC Security Updates',
    Vulnerability: [{ CVE: 'CVE-2026-0002', Notes: [{ Value: 'MSRC raw body' }] }]
  };
  for (const feed of [parsedKev, parsedMsrc]) {
    const clean = sanitizeRawCapture(feed, { rejectRaw: false });
    assert.equal(clean.blocked, true);
    assert.equal(clean.payload, undefined);
    assert.ok(clean.reasons.includes('unredacted_external_feed'));
    assert.throws(() => sanitizeRawCapture(feed, { rejectRaw: true }), /raw-capture firewall/);
  }

  const rlo = String.fromCharCode(0x202e);
  const pdf = String.fromCharCode(0x202c);
  const bidiRes = stripRawCaptureText(`host${rlo}admin${pdf}`);
  assert.equal(bidiRes.blocked, true);
  assert.ok(bidiRes.reasons.includes('invisible_bidi_chars'));
  assert.equal(bidiRes.text.includes(rlo), false);
  assert.equal(bidiRes.text.includes(pdf), false);

  const nonJwt = 'nonjwt-reg-' + 'secret-5555';
  const prompt = Core.buildRedactedLlmPrompt(
    `Troubleshoot${rlo} FSLogix EventID=4688 NewProcessName=cmd.exe${pdf}`,
    {
      c11: { registrationToken: nonJwt, rawFeedBody: 'unredacted feed' },
      vaultNotes: [{ path: 'notes/a.md', title: 'Trap', summary: `avd-security-canary=true ${nonJwt}` }]
    }
  );
  const combinedPrompt = `${prompt.userPrompt}\n${prompt.systemPrompt}`;
  assert.equal(combinedPrompt.includes('NewProcessName'), false);
  assert.equal(combinedPrompt.includes(nonJwt), false);
  assert.equal(combinedPrompt.includes(rlo), false);
  assert.equal(combinedPrompt.includes('avd-security-canary'), false);
});

