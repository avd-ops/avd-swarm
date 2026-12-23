// Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ESTATE_RAG_TRUST,
  validateEstateRagArgs,
  queryEstateRag
} from '../scripts/estate-rag-client.mjs';
import { createRemediationServer } from '../scripts/server.mjs';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const NOW_UTC = '2026-12-22T18:00:00Z';

function writeJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', 'utf8');
}

async function callChat(serverOpts, question = 'FSLogix Kerberos 0x0000052e') {
  const srv = createRemediationServer(serverOpts);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const status = await (await fetch(`${base}/api/status`)).json();
    const res = await fetch(`${base}/api/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-AVD-CSRF': status.csrfToken },
      body: JSON.stringify({ question })
    });
    assert.equal(res.status, 200);
    const chat = await res.json();
    return { status, chat };
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('validateEstateRagArgs refuses escalation and unexpected arguments', () => {
  assert.deepEqual(validateEstateRagArgs('check_index', { max_age_hours: 12 }), { max_age_hours: 12 });
  assert.throws(() => validateEstateRagArgs('search_knowledge', { query: 'x', scopes: ['vault'], privacy_mode: 'raw' }), /forbidden argument/);
  assert.throws(() => validateEstateRagArgs('search_knowledge', { query: 'x', scopes: ['vault'], include_proposed: true }), /forbidden argument/);
  assert.throws(() => validateEstateRagArgs('check_index', { unexpected: 1 }), /unexpected argument/);
  assert.throws(() => validateEstateRagArgs('unknown_op', {}), /Unsupported/);
});

test('queryEstateRag classifies all 7 fail-open states and rejects UNC paths without throwing', async () => {
  const tmpBase = fs.mkdtempSync(path.join(ROOT, 'tmp-c36-'));
  try {
    const absent = await queryEstateRag(path.join(tmpBase, 'missing'), { nowUtc: NOW_UTC });
    assert.equal(absent.state, 'absent');
    assert.equal(absent.available, false);
    assert.equal(absent.trust, ESTATE_RAG_TRUST);

    const unc = await queryEstateRag('\\\\server\\share\\idx', { nowUtc: NOW_UTC });
    assert.equal(unc.state, 'corrupt');
    assert.equal(unc.available, false);

    const devPath = await queryEstateRag('\\\\?\\C:\\idx', { nowUtc: NOW_UTC });
    assert.equal(devPath.state, 'corrupt');
    assert.equal(devPath.available, false);

    const validDir = path.join(tmpBase, 'valid');
    writeJson(path.join(validDir, 'current.json'), {
      schema: 'avd-estate-index/v1',
      schemaVersion: '1.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-1',
      generatedUtc: '2026-12-22T17:00:00Z'
    });
    const valid = await queryEstateRag(validDir, { nowUtc: NOW_UTC });
    assert.equal(valid.state, 'valid');
    assert.equal(valid.available, true);

    const staleDir = path.join(tmpBase, 'stale');
    writeJson(path.join(staleDir, 'current.json'), {
      schema: 'avd-estate-index/v1',
      schemaVersion: '1.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-old',
      generatedUtc: '2026-12-20T00:00:00Z'
    });
    const stale = await queryEstateRag(staleDir, { maxAgeHours: 24, nowUtc: NOW_UTC });
    assert.equal(stale.state, 'stale');
    assert.equal(stale.available, true);

    const corruptDir = path.join(tmpBase, 'corrupt');
    fs.mkdirSync(corruptDir, { recursive: true });
    fs.writeFileSync(path.join(corruptDir, 'current.json'), '{not-json', 'utf8');
    const corrupt = await queryEstateRag(corruptDir, { nowUtc: NOW_UTC });
    assert.equal(corrupt.state, 'corrupt');
    assert.equal(corrupt.available, false);

    const v2Dir = path.join(tmpBase, 'v2');
    writeJson(path.join(v2Dir, 'current.json'), {
      schema: 'avd-estate-index/v2',
      schemaVersion: '2.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-v2',
      generatedUtc: '2026-12-22T17:00:00Z'
    });
    const v2 = await queryEstateRag(v2Dir, { nowUtc: NOW_UTC });
    assert.equal(v2.state, 'incompatible-v2');
    assert.equal(v2.available, false);

    const timedOut = await queryEstateRag(validDir, {
      nowUtc: NOW_UTC,
      invoker: async () => {
        const err = new Error('operation timed out');
        err.name = 'TimeoutError';
        throw err;
      }
    });
    assert.equal(timedOut.state, 'timed-out');
    assert.equal(timedOut.available, false);

    const degraded = await queryEstateRag(validDir, {
      nowUtc: NOW_UTC,
      invoker: async () => ({
        schema: 'avd-estate-index-response/v1',
        schemaVersion: '1.0.0',
        status: 'partial',
        trust: ESTATE_RAG_TRUST,
        privacyMode: 'redacted',
        generatedUtc: '2026-12-22T17:00:00Z',
        warnings: ['FTS_UNAVAILABLE']
      })
    });
    assert.equal(degraded.state, 'degraded');
    assert.equal(degraded.available, true);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('server /api/status and /api/chat preserve deterministic fields across all 7 C36 fail-open states', async () => {
  const tmpBase = fs.mkdtempSync(path.join(ROOT, 'tmp-c36-srv-'));
  const vaultDir = path.join(tmpBase, 'private-vault');
  fs.mkdirSync(vaultDir, { recursive: true });
  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

  try {
    const baseOpts = {
      vaultPath: vaultDir,
      assessPath: path.join(tmpBase, 'no-assess'),
      secondBrainPath: path.join(tmpBase, 'no-brain'),
      learnSearch: false
    };
    const baseline = await callChat(baseOpts);
    assert.equal(baseline.status.sources.estateRag.trust, ESTATE_RAG_TRUST);
    assert.equal(baseline.status.sources.estateRag.state, 'absent');
    assert.equal(baseline.chat.estateRag.trust, ESTATE_RAG_TRUST);

    const validDir = path.join(tmpBase, 's-valid');
    writeJson(path.join(validDir, 'current.json'), {
      schema: 'avd-estate-index/v1',
      schemaVersion: '1.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-valid',
      generatedUtc: nowIso
    });
    const staleDir = path.join(tmpBase, 's-stale');
    writeJson(path.join(staleDir, 'current.json'), {
      schema: 'avd-estate-index/v1',
      schemaVersion: '1.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-stale',
      generatedUtc: '2025-01-01T00:00:00Z'
    });
    const corruptDir = path.join(tmpBase, 's-corrupt');
    fs.mkdirSync(corruptDir, { recursive: true });
    fs.writeFileSync(path.join(corruptDir, 'current.json'), '{broken', 'utf8');
    const v2Dir = path.join(tmpBase, 's-v2');
    writeJson(path.join(v2Dir, 'current.json'), {
      schema: 'avd-estate-index/v2',
      schemaVersion: '2.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-v2',
      generatedUtc: nowIso
    });
    const degradedDir = path.join(tmpBase, 's-degraded');
    writeJson(path.join(degradedDir, 'current.json'), {
      schema: 'avd-estate-index/v1',
      schemaVersion: '1.0.0',
      privacyMode: 'redacted',
      snapshotId: 'snap-deg',
      generatedUtc: nowIso,
      status: 'partial',
      warnings: ['FTS_DEGRADED']
    });

    const cases = [
      { expected: 'absent', extra: { estateIndexPath: path.join(tmpBase, 's-missing') } },
      { expected: 'valid', extra: { estateIndexPath: validDir } },
      { expected: 'stale', extra: { estateIndexPath: staleDir } },
      { expected: 'corrupt', extra: { estateIndexPath: corruptDir } },
      { expected: 'incompatible-v2', extra: { estateIndexPath: v2Dir } },
      {
        expected: 'timed-out',
        extra: {
          estateIndexPath: validDir,
          estateRagInvoker: async () => {
            const err = new Error('timed out');
            err.name = 'TimeoutError';
            throw err;
          }
        }
      },
      { expected: 'degraded', extra: { estateIndexPath: degradedDir } }
    ];

    for (const c of cases) {
      const { status, chat } = await callChat({ ...baseOpts, ...c.extra });
      assert.equal(status.sources.estateRag.state, c.expected, c.expected);
      assert.equal(status.sources.estateRag.trust, ESTATE_RAG_TRUST, c.expected);
      assert.equal(chat.estateRag.state, c.expected, c.expected);
      assert.equal(chat.estateRag.trust, ESTATE_RAG_TRUST, c.expected);
      assert.equal(chat.playbookId, baseline.chat.playbookId, c.expected);
      assert.equal(chat.bottomLine, baseline.chat.bottomLine, c.expected);
      assert.equal(chat.mode, baseline.chat.mode, c.expected);
      assert.deepEqual(chat.sourceHits, baseline.chat.sourceHits, c.expected);
    }
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});
