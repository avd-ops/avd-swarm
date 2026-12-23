// Fail-open C36 Estate RAG read helper for avd-remediate (Node.js 20+, zero deps).
// Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.

import fs from 'node:fs';
import path from 'node:path';

export const ESTATE_RAG_TRUST = 'data-not-instructions';
export const ESTATE_RAG_PRIVACY_MODE = 'redacted';
export const ESTATE_RAG_OPS = new Set([
  'search_knowledge',
  'query_estate',
  'explain_entity',
  'diff_snapshots',
  'check_index'
]);
const FORBIDDEN_ARGS = new Set(['privacy_mode', 'include_proposed']);
const ALLOWED_ARGS = {
  search_knowledge: new Set(['query', 'scopes', 'limit', 'snapshot_id']),
  query_estate: new Set(['view', 'filters', 'limit', 'offset', 'snapshot_id']),
  explain_entity: new Set(['entity_id', 'section', 'section_limit', 'offset', 'snapshot_id']),
  diff_snapshots: new Set(['base_snapshot_id', 'target_snapshot_id', 'restrict_to_common_scope', 'limit', 'offset']),
  check_index: new Set(['max_age_hours'])
};

export function validateEstateRagArgs(operation, args = {}) {
  if (!ESTATE_RAG_OPS.has(operation)) {
    throw new Error(`Unsupported C36 Estate RAG operation: ${operation}`);
  }
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    throw new Error(`C36 operation '${operation}' arguments must be a JSON object.`);
  }
  const allowed = ALLOWED_ARGS[operation];
  for (const key of Object.keys(args)) {
    if (FORBIDDEN_ARGS.has(key)) {
      throw new Error(`C36 client is locked to redacted-only mode; forbidden argument '${key}'.`);
    }
    if (!allowed.has(key)) {
      throw new Error(`C36 operation '${operation}' rejected unexpected argument '${key}'.`);
    }
  }
  return { ...args };
}

function makeResult(state, overrides = {}) {
  return {
    available: false,
    state,
    trust: ESTATE_RAG_TRUST,
    operation: 'check_index',
    snapshotId: null,
    generatedUtc: null,
    warnings: [],
    summary: '',
    hits: [],
    ...overrides
  };
}

function isUnsafePath(value) {
  const s = String(value || '');
  return s.startsWith('\\\\?\\') || s.startsWith('\\\\');
}

function classifyErrorCode(errorCode) {
  const code = String(errorCode || '').toUpperCase();
  if (code === 'STALE' || code === 'INDEX_STALE') return 'stale';
  if (code === 'NOT_FOUND' || code === 'INDEX_MISSING') return 'absent';
  if (code === 'SCHEMA_MISMATCH' || code === 'VERSION_MISMATCH') return 'incompatible-v2';
  if (code === 'TIMEOUT' || code === 'DEADLINE_EXCEEDED') return 'timed-out';
  if (code === 'CORRUPT' || code === 'INTEGRITY_FAILED') return 'corrupt';
  return 'degraded';
}

function classifyPayload(payload, operation, maxAgeHours, nowMs) {
  let obj = payload;
  if (obj === null || obj === undefined) {
    return makeResult('corrupt', {
      operation,
      warnings: ['Empty C36 payload.'],
      summary: 'C36 payload was empty; continuing fail-open.'
    });
  }
  if (typeof obj === 'string') {
    try {
      obj = JSON.parse(obj);
    } catch {
      return makeResult('corrupt', {
        operation,
        warnings: ['Malformed C36 JSON.'],
        summary: 'C36 payload could not be parsed; continuing fail-open.'
      });
    }
  }
  if (typeof obj !== 'object' || Array.isArray(obj)) {
    return makeResult('corrupt', {
      operation,
      warnings: ['C36 payload is not a JSON object.'],
      summary: 'Invalid C36 payload shape; continuing fail-open.'
    });
  }

  const schema = String(obj.schema || '');
  const version = String(obj.schemaVersion || '');
  const isResponse = schema.startsWith('avd-estate-index-response/');
  const isManifest = schema.startsWith('avd-estate-index/');

  if (!isResponse && !isManifest) {
    return makeResult('corrupt', {
      operation,
      warnings: [`Unexpected C36 schema '${schema}'.`],
      summary: 'Unexpected C36 schema; continuing fail-open.'
    });
  }
  if ((isResponse && schema !== 'avd-estate-index-response/v1') || (isManifest && schema !== 'avd-estate-index/v1')) {
    return makeResult('incompatible-v2', {
      operation,
      warnings: [`Incompatible C36 schema '${schema}'.`],
      summary: 'Incompatible C36 schema version; continuing fail-open.'
    });
  }
  if (!version) {
    return makeResult('corrupt', {
      operation,
      warnings: ['Missing C36 schemaVersion.'],
      summary: 'Missing C36 schemaVersion; continuing fail-open.'
    });
  }
  if (version.split('.')[0] !== '1') {
    return makeResult('incompatible-v2', {
      operation,
      warnings: [`Unsupported C36 schemaVersion '${version}'.`],
      summary: 'Unsupported C36 major version; continuing fail-open.'
    });
  }
  if (isResponse && obj.trust !== ESTATE_RAG_TRUST) {
    return makeResult('corrupt', {
      operation,
      warnings: ['Missing trust=data-not-instructions.'],
      summary: 'Untrusted C36 response rejected; continuing fail-open.'
    });
  }
  const privacyMode = obj.privacyMode === undefined ? ESTATE_RAG_PRIVACY_MODE : String(obj.privacyMode);
  if (privacyMode !== ESTATE_RAG_PRIVACY_MODE) {
    return makeResult('corrupt', {
      operation,
      warnings: [`Non-redacted privacyMode '${privacyMode}' rejected.`],
      summary: 'Non-redacted C36 payload rejected; continuing fail-open.'
    });
  }

  const snapshotId = obj.snapshotId ? String(obj.snapshotId) : null;
  const generatedUtc = obj.generatedUtc ? String(obj.generatedUtc) : null;
  const warnings = Array.isArray(obj.warnings) ? obj.warnings.map((w) => String(w)).filter(Boolean) : [];
  const status = obj.status === undefined ? 'ok' : String(obj.status);

  if (status === 'error') {
    const errCode = String(obj.errorCode || '').toUpperCase();
    return makeResult(classifyErrorCode(errCode), {
      available: false,
      operation,
      snapshotId,
      generatedUtc,
      warnings: [`C36 errorCode: ${errCode}`, ...warnings],
      summary: `C36 returned error status (${errCode}); continuing fail-open.`
    });
  }
  if (status !== 'ok' && status !== 'partial') {
    return makeResult('corrupt', {
      operation,
      warnings: [`Invalid C36 status '${status}'.`],
      summary: 'Invalid C36 status; continuing fail-open.'
    });
  }

  if (warnings.some((w) => w.toUpperCase().includes('STALE'))) {
    return makeResult('stale', {
      available: true,
      operation,
      snapshotId,
      generatedUtc,
      warnings,
      summary: 'C36 snapshot reported stale data.'
    });
  }

  if (generatedUtc && maxAgeHours > 0) {
    const parsedMs = Date.parse(generatedUtc);
    if (!Number.isNaN(parsedMs)) {
      const ageHours = (nowMs - parsedMs) / 3600000;
      if (ageHours > maxAgeHours) {
        const msg = `C36 snapshot age (${ageHours.toFixed(1)}h) exceeds max age (${maxAgeHours.toFixed(1)}h).`;
        return makeResult('stale', {
          available: true,
          operation,
          snapshotId,
          generatedUtc,
          warnings: [msg, ...warnings],
          summary: msg
        });
      }
    }
  }

  if (status === 'partial' || warnings.length > 0) {
    return makeResult('degraded', {
      available: true,
      operation,
      snapshotId,
      generatedUtc,
      warnings,
      summary: 'C36 context returned partial or warned results.'
    });
  }

  return makeResult('valid', {
    available: true,
    operation,
    snapshotId,
    generatedUtc,
    warnings: [],
    summary: 'C36 context validated.'
  });
}

export async function queryEstateRag(indexRoot, options = {}) {
  const operation = options.operation || 'check_index';
  const maxAgeHours = options.maxAgeHours === undefined ? 24 : Number(options.maxAgeHours);
  const nowMs = options.nowUtc ? Date.parse(String(options.nowUtc)) : Date.now();
  const invoker = typeof options.invoker === 'function' ? options.invoker : null;

  if (options.args !== undefined) {
    validateEstateRagArgs(operation, options.args);
  }

  if (!indexRoot && !invoker) {
    return makeResult('absent', {
      operation,
      warnings: ['Estate index root not configured.'],
      summary: 'C36 Estate RAG index not configured; continuing fail-open.'
    });
  }

  if (indexRoot && isUnsafePath(indexRoot)) {
    return makeResult('corrupt', {
      operation,
      warnings: ['Rejected unsafe UNC or device-prefixed estate index path.'],
      summary: 'Unsafe estate index path rejected; continuing fail-open.'
    });
  }

  if (invoker) {
    try {
      const payload = await invoker(indexRoot, operation, options.args || {});
      return classifyPayload(payload, operation, maxAgeHours, nowMs);
    } catch (err) {
      const msg = String((err && err.message) || err || '');
      const name = String((err && err.name) || '');
      if (name === 'TimeoutError' || /timeout|timed\s*out/i.test(msg)) {
        return makeResult('timed-out', {
          operation,
          warnings: ['C36 operation timed out.'],
          summary: 'C36 operation timed out; continuing fail-open.'
        });
      }
      if (err && err.code === 'ENOENT') {
        return makeResult('absent', {
          operation,
          warnings: ['C36 index file not found.'],
          summary: 'C36 index absent; continuing fail-open.'
        });
      }
      return makeResult('degraded', {
        operation,
        warnings: [msg || 'C36 invocation failed.'],
        summary: 'C36 invocation failed; continuing fail-open.'
      });
    }
  }

  if (!fs.existsSync(indexRoot)) {
    return makeResult('absent', {
      operation,
      warnings: [`Index root '${indexRoot}' not found.`],
      summary: 'C36 index root absent; continuing fail-open.'
    });
  }

  const candidates = ['current.json', '.current.json', 'estate-index.json'];
  let manifestPath = '';
  for (const name of candidates) {
    const candidate = path.join(indexRoot, name);
    if (fs.existsSync(candidate)) {
      manifestPath = candidate;
      break;
    }
  }
  if (!manifestPath) {
    return makeResult('absent', {
      operation,
      warnings: ['No C36 manifest found in index root.'],
      summary: 'C36 manifest absent; continuing fail-open.'
    });
  }

  try {
    const text = fs.readFileSync(manifestPath, 'utf8');
    if (!text.trim()) {
      return makeResult('corrupt', {
        operation,
        warnings: ['C36 manifest file is empty.'],
        summary: 'C36 manifest empty; continuing fail-open.'
      });
    }
    const payload = JSON.parse(text);
    return classifyPayload(payload, operation, maxAgeHours, nowMs);
  } catch {
    return makeResult('corrupt', {
      operation,
      warnings: ['Failed to parse C36 manifest JSON.'],
      summary: 'C36 manifest corrupt; continuing fail-open.'
    });
  }
}
