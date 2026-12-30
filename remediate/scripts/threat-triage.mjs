import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const Core = require('../site/portal/remediate-core.js');

export const THREAT_TRIAGE_SCHEMA = Core.THREAT_TRIAGE_SCHEMA;
export const SECRET_TOP_SECRET_MESSAGE = Core.SECRET_TOP_SECRET_MESSAGE;

export function loadC38Register(repoRoot, registerPath) {
  const target = registerPath
    ? path.resolve(registerPath)
    : path.join(path.resolve(repoRoot || path.resolve(import.meta.dirname, '../..')), 'contracts', 'threat-register.json');
  const bytes = fs.readFileSync(target);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  const register = JSON.parse(bytes.toString('utf8'));
  if (!register || register.schema !== 'avd-threat-register/v1') {
    throw new Error(`Invalid C38 threat register at ${target}`);
  }
  return { register, sha256 };
}

export function stripRawCaptureText(text) {
  return Core.stripRawCaptureText(text);
}

export function sanitizeRawCapture(payload, opts) {
  return Core.sanitizeRawCapture(payload, opts);
}

export function resolveTriageEnvironment(opts) {
  return Core.resolveTriageEnvironment(opts);
}

export function computeEvidenceFreshness(proofEntry, nowUtc) {
  return Core.computeEvidenceFreshness(proofEntry, nowUtc);
}

export function convertCloudParityToC26(parityState, proofEntry, nowUtc) {
  return Core.convertCloudParityToC26(parityState, proofEntry, nowUtc);
}

export function evaluateWaivers(waivers, register, nowUtc) {
  return Core.evaluateWaivers(waivers, register, nowUtc);
}

export function summarizeWaiversPublic(waivers, register, nowUtc) {
  return Core.summarizeWaiversPublic(waivers, register, nowUtc);
}

export function triageThreats(opts = {}) {
  if (!opts.register) {
    const loaded = loadC38Register(opts.repoRoot, opts.registerPath);
    return Core.triageThreats({
      ...opts,
      register: loaded.register,
      c38Sha256: opts.c38Sha256 || loaded.sha256
    });
  }
  return Core.triageThreats(opts);
}
