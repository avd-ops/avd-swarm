/* avd-ops FederalAVD paste-back deployment stepper core v1.1.0: deploy-core.js.
 * Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
 *
 * Wraps the immutable Portal Engine v1.2.0 modules (core.js, blocks.js, runin.js, statelines.js, redact.js)
 * with zero network access, zero DOM innerHTML, zero localStorage, and zero probe.js dependency.
 * Consumes site/deploy/deploy-contract.json as the single source of truth alongside FederalAvdDeploy.psm1.
 * Implements ADR 0064, docs/federalavd-deploy-stepper-spec.md, and docs/federalavd-cli-harness-spec.md.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(
      require('../assets/engine/core.js'),
      require('../assets/engine/blocks.js'),
      require('../assets/engine/runin.js'),
      require('../assets/engine/statelines.js'),
      require('../assets/engine/redact.js'),
      require('./deploy-contract.json')
    );
  } else {
    const e = root.AvdOpsEngine;
    const d = root.AvdOpsDeployData;
    root.AvdOpsDeployCore = factory(e.core, e.blocks, e.runin, e.statelines, e.redact, d && d.contract);
  }
})(typeof self !== 'undefined' ? self : this, function (core, blocks, runin, statelines, redact, CONTRACT) {
  'use strict';

  if (!CONTRACT || CONTRACT.schema !== 'avdops-deploy-contract/v1') {
    throw new Error('Missing or invalid deploy-contract.json (expected avdops-deploy-contract/v1).');
  }

  const FEDERALAVD_REPO_URL = CONTRACT.pinnedRepoUrl;
  const PINNED_SHA = CONTRACT.pinnedSha40;
  const SENTINEL_MARKER = 'AVDOPS-STATE';
  const WRAPPER_ECHO_PREFIX = "$sOpen = '<<<' + 'AVDOPS-STATE '";
  const SAFE_LIMITS = CONTRACT.safeLimits;
  const CLEANUP_DEFAULTS = CONTRACT.cleanupDefaults;
  const MAX_JSON_BYTES = SAFE_LIMITS.maxJsonBytes;
  const MAX_JSON_DEPTH = SAFE_LIMITS.maxJsonDepth;
  const PATH_MATRIX = CONTRACT.pathMatrix;
  const STAGE_TEMPLATES = CONTRACT.stageTemplates;
  const AZURE_DNS_SUFFIXES = CONTRACT.azureDnsSuffixes;
  const METER_DEFINITIONS = CONTRACT.meterDefinitions;

  const METER_BY_KEY = Object.create(null);
  for (const def of METER_DEFINITIONS) {
    METER_BY_KEY[def.meterKey] = def;
  }

  // Compile unanchored contract patterns with runtime ^...$ anchors (never m flag so newlines fail).
  const PATTERNS = {};
  for (const [key, spec] of Object.entries(CONTRACT.patterns || {})) {
    PATTERNS[key] = new RegExp(`^${spec.core}$`, spec.caseSensitive ? '' : 'i');
  }

  const RAW_GUID_RE = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/;
  const PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  const RESERVED_JSON_KEYS = new Set([
    '__proto__',
    'constructor',
    'prototype',
    'psobject',
    'psbase',
    'psadapted',
    'psextended',
    'pstypenames',
  ]);
  const CONTROL_RE = /[\u0000-\u001f\u007f]/;
  const SECURE_STRING_KEYS = [
    'virtualMachineAdminUserName',
    'virtualMachineAdminPassword',
    'domainJoinUserPrincipalName',
    'domainJoinUserPassword',
  ];
  const APP_GROUP_SG_RE = /^[A-Za-z0-9._ :-]{1,165}$/;
  const ENTRA_GROUP_PAIR_RE = /^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}):(.+)$/;

  function formatPocEntraGroups(groups) {
    if (!Array.isArray(groups)) return [];
    return groups.map((g) => {
      if (typeof g === 'string') {
        const m = ENTRA_GROUP_PAIR_RE.exec(g.trim());
        if (m) return { id: m[1], name: m[2].trim() };
      }
      return g;
    });
  }

  const USAGE_ASSUMPTION_METER_MAP = {
    nvaDataProcessedGb: 'nva:DataProcessed',
    natGatewayDataProcessedGb: 'natGateway:DataProcessed',
    privateEndpointDataProcessedGb: 'privateEndpoint:DataProcessed',
    privateDnsQueryCount: 'privateDns:Queries',
    filesProvisionedV2Iops: 'files:ProvisionedV2Iops',
    filesProvisionedV2ThroughputMiBps: 'files:ProvisionedV2Throughput',
    filesOverflowSnapshotGb: 'files:OverflowSnapshot',
    filesSoftDeletedUsageGb: 'files:SoftDeletedUsage',
    dcrDropProcessingGb: 'dcr:DropProcessing',
    logAnalyticsExtendedRetentionGb: 'logAnalytics:ExtendedRetention',
    logAnalyticsBasicAuxQueryGb: 'logAnalytics:BasicAuxQuery',
    monitorAlertRuleCount: 'monitor:AlertRule',
    networkInterAzEgressGb: 'network:InterAzEgress',
    anfFlexibleThroughputMiBps: 'anf:flexibleThroughput',
    privateEndpointCount: 'privateEndpoint:Standard',
    privateDnsZoneCount: 'privateDnsZone:Zone',
    natGatewayFlowlogsGb: 'natGatewayFlowlogs:V1',
    bastionCount: 'bastion:Standard',
    erGatewayCount: 'erGateway:Standard',
  };

  function utf8Bytes(s) {
    if (typeof Buffer !== 'undefined') return Buffer.byteLength(s, 'utf8');
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s).length;
    return s.length;
  }

  function round2(n) {
    return Number(Number(n || 0).toFixed(2));
  }

  function round6(n) {
    return Number(Number(n || 0).toFixed(6));
  }

  function hasTraversalSegment(val) {
    return String(val || '').split('/').some((seg) => seg === '..');
  }

  function checkArmResourceId(value, name) {
    const v = core.check(value, PATTERNS.armResourceId, name || 'armResourceId');
    if (hasTraversalSegment(v)) {
      throw new Error(`${name || 'armResourceId'} must not contain ".." path segments.`);
    }
    return v;
  }

  function checkStrictSha40(sha) {
    const v = String(sha || '');
    if (!blocks.isCommit(v) || !PATTERNS.sha40.test(v)) {
      throw new Error(`Expected an exact 40-character commit SHA; got "${v}".`);
    }
    return v.toLowerCase();
  }

  function checkLocalParamFile(filePath) {
    const v = String(filePath || '');
    if (!v || CONTROL_RE.test(v) || v.startsWith('-') || /(^|[\\/])\.\.([\\/]|$)/.test(v)) {
      throw new Error('Local parameter file path contains disallowed characters, a leading hyphen, or traversal.');
    }
    return v;
  }

  function scanJsonKeysAndDepth(text, maxDepth) {
    const stack = [];
    const n = text.length;
    let i = 0;

    const skipWs = () => {
      while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n')) i++;
    };

    const readStringToken = () => {
      const start = i;
      i++; // skip opening "
      while (i < n) {
        const ch = text[i];
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === '"') {
          i++;
          return JSON.parse(text.slice(start, i));
        }
        i++;
      }
      return null;
    };

    const markValueDone = () => {
      if (stack.length > 0 && stack[stack.length - 1].type === 'object') {
        stack[stack.length - 1].expect = 'commaOrEnd';
      }
    };

    while (i < n) {
      skipWs();
      if (i >= n) break;
      const ch = text[i];
      const top = stack.length > 0 ? stack[stack.length - 1] : null;

      if (top && top.type === 'object' && top.expect === 'key') {
        if (ch === '}') {
          stack.pop();
          i++;
          markValueDone();
          continue;
        }
        if (ch === '"') {
          const key = readStringToken();
          if (key === null) return; // let JSON.parse report syntax error
          const lower = key.toLowerCase();
          if (RESERVED_JSON_KEYS.has(lower)) {
            throw new Error(`Rejected disallowed JSON key "${key}" (prototype-pollution or PowerShell-reserved).`);
          }
          if (top.seen.has(lower)) {
            throw new Error(`Rejected duplicate JSON key "${key}" (case-insensitive).`);
          }
          top.seen.add(lower);
          top.expect = 'colon';
          continue;
        }
        return; // let JSON.parse report syntax error
      }

      if (top && top.type === 'object' && top.expect === 'colon') {
        if (ch === ':') {
          top.expect = 'value';
          i++;
          continue;
        }
        return;
      }

      if (ch === '{') {
        if (stack.length + 1 > maxDepth) {
          throw new Error(`JSON nesting depth exceeds maximum (${maxDepth}).`);
        }
        stack.push({ type: 'object', seen: new Set(), expect: 'key' });
        i++;
      } else if (ch === '[') {
        if (stack.length + 1 > maxDepth) {
          throw new Error(`JSON nesting depth exceeds maximum (${maxDepth}).`);
        }
        stack.push({ type: 'array' });
        i++;
      } else if (ch === '}' || ch === ']') {
        stack.pop();
        i++;
        markValueDone();
      } else if (ch === ',') {
        if (top && top.type === 'object') top.expect = 'key';
        i++;
      } else if (ch === '"') {
        if (readStringToken() === null) return;
        markValueDone();
      } else {
        while (i < n && !' \t\r\n,}]'.includes(text[i])) i++;
        markValueDone();
      }
    }
  }

  function parseJsonSafe(raw, opts) {
    const o = opts || {};
    const maxBytes = typeof o.maxBytes === 'number' ? o.maxBytes : MAX_JSON_BYTES;
    const maxDepth = typeof o.maxDepth === 'number' ? o.maxDepth : MAX_JSON_DEPTH;
    const text = String(raw || '');
    if (utf8Bytes(text) > maxBytes) {
      throw new Error(`JSON input exceeds maximum size (${maxBytes} bytes).`);
    }
    scanJsonKeysAndDepth(text, maxDepth);
    const parsed = JSON.parse(text);
    const checkDepth = (val, d) => {
      if (d > maxDepth) throw new Error(`JSON nesting depth exceeds maximum (${maxDepth}).`);
      if (!val || typeof val !== 'object') return;
      if (Array.isArray(val)) {
        for (const item of val) checkDepth(item, d + 1);
      } else {
        const seen = new Set();
        for (const k of Object.keys(val)) {
          const lower = k.toLowerCase();
          if (RESERVED_JSON_KEYS.has(lower)) {
            throw new Error(`Rejected disallowed JSON key "${k}" (prototype-pollution or PowerShell-reserved).`);
          }
          if (seen.has(lower)) {
            throw new Error(`Rejected duplicate JSON key "${k}" (case-insensitive).`);
          }
          seen.add(lower);
          checkDepth(val[k], d + 1);
        }
      }
    };
    checkDepth(parsed, 1);
    return parsed;
  }

  // Extended secret masking covering quoted passwords with spaces, extra key names, PEM blocks, and hex keys.
  function maskDeploySecrets(input) {
    let count = 0;
    const inc = (rep) => () => { count++; return rep; };
    const keep = (rep) => (all, pre) => { count++; return pre + rep; };
    let text = String(input || '');
    text = text
      .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, inc('<secret>'))
      .replace(/((?:SharedAccessKey|AccountKey|InstrumentationKey|clientSecret|client_secret|sasToken|sas_token|password|passwd|pwd|apiKey|api_key)["']?\s*[=:]\s*)"([^"\r\n]+)"/gi, (_, pre) => { count++; return `${pre}"<secret>"`; })
      .replace(/((?:SharedAccessKey|AccountKey|InstrumentationKey|clientSecret|client_secret|sasToken|sas_token|password|passwd|pwd|apiKey|api_key)["']?\s*[=:]\s*)'([^'\r\n]+)'/gi, (_, pre) => { count++; return `${pre}'<secret>'`; })
      .replace(/((?:connectionString|connection_string)["']?\s*[=:]\s*)["']?[^"'\r\n]+["']?/gi, keep('<secret>'))
      .replace(/(Authorization["']?\s*[:=]\s*["']?(?:Basic|Token|SAS|Digest)\s+)[^\s"',;\}]+/gi, keep('<token>'))
      .replace(/((?:SharedAccessKey|InstrumentationKey|clientSecret|sasToken)["']?\s*[=:]\s*)(?!<)[^\s"',;\}]+/gi, keep('<secret>'))
      .replace(/\b[0-9a-f]{64,}\b/gi, () => { count++; return '<secret>'; });
    const base = redact.maskSecrets(text);
    return { text: base.text, count: count + base.count };
  }

  function stripSentinelTokens(s) {
    return String(s || '').replace(/<<<AVDOPS-STATE/g, '[marker-open]').replace(/AVDOPS-STATE>>>/g, '[marker-close]');
  }

  function maskDeep(value) {
    if (typeof value === 'string') return maskDeploySecrets(value).text;
    if (Array.isArray(value)) return value.map(maskDeep);
    if (value && typeof value === 'object') {
      const out = {};
      for (const k of Object.keys(value)) {
        if (!PROTO_KEYS.has(k)) out[k] = maskDeep(value[k]);
      }
      return out;
    }
    return value;
  }

  function normalizeOutputs(raw) {
    const o = raw && typeof raw === 'object' ? raw : {};
    const hostRg = o.hostResourceGroupId || o.hostResouceGroupId || o.sessionHostResourceGroupId || '';
    const vnetId = o.vnetResourceId || o.virtualNetworkResourceId || '';
    const wsId = o.workspaceResourceId || o.avdWorkspaceResourceId || '';
    let subnetIds = [];
    if (Array.isArray(o.subnetResourceIds)) subnetIds = o.subnetResourceIds.slice();
    else if (o.subnetResourceIds && typeof o.subnetResourceIds === 'object') subnetIds = Object.values(o.subnetResourceIds).filter((v) => typeof v === 'string');
    else if (typeof o.sessionHostSubnetResourceId === 'string' && o.sessionHostSubnetResourceId) subnetIds = [o.sessionHostSubnetResourceId];
    return {
      hostPoolResourceId: typeof o.hostPoolResourceId === 'string' ? o.hostPoolResourceId : '',
      workspaceResourceId: typeof wsId === 'string' ? wsId : '',
      hostResourceGroupId: typeof hostRg === 'string' ? hostRg : '',
      vnetResourceId: typeof vnetId === 'string' ? vnetId : '',
      subnetResourceIds: subnetIds,
      logAnalyticsWorkspaceResourceId: typeof o.logAnalyticsWorkspaceResourceId === 'string' ? o.logAnalyticsWorkspaceResourceId : '',
      fslogixLocalProfileStorageAccountResourceIds: Array.isArray(o.fslogixLocalProfileStorageAccountResourceIds) ? o.fslogixLocalProfileStorageAccountResourceIds.slice() : [],
      createdResourceGroups: Array.isArray(o.createdResourceGroups) ? o.createdResourceGroups.slice() : [],
      subscriptionIds: Array.isArray(o.subscriptionIds) ? o.subscriptionIds.slice() : [],
      roleAssignmentIds: Array.isArray(o.roleAssignmentIds) ? o.roleAssignmentIds.slice() : [],
      policyAssignmentIds: Array.isArray(o.policyAssignmentIds) ? o.policyAssignmentIds.slice() : [],
      policyDefinitionIds: Array.isArray(o.policyDefinitionIds) ? o.policyDefinitionIds.slice() : [],
      labRunId: typeof o.labRunId === 'string' ? o.labRunId : '',
    };
  }

  function matchRawError(maskedText) {
    const t = String(maskedText || '');
    const checks = [
      { id: 'quota', re: /QuotaExceeded|OperationNotAllowed.*quota/i, hint: 'Regional vCPU, Public IP, or storage quota reached. Verify totals across all active VM families in Step 2.' },
      { id: 'kv-softdeleted', re: /VaultAlreadyExists|soft-deleted|Recoverable/i, hint: 'A soft-deleted Key Vault or Managed HSM holds this name. Pick a new lab suffix or purge the deleted resource.' },
      { id: 'marketplace-terms', re: /MarketplacePurchaseEligibilityFailed|terms.*not accepted/i, hint: 'Accept Azure Marketplace image terms for this subscription before deploying.' },
      { id: 'rp-unregistered', re: /MissingSubscriptionRegistration|not registered/i, hint: 'Register the required Azure resource provider in Step 2 preflight before deploying.' },
      { id: 'rbac', re: /AuthorizationFailed|does not have authorization/i, hint: 'Confirm your signed-in identity holds Owner or Contributor + User Access Administrator on the target subscription.' },
      { id: 'subnet-cidr', re: /NetcfgInvalidSubnet|InvalidSubnet|not enough.*IP/i, hint: 'Verify subnet CIDR minimums (/26 Bastion, /27 Gateway, /28 ANF) and available IP headroom.' },
      { id: 'auth', re: /Run Connect-AzAccount|AADSTS\d+|token.*expired/i, hint: 'Re-authenticate in your terminal and verify Subscription, Tenant, and Cloud environment match Step 2.' },
    ];
    return checks.filter((c) => c.re.test(t)).map((c) => ({ code: c.id, remediationHint: c.hint }));
  }

  function extractState(rawText, options) {
    const o = options || {};
    const approved = Array.isArray(o.approvedSubscriptions) ? o.approvedSubscriptions.map((s) => String(s).toLowerCase()) : null;
    const text = String(rawText || '');
    if (utf8Bytes(text) > MAX_JSON_BYTES) {
      return { ok: false, error: `Pasted output exceeds maximum size (${MAX_JSON_BYTES} bytes).`, fallbackHints: [] };
    }
    // Extract BEFORE masking so maskSecrets() cannot truncate trailing JSON braces.
    const found = statelines.extract(text, SENTINEL_MARKER, { newlines: 'lf' });
    const valid = [];
    const realParseErrors = [];
    for (const item of found) {
      if (item.parseError) {
        const rawFrag = String(item.raw || '');
        // Suppress echoed-command parseError ONLY when it clearly matches the generated wrapper prefix.
        const isEcho = rawFrag.includes(WRAPPER_ECHO_PREFIX) || /^\s*\+?['"]?\s*AVDOPS-STATE/.test(rawFrag);
        if (!isEcho) {
          realParseErrors.push(maskDeploySecrets(stripSentinelTokens(rawFrag)).text);
        }
        continue;
      }
      // statelines.js ran JSON.parse; re-verify safety from JSON string and reject conflicting blocks.
      try {
        const reserialized = JSON.stringify(item.value);
        const safe = parseJsonSafe(reserialized);
        valid.push(safe);
      } catch (err) {
        realParseErrors.push(maskDeploySecrets(err.message).text);
      }
    }

    if (realParseErrors.length > 0 && valid.length > 0) {
      return { ok: false, error: 'Corrupted earlier state line detected alongside a trailing state line; refusing to drop it silently.', parseErrors: realParseErrors };
    }
    if (valid.length > 1) {
      return { ok: false, error: `Multiple (${valid.length}) state blocks detected; paste a single command output.`, conflictingCount: valid.length };
    }
    if (valid.length === 0) {
      const masked = maskDeploySecrets(stripSentinelTokens(text)).text;
      return {
        ok: false,
        state: null,
        parseErrors: realParseErrors,
        fallbackHints: matchRawError(masked),
        maskedExcerpt: masked.slice(0, 600),
      };
    }

    const rawState = valid[0];
    if (rawState.v !== 1) {
      return { ok: false, error: `Unsupported state schema version: ${String(rawState.v)}.` };
    }
    const allowedStages = new Set(['predeploy', 'networking', 'sharedServices', 'deploy', 'resume', 'cleanup']);
    const allowedStatuses = new Set(['ready', 'notready', 'started', 'succeeded', 'failed', 'whatif']);
    if (!allowedStages.has(rawState.stage) || !allowedStatuses.has(rawState.status)) {
      return { ok: false, error: 'State line carries an unknown stage or status.' };
    }

    const outputs = maskDeep(normalizeOutputs(rawState.outputs));
    if (approved) {
      for (const sid of outputs.subscriptionIds) {
        if (!approved.includes(String(sid).toLowerCase())) {
          return { ok: false, error: `Rejected unapproved subscription ID in pasted state (${sid}).`, rejectedSubscriptionId: sid };
        }
      }
    }

    const errors = (Array.isArray(rawState.errors) ? rawState.errors : []).map((e) => ({
      code: maskDeploySecrets(stripSentinelTokens(e && e.code)).text,
      message: maskDeploySecrets(stripSentinelTokens(e && e.message)).text,
      remediationHint: maskDeploySecrets(stripSentinelTokens(e && e.remediationHint)).text,
      blocking: Boolean(e && e.blocking),
    }));
    const warnings = (Array.isArray(rawState.warnings) ? rawState.warnings : []).map((w) => ({
      code: maskDeploySecrets(stripSentinelTokens(w && w.code)).text,
      message: maskDeploySecrets(stripSentinelTokens(w && w.message)).text,
      remediationHint: maskDeploySecrets(stripSentinelTokens(w && w.remediationHint)).text,
    }));

    return {
      ok: true,
      state: {
        v: 1,
        stage: rawState.stage,
        status: rawState.status,
        path: ['poc', 'standard', 'automated'].includes(rawState.path) ? rawState.path : null,
        cloud: ['commercial', 'usgov'].includes(rawState.cloud) ? rawState.cloud : null,
        templateRef: typeof rawState.templateRef === 'string' && PATTERNS.sha40.test(rawState.templateRef) ? rawState.templateRef.toLowerCase() : 'unknown',
        outputs,
        errors,
        warnings,
      },
      clearPasteBuffer: true,
    };
  }

  function parseIntake(rawText) {
    const parsed = parseJsonSafe(rawText);
    const masked = maskDeep(parsed);
    const out = {};
    if (masked.cloud === 'commercial' || masked.cloud === 'usgov') out.cloud = masked.cloud;
    if (['poc', 'standard', 'automated'].includes(masked.path)) out.path = masked.path;
    if (PATH_MATRIX.standard.identitySolutions.includes(masked.identitySolution)) out.identitySolution = masked.identitySolution;
    if (typeof masked.location === 'string' && PATTERNS.region.test(masked.location)) out.location = masked.location;
    if (typeof masked.existingVnetResourceId === 'string' && PATTERNS.armResourceId.test(masked.existingVnetResourceId) && !hasTraversalSegment(masked.existingVnetResourceId)) {
      out.existingVnetResourceId = masked.existingVnetResourceId;
    }
    if (typeof masked.virtualMachineSize === 'string' && PATTERNS.vmSize.test(masked.virtualMachineSize)) out.virtualMachineSize = masked.virtualMachineSize;
    if (Number.isInteger(masked.sessionHostCount) && masked.sessionHostCount >= 1 && masked.sessionHostCount <= 500) out.sessionHostCount = masked.sessionHostCount;
    return out;
  }

  function assertNoArmExpressionDeep(val, keyPath) {
    if (typeof val === 'string') {
      if (val.trimStart().startsWith('[')) {
        throw new Error(`ARM expression rejected at "${keyPath}".`);
      }
      return;
    }
    if (Array.isArray(val)) {
      val.forEach((item, i) => assertNoArmExpressionDeep(item, `${keyPath}[${i}]`));
      return;
    }
    if (val && typeof val === 'object') {
      if (Object.prototype.hasOwnProperty.call(val, 'reference')) {
        throw new Error(`Key Vault reference object rejected inside .parameters.json at "${keyPath}".`);
      }
      for (const k of Object.keys(val)) {
        if (PROTO_KEYS.has(k)) throw new Error(`Rejected disallowed key "${k}" at "${keyPath}".`);
        assertNoArmExpressionDeep(val[k], `${keyPath}.${k}`);
      }
    }
  }

  function activeSecureStrings(stage, config) {
    const cfg = config || {};
    if (stage === 'networking') return [];
    if (stage === 'poc') return ['virtualMachineAdminUserName', 'virtualMachineAdminPassword'];
    const out = [];
    if (stage === 'sharedServices') {
      if (cfg.enableHelperVm) out.push('virtualMachineAdminUserName', 'virtualMachineAdminPassword');
      if (cfg.domainJoinOperations) out.push('domainJoinUserPrincipalName', 'domainJoinUserPassword');
      return out;
    }
    if (stage === 'standard' || stage === 'automated') {
      if (cfg.createSessionHosts !== false || cfg.enableHelperVm) {
        out.push('virtualMachineAdminUserName', 'virtualMachineAdminPassword');
      }
      if (['ActiveDirectoryDomainServices', 'EntraDomainServices', 'EntraKerberos-Hybrid'].includes(cfg.identitySolution)) {
        out.push('domainJoinUserPrincipalName', 'domainJoinUserPassword');
      }
    }
    return out;
  }

  function validateParametersJson(doc, allowedParamNames, secureParamNames) {
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      throw new Error('Parameters document must be an object.');
    }
    const allowedTop = new Set(['$schema', 'contentVersion', 'parameters']);
    for (const k of Object.keys(doc)) {
      if (!allowedTop.has(k)) throw new Error(`Unexpected top-level key "${k}" in .parameters.json.`);
    }
    const EXPECTED_SCHEMA = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#';
    if (doc.$schema !== EXPECTED_SCHEMA) {
      throw new Error('Disallowed $schema override in .parameters.json.');
    }
    const allowed = new Set(allowedParamNames || []);
    const secure = new Set(secureParamNames || []);
    const params = doc.parameters || {};
    for (const name of Object.keys(params)) {
      if (PROTO_KEYS.has(name)) throw new Error(`Disallowed parameter key "${name}".`);
      if (secure.has(name)) throw new Error(`secureString parameter "${name}" must not appear in .parameters.json.`);
      if (!allowed.has(name)) throw new Error(`Unknown parameter "${name}" not allowed by step schema.`);
      const entry = params[name];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new Error(`Parameter "${name}" must be an object containing only "value".`);
      }
      const entryKeys = Object.keys(entry);
      if (entryKeys.length !== 1 || entryKeys[0] !== 'value') {
        throw new Error(`Parameter "${name}" must contain only { "value": ... } (no reference.keyVault).`);
      }
      assertNoArmExpressionDeep(entry.value, name);
    }
    return true;
  }

  function buildParametersJson(stage, config, opts) {
    const cfg = config || {};
    const o = opts || {};
    const spec = STAGE_TEMPLATES[stage];
    if (!spec) throw new Error(`Unknown stage "${stage}".`);
    if (cfg.keyVaultEnablePurgeProtection === false && !(cfg.isLab === true && !cfg.reuseExistingKeyVault)) {
      throw new Error('keyVaultEnablePurgeProtection: false is permitted strictly in disposable-lab mode on a new lab RG.');
    }
    const baseTags = {
      'avdops-lab-run': core.check(cfg.labRunId || 'lab-001', PATTERNS.labRunId, 'labRunId'),
      teardownDeadlineUtc: String(cfg.teardownDeadlineUtc || ''),
    };
    const tagsValue = spec.tagParamShape === 'scoped-resourceGroups'
      ? { 'Microsoft.Resources/resourceGroups': baseTags }
      : baseTags;

    const p = {};
    const allowed = [];
    const set = (k, v) => { allowed.push(k); p[k] = { value: v }; };

    if (stage === 'networking') {
      const routing = cfg.defaultRouting || 'nat';
      if (!['default', 'nva', 'nat'].includes(routing)) {
        throw new Error(`Unsupported defaultRouting "${routing}".`);
      }
      set('defaultRouting', routing);
      if (routing === 'nva') {
        set('nvaIpAddress', core.check(cfg.nvaIpAddress, PATTERNS.ipv4, 'nvaIpAddress'));
      }
      set('tags', tagsValue);
    } else if (stage === 'sharedServices') {
      set('keyVaultEnablePurgeProtection', cfg.isLab === true && !cfg.reuseExistingKeyVault ? false : true);
      set('tags', tagsValue);
    } else if (stage === 'poc') {
      const mat = PATH_MATRIX.poc;
      const cloud = cfg.cloud || 'commercial';
      if (!mat.clouds.includes(cloud)) {
        throw new Error(`Cloud "${cloud}" is not supported for path "poc".`);
      }
      if (cfg.identitySolution !== undefined && !mat.identitySolutions.includes(cfg.identitySolution)) {
        throw new Error(`identitySolution "${cfg.identitySolution}" is not supported for path "poc".`);
      }
      set('identifier', core.check(cfg.identifier, PATTERNS.prefix, 'identifier'));
      const vmPrefix = core.check(cfg.virtualMachineNamePrefix, PATTERNS.prefix, 'virtualMachineNamePrefix');
      if (vmPrefix.length > 14) {
        throw new Error(`virtualMachineNamePrefix "${vmPrefix}" length (${vmPrefix.length}) exceeds maximum 14 for path "poc".`);
      }
      set('virtualMachineNamePrefix', vmPrefix);
      set('appGroupSecurityGroups', formatPocEntraGroups(cfg.appGroupSecurityGroups));
      set('virtualMachineSize', core.check(cfg.virtualMachineSize || 'Standard_D4ads_v5', PATTERNS.vmSize, 'virtualMachineSize'));
      set('deployFSLogixStorage', cfg.deployFSLogixStorage !== false);
      set('enableMonitoring', Boolean(cfg.enableMonitoring));
      set('tags', tagsValue);
    } else if (stage === 'standard' || stage === 'automated') {
      const mat = PATH_MATRIX[stage];
      const cloud = cfg.cloud || 'commercial';
      if (!mat.clouds.includes(cloud)) {
        throw new Error(`Cloud "${cloud}" is not supported for path "${stage}".`);
      }
      if (!mat.identitySolutions.includes(cfg.identitySolution)) {
        throw new Error(`identitySolution "${cfg.identitySolution}" is not supported for path "${stage}".`);
      }
      set('identifier', core.check(cfg.identifier, PATTERNS.prefix, 'identifier'));
      set('identitySolution', cfg.identitySolution);
      const vmPrefix = core.check(cfg.virtualMachineNamePrefix, PATTERNS.prefix, 'virtualMachineNamePrefix');
      const maxVmPrefixLen = stage === 'automated' ? 10 : 14;
      if (vmPrefix.length > maxVmPrefixLen) {
        throw new Error(`virtualMachineNamePrefix "${vmPrefix}" length (${vmPrefix.length}) exceeds maximum ${maxVmPrefixLen} for path "${stage}".`);
      }
      set('virtualMachineNamePrefix', vmPrefix);
      const rawSubnet = cfg.existingSubnetResourceId || cfg.virtualMachineSubnetResourceId;
      set('virtualMachineSubnetResourceId', checkArmResourceId(rawSubnet, 'virtualMachineSubnetResourceId'));
      const diskMgmt = cfg.keyManagementDisks || mat.defaultKeyManagementDisks;
      if (!['PlatformManaged', 'CustomerManagedHSM'].includes(diskMgmt)) {
        throw new Error(`Unsupported keyManagementDisks "${diskMgmt}".`);
      }
      if (stage === 'automated' && diskMgmt === 'PlatformManaged') {
        throw new Error('Unsupported keyManagementDisks "PlatformManaged" for path "automated": pinned Azure/FederalAVD automatedHostPool.bicep omits pure PlatformManaged (use CustomerManagedHSM).');
      }
      if (stage === 'automated') {
        set('location', core.check(cfg.location, PATTERNS.region, 'location'));
        set('keyManagementDisks', diskMgmt);
        const rawCleanup = cfg.failedSessionHostCleanupPolicy || mat.defaultFailedCleanupPolicy || 'KeepOne';
        if (!['KeepOne', 'DeleteAll', 'KeepAll', 'KeepNone'].includes(rawCleanup)) {
          throw new Error(`Unsupported failedSessionHostCleanupPolicy "${rawCleanup}".`);
        }
        set('failedSessionHostCleanupPolicy', rawCleanup === 'DeleteAll' ? 'KeepNone' : rawCleanup);
      } else {
        set('keyManagementDisks', diskMgmt);
      }
      set('keyVaultEnablePurgeProtection', cfg.isLab === true && !cfg.reuseExistingKeyVault ? false : true);
      set('tags', tagsValue);
    }

    const doc = {
      $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#',
      contentVersion: '1.0.0.0',
      parameters: p,
    };
    validateParametersJson(doc, o.allowedParams || allowed, SECURE_STRING_KEYS);
    return doc;
  }

  function signInLines(runIn, cloud, opts) {
    const r = runin.validRunIn(runIn);
    const azEnv = cloud === 'usgov' ? 'AzureUSGovernment' : 'AzureCloud';
    const headless = Boolean(opts && opts.headlessDeviceCode);
    if (r.where === 'cloudshell') return [];
    if (r.shell === 'bash') {
      return [headless ? `az login --use-device-code --environment ${azEnv}` : `az login --environment ${azEnv}`];
    }
    return [headless ? `Connect-AzAccount -Environment ${azEnv} -UseDeviceAuthentication` : `Connect-AzAccount -Environment ${azEnv}`];
  }

  function contextPinLines(subscriptionId, tenantId, cloud) {
    const sub = core.check(subscriptionId, PATTERNS.guid, 'subscriptionId');
    const ten = core.check(tenantId, PATTERNS.guid, 'tenantId');
    const azEnv = cloud === 'usgov' ? 'AzureUSGovernment' : 'AzureCloud';
    return [
      `Set-AzContext -SubscriptionId ${blocks.psQuote(sub)} -TenantId ${blocks.psQuote(ten)} -ErrorAction Stop | Out-Null`,
      '$ctx = Get-AzContext',
      `if ($ctx.Subscription.Id -ne ${blocks.psQuote(sub)} -or $ctx.Tenant.Id -ne ${blocks.psQuote(ten)} -or $ctx.Environment.Name -ne ${blocks.psQuote(azEnv)}) { throw 'Azure context mismatch (subscription/tenant/cloud). Aborting.' }`,
    ];
  }

  function checkoutVerifyLines(sha40) {
    const sha = checkStrictSha40(sha40 || PINNED_SHA);
    return [
      'if (-not (Test-Path .git)) { throw "Missing .git directory in Azure/FederalAVD checkout." }',
      '$originUrl = (git remote get-url origin).Trim()',
      `if ($originUrl -notmatch '^https://github\\.com/Azure/FederalAVD(\\.git)?$') { throw "Unexpected origin remote: $originUrl" }`,
      `git fetch --depth 1 origin ${sha}`,
      `git checkout --detach ${sha}`,
      `if ((git rev-parse HEAD).Trim().ToLower() -ne '${sha}') { throw 'Commit SHA mismatch after checkout.' }`,
      "if ((git status --porcelain)) { throw 'Working tree is not clean. Aborting.' }",
    ];
  }

  function wrapForShell(pwshLines, runIn, cloud, opts) {
    const r = runin.validRunIn(runIn);
    const preamble = signInLines(r, cloud, opts);
    if (r.shell === 'bash') {
      const body = pwshLines.join('\n');
      if (/^AVD_PS$/m.test(body)) throw new Error('Command body cannot contain AVD_PS sentinel.');
      return [
        ...preamble,
        'tmp_ps=$(mktemp -t avdops-step.XXXXXX.ps1)',
        'trap \'rm -f "$tmp_ps"\' EXIT',
        "cat <<'AVD_PS' > \"$tmp_ps\"",
        body,
        'AVD_PS',
        'pwsh -NoLogo -NoProfile -File "$tmp_ps"',
      ].join('\n');
    }
    return [...preamble, ...pwshLines].join('\n');
  }

  function footerLines(stage, statusExpr, path, cloud, outputsExpr) {
    return [
      `$flatState = [ordered]@{ v = 1; stage = '${stage}'; status = ${statusExpr}; path = '${path}'; cloud = '${cloud}'; templateRef = (git rev-parse HEAD).Trim().ToLower(); outputs = ${outputsExpr}; errors = @(); warnings = @() }`,
      "$sOpen = '<<<' + 'AVDOPS-STATE '; $sClose = ' AVDOPS-STATE>>>'",
      'Write-Output ($sOpen + ($flatState | ConvertTo-Json -Compress -Depth 6) + $sClose)',
    ];
  }

  function buildPreflightCommand(config, runIn, opts) {
    const sub = core.check(config.subscriptionId, PATTERNS.guid, 'subscriptionId');
    const ten = core.check(config.tenantId, PATTERNS.guid, 'tenantId');
    const loc = core.check(config.location, PATTERNS.region, 'location');
    const cloud = config.cloud === 'usgov' ? 'usgov' : 'commercial';
    const lines = [
      ...contextPinLines(sub, ten, cloud),
      `$usages = Get-AzVMUsage -Location ${blocks.psQuote(loc)}`,
      "$rps = @('Microsoft.DesktopVirtualization','Microsoft.Compute','Microsoft.Network','Microsoft.Storage','Microsoft.KeyVault','Microsoft.OperationalInsights')",
      "$unreg = @($rps | Where-Object { (Get-AzResourceProvider -ProviderNamespace $_).RegistrationState -ne 'Registered' })",
      ...footerLines('predeploy', "($unreg.Count -eq 0 ? 'ready' : 'notready')", config.path || 'standard', cloud, `[ordered]@{ createdResourceGroups = @(); subscriptionIds = @(${blocks.psQuote(sub)}); roleAssignmentIds = @(); policyAssignmentIds = @(); policyDefinitionIds = @(); labRunId = ${blocks.psQuote(core.check(config.labRunId || 'lab-001', PATTERNS.labRunId, 'labRunId'))} }`),
    ];
    return wrapForShell(lines, runIn, cloud, opts);
  }

  function buildDeployCommand(stage, config, paramsDoc, runIn, opts) {
    const o = opts || {};
    const r = runin.validRunIn(runIn);
    const spec = STAGE_TEMPLATES[stage];
    if (!spec) throw new Error(`Unknown stage "${stage}".`);
    const sub = core.check(config.subscriptionId, PATTERNS.guid, 'subscriptionId');
    const ten = core.check(config.tenantId, PATTERNS.guid, 'tenantId');
    const loc = core.check(config.location, PATTERNS.region, 'location');
    const runId = core.check(config.labRunId, PATTERNS.labRunId, 'labRunId');
    const sha = checkStrictSha40(o.sha40 || PINNED_SHA);
    const cloud = config.cloud === 'usgov' ? 'usgov' : 'commercial';
    const deployName = core.check(`${config.identifier || 'avd'}-${stage}-${runId}`, PATTERNS.deploymentName, 'deploymentName');
    const secrets = activeSecureStrings(stage, config);
    const kv = o.keyVaultLookup;

    const lines = [
      '# Warning: Do not run Start-Transcript or echo secret variables.',
      ...contextPinLines(sub, ten, cloud),
      ...checkoutVerifyLines(sha),
      '$secretParams = @{}',
      '$secretVars = @()',
    ];
    for (const sName of secrets) {
      if (kv && kv.vaultName && kv.secretNames && kv.secretNames[sName]) {
        const vn = core.check(kv.vaultName, PATTERNS.keyVaultName, 'vaultName');
        const sn = core.check(kv.secretNames[sName], PATTERNS.secretName, 'secretName');
        lines.push(`$${sName} = (Get-AzKeyVaultSecret -VaultName ${blocks.psQuote(vn)} -Name ${blocks.psQuote(sn)} -ErrorAction Stop).SecretValue`);
      } else {
        lines.push(`$${sName} = Read-Host -AsSecureString -Prompt ${blocks.psQuote(`Enter ${sName}`)}`);
      }
      lines.push(`$secretParams[${blocks.psQuote(sName)}] = $${sName}`);
      lines.push(`$secretVars += ${blocks.psQuote(sName)}`);
    }

    const useInline = r.where === 'cloudshell' || !o.localParamFile;
    lines.push('try {');
    if (useInline) {
      const hs = blocks.hereString('parameters.json', paramsDoc);
      lines.push('  $paramFile = Join-Path ([IO.Path]::GetTempPath()) ("avdops-" + [guid]::NewGuid().ToString() + ".parameters.json")');
      lines.push(`  Set-Content -LiteralPath $paramFile -Encoding utf8 -Value (${hs[0]}`);
      lines.push(hs[1]);
      lines.push(`${hs[2]})`);
    } else {
      const localPath = checkLocalParamFile(o.localParamFile);
      lines.push(`  $paramFile = ${blocks.psQuote(localPath)}`);
      lines.push('  if (-not (Test-Path -LiteralPath $paramFile -PathType Leaf)) { throw "Parameter file not found: $paramFile" }');
    }

    const whatIfFlag = o.whatIf ? ' -WhatIf' : '';
    lines.push(`  $dep = New-AzSubscriptionDeployment -Name ${blocks.psQuote(deployName)} -Location ${blocks.psQuote(loc)} -TemplateFile ${blocks.psQuote(spec.path)} -TemplateParameterFile $paramFile @secretParams -ErrorAction Stop${whatIfFlag}`);
    lines.push('  $createdRgs = @(); $roleAssignmentIds = @(); $policyAssignmentIds = @(); $policyDefinitionIds = @()');
    if (!o.whatIf) {
      lines.push('  $rgDeployQueue = [System.Collections.Generic.Queue[object]]::new()');
      lines.push('  $seenDeps = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)');
      lines.push(`  foreach ($op in @(Get-AzSubscriptionDeploymentOperation -DeploymentName ${blocks.psQuote(deployName)} -ErrorAction Stop)) {`);
      lines.push('    $tr = $op.Properties.TargetResource; if (-not $tr) { continue }');
      lines.push('    if ($tr -match "^/subscriptions/[^/]+/resourceGroups/([^/]+)$") { if ($createdRgs -notcontains $Matches[1]) { $createdRgs += $Matches[1] } }');
      lines.push('    elseif ($tr -match "/providers/Microsoft\\.Authorization/roleAssignments/") { if ($roleAssignmentIds -notcontains $tr) { $roleAssignmentIds += $tr } }');
      lines.push('    elseif ($tr -match "/providers/Microsoft\\.Authorization/policyAssignments/") { if ($policyAssignmentIds -notcontains $tr) { $policyAssignmentIds += $tr } }');
      lines.push('    elseif ($tr -match "/providers/Microsoft\\.Authorization/policyDefinitions/") { if ($policyDefinitionIds -notcontains $tr) { $policyDefinitionIds += $tr } }');
      lines.push('    elseif ($tr -match "^/subscriptions/[^/]+/resourceGroups/([^/]+)/providers/Microsoft\\.Resources/deployments/([^/]+)$") { $k = "$($Matches[1])/$($Matches[2])"; if ($seenDeps.Add($k)) { $rgDeployQueue.Enqueue(@{ Rg = $Matches[1]; Name = $Matches[2] }) } }');
      lines.push('  }');
      lines.push('  while ($rgDeployQueue.Count -gt 0) {');
      lines.push('    $item = $rgDeployQueue.Dequeue()');
      lines.push('    foreach ($rop in @(Get-AzResourceGroupDeploymentOperation -ResourceGroupName $item.Rg -DeploymentName $item.Name -ErrorAction SilentlyContinue)) {');
      lines.push('      $tr = $rop.Properties.TargetResource; if (-not $tr) { continue }');
      lines.push('      if ($tr -match "/providers/Microsoft\\.Authorization/roleAssignments/") { if ($roleAssignmentIds -notcontains $tr) { $roleAssignmentIds += $tr } }');
      lines.push('      elseif ($tr -match "/providers/Microsoft\\.Authorization/policyAssignments/") { if ($policyAssignmentIds -notcontains $tr) { $policyAssignmentIds += $tr } }');
      lines.push('      elseif ($tr -match "/providers/Microsoft\\.Authorization/policyDefinitions/") { if ($policyDefinitionIds -notcontains $tr) { $policyDefinitionIds += $tr } }');
      lines.push('      elseif ($tr -match "^/subscriptions/[^/]+/resourceGroups/([^/]+)/providers/Microsoft\\.Resources/deployments/([^/]+)$") { $k = "$($Matches[1])/$($Matches[2])"; if ($seenDeps.Add($k)) { $rgDeployQueue.Enqueue(@{ Rg = $Matches[1]; Name = $Matches[2] }) } }');
      lines.push('    }');
      lines.push('  }');
      lines.push(`  $tagSet = @{ 'avdops-lab-run' = ${blocks.psQuote(runId)}; teardownDeadlineUtc = ${blocks.psQuote(String(config.teardownDeadlineUtc || ''))} }`);
      lines.push('  foreach ($rgName in $createdRgs) { Update-AzTag -ResourceId "/subscriptions/$($ctx.Subscription.Id)/resourceGroups/$rgName" -Tag $tagSet -Operation Merge -ErrorAction Stop | Out-Null }');
    }
    const statusExpr = o.whatIf ? "'whatif'" : "'succeeded'";
    const outputsExpr = `[ordered]@{ hostPoolResourceId = [string]$dep.Outputs['hostPoolResourceId'].Value; workspaceResourceId = [string]$dep.Outputs['workspaceResourceId'].Value; hostResourceGroupId = [string]($dep.Outputs['hostResourceGroupId'].Value ?? $dep.Outputs['hostResouceGroupId'].Value ?? $dep.Outputs['sessionHostResourceGroupId'].Value); createdResourceGroups = $createdRgs; subscriptionIds = @(${blocks.psQuote(sub)}); roleAssignmentIds = $roleAssignmentIds; policyAssignmentIds = $policyAssignmentIds; policyDefinitionIds = $policyDefinitionIds; labRunId = ${blocks.psQuote(runId)} }`;
    lines.push(...footerLines(stage === 'networking' || stage === 'sharedServices' ? stage : 'deploy', statusExpr, config.path || stage, cloud, outputsExpr).map((l) => `  ${l}`));
    lines.push('} finally {');
    if (useInline) lines.push('  if ($paramFile -and (Test-Path -LiteralPath $paramFile)) { Remove-Item -LiteralPath $paramFile -Force -ErrorAction SilentlyContinue }');
    lines.push('  if ($secretVars.Count -gt 0) { Remove-Variable -Name $secretVars -ErrorAction SilentlyContinue }');
    lines.push('}');
    return wrapForShell(lines, runIn, cloud, opts);
  }

  function buildResumeCommand(config, runIn, opts) {
    const o = opts || {};
    const approved = (config.approvedSubscriptions || []).map((s) => core.check(s, PATTERNS.guid, 'approvedSubscription'));
    if (!approved.length) throw new Error('approvedSubscriptions allowlist is required.');
    const ten = core.check(config.tenantId, PATTERNS.guid, 'tenantId');
    const runId = core.check(config.labRunId, PATTERNS.labRunId, 'labRunId');
    const cloud = config.cloud === 'usgov' ? 'usgov' : 'commercial';
    const path = config.path || 'standard';
    const identifier = core.check(config.identifier || 'avd', PATTERNS.prefix, 'identifier');

    let deploymentNames;
    if (Array.isArray(o.deploymentNames) && o.deploymentNames.length > 0) {
      deploymentNames = o.deploymentNames.map((n) => core.check(n, PATTERNS.deploymentName, 'deploymentName'));
    } else {
      const stages = [];
      if (path === 'poc') {
        stages.push('poc');
      } else {
        if (config.deployNetworking !== false && config.vnetMode !== 'existing') stages.push('networking');
        if (config.deploySharedServices !== false && !config.skipSharedServices) stages.push('sharedServices');
        stages.push(path);
      }
      deploymentNames = stages.map((st) => core.check(`${identifier}-${st}-${runId}`, PATTERNS.deploymentName, 'deploymentName'));
    }

    const lines = [
      `$approved = @(${approved.map(blocks.psQuote).join(', ')})`,
      `$depNames = @(${deploymentNames.map(blocks.psQuote).join(', ')})`,
      '$allRgs = @(); $depStates = @()',
      'foreach ($sid in $approved) {',
      ...contextPinLines(approved[0], ten, cloud).map((l) => `  ${l.replace(blocks.psQuote(approved[0]), '$sid')}`),
      '  foreach ($depName in $depNames) {',
      '    $dep = Get-AzSubscriptionDeployment -Name $depName -ErrorAction SilentlyContinue',
      '    if ($dep) {',
      '      $depStates += [ordered]@{ name = $dep.DeploymentName; state = [string]$dep.ProvisioningState }',
      '      Get-AzSubscriptionDeploymentOperation -DeploymentName $dep.DeploymentName | Out-Null',
      '    }',
      '  }',
      `  $allRgs += @(Get-AzResourceGroup -Tag @{ 'avdops-lab-run' = ${blocks.psQuote(runId)} } | Select-Object -ExpandProperty ResourceGroupName)`,
      '}',
      ...footerLines('resume', "'succeeded'", path, cloud, `[ordered]@{ createdResourceGroups = $allRgs; subscriptionIds = $approved; roleAssignmentIds = @(); policyAssignmentIds = @(); policyDefinitionIds = @(); labRunId = ${blocks.psQuote(runId)} }`),
    ];
    return wrapForShell(lines, runIn, cloud, opts);
  }

  function buildTeardownCommand(config, stateOutputs, runIn, opts) {
    const o = opts || {};
    if (!o.discardLastCopy) {
      throw new Error('Teardown requires explicit discardLastCopy confirmation after checking sole-copy backups.');
    }
    const approved = (config.approvedSubscriptions || []).map((s) => core.check(s, PATTERNS.guid, 'approvedSubscription'));
    if (!approved.length) throw new Error('approvedSubscriptions allowlist is required.');
    const out = normalizeOutputs(stateOutputs);
    for (const sid of out.subscriptionIds) {
      if (!approved.map((s) => s.toLowerCase()).includes(String(sid).toLowerCase())) {
        throw new Error(`Refusing teardown for unapproved subscription ID "${sid}".`);
      }
    }
    const runId = core.check(config.labRunId, PATTERNS.labRunId, 'labRunId');
    const ten = core.check(config.tenantId, PATTERNS.guid, 'tenantId');
    const cloud = config.cloud === 'usgov' ? 'usgov' : 'commercial';
    const whatIfFlag = o.execute === true ? '' : ' -WhatIf';
    const policyAssignIds = out.policyAssignmentIds.map((id) => core.check(id, PATTERNS.policyOrRoleId, 'policyAssignmentId'));
    const policyDefIds = out.policyDefinitionIds.map((id) => core.check(id, PATTERNS.policyOrRoleId, 'policyDefinitionId'));
    const roleAssignIds = out.roleAssignmentIds.map((id) => core.check(id, PATTERNS.policyOrRoleId, 'roleAssignmentId'));

    const lines = [
      '# Step 7 ordered multi-RG lab teardown (-WhatIf default unless execute=true).',
      '# 7.1 Locks created by harness deployments and exact captured subscription-scoped policy IDs (never broad-listed by name).',
      `$approved = @(${approved.map(blocks.psQuote).join(', ')})`,
      ...policyAssignIds.map((id) => `Remove-AzPolicyAssignment -Id ${blocks.psQuote(id)}${whatIfFlag}`),
      ...policyDefIds.map((id) => `Remove-AzPolicyDefinition -Id ${blocks.psQuote(id)}${whatIfFlag}`),
      '# 7.2 Pause Automated Host Pool controllers (sessionHostManagement, sessionHostConfiguration, scalingPlanResourceId).',
      '# 7.3 Unregister/stop Recovery Services & Backup Vault protection (Disable-AzRecoveryServicesBackupProtection / Az.DataProtection) BEFORE deleting VMs or storage (abort cleanly on AlwaysOn 14-day soft-delete or MUA/Resource Guard blocks).',
      '# 7.4 Remove app groups, Remove-AzWvdHostPool -Force:$true, then delete session host VMs/OS disks/NICs (including KeepOne) and deploymentResourceGroup helper VMs.',
      '# 7.5 Delete and purge Key Vaults (Remove-AzKeyVault -InRemovedState) and Managed HSMs (Remove-AzKeyVaultManagedHsm -InRemovedState / Invoke-AzRestMethod fallback); abort cleanly if purge protection is locked.',
      '# 7.6 Delete ANF volumes -> capacity pools -> NetApp account, Private DNS Zone VNet links, and cross-RG PEs/peerings/SALs before networking RG.',
      '# 7.7 Remove exact captured lab roleAssignmentIds, then delete live-tag-verified lab RGs with 3 bounded retries for RoleDefinitionHasAssignments.',
      ...roleAssignIds.map((id) => `Remove-AzRoleAssignment -Id ${blocks.psQuote(id)}${whatIfFlag}`),
      'foreach ($sid in $approved) {',
      `  Set-AzContext -SubscriptionId $sid -TenantId ${blocks.psQuote(ten)} -ErrorAction Stop | Out-Null`,
      `  $labRgs = @(Get-AzResourceGroup -Tag @{ 'avdops-lab-run' = ${blocks.psQuote(runId)} })`,
      '  foreach ($rg in $labRgs) {',
      '    for ($try = 1; $try -le 3; $try++) {',
      `      try { Remove-AzResourceGroup -Name $rg.ResourceGroupName -Force${whatIfFlag}; break }`,
      '      catch { if ($try -eq 3 -or $_.Exception.Message -notmatch "RoleDefinitionHasAssignments") { throw }; Start-Sleep -Seconds ([math]::Pow(2, $try) * 5) }',
      '    }',
      '  }',
      '  # Cross-subscription residual check including soft-deleted Key Vaults and Managed HSMs.',
      `  Get-AzResourceGroup -Tag @{ 'avdops-lab-run' = ${blocks.psQuote(runId)} }`,
      '  Get-AzKeyVault -InRemovedState',
      '  Get-AzKeyVaultManagedHsm -InRemovedState -ErrorAction SilentlyContinue',
      '}',
      ...footerLines('cleanup', o.execute === true ? "'succeeded'" : "'whatif'", config.path || 'standard', cloud, `[ordered]@{ createdResourceGroups = @(); subscriptionIds = $approved; roleAssignmentIds = @(); policyAssignmentIds = @(); policyDefinitionIds = @(); labRunId = ${blocks.psQuote(runId)} }`),
    ];
    return wrapForShell(lines, runIn, cloud, opts);
  }

  function lookupSnapshotPrice(snapItems, cloud, region, meterKey) {
    const def = METER_BY_KEY[meterKey];
    const allowedUnits = def ? (def.allowedUnits || [def.unit]) : null;
    const items = Array.isArray(snapItems) ? snapItems : [];
    const hit = items.find((i) => i.cloud === cloud && i.region === region && i.meterKey === meterKey)
      || (cloud === 'commercial' ? items.find((i) => i.cloud === 'commercial' && i.region === 'Global' && i.meterKey === meterKey) : null);
    if (!hit) return null;
    if (allowedUnits && !allowedUnits.includes(hit.unit)) return null;
    return { retailPrice: Number(hit.retailPrice), unit: hit.unit };
  }

  function estimateCost(config, retailSnapshot, opts) {
    const cfg = config || {};
    const o = opts || {};
    const now = o.now ? new Date(o.now) : new Date();
    const snap = retailSnapshot || { items: [], snapshotWarnDays: SAFE_LIMITS.snapshotWarnDays, pricedAtUtc: '', priceSource: 'retail-prices-snapshot' };
    const pricedAt = snap.pricedAtUtc ? new Date(snap.pricedAtUtc) : null;
    const ageDays = pricedAt && !Number.isNaN(pricedAt.getTime()) ? Math.floor((now - pricedAt) / 86400000) : Infinity;
    const staleWarning = ageDays > (snap.snapshotWarnDays || SAFE_LIMITS.snapshotWarnDays);
    const cloud = cfg.cloud === 'usgov' ? 'usgov' : 'commercial';
    const region = cfg.location || (cloud === 'usgov' ? 'usgovvirginia' : 'eastus2');
    const path = cfg.path || 'standard';
    const mat = PATH_MATRIX[path];
    if (!mat) throw new Error(`Unknown path "${path}".`);

    const rawHorizonDays = cfg.horizonDays !== undefined ? cfg.horizonDays : o.horizonDays;
    const rawHorizonHours = cfg.horizonHours !== undefined ? cfg.horizonHours : o.horizonHours;
    const hasHorizonDays = rawHorizonDays !== undefined && rawHorizonDays !== null;
    const hasHorizonHours = rawHorizonHours !== undefined && rawHorizonHours !== null;
    if (hasHorizonDays && hasHorizonHours) {
      throw new Error('Cannot specify both horizonDays and horizonHours.');
    }
    let horizonDays;
    let horizonHours = null;
    let effectiveHours;
    let effectiveDays;
    if (hasHorizonHours) {
      if (cfg.isLab !== true) {
        throw new Error('horizonHours is only permitted when isLab is true.');
      }
      horizonHours = Number(rawHorizonHours);
      if (!Number.isInteger(horizonHours) || horizonHours < 1 || horizonHours > 24) {
        throw new Error(`Invalid horizonHours "${rawHorizonHours}"; expected integer 1..24.`);
      }
      horizonDays = 1;
      effectiveHours = horizonHours;
      effectiveDays = horizonHours / 24;
    } else {
      horizonDays = hasHorizonDays ? Number(rawHorizonDays) : SAFE_LIMITS.ceilingMonthDays;
      if (!Number.isInteger(horizonDays) || horizonDays < 1 || horizonDays > 365) {
        throw new Error(`Invalid horizonDays "${rawHorizonDays}"; expected integer 1..365.`);
      }
      effectiveHours = horizonDays * 24;
      effectiveDays = horizonDays;
    }

    const rawCeilings = o.unknownCeilings || cfg.unknownCeilings || {};
    const ceilings = {};
    for (const [k, v] of Object.entries(rawCeilings)) {
      if (Number.isFinite(Number(v)) && Number(v) > 0) ceilings[k] = Number(v);
    }
    const usage = cfg.usageAssumptions || {};

    const lines = [];
    const unknownKeys = [];
    const resolvedRates = Object.create(null);

    let activeHourlyRaw = 0;
    let activeMonthlyRaw = 0;
    let standingDailyRaw = 0;
    let standingMonthlyRaw = 0;
    let usageMonthlyRaw = 0;
    let fixedHorizonRaw = 0;
    let pricedMonthlyRaw = 0;
    let backupMonthlyRaw = 0;
    let azureFilesMonthlyRaw = 0;
    let anfMonthlyRaw = 0;

    const add = (key, defaultCategory, qty, fallbackUnit, note) => {
      const def = METER_BY_KEY[key];
      const category = def ? def.category : defaultCategory;
      const agg = def ? def.billingAggregation : (category === 'active' ? 'activeHourly' : (category === 'usage' ? 'usageQuantity' : 'standingDaily'));
      const hit = lookupSnapshotPrice(snap.items, cloud, region, key);
      const unit = hit ? hit.unit : (def ? def.unit : fallbackUnit);
      const ceilingVal = Number(ceilings[key]) > 0 ? Number(ceilings[key]) : 0;
      let effMonthly = 0;

      if (!hit) {
        unknownKeys.push(key);
        effMonthly = ceilingVal;
        lines.push({ key, category, billingAggregation: agg, qty, unit, unitPrice: null, monthlyUsd: null, status: 'unknown', note });
      } else {
        const unitPrice = hit.retailPrice;
        resolvedRates[key] = unitPrice;
        let monthly = 0;
        if (agg === 'activeHourly') {
          monthly = qty * unitPrice * SAFE_LIMITS.ceilingMonthHours;
        } else if (agg === 'standingDaily') {
          monthly = unit === '1/Day'
            ? qty * unitPrice * SAFE_LIMITS.ceilingMonthDays
            : qty * unitPrice * SAFE_LIMITS.ceilingMonthHours;
        } else if (agg === 'fixedMonthly') {
          const bq = def ? (def.billingUnitQuantity || 1) : 1;
          const uLower = String(unit || '').toLowerCase();
          monthly = (key === 'anf:capacityPoolTiB' && uLower === '1 gib/hour')
            ? qty * 1024 * unitPrice * SAFE_LIMITS.ceilingMonthHours
            : ((uLower === '1 hour' || uLower === '1/hour')
              ? (qty / bq) * unitPrice * SAFE_LIMITS.ceilingMonthHours
              : (qty / bq) * unitPrice);
        } else {
          const bq = def ? (def.billingUnitQuantity || 1) : 1;
          monthly = (def && def.quantityPeriod === 'hour')
            ? ((qty * SAFE_LIMITS.ceilingMonthHours) / bq) * unitPrice
            : (qty / bq) * unitPrice;
        }
        effMonthly = monthly;
        pricedMonthlyRaw += monthly;
        lines.push({ key, category, billingAggregation: agg, qty, unit, unitPrice, monthlyUsd: round2(monthly), status: 'priced', note });
      }

      if (agg === 'activeHourly') {
        activeMonthlyRaw += effMonthly;
        activeHourlyRaw += hit ? (qty * hit.retailPrice) : (effMonthly / SAFE_LIMITS.ceilingMonthHours);
      } else if (agg === 'standingDaily') {
        standingMonthlyRaw += effMonthly;
        standingDailyRaw += hit
          ? (unit === '1/Day' ? qty * hit.retailPrice : qty * hit.retailPrice * 24)
          : (effMonthly / SAFE_LIMITS.ceilingMonthDays);
      } else if (agg === 'fixedMonthly') {
        if (category === 'usage') usageMonthlyRaw += effMonthly;
        else standingMonthlyRaw += effMonthly;
        const fMode = def ? def.fixedHorizonMode : 'prorateAfterFirstMonth';
        if (fMode === 'ceilMonth') {
          fixedHorizonRaw += effMonthly * Math.ceil(effectiveDays / SAFE_LIMITS.ceilingMonthDays);
        } else {
          fixedHorizonRaw += effMonthly * Math.max(1, effectiveDays / SAFE_LIMITS.ceilingMonthDays);
        }
      } else {
        usageMonthlyRaw += effMonthly;
      }

      if (key === 'recoveryServicesVault:Base' || key === 'backupVault:Base') backupMonthlyRaw += effMonthly;
      if (key === 'files:Premium_LRS') azureFilesMonthlyRaw += effMonthly;
      if (key === 'anf:capacityPoolTiB') anfMonthlyRaw += effMonthly;
    };

    const deployNetworking = cfg.deployNetworking !== undefined
      ? Boolean(cfg.deployNetworking)
      : (cfg.vnetMode !== 'existing' && Boolean(mat.supportsNetworkingStep));
    const defaultRouting = cfg.defaultRouting || (deployNetworking ? 'nat' : 'default');

    const deployFSLogixStorage = cfg.deployFSLogixStorage !== undefined
      ? Boolean(cfg.deployFSLogixStorage)
      : Boolean(mat.defaultDeployFSLogixStorage);
    const hosts = path === 'poc' && deployFSLogixStorage ? 2 : (cfg.sessionHostCount || 1);
    const vmSku = cfg.virtualMachineSize || 'Standard_D4ads_v5';
    add(`vm:${vmSku}`, 'active', hosts, '1 Hour', `${hosts} session host(s)`);

    if (path === 'poc' || (deployNetworking && defaultRouting === 'nat') || Number(usage.natGatewayCount) > 0) {
      add('natGateway:Standard', 'standing', Number(usage.natGatewayCount) > 0 ? Number(usage.natGatewayCount) : 1, '1 Hour', 'Fixed hourly NAT Gateway meter');
      add('publicIp:Static', 'standing', Number(usage.publicIpCount) > 0 ? Number(usage.publicIpCount) : 1, '1 Hour', 'Static Public IP');
    }

    let dailyQuotaGb = SAFE_LIMITS.defaultDailyQuotaGb;
    if (cfg.logAnalyticsDailyQuotaGb !== undefined && cfg.logAnalyticsDailyQuotaGb !== null && cfg.logAnalyticsDailyQuotaGb !== '') {
      const qVal = Number(cfg.logAnalyticsDailyQuotaGb);
      if (!Number.isFinite(qVal) || qVal < SAFE_LIMITS.minDailyQuotaGb || qVal > SAFE_LIMITS.maxDailyQuotaGb) {
        throw new Error(`Invalid logAnalyticsDailyQuotaGb "${cfg.logAnalyticsDailyQuotaGb}"; expected number ${SAFE_LIMITS.minDailyQuotaGb}..${SAFE_LIMITS.maxDailyQuotaGb}.`);
      }
      dailyQuotaGb = qVal;
    }

    const monitoringEnabled = cfg.enableMonitoring !== undefined
      ? Boolean(cfg.enableMonitoring)
      : Boolean(mat.defaultEnableMonitoring);
    if (monitoringEnabled) {
      if (cfg.reuseExistingLogAnalyticsWorkspace === true) {
        const reusedGb = Number(cfg.estimatedMonthlyIngestionGb) > 0 ? Number(cfg.estimatedMonthlyIngestionGb) : 1;
        add('logAnalytics:PerGB2018', 'usage', reusedGb, '1 GB', 'Reused Log Analytics workspace incremental ingestion (daily cap/retention unchanged)');
      } else {
        const quotaGbMonth = Number((dailyQuotaGb * SAFE_LIMITS.ceilingMonthDays).toFixed(4));
        add('logAnalytics:PerGB2018', 'usage', quotaGbMonth, '1 GB', `Lab dailyQuotaGb: ${dailyQuotaGb} (${quotaGbMonth} GB/month; above Azure 0.023 GB/day min)`);
      }
    }

    const storageBackend = cfg.storageBackend === 'azurefiles' ? 'azureFiles' : (cfg.storageBackend || 'azureFiles');
    if (deployFSLogixStorage && storageBackend === 'anf') {
      const anfTiB = Number(usage.anfCapacityPoolTiB) > 0 ? Number(usage.anfCapacityPoolTiB) : SAFE_LIMITS.anfPoolSizeTiBDefault;
      add('anf:capacityPoolTiB', 'standing', anfTiB, '1 GiB/Hour', 'FederalAVD pins sizeTiB = 4 (ceilMonth minimum)');
    } else if (deployFSLogixStorage && storageBackend === 'azureFiles') {
      const filesGiB = usage.filesProvisionedGiB !== undefined ? Number(usage.filesProvisionedGiB) : 100;
      if (filesGiB > 0) {
        add('files:Premium_LRS', 'standing', filesGiB, '1 GiB/Month', 'Azure Files Premium LRS provisioned capacity');
      }
    }

    if (cfg.deployDDoSNetworkProtection === true) {
      add('ddos:NetworkProtection', 'standing', 1, '1/Month', 'Azure DDoS Network Protection plan');
    }
    if (cfg.virtualNetworkGatewayOnHub === true || Number(usage.vpnGatewayCount) > 0) {
      add('vpnGateway:VpnGw1', 'standing', Number(usage.vpnGatewayCount) > 0 ? Number(usage.vpnGatewayCount) : 1, '1 Hour', 'Hub VPN Gateway');
    }
    if (cfg.enableHelperVm === true || Number(usage.helperVmCount) > 0) {
      add('helperVm:Standard_D2ads_v5', 'standing', Number(usage.helperVmCount) > 0 ? Number(usage.helperVmCount) : 1, '1 Hour', 'Deployment helper VM');
    }
    if (Number(usage.recoveryServicesVaultCount) > 0) {
      add('recoveryServicesVault:Base', 'standing', Number(usage.recoveryServicesVaultCount), '1/Month', 'Recovery Services Vault base protected instance');
    }
    if (Number(usage.backupVaultCount) > 0) {
      add('backupVault:Base', 'standing', Number(usage.backupVaultCount), '1/Month', 'Azure Backup Vault base protected instance');
    }
    for (const [uKey, mKey] of Object.entries(USAGE_ASSUMPTION_METER_MAP)) {
      if (uKey === 'nvaDataProcessedGb' && defaultRouting !== 'nva') continue;
      if (Number(usage[uKey]) > 0) {
        const def = METER_BY_KEY[mKey];
        add(mKey, def ? def.category : 'usage', Number(usage[uKey]), def ? def.unit : '1 GB', def ? def.note : uKey);
      }
    }

    const warnings = [];
    const diskKeyMgmt = cfg.keyManagementDisks || mat.defaultKeyManagementDisks;
    const hsmActive = diskKeyMgmt === 'CustomerManagedHSM' || cfg.fslogixKeyManagementStorage === 'CustomerManagedHSM';
    const rawHsmDays = cfg.hsmRetentionDays ?? cfg.keyVaultRetentionInDays ?? SAFE_LIMITS.hsmPurgeProtectedDefaultRetentionDays;
    const hsmRetentionDays = Math.max(
      SAFE_LIMITS.hsmMinRetentionDays,
      Math.min(SAFE_LIMITS.hsmPurgeProtectedDefaultRetentionDays, Number(rawHsmDays) || SAFE_LIMITS.hsmPurgeProtectedDefaultRetentionDays)
    );
    let hsmOverrunHourlyUsd = 0;
    if (hsmActive) {
      warnings.push('CustomerManagedHSM soft-delete cannot be disabled and keeps billing hourly until purged (up to 90 days with purge protection). Opt down to PlatformManaged for disposable labs.');
      add('managedHsm:StandardB1', 'standing', 1, '1 Hour', 'Permanent soft-delete hourly billing');
      if (resolvedRates['managedHsm:StandardB1'] > 0) {
        hsmOverrunHourlyUsd = resolvedRates['managedHsm:StandardB1'];
      } else if (Number(ceilings['managedHsm:StandardB1']) > 0) {
        hsmOverrunHourlyUsd = Number(ceilings['managedHsm:StandardB1']) / CLEANUP_DEFAULTS.shortMonthDivisorHours;
      }
    }

    const hsmCount = hsmActive ? 1 : 0;
    const hsmOverrunUsd = round2(hsmCount * hsmRetentionDays * 24 * hsmOverrunHourlyUsd);
    const backupSoftDeleteOverrunUsd = round2(backupMonthlyRaw > 0 ? 0.5 * backupMonthlyRaw : 0);
    const azureFilesSoftDeleteOverrunUsd = round2(deployFSLogixStorage && storageBackend === 'azureFiles' && azureFilesMonthlyRaw > 0 ? 0.5 * azureFilesMonthlyRaw : 0);
    const logAnalyticsOverrunUsd = round2(monitoringEnabled && !cfg.reuseExistingLogAnalyticsWorkspace ? (Number(cfg.logAnalyticsOverrunUsd) || 0) : 0);
    const survivorVmCount = (path === 'automated' && (cfg.failedSessionHostCleanupPolicy || mat.defaultFailedCleanupPolicy || 'KeepOne') === 'KeepOne') ? 1 : 0;
    const survivorHourlyUsd = resolvedRates[`vm:${vmSku}`] > 0
      ? resolvedRates[`vm:${vmSku}`]
      : (Number(ceilings[`vm:${vmSku}`]) > 0 ? Number(ceilings[`vm:${vmSku}`]) / CLEANUP_DEFAULTS.shortMonthDivisorHours : 0);
    const survivorHoldUsd = round2(survivorVmCount * CLEANUP_DEFAULTS.survivorHoldHours * survivorHourlyUsd);
    const anfDef = METER_BY_KEY['anf:capacityPoolTiB'];
    const anfFixedHorizonMode = anfDef ? anfDef.fixedHorizonMode : 'ceilMonth';
    const anfOverrunUsd = (storageBackend === 'anf' && anfFixedHorizonMode !== 'ceilMonth')
      ? round2(Math.max(0, (Math.ceil(horizonDays / SAFE_LIMITS.ceilingMonthDays) * SAFE_LIMITS.ceilingMonthDays - horizonDays) * 24) * (anfMonthlyRaw / CLEANUP_DEFAULTS.shortMonthDivisorHours))
      : 0;
    const retryBufferUsd = o.retryBufferUsd !== undefined
      ? round2(Number(o.retryBufferUsd))
      : (hasHorizonHours
        ? Math.min(CLEANUP_DEFAULTS.retryBufferUsd, Math.max(CLEANUP_DEFAULTS.minSubDayRetryBufferUsd, round2(CLEANUP_DEFAULTS.retryBufferUsd * (effectiveHours / 24))))
        : round2(CLEANUP_DEFAULTS.retryBufferUsd));

    const usageAssumedDailyRaw = usageMonthlyRaw / SAFE_LIMITS.ceilingMonthDays;
    const fixedHorizonUsd = round2(fixedHorizonRaw);
    const horizonUsd = round2(
      fixedHorizonRaw
      + (activeHourlyRaw * effectiveHours)
      + (standingDailyRaw * effectiveDays)
      + (usageAssumedDailyRaw * effectiveDays)
    );
    const maxCleanupOverrunUsd = round2(
      hsmOverrunUsd
      + backupSoftDeleteOverrunUsd
      + azureFilesSoftDeleteOverrunUsd
      + logAnalyticsOverrunUsd
      + survivorHoldUsd
      + anfOverrunUsd
      + retryBufferUsd
    );
    const totalCeilingUsd = round2(horizonUsd + maxCleanupOverrunUsd);

    const unresolvedUnknowns = unknownKeys.filter((k) => !(Number(ceilings[k]) > 0));
    const canProceed = unresolvedUnknowns.length === 0 && o.informedConsentChecked === true;

    const writtenCostEstimate = {
      schema: 'written-cost-estimate/v2',
      currency: snap.currencyCode || 'USD',
      horizonDays,
      ...(hasHorizonHours ? { horizonHours } : {}),
      pricedAtUtc: snap.pricedAtUtc || '',
      priceSource: snap.priceSource || 'retail-prices-snapshot',
      ...(Object.keys(ceilings).length > 0 ? { unknownCeilings: ceilings } : {}),
      ...(o.smallCeilingOverride ? { smallCeilingOverride: o.smallCeilingOverride } : {}),
      ...(o.goBatchRef ? { goBatchRef: String(o.goBatchRef) } : {}),
      estimateDigest: null,
      activeMonthlyUsd: round2(activeMonthlyRaw),
      standingMonthlyUsd: round2(standingMonthlyRaw),
      usageMonthlyUsd: round2(usageMonthlyRaw),
      activeHourlyUsd: round6(activeHourlyRaw),
      standingDailyUsd: round6(standingDailyRaw),
      usageAssumedDailyUsd: round6(usageAssumedDailyRaw),
      fixedHorizonUsd,
      horizonUsd,
      hsmOverrunUsd,
      backupSoftDeleteOverrunUsd,
      azureFilesSoftDeleteOverrunUsd,
      logAnalyticsOverrunUsd,
      survivorHoldUsd,
      anfOverrunUsd,
      retryBufferUsd,
      maxCleanupOverrunUsd,
      totalCeilingUsd,
    };

    return {
      ...writtenCostEstimate,
      ageDays,
      staleWarning,
      cloud,
      region,
      dailyQuotaGb,
      anfPoolSizeTiBDefault: SAFE_LIMITS.anfPoolSizeTiBDefault,
      lines,
      unknownKeys,
      unresolvedUnknowns,
      warnings,
      pricedMonthlyUsd: round2(pricedMonthlyRaw),
      canProceed,
      writtenCostEstimate,
      disclaimer: 'Informed-consent checklist only; under connect-src none this page cannot enforce live Azure spend. Maintainer/agent runs still require AGENTS.md go batch.',
    };
  }

  function buildDeployConfig(config) {
    const cfg = config || {};
    for (const secKey of SECURE_STRING_KEYS) {
      if (Object.prototype.hasOwnProperty.call(cfg, secKey) && cfg[secKey] !== undefined) {
        throw new Error(`secureString parameter "${secKey}" must not be included in deploy-config/v1.`);
      }
    }

    const path = cfg.path || 'standard';
    const mat = PATH_MATRIX[path];
    if (!mat) throw new Error(`Unknown path "${path}".`);

    const cloud = cfg.cloud || 'commercial';
    if (!mat.clouds.includes(cloud)) {
      throw new Error(`Cloud "${cloud}" is not supported for path "${path}".`);
    }
    if (!mat.identitySolutions.includes(cfg.identitySolution)) {
      throw new Error(`identitySolution "${cfg.identitySolution}" is not supported for path "${path}".`);
    }

    const targetSub = core.check(cfg.targetSubscriptionId || cfg.subscriptionId, PATTERNS.guid, 'targetSubscriptionId');
    const tenantId = core.check(cfg.tenantId, PATTERNS.guid, 'tenantId');
    const rawApproved = Array.isArray(cfg.approvedSubscriptions) && cfg.approvedSubscriptions.length > 0
      ? cfg.approvedSubscriptions
      : [targetSub];
    const approvedSubscriptions = [];
    const seenSubs = new Set();
    for (const s of rawApproved) {
      const checked = core.check(String(s).trim(), PATTERNS.guid, 'approvedSubscriptions');
      const lower = checked.toLowerCase();
      if (!seenSubs.has(lower)) {
        seenSubs.add(lower);
        approvedSubscriptions.push(checked);
      }
    }
    if (!seenSubs.has(targetSub.toLowerCase())) {
      throw new Error('targetSubscriptionId must be included in approvedSubscriptions.');
    }

    const isLab = Boolean(cfg.isLab);
    const reuseExistingKeyVault = Boolean(cfg.reuseExistingKeyVault);
    if (cfg.keyVaultEnablePurgeProtection === false && (!isLab || reuseExistingKeyVault)) {
      throw new Error('keyVaultEnablePurgeProtection cannot be false when isLab is false or reuseExistingKeyVault is true.');
    }
    const keyVaultEnablePurgeProtection = (isLab && !reuseExistingKeyVault)
      ? (cfg.keyVaultEnablePurgeProtection !== undefined ? Boolean(cfg.keyVaultEnablePurgeProtection) : false)
      : true;

    const deployNetworking = cfg.deployNetworking !== undefined
      ? Boolean(cfg.deployNetworking)
      : (path !== 'poc' && cfg.vnetMode !== 'existing');
    const deploySharedServices = cfg.deploySharedServices !== undefined
      ? Boolean(cfg.deploySharedServices)
      : (path !== 'poc' && !cfg.skipSharedServices);
    const deployFSLogixStorage = cfg.deployFSLogixStorage !== undefined
      ? Boolean(cfg.deployFSLogixStorage)
      : Boolean(mat.defaultDeployFSLogixStorage);
    const enableMonitoring = cfg.enableMonitoring !== undefined
      ? Boolean(cfg.enableMonitoring)
      : Boolean(mat.defaultEnableMonitoring);

    const hasBuildHorizonHours = cfg.horizonHours !== undefined && cfg.horizonHours !== null && cfg.horizonHours !== '';
    const hasBuildHorizonDays = cfg.horizonDays !== undefined && cfg.horizonDays !== null && cfg.horizonDays !== '';
    if (hasBuildHorizonHours && hasBuildHorizonDays) {
      throw new Error('Cannot specify both horizonDays and horizonHours.');
    }
    let horizonDays;
    let horizonHours;
    if (hasBuildHorizonHours) {
      if (!isLab) {
        throw new Error('horizonHours is only permitted when isLab is true.');
      }
      horizonHours = Number(cfg.horizonHours);
      if (!Number.isInteger(horizonHours) || horizonHours < 1 || horizonHours > 24) {
        throw new Error(`Invalid horizonHours "${cfg.horizonHours}"; expected integer 1..24.`);
      }
    } else {
      horizonDays = hasBuildHorizonDays ? Number(cfg.horizonDays) : SAFE_LIMITS.ceilingMonthDays;
      if (!Number.isInteger(horizonDays) || horizonDays < 1 || horizonDays > 365) {
        throw new Error(`Invalid horizonDays "${cfg.horizonDays}"; expected integer 1..365.`);
      }
    }

    const out = {
      schema: 'deploy-config/v1',
      federalAvdRef: checkStrictSha40(cfg.federalAvdRef || PINNED_SHA),
      labRunId: core.check(cfg.labRunId, PATTERNS.labRunId, 'labRunId'),
      path,
      cloud,
      location: core.check(cfg.location, PATTERNS.region, 'location'),
      tenantId,
      approvedSubscriptions,
      targetSubscriptionId: targetSub,
      identifier: core.check(cfg.identifier, PATTERNS.prefix, 'identifier'),
      virtualMachineNamePrefix: core.check(cfg.virtualMachineNamePrefix, PATTERNS.prefix, 'virtualMachineNamePrefix'),
      identitySolution: cfg.identitySolution,
      isLab,
      teardownDeadlineUtc: core.check(cfg.teardownDeadlineUtc, PATTERNS.isoUtcTimestamp, 'teardownDeadlineUtc'),
      ...(hasBuildHorizonHours ? { horizonHours } : { horizonDays }),
      deployNetworking,
      deploySharedServices,
      deployFSLogixStorage,
      enableMonitoring,
      reuseExistingKeyVault,
      keyVaultEnablePurgeProtection,
      externalAttachEligible: isLab ? Boolean(cfg.externalAttachEligible) : false,
    };

    if (cfg.sessionHostCount !== undefined && cfg.sessionHostCount !== null && cfg.sessionHostCount !== '') {
      const shc = Number(cfg.sessionHostCount);
      if (!Number.isInteger(shc) || shc < 1 || shc > 500) {
        throw new Error(`Invalid sessionHostCount "${cfg.sessionHostCount}".`);
      }
      out.sessionHostCount = shc;
    }

    if (typeof cfg.virtualMachineSize === 'string' && cfg.virtualMachineSize.trim()) {
      out.virtualMachineSize = core.check(cfg.virtualMachineSize.trim(), PATTERNS.vmSize, 'virtualMachineSize');
    }

    if (deployNetworking || cfg.defaultRouting) {
      const routing = cfg.defaultRouting || 'nat';
      if (!['default', 'nva', 'nat'].includes(routing)) {
        throw new Error(`Unsupported defaultRouting "${routing}".`);
      }
      out.defaultRouting = routing;
      if (routing === 'nva') {
        out.nvaIpAddress = core.check(cfg.nvaIpAddress, PATTERNS.ipv4, 'nvaIpAddress');
      }
    }

    for (const boolKey of [
      'deployDDoSNetworkProtection',
      'virtualNetworkGatewayOnHub',
      'reuseExistingLogAnalyticsWorkspace',
      'enableHelperVm',
      'domainJoinOperations',
      'createSessionHosts',
    ]) {
      if (typeof cfg[boolKey] === 'boolean') out[boolKey] = cfg[boolKey];
    }

    if (typeof cfg.existingVnetResourceId === 'string' && cfg.existingVnetResourceId.trim() && cfg.vnetMode !== 'new') {
      out.existingVnetResourceId = checkArmResourceId(cfg.existingVnetResourceId.trim(), 'existingVnetResourceId');
    }
    const rawSubnet = typeof cfg.existingSubnetResourceId === 'string' && cfg.existingSubnetResourceId.trim()
      ? cfg.existingSubnetResourceId.trim()
      : (typeof cfg.virtualMachineSubnetResourceId === 'string' && cfg.virtualMachineSubnetResourceId.trim()
        ? cfg.virtualMachineSubnetResourceId.trim()
        : '');
    if (rawSubnet) {
      out.existingSubnetResourceId = checkArmResourceId(rawSubnet, 'existingSubnetResourceId');
    }
    if (typeof cfg.existingLogAnalyticsWorkspaceResourceId === 'string' && cfg.existingLogAnalyticsWorkspaceResourceId.trim()) {
      out.existingLogAnalyticsWorkspaceResourceId = checkArmResourceId(cfg.existingLogAnalyticsWorkspaceResourceId.trim(), 'existingLogAnalyticsWorkspaceResourceId');
    }

    if (cfg.storageBackend) {
      const sb = cfg.storageBackend === 'azurefiles' ? 'azureFiles' : cfg.storageBackend;
      if (!['azureFiles', 'anf'].includes(sb)) {
        throw new Error(`Unsupported storageBackend "${cfg.storageBackend}".`);
      }
      out.storageBackend = sb;
    }

    if (typeof cfg.fslogixShardOptions === 'string' && cfg.fslogixShardOptions.trim()) {
      out.fslogixShardOptions = core.check(cfg.fslogixShardOptions.trim(), PATTERNS.fslogixShardOptions, 'fslogixShardOptions');
    }
    if (typeof cfg.fslogixKeyManagementStorage === 'string' && cfg.fslogixKeyManagementStorage) {
      if (!['PlatformManaged', 'CustomerManaged', 'CustomerManagedHSM'].includes(cfg.fslogixKeyManagementStorage)) {
        throw new Error(`Unsupported fslogixKeyManagementStorage "${cfg.fslogixKeyManagementStorage}".`);
      }
      out.fslogixKeyManagementStorage = cfg.fslogixKeyManagementStorage;
    }

    if (typeof cfg.estimatedMonthlyIngestionGb === 'number' && cfg.estimatedMonthlyIngestionGb > 0) {
      out.estimatedMonthlyIngestionGb = cfg.estimatedMonthlyIngestionGb;
    }
    if (cfg.logAnalyticsDailyQuotaGb !== undefined && cfg.logAnalyticsDailyQuotaGb !== null && cfg.logAnalyticsDailyQuotaGb !== '') {
      const qVal = Number(cfg.logAnalyticsDailyQuotaGb);
      if (!Number.isFinite(qVal) || qVal < SAFE_LIMITS.minDailyQuotaGb || qVal > SAFE_LIMITS.maxDailyQuotaGb) {
        throw new Error(`Invalid logAnalyticsDailyQuotaGb "${cfg.logAnalyticsDailyQuotaGb}"; expected number ${SAFE_LIMITS.minDailyQuotaGb}..${SAFE_LIMITS.maxDailyQuotaGb}.`);
      }
      out.logAnalyticsDailyQuotaGb = qVal;
    }
    if (typeof cfg.logAnalyticsOverrunUsd === 'number' && cfg.logAnalyticsOverrunUsd >= 0) {
      out.logAnalyticsOverrunUsd = cfg.logAnalyticsOverrunUsd;
    }

    if (cfg.usageAssumptions && typeof cfg.usageAssumptions === 'object' && !Array.isArray(cfg.usageAssumptions)) {
      const ua = {};
      for (const [k, v] of Object.entries(cfg.usageAssumptions)) {
        if (Number.isFinite(Number(v)) && Number(v) >= 0) ua[k] = Number(v);
      }
      if (Object.keys(ua).length > 0) out.usageAssumptions = ua;
    }

    if (cfg.keyVaultRetentionInDays !== undefined && cfg.keyVaultRetentionInDays !== null) {
      const kvr = Number(cfg.keyVaultRetentionInDays);
      if (!Number.isInteger(kvr) || kvr < 7 || kvr > 90) throw new Error('keyVaultRetentionInDays must be integer 7..90.');
      out.keyVaultRetentionInDays = kvr;
    }

    const diskKeys = cfg.keyManagementDisks || mat.defaultKeyManagementDisks;
    if (diskKeys) {
      if (!['PlatformManaged', 'CustomerManagedHSM'].includes(diskKeys)) {
        throw new Error(`Unsupported keyManagementDisks "${diskKeys}".`);
      }
      if (path === 'automated' && diskKeys === 'PlatformManaged') {
        throw new Error('Unsupported keyManagementDisks "PlatformManaged" for path "automated": pinned Azure/FederalAVD automatedHostPool.bicep omits pure PlatformManaged (use CustomerManagedHSM).');
      }
      out.keyManagementDisks = diskKeys;
    }

    const hsmActive = out.keyManagementDisks === 'CustomerManagedHSM' || out.fslogixKeyManagementStorage === 'CustomerManagedHSM';
    if (cfg.hsmRetentionDays !== undefined && cfg.hsmRetentionDays !== null) {
      const hrd = Number(cfg.hsmRetentionDays);
      if (!Number.isInteger(hrd) || hrd < 7 || hrd > 90) throw new Error('hsmRetentionDays must be integer 7..90.');
      if (hsmActive) out.hsmRetentionDays = hrd;
    } else if (hsmActive) {
      out.hsmRetentionDays = out.keyVaultRetentionInDays || SAFE_LIMITS.hsmPurgeProtectedDefaultRetentionDays;
    }

    if (path === 'automated' || cfg.failedSessionHostCleanupPolicy) {
      const policy = cfg.failedSessionHostCleanupPolicy || mat.defaultFailedCleanupPolicy || 'KeepOne';
      if (!['KeepOne', 'DeleteAll'].includes(policy)) throw new Error(`Unsupported failedSessionHostCleanupPolicy "${policy}".`);
      out.failedSessionHostCleanupPolicy = policy;
    }

    if (typeof cfg.enableVmAutoShutdown === 'boolean') {
      out.enableVmAutoShutdown = cfg.enableVmAutoShutdown;
    } else if (cfg.autoShutdownUtc !== undefined) {
      out.enableVmAutoShutdown = String(cfg.autoShutdownUtc).trim() !== '';
    }
    if (out.enableVmAutoShutdown === false && typeof cfg.autoShutdownOptOutReason === 'string' && cfg.autoShutdownOptOutReason.trim()) {
      out.autoShutdownOptOutReason = core.check(cfg.autoShutdownOptOutReason.trim(), PATTERNS.safeText, 'autoShutdownOptOutReason');
    }

    if (Array.isArray(cfg.appGroupSecurityGroups)) {
      const groups = [...new Set(cfg.appGroupSecurityGroups.map((s) => String(s).trim()).filter(Boolean))];
      for (const g of groups) {
        if (!APP_GROUP_SG_RE.test(g)) throw new Error(`Invalid appGroupSecurityGroups entry "${g}".`);
      }
      if (groups.length > 0) out.appGroupSecurityGroups = groups;
    }

    if (cfg.unknownCeilings && typeof cfg.unknownCeilings === 'object' && !Array.isArray(cfg.unknownCeilings)) {
      const uc = {};
      for (const [k, v] of Object.entries(cfg.unknownCeilings)) {
        if (!METER_BY_KEY[k]) throw new Error(`Unknown meterKey "${k}" in unknownCeilings.`);
        const num = Number(v);
        if (Number.isFinite(num) && num > 0 && num <= 100000) uc[k] = num;
      }
      if (Object.keys(uc).length > 0) out.unknownCeilings = uc;
    }

    const kvRefs = {};
    if (cfg.keyVaultSecretRefs && typeof cfg.keyVaultSecretRefs === 'object' && !Array.isArray(cfg.keyVaultSecretRefs)) {
      for (const [k, ref] of Object.entries(cfg.keyVaultSecretRefs)) {
        if (!SECURE_STRING_KEYS.includes(k)) throw new Error(`Disallowed keyVaultSecretRefs key "${k}".`);
        if (ref && typeof ref === 'object' && ref.vaultName && ref.secretName) {
          kvRefs[k] = {
            vaultName: core.check(String(ref.vaultName).trim(), PATTERNS.keyVaultName, 'vaultName'),
            secretName: core.check(String(ref.secretName).trim(), PATTERNS.secretName, 'secretName'),
          };
        }
      }
    } else if (cfg.useKeyVaultLookup && typeof cfg.keyVaultName === 'string' && cfg.keyVaultName.trim()) {
      const vn = core.check(cfg.keyVaultName.trim(), PATTERNS.keyVaultName, 'keyVaultName');
      const mapPairs = [
        ['virtualMachineAdminUserName', cfg.kvAdminUserSecret],
        ['virtualMachineAdminPassword', cfg.kvAdminPassSecret],
        ['domainJoinUserPrincipalName', cfg.kvDomainUserSecret],
        ['domainJoinUserPassword', cfg.kvDomainPassSecret],
      ];
      for (const [paramName, secretName] of mapPairs) {
        if (typeof secretName === 'string' && secretName.trim()) {
          kvRefs[paramName] = {
            vaultName: vn,
            secretName: core.check(secretName.trim(), PATTERNS.secretName, paramName),
          };
        }
      }
    }
    if (Object.keys(kvRefs).length > 0) out.keyVaultSecretRefs = kvRefs;

    return out;
  }

  function stripAnsiAndControls(s) {
    return String(s || '')
      .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, '');
  }

  function redactForPublicReport(text, context) {
    const ctx = context || {};
    const known = (ctx.known || []).slice();
    const shortPrefixWarnings = [];
    for (const v of ctx.prefixes || []) {
      if (typeof v === 'string' && v.length > 0 && v.length < 5) {
        shortPrefixWarnings.push(`Short prefix "${v}" (< 5 chars) may appear concatenated inside resource names.`);
      }
      if (v) known.push({ kind: 'name', value: v });
    }
    const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const dnsAlt = AZURE_DNS_SUFFIXES.map(escapeRe).join('|');
    const azureHostRe = new RegExp(`\\b(?<value>(?:[A-Za-z0-9-]{1,63}\\.){1,16}(?:${dnsAlt}))\\b`, 'gi');
    const patterns = [
      { kind: 'host', re: azureHostRe },
      // Redact all GUIDs (including redact.js PUBLIC_IDS) so no raw GUID survives in public-redacted outputs.
      { kind: 'guid', re: /\b(?<value>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b/g },
      // Redact all IPv4 and IPv4/CIDR addresses (including RFC1918 private ranges).
      { kind: 'ip', re: /\b(?<value>(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:3[0-2]|[12]?\d))?)\b/g },
      { kind: 'ip', re: /(?<value>(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}|1)|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4})/g },
      { kind: 'user', re: /(?<pre>\/Users\/)(?<value>[^/\s'"]+)/g },
      { kind: 'name', re: /(?<pre>\/resourceGroups\/)(?<value>[^/\s'"]+)/gi },
      { kind: 'name', re: /(?<pre>\/(?:hostPools|workspaces|virtualNetworks|storageAccounts|vaults|managedHSMs)\/)(?<value>[^/\s'"]+)/gi },
    ];
    // Pre-scrub ANSI/C0/C1 controls and multi-label *.onmicrosoft.{com,us} before redact.js runs.
    let pre = stripAnsiAndControls(text);
    const tenantMap = {};
    let tenantIdx = 0;
    pre = pre.replace(/\b((?:[A-Za-z0-9-]{1,63}\.){1,16})(onmicrosoft\.(?:com|us))\b/gi, (_, left, dom) => {
      const key = left.toLowerCase();
      if (!tenantMap[key]) tenantMap[key] = `<tenant-${++tenantIdx}>.`;
      return `${tenantMap[key]}${dom}`;
    });
    const res = redact.redact(pre, {
      level: 'public',
      known,
      extraTerms: ctx.extraTerms || [],
      patterns,
      publicDomains: ['avd-ops.dev', 'avd-ops.app'],
    });
    return { ...res, text: stripAnsiAndControls(res.text), shortPrefixWarnings };
  }

  function buildIssueUrl(repoUrl, title, payloadOrText, context, opts) {
    const o = opts || {};
    if (payloadOrText && typeof payloadOrText === 'object' && payloadOrText.exportMode === 'local-attach') {
      throw new Error('Refusing to construct public issue URL from local-attach payload.');
    }
    const raw = typeof payloadOrText === 'string' ? payloadOrText : JSON.stringify(payloadOrText, null, 2);
    if (o.previewConfirmed !== true) {
      throw new Error('Redacted preview confirmation is required before building a public issue URL.');
    }
    const red = redactForPublicReport(raw, context);
    if (RAW_GUID_RE.test(red.text)) {
      throw new Error('Refusing to build issue URL: raw GUID remains after redaction.');
    }
    return redact.issueUrl(repoUrl, title, red.text, { label: o.label || 'deploy-stepper' });
  }

  function buildHandoffExport(config, outputs, exportMode, context) {
    if (exportMode !== 'local-attach' && exportMode !== 'public-redacted') {
      throw new Error(`Invalid exportMode "${exportMode}".`);
    }
    const norm = normalizeOutputs(outputs);
    const isLab = config.isLab === true;
    const base = {
      schema: 'federalavd-handoff/v1',
      exportMode,
      federalAvdRef: checkStrictSha40(config.federalAvdRef || PINNED_SHA),
      path: config.path || 'standard',
      cloud: config.cloud || 'commercial',
      identitySolution: config.identitySolution || 'EntraKerberos-CloudOnly',
      isLab,
      deployedAtUtc: config.deployedAtUtc || new Date().toISOString(),
      ...(config.teardownDeadlineUtc ? { teardownDeadlineUtc: config.teardownDeadlineUtc } : {}),
      externalAttachEligible: isLab ? Boolean(config.externalAttachEligible) : false,
      automatedHostPool: (config.path || 'standard') === 'automated',
      outputs: norm,
    };
    if (exportMode === 'public-redacted') {
      const red = redactForPublicReport(JSON.stringify(norm), context);
      base.outputs = JSON.parse(red.text);
    }
    return base;
  }

  return {
    CONTRACT,
    FEDERALAVD_REPO_URL,
    PINNED_SHA,
    SENTINEL_MARKER,
    SAFE_LIMITS,
    CLEANUP_DEFAULTS,
    AZURE_DNS_SUFFIXES,
    METER_DEFINITIONS,
    PATTERNS,
    PATH_MATRIX,
    STAGE_TEMPLATES,
    checkArmResourceId,
    checkStrictSha40,
    checkLocalParamFile,
    parseJsonSafe,
    maskDeploySecrets,
    normalizeOutputs,
    extractState,
    parseIntake,
    activeSecureStrings,
    validateParametersJson,
    buildParametersJson,
    buildPreflightCommand,
    buildDeployCommand,
    buildResumeCommand,
    buildTeardownCommand,
    estimateCost,
    buildDeployConfig,
    redactForPublicReport,
    buildIssueUrl,
    buildHandoffExport,
  };
});
