/* Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
   assess-core.js: the assessment portal's engine (docs/assessment-portal-spec.md). Pure functions, no DOM and no
   network: it reads the AVDCS-STATE lines the scripts print, builds the self-contained Cloud Shell blocks, and
   turns the discovery answers into intake.json (contract C19, avd-intake/v1, in avd-assess contracts/) and the
   private discovery notes, the decisions into review.json (C23), and the review into plan.json (C24) and plan.md. Runs in the browser (window.AssessCore) and in Node (tests/portal/).
   Quoting, Run in and finding state lines come from the avd-ops portal engine copy in site/assets/engine/
   (engine.lock.json); the page loads those files first. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    const take = (f) => require(`../assets/engine/${f}.js`);
    module.exports = factory({ core: take('core'), blocks: take('blocks'), runin: take('runin'), statelines: take('statelines') });
  } else root.AssessCore = factory(root.AvdOpsEngine);
})(typeof self !== 'undefined' ? self : this, function (engine) {
  'use strict';
  if (!engine || !engine.core || !engine.blocks || !engine.runin || !engine.statelines) {
    throw new Error('The portal engine copy (site/assets/engine/) did not load: the page loads core.js, blocks.js, runin.js and statelines.js before assess-core.js.');
  }

  const REPO_URL = 'https://github.com/avd-ops/avd-current-state.git';
  const APPROVED_REPOS = ['https://github.com/avd-ops/avd-current-state'];
  const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;
  const PORTAL_STATE_MAX_BYTES = 524288;
  const STATUS_MAX_BYTES = 2097152;
  const MAX_JSON_DEPTH = 32;
  const PROTO_KEYS = ['__proto__', 'constructor', 'prototype'];
  const PUBLIC_GUIDS = new Set([
    '00000000-0000-0000-0000-000000000000',
    '00000003-0000-0000-c000-000000000000',
    '9cdead84-a844-4324-93f2-b2e6bb768d07',
    'acdd72a7-3385-48ef-bd42-f606fba81ae7'
  ]);
  const STAGES = ['collect', 'facts', 'analyze'];
  const STATUSES = ['done', 'partial', 'failed'];
  const PLANES = ['azure', 'entra', 'intune', 'm365', 'power-platform'];
  const PLANE_LABELS = { azure: 'Azure', entra: 'Entra ID', intune: 'Intune', m365: 'Microsoft 365', 'power-platform': 'Power Platform', orchestrator: 'Orchestrator' };
  const PLANE_SCOPES = ['in-scope', 'out-of-scope', 'not-decided'];
  const CLOUDS = ['commercial', 'usgov'];
  const COMPLIANCE_PROFILES = ['none', 'cmmc-l2', 'fedramp-high', 'il4', 'il5'];
  const LICENSE_TIERS = ['floor', 'e5', 'e7', 'unknown'];
  const LICENSE_SKUS = ['m365-f1', 'm365-f3', 'm365-business-premium', 'm365-e3', 'm365-e5', 'm365-e7', 'windows-enterprise-or-vda', 'rds-cal-sa', 'per-user-access', 'mixed', 'unknown'];
  const INFRA_POSTURES = ['near-zero', 'enterprise', 'undecided'];
  const THIRD_PARTY_SUBSTITUTES = ['siem', 'edr', 'dlp', 'identity-governance', 'alert-paging', 'none'];
  const ISOLATION_CLASSES = ['standard', 'regulated-itar-cui', 'sovereign-usgov', 'cleanroom', 'sovereign-enclave'];
  const AVAILABILITY_CLASSES = ['best-effort', 'standard-business', 'mission-critical-sub-hour', 'multi-region-active'];
  const LEGACY_AUTH_MODES = ['none', 'entra-kerberos-only', 'ad-ds-ntlm-ldap', 'unknown'];
  const WAIVER_REASONS = ['regulatory-boundary', 'third-party-equivalent', 'product-unsupported', 'accepted-risk', 'transitional'];
  const APPROVER_ROLES = ['security-architect', 'cloud-platform-lead', 'compliance-officer', 'risk-owner'];
  const WAIVER_EXPIRY_DAYS = [30, 90, 180, 365];
  const SCOPE_ID_RE = /^(est|sub|hp)-[0-9a-f]{8}$/;
  const SLUG_RE = /^[a-z0-9][a-z0-9-]{2,60}$/;
  const HASH_RE = /^sha256:[0-9a-f]{64}$/;
  const HUBS = ['none', 'azure-hub', 'vwan', 'other'];
  const IDENTITY = ['entra-only', 'hybrid-ad', 'entra-ds', 'undecided'];
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const REGION_RE = /^[a-z0-9]{2,40}$/;
  const CLOCK_RE = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
  const ESTATE_RE = /^est-[0-9a-f]{8}$/;
  const TZ_RE = /^(UTC|[A-Z][A-Za-z]+(\/[A-Z][A-Za-z_+-]+){1,2})$/;
  const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

  function utf8ByteLength(text) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(text)).length;
    return unescape(encodeURIComponent(String(text))).length;
  }

  function assertSafeJsonStructure(value, maxDepth) {
    const limit = typeof maxDepth === 'number' && maxDepth > 0 ? maxDepth : MAX_JSON_DEPTH;
    const stack = [{ node: value, depth: 0 }];
    while (stack.length) {
      const cur = stack.pop();
      const node = cur.node;
      if (node === null || typeof node !== 'object') continue;
      if (cur.depth > limit) throw new Error(`JSON nesting depth exceeds ${limit}.`);
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) stack.push({ node: node[i], depth: cur.depth + 1 });
        continue;
      }
      const keys = Object.getOwnPropertyNames(node);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (PROTO_KEYS.includes(k)) throw new Error(`Forbidden prototype key "${k}" in JSON.`);
        stack.push({ node: node[k], depth: cur.depth + 1 });
      }
    }
    return value;
  }

  function parseSafeJson(text, maxBytes) {
    const raw = String(text === undefined || text === null ? '' : text);
    const limit = typeof maxBytes === 'number' && maxBytes > 0 ? maxBytes : STATUS_MAX_BYTES;
    if (utf8ByteLength(raw) > limit) throw new Error(`JSON payload exceeds ${limit} bytes.`);
    const parsed = JSON.parse(raw);
    return assertSafeJsonStructure(parsed, MAX_JSON_DEPTH);
  }

  function isPrivateIpv4(a, b) {
    return a === 10 || a === 127 || a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127);
  }

  function maskSensitiveText(text, opts) {
    const o = opts || {};
    const preserveHashes = o.preserveHashes === true;
    let out = String(text === undefined || text === null ? '' : text);
    if (!out) return '';
    out = out
      .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '<private-key>')
      .replace(/((?:password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey)["']?\s*[=:]\s*)"[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*"/gi, '$1"<secret>"')
      .replace(/((?:password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey)["']?\s*[=:]\s*)'[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*'/gi, "$1'<secret>'")
      .replace(/((?:password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey)["']?\s*[=:]\s*)(?!<)[^\s"',;]+/gi, '$1<secret>')
      .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, '<token>')
      .replace(/\b(Bearer\s+)(?!<)[A-Za-z0-9._~+/=-]{16,}/gi, '$1<token>')
      .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g, '<token>')
      .replace(/([?&]sig=)(?!<)[^&\s"']+/gi, '$1<secret>')
      .replace(/((?:AccountKey|SharedAccessKey|SharedAccessSignature)=)(?!<)[^;\s"']+/gi, '$1<secret>')
      .replace(/((?:deployment[_ -]?token|SWA_CLI_DEPLOYMENT_TOKEN)["']?\s*[=:\s]\s*["']?)(?!<)[^\s"',;]{16,}/gi, '$1<secret>')
      .replace(/[A-Za-z0-9+/]{40,}={0,2}/g, (s) => (/[0-9]/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s) && (/=$/.test(s) || !/\//.test(s)) ? '<secret>' : s));
    if (!preserveHashes) {
      out = out.replace(/(?<![A-Za-z0-9_:-])([0-9a-f]{32,128})(?![A-Za-z0-9_-])/gi, '<secret>');
    }
    out = out
      .replace(/(\/(?:subscriptions|tenants)\/)(?!<)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '$1<id>')
      .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, (g) => (PUBLIC_GUIDS.has(g.toLowerCase()) ? g : '<id>'))
      .replace(/\b(?!contoso\.onmicrosoft\b)([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)(\.onmicrosoft\.(?:com|us))\b/gi, '<tenant>$2')
      .replace(/\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:scloud|ic\.gov))\b/gi, '<domain>')
      .replace(/\b[A-Za-z0-9._%+#-]+@(?!contoso\.com\b|example\.com\b)((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b/gi, '<email>')
      .replace(/(\/(?:Users|home)\/)(?!<)([A-Za-z0-9._-]+)/g, '$1<user>')
      .replace(/([A-Za-z]:\\Users\\)(?!<)([^\\\s"']+)/g, '$1<user>')
      .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/\d{1,2})?\b/g, (ip, a, b, c, d) => {
        const nums = [a, b, c, d].map(Number);
        if (nums.some((x) => x > 255)) return ip;
        const bare = `${nums[0]}.${nums[1]}.${nums[2]}.${nums[3]}`;
        if (isPrivateIpv4(nums[0], nums[1]) || bare === '168.63.129.16') return ip;
        return '<ip>';
      })
      .replace(/(^|[^A-Za-z0-9:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\/\d{1,3})?)(?=$|[^A-Za-z0-9:])/gi, (all, pre, addr) => {
        const lower = addr.toLowerCase();
        if (lower === '::1' || lower === '::' || !/[a-f]/i.test(addr) && !addr.includes('::') && (addr.match(/:/g) || []).length < 3) return all;
        return pre + '<ip>';
      });
    if (Array.isArray(o.privateNames) && o.privateNames.length) {
      for (const rawName of o.privateNames) {
        const name = String(rawName || '').trim();
        if (name.length < 3 || /^contoso\.com$/i.test(name) || /^10\.x$/i.test(name) || name === '<tenant-id>') continue;
        const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        out = out.replace(new RegExp(esc, 'gi'), '<private-name>');
      }
    }
    return out;
  }

  // ---- State lines ------------------------------------------------------------------------------------

  // Every AVDCS-STATE line in a paste, oldest first. A terminal may wrap a long line, so line breaks between
  // the two markers are dropped before parsing. A line that doesn't parse, or names a stage or status this
  // page doesn't know, is skipped rather than guessed at.
  function parseStateLines(text) {
    const out = [];
    for (const line of engine.statelines.extract(text, 'AVDCS-STATE', { newlines: 'lf' })) {
      const s = line.value;
      if (!s || s.v !== 1 || !STAGES.includes(s.stage) || !STATUSES.includes(s.status)) continue;
      out.push({ stage: s.stage, status: s.status, context: s.context || {}, counts: s.counts || {}, coverage: s.coverage || {} });
    }
    return out;
  }

  // The last line for each stage in a paste: { collect, facts, analyze }, each absent when it didn't run.
  function latestStates(text) {
    const by = {};
    for (const s of parseStateLines(text)) by[s.stage] = s;
    return by;
  }

  const RESULT = { done: 'good', partial: 'ok', failed: 'poor' };
  const n = (v) => (typeof v === 'number' && isFinite(v) ? v : 0);
  const plural = (v, one, many) => `${v} ${v === 1 ? one : many || one + 's'}`;

  // What a collect run (and the facts run after it) found, for the page: a result, a headline and rows.
  function summarizeCollect(collect, facts) {
    if (!collect) return { result: 'poor', headline: 'No collector result in the paste. Copy everything from the command to the last line.', rows: [], estate: '' };
    const c = collect.counts;
    const rows = [
      ['Subscriptions collected', n(c.subscriptions)],
      ['Subscriptions skipped', n(c.skipped)],
      ['Host pools', n(c.hostPools)],
      ['Session hosts', n(c.sessionHosts)],
      ['Datasets with rows', n(c.datasets)],
      ['Rows', n(c.rows)],
      ['Warnings', n(c.warnings)]
    ];
    const cov = Object.keys(collect.coverage).filter((k) => n(collect.coverage[k]) > 0).map((k) => `${collect.coverage[k]} ${k}`);
    if (cov.length) rows.push(['Rebuild map', cov.join(', ')]);
    let headline = collect.status === 'done' ? `Collected ${plural(n(c.subscriptions), 'subscription')} with ${plural(n(c.hostPools), 'host pool')}.`
      : collect.status === 'partial' ? `Collected ${plural(n(c.subscriptions), 'subscription')}; ${plural(n(c.skipped), 'subscription')} skipped. The run log says why.`
        : 'The collector collected nothing. Check that you can read the subscriptions you named.';
    let result = RESULT[collect.status];
    const estate = facts && facts.status === 'done' && ESTATE_RE.test(facts.context.estate || '') ? facts.context.estate : '';
    if (estate) rows.push(['Estate', estate]);
    else if (collect.status !== 'failed') {
      headline += ' The facts snapshot didn\'t finish, so the estate has no pseudonym yet.';
      if (result === 'good') result = 'ok';
    }
    return { result, headline, rows, estate, package: collect.context.package || '' };
  }

  // What a validator run found.
  function summarizeAnalyze(analyze) {
    if (!analyze) return { result: 'poor', headline: 'No validator result in the paste. Copy everything from the command to the last line.', rows: [] };
    if (analyze.status === 'failed') return { result: 'poor', headline: 'The validator could not start: sign-in or the subscription. The lines above the result say which.', rows: [] };
    const c = analyze.counts;
    const result = n(c.fail) > 0 ? 'poor' : n(c.warn) > 0 ? 'ok' : 'good';
    return {
      result,
      headline: `${analyze.context.verdict || 'Done'}: ${n(c.fail)} fail, ${n(c.warn)} warn, ${n(c.pass)} pass.`,
      rows: [['Mode', analyze.context.mode || ''], ['Fail', n(c.fail)], ['Warn', n(c.warn)], ['Pass', n(c.pass)], ['Info', n(c.info)], ['Skip', n(c.skip)]]
    };
  }

  // ---- Cloud Shell blocks ---------------------------------------------------------------------------

  // A PowerShell single-quoted string. Names come from the operator's own Settings; a line break or a control
  // character is refused, and typographic single quotes are doubled too, since PowerShell also ends a string at
  // them.
  const psQuote = engine.blocks.psQuote;

  function nameList(text) {
    return String(text || '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
  }

  // A copy published into the operator's own subscription (avd_portal_publish.ps1) pins the repo and the
  // commit SHA its commands run (site/portal/portal-config.js). Only allowlisted repos and 40-char lowercase
  // hex commit SHAs are accepted; anything else keeps the default, and refused keys are reported.
  let source = { repoUrl: '', ref: '' };
  function setSource(cfg, blocks, opts) {
    const c = cfg && typeof cfg === 'object' ? cfg : {};
    const allow = Array.isArray(opts && opts.allowedRepos) && opts.allowedRepos.length
      ? opts.allowedRepos.map((u) => String(u).replace(/\/+$/, '').replace(/\.git$/, ''))
      : APPROVED_REPOS;
    const ignored = [];
    source = { repoUrl: '', ref: '' };
    if (c.repoUrl !== undefined) {
      const cleaned = maskSensitiveText(String(c.repoUrl || ''), { preserveHashes: true }).replace(/\/+$/, '');
      const canonical = cleaned.replace(/\.git$/, '');
      if (blocks && blocks.isRepoUrl(cleaned) && allow.includes(canonical)) source.repoUrl = cleaned;
      else ignored.push('repoUrl');
    }
    if (c.ref !== undefined) {
      const refVal = typeof c.ref === 'string' ? c.ref.trim() : '';
      if (blocks && blocks.isRef(refVal) && COMMIT_SHA_RE.test(refVal)) source.ref = refVal;
      else ignored.push('ref');
    }
    if (source.ref && !source.repoUrl) { source.ref = ''; ignored.push('ref'); }
    return { repoUrl: source.repoUrl, ref: source.ref, ignored };
  }
  // The repo's web address, where a report opens its issue.
  function repoWebUrl() { return (source.repoUrl || REPO_URL).replace(/\.git$/, ''); }

  // Every block stands alone (Cloud Shell sessions end and reconnect): clone or update, Set-Location, the
  // output folder (~/clouddrive survives the session when it exists), and a sign-in check.
  function preamble(opts) {
    const o = opts || {};
    const canonical = source.repoUrl ? source.repoUrl.replace(/\/+$/, '').replace(/\.git$/, '') : '';
    const safeRepo = source.repoUrl && APPROVED_REPOS.includes(canonical) ? source.repoUrl : '';
    const safeRef = safeRepo && COMMIT_SHA_RE.test(source.ref || '') ? source.ref : '';
    const clone = safeRepo
      ? [
        "$repo = Join-Path $HOME 'avd-current-state-pinned'",
        `if (Test-Path (Join-Path $repo '.git')) { git -C $repo remote set-url origin ${psQuote(safeRepo)}; git -C $repo ${safeRef ? 'fetch --quiet --tags origin' : 'pull --ff-only --quiet'} } else { git clone --quiet ${psQuote(safeRepo)} $repo }`
      ].concat(safeRef ? [`git -C $repo checkout --quiet --detach ${psQuote(safeRef)}; if ($LASTEXITCODE) { throw ${psQuote(`This copy of the portal runs ${safeRef} from ${safeRepo}, and the clone could not check it out.`)} }`] : [])
      : [
        "$repo = Join-Path $HOME 'avd-current-state'",
        `if (Test-Path (Join-Path $repo '.git')) { git -C $repo pull --ff-only --quiet } else { git clone --quiet ${REPO_URL} $repo }`
      ];
    const lines = clone.concat([
      'Set-Location $repo',
      "$out = if (Test-Path (Join-Path $HOME 'clouddrive')) { Join-Path $HOME 'clouddrive/avd-assessment' } else { Join-Path $HOME 'avd-assessment' }",
      'New-Item -ItemType Directory -Force -Path $out | Out-Null'
    ]);
    if (o.signIn !== false) {
      lines.push(o.cloud === 'usgov'
        ? "if (-not (Get-AzContext) -or (Get-AzContext).Environment.Name -ne 'AzureUSGovernment') { Connect-AzAccount -Environment AzureUSGovernment -UseDeviceAuthentication }"
        : 'if (-not (Get-AzContext)) { Connect-AzAccount -UseDeviceAuthentication }');
    }
    return lines;
  }

  function planeArg(settings) {
    const raw = settings && Array.isArray(settings.planes) ? settings.planes : [];
    const chosen = PLANES.filter((p) => raw.includes(p));
    if (!chosen.length || chosen.length === PLANES.length) return '';
    return ` -Planes ${chosen.map(psQuote).join(',')}`;
  }

  // Collect: the collector over the subscriptions in Settings (all it can read when none are named), then the
  // facts snapshot, which gives the estate its pseudonym. The key is created once beside the packages and
  // reused, so the operator never handles it.
  function collectCommand(settings) {
    const s = settings || {};
    const subs = nameList(s.subscriptions);
    const scope = subs.length ? ` -SubscriptionNames ${subs.map(psQuote).join(',')}` : '';
    const planes = planeArg(s);
    const cloud = s.cloud === 'usgov' ? " -Cloud 'usgov'" : '';
    return preamble({ cloud: s.cloud }).concat([
      `./avd_current_state_collector.ps1${scope}${planes}${cloud} -OutputPath $out`,
      "$key = Join-Path $out 'estate.key'",
      './avd_current_state_facts.ps1 -PackagePath $out -KeyPath $key -NewKey:(-not (Test-Path $key)) -OutputPath $out'
    ]).join('\n');
  }

  // Analyze: the validator after deployment, over every host pool in one subscription (or one resource group).
  function analyzeCommand(settings) {
    const s = settings || {};
    const sub = String(s.validationSubscription || '').trim() || nameList(s.subscriptions)[0] || '';
    const rg = String(s.resourceGroup || '').trim();
    const planes = planeArg(s);
    const cloud = s.cloud === 'usgov' ? " -Cloud 'usgov'" : '';
    let cmd = './avd_deployment_validator.ps1 -Mode PostDeployment';
    if (sub) cmd += ` -SubscriptionName ${psQuote(sub)}`;
    if (rg) cmd += ` -ResourceGroupName ${psQuote(rg)}`;
    cmd += planes;
    cmd += cloud;
    cmd += ' -OutputPath $out';
    return preamble({ cloud: s.cloud }).concat([cmd]).join('\n');
  }

  // The optional avd-ops-reader (docs/reader-identity.md): only its check, which reads. Setting it up writes to
  // Entra and ARM, so that command lives in the docs, not on this page.
  function readerCommand(settings) {
    const s = settings || {};
    return preamble({ cloud: s.cloud }).concat([
      "if (-not $env:AVD_READER_CLIENT_ID) { $env:AVD_READER_CLIENT_ID = Read-Host 'The reader''s client ID (not a secret)' }",
      './avd_ops_reader.ps1 -Mode Test'
    ]).join('\n');
  }

  // ---- Discover: intake.json (C19), avd-linecheck sentiment/network rollup and private notes --------

  const LINECHECK_SYMPTOMS = ['slow-typing', 'frozen-blurry-screen', 'teams-audio-video', 'disconnects', 'sign-in', 'printing', 'slow-apps'];
  const LINECHECK_SYMPTOM_MAP = {
    'slow-typing': 'slow-session',
    'frozen-blurry-screen': 'slow-session',
    'teams-audio-video': 'slow-session',
    disconnects: 'disconnects',
    'sign-in': 'sign-in-fails',
    printing: 'slow-session',
    'slow-apps': 'slow-session'
  };
  const REPORTED_SYMPTOMS = ['no-resources', 'sign-in-fails', 'cannot-connect', 'disconnects', 'slow-logon', 'slow-session', 'profile-failed', 'host-unhealthy', 'none', 'unknown'];
  const NETWORK_KINDS = ['office', 'branch', 'home', 'guest', 'partner', 'other'];
  const SAMPLE_BANDS = ['1-2', '3-9', '10-25', '26-100', '100+'];

  function sampleBand(count) {
    const c = Number(count) || 0;
    if (c <= 0) return null;
    if (c <= 2) return '1-2';
    if (c <= 9) return '3-9';
    if (c <= 25) return '10-25';
    if (c <= 100) return '26-100';
    return '100+';
  }

  function medianNum(nums, decimals) {
    const sorted = (nums || []).filter((v) => typeof v === 'number' && isFinite(v)).slice().sort((a, b) => a - b);
    if (!sorted.length) return null;
    const mid = Math.floor(sorted.length / 2);
    const raw = sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    const factor = Math.pow(10, decimals || 0);
    return Math.round(raw * factor) / factor;
  }

  function normalizeOneLinecheck(doc, defaultKind) {
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
    const isIntake = doc.schema === 'avd-assess-user-network/v1';
    const isRaw = doc.schemaVersion === 1 && doc.verdict && typeof doc.verdict === 'object';
    if (!isIntake && !isRaw) return null;
    const kind = NETWORK_KINDS.includes(doc.kind) ? doc.kind : (NETWORK_KINDS.includes(defaultKind) ? defaultKind : 'office');
    // Sentiment is never inferred from free text; only integer 1..5 ratings and closed symptom chips are read.
    const rawSent = doc.sentiment && typeof doc.sentiment === 'object' ? doc.sentiment : {};
    const rating = Number.isInteger(rawSent.rating) && rawSent.rating >= 1 && rawSent.rating <= 5 ? rawSent.rating : null;
    const symptoms = Array.isArray(rawSent.symptoms) ? LINECHECK_SYMPTOMS.filter((s) => rawSent.symptoms.includes(s)) : [];
    let allowsClientEndpoints = 'unknown';
    let outboundUdpAllowed = 'unknown';
    let proxyInPath = 'unknown';
    let targetRegion = null;
    let targetRegionRttMs = null;
    let jitterMs = null;
    const candidateRegionsRttMs = {};
    if (isIntake) {
      if (['yes', 'no', 'unknown'].includes(doc.allowsClientEndpoints)) allowsClientEndpoints = doc.allowsClientEndpoints;
      if (['yes', 'no', 'unknown'].includes(doc.outboundUdpAllowed)) outboundUdpAllowed = doc.outboundUdpAllowed;
      if (['yes', 'no', 'possible', 'unknown'].includes(doc.proxyInPath)) proxyInPath = doc.proxyInPath;
      if (typeof doc.targetRegion === 'string' && REGION_RE.test(doc.targetRegion)) targetRegion = doc.targetRegion;
      const rtt = doc.targetRegionRttMs !== undefined ? doc.targetRegionRttMs : doc.targetRegionMedianMs;
      if (typeof rtt === 'number' && isFinite(rtt) && rtt >= 0 && rtt <= 10000) targetRegionRttMs = Math.round(rtt);
      if (typeof doc.jitterMs === 'number' && isFinite(doc.jitterMs) && doc.jitterMs >= 0 && doc.jitterMs <= 10000) jitterMs = Math.round(doc.jitterMs);
      if (doc.candidateRegionsRttMs && typeof doc.candidateRegionsRttMs === 'object') {
        for (const [k, v] of Object.entries(doc.candidateRegionsRttMs)) {
          if (REGION_RE.test(k) && typeof v === 'number' && isFinite(v) && v >= 0 && v <= 10000) candidateRegionsRttMs[k] = Math.round(v);
        }
      }
    } else {
      const req = Array.isArray(doc.required) ? doc.required : [];
      if (req.length) allowsClientEndpoints = req.every((r) => r && r.status === 'reach') ? 'yes' : 'no';
      if (doc.webrtc && typeof doc.webrtc === 'object') {
        if (doc.webrtc.stunStatus === 'reach' || doc.webrtc.turnStatus === 'reach') outboundUdpAllowed = 'yes';
        else if (doc.webrtc.stunStatus === 'block' && doc.webrtc.turnStatus === 'block') outboundUdpAllowed = 'no';
      }
      if (doc.connection && doc.connection.proxyHint && doc.connection.proxyHint.status === 'likely') proxyInPath = 'possible';
      if (doc.targetRegion && typeof doc.targetRegion.id === 'string' && REGION_RE.test(doc.targetRegion.id)) {
        targetRegion = doc.targetRegion.id;
        if (typeof doc.targetRegion.median === 'number' && isFinite(doc.targetRegion.median) && doc.targetRegion.median >= 0 && doc.targetRegion.median <= 10000) {
          targetRegionRttMs = Math.round(doc.targetRegion.median);
        }
      }
      if (doc.consistency && typeof doc.consistency.jitter === 'number' && isFinite(doc.consistency.jitter) && doc.consistency.jitter >= 0 && doc.consistency.jitter <= 10000) {
        jitterMs = Math.round(doc.consistency.jitter);
      }
      for (const r of Array.isArray(doc.regions) ? doc.regions : []) {
        if (r && typeof r.id === 'string' && REGION_RE.test(r.id) && typeof r.median === 'number' && isFinite(r.median) && r.median >= 0 && r.median <= 10000) {
          candidateRegionsRttMs[r.id] = Math.round(r.median);
        }
      }
    }
    return {
      kind,
      allowsClientEndpoints,
      outboundUdpAllowed,
      proxyInPath,
      targetRegion,
      targetRegionRttMs,
      jitterMs,
      candidateRegionsRttMs,
      sentiment: { rating, symptoms }
    };
  }

  // Parses an avd-linecheck JSON export (either avd-assess-user-network/v1, raw schemaVersion 1, or an array of them).
  function parseLinecheckExport(text, defaultKind) {
    let parsed;
    try { parsed = parseSafeJson(String(text || ''), STATUS_MAX_BYTES); } catch (e) {
      if (e && /depth|prototype|bytes/i.test(e.message)) return { entries: [], error: e.message };
      return { entries: [], error: 'This isn\'t JSON. Load an avd-linecheck export or intake JSON file.' };
    }
    const list = Array.isArray(parsed) ? parsed : [parsed];
    if (!list.length) return { entries: [], error: 'The JSON file holds no avd-linecheck entries.' };
    const entries = [];
    for (const item of list) {
      const norm = normalizeOneLinecheck(item, defaultKind);
      if (!norm) return { entries: [], error: 'This file isn\'t an avd-linecheck export (avd-assess-user-network/v1 or schemaVersion 1).' };
      entries.push(norm);
    }
    return { entries, error: '' };
  }

  function rollupSentiment(entries) {
    const list = Array.isArray(entries) ? entries : [];
    const band = sampleBand(list.length);
    if (!band) return null;
    const ratings = list.map((e) => e && e.sentiment ? e.sentiment.rating : null).filter((r) => Number.isInteger(r) && r >= 1 && r <= 5);
    const symSet = new Set();
    for (const e of list) {
      for (const s of (e && e.sentiment && Array.isArray(e.sentiment.symptoms) ? e.sentiment.symptoms : [])) {
        if (LINECHECK_SYMPTOMS.includes(s)) symSet.add(s);
      }
    }
    const symptoms = LINECHECK_SYMPTOMS.filter((s) => symSet.has(s));
    const out = { sampleBand: band };
    if (ratings.length) {
      out.ratingMedian = medianNum(ratings, 1);
      out.lowRatingShare = Math.round((ratings.filter((r) => r <= 2).length / ratings.length) * 100) / 100;
    }
    if (symptoms.length) out.symptoms = symptoms;
    return out;
  }

  // Summarizes 1..N normalized avd-linecheck entries into banded C19 intake fields: userSentiment, userNetworks, reportedSymptoms.
  function summarizeLinecheckExports(entries) {
    const list = (Array.isArray(entries) ? entries : []).filter(Boolean);
    if (!list.length) return null;
    const userSentiment = rollupSentiment(list);
    const mappedSet = new Set();
    for (const s of (userSentiment.symptoms || [])) {
      if (LINECHECK_SYMPTOM_MAP[s]) mappedSet.add(LINECHECK_SYMPTOM_MAP[s]);
    }
    const reportedSymptoms = REPORTED_SYMPTOMS.filter((s) => mappedSet.has(s));
    const byKind = {};
    for (const e of list) {
      const k = NETWORK_KINDS.includes(e.kind) ? e.kind : 'office';
      if (!byKind[k]) byKind[k] = [];
      byKind[k].push(e);
    }
    const userNetworks = NETWORK_KINDS.filter((k) => byKind[k]).slice(0, 20).map((k) => {
      const group = byKind[k];
      const allows = group.some((g) => g.allowsClientEndpoints === 'no') ? 'no' : group.some((g) => g.allowsClientEndpoints === 'yes') ? 'yes' : 'unknown';
      const udp = group.some((g) => g.outboundUdpAllowed === 'no') ? 'no' : group.some((g) => g.outboundUdpAllowed === 'yes') ? 'yes' : 'unknown';
      const proxy = group.some((g) => g.proxyInPath === 'yes') ? 'yes' : group.some((g) => g.proxyInPath === 'possible') ? 'possible' : group.some((g) => g.proxyInPath === 'no') ? 'no' : 'unknown';
      const net = {
        kind: k,
        sampleBand: sampleBand(group.length),
        allowsClientEndpoints: allows,
        outboundUdpAllowed: udp,
        proxyInPath: proxy
      };
      const targets = group.map((g) => g.targetRegion).filter(Boolean);
      if (targets.length) net.targetRegion = targets[0];
      const rtt = medianNum(group.map((g) => g.targetRegionRttMs), 0);
      if (rtt !== null) net.targetRegionRttMs = rtt;
      const jit = medianNum(group.map((g) => g.jitterMs), 0);
      if (jit !== null) net.jitterMs = jit;
      const candKeys = new Set();
      for (const g of group) for (const rk of Object.keys(g.candidateRegionsRttMs || {})) candKeys.add(rk);
      if (candKeys.size) {
        net.candidateRegionsRttMs = {};
        for (const rk of [...candKeys].sort()) {
          const m = medianNum(group.map((g) => g.candidateRegionsRttMs && g.candidateRegionsRttMs[rk]), 0);
          if (m !== null) net.candidateRegionsRttMs[rk] = m;
        }
      }
      const sent = rollupSentiment(group);
      if (sent && (sent.ratingMedian !== undefined || (sent.symptoms && sent.symptoms.length))) net.sentiment = sent;
      return net;
    });
    const ratingPart = userSentiment.ratingMedian !== undefined
      ? `median rating ${userSentiment.ratingMedian}/5 (${Math.round((userSentiment.lowRatingShare || 0) * 100)}% low)`
      : 'no star rating';
    const symptomPart = reportedSymptoms.length ? `reported symptoms: ${reportedSymptoms.join(', ')}` : 'no symptoms checked';
    const headline = `${userSentiment.sampleBand} checks across ${plural(userNetworks.length, 'network')}: ${ratingPart}; ${symptomPart}.`;
    return {
      count: list.length,
      userSentiment,
      userNetworks,
      reportedSymptoms,
      headline
    };
  }

  // Compares banded user sentiment + symptoms against an assessment report (C21) to surface perceived-vs-measured signals.
  function correlateSentimentWithAssessment(sentimentOrSummary, assessment) {
    if (!sentimentOrSummary || !assessment || !assessment.counts) return null;
    const sent = sentimentOrSummary.userSentiment || sentimentOrSummary;
    if (!sent || !SAMPLE_BANDS.includes(sent.sampleBand)) return null;
    const symptoms = Array.isArray(sent.symptoms) ? sent.symptoms : [];
    const mapped = Array.isArray(sentimentOrSummary.reportedSymptoms)
      ? sentimentOrSummary.reportedSymptoms
      : [...new Set(symptoms.map((s) => LINECHECK_SYMPTOM_MAP[s]).filter(Boolean))];
    const lowRating = (typeof sent.ratingMedian === 'number' && sent.ratingMedian <= 2.5) || (typeof sent.lowRatingShare === 'number' && sent.lowRatingShare >= 0.4);
    const somePain = lowRating || (typeof sent.ratingMedian === 'number' && sent.ratingMedian <= 3) || mapped.length > 0;
    const hasFindings = (assessment.counts.gap || 0) > 0 || (assessment.counts.warn || 0) > 0;
    if (somePain && !hasFindings) {
      return {
        status: 'blind-spot',
        outcome: 'gap',
        label: 'Blind spot: users report pain while Azure checks pass',
        detail: `Users (${sent.sampleBand} samples${sent.ratingMedian !== undefined ? `, median ${sent.ratingMedian}/5` : ''}) reported ${mapped.length ? mapped.join(', ') : 'low experience'}, but 0 gap and 0 warn checks fired in Azure. Check client networks, proxy/UDP path and session host runtime counters.`
      };
    }
    if (somePain && hasFindings) {
      return {
        status: 'corroborated',
        outcome: 'warn',
        label: 'Corroborated: user symptoms align with assessment findings',
        detail: `Users (${sent.sampleBand} samples${sent.ratingMedian !== undefined ? `, median ${sent.ratingMedian}/5` : ''}) reported ${mapped.length ? mapped.join(', ') : 'session friction'}, matching ${assessment.counts.gap} gap and ${assessment.counts.warn} warn findings.`
      };
    }
    if (!somePain && hasFindings) {
      return {
        status: 'unfelt-risk',
        outcome: 'ok',
        label: 'Latent risk: users feel healthy, but configuration findings exist',
        detail: `Users (${sent.sampleBand} samples${sent.ratingMedian !== undefined ? `, median ${sent.ratingMedian}/5` : ''}) reported no active symptoms, while ${assessment.counts.gap} gap and ${assessment.counts.warn} warn checks need review for resilience, security or cost.`
      };
    }
    return {
      status: 'healthy',
      outcome: 'pass',
      label: 'Aligned: healthy user sentiment and passing checks',
      detail: `Users (${sent.sampleBand} samples${sent.ratingMedian !== undefined ? `, median ${sent.ratingMedian}/5` : ''}) and Azure checks both report healthy status.`
    };
  }

  function regionList(text) {
    return String(text || '').split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  }

  // The answers as an avd-intake/v1 object, or the reasons it can't be one yet. Every value is an enum, a
  // region's programmatic name, a clock time or a time zone name: the contract has no field for free text.
  function buildIntake(a) {
    const errors = [];
    const err = (field, message) => errors.push({ field, message });
    const ans = a && typeof a === 'object' ? a : {};
    const cleanStr = (v) => maskSensitiveText(String(v === undefined || v === null ? '' : v), { preserveHashes: true }).trim();
    const estate = cleanStr(ans.estate);
    if (!ESTATE_RE.test(estate)) err('estate', 'The estate pseudonym comes from the Collect stage (est- and eight hex digits).');
    const answeredOn = cleanStr(ans.answeredOn);
    if (!DATE_RE.test(answeredOn)) err('answeredOn', 'Answered on must be a date.');
    const required = ans.residencyRequired === true;
    const resRegions = required ? [...new Set(regionList(cleanStr(ans.residencyRegions)))] : [];
    if (required && !resRegions.length) err('residencyRegions', 'Name at least one region data must stay in.');
    if (resRegions.length > 10) err('residencyRegions', 'Ten regions at most.');
    const preferred = [...new Set(regionList(cleanStr(ans.preferredRegions)))];
    if (preferred.length > 3) err('preferredRegions', 'Three preferred regions at most, most preferred first.');
    for (const r of resRegions.concat(preferred)) if (!REGION_RE.test(r)) err(resRegions.includes(r) ? 'residencyRegions' : 'preferredRegions', `"${r}" is not a region's programmatic name (for example eastus2).`);
    if (!HUBS.includes(ans.existingHub)) err('existingHub', 'Pick the network the landing zone joins.');
    if (!IDENTITY.includes(ans.identityConstraints)) err('identityConstraints', 'Pick the identity lane.');
    const start = cleanStr(ans.start), end = cleanStr(ans.end);
    if (!CLOCK_RE.test(start)) err('start', 'Start must be a time like 07:00.');
    if (!CLOCK_RE.test(end)) err('end', 'End must be a time like 19:00.');
    const days = DAYS.filter((d) => (ans.days || []).includes(d));
    if (!days.length) err('days', 'Pick at least one working day.');
    const timeZone = cleanStr(ans.timeZone);
    if (!TZ_RE.test(timeZone)) err('timeZone', 'Use a time zone name like America/Chicago, or UTC.');
    const m365PlaneScope = String(ans.m365PlaneScope || '').trim();
    if (m365PlaneScope && !PLANE_SCOPES.includes(m365PlaneScope)) err('m365PlaneScope', 'Pick whether Microsoft 365 is in scope.');
    const powerPlatformPlaneScope = String(ans.powerPlatformPlaneScope || '').trim();
    if (powerPlatformPlaneScope && !PLANE_SCOPES.includes(powerPlatformPlaneScope)) err('powerPlatformPlaneScope', 'Pick whether Power Platform is in scope.');
    const cloud = String(ans.cloud || '').trim();
    if (cloud && !CLOUDS.includes(cloud)) err('cloud', 'Pick a valid cloud environment (commercial or usgov).');
    const complianceProfile = String(ans.complianceProfile || '').trim();
    if (complianceProfile && !COMPLIANCE_PROFILES.includes(complianceProfile)) err('complianceProfile', 'Pick a valid compliance profile.');
    const licenseTier = String(ans.licenseTier || '').trim();
    if (licenseTier && !LICENSE_TIERS.includes(licenseTier)) err('licenseTier', 'Pick a valid license tier.');
    const licenseSku = String(ans.licenseSku || '').trim();
    if (licenseSku && !LICENSE_SKUS.includes(licenseSku)) err('licenseSku', 'Pick a valid license SKU.');
    const infraPosture = String(ans.infraPosture || '').trim();
    if (infraPosture && !INFRA_POSTURES.includes(infraPosture)) err('infraPosture', 'Pick a valid infrastructure posture.');
    let thirdPartySubstitutes = null;
    if (Array.isArray(ans.thirdPartySubstitutes) && ans.thirdPartySubstitutes.length) {
      const uniqSubs = [...new Set(ans.thirdPartySubstitutes)];
      if (uniqSubs.some((s) => !THIRD_PARTY_SUBSTITUTES.includes(s))) err('thirdPartySubstitutes', 'Third-party substitutes must use the closed contract codes.');
      else if (uniqSubs.length > 1 && uniqSubs.includes('none')) err('thirdPartySubstitutes', 'none stands alone in thirdPartySubstitutes.');
      else thirdPartySubstitutes = uniqSubs;
    }
    const isolationClass = String(ans.isolationClass || '').trim();
    if (isolationClass && !ISOLATION_CLASSES.includes(isolationClass)) err('isolationClass', 'Pick a valid isolation class.');
    const availabilityClass = String(ans.availabilityClass || '').trim();
    if (availabilityClass && !AVAILABILITY_CLASSES.includes(availabilityClass)) err('availabilityClass', 'Pick a valid availability class.');
    const legacyAuthRequired = String(ans.legacyAuthRequired || '').trim();
    if (legacyAuthRequired && !LEGACY_AUTH_MODES.includes(legacyAuthRequired)) err('legacyAuthRequired', 'Pick a valid legacy auth mode.');
    let scopeDeclarations = null;
    if (Array.isArray(ans.scopeDeclarations) && ans.scopeDeclarations.length) {
      scopeDeclarations = [];
      for (const sd of ans.scopeDeclarations) {
        if (!sd || typeof sd !== 'object' || !SCOPE_ID_RE.test(String(sd.scopeId || ''))) {
          err('scopeDeclarations', 'Every scope declaration needs a valid est-, sub-, or hp- scopeId.');
          break;
        }
        const entry = { scopeId: sd.scopeId };
        if (sd.isolationClass && ISOLATION_CLASSES.includes(sd.isolationClass)) entry.isolationClass = sd.isolationClass;
        if (sd.availabilityClass && AVAILABILITY_CLASSES.includes(sd.availabilityClass)) entry.availabilityClass = sd.availabilityClass;
        if (sd.legacyAuthRequired && LEGACY_AUTH_MODES.includes(sd.legacyAuthRequired)) entry.legacyAuthRequired = sd.legacyAuthRequired;
        if (sd.infraPosture && INFRA_POSTURES.includes(sd.infraPosture)) entry.infraPosture = sd.infraPosture;
        if (sd.licenseTier && LICENSE_TIERS.includes(sd.licenseTier)) entry.licenseTier = sd.licenseTier;
        if (sd.licenseSku && LICENSE_SKUS.includes(sd.licenseSku)) entry.licenseSku = sd.licenseSku;
        if (Array.isArray(sd.thirdPartySubstitutes) && sd.thirdPartySubstitutes.length) entry.thirdPartySubstitutes = [...new Set(sd.thirdPartySubstitutes)];
        scopeDeclarations.push(entry);
      }
    }
    let waivers = null;
    if (Array.isArray(ans.waivers) && ans.waivers.length) {
      waivers = [];
      for (const w of ans.waivers) {
        if (!w || typeof w !== 'object' || !SLUG_RE.test(String(w.checkId || '')) || !SCOPE_ID_RE.test(String(w.scopeId || '')) ||
            !WAIVER_REASONS.includes(w.reasonCode) || !APPROVER_ROLES.includes(w.approverRole) ||
            !WAIVER_EXPIRY_DAYS.includes(w.expiryDays) || !DATE_RE.test(String(w.approvedOn || '')) ||
            !HASH_RE.test(String(w.evidenceHash || ''))) {
          err('waivers', 'Every waiver needs closed-enum fields, a valid expiry bucket, date, and sha256 evidenceHash.');
          break;
        }
        const copy = {
          checkId: w.checkId,
          scopeId: w.scopeId,
          reasonCode: w.reasonCode,
          approverRole: w.approverRole,
          expiryDays: w.expiryDays,
          approvedOn: w.approvedOn,
          evidenceHash: w.evidenceHash
        };
        if (w.compensatingControlClass && SLUG_RE.test(String(w.compensatingControlClass))) copy.compensatingControlClass = w.compensatingControlClass;
        waivers.push(copy);
      }
    }
    let reportedSymptoms = null;
    if (Array.isArray(ans.reportedSymptoms) && ans.reportedSymptoms.length) {
      const uniq = [...new Set(ans.reportedSymptoms)];
      if (uniq.some((s) => !REPORTED_SYMPTOMS.includes(s))) err('reportedSymptoms', 'Reported symptoms must use the Discovery Intake symptom codes.');
      else if (uniq.length > 1 && (uniq.includes('none') || uniq.includes('unknown'))) err('reportedSymptoms', 'none or unknown stands alone in reportedSymptoms.');
      else reportedSymptoms = uniq;
    }
    let userSentiment = null;
    if (ans.userSentiment && typeof ans.userSentiment === 'object') {
      const s = ans.userSentiment;
      if (!SAMPLE_BANDS.includes(s.sampleBand)) err('userSentiment', 'userSentiment needs a valid sampleBand.');
      else {
        userSentiment = { sampleBand: s.sampleBand };
        if (s.ratingMedian !== undefined) {
          if (typeof s.ratingMedian !== 'number' || s.ratingMedian < 1 || s.ratingMedian > 5) err('userSentiment', 'ratingMedian must be between 1 and 5.');
          else userSentiment.ratingMedian = s.ratingMedian;
        }
        if (s.lowRatingShare !== undefined) {
          if (typeof s.lowRatingShare !== 'number' || s.lowRatingShare < 0 || s.lowRatingShare > 1) err('userSentiment', 'lowRatingShare must be between 0 and 1.');
          else userSentiment.lowRatingShare = s.lowRatingShare;
        }
        if (Array.isArray(s.symptoms) && s.symptoms.length) {
          const sym = [...new Set(s.symptoms)];
          if (sym.some((x) => !LINECHECK_SYMPTOMS.includes(x))) err('userSentiment', 'userSentiment symptoms must use the avd-linecheck symptom codes.');
          else userSentiment.symptoms = sym;
        }
      }
    }
    let userNetworks = null;
    if (Array.isArray(ans.userNetworks) && ans.userNetworks.length) {
      if (ans.userNetworks.length > 20) err('userNetworks', 'Twenty user networks at most.');
      else {
        userNetworks = [];
        for (const net of ans.userNetworks) {
          if (!net || typeof net !== 'object' || !NETWORK_KINDS.includes(net.kind) || !['yes', 'no', 'unknown'].includes(net.allowsClientEndpoints) || !['yes', 'no', 'unknown'].includes(net.outboundUdpAllowed) || !['yes', 'no', 'possible', 'unknown'].includes(net.proxyInPath)) {
            err('userNetworks', 'Every user network needs a valid kind, endpoint reachability, UDP status and proxy status.');
            break;
          }
          const copy = { kind: net.kind, allowsClientEndpoints: net.allowsClientEndpoints, outboundUdpAllowed: net.outboundUdpAllowed, proxyInPath: net.proxyInPath };
          if (net.sampleBand && SAMPLE_BANDS.includes(net.sampleBand)) copy.sampleBand = net.sampleBand;
          if (net.tunnelInPath && ['yes', 'no', 'possible', 'unknown'].includes(net.tunnelInPath)) copy.tunnelInPath = net.tunnelInPath;
          if (net.targetRegion && REGION_RE.test(net.targetRegion)) copy.targetRegion = net.targetRegion;
          if (typeof net.targetRegionRttMs === 'number' && net.targetRegionRttMs >= 0 && net.targetRegionRttMs <= 10000) copy.targetRegionRttMs = Math.round(net.targetRegionRttMs);
          if (typeof net.jitterMs === 'number' && net.jitterMs >= 0 && net.jitterMs <= 10000) copy.jitterMs = Math.round(net.jitterMs);
          if (net.candidateRegionsRttMs !== undefined) {
            if (!net.candidateRegionsRttMs || typeof net.candidateRegionsRttMs !== 'object' || Array.isArray(net.candidateRegionsRttMs)) {
              err('userNetworks', 'candidateRegionsRttMs must be a region-to-latency map.');
              break;
            }
            const candMap = {};
            let candBad = false;
            for (const [rk, rv] of Object.entries(net.candidateRegionsRttMs)) {
              if (!REGION_RE.test(rk) || typeof rv !== 'number' || !isFinite(rv) || rv < 0 || rv > 10000) {
                candBad = true;
                break;
              }
              candMap[rk] = Math.round(rv);
            }
            if (candBad) {
              err('userNetworks', 'candidateRegionsRttMs contains an invalid region or RTT value.');
              break;
            }
            if (Object.keys(candMap).length) copy.candidateRegionsRttMs = candMap;
          }
          if (net.sentiment !== undefined) {
            const ns = net.sentiment;
            if (!ns || typeof ns !== 'object' || Array.isArray(ns) || !SAMPLE_BANDS.includes(ns.sampleBand)) {
              err('userNetworks', 'Every user network sentiment requires a valid sampleBand.');
              break;
            }
            const sentCopy = { sampleBand: ns.sampleBand };
            if (ns.ratingMedian !== undefined) {
              if (typeof ns.ratingMedian !== 'number' || !isFinite(ns.ratingMedian) || ns.ratingMedian < 1 || ns.ratingMedian > 5) {
                err('userNetworks', 'userNetworks sentiment ratingMedian must be between 1 and 5.');
                break;
              }
              sentCopy.ratingMedian = ns.ratingMedian;
            }
            if (ns.lowRatingShare !== undefined) {
              if (typeof ns.lowRatingShare !== 'number' || !isFinite(ns.lowRatingShare) || ns.lowRatingShare < 0 || ns.lowRatingShare > 1) {
                err('userNetworks', 'userNetworks sentiment lowRatingShare must be between 0 and 1.');
                break;
              }
              sentCopy.lowRatingShare = ns.lowRatingShare;
            }
            if (ns.symptoms !== undefined) {
              if (!Array.isArray(ns.symptoms) || ns.symptoms.some((x) => !LINECHECK_SYMPTOMS.includes(x))) {
                err('userNetworks', 'userNetworks sentiment symptoms must use valid avd-linecheck symptom codes.');
                break;
              }
              if (ns.symptoms.length) sentCopy.symptoms = [...new Set(ns.symptoms)];
            }
            copy.sentiment = sentCopy;
          }
          userNetworks.push(copy);
        }
      }
    }
    if (errors.length) return { intake: null, errors };
    const intake = {
      schema: 'avd-intake/v1',
      estate,
      answeredOn,
      residency: { required, regions: resRegions },
      preferredRegions: preferred,
      existingHub: ans.existingHub,
      identityConstraints: ans.identityConstraints,
      workingHours: { start, end, days, timeZone }
    };
    if (cloud) intake.cloud = cloud;
    if (complianceProfile) intake.complianceProfile = complianceProfile;
    if (reportedSymptoms) intake.reportedSymptoms = reportedSymptoms;
    if (userNetworks) intake.userNetworks = userNetworks;
    if (userSentiment) intake.userSentiment = userSentiment;
    if (m365PlaneScope) intake.m365PlaneScope = m365PlaneScope;
    if (powerPlatformPlaneScope) intake.powerPlatformPlaneScope = powerPlatformPlaneScope;
    if (licenseTier) intake.licenseTier = licenseTier;
    if (licenseSku) intake.licenseSku = licenseSku;
    if (infraPosture) intake.infraPosture = infraPosture;
    if (thirdPartySubstitutes) intake.thirdPartySubstitutes = thirdPartySubstitutes;
    if (isolationClass) intake.isolationClass = isolationClass;
    if (availabilityClass) intake.availabilityClass = availabilityClass;
    if (legacyAuthRequired) intake.legacyAuthRequired = legacyAuthRequired;
    if (scopeDeclarations) intake.scopeDeclarations = scopeDeclarations;
    if (waivers) intake.waivers = waivers;
    return {
      errors,
      intake
    };
  }

  // A block that writes intake.json into the output folder in Cloud Shell. The JSON goes in a single-quoted
  // here-string, which PowerShell never expands; buildIntake only lets structured values through, and the
  // check below refuses anything that could end the here-string early.
  function intakeCommand(intake) {
    return fileCommand('intake.json', intake);
  }

  const TOPICS = [
    ['residency', 'Residency and regions'],
    ['network', 'Network'],
    ['identity', 'Identity'],
    ['hours', 'Working hours'],
    ['users', 'Users and use cases'],
    ['other', 'Anything else']
  ];

  // The discovery notes: the narrative an interview gives, which no contract holds. Markdown, for the
  // operator's own device only.
  function notesMarkdown(a, notes, today, findingNotes) {
    const ans = a || {};
    const nt = notes || {};
    const answer = {
      residency: ans.residencyRequired === true ? `Residency required: ${regionList(ans.residencyRegions).join(', ') || '(no regions yet)'}. Preferred: ${regionList(ans.preferredRegions).join(', ') || '(none)'}.`
        : `No residency requirement. Preferred: ${regionList(ans.preferredRegions).join(', ') || '(none)'}.`,
      network: `Existing hub: ${ans.existingHub || '(not answered)'}.`,
      identity: `Identity lane: ${ans.identityConstraints || '(not answered)'}.`,
      hours: `${ans.start || '?'} to ${ans.end || '?'}, ${DAYS.filter((d) => (ans.days || []).includes(d)).join(' ') || '(no days)'}, ${ans.timeZone || '(no time zone)'}.`
    };
    const out = [
      `# Discovery notes${ans.estate ? ` (${ans.estate})` : ''}`,
      '',
      `Written ${today || ''} with the avd-current-state assessment portal.`,
      '',
      '> Private. Keep this file on your own device or in the customer\'s private repository. Never commit it to a public repository, paste it into an issue or a chat, or put it in a contract file.',
      ''
    ];
    for (const [key, title] of TOPICS) {
      out.push(`## ${title}`, '');
      if (answer[key]) out.push(answer[key], '');
      const text = String(nt[key] || '').trim();
      out.push(text || '_No notes._', '');
    }
    const findings = Object.keys(findingNotes || {}).filter((k) => String(findingNotes[k] || '').trim()).sort();
    if (findings.length) {
      out.push('## Findings', '');
      for (const k of findings) out.push(`### ${checkTitle(k)} (${k})`, '', String(findingNotes[k]).trim(), '');
    }
    return out.join('\n');
  }

  // ---- Review: review.json (C23) ------------------------------------------------------------------

  const OUTCOMES = ['gap', 'warn', 'unknown', 'pass', 'not-applicable'];
  const REASONS = {
    fix: ['fix-planned'],
    accept: ['cost', 'compensating-control', 'business-need', 'not-applicable'],
    defer: ['needs-evidence', 'out-of-scope', 'later-phase']
  };
  const REASON_LABELS = {
    'fix-planned': 'Fix planned', cost: 'Cost', 'compensating-control': 'Compensating control', 'business-need': 'Business need',
    'not-applicable': 'Not applicable', 'needs-evidence': 'Needs evidence', 'out-of-scope': 'Out of scope', 'later-phase': 'Later phase'
  };
  const CHECK_RE = /^asm-[a-z0-9-]{3,60}$/;
  const UTC_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function sha256PureHex(data) {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
    const len = bytes.length;
    const bitLenHi = Math.floor((len * 8) / 0x100000000);
    const bitLenLo = (len * 8) >>> 0;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    const rotr = (x, s) => (x >>> s) | (x << (32 - s));

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, '0')).join('');
  }

  // SHA-256 of a file's bytes (an ArrayBuffer or a string, as UTF-8), as hex. Uses WebCrypto when available
  // and falls back to pure-JS SHA-256 in non-secure file:// contexts.
  async function sha256Hex(data) {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
    if (globalThis.crypto && globalThis.crypto.subtle && typeof globalThis.crypto.subtle.digest === 'function') {
      const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
      return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    return sha256PureHex(bytes);
  }

  const NA_REASONS = ['waived', 'substituted-third-party', 'satisfied-by-alternate', 'not-applicable-declared', 'not-applicable-structural'];
  const NA_REASON_LABELS = {
    'waived': 'Waived',
    'not-applicable-declared': 'N/A (attested)',
    'substituted-third-party': 'Substituted (3rd party)',
    'satisfied-by-alternate': 'Satisfied (alternate)',
    'not-applicable-structural': 'N/A (structural)'
  };
  const INPUT_PROVENANCES = ['observed', 'declared-confirmed', 'declared-prior', 'mixed'];
  const PROVENANCE_LABELS = {
    'observed': 'observed',
    'declared-confirmed': 'confirmed',
    'declared-prior': 'prior',
    'mixed': 'mixed'
  };

  function sanitizeInterrogation(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const out = {};
    for (const k of ['ruleSetSha256', 'designFingerprint', 'status', 'costGuardOutcome', 'interrogatedUtc']) {
      if (typeof raw[k] === 'string' && raw[k].length) out[k] = maskSensitiveText(raw[k], { preserveHashes: true });
    }
    if (Array.isArray(raw.unsupportedReasons)) {
      out.unsupportedReasons = raw.unsupportedReasons
        .filter((x) => typeof x === 'string' && x.length)
        .map((x) => maskSensitiveText(x, { preserveHashes: true }));
    }
    return Object.keys(out).length ? out : null;
  }

  function summarizeDesignAnalysis(assessment) {
    const a = assessment && typeof assessment === 'object' ? assessment : null;
    const emptyNa = { total: 0, waived: 0, attested: 0, substituted: 0, structural: 0, other: 0 };
    if (!a) {
      return { hasData: false, isMixed: false, presetLabel: '', presetDistribution: {}, provisional: false, scopeDigest: '', interrogation: null, scopes: [], constraintResults: [], naBreakdown: emptyNa };
    }
    const rawScopes = Array.isArray(a.designScopes) ? a.designScopes : [];
    const kindOrder = { est: 0, sub: 1, hp: 2 };
    const scopes = rawScopes.slice().sort((x, y) => {
      const kx = Object.hasOwn(kindOrder, x.scopeKind) ? kindOrder[x.scopeKind] : 9;
      const ky = Object.hasOwn(kindOrder, y.scopeKind) ? kindOrder[y.scopeKind] : 9;
      if (kx !== ky) return kx - ky;
      return String(x.scopeId || '').localeCompare(String(y.scopeId || ''));
    }).map((s) => {
      const item = {
        scopeId: String(s.scopeId || ''),
        scopeKind: String(s.scopeKind || ''),
        presetLabel: typeof s.presetLabel === 'string' ? s.presetLabel : (typeof s.preset === 'string' ? s.preset : ''),
        isolationClass: typeof s.isolationClass === 'string' ? s.isolationClass : '',
        availabilityClass: typeof s.availabilityClass === 'string' ? s.availabilityClass : '',
        provisional: Boolean(s.provisional || (s.earE5 && s.earE5.provisional))
      };
      if (s.fixedOverheadRatio && typeof s.fixedOverheadRatio === 'object' && !Array.isArray(s.fixedOverheadRatio)) {
        item.fixedOverheadRatio = {
          ratio: typeof s.fixedOverheadRatio.ratio === 'number' && Number.isFinite(s.fixedOverheadRatio.ratio) ? s.fixedOverheadRatio.ratio : null,
          idleMonthlyUsd: typeof s.fixedOverheadRatio.idleMonthlyUsd === 'number' && Number.isFinite(s.fixedOverheadRatio.idleMonthlyUsd) ? s.fixedOverheadRatio.idleMonthlyUsd : null,
          standing: typeof s.fixedOverheadRatio.standing === 'string' ? s.fixedOverheadRatio.standing : 'prior'
        };
      }
      if (s.earE5 && typeof s.earE5 === 'object' && !Array.isArray(s.earE5)) {
        item.earE5 = {
          score: typeof s.earE5.score === 'number' && Number.isFinite(s.earE5.score) ? s.earE5.score : null,
          coverage: typeof s.earE5.coverage === 'number' && Number.isFinite(s.earE5.coverage) ? s.earE5.coverage : null,
          active: Number.isInteger(s.earE5.active) ? s.earE5.active : null,
          applicable: Number.isInteger(s.earE5.applicable) ? s.earE5.applicable : null,
          notApplicable: Number.isInteger(s.earE5.notApplicable) ? s.earE5.notApplicable : null,
          insufficient: Boolean(s.earE5.insufficient),
          provisional: Boolean(s.earE5.provisional),
          standing: typeof s.earE5.standing === 'string' ? s.earE5.standing : 'prior'
        };
      }
      return item;
    });
    const presetDistribution = {};
    for (const sc of scopes) {
      if (sc.scopeKind === 'sub' && sc.presetLabel) {
        presetDistribution[sc.presetLabel] = (presetDistribution[sc.presetLabel] || 0) + 1;
      }
    }
    const distinctSubPresets = Object.keys(presetDistribution);
    const track = a.designTrack && typeof a.designTrack === 'object' ? a.designTrack : null;
    const estScope = scopes.find((s) => s.scopeKind === 'est') || null;
    const trackPreset = track && typeof track.preset === 'string' ? track.preset : (track && typeof track.presetLabel === 'string' ? track.presetLabel : '');
    const isMixed = trackPreset === 'mixed' || (estScope && estScope.presetLabel === 'mixed') || distinctSubPresets.length > 1;
    const presetLabel = isMixed ? 'mixed' : (trackPreset || (estScope ? estScope.presetLabel : '') || (distinctSubPresets[0] || ''));
    const constraintResults = Array.isArray(a.constraintResults) ? a.constraintResults : [];
    const naBreakdown = { total: 0, waived: 0, attested: 0, substituted: 0, structural: 0, other: 0 };
    for (const r of Array.isArray(a.results) ? a.results : []) {
      if (!r || r.outcome !== 'not-applicable') continue;
      naBreakdown.total++;
      if (r.reason === 'waived') naBreakdown.waived++;
      else if (r.reason === 'not-applicable-declared') naBreakdown.attested++;
      else if (r.reason === 'substituted-third-party' || r.reason === 'satisfied-by-alternate') naBreakdown.substituted++;
      else if (r.reason === 'not-applicable-structural') naBreakdown.structural++;
      else naBreakdown.other++;
    }
    const scopeDigest = typeof a.assessmentScopeDigest === 'string' ? a.assessmentScopeDigest : (typeof a.trackFingerprint === 'string' ? a.trackFingerprint : '');
    const interrogation = a.interrogation && typeof a.interrogation === 'object' && !Array.isArray(a.interrogation) ? a.interrogation : null;
    const provisional = Boolean(a.provisional || scopes.some((s) => s.provisional));
    const hasData = Boolean(scopes.length > 0 || constraintResults.length > 0 || track || scopeDigest || interrogation);
    return { hasData, isMixed, presetLabel, presetDistribution, provisional, scopeDigest, interrogation, scopes, constraintResults, naBreakdown };
  }

  function shouldHideFindingRow(row, assessmentResult, hidePass) {
    if (!hidePass || !row || row.disposition) return false;
    if (row.outcome === 'pass') return true;
    if (row.outcome === 'not-applicable') {
      const reason = assessmentResult && typeof assessmentResult.reason === 'string' ? assessmentResult.reason : '';
      return !(reason === 'waived' || reason === 'not-applicable-declared');
    }
    return false;
  }

  // The parts of an avd-assessment/v1 or avd-assessment/v2 report the review needs, or why the text isn't one. C21 holds no names,
  // so the page may keep this summary.
  function parseAssessment(text) {
    const raw = String(text || '');
    if (utf8ByteLength(raw) > STATUS_MAX_BYTES) return { assessment: null, error: 'Assessment report exceeds the 2 MB limit.' };
    let doc;
    try { doc = parseSafeJson(raw, STATUS_MAX_BYTES); } catch (e) {
      if (e && /depth|prototype/i.test(e.message)) return { assessment: null, error: e.message };
      return { assessment: null, error: 'This isn\'t JSON. Load the Assessment Report JSON (assessment.json) that -Assess wrote.' };
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !['avd-assessment/v1', 'avd-assessment/v2'].includes(doc.schema)) return { assessment: null, error: 'This isn\'t an avd-assessment/v1 or avd-assessment/v2 report (its schema field says otherwise).' };
    const estateVal = maskSensitiveText(String(doc.estate || ''), { preserveHashes: true });
    const utcVal = maskSensitiveText(String(doc.generatedUtc || ''), { preserveHashes: true });
    if (!ESTATE_RE.test(estateVal) || !UTC_RE.test(utcVal) || !Array.isArray(doc.results)) return { assessment: null, error: 'The report is missing its estate, its generatedUtc or its results.' };
    const results = [];
    for (const r of doc.results) {
      if (!r || typeof r !== 'object' || !CHECK_RE.test(r.check || '') || !OUTCOMES.includes(r.outcome)) return { assessment: null, error: 'A result has a check ID or an outcome this page doesn\'t know.' };
      const row = { check: r.check, outcome: r.outcome, subjects: Array.isArray(r.subjects) ? r.subjects.length : 0, facts: Array.isArray(r.facts) ? r.facts.filter((f) => typeof f === 'string').map((f) => maskSensitiveText(f, { preserveHashes: true })) : [] };
      if (typeof r.plane === 'string' && PLANES.includes(r.plane)) row.plane = r.plane;
      if (typeof r.reason === 'string' && NA_REASONS.includes(r.reason)) row.reason = r.reason;
      if (typeof r.inputProvenance === 'string' && INPUT_PROVENANCES.includes(r.inputProvenance)) row.inputProvenance = r.inputProvenance;
      results.push(row);
    }
    const counts = { gap: 0, warn: 0, unknown: 0, pass: 0 };
    let naCount = 0;
    for (const r of results) {
      if (r.outcome === 'not-applicable') naCount++;
      else if (counts[r.outcome] !== undefined) counts[r.outcome]++;
    }
    if (naCount > 0) counts.notApplicable = naCount;
    const methodVersion = doc.method && Number.isInteger(doc.method.version) ? doc.method.version : 0;
    const out = { estate: estateVal, generatedUtc: utcVal, methodVersion, results, counts };
    if (doc.planes !== undefined) {
      if (!doc.planes || typeof doc.planes !== 'object' || Array.isArray(doc.planes)) return { assessment: null, error: 'The report planes summary is malformed.' };
      const planesOut = {};
      for (const [pk, pv] of Object.entries(doc.planes)) {
        if (!PLANES.includes(pk) || !pv || typeof pv !== 'object' || Array.isArray(pv)) return { assessment: null, error: 'A control plane summary is invalid.' };
        planesOut[pk] = pv;
      }
      out.planes = planesOut;
    }
    if (doc.designTrack !== undefined) {
      if (!doc.designTrack || typeof doc.designTrack !== 'object' || Array.isArray(doc.designTrack)) return { assessment: null, error: 'The report designTrack summary is malformed.' };
      out.designTrack = doc.designTrack;
    }
    if (doc.designScopes !== undefined) {
      if (!Array.isArray(doc.designScopes) || doc.designScopes.some((s) => !s || typeof s !== 'object' || Array.isArray(s) || !SCOPE_ID_RE.test(String(s.scopeId || '')))) return { assessment: null, error: 'The report designScopes entries are malformed.' };
      out.designScopes = doc.designScopes;
    }
    if (doc.constraintResults !== undefined) {
      if (!Array.isArray(doc.constraintResults) || doc.constraintResults.some((c) => !c || typeof c !== 'object' || Array.isArray(c) || !SCOPE_ID_RE.test(String(c.scopeId || '')) || typeof c.ruleId !== 'string')) return { assessment: null, error: 'The report constraintResults entries are malformed.' };
      out.constraintResults = doc.constraintResults;
    }
    if (doc.assessmentScopeDigest !== undefined) {
      if (typeof doc.assessmentScopeDigest !== 'string' || !HASH_RE.test(doc.assessmentScopeDigest)) return { assessment: null, error: 'The report assessmentScopeDigest is malformed.' };
      out.assessmentScopeDigest = doc.assessmentScopeDigest;
    }
    if (doc.interrogation !== undefined) {
      if (!doc.interrogation || typeof doc.interrogation !== 'object' || Array.isArray(doc.interrogation)) return { assessment: null, error: 'The report interrogation summary is malformed.' };
      const cleaned = sanitizeInterrogation(doc.interrogation);
      if (cleaned) out.interrogation = cleaned;
    }
    if (typeof doc.trackFingerprint === 'string' && HASH_RE.test(doc.trackFingerprint)) out.trackFingerprint = doc.trackFingerprint;
    if (typeof doc.provisional === 'boolean') out.provisional = doc.provisional;
    return { assessment: out, error: '' };
  }

  // A readable name for a check ID until the pinned method's titles arrive with the validator's assess mode:
  // asm-personal-start-vm-on-connect -> Personal start VM on connect.
  function checkTitle(id) {
    const words = String(id).replace(/^asm-/, '').split('-').map((w) => (/^(vm|avd|rdp|fslogix|nsg|udr|dns|sku|ip|ca|sso|mfa|kfm|dlp|vnet|vdi)$/.test(w) ? w.toUpperCase() : w));
    const t = words.join(' ');
    return t.charAt(0).toUpperCase() + t.slice(1);
  }

  // The starting decisions for a report: worst outcomes first; a decision from an earlier review carries forward,
  // marked for a second look, when the check's outcome didn't change. An earlier review for another estate is ignored.
  function startReview(assessment, prior) {
    const rank = (o) => OUTCOMES.indexOf(o);
    const earlier = {};
    if (prior && typeof prior === 'object') {
      assertSafeJsonStructure(prior, MAX_JSON_DEPTH);
      const priorEstate = maskSensitiveText(String(prior.estate || ''), { preserveHashes: true });
      if (prior.schema === 'avd-assessment-review/v1' && priorEstate === assessment.estate && Array.isArray(prior.decisions)) {
        for (const d of prior.decisions) {
          if (d && typeof d === 'object' && CHECK_RE.test(d.check || '') && OUTCOMES.includes(d.outcome) &&
              typeof d.disposition === 'string' && Object.hasOwn(REASONS, d.disposition) &&
              REASONS[d.disposition].includes(d.reason)) {
            earlier[d.check] = d;
          }
        }
      }
    }
    return assessment.results.slice().sort((a, b) => rank(a.outcome) - rank(b.outcome) || a.check.localeCompare(b.check)).map((r) => {
      const d = earlier[r.check];
      const row = { check: r.check, outcome: r.outcome, disposition: '', reason: '' };
      if (r.plane) row.plane = r.plane;
      if (d && d.outcome === r.outcome) Object.assign(row, { disposition: d.disposition, reason: d.reason, carriedForward: true }, d.reviewBy && DATE_RE.test(d.reviewBy) ? { reviewBy: d.reviewBy } : {});
      return row;
    });
  }

  // The decided rows as an avd-assessment-review/v1 object, or what is wrong. Undecided rows are left out: the
  // plan treats a finding with no decision as fix when its outcome isn't pass.
  function buildReview(assessment, sha256, rows, reviewedOn) {
    const errors = [];
    if (!assessment) errors.push('Load assessment.json first.');
    if (!/^[0-9a-f]{64}$/.test(sha256 || '')) errors.push('The report\'s hash is missing; load the file again.');
    if (!DATE_RE.test(reviewedOn || '')) errors.push('Reviewed on must be a date.');
    const decisions = [];
    for (const r of rows || []) {
      if (!r.disposition) continue;
      if (typeof r.disposition !== 'string' || !Object.hasOwn(REASONS, r.disposition) || !REASONS[r.disposition].includes(r.reason)) { errors.push(`${checkTitle(r.check)}: pick a reason for ${r.disposition}.`); continue; }
      const d = { check: r.check, outcome: r.outcome, disposition: r.disposition, reason: r.reason };
      if (r.reviewBy && r.disposition !== 'fix') {
        if (!DATE_RE.test(r.reviewBy)) { errors.push(`${checkTitle(r.check)}: review by must be a date.`); continue; }
        d.reviewBy = r.reviewBy;
      }
      if (r.carriedForward) d.carriedForward = true;
      decisions.push(d);
    }
    if (!decisions.length && !errors.length) errors.push('Decide at least one finding.');
    if (errors.length) return { review: null, errors };
    return { errors, review: { schema: 'avd-assessment-review/v1', estate: assessment.estate, reviewedOn, assessment: { sha256, generatedUtc: assessment.generatedUtc }, decisions } };
  }

  // A block that writes review.json beside the packages, the same way as intake.json.
  function reviewCommand(review) {
    return fileCommand('review.json', review);
  }

  function fileCommand(name, obj) {
    const [open, json, close] = engine.blocks.hereString(name, obj);
    return preamble({ signIn: false }).concat([
      `$file = Join-Path $out '${name}'`,
      `$text = ${open}`,
      json,
      close,
      // The file gets exactly the bytes the download has (LF line ends, one final LF, UTF-8 with no BOM) on every
      // platform, so a hash taken in the browser (plan.json pins review.json by its SHA-256) matches the file.
      '[System.IO.File]::WriteAllText($file, ($text -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))',
      'Get-Content $file'
    ]).join('\n');
  }

  // ---- Plan: plan.json (C24) and plan.md ---------------------------------------------------------
  // avd-assess methods/remediation.md: the review's Fix rows and every non-pass check with no decision (marked
  // unreviewed, as C23 says) become items; Accept and Defer make none. An unknown outcome plans evidence, never a
  // change. The order is a rule, not a judgment: gap, warn, unknown; then high, medium, low; then check ID.

  const RANK = { gap: 0, warn: 1, unknown: 2, high: 0, medium: 1, low: 2 };
  const SEVERITIES = ['high', 'medium', 'low'];
  const CODE_LABELS = {
    'collect-evidence': 'Collect the missing evidence and run again before changing anything',
    'rebuild-hosts': 'Replace the hosts: hosts the landing zone deploys have it, existing hosts don\'t change',
    'private-value': 'Set it in your own parameter file (it needs a value only you hold)',
    'outside-landing-zone': 'Outside the landing zone: change it where it is managed',
    process: 'An operating practice, not a setting',
    'no-known-change': 'No known change yet'
  };

  // The same codes, short, for the page's table; and why a finding is left out.
  const CODE_SHORT = {
    'collect-evidence': 'Collect the evidence, then run again', 'rebuild-hosts': 'Replace the hosts', 'private-value': 'Your own parameter file',
    'outside-landing-zone': 'Outside the landing zone', process: 'An operating practice', 'no-known-change': 'No known change yet'
  };
  function skippedWhy(s) {
    return s.why === 'not-in-method' ? 'not in the pinned method, so there is nothing to cite' : `${s.why === 'accept' ? 'accepted' : 'deferred'} in the review (${REASON_LABELS[s.reason] || s.reason})`;
  }

  // The text review.json is written as (the same bytes the download and the block carry), for its hash.
  function reviewText(review) {
    return JSON.stringify(review, null, 2) + '\n';
  }

  // A check's title from the pinned method, or one read from its ID when the method doesn't have it.
  function titleOf(id, catalog) {
    const c = catalog && catalog.checks && catalog.checks[id];
    return c && c.title ? c.title : checkTitle(id);
  }

  // The plan as an avd-remediation-plan/v1 object, the findings it leaves out and why, or what is missing.
  // review is the C23 object (or null); its decisions only count when they were made against the same outcome.
  function buildPlan(assessment, sha256, review, reviewSha, catalog, plannedOn) {
    const errors = [];
    if (!assessment) errors.push('Load assessment.json in the Review stage first.');
    if (!/^[0-9a-f]{64}$/.test(sha256 || '')) errors.push('The report\'s hash is missing; load assessment.json again.');
    if (!DATE_RE.test(plannedOn || '')) errors.push('Planned on must be a date.');
    if (review && !/^[0-9a-f]{64}$/.test(reviewSha || '')) errors.push('The review\'s hash is missing; build review.json again.');
    if (!catalog || !catalog.checks || !(catalog.method >= 1)) errors.push('The pinned method is missing from the page.');
    if (errors.length) return { plan: null, skipped: [], errors };
    // The plan cites the method the report ran; a report from another version is planned after a new run.
    if (assessment.methodVersion && assessment.methodVersion !== catalog.method) errors.push(`The report ran method version ${assessment.methodVersion}; this page carries version ${catalog.method}. Run the assessment again with this version.`);
    if (review && (review.estate !== assessment.estate || !review.assessment || review.assessment.sha256 !== sha256)) errors.push('The review is for another report: review this report and build review.json again.');
    if (errors.length) return { plan: null, skipped: [], errors };
    const decided = {};
    if (review) for (const d of review.decisions || []) decided[d.check] = d;
    const items = [], skipped = [];
    for (const r of assessment.results) {
      if (r.outcome === 'pass' || r.outcome === 'not-applicable') continue;
      const d = decided[r.check] && decided[r.check].outcome === r.outcome ? decided[r.check] : null;
      if (d && d.disposition !== 'fix') { skipped.push({ check: r.check, outcome: r.outcome, why: d.disposition, reason: d.reason }); continue; }
      const c = catalog.checks[r.check];
      if (!c || !Array.isArray(c.claims) || !c.claims.length || !SEVERITIES.includes(c.severity)) { skipped.push({ check: r.check, outcome: r.outcome, why: 'not-in-method' }); continue; }
      const h = c.remediation || { kind: 'manual', code: 'no-known-change' };
      const plane = c.plane || r.plane || 'azure';
      const changePlane = h.plane || plane;
      let change;
      if (r.outcome === 'unknown') change = { kind: 'manual', plane: changePlane, code: 'collect-evidence' };
      else if (h.kind === 'lz-parameter') change = Object.assign({ kind: 'lz-parameter', plane: changePlane, name: h.name }, h.to !== undefined ? { to: h.to } : {});
      else if (h.kind === 'lz-setting') change = { kind: 'lz-setting', plane: changePlane, name: h.name };
      else change = { kind: 'manual', plane: changePlane, code: CODE_LABELS[h.code] ? h.code : 'no-known-change' };
      items.push({ check: r.check, plane, outcome: r.outcome, pillar: c.pillar, severity: c.severity, claims: c.claims.slice(), source: d ? 'review-fix' : 'unreviewed', change });
    }
    items.sort((a, b) => RANK[a.outcome] - RANK[b.outcome] || RANK[a.severity] - RANK[b.severity] || (a.check < b.check ? -1 : a.check > b.check ? 1 : 0));
    const basis = { assessment: sha256 };
    if (review) basis.review = reviewSha;
    basis.method = catalog.method;
    if (/^[0-9a-f]{40}$/.test(catalog.landingZoneCommit || '')) basis.landingZoneCommit = catalog.landingZoneCommit;
    const plan = {
      schema: 'avd-remediation-plan/v1',
      estate: assessment.estate,
      plannedOn,
      basis,
      items: items.map((it, i) => ({ order: i + 1, check: it.check, plane: it.plane, outcome: it.outcome, pillar: it.pillar, severity: it.severity, claims: it.claims, source: it.source, change: it.change }))
    };
    return { plan, skipped, errors };
  }

  function changeText(ch) {
    if (ch.kind === 'lz-parameter') return ch.to !== undefined ? `Landing zone parameter ${ch.name} = ${JSON.stringify(ch.to)}` : `Landing zone parameter ${ch.name} (its default)`;
    if (ch.kind === 'lz-setting') return `Landing zone setting ${ch.name}: a redeploy from the landing zone applies it`;
    return CODE_LABELS[ch.code] || ch.code;
  }

  // plan.md for people: the same items, in order, with titles and what to change. Like plan.json it holds no
  // names: only the estate pseudonym, check IDs, citations and public values.
  function planMarkdown(plan, skipped, catalog) {
    const out = [
      `# Remediation plan (${plan.estate})`,
      '',
      `Planned ${plan.plannedOn} with the avd-current-state assessment portal, from method version ${plan.basis.method}${catalog && catalog.assessCommit ? ` (avd-assess ${catalog.assessCommit.slice(0, 7)})` : ''}${plan.basis.review ? ' and a review' : ' with no review: every finding that isn\'t a pass is planned'}.`,
      '',
      'Order is priority, not schedule: gap, then warn, then unknown; then severity. Every landing zone item lands in the same redeploy. A landing zone change fixes only what the landing zone deployed; a finding on a resource it doesn\'t own is changed where that resource is managed.',
      ''
    ];
    if (plan.basis.landingZoneCommit) out.push(`Landing zone names come from avd-landing-zone at ${plan.basis.landingZoneCommit.slice(0, 7)} (bicep/main.bicep).`, '');
    if (!plan.items.length) out.push('_Nothing to change: every finding passed, or was accepted or deferred in the review._', '');
    if (plan.items.length) {
      out.push('## Remediation architecture diagram', '', '```mermaid', 'flowchart LR', `  EST["Estate ${mermaidEsc(plan.estate)} (${plan.items.length} planned)"]`);
      const byPlane = {};
      for (const it of plan.items) {
        const p = it.plane || 'azure';
        if (!byPlane[p]) byPlane[p] = [];
        byPlane[p].push(it);
      }
      for (const p of PLANES) {
        const list = byPlane[p];
        if (!list || !list.length) continue;
        const pid = `PL_${p.replace(/[^a-z0-9]/gi, '_')}`;
        out.push(`  EST --> ${pid}["${mermaidEsc(PLANE_LABELS[p] || p)} (${list.length})"]`);
        for (const it of list) {
          const cid = `CHK_${it.order}`;
          out.push(`  ${pid} --> ${cid}["#${it.order} ${mermaidEsc(it.check)} (${mermaidEsc(it.outcome)}, ${mermaidEsc(it.severity)})"]`);
        }
      }
      out.push('```', '');
    }
    for (const it of plan.items) {
      out.push(`## ${it.order}. ${titleOf(it.check, catalog)}`, '',
        `- Check: \`${it.check}\` (${it.outcome}, ${it.plane || 'azure'}, ${it.pillar}, ${it.severity})${it.source === 'unreviewed' ? ', not reviewed' : ''}`,
        `- Plane: ${PLANE_LABELS[it.plane] || it.plane || 'Azure'}`,
        `- Change: ${changeText(it.change)}`,
        `- Why: ${it.claims.map((c) => `\`${c}\``).join(', ')} (avd-assess)`, '');
    }
    if (skipped.length) {
      out.push('## Not in the plan', '');
      for (const s of skipped) {
        out.push(`- ${titleOf(s.check, catalog)} (\`${s.check}\`, ${s.outcome}): ${skippedWhy(s)}`);
      }
      out.push('');
    }
    return out.join('\n');
  }

  // A block that writes plan.json beside the packages, the same way as intake.json and review.json.
  function planCommand(plan) {
    return fileCommand('plan.json', plan);
  }

  // ---- As-is architecture & network diagrams (SVG, Mermaid, Draw.io) --------------------------------
  function xmlEsc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function inferPlane(r) {
    if (r && r.plane && PLANES.includes(r.plane)) return r.plane;
    const id = String((r && r.check) || '');
    if (/^asm-(entra|ca|sso|mfa|identity)-/.test(id)) return 'entra';
    if (/^asm-(intune|mdm|device|compliance)-/.test(id)) return 'intune';
    if (/^asm-(m365|teams|onedrive|office|kfm)-/.test(id)) return 'm365';
    if (/^asm-(pp|power-platform|dlp)-/.test(id)) return 'power-platform';
    return 'azure';
  }

  function inferAzureZone(checkId) {
    const id = String(checkId || '');
    if (/^asm-(files|fslogix|storage|profile)-/.test(id)) return 'storage';
    if (/^asm-(network|private|shortpath|nsg|udr|dns|vnet|nat|firewall)-/.test(id)) return 'network';
    if (/^asm-(personal|pooled|host-pool|workspace|app-group|session-host)-/.test(id)) return 'controlPlane';
    return 'securityOps';
  }

  function summarizeBucket(rows) {
    const counts = { gap: 0, warn: 0, unknown: 0, pass: 0 };
    for (const r of rows) {
      if (counts[r.outcome] !== undefined) counts[r.outcome]++;
    }
    const worst = counts.gap > 0 ? 'gap' : counts.warn > 0 ? 'warn' : counts.unknown > 0 ? 'unknown' : 'pass';
    const topFindings = rows.filter((r) => r.outcome !== 'pass' && r.outcome !== 'not-applicable').slice(0, 3).map((r) => ({
      check: r.check,
      outcome: r.outcome
    }));
    return { counts, worst, total: rows.length, topFindings };
  }

  function buildAsIsDiagramModel(assessment, answers) {
    if (!assessment || !Array.isArray(assessment.results)) return null;
    const ans = answers || {};
    const planes = PLANES.map((p) => {
      const rows = assessment.results.filter((r) => inferPlane(r) === p);
      const sum = summarizeBucket(rows);
      const planeScore = assessment.planes && assessment.planes[p] && typeof assessment.planes[p].score === 'number'
        ? Math.round(assessment.planes[p].score * 100)
        : null;
      return {
        id: p,
        label: PLANE_LABELS[p] || p,
        scorePercent: planeScore,
        counts: sum.counts,
        worst: sum.worst,
        total: sum.total,
        topFindings: sum.topFindings
      };
    });

    const azureRows = assessment.results.filter((r) => inferPlane(r) === 'azure');
    const zoneDefs = [
      ['controlPlane', 'AVD Control Plane & Host Pools'],
      ['network', 'Network, Private Link & Shortpath'],
      ['storage', 'FSLogix Profile Storage'],
      ['securityOps', 'Security, Images & Operations']
    ];
    const zones = zoneDefs.map(([key, label]) => {
      const rows = azureRows.filter((r) => inferAzureZone(r.check) === key);
      const sum = summarizeBucket(rows);
      return {
        id: key,
        label,
        counts: sum.counts,
        worst: sum.worst,
        total: sum.total,
        topFindings: sum.topFindings
      };
    });

    const hub = HUBS.includes(ans.existingHub) ? ans.existingHub : 'unanswered';
    const identity = IDENTITY.includes(ans.identityConstraints) ? ans.identityConstraints : 'unanswered';
    const regions = regionList(ans.preferredRegions || ans.residencyRegions);
    const netCount = Array.isArray(ans.userNetworks) ? ans.userNetworks.length : 0;

    return {
      estate: assessment.estate,
      generatedUtc: assessment.generatedUtc,
      counts: assessment.counts,
      intakeContext: {
        existingHub: hub,
        identityConstraints: identity,
        regions,
        userNetworkCount: netCount
      },
      planes,
      zones
    };
  }

  function mermaidEsc(s) {
    return String(s === undefined || s === null ? '' : s)
      .replace(/[\r\n]+/g, ' ')
      .replace(/%%/g, ' ')
      .replace(/[[\](){}"'`;|<>]/g, ' ')
      .replace(/\bclick\b/gi, 'item')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function buildAsIsMermaid(assessment, answers) {
    const m = buildAsIsDiagramModel(assessment, answers);
    if (!m) return '';
    const safeEstate = ESTATE_RE.test(m.estate || '') ? m.estate : 'est-00000000';
    const safeRegions = (m.intakeContext.regions || []).filter((r) => REGION_RE.test(r)).map(mermaidEsc);
    const lines = [
      'flowchart LR',
      `  subgraph INTAKE["Discovery & Context (${mermaidEsc(safeEstate)})"]`,
      `    CTX_HUB["Network hub: ${mermaidEsc(m.intakeContext.existingHub)}"]`,
      `    CTX_ID["Identity lane: ${mermaidEsc(m.intakeContext.identityConstraints)}"]`,
      `    CTX_REG["Regions: ${safeRegions.join(', ') || 'unspecified'}"]`,
      '  end',
      '  subgraph PLANES["Control Planes (Assessment Outcomes)"]'
    ];
    for (const p of m.planes) {
      const pid = `CP_${p.id.replace(/[^a-z0-9]/gi, '_')}`;
      const scoreStr = p.scorePercent !== null ? ` ${p.scorePercent}%` : '';
      lines.push(`    ${pid}["${mermaidEsc(p.label)}${scoreStr}: ${p.counts.gap} gap, ${p.counts.warn} warn, ${p.counts.pass} pass"]`);
    }
    lines.push('  end');
    lines.push('  subgraph AZURE["Azure Estate Zones"]');
    for (const z of m.zones) {
      const zid = `ZN_${z.id}`;
      const findings = z.topFindings
        .filter((f) => CHECK_RE.test(f.check || '') && OUTCOMES.includes(f.outcome))
        .map((f) => `${mermaidEsc(f.check)} (${mermaidEsc(f.outcome)})`)
        .join(', ') || 'all checks passing';
      lines.push(`    ${zid}["${mermaidEsc(z.label)} [${mermaidEsc(z.worst.toUpperCase())}]: ${findings}"]`);
    }
    lines.push('  end');
    lines.push('  CTX_ID --> CP_entra');
    lines.push('  CTX_HUB --> CP_azure');
    lines.push('  CP_azure --> ZN_controlPlane');
    lines.push('  CP_azure --> ZN_network');
    lines.push('  CP_azure --> ZN_storage');
    lines.push('  CP_azure --> ZN_securityOps');
    return lines.join('\n') + '\n';
  }

  function buildAsIsDrawio(assessment, answers) {
    const m = buildAsIsDiagramModel(assessment, answers);
    if (!m) return '';
    const styleFor = (worst) => {
      if (worst === 'gap') return 'rounded=1;whiteSpace=wrap;html=1;fillColor=#fbe7e7;strokeColor=#b42323;fontColor=#152232;';
      if (worst === 'warn') return 'rounded=1;whiteSpace=wrap;html=1;fillColor=#fbf0d9;strokeColor=#8a5a00;fontColor=#152232;';
      if (worst === 'unknown') return 'rounded=1;whiteSpace=wrap;html=1;fillColor=#eef2f6;strokeColor=#566578;fontColor=#152232;';
      return 'rounded=1;whiteSpace=wrap;html=1;fillColor=#e1f3e9;strokeColor=#18794e;fontColor=#152232;';
    };
    const cells = [
      '<mxCell id="0"/>',
      '<mxCell id="1" parent="0"/>',
      `<mxCell id="hdr" value="${xmlEsc(`As-Is Assessment Architecture (${m.estate}) - Hub: ${m.intakeContext.existingHub}, Identity: ${m.intakeContext.identityConstraints}, Regions: ${m.intakeContext.regions.join(', ') || 'unspecified'}`)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor=#e0f2ef;strokeColor=#0b7a6e;fontColor=#152232;fontStyle=1;" vertex="1" parent="1"><mxGeometry x="20" y="20" width="880" height="45" as="geometry"/></mxCell>`
    ];
    m.planes.forEach((p, idx) => {
      const x = 20 + idx * 178;
      const label = `${p.label}: ${p.counts.gap} gap, ${p.counts.warn} warn, ${p.counts.pass} pass`;
      cells.push(`<mxCell id="cp_${idx}" value="${xmlEsc(label)}" style="${styleFor(p.worst)}" vertex="1" parent="1"><mxGeometry x="${x}" y="80" width="168" height="55" as="geometry"/></mxCell>`);
    });
    m.zones.forEach((z, idx) => {
      const x = 20 + (idx % 2) * 445;
      const y = 155 + Math.floor(idx / 2) * 95;
      const findings = z.topFindings.map((f) => `${f.check} (${f.outcome})`).join(', ') || 'all passing';
      const label = `${z.label} [${z.worst.toUpperCase()}]: ${z.counts.gap} gap, ${z.counts.warn} warn, ${z.counts.pass} pass | ${findings}`;
      cells.push(`<mxCell id="zn_${idx}" value="${xmlEsc(label)}" style="${styleFor(z.worst)}" vertex="1" parent="1"><mxGeometry x="${x}" y="${y}" width="435" height="80" as="geometry"/></mxCell>`);
    });
    return '<mxfile host="avd-ops.dev" version="1.0"><diagram id="avd-as-is" name="As-Is Assessment Diagram"><mxGraphModel dx="940" dy="380" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="920" pageHeight="360"><root>' +
      cells.join('') + '</root></mxGraphModel></diagram></mxfile>\n';
  }

  function buildAsIsSvg(assessment, answers) {
    const m = buildAsIsDiagramModel(assessment, answers);
    if (!m) return '';
    const xmlns = 'http' + '://www.w3.org/2000/svg';
    const fillFor = (w) => (w === 'gap' ? '#fbe7e7' : w === 'warn' ? '#fbf0d9' : w === 'unknown' ? '#eef2f6' : '#e1f3e9');
    const strokeFor = (w) => (w === 'gap' ? '#b42323' : w === 'warn' ? '#8a5a00' : w === 'unknown' ? '#566578' : '#18794e');
    const parts = [
      `<svg viewBox="0 0 920 330" role="img" aria-label="As-is assessment architecture diagram for ${xmlEsc(m.estate)}" xmlns="${xmlns}">`,
      `<rect x="16" y="14" width="888" height="44" rx="6" fill="#e0f2ef" stroke="#0b7a6e" stroke-width="1.5"/>`,
      `<text x="30" y="34" font-family="sans-serif" font-size="13" font-weight="700" fill="#152232">As-Is Estate: ${xmlEsc(m.estate)} (${m.counts.gap} gap, ${m.counts.warn} warn, ${m.counts.unknown} unknown, ${m.counts.pass} pass)</text>`,
      `<text x="30" y="50" font-family="monospace" font-size="11" fill="#566578">Hub: ${xmlEsc(m.intakeContext.existingHub)} | Identity: ${xmlEsc(m.intakeContext.identityConstraints)} | Regions: ${xmlEsc(m.intakeContext.regions.join(', ') || 'unspecified')}</text>`
    ];
    m.planes.forEach((p, idx) => {
      const x = 16 + idx * 179;
      parts.push(
        `<rect x="${x}" y="70" width="171" height="54" rx="6" fill="${fillFor(p.worst)}" stroke="${strokeFor(p.worst)}" stroke-width="1.5"/>`,
        `<text x="${x + 10}" y="91" font-family="sans-serif" font-size="12" font-weight="700" fill="#152232">${xmlEsc(p.label)} (${xmlEsc(p.worst.toUpperCase())})</text>`,
        `<text x="${x + 10}" y="110" font-family="monospace" font-size="10.5" fill="#566578">${p.counts.gap} gap, ${p.counts.warn} warn, ${p.counts.pass} pass</text>`
      );
    });
    m.zones.forEach((z, idx) => {
      const x = 16 + (idx % 2) * 450;
      const y = 138 + Math.floor(idx / 2) * 90;
      const topText = z.topFindings.map((f) => `${f.check} (${f.outcome})`).join(', ') || 'All checks in zone passed';
      parts.push(
        `<rect x="${x}" y="${y}" width="438" height="78" rx="6" fill="${fillFor(z.worst)}" stroke="${strokeFor(z.worst)}" stroke-width="1.5"/>`,
        `<text x="${x + 12}" y="${y + 22}" font-family="sans-serif" font-size="12" font-weight="700" fill="#152232">${xmlEsc(z.label)} [${xmlEsc(z.worst.toUpperCase())}]</text>`,
        `<text x="${x + 12}" y="${y + 42}" font-family="monospace" font-size="11" fill="#152232">Counts: ${z.counts.gap} gap, ${z.counts.warn} warn, ${z.counts.unknown} unknown, ${z.counts.pass} pass</text>`,
        `<text x="${x + 12}" y="${y + 60}" font-family="monospace" font-size="10.5" fill="#566578">${xmlEsc(topText.slice(0, 62))}</text>`
      );
    });
    parts.push('</svg>\n');
    return parts.join('');
  }

  // ---- Report a problem (decision 5 of the spec; the engine's redact.js) ------------------------------
  // The issue is public, so everything in it passes through the engine's redaction in the browser first: the
  // engine's generic steps, the operator's own settings and terms, and the patterns below for what this repo's
  // scripts print (subscription names, resource groups and resource names in ARM IDs, storage and key vault host
  // names). Nothing is sent: the page opens GitHub's new-issue form and the operator submits it.
  const REPORT_PATTERNS = [
    { kind: 'secret', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
    { kind: 'secret', re: /(?<pre>(?:password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey)["']?\s*[=:]\s*)(?<value>"[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*")/gi },
    { kind: 'secret', re: /(?<pre>(?:password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey)["']?\s*[=:]\s*)(?<value>'[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*')/gi },
    { kind: 'secret', re: /(?<![A-Za-z0-9_:-])(?<value>(?:[0-9a-f]{32}|[0-9a-f]{48,128}))(?![A-Za-z0-9_-])/gi },
    { kind: 'subscription', re: /(?<pre>Validating subscription: )(?<value>[^\n]+?)(?<post> \()/g },
    { kind: 'subscription', re: /(?<pre>subscription ')(?<value>[^'\n]+)(?<post>')/gi },
    { kind: 'subscription', re: /(?<pre>"subscriptionName"\s*:\s*")(?<value>[^"\n]+)(?<post>")/g },
    { kind: 'tenant', re: /\b(?!contoso\.onmicrosoft\b)(?<value>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?<post>\.onmicrosoft\.(?:com|us))\b/gi },
    { kind: 'domain', re: /\b(?<value>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:scloud|ic\.gov))\b/gi },
    { kind: 'group', re: /(?<pre>\/resourceGroups\/)(?<value>[^/\s'"?,;)]+)/gi },
    { kind: 'resource', re: /(?<pre>\/(?:hostpools|sessionhosts|applicationgroups|workspaces|scalingplans|virtualMachines|networkInterfaces|disks|virtualNetworks|subnets|privateEndpoints|storageAccounts|vaults|shares|galleries|images|automationAccounts)\/)(?<value>[^/\s'"?,;)]+)/gi },
    { kind: 'storage', re: /\b(?!privatelink\b)(?<value>[a-z0-9]{3,24})(?<post>\.(?:file|blob|queue|table|dfs|web)\.core\.(?:windows\.net|usgovcloudapi\.net))\b/g },
    { kind: 'vault', re: /\b(?!privatelink\b)(?<value>[a-z0-9-]{3,24})(?<post>\.vault\.(?:azure\.net|usgovcloudapi\.net))\b/g },
    { kind: 'user', re: /(?<pre>\/Users\/)(?<value>(?!<)[A-Za-z0-9._-]+)/g },
    { kind: 'ip', re: /\b(?<value>(?!(?:10|127|0)\.)(?!(?:172\.(?:1[6-9]|2\d|3[01]))\.)(?!192\.168\.)(?!169\.254\.)(?!100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)(?!168\.63\.129\.16\b)(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2})\b/g },
    { kind: 'ip', re: /(?:(?<=^)|(?<=[^A-Za-z0-9:]))(?<value>(?!::1(?=$|[^A-Za-z0-9:]))(?:(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{0,4}|:(?::[0-9a-f]{1,4}){1,7})(?:\/\d{1,3})?)(?=$|[^A-Za-z0-9:])/gi }
  ];
  const REPORT_LABELS = { subscription: 'subscription name', group: 'resource group', resource: 'resource name', storage: 'storage account', vault: 'key vault' };

  // The settings an operator typed: subscription and resource group names, removed wherever they appear.
  function reportKnown(settings) {
    const s = settings || {};
    return nameList(s.subscriptions).concat(nameList(s.validationSubscription)).map((v) => ({ kind: 'subscription', value: v }))
      .concat(nameList(s.resourceGroup).map((v) => ({ kind: 'group', value: v })));
  }

  // The redaction options for a report: the settings, the operator's terms and this repo's patterns.
  function reportOptions(settings, extraTerms) {
    return { known: reportKnown(settings), extraTerms: (extraTerms || []).map((t) => String(t).trim()).filter(Boolean), patterns: REPORT_PATTERNS };
  }

  // buildReport({ description, stage, headline, output, settings, extraTerms, runIn }, redact) -> { title, body, redaction }
  function buildReport(input, redact) {
    const i = input || {};
    const opts = reportOptions(i.settings, i.extraTerms);
    const stage = String(i.stage || '');
    const lines = ['### What happened', '', String(i.description || '').trim() || '_No description given._', '', '### Portal', ''];
    lines.push(`- Stage: ${stage || 'none'}`);
    if (i.headline) lines.push(`- What the page made of it: ${i.headline}`);
    if (i.runIn) { const r = validRunIn(i.runIn); lines.push(`- Run in: ${PLACES[r.where]}, ${r.shell === 'bash' ? 'Bash' : 'PowerShell'}`); }
    lines.push('');
    const output = String(i.output || '').replace(/\r\n/g, '\n').replace(/\s+$/, '');
    if (output) { const f = redact.fence(output); lines.push('### Cloud Shell output', '', `${f}text`, output, f, ''); }
    lines.push('<!-- avdcs-portal-report v1 -->', '_Sent from the assessment portal. Redacted in the reporter\'s browser before submitting; check before copying anything from it into the repo._');
    // The title and the body are redacted together, so a placeholder names the same value in both.
    const rawTitle = `Assessment portal: ${i.headline || `problem at the ${stage || 'unknown'} stage`}`.replace(/\s+/g, ' ');
    const r = redact.redact(`${rawTitle}\n${lines.join('\n')}`, opts);
    const cut = r.text.indexOf('\n');
    let title = r.text.slice(0, cut);
    // Cut at 120 characters, never inside a placeholder.
    if (title.length > 120) title = title.slice(0, 120).replace(/<[a-z]*-?\d*$/, '').trimEnd();
    return { title, body: r.text.slice(cut + 1), redaction: r };
  }
  function reportSummary(redaction, redact) { return redact.describe(redaction.counts, REPORT_LABELS); }

  // ---- Run in (avd-ops docs/design-system.md, "Run in") ----------------------------------------------
  // Where the operator runs the blocks: Cloud Shell, Windows or macOS, in PowerShell or Bash. The blocks above
  // are PowerShell and already sign in when they need to, so PowerShell runs them as they are anywhere; Bash runs
  // the whole block in one pwsh. Where each script works: platforms.json (copied here; a test keeps them equal).
  const PLATFORMS = {
    "avd_current_state_collector.ps1": {"cloudshell-pwsh": "untested", "cloudshell-bash": "untested", "windows": "untested", "macos": "untested", "winps51": "untested", "requires": "PowerShell 7.2 or later, the Az modules"},
    "avd_current_state_drift.ps1": {"cloudshell-pwsh": "untested", "cloudshell-bash": "untested", "windows": "untested", "macos": "untested", "winps51": "untested", "requires": "PowerShell 7.2 or later, the Az modules (Az.Accounts; Az.Resources for role assignments), Reader on the subscription"},
    "avd_current_state_facts.ps1": {"cloudshell-pwsh": "untested", "cloudshell-bash": "untested", "windows": "tested", "macos": "tested", "winps51": "untested", "requires": "PowerShell 7.2 or later (offline: no Az modules, no sign-in)", "evidence": "CI on every pull request (tests/Facts.Tests.ps1 runs the script end to end on a fixture package, -Assess included) on Windows and macOS with PowerShell 7, avd-current-state #36, 2026-10-21; no Azure needed"},
    "avd_deployment_validator.ps1": {"cloudshell-pwsh": "untested", "cloudshell-bash": "untested", "windows": "untested", "macos": "untested", "winps51": "untested", "requires": "PowerShell 7.2 or later, the Az modules"},
    "avd_ops_reader.ps1": {"cloudshell-pwsh": "untested", "cloudshell-bash": "untested", "windows": "untested", "macos": "untested", "winps51": "untested", "requires": "PowerShell 7.2 or later, Az.Accounts"}
  };
  const PLACES = engine.runin.PLACES;
  // The engine's Run in, given this portal's scripts and where each works.
  const SCRIPTS = /\.\/(avd_[\w]+\.ps1)/g;
  const { validRunIn, isDefaultRunIn, forRunIn } = engine.runin;
  const scriptsIn = (command) => engine.runin.scriptsIn(command, SCRIPTS);
  const support = (command, runIn) => engine.runin.support(command, runIn, PLATFORMS, SCRIPTS);

  // ---- Portal local state export/import (avdcs-portal-state/v1, M1/H13) --------------------------------
  const PORTAL_STEPS = ['collect', 'regions', 'network', 'hours', 'people', 'analyze', 'review', 'plan'];
  const PORTAL_SETTINGS_KEYS = new Set(['subscriptions', 'validationSubscription', 'resourceGroup', 'planes', 'cloud']);
  const PORTAL_STATELINE_KEYS = new Set(['stage', 'status', 'context', 'counts', 'coverage']);
  const PORTAL_ANSWERS_KEYS = new Set([
    'estate', 'answeredOn', 'residencyRequired', 'residencyRegions', 'preferredRegions',
    'existingHub', 'identityConstraints', 'start', 'end', 'timeZone', 'days', 'cloud',
    'reportedSymptoms', 'userNetworks', 'userSentiment', 'm365PlaneScope',
    'powerPlatformPlaneScope', 'complianceProfile', 'licenseTier', 'licenseSku',
    'infraPosture', 'thirdPartySubstitutes', 'isolationClass', 'availabilityClass', 'legacyAuthRequired'
  ]);
  const PORTAL_NOTES_KEYS = new Set(['residency', 'network', 'identity', 'hours', 'users', 'other']);
  const PORTAL_REVIEW_KEYS = new Set(['assessment', 'sha256', 'rows', 'notes', 'built', 'file', 'prior', 'reviewedOn', 'reviewSha']);
  const PORTAL_REVIEW_ROW_KEYS = new Set(['check', 'outcome', 'disposition', 'reason', 'plane', 'parentPlane', 'carriedForward', 'reviewBy']);
  const PORTAL_ASSESSMENT_KEYS = new Set(['estate', 'generatedUtc', 'methodVersion', 'results', 'counts', 'planes', 'designTrack', 'designScopes', 'constraintResults', 'assessmentScopeDigest', 'interrogation', 'trackFingerprint', 'provisional']);
  const PORTAL_ASSESSMENT_RES_KEYS = new Set(['check', 'outcome', 'subjects', 'facts', 'plane', 'reason', 'inputProvenance']);
  const PORTAL_PLAN_KEYS = new Set(['built', 'plannedOn', 'key']);
  const PORTAL_ROOT_KEYS = new Set(['$schema', 'schemaVersion', 'exportedUtc', 'step', 'settings', 'collect', 'facts', 'analyze', 'answers', 'notes', 'intakeBuilt', 'review', 'plan']);
  const RAW_SECRET_KEY_RE = /^(?:raw)?paste|collectpaste|analyzepaste|secret|token|password|passwd|pwd|apikey|api_key|privatekey$/i;

  function redactStr(v, redactMod, opts) {
    const masked = maskSensitiveText(String(v === undefined || v === null ? '' : v), { preserveHashes: true });
    if (redactMod && typeof redactMod.redact === 'function') return redactMod.redact(masked, opts || {}).text;
    return masked;
  }

  function hasRawSecretText(text) {
    const s = String(text || '');
    return /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}|(?:AccountKey|SharedAccessKey)=|[?&]sig=/i.test(s);
  }

  function cleanStateLine(sl) {
    if (!sl || typeof sl !== 'object' || Array.isArray(sl)) return null;
    if (!STAGES.includes(sl.stage) || !STATUSES.includes(sl.status)) return null;
    return {
      stage: sl.stage,
      status: sl.status,
      context: sl.context && typeof sl.context === 'object' && !Array.isArray(sl.context) ? sl.context : {},
      counts: sl.counts && typeof sl.counts === 'object' && !Array.isArray(sl.counts) ? sl.counts : {},
      coverage: sl.coverage && typeof sl.coverage === 'object' && !Array.isArray(sl.coverage) ? sl.coverage : {}
    };
  }

  function exportPortalState(rawState, opts) {
    const s = rawState && typeof rawState === 'object' ? rawState : {};
    const o = opts || {};
    const redactMod = o.redact || null;
    const redOpts = reportOptions(s.settings, o.extraTerms);
    const step = PORTAL_STEPS.includes(s.step) ? s.step : 'collect';

    const rawSet = s.settings && typeof s.settings === 'object' && !Array.isArray(s.settings) ? s.settings : {};
    const settings = {};
    if (typeof rawSet.subscriptions === 'string') settings.subscriptions = redactStr(rawSet.subscriptions, redactMod, redOpts);
    if (typeof rawSet.validationSubscription === 'string') settings.validationSubscription = redactStr(rawSet.validationSubscription, redactMod, redOpts);
    if (typeof rawSet.resourceGroup === 'string') settings.resourceGroup = redactStr(rawSet.resourceGroup, redactMod, redOpts);
    if (Array.isArray(rawSet.planes)) settings.planes = PLANES.filter((p) => rawSet.planes.includes(p));
    if (CLOUDS.includes(rawSet.cloud)) settings.cloud = rawSet.cloud;

    const rawAns = s.answers && typeof s.answers === 'object' && !Array.isArray(s.answers) ? s.answers : {};
    const answersOut = {};
    for (const k of PORTAL_ANSWERS_KEYS) {
      if (rawAns[k] === undefined) continue;
      if (typeof rawAns[k] === 'string') answersOut[k] = redactStr(rawAns[k], redactMod, redOpts);
      else if (typeof rawAns[k] === 'boolean' || Array.isArray(rawAns[k]) || (rawAns[k] && typeof rawAns[k] === 'object')) answersOut[k] = rawAns[k];
    }

    const rawNotes = s.notes && typeof s.notes === 'object' && !Array.isArray(s.notes) ? s.notes : {};
    const notesOut = {};
    for (const k of PORTAL_NOTES_KEYS) {
      if (typeof rawNotes[k] === 'string' && rawNotes[k].length) notesOut[k] = redactStr(rawNotes[k], redactMod, redOpts);
    }

    const out = {
      schemaVersion: 'avdcs-portal-state/v1',
      exportedUtc: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      step,
      settings,
      collect: cleanStateLine(s.collect),
      facts: cleanStateLine(s.facts),
      analyze: cleanStateLine(s.analyze),
      answers: answersOut,
      notes: notesOut,
      intakeBuilt: Boolean(s.intakeBuilt)
    };

    if (s.review && typeof s.review === 'object' && !Array.isArray(s.review)) {
      const rr = s.review;
      const revNotes = {};
      if (rr.notes && typeof rr.notes === 'object' && !Array.isArray(rr.notes)) {
        for (const [ck, nv] of Object.entries(rr.notes)) {
          if (CHECK_RE.test(ck) && typeof nv === 'string') revNotes[ck] = redactStr(nv, redactMod, redOpts);
        }
      }
      const rows = Array.isArray(rr.rows) ? rr.rows.filter((r) => r && CHECK_RE.test(r.check || '') && OUTCOMES.includes(r.outcome)).map((r) => {
        const copy = { check: r.check, outcome: r.outcome, disposition: typeof r.disposition === 'string' ? r.disposition : '', reason: typeof r.reason === 'string' ? r.reason : '' };
        if (PLANES.includes(r.plane)) copy.plane = r.plane;
        if (PLANES.includes(r.parentPlane)) copy.parentPlane = r.parentPlane;
        if (typeof r.carriedForward === 'boolean') copy.carriedForward = r.carriedForward;
        if (typeof r.reviewBy === 'string' && DATE_RE.test(r.reviewBy)) copy.reviewBy = r.reviewBy;
        return copy;
      }) : [];
      out.review = {
        assessment: rr.assessment || null,
        sha256: typeof rr.sha256 === 'string' && /^[0-9a-f]{64}$/.test(rr.sha256) ? rr.sha256 : '',
        rows,
        notes: revNotes,
        built: Boolean(rr.built),
        file: typeof rr.file === 'string' ? redactStr(rr.file, redactMod, redOpts) : '',
        prior: typeof rr.prior === 'string' ? redactStr(rr.prior, redactMod, redOpts) : '',
        reviewedOn: typeof rr.reviewedOn === 'string' ? rr.reviewedOn : '',
        reviewSha: typeof rr.reviewSha === 'string' && /^[0-9a-f]{64}$/.test(rr.reviewSha) ? rr.reviewSha : ''
      };
    }

    if (s.plan && typeof s.plan === 'object' && !Array.isArray(s.plan)) {
      out.plan = {
        built: Boolean(s.plan.built),
        plannedOn: typeof s.plan.plannedOn === 'string' ? s.plan.plannedOn : '',
        key: typeof s.plan.key === 'string' ? s.plan.key : ''
      };
    }

    const serialized = JSON.stringify(out, null, 2) + '\n';
    if (utf8ByteLength(serialized) > PORTAL_STATE_MAX_BYTES) {
      throw new Error(`Exported portal state exceeds ${PORTAL_STATE_MAX_BYTES} bytes.`);
    }
    return { state: out, json: serialized };
  }

  function rejectUnknownKeys(obj, allowedSet, label) {
    for (const k of Object.getOwnPropertyNames(obj)) {
      if (RAW_SECRET_KEY_RE.test(k)) return `${label} cannot retain raw paste or secret field "${k}".`;
      if (!allowedSet.has(k)) return `${label} contains unsupported property "${k}".`;
    }
    return '';
  }

  function checkNoRawSecretsDeep(val) {
    const stack = [val];
    while (stack.length) {
      const cur = stack.pop();
      if (typeof cur === 'string') {
        if (hasRawSecretText(cur)) return 'Portal state contains unredacted secret or token material.';
      } else if (Array.isArray(cur)) {
        for (let i = 0; i < cur.length; i++) stack.push(cur[i]);
      } else if (cur && typeof cur === 'object') {
        for (const k of Object.getOwnPropertyNames(cur)) {
          if (RAW_SECRET_KEY_RE.test(k)) return `Portal state cannot retain raw paste or secret field "${k}".`;
          stack.push(cur[k]);
        }
      }
    }
    return '';
  }

  function importPortalState(input) {
    let doc;
    try {
      if (typeof input === 'string') doc = parseSafeJson(input, PORTAL_STATE_MAX_BYTES);
      else if (input instanceof Uint8Array || input instanceof ArrayBuffer) {
        const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
        if (bytes.byteLength > PORTAL_STATE_MAX_BYTES) return { state: null, error: `Portal state exceeds ${PORTAL_STATE_MAX_BYTES} bytes.` };
        doc = parseSafeJson(new TextDecoder().decode(bytes), PORTAL_STATE_MAX_BYTES);
      } else if (input && typeof input === 'object' && !Array.isArray(input)) {
        const serialized = JSON.stringify(input);
        if (utf8ByteLength(serialized) > PORTAL_STATE_MAX_BYTES) return { state: null, error: `Portal state exceeds ${PORTAL_STATE_MAX_BYTES} bytes.` };
        doc = assertSafeJsonStructure(input, MAX_JSON_DEPTH);
      } else {
        return { state: null, error: 'Portal state must be a JSON object.' };
      }
    } catch (e) {
      return { state: null, error: e && e.message ? e.message : 'Portal state JSON is invalid.' };
    }

    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return { state: null, error: 'Portal state must be a JSON object.' };
    if (doc.schemaVersion !== 'avdcs-portal-state/v1') return { state: null, error: 'Portal state schemaVersion must be avdcs-portal-state/v1.' };

    let err = rejectUnknownKeys(doc, PORTAL_ROOT_KEYS, 'Portal state');
    if (err) return { state: null, error: err };
    if (!PORTAL_STEPS.includes(doc.step)) return { state: null, error: 'Portal state has an invalid step.' };
    if (typeof doc.intakeBuilt !== 'boolean') return { state: null, error: 'Portal state intakeBuilt must be boolean.' };
    if (!doc.settings || typeof doc.settings !== 'object' || Array.isArray(doc.settings)) return { state: null, error: 'Portal state requires a settings object.' };
    err = rejectUnknownKeys(doc.settings, PORTAL_SETTINGS_KEYS, 'settings');
    if (err) return { state: null, error: err };
    if (!doc.answers || typeof doc.answers !== 'object' || Array.isArray(doc.answers)) return { state: null, error: 'Portal state requires an answers object.' };
    err = rejectUnknownKeys(doc.answers, PORTAL_ANSWERS_KEYS, 'answers');
    if (err) return { state: null, error: err };
    if (!doc.notes || typeof doc.notes !== 'object' || Array.isArray(doc.notes)) return { state: null, error: 'Portal state requires a notes object.' };
    err = rejectUnknownKeys(doc.notes, PORTAL_NOTES_KEYS, 'notes');
    if (err) return { state: null, error: err };

    for (const sk of ['collect', 'facts', 'analyze']) {
      if (doc[sk] !== undefined && doc[sk] !== null) {
        if (typeof doc[sk] !== 'object' || Array.isArray(doc[sk])) return { state: null, error: `${sk} must be an object or null.` };
        err = rejectUnknownKeys(doc[sk], PORTAL_STATELINE_KEYS, sk);
        if (err) return { state: null, error: err };
        if (!STAGES.includes(doc[sk].stage) || !STATUSES.includes(doc[sk].status)) return { state: null, error: `${sk} has invalid stage or status.` };
      }
    }

    if (doc.review !== undefined && doc.review !== null) {
      if (typeof doc.review !== 'object' || Array.isArray(doc.review)) return { state: null, error: 'review must be an object or null.' };
      err = rejectUnknownKeys(doc.review, PORTAL_REVIEW_KEYS, 'review');
      if (err) return { state: null, error: err };
      if (doc.review.assessment !== undefined && doc.review.assessment !== null) {
        if (typeof doc.review.assessment !== 'object' || Array.isArray(doc.review.assessment)) return { state: null, error: 'review.assessment must be an object or null.' };
        err = rejectUnknownKeys(doc.review.assessment, PORTAL_ASSESSMENT_KEYS, 'review.assessment');
        if (err) return { state: null, error: err };
        if (Array.isArray(doc.review.assessment.results)) {
          for (const res of doc.review.assessment.results) {
            if (!res || typeof res !== 'object' || Array.isArray(res)) return { state: null, error: 'review.assessment.results entry must be an object.' };
            err = rejectUnknownKeys(res, PORTAL_ASSESSMENT_RES_KEYS, 'review.assessment.results[]');
            if (err) return { state: null, error: err };
          }
        }
      }
      if (doc.review.rows !== undefined) {
        if (!Array.isArray(doc.review.rows)) return { state: null, error: 'review.rows must be an array.' };
        for (const row of doc.review.rows) {
          if (!row || typeof row !== 'object' || Array.isArray(row)) return { state: null, error: 'review.rows entry must be an object.' };
          err = rejectUnknownKeys(row, PORTAL_REVIEW_ROW_KEYS, 'review.rows[]');
          if (err) return { state: null, error: err };
          if (row.disposition && (!Object.hasOwn(REASONS, row.disposition) || (row.reason && !REASONS[row.disposition].includes(row.reason)))) {
            return { state: null, error: 'review.rows contains an invalid disposition or reason.' };
          }
        }
      }
      if (doc.review.notes !== undefined) {
        if (!doc.review.notes || typeof doc.review.notes !== 'object' || Array.isArray(doc.review.notes)) return { state: null, error: 'review.notes must be an object.' };
        for (const nk of Object.getOwnPropertyNames(doc.review.notes)) {
          if (!CHECK_RE.test(nk) || typeof doc.review.notes[nk] !== 'string') return { state: null, error: `review.notes has invalid check key "${nk}".` };
        }
      }
    }

    if (doc.plan !== undefined && doc.plan !== null) {
      if (typeof doc.plan !== 'object' || Array.isArray(doc.plan)) return { state: null, error: 'plan must be an object or null.' };
      err = rejectUnknownKeys(doc.plan, PORTAL_PLAN_KEYS, 'plan');
      if (err) return { state: null, error: err };
    }

    err = checkNoRawSecretsDeep(doc);
    if (err) return { state: null, error: err };

    return {
      state: {
        step: doc.step,
        settings: doc.settings,
        collect: doc.collect || null,
        facts: doc.facts || null,
        analyze: doc.analyze || null,
        answers: doc.answers,
        notes: doc.notes,
        intakeBuilt: doc.intakeBuilt,
        ...(doc.review ? { review: doc.review } : {}),
        ...(doc.plan ? { plan: doc.plan } : {})
      },
      error: ''
    };
  }

  return {
    STAGES, PLANES, PLANE_LABELS, PLANE_SCOPES, CLOUDS, COMPLIANCE_PROFILES, HUBS, IDENTITY, DAYS, TOPICS,
    APPROVED_REPOS, PORTAL_STATE_MAX_BYTES, STATUS_MAX_BYTES, MAX_JSON_DEPTH,
    LINECHECK_SYMPTOMS, LINECHECK_SYMPTOM_MAP, REPORTED_SYMPTOMS, NETWORK_KINDS, SAMPLE_BANDS,
    sampleBand, parseLinecheckExport, summarizeLinecheckExports, correlateSentimentWithAssessment,
    parseStateLines, latestStates, summarizeCollect, summarizeAnalyze,
    maskSensitiveText, parseSafeJson, assertSafeJsonStructure,
    setSource, repoWebUrl, psQuote, nameList, planeArg, collectCommand, analyzeCommand, readerCommand,
    regionList, buildIntake, intakeCommand, notesMarkdown,
    REASONS, REASON_LABELS, NA_REASONS, NA_REASON_LABELS, INPUT_PROVENANCES, PROVENANCE_LABELS,
    summarizeDesignAnalysis, shouldHideFindingRow,
    sha256PureHex, sha256Hex, parseAssessment, checkTitle, startReview, buildReview, reviewCommand,
    reviewText, titleOf, buildPlan, planMarkdown, planCommand, CODE_SHORT, skippedWhy,
    buildAsIsDiagramModel, buildAsIsMermaid, buildAsIsDrawio, buildAsIsSvg,
    reportOptions, buildReport, reportSummary,
    exportPortalState, importPortalState,
    PLATFORMS, PLACES, validRunIn, isDefaultRunIn, scriptsIn, support, forRunIn
  };
});

