/* Page controller for site/deploy/index.html (ADR 0064).
 * Pure client-side logic with zero network calls, zero innerHTML sinks, and in-memory state only for
 * pasted outputs, imports, and resource IDs. localStorage holds ONLY non-sensitive UI preferences.
 * Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
 */
(function () {
  'use strict';

  const D = window.AvdOpsDeployCore;
  const DATA = window.AvdOpsDeployData || { snapshot: { ref: '', templates: {} }, retailPrices: { items: [] } };
  const ENGINE = window.AvdOpsEngine;
  const THEME = window.AvdOpsDeployTheme;

  if (!D || !ENGINE) return;

  const RUNIN_PREF_KEY = 'avd-ops-deploy-runin';
  const LEGACY_PORTAL_URL = 'https://avd-ops.github.io/avd-landing-zone/portal/';

  const STEPS = [
    { id: 0, phase: 'Plan', label: 'Intake' },
    { id: 1, phase: 'Plan', label: 'Path & identity' },
    { id: 2, phase: 'Plan', label: 'Sizing & preflight' },
    { id: 3, phase: 'Deploy', label: 'Networking' },
    { id: 4, phase: 'Deploy', label: 'Shared services' },
    { id: 5, phase: 'Deploy', label: 'Host pool' },
    { id: 6, phase: 'Use', label: 'Verify & handoff' },
    { id: 7, phase: 'Close', label: 'Teardown' },
  ];

  const PHASES = ['Plan', 'Deploy', 'Use', 'Close'];

  const RUNIN_LABELS = {
    'cloudshell-pwsh': 'Cloud Shell, PowerShell',
    'cloudshell-bash': 'Cloud Shell, Bash',
    windows: 'Windows, local pwsh 7',
    macos: 'macOS, local pwsh 7',
  };

  function defaultRunIn() {
    try {
      const raw = localStorage.getItem(RUNIN_PREF_KEY);
      if (raw === 'cloudshell-bash') return { where: 'cloudshell', shell: 'bash' };
      if (raw === 'windows') return { where: 'windows', shell: 'pwsh' };
      if (raw === 'macos') return { where: 'macos', shell: 'pwsh' };
    } catch (e) { /* storage blocked */ }
    return { where: 'cloudshell', shell: 'pwsh' };
  }

  function saveRunIn(runIn) {
    try {
      const key = ENGINE.runin.platformKey(runIn);
      localStorage.setItem(RUNIN_PREF_KEY, key);
    } catch (e) { /* storage blocked */ }
  }

  function initialDeadlineIso() {
    const d = new Date(Date.now() + 24 * 3600 * 1000);
    return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  }

  // Strictly in-memory state for all IDs, outputs, imports, and ceilings.
  function createInitialState() {
    return {
      step: 0,
      maxReached: 2,
      runIn: defaultRunIn(),
      headlessDeviceCode: false,
      intake: null,
      cafOrgBinding: null,
      cafStampBinding: null,
      config: {
        hostPlacement: 'azure',
        connectivity: 'connected',
        profileStorageType: '',
        path: 'standard',
        cloud: 'commercial',
        identitySolution: 'EntraKerberos-CloudOnly',
        vnetMode: 'new',
        existingVnetResourceId: '',
        virtualMachineSubnetResourceId: '',
        imageSource: 'marketplace',
        keyManagementDisks: 'PlatformManaged',
        isLab: true,
        reuseExistingKeyVault: false,
        subscriptionId: '',
        tenantId: '',
        approvedSubscriptionsText: '',
        location: 'eastus2',
        labRunId: 'lab-001',
        identifier: 'avdlab',
        virtualMachineNamePrefix: 'avdl',
        virtualMachineSize: 'Standard_D4ads_v5',
        sessionHostCount: 1,
        storageBackend: 'azureFiles',
        teardownDeadlineUtc: initialDeadlineIso(),
        autoShutdownUtc: '22:00',
        enableMonitoring: true,
        deployFSLogixStorage: true,
        hsmRetentionDays: 90,
        defaultRouting: 'nat',
        nvaIpAddress: '',
        skipSharedServices: false,
        enableHelperVm: false,
        domainJoinOperations: false,
        appGroupSecurityGroupsText: '',
        useKeyVaultLookup: false,
        keyVaultName: '',
        kvAdminUserSecret: '',
        kvAdminPassSecret: '',
        localParamNetworking: './networking.parameters.json',
        localParamHostpool: './hostpool.parameters.json',
        exportMode: 'public-redacted',
        externalAttachEligible: false,
        discardLastCopy: false,
        teardownExecute: false,
        whatIf3: true,
        whatIf4: true,
        whatIf5: true,
        informedConsentChecked: false,
        cafWorkload: '',
        cafEnv: '',
        cafDelimiter: '__unset__',
        cafRequiredTagKeysText: '',
        cafTagsText: '',
        cafRgOverridesText: '',
        monitoringSubscriptionId: '',
        privateDnsZonesSubscriptionId: '',
        readOnlyPlatformSubscriptionsText: '',
        auditRetentionDays: '',
        estimatedMonthlyIngestionGb: '',
      },
      unknownCeilings: {},
      stageStates: {
        predeploy: null,
        networking: null,
        sharedServices: null,
        deploy: null,
        cleanup: null,
      },
      outputs: D.normalizeOutputs({}),
    };
  }

  let state = createInitialState();

  function $(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function makeEl(tag, attrs, text) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        if (attrs[k] === false || attrs[k] === null || attrs[k] === undefined) continue;
        if (attrs[k] === true) el.setAttribute(k, '');
        else el.setAttribute(k, String(attrs[k]));
      }
    }
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function getApprovedSubscriptions() {
    const raw = (state.config.approvedSubscriptionsText || '')
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (raw.length > 0) return raw;
    if (state.config.subscriptionId && D.PATTERNS.guid.test(state.config.subscriptionId.trim())) {
      return [state.config.subscriptionId.trim()];
    }
    return [];
  }

  function parseKeyValueMap(rawText, label) {
    const t = String(rawText || '').trim();
    if (!t) return null;
    if (t.startsWith('{')) {
      const parsed = D.parseJsonSafe(t);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`${label} JSON must be an object.`);
      }
      return parsed;
    }
    const out = {};
    for (const rawLine of t.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const eq = line.indexOf('=');
      if (eq <= 0) {
        throw new Error(`Invalid ${label} line "${line}"; expected key=value per line or JSON object.`);
      }
      out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
    }
    return Object.keys(out).length > 0 ? out : null;
  }

  function parseReqTagList(rawText) {
    return String(rawText || '')
      .split(/[,\r\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function buildCoreConfig() {
    const c = state.config;
    const approved = getApprovedSubscriptions();
    const storageBackend = c.storageBackend === 'azurefiles' ? 'azureFiles' : c.storageBackend;
    const base = {
      hostPlacement: c.hostPlacement || 'azure',
      connectivity: c.connectivity || 'connected',
      ...(c.profileStorageType ? { profileStorageType: c.profileStorageType } : {}),
      path: c.path,
      cloud: c.cloud,
      identitySolution: c.identitySolution,
      location: c.location.trim() || (c.cloud === 'usgov' ? 'usgovvirginia' : 'eastus2'),
      subscriptionId: c.subscriptionId.trim(),
      tenantId: c.tenantId.trim(),
      approvedSubscriptions: approved,
      labRunId: c.labRunId.trim() || 'lab-001',
      identifier: c.identifier.trim() || 'avdlab',
      virtualMachineNamePrefix: c.virtualMachineNamePrefix.trim() || 'avdl',
      virtualMachineSize: c.virtualMachineSize,
      sessionHostCount: Math.max(1, parseInt(c.sessionHostCount, 10) || 1),
      storageBackend,
      teardownDeadlineUtc: c.teardownDeadlineUtc.trim() || initialDeadlineIso(),
      autoShutdownUtc: c.autoShutdownUtc,
      enableMonitoring: Boolean(c.enableMonitoring),
      deployFSLogixStorage: Boolean(c.deployFSLogixStorage),
      keyManagementDisks: c.keyManagementDisks,
      hsmRetentionDays: Math.max(7, Math.min(90, parseInt(c.hsmRetentionDays, 10) || 90)),
      isLab: Boolean(c.isLab),
      reuseExistingKeyVault: Boolean(c.reuseExistingKeyVault),
      keyVaultEnablePurgeProtection: c.isLab && !c.reuseExistingKeyVault ? false : true,
      vnetMode: c.vnetMode,
      existingVnetResourceId: c.vnetMode === 'existing' ? c.existingVnetResourceId.trim() : '',
      skipSharedServices: Boolean(c.skipSharedServices),
      defaultRouting: c.defaultRouting,
      ...(c.defaultRouting === 'nva' && c.nvaIpAddress.trim() ? { nvaIpAddress: c.nvaIpAddress.trim() } : {}),
      enableHelperVm: Boolean(c.enableHelperVm),
      domainJoinOperations: Boolean(c.domainJoinOperations),
      virtualMachineSubnetResourceId: (c.vnetMode === 'existing' ? c.virtualMachineSubnetResourceId.trim() : '') || (state.outputs.subnetResourceIds && state.outputs.subnetResourceIds[0]) || '',
      appGroupSecurityGroups: (c.appGroupSecurityGroupsText || '').split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean),
      federalAvdRef: (DATA.snapshot && DATA.snapshot.ref) || D.PINNED_SHA,
      externalAttachEligible: c.isLab && c.externalAttachEligible,
      unknownCeilings: state.unknownCeilings,
      useKeyVaultLookup: Boolean(c.useKeyVaultLookup),
      keyVaultName: c.keyVaultName.trim(),
      kvAdminUserSecret: c.kvAdminUserSecret.trim(),
      kvAdminPassSecret: c.kvAdminPassSecret.trim(),
    };

    const merged = (state.cafOrgBinding || state.cafStampBinding)
      ? D.mergeCafBindings(state.cafOrgBinding, state.cafStampBinding, base)
      : base;

    const hasWorkload = Boolean(c.cafWorkload && c.cafWorkload.trim());
    const hasEnv = Boolean(c.cafEnv && c.cafEnv.trim());
    const hasDelim = c.cafDelimiter !== undefined && c.cafDelimiter !== '__unset__';
    if (hasWorkload || hasEnv || hasDelim) {
      const nc = { ...(merged.namingConvention || {}) };
      if (hasWorkload) nc.workload = c.cafWorkload.trim();
      if (hasEnv) nc.environment = c.cafEnv.trim();
      if (hasDelim) nc.delimiter = c.cafDelimiter;
      if (!nc.components) nc.components = ['resourceType', 'workload', 'purpose', 'location'];
      merged.namingConvention = nc;
    }

    const reqTags = parseReqTagList(c.cafRequiredTagKeysText);
    if (reqTags.length > 0) merged.requiredTagKeys = reqTags;

    const parsedTags = parseKeyValueMap(c.cafTagsText, 'tags');
    if (parsedTags) merged.tags = parsedTags;

    const parsedRg = parseKeyValueMap(c.cafRgOverridesText, 'resourceGroupOverrides');
    if (parsedRg) merged.resourceGroupOverrides = parsedRg;

    if (merged.isLab && merged.resourceGroupOverrides && merged.resourceGroupOverrides.consolidatedResourceGroupName) {
      throw new Error('caf-rg-lab-ban: resourceGroupOverrides.consolidatedResourceGroupName is forbidden when isLab is true.');
    }

    if (c.monitoringSubscriptionId && c.monitoringSubscriptionId.trim()) {
      merged.monitoringSubscriptionId = c.monitoringSubscriptionId.trim();
    }
    if (c.privateDnsZonesSubscriptionId && c.privateDnsZonesSubscriptionId.trim()) {
      merged.privateDnsZonesSubscriptionId = c.privateDnsZonesSubscriptionId.trim();
    }
    const roSubs = (c.readOnlyPlatformSubscriptionsText || '')
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (roSubs.length > 0) merged.readOnlyPlatformSubscriptions = roSubs;

    if (c.auditRetentionDays !== '' && c.auditRetentionDays !== null && c.auditRetentionDays !== undefined) {
      merged.auditRetentionDays = Number(c.auditRetentionDays);
    }
    if (c.estimatedMonthlyIngestionGb !== '' && c.estimatedMonthlyIngestionGb !== null && c.estimatedMonthlyIngestionGb !== undefined) {
      merged.estimatedMonthlyIngestionGb = Number(c.estimatedMonthlyIngestionGb);
    }
    return merged;
  }

  function hasValidSubAndTenant() {
    return D.PATTERNS.guid.test(state.config.subscriptionId.trim()) && D.PATTERNS.guid.test(state.config.tenantId.trim());
  }

  function isStepSkipped(stepId) {
    if (stepId === 3) return state.config.path === 'poc' || state.config.vnetMode === 'existing';
    if (stepId === 4) return state.config.path === 'poc' || state.config.skipSharedServices;
    return false;
  }

  function getEstimate() {
    const cfg = buildCoreConfig();
    return D.estimateCost(cfg, DATA.retailPrices, {
      unknownCeilings: state.unknownCeilings,
      informedConsentChecked: state.config.informedConsentChecked,
      retryBufferUsd: 5,
    });
  }

  function isPreflightReady() {
    const st = state.stageStates.predeploy;
    if (!st || st.status !== 'ready') return false;
    return true;
  }

  function isByoPlacement() {
    return ['azure-local', 'avd-hybrid', 'mixed'].includes(state.config.hostPlacement);
  }

  function canUnlockDeploy() {
    if (isByoPlacement()) return false;
    try {
      return getEstimate().canProceed && isPreflightReady();
    } catch (err) {
      return false;
    }
  }

  // Show public-host warning on all non-loopback and non-file: origins.
  function updatePublicHostBanner() {
    const banner = $('public-host-banner');
    if (!banner) return;
    const proto = window.location.protocol;
    const host = window.location.hostname;
    const isLocal = proto === 'file:' || host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    banner.classList.toggle('hidden', isLocal);
  }

  function renderByoHandoff() {
    const panel = $('byo-handoff-panel');
    if (!panel) return;
    const byo = isByoPlacement();
    panel.classList.toggle('hidden', !byo);
    if (!byo) return;

    const l3Err = $('byo-l3-error');
    const preview = $('byo-handoff-preview');
    const dlBtn = $('dl-byo-handoff');
    const pill = $('byo-placement-pill');
    const reasonEl = $('byo-reason-text');
    const billingUl = $('byo-billing-list');
    const teardownUl = $('byo-teardown-list');
    const arcUl = $('byo-arc-checklist');
    const linksUl = $('byo-learn-links');

    try {
      const handoff = D.buildByoDeployerHandoff({
        hostPlacement: state.config.hostPlacement,
        cloud: state.config.cloud,
        connectivity: state.config.connectivity,
        profileStorageType: state.config.profileStorageType || (state.config.storageBackend === 'azurefiles' ? 'azure-files' : (state.config.storageBackend === 'azureFiles' ? 'azure-files' : state.config.storageBackend)),
      }, state.intake);
      if (l3Err) {
        l3Err.textContent = '';
        l3Err.classList.add('hidden');
      }
      if (dlBtn) dlBtn.disabled = false;
      if (pill) pill.textContent = `${handoff.hostPlacement} (${handoff.deployerContract})`;
      if (reasonEl) reasonEl.textContent = handoff.reason;
      if (preview) preview.textContent = JSON.stringify(handoff, null, 2);

      if (billingUl) {
        clearEl(billingUl);
        for (const b of handoff.billingDisclosures) {
          billingUl.appendChild(makeEl('li', null, `[${b.area} | pricingStatus=${b.pricingStatus}] ${b.note}`));
        }
      }
      if (teardownUl) {
        clearEl(teardownUl);
        for (const t of handoff.teardownDisclosures) {
          teardownUl.appendChild(makeEl('li', null, `${t.item}: ${t.detail}`));
        }
      }
      if (arcUl) {
        clearEl(arcUl);
        for (const s of handoff.arcOnboardingChecklist) {
          arcUl.appendChild(makeEl('li', null, `[${s.plane}] ${s.step}`));
        }
      }
      if (linksUl) {
        clearEl(linksUl);
        const allowed = new Set(Array.isArray(D.LEARN_LINKS) ? D.LEARN_LINKS : []);
        for (const url of handoff.learnLinks) {
          if (!allowed.has(url) || !String(url).startsWith('https://learn.microsoft.com/')) continue;
          const li = makeEl('li');
          const a = document.createElement('a');
          a.setAttribute('href', url);
          a.setAttribute('target', '_blank');
          a.setAttribute('rel', 'noopener noreferrer');
          a.textContent = url;
          li.appendChild(a);
          linksUl.appendChild(li);
        }
      }
    } catch (err) {
      if (l3Err) {
        clearEl(l3Err);
        l3Err.appendChild(makeEl('p', null, err.message));
        l3Err.classList.remove('hidden');
      }
      if (dlBtn) dlBtn.disabled = true;
      if (preview) preview.textContent = `Blocked: ${err.message}`;
    }
  }

  function syncMatrixControls() {
    if ($('cfg-host-placement')) $('cfg-host-placement').value = state.config.hostPlacement || 'azure';
    if ($('dl-cli-config')) $('dl-cli-config').disabled = isByoPlacement();
    renderByoHandoff();
    const path = state.config.path;
    const mat = D.PATH_MATRIX[path];
    const cloudSel = $('cfg-cloud');
    const idSel = $('cfg-identity');
    const vnetSel = $('cfg-vnet-mode');
    const diskSel = $('cfg-disk-keys');

    // Enforce cloud availability
    for (const opt of cloudSel.options) {
      opt.disabled = !mat.clouds.includes(opt.value);
    }
    if (!mat.clouds.includes(state.config.cloud)) {
      state.config.cloud = mat.clouds[0];
    }
    cloudSel.value = state.config.cloud;

    // Enforce identity availability
    for (const opt of idSel.options) {
      opt.disabled = !mat.identitySolutions.includes(opt.value);
    }
    if (!mat.identitySolutions.includes(state.config.identitySolution)) {
      state.config.identitySolution = mat.identitySolutions[0];
    }
    idSel.value = state.config.identitySolution;

    // PoC skips networking & shared services
    const isPoc = path === 'poc';
    vnetSel.disabled = isPoc;
    if (isPoc) vnetSel.value = 'new';
    $('poc-note').classList.toggle('hidden', !isPoc);

    // Existing VNet inputs
    const isExistingVnet = !isPoc && state.config.vnetMode === 'existing';
    $('existing-vnet-wrap').classList.toggle('hidden', !isExistingVnet);
    $('subnet-id-wrap').classList.toggle('hidden', !isExistingVnet);
    $('appgroups-wrap').classList.toggle('hidden', !isPoc);

    // Automated defaults & HSM warning
    if (state.config.storageBackend === 'azurefiles') {
      state.config.storageBackend = 'azureFiles';
    }
    $('cfg-storage').value = state.config.storageBackend;
    if (path === 'automated') {
      state.config.keyManagementDisks = 'CustomerManagedHSM';
    }
    const pmDiskOpt = diskSel.querySelector('option[value="PlatformManaged"]');
    if (pmDiskOpt) {
      pmDiskOpt.disabled = (path === 'automated');
    }
    const showHsm = state.config.keyManagementDisks === 'CustomerManagedHSM';
    diskSel.value = state.config.keyManagementDisks;
    $('hsm-warning').classList.toggle('hidden', !showHsm);
    $('hsm-days-wrap').classList.toggle('hidden', !showHsm);

    // Step 3/4 skipped states & NVA IP field
    const s3Skip = isStepSkipped(3);
    $('s3-skipped').classList.toggle('hidden', !s3Skip);
    $('s3-active').classList.toggle('hidden', s3Skip);
    const nvaWrap = $('nva-ip-wrap');
    if (nvaWrap) {
      nvaWrap.classList.toggle('hidden', s3Skip || state.config.defaultRouting !== 'nva');
    }
    if (s3Skip) {
      $('s3-skipped-text').textContent = isPoc
        ? 'Networking is built into hostpoolPoc.json for PoC fast-path. Press Next to continue.'
        : 'Using your existing VNet (referenced-not-owned). Step 3 is skipped and excluded from teardown.';
    }

    const s4Poc = isPoc;
    $('s4-skipped').classList.toggle('hidden', !s4Poc);
    $('s4-active').classList.toggle('hidden', s4Poc);
    $('s4-inner').classList.toggle('hidden', s4Poc || state.config.skipSharedServices);

    // Update Step 5 label & KV fields
    const tmplLabel = path === 'poc' ? 'hostpoolPoc.json' : (path === 'automated' ? 'automatedHostPool.json' : 'hostpool.json');
    $('s5-term-label').textContent = `Step 5 ${tmplLabel}`;
    $('kv-lookup-fields').classList.toggle('hidden', !state.config.useKeyVaultLookup);

    // Advisory only shown in Cloud Shell mode
    $('timeout-advisory').classList.toggle('hidden', state.runIn.where !== 'cloudshell');

    // Sync ExternalAttach toggle eligibility
    const extEl = $('cfg-ext-attach');
    extEl.disabled = !state.config.isLab;
    if (!state.config.isLab) {
      state.config.externalAttachEligible = false;
      extEl.checked = false;
    }

    // Update Run-in labels across all steps
    const rKey = ENGINE.runin.platformKey(state.runIn);
    const labelText = RUNIN_LABELS[rKey] || 'Cloud Shell, PowerShell';
    document.querySelectorAll('.runin-label').forEach((el) => { el.textContent = labelText; });
    document.querySelectorAll('.term[data-shell]').forEach((el) => {
      el.setAttribute('data-shell', state.runIn.shell === 'bash' ? 'bash' : 'pwsh');
    });
  }

  function renderProgress() {
    const list = $('steps');
    const bar = $('steps-bar');
    clearEl(list);
    clearEl(bar);

    for (const s of STEPS) {
      const li = makeEl('li', { class: s.id === state.step ? 'current' : (s.id < state.step ? 'done' : '') }, s.label);
      list.appendChild(li);
    }

    const deployUnlocked = canUnlockDeploy();
    for (const phaseName of PHASES) {
      const pSteps = STEPS.filter((s) => s.phase === phaseName);
      const isNow = pSteps.some((s) => s.id === state.step);
      const pli = makeEl('li', {
        class: isNow ? 'phase now' : 'phase',
        'data-steps': String(pSteps.length),
      });
      pli.appendChild(makeEl('span', { class: 'phase-name' }, phaseName));
      const segs = makeEl('div', { class: 'segs' });
      for (const s of pSteps) {
        const locked = s.id >= 3 && s.id <= 5 && !deployUnlocked && s.id > state.maxReached;
        const cls = s.id === state.step ? 'seg current' : (s.id < state.step ? 'seg done' : 'seg');
        const btn = makeEl('button', {
          type: 'button',
          class: cls,
          title: `Step ${s.id}: ${s.label}${isStepSkipped(s.id) ? ' (skipped)' : ''}`,
          'aria-label': `Step ${s.id}: ${s.label}`,
          disabled: locked,
        });
        if (s.id === state.step) btn.setAttribute('aria-current', 'step');
        btn.addEventListener('click', () => goToStep(s.id));
        segs.appendChild(btn);
      }
      pli.appendChild(segs);
      bar.appendChild(pli);
    }
  }

  function renderCost() {
    const cafErrEl = $('caf-config-error');
    const gate = $('spend-gate-status');
    const tbody = $('cost-rows');
    const warnBox = $('cost-warnings');
    let est;
    try {
      est = getEstimate();
      if (cafErrEl) cafErrEl.textContent = '';
    } catch (err) {
      if (cafErrEl) cafErrEl.textContent = err.message;
      clearEl(tbody);
      clearEl(warnBox);
      const box = makeEl('div', { class: 'callout danger' });
      box.appendChild(makeEl('p', null, err.message));
      warnBox.appendChild(box);
      gate.textContent = `Blocked: ${err.message}`;
      return;
    }

    const pill = $('cost-snapshot-pill');
    pill.textContent = est.staleWarning ? `Snapshot stale (${est.ageDays}d old)` : `Snapshot ${est.pricedAtUtc.slice(0, 10)} (${est.ageDays}d old)`;
    pill.className = est.staleWarning ? 'pill warn-pill' : 'pill good';

    const horizonLabel = est.horizonHours ? `${est.horizonHours}-hour` : `${est.horizonDays}-day`;
    $('cost-stale-note').textContent = est.staleWarning
      ? `Warning: pinned retail snapshot is ${est.ageDays} days old (warning threshold: 30 days). Verify live Azure rates before deploying (${est.schema}, ${horizonLabel} horizon; digest computed by CLI harness).`
      : `Priced from offline retail snapshot (${est.currency}, ${est.cloud}/${est.region}, ${est.schema}, ${horizonLabel} horizon; estimateDigest: null in browser preview). Zero runtime pricing fetches under connect-src 'none'.`;
    $('cost-priced').textContent = `$${est.pricedMonthlyUsd.toFixed(2)}`;
    $('cost-overrun').textContent = `$${est.maxCleanupOverrunUsd.toFixed(2)}`;
    $('cost-total').textContent = `$${est.totalCeilingUsd.toFixed(2)}`;
    $('cost-disclaimer').textContent = est.disclaimer;

    clearEl(tbody);
    for (const line of est.lines) {
      const tr = makeEl('tr');
      tr.appendChild(makeEl('td', { class: 'mono' }, line.key));
      tr.appendChild(makeEl('td', null, line.category));
      tr.appendChild(makeEl('td', null, `${line.qty} x ${line.unit}`));
      tr.appendChild(makeEl('td', { class: 'num' }, line.monthlyUsd === null ? 'unknown' : `$${line.monthlyUsd.toFixed(2)}`));
      const tdStatus = makeEl('td');
      if (line.status === 'unknown') {
        const currentVal = state.unknownCeilings[line.key] || '';
        const wrap = makeEl('div', { class: 'actions' });
        wrap.appendChild(makeEl('span', { class: 'pill warn-pill' }, 'unknown'));
        const inp = makeEl('input', {
          type: 'number',
          min: '1',
          step: '1',
          class: 'ceiling-input',
          placeholder: 'USD/mo',
          'aria-label': `Defensible monthly USD ceiling for ${line.key}`,
          value: currentVal,
        });
        inp.addEventListener('change', (e) => {
          const v = Number(e.target.value);
          if (v > 0) state.unknownCeilings[line.key] = v;
          else delete state.unknownCeilings[line.key];
          renderCost();
          renderProgress();
          updateNavButtons();
        });
        wrap.appendChild(inp);
        tdStatus.appendChild(wrap);
        if (line.note) tdStatus.appendChild(makeEl('small', { class: 'muted' }, line.note));
      } else {
        tdStatus.appendChild(makeEl('span', { class: 'pill good' }, 'priced'));
        if (line.note) tdStatus.appendChild(makeEl('small', { class: 'muted' }, ` ${line.note}`));
      }
      tr.appendChild(tdStatus);
      tbody.appendChild(tr);
    }

    clearEl(warnBox);
    for (const w of est.warnings) {
      const box = makeEl('div', { class: 'callout caution' });
      box.appendChild(makeEl('p', null, w));
      warnBox.appendChild(box);
    }

    if (est.unresolvedUnknowns.length > 0) {
      gate.textContent = `Blocked: enter a defensible USD/mo ceiling for ${est.unresolvedUnknowns.join(', ')} to unlock Steps 3–5.`;
    } else if (!state.config.informedConsentChecked) {
      gate.textContent = 'Blocked: check the informed-consent box above to unlock Steps 3–5.';
    } else if (!isPreflightReady()) {
      gate.textContent = 'Spend checklist complete. Run and paste a ready Step 2 preflight output below to unlock Steps 3–5.';
    } else {
      gate.textContent = 'Ready: spend checklist and Step 2 preflight passed. You can proceed to deployment.';
    }
  }

  function renderCommands() {
    let cfg;
    try {
      cfg = buildCoreConfig();
    } catch (err) {
      const msg = `Fix configuration to generate command: ${err.message}`;
      ['cmd-preflight', 'cmd-resume-3', 'cmd-resume-4', 'cmd-resume-5', 'cmd-networking', 'cmd-shared', 'cmd-hostpool', 'cmd-teardown'].forEach((id) => {
        if ($(id)) $(id).textContent = msg;
      });
      return;
    }
    const readyIds = hasValidSubAndTenant();
    const cmdOpts = (whatIf, localParamFile) => ({
      sha40: cfg.federalAvdRef,
      whatIf,
      headlessDeviceCode: state.headlessDeviceCode,
      localParamFile,
      keyVaultLookup: state.config.useKeyVaultLookup && state.config.keyVaultName.trim()
        ? {
          vaultName: state.config.keyVaultName.trim(),
          secretNames: {
            ...(state.config.kvAdminUserSecret.trim() ? { virtualMachineAdminUserName: state.config.kvAdminUserSecret.trim() } : {}),
            ...(state.config.kvAdminPassSecret.trim() ? { virtualMachineAdminPassword: state.config.kvAdminPassSecret.trim() } : {}),
          },
        }
        : undefined,
    });

    // Step 2 preflight
    if (!readyIds) {
      $('cmd-preflight').textContent = 'Enter a valid target subscription ID and tenant ID above to generate the preflight command.';
    } else {
      try {
        $('cmd-preflight').textContent = D.buildPreflightCommand(cfg, state.runIn, cmdOpts(false));
      } catch (err) {
        $('cmd-preflight').textContent = `Fix configuration to generate command: ${err.message}`;
      }
    }

    // Resume commands (Steps 3, 4, 5)
    const resumeText = readyIds && cfg.approvedSubscriptions.length > 0
      ? safeBuild(() => D.buildResumeCommand(cfg, state.runIn, cmdOpts(false)))
      : 'Enter a valid subscription ID and tenant ID in Step 2 to generate the ARM resume check.';
    ['cmd-resume-3', 'cmd-resume-4', 'cmd-resume-5'].forEach((id) => { $(id).textContent = resumeText; });

    // Step 3 networking
    if (!readyIds) {
      $('cmd-networking').textContent = 'Enter a valid subscription ID and tenant ID in Step 2 to generate the networking command.';
    } else if (!isStepSkipped(3)) {
      $('cmd-networking').textContent = safeBuild(() => {
        const params = D.buildParametersJson('networking', cfg);
        return D.buildDeployCommand('networking', cfg, params, state.runIn, cmdOpts(state.config.whatIf3, state.config.localParamNetworking));
      });
    }

    // Step 4 shared services
    if (!readyIds) {
      $('cmd-shared').textContent = 'Enter a valid subscription ID and tenant ID in Step 2 to generate the shared services command.';
    } else if (!isStepSkipped(4)) {
      $('cmd-shared').textContent = safeBuild(() => {
        const params = D.buildParametersJson('sharedServices', cfg);
        return D.buildDeployCommand('sharedServices', cfg, params, state.runIn, cmdOpts(state.config.whatIf4));
      });
    }

    // Step 5 host pool
    if (!readyIds) {
      $('cmd-hostpool').textContent = 'Enter a valid subscription ID and tenant ID in Step 2 to generate the host pool command.';
    } else {
      $('cmd-hostpool').textContent = safeBuild(() => {
        const stage = cfg.path;
        if (stage !== 'poc' && !cfg.virtualMachineSubnetResourceId) {
          throw new Error('Provide a session host subnet resource ID in Step 2 (or paste Step 3 networking output).');
        }
        const params = D.buildParametersJson(stage, cfg);
        return D.buildDeployCommand(stage, cfg, params, state.runIn, cmdOpts(state.config.whatIf5, state.config.localParamHostpool));
      });
    }

    // Step 7 teardown
    const inv = $('teardown-inventory');
    clearEl(inv);
    const items = [
      ['Approved subscriptions', cfg.approvedSubscriptions.join(', ') || '(none)'],
      ['Created resource groups', state.outputs.createdResourceGroups.join(', ') || '(none captured yet)'],
      ['Role assignment IDs', String(state.outputs.roleAssignmentIds.length)],
      ['Policy assignment IDs', String(state.outputs.policyAssignmentIds.length)],
      ['Policy definition IDs', String(state.outputs.policyDefinitionIds.length)],
      ['Pre-existing VNet (excluded)', state.config.vnetMode === 'existing' ? (state.config.existingVnetResourceId || 'referenced-not-owned') : '(none)'],
    ];
    for (const [k, v] of items) {
      const box = makeEl('div', { class: 'kv-item' });
      box.appendChild(makeEl('span', { class: 'k' }, k));
      box.appendChild(makeEl('span', { class: 'v' }, v));
      inv.appendChild(box);
    }

    if (!state.config.discardLastCopy) {
      $('cmd-teardown').textContent = 'Confirm the sole-copy backup check (-DiscardLastCopy) above to generate the teardown command.';
    } else if (!readyIds) {
      $('cmd-teardown').textContent = 'Enter a valid subscription ID and tenant ID in Step 2 to generate the teardown command.';
    } else {
      $('cmd-teardown').textContent = safeBuild(() => D.buildTeardownCommand(cfg, state.outputs, state.runIn, {
        discardLastCopy: true,
        execute: state.config.teardownExecute,
        headlessDeviceCode: state.headlessDeviceCode,
      }));
    }
  }

  function safeBuild(fn) {
    try {
      return fn();
    } catch (err) {
      return `Cannot generate command yet: ${err.message}`;
    }
  }

  function renderHandoff() {
    try {
      const cfg = buildCoreConfig();
      const ctx = buildRedactionContext();
      const handoff = D.buildHandoffExport(cfg, state.outputs, state.config.exportMode, ctx);
      $('handoff-preview').textContent = JSON.stringify(handoff, null, 2);
      $('handoff-status').textContent = handoff.exportMode === 'local-attach'
        ? 'local-attach preserves real IDs — never paste into public issues.'
        : 'public-redacted strips GUIDs, resource names, and sovereign hosts.';
    } catch (err) {
      $('handoff-preview').textContent = `Could not build handoff preview: ${err.message}`;
    }
  }

  function buildRedactionContext() {
    const c = state.config;
    const known = [];
    const prefixes = [];
    if (c.identifier) prefixes.push(c.identifier.trim());
    if (c.virtualMachineNamePrefix) prefixes.push(c.virtualMachineNamePrefix.trim());
    if (c.keyVaultName) known.push({ kind: 'name', value: c.keyVaultName.trim() });
    for (const rg of state.outputs.createdResourceGroups || []) known.push({ kind: 'name', value: rg });
    const extraTerms = ($('report-terms') ? $('report-terms').value : '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    let namingConvention;
    let resourceGroupOverrides;
    let tags;
    try {
      const cfg = buildCoreConfig();
      namingConvention = cfg.namingConvention;
      resourceGroupOverrides = cfg.resourceGroupOverrides;
      tags = cfg.tags;
    } catch (e) {
      const nc = {};
      if (c.cafWorkload && c.cafWorkload.trim()) nc.workload = c.cafWorkload.trim();
      if (c.cafEnv && c.cafEnv.trim()) nc.environment = c.cafEnv.trim();
      if (Object.keys(nc).length > 0) namingConvention = nc;
      try { tags = parseKeyValueMap(c.cafTagsText, 'tags') || undefined; } catch (ignore) { /* ignore */ }
      try { resourceGroupOverrides = parseKeyValueMap(c.cafRgOverridesText, 'resourceGroupOverrides') || undefined; } catch (ignore) { /* ignore */ }
    }
    return { known, prefixes, extraTerms, namingConvention, resourceGroupOverrides, tags };
  }

  function renderReply(elId, res) {
    const el = $(elId);
    clearEl(el);
    el.classList.remove('hidden');
    if (!res.ok) {
      el.appendChild(makeEl('p', { class: 'bl poor' }, 'Could not parse state line'));
      el.appendChild(makeEl('p', null, res.error || 'No valid AVDOPS-STATE line was found in the pasted text.'));
      if (res.fallbackHints && res.fallbackHints.length > 0) {
        const ul = makeEl('ul', { class: 'reply-list' });
        for (const h of res.fallbackHints) ul.appendChild(makeEl('li', null, `${h.code}: ${h.remediationHint}`));
        el.appendChild(ul);
      }
      if (res.parseErrors && res.parseErrors.length > 0) {
        const det = makeEl('details', { class: 'more' });
        det.appendChild(makeEl('summary', null, 'Parse error details (masked)'));
        det.appendChild(makeEl('pre', null, res.parseErrors.join('\n')));
        el.appendChild(det);
      }
      return;
    }

    const st = res.state;
    const cls = st.status === 'ready' || st.status === 'succeeded' ? 'good' : (st.status === 'whatif' || st.status === 'started' ? 'ok' : 'poor');
    el.appendChild(makeEl('p', { class: `bl ${cls}` }, `${st.stage}: ${st.status}`));
    el.appendChild(makeEl('p', null, `Pinned commit observed: ${st.templateRef}. Captured ${st.outputs.createdResourceGroups.length} resource group(s).`));
    if (st.errors.length > 0 || st.warnings.length > 0) {
      const ul = makeEl('ul', { class: 'reply-list' });
      for (const e of st.errors) ul.appendChild(makeEl('li', null, `[Error ${e.code}] ${e.message}${e.remediationHint ? ` — ${e.remediationHint}` : ''}`));
      for (const w of st.warnings) ul.appendChild(makeEl('li', null, `[Warning ${w.code}] ${w.message}${w.remediationHint ? ` — ${w.remediationHint}` : ''}`));
      el.appendChild(ul);
    }
  }

  function mergeOutputs(nextOut) {
    const uniq = (a, b) => [...new Set([...(a || []), ...(b || [])])];
    state.outputs = D.normalizeOutputs({
      hostPoolResourceId: nextOut.hostPoolResourceId || state.outputs.hostPoolResourceId,
      workspaceResourceId: nextOut.workspaceResourceId || state.outputs.workspaceResourceId,
      hostResourceGroupId: nextOut.hostResourceGroupId || state.outputs.hostResourceGroupId,
      vnetResourceId: nextOut.vnetResourceId || state.outputs.vnetResourceId,
      subnetResourceIds: uniq(state.outputs.subnetResourceIds, nextOut.subnetResourceIds),
      logAnalyticsWorkspaceResourceId: nextOut.logAnalyticsWorkspaceResourceId || state.outputs.logAnalyticsWorkspaceResourceId,
      fslogixLocalProfileStorageAccountResourceIds: uniq(state.outputs.fslogixLocalProfileStorageAccountResourceIds, nextOut.fslogixLocalProfileStorageAccountResourceIds),
      createdResourceGroups: uniq(state.outputs.createdResourceGroups, nextOut.createdResourceGroups),
      subscriptionIds: uniq(state.outputs.subscriptionIds, nextOut.subscriptionIds),
      roleAssignmentIds: uniq(state.outputs.roleAssignmentIds, nextOut.roleAssignmentIds),
      policyAssignmentIds: uniq(state.outputs.policyAssignmentIds, nextOut.policyAssignmentIds),
      policyDefinitionIds: uniq(state.outputs.policyDefinitionIds, nextOut.policyDefinitionIds),
      labRunId: nextOut.labRunId || state.outputs.labRunId,
    });
  }

  function handlePaste(textareaId, replyId, stageKey) {
    const ta = $(textareaId);
    const raw = ta.value;
    // Immediately clear paste textarea BEFORE parsing/rendering so sensitive lines do not linger in DOM.
    ta.value = '';
    const res = D.extractState(raw, { approvedSubscriptions: getApprovedSubscriptions() });
    renderReply(replyId, res);
    if (res.ok) {
      state.stageStates[stageKey] = res.state;
      mergeOutputs(res.state.outputs);
      let estimateCanProceed = false;
      try {
        estimateCanProceed = getEstimate().canProceed;
      } catch (err) {
        estimateCanProceed = false;
      }
      if (stageKey === 'predeploy' && res.state.status === 'ready' && estimateCanProceed) {
        state.maxReached = Math.max(state.maxReached, 5);
      }
      if (res.state.status === 'succeeded') {
        state.maxReached = Math.max(state.maxReached, stageKey === 'deploy' ? 7 : state.step + 1);
      }
      renderAll();
    }
  }

  function downloadJson(filename, obj) {
    const blob = new Blob([JSON.stringify(obj, null, 2) + '\n'], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = makeEl('a', { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function downloadText(filename, text, mime) {
    const blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = makeEl('a', { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function updateNavButtons() {
    $('nav-back').disabled = state.step <= 0;
    const isLast = state.step >= STEPS.length - 1;
    const blockedByStep2 = state.step === 2 && !canUnlockDeploy();
    $('nav-next').disabled = isLast || blockedByStep2;
    $('nav-next').textContent = isLast ? 'Done' : (state.step === 2 && !canUnlockDeploy() ? 'Complete gate' : 'Next');
    $('nav-where').textContent = `Step ${state.step} of ${STEPS.length - 1} · ${STEPS[state.step].label}`;
  }

  function goToStep(nextStep) {
    if (nextStep < 0 || nextStep >= STEPS.length) return;
    if (nextStep >= 3 && nextStep <= 5 && !canUnlockDeploy() && nextStep > state.maxReached) return;
    state.step = nextStep;
    state.maxReached = Math.max(state.maxReached, nextStep);
    document.querySelectorAll('.wz-stage').forEach((sec) => {
      sec.classList.toggle('hidden', Number(sec.getAttribute('data-step')) !== state.step);
    });
    renderProgress();
    updateNavButtons();
    renderCommands();
    if (state.step === 6) renderHandoff();
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  function syncFormFromState() {
    const c = state.config;
    if ($('cfg-host-placement')) $('cfg-host-placement').value = c.hostPlacement || 'azure';
    const radio = document.querySelector(`input[name="deploy-path"][value="${c.path}"]`);
    if (radio) radio.checked = true;
    $('cfg-cloud').value = c.cloud;
    $('cfg-identity').value = c.identitySolution;
    $('cfg-vnet-mode').value = c.vnetMode;
    $('cfg-existing-vnet').value = c.existingVnetResourceId;
    $('cfg-subnet-id').value = c.virtualMachineSubnetResourceId;
    $('cfg-image-source').value = c.imageSource;
    $('cfg-disk-keys').value = c.keyManagementDisks;
    $('cfg-is-lab').checked = c.isLab;
    $('cfg-reuse-kv').checked = c.reuseExistingKeyVault;
    $('cfg-sub').value = c.subscriptionId;
    $('cfg-tenant').value = c.tenantId;
    $('cfg-approved-subs').value = c.approvedSubscriptionsText;
    $('cfg-location').value = c.location;
    $('cfg-runid').value = c.labRunId;
    $('cfg-identifier').value = c.identifier;
    $('cfg-vmprefix').value = c.virtualMachineNamePrefix;
    $('cfg-vmsize').value = c.virtualMachineSize;
    $('cfg-hostcount').value = String(c.sessionHostCount);
    $('cfg-storage').value = c.storageBackend;
    $('cfg-deadline').value = c.teardownDeadlineUtc;
    $('cfg-autoshutdown').value = c.autoShutdownUtc;
    $('cfg-monitoring').checked = c.enableMonitoring;
    $('cfg-fslogix').checked = c.deployFSLogixStorage;
    $('cfg-hsm-days').value = String(c.hsmRetentionDays);
    $('cfg-routing').value = c.defaultRouting;
    if ($('cfg-nva-ip')) $('cfg-nva-ip').value = c.nvaIpAddress;
    $('cfg-skip-shared').checked = c.skipSharedServices;
    $('cfg-s4-helper').checked = c.enableHelperVm;
    $('cfg-s4-dj').checked = c.domainJoinOperations;
    $('cfg-appgroups').value = c.appGroupSecurityGroupsText;
    $('cfg-use-kv-lookup').checked = c.useKeyVaultLookup;
    $('cfg-kv-name').value = c.keyVaultName;
    $('cfg-kv-admin-user').value = c.kvAdminUserSecret;
    $('cfg-kv-admin-pass').value = c.kvAdminPassSecret;
    $('cfg-local-param-networking').value = c.localParamNetworking;
    $('cfg-local-param-hostpool').value = c.localParamHostpool;
    $('cfg-export-mode').value = c.exportMode;
    $('cfg-ext-attach').checked = c.externalAttachEligible;
    $('cfg-discard-last-copy').checked = c.discardLastCopy;
    $('cfg-teardown-execute').checked = c.teardownExecute;
    $('s3-whatif').checked = c.whatIf3;
    $('s4-whatif').checked = c.whatIf4;
    $('s5-whatif').checked = c.whatIf5;
    $('cfg-consent').checked = c.informedConsentChecked;
    $('cfg-headless-device').checked = state.headlessDeviceCode;
    if ($('cfg-caf-workload')) $('cfg-caf-workload').value = c.cafWorkload;
    if ($('cfg-caf-env')) $('cfg-caf-env').value = c.cafEnv;
    if ($('cfg-caf-delimiter')) $('cfg-caf-delimiter').value = c.cafDelimiter;
    if ($('cfg-caf-req-tags')) $('cfg-caf-req-tags').value = c.cafRequiredTagKeysText;
    if ($('cfg-caf-tags')) $('cfg-caf-tags').value = c.cafTagsText;
    if ($('cfg-rg-overrides')) $('cfg-rg-overrides').value = c.cafRgOverridesText;
    if ($('cfg-mon-sub')) $('cfg-mon-sub').value = c.monitoringSubscriptionId;
    if ($('cfg-dns-sub')) $('cfg-dns-sub').value = c.privateDnsZonesSubscriptionId;
    if ($('cfg-ro-subs')) $('cfg-ro-subs').value = c.readOnlyPlatformSubscriptionsText;
    if ($('cfg-audit-retention')) $('cfg-audit-retention').value = c.auditRetentionDays === '' ? '' : String(c.auditRetentionDays);
    if ($('cfg-ingestion-gb')) $('cfg-ingestion-gb').value = c.estimatedMonthlyIngestionGb === '' ? '' : String(c.estimatedMonthlyIngestionGb);

    const rKey = ENGINE.runin.platformKey(state.runIn);
    const runInRadio = document.querySelector(`input[name="runin"][value="${rKey}"]`);
    if (runInRadio) runInRadio.checked = true;

    if (THEME) {
      const tMode = THEME.getMode();
      const tRadio = document.querySelector(`input[name="theme-mode"][value="${tMode}"]`);
      if (tRadio) tRadio.checked = true;
      $('cfg-devmode').checked = THEME.isDev();
    }
  }

  function renderAll() {
    syncMatrixControls();
    renderProgress();
    renderCost();
    renderCommands();
    if (state.step === 6) renderHandoff();
    updateNavButtons();
  }

  function refreshReportPreview() {
    const desc = $('report-desc').value || '';
    const includeSummary = $('report-include-summary').checked;
    const summaryObj = {
      path: state.config.path,
      cloud: state.config.cloud,
      identitySolution: state.config.identitySolution,
      step: state.step,
      federalAvdRef: (DATA.snapshot && DATA.snapshot.ref) || D.PINNED_SHA,
      exportMode: 'public-redacted',
    };
    const raw = [
      desc.trim(),
      includeSummary ? `\n\n--- Step summary ---\n${JSON.stringify(summaryObj, null, 2)}` : '',
    ].join('');
    const ctx = buildRedactionContext();
    const res = D.redactForPublicReport(raw, ctx);
    $('report-preview').value = res.text;
    $('report-warnings').textContent = res.shortPrefixWarnings.length > 0
      ? `Warning: ${res.shortPrefixWarnings.join(' ')}`
      : 'Redaction complete. Review carefully before opening GitHub.';
  }

  // Modern Web Guidance: Copy button via Invoker Commands (+ fallback without double-firing)
  const copyTimers = new WeakMap();
  let lastCopyMsg = '';

  function legacyCopy(text) {
    const prev = document.activeElement;
    const field = makeEl('textarea', { readonly: '', class: 'visually-hidden' });
    field.value = text;
    document.body.appendChild(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      if (prev && prev.focus) prev.focus({ preventScroll: true });
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    if (!tip) return;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    let msg = ok ? 'Copied' : 'Copy failed';
    if (msg === lastCopyMsg) msg += '\u00A0';
    lastCopyMsg = msg;
    tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    requestAnimationFrame(() => { tip.textContent = msg; });
    copyTimers.set(button, setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      tip.textContent = '';
    }, 2000));
  }

  async function runCopy(button, target) {
    if (!target) return;
    const text = target.matches('input, textarea') ? target.value : (target.textContent || '').trim();
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error('Copy unavailable');
      }
      reportCopy(button, true);
    } catch (e) {
      if (legacyCopy(text)) reportCopy(button, true);
      else reportCopy(button, false);
    }
  }

  if ('CommandEvent' in window) {
    document.addEventListener('command', (event) => {
      if (event.command === '--copy') runCopy(event.source, event.target);
    }, true);
  } else {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const btn = event.target.closest('button[command="--copy"]');
      if (!btn) return;
      const target = document.getElementById(btn.getAttribute('commandfor'));
      if (target) runCopy(btn, target);
    });
  }

  // Fallback for dialog closedby="any" where not natively supported (Safari)
  if (typeof HTMLDialogElement !== 'undefined' && !('closedBy' in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    document.querySelectorAll('dialog[closedby="any"]').forEach((dialog) => {
      let downOut = false;
      dialog.addEventListener('pointerdown', (e) => { downOut = outside(e, dialog); });
      dialog.addEventListener('pointerup', (e) => { if (downOut && outside(e, dialog)) dialog.close(); });
    });
  }

  // Invoker fallback for declarative show-modal / close buttons when CommandEvent is absent
  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    document.addEventListener('click', (event) => {
      const btn = event.target.closest('button[command="show-modal"], button[command="close"]');
      if (!btn) return;
      const dlg = document.getElementById(btn.getAttribute('commandfor'));
      if (!dlg || typeof dlg.showModal !== 'function') return;
      if (btn.getAttribute('command') === 'show-modal' && !dlg.open) dlg.showModal();
      if (btn.getAttribute('command') === 'close' && dlg.open) dlg.close();
    });
  }

  // Accessible :user-invalid <-> aria-invalid + single polite announcer
  const announcer = $('aria-announcer');
  const flagged = new WeakSet();
  const announced = new WeakSet();
  let announceTimer = null;

  function linkError(el, shown) {
    const errId = el.dataset.error;
    if (!errId) return;
    const ids = (el.getAttribute('aria-describedby') || '').split(/\s+/).filter((id) => id && id !== errId);
    if (shown) ids.push(errId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  }

  function syncAria(el, announce) {
    if (!el || !el.matches || !el.matches('input, select, textarea')) return;
    const supportsUserInvalid = typeof CSS !== 'undefined' && CSS.supports && CSS.supports('selector(:user-invalid)');
    const invalid = supportsUserInvalid ? el.matches(':user-invalid') : (el.dataset.interacted === '1' && !el.validity.valid);
    if (invalid) {
      if (announce && !announced.has(el) && announcer) {
        const errEl = el.dataset.error ? $(el.dataset.error) : null;
        if (errEl) {
          clearTimeout(announceTimer);
          announcer.textContent = '';
          announceTimer = setTimeout(() => { announcer.textContent = errEl.textContent; }, 400);
        }
        announced.add(el);
      }
      el.setAttribute('aria-invalid', 'true');
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
      el.setAttribute('aria-invalid', 'false');
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
    }
  }

  document.querySelectorAll('input, select, textarea').forEach((el) => syncAria(el, false));
  document.addEventListener('blur', (e) => {
    if (e.target && e.target.dataset) e.target.dataset.interacted = '1';
    syncAria(e.target, true);
  }, true);
  document.addEventListener('input', (e) => {
    if (e.target && e.target.hasAttribute && e.target.hasAttribute('aria-invalid')) syncAria(e.target, false);
  });
  document.addEventListener('change', (e) => syncAria(e.target, true), true);

  function bindEvents() {
    // Header theme button
    $('header-theme-btn').addEventListener('click', () => {
      if (!THEME) return;
      const mode = THEME.toggleHeaderTheme();
      const radio = document.querySelector(`input[name="theme-mode"][value="${mode}"]`);
      if (radio) radio.checked = true;
    });

    // Open Settings shortcuts
    document.querySelectorAll('.open-settings').forEach((btn) => {
      btn.addEventListener('click', () => {
        const dlg = $('settings-dialog');
        if (dlg && !dlg.open) dlg.showModal();
      });
    });

    // One-click local pwsh switches on Step 5
    $('switch-local-pwsh').addEventListener('click', () => {
      state.runIn = { where: 'windows', shell: 'pwsh' };
      saveRunIn(state.runIn);
      syncFormFromState();
      renderAll();
    });
    $('switch-local-macos').addEventListener('click', () => {
      state.runIn = { where: 'macos', shell: 'pwsh' };
      saveRunIn(state.runIn);
      syncFormFromState();
      renderAll();
    });

    // Settings controls
    document.querySelectorAll('input[name="runin"]').forEach((r) => {
      r.addEventListener('change', (e) => {
        const v = e.target.value;
        state.runIn = v === 'cloudshell-bash'
          ? { where: 'cloudshell', shell: 'bash' }
          : (v === 'windows' ? { where: 'windows', shell: 'pwsh' } : (v === 'macos' ? { where: 'macos', shell: 'pwsh' } : { where: 'cloudshell', shell: 'pwsh' }));
        saveRunIn(state.runIn);
        renderAll();
      });
    });
    $('cfg-headless-device').addEventListener('change', (e) => {
      state.headlessDeviceCode = e.target.checked;
      renderCommands();
    });
    document.querySelectorAll('input[name="theme-mode"]').forEach((r) => {
      r.addEventListener('change', (e) => {
        if (THEME) THEME.setMode(e.target.value);
      });
    });
    $('cfg-devmode').addEventListener('change', (e) => {
      if (THEME) THEME.setDev(e.target.checked);
    });

    // Local JSON save/load/reset
    $('state-save').addEventListener('click', () => {
      downloadJson('federalavd-deploy-state.json', {
        schema: 'avdops-deploy-state/v1',
        config: state.config,
        unknownCeilings: state.unknownCeilings,
        outputs: state.outputs,
        stageStates: state.stageStates,
      });
      $('state-status').textContent = 'State saved locally.';
    });
    $('state-load-file').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = '';
      if (!file) return;
      try {
        const parsed = D.parseJsonSafe(await file.text());
        if (parsed.schema !== 'avdops-deploy-state/v1') throw new Error('Unexpected state schema.');
        if (parsed.config && typeof parsed.config === 'object') {
          Object.assign(state.config, parsed.config);
          if (state.config.storageBackend === 'azurefiles') state.config.storageBackend = 'azureFiles';
        }
        if (parsed.unknownCeilings && typeof parsed.unknownCeilings === 'object') state.unknownCeilings = parsed.unknownCeilings;
        if (parsed.outputs) state.outputs = D.normalizeOutputs(parsed.outputs);
        if (parsed.stageStates && typeof parsed.stageStates === 'object') Object.assign(state.stageStates, parsed.stageStates);
        syncFormFromState();
        renderAll();
        $('state-status').textContent = 'State loaded into memory.';
      } catch (err) {
        $('state-status').textContent = `Load failed: ${err.message}`;
      }
    });
    $('state-reset').addEventListener('click', () => {
      state = createInitialState();
      syncFormFromState();
      goToStep(0);
      renderAll();
      $('state-status').textContent = 'In-memory state cleared.';
    });

    // Step 0 intake upload
    const handleIntakeFile = async (file) => {
      $('intake-error').textContent = '';
      if (!file) return;
      try {
        const text = await file.text();
        const hints = D.parseIntake(text);
        state.intake = hints;
        if (hints.hostPlacement) state.config.hostPlacement = hints.hostPlacement;
        else state.config.hostPlacement = 'azure';
        if (hints.connectivity) state.config.connectivity = hints.connectivity;
        else state.config.connectivity = 'connected';
        if (hints.profileStorageType) state.config.profileStorageType = hints.profileStorageType;
        if (hints.cloud) state.config.cloud = hints.cloud;
        if (hints.path) state.config.path = hints.path;
        if (hints.identitySolution) state.config.identitySolution = hints.identitySolution;
        if (hints.location) state.config.location = hints.location;
        if (hints.existingVnetResourceId) {
          state.config.vnetMode = 'existing';
          state.config.existingVnetResourceId = hints.existingVnetResourceId;
        }
        if (hints.virtualMachineSize) state.config.virtualMachineSize = hints.virtualMachineSize;
        if (hints.sessionHostCount) state.config.sessionHostCount = hints.sessionHostCount;
        $('intake-file-name').textContent = `${file.name} (${file.size} bytes)`;
        const kv = $('intake-kv');
        clearEl(kv);
        const entries = Object.entries(hints);
        if (entries.length === 0) {
          kv.appendChild(makeEl('p', { class: 'muted' }, 'Valid JSON read, but no recognized intake hint fields matched.'));
        } else {
          for (const [k, v] of entries) {
            const box = makeEl('div', { class: 'kv-item' });
            box.appendChild(makeEl('span', { class: 'k' }, k));
            box.appendChild(makeEl('span', { class: 'v' }, String(v)));
            kv.appendChild(box);
          }
        }
        $('intake-preview').classList.remove('hidden');
        syncFormFromState();
        renderAll();
      } catch (err) {
        $('intake-error').textContent = `Rejected intake file: ${err.message}`;
      }
    };
    $('intake-file').addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      e.target.value = '';
      return handleIntakeFile(f);
    });
    $('intake-clear').addEventListener('click', () => {
      state.intake = null;
      $('intake-file-name').textContent = '';
      $('intake-preview').classList.add('hidden');
    });

    // Step 0 C37 CAF bindings (in-memory only)
    const renderCafPreview = (merged) => {
      const kv = $('caf-kv');
      if (!kv) return;
      clearEl(kv);
      const ctx = {
        namingConvention: merged.namingConvention,
        resourceGroupOverrides: merged.resourceGroupOverrides,
        tags: merged.tags,
      };
      const maskVal = (v) => D.redactForPublicReport(String(v), ctx).text;
      const rows = [
        ['Org binding', state.cafOrgBinding ? maskVal(state.cafOrgBinding.profileName || 'loaded') : '(none)'],
        ['Stamp binding', state.cafStampBinding ? maskVal(state.cafStampBinding.profileName || 'loaded') : '(none)'],
        ['Naming components', merged.namingConvention && merged.namingConvention.components ? merged.namingConvention.components.join(', ') : '(default)'],
        ['Required tag keys', String((merged.requiredTagKeys || []).length)],
        ['Tag entries', String(merged.tags ? Object.keys(merged.tags).length : 0)],
        ['RG overrides', String(merged.resourceGroupOverrides ? Object.keys(merged.resourceGroupOverrides).length : 0)],
        ['Read-only platform subs', String((merged.readOnlyPlatformSubscriptions || []).length)],
      ];
      for (const [k, v] of rows) {
        const box = makeEl('div', { class: 'kv-item' });
        box.appendChild(makeEl('span', { class: 'k' }, k));
        box.appendChild(makeEl('span', { class: 'v' }, v));
        kv.appendChild(box);
      }
      if ($('caf-preview')) $('caf-preview').classList.toggle('hidden', !state.cafOrgBinding && !state.cafStampBinding);
    };

    const handleCafFile = async (file, expectedLayer, nameElId) => {
      if ($('caf-error')) $('caf-error').textContent = '';
      if (!file) return;
      try {
        const parsed = D.parseCafBinding(await file.text());
        if (parsed.layer !== expectedLayer) {
          throw new Error(`Expected layer="${expectedLayer}" in this slot, got "${parsed.layer}".`);
        }
        const nextOrg = expectedLayer === 'org' ? parsed : state.cafOrgBinding;
        const nextStamp = expectedLayer === 'stamp' ? parsed : state.cafStampBinding;
        const merged = D.mergeCafBindings(nextOrg, nextStamp, {
          isLab: state.config.isLab,
          approvedSubscriptions: getApprovedSubscriptions(),
          deployFSLogixStorage: state.config.deployFSLogixStorage,
          storageBackend: state.config.storageBackend,
          location: state.config.location,
        });
        state.cafOrgBinding = nextOrg;
        state.cafStampBinding = nextStamp;

        if (merged.tenantId) state.config.tenantId = merged.tenantId;
        if (Array.isArray(merged.approvedSubscriptions) && merged.approvedSubscriptions.length > 0) {
          state.config.approvedSubscriptionsText = merged.approvedSubscriptions.join(', ');
        }
        if (merged.targetSubscriptionId) state.config.subscriptionId = merged.targetSubscriptionId;
        if (merged.identifier) state.config.identifier = merged.identifier;
        if (merged.virtualMachineNamePrefix) state.config.virtualMachineNamePrefix = merged.virtualMachineNamePrefix;
        if (merged.existingVnetResourceId) {
          state.config.vnetMode = 'existing';
          state.config.existingVnetResourceId = merged.existingVnetResourceId;
        }
        if (merged.existingSubnetResourceId) {
          state.config.vnetMode = 'existing';
          state.config.virtualMachineSubnetResourceId = merged.existingSubnetResourceId;
        }
        if (merged.namingConvention) {
          state.config.cafWorkload = merged.namingConvention.workload || '';
          state.config.cafEnv = merged.namingConvention.environment || '';
          state.config.cafDelimiter = merged.namingConvention.delimiter !== undefined ? merged.namingConvention.delimiter : '__unset__';
        }
        state.config.cafRequiredTagKeysText = Array.isArray(merged.requiredTagKeys) ? merged.requiredTagKeys.join(', ') : '';
        state.config.cafTagsText = merged.tags ? Object.entries(merged.tags).map(([k, v]) => `${k}=${v}`).join('\n') : '';
        state.config.cafRgOverridesText = merged.resourceGroupOverrides ? Object.entries(merged.resourceGroupOverrides).map(([k, v]) => `${k}=${v}`).join('\n') : '';
        state.config.monitoringSubscriptionId = merged.monitoringSubscriptionId || '';
        state.config.privateDnsZonesSubscriptionId = merged.privateDnsZonesSubscriptionId || '';
        state.config.readOnlyPlatformSubscriptionsText = Array.isArray(merged.readOnlyPlatformSubscriptions) ? merged.readOnlyPlatformSubscriptions.join(', ') : '';

        if ($(nameElId)) $(nameElId).textContent = `${file.name} (${file.size} bytes)`;
        renderCafPreview(merged);
        syncFormFromState();
        renderAll();
      } catch (err) {
        if ($('caf-error')) $('caf-error').textContent = `Rejected CAF binding: ${err.message}`;
      }
    };

    if ($('caf-org-file')) {
      $('caf-org-file').addEventListener('change', (e) => {
        const f = e.target.files && e.target.files[0];
        e.target.value = '';
        return handleCafFile(f, 'org', 'caf-org-file-name');
      });
    }
    if ($('caf-stamp-file')) {
      $('caf-stamp-file').addEventListener('change', (e) => {
        const f = e.target.files && e.target.files[0];
        e.target.value = '';
        return handleCafFile(f, 'stamp', 'caf-stamp-file-name');
      });
    }
    if ($('caf-clear')) {
      $('caf-clear').addEventListener('click', () => {
        state.cafOrgBinding = null;
        state.cafStampBinding = null;
        if ($('caf-org-file-name')) $('caf-org-file-name').textContent = '';
        if ($('caf-stamp-file-name')) $('caf-stamp-file-name').textContent = '';
        if ($('caf-error')) $('caf-error').textContent = '';
        if ($('caf-kv')) clearEl($('caf-kv'));
        if ($('caf-preview')) $('caf-preview').classList.add('hidden');
        state.config.cafWorkload = '';
        state.config.cafEnv = '';
        state.config.cafDelimiter = '__unset__';
        state.config.cafRequiredTagKeysText = '';
        state.config.cafTagsText = '';
        state.config.cafRgOverridesText = '';
        state.config.monitoringSubscriptionId = '';
        state.config.privateDnsZonesSubscriptionId = '';
        state.config.readOnlyPlatformSubscriptionsText = '';
        syncFormFromState();
        renderAll();
      });
    }

    // Step 1 bindings
    document.querySelectorAll('input[name="deploy-path"]').forEach((r) => {
      r.addEventListener('change', (e) => {
        const nextPath = e.target.value;
        state.config.path = nextPath;
        const mat = D.PATH_MATRIX[nextPath];
        if (mat) {
          state.config.keyManagementDisks = mat.defaultKeyManagementDisks;
          state.config.deployFSLogixStorage = Boolean(mat.defaultDeployFSLogixStorage);
          state.config.enableMonitoring = Boolean(mat.defaultEnableMonitoring);
        }
        syncFormFromState();
        renderAll();
      });
    });
    const bindField = (id, key, isBool, isNum) => {
      const el = $(id);
      if (!el) return;
      const evt = el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input';
      el.addEventListener(evt, (e) => {
        state.config[key] = isBool ? e.target.checked : (isNum ? Number(e.target.value) : e.target.value);
        renderAll();
      });
    };
    bindField('cfg-host-placement', 'hostPlacement');
    bindField('cfg-cloud', 'cloud');
    bindField('cfg-identity', 'identitySolution');
    bindField('cfg-vnet-mode', 'vnetMode');
    bindField('cfg-existing-vnet', 'existingVnetResourceId');
    bindField('cfg-subnet-id', 'virtualMachineSubnetResourceId');
    bindField('cfg-image-source', 'imageSource');
    bindField('cfg-disk-keys', 'keyManagementDisks');
    bindField('cfg-is-lab', 'isLab', true);
    bindField('cfg-reuse-kv', 'reuseExistingKeyVault', true);
    bindField('cfg-sub', 'subscriptionId');
    bindField('cfg-tenant', 'tenantId');
    bindField('cfg-approved-subs', 'approvedSubscriptionsText');
    bindField('cfg-location', 'location');
    bindField('cfg-runid', 'labRunId');
    bindField('cfg-identifier', 'identifier');
    bindField('cfg-vmprefix', 'virtualMachineNamePrefix');
    bindField('cfg-vmsize', 'virtualMachineSize');
    bindField('cfg-hostcount', 'sessionHostCount', false, true);
    bindField('cfg-storage', 'storageBackend');
    bindField('cfg-deadline', 'teardownDeadlineUtc');
    bindField('cfg-autoshutdown', 'autoShutdownUtc');
    bindField('cfg-monitoring', 'enableMonitoring', true);
    bindField('cfg-fslogix', 'deployFSLogixStorage', true);
    bindField('cfg-hsm-days', 'hsmRetentionDays', false, true);
    bindField('cfg-routing', 'defaultRouting');
    bindField('cfg-nva-ip', 'nvaIpAddress');
    bindField('cfg-skip-shared', 'skipSharedServices', true);
    bindField('cfg-s4-helper', 'enableHelperVm', true);
    bindField('cfg-s4-dj', 'domainJoinOperations', true);
    bindField('cfg-appgroups', 'appGroupSecurityGroupsText');
    bindField('cfg-use-kv-lookup', 'useKeyVaultLookup', true);
    bindField('cfg-kv-name', 'keyVaultName');
    bindField('cfg-kv-admin-user', 'kvAdminUserSecret');
    bindField('cfg-kv-admin-pass', 'kvAdminPassSecret');
    bindField('cfg-local-param-networking', 'localParamNetworking');
    bindField('cfg-local-param-hostpool', 'localParamHostpool');
    bindField('cfg-export-mode', 'exportMode');
    bindField('cfg-ext-attach', 'externalAttachEligible', true);
    bindField('cfg-discard-last-copy', 'discardLastCopy', true);
    bindField('cfg-teardown-execute', 'teardownExecute', true);
    bindField('s3-whatif', 'whatIf3', true);
    bindField('s4-whatif', 'whatIf4', true);
    bindField('s5-whatif', 'whatIf5', true);
    bindField('cfg-consent', 'informedConsentChecked', true);
    bindField('cfg-caf-workload', 'cafWorkload');
    bindField('cfg-caf-env', 'cafEnv');
    bindField('cfg-caf-delimiter', 'cafDelimiter');
    bindField('cfg-caf-req-tags', 'cafRequiredTagKeysText');
    bindField('cfg-caf-tags', 'cafTagsText');
    bindField('cfg-rg-overrides', 'cafRgOverridesText');
    bindField('cfg-mon-sub', 'monitoringSubscriptionId');
    bindField('cfg-dns-sub', 'privateDnsZonesSubscriptionId');
    bindField('cfg-ro-subs', 'readOnlyPlatformSubscriptionsText');
    bindField('cfg-audit-retention', 'auditRetentionDays');
    bindField('cfg-ingestion-gb', 'estimatedMonthlyIngestionGb');

    // Paste parsing actions
    $('parse-preflight').addEventListener('click', () => handlePaste('paste-preflight', 'reply-preflight', 'predeploy'));
    $('clear-paste-preflight').addEventListener('click', () => { $('paste-preflight').value = ''; });
    $('parse-networking').addEventListener('click', () => handlePaste('paste-networking', 'reply-networking', 'networking'));
    $('parse-shared').addEventListener('click', () => handlePaste('paste-shared', 'reply-shared', 'sharedServices'));
    $('parse-hostpool').addEventListener('click', () => handlePaste('paste-hostpool', 'reply-hostpool', 'deploy'));
    $('parse-cleanup').addEventListener('click', () => handlePaste('paste-cleanup', 'reply-cleanup', 'cleanup'));

    // CLI config export (deploy-config/v2)
    if ($('dl-cli-config')) {
      $('dl-cli-config').addEventListener('click', () => {
        try {
          const cliCfg = D.buildDeployConfig(buildCoreConfig());
          downloadJson('deploy-config.json', cliCfg);
          $('cli-config-status').textContent = 'Exported deploy-config.json (deploy-config/v2).';
        } catch (err) {
          $('cli-config-status').textContent = `Export blocked: ${err.message}`;
        }
      });
    }
    if ($('dl-byo-handoff')) {
      $('dl-byo-handoff').addEventListener('click', () => {
        try {
          const handoff = D.buildByoDeployerHandoff({
            hostPlacement: state.config.hostPlacement,
            cloud: state.config.cloud,
            connectivity: state.config.connectivity,
            profileStorageType: state.config.profileStorageType || (state.config.storageBackend === 'azurefiles' ? 'azure-files' : (state.config.storageBackend === 'azureFiles' ? 'azure-files' : state.config.storageBackend)),
          }, state.intake);
          downloadJson('byo-deployer-handoff.json', handoff);
          if ($('byo-handoff-status')) $('byo-handoff-status').textContent = 'Exported byo-deployer-handoff.json (byo-deployer-handoff/v1).';
        } catch (err) {
          if ($('byo-handoff-status')) $('byo-handoff-status').textContent = `Export blocked: ${err.message}`;
        }
      });
    }

    // Wave 1 (ADR 0072) stakeholder & deployment artifact downloads
    const syncWave1MethodButtons = () => {
      const dm = $('cfg-deploy-method') ? $('cfg-deploy-method').value : 'interactive';
      const showOidc = dm === 'github-actions-oidc';
      if ($('dl-oidc-workflow')) $('dl-oidc-workflow').classList.toggle('hidden', !showOidc);
      if ($('dl-oidc-checklist')) $('dl-oidc-checklist').classList.toggle('hidden', !showOidc);
    };
    if ($('cfg-deploy-method')) {
      $('cfg-deploy-method').addEventListener('change', syncWave1MethodButtons);
      syncWave1MethodButtons();
    }
    const buildWave1Cfg = () => {
      const cfg = buildCoreConfig();
      const vnetCidr = $('cfg-vnet-cidr') ? $('cfg-vnet-cidr').value.trim() : '';
      const snetCidr = $('cfg-existing-subnet-cidr') ? $('cfg-existing-subnet-cidr').value.trim() : '';
      const hubId = $('cfg-hub-vnet-id') ? $('cfg-hub-vnet-id').value.trim() : '';
      const expHrs = $('cfg-expected-hrs') ? $('cfg-expected-hrs').value.trim() : '';
      if (vnetCidr) cfg.vnetAddressPrefix = vnetCidr;
      if (snetCidr) cfg.existingSubnetPrefix = snetCidr;
      if (hubId) cfg.hubVnetResourceId = hubId;
      if (expHrs) cfg.expectedMonthlyActiveHoursPerHost = Number(expHrs);
      if ($('cfg-disk-sku') && $('cfg-disk-sku').value) cfg.diskSku = $('cfg-disk-sku').value;
      if ($('cfg-sub-topology') && $('cfg-sub-topology').value) cfg.subscriptionTopology = $('cfg-sub-topology').value;
      if ($('cfg-deploy-method') && $('cfg-deploy-method').value) cfg.deploymentMethod = $('cfg-deploy-method').value;
      return cfg;
    };
    const wireWave1Dl = (id, fn) => {
      const btn = $(id);
      if (!btn) return;
      btn.addEventListener('click', () => {
        try {
          fn(buildWave1Cfg());
          if ($('wave1-export-status')) $('wave1-export-status').textContent = `Downloaded ${btn.textContent.trim()}.`;
        } catch (err) {
          if ($('wave1-export-status')) $('wave1-export-status').textContent = `Export blocked: ${err.message}`;
        }
      });
    };
    wireWave1Dl('dl-exec-summary', (cfg) => downloadText('EXECUTIVE-SUMMARY.md', D.buildExecutiveSummaryMarkdown(cfg, DATA.retailPrices, null), 'text/markdown;charset=utf-8'));
    wireWave1Dl('dl-cost-comparison', (cfg) => downloadText('cost-comparison.json', D.buildCostComparisonJson(cfg, DATA.retailPrices), 'application/json;charset=utf-8'));
    wireWave1Dl('dl-pricing-csv', (cfg) => downloadText('azure-pricing-calculator-inputs.csv', D.buildPricingCalculatorCsv(cfg, D.buildCostComparison(cfg, DATA.retailPrices)), 'text/csv;charset=utf-8'));
    wireWave1Dl('dl-deployment-guide', (cfg) => downloadText('DEPLOYMENT-GUIDE.md', D.buildDeploymentGuideMarkdown(cfg, DATA.retailPrices), 'text/markdown;charset=utf-8'));
    wireWave1Dl('dl-oidc-workflow', (cfg) => downloadText('deploy-federalavd.yml', D.buildDeployWorkflowYaml(cfg), 'text/yaml;charset=utf-8'));
    wireWave1Dl('dl-oidc-checklist', () => downloadText('OIDC-BOOTSTRAP-CHECKLIST.md', D.buildOidcBootstrapChecklist(), 'text/markdown;charset=utf-8'));

    // Parameter & handoff downloads
    $('dl-params-networking').addEventListener('click', () => {
      try { downloadJson('networking.parameters.json', D.buildParametersJson('networking', buildCoreConfig())); }
      catch (err) { $('reply-networking').classList.remove('hidden'); $('reply-networking').textContent = err.message; }
    });
    $('dl-params-shared').addEventListener('click', () => {
      try { downloadJson('sharedServices.parameters.json', D.buildParametersJson('sharedServices', buildCoreConfig())); }
      catch (err) { $('reply-shared').classList.remove('hidden'); $('reply-shared').textContent = err.message; }
    });
    $('dl-params-hostpool').addEventListener('click', () => {
      try {
        const cfg = buildCoreConfig();
        downloadJson(`${cfg.path}.parameters.json`, D.buildParametersJson(cfg.path, cfg));
      } catch (err) { $('reply-hostpool').classList.remove('hidden'); $('reply-hostpool').textContent = err.message; }
    });
    $('dl-handoff').addEventListener('click', () => {
      try {
        const cfg = buildCoreConfig();
        const handoff = D.buildHandoffExport(cfg, state.outputs, state.config.exportMode, buildRedactionContext());
        downloadJson(`federalavd-handoff-${handoff.exportMode}.json`, handoff);
      } catch (err) { $('handoff-status').textContent = err.message; }
    });

    // Bottom nav
    $('nav-back').addEventListener('click', () => goToStep(state.step - 1));
    $('nav-next').addEventListener('click', () => goToStep(state.step + 1));

    // Report dialog wiring
    $('report-link').addEventListener('click', refreshReportPreview);
    $('report-refresh').addEventListener('click', refreshReportPreview);
    $('report-desc').addEventListener('input', refreshReportPreview);
    $('report-terms').addEventListener('input', refreshReportPreview);
    $('report-include-summary').addEventListener('change', refreshReportPreview);
    $('report-preview').addEventListener('input', () => {
      const txt = $('report-preview').value || '';
      const hasGuid = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(txt);
      const hasEmail = /[A-Za-z0-9._%+#-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/.test(txt);
      const hasTenant = /\bonmicrosoft\.(?:com|us)\b/i.test(txt);
      if (hasGuid || hasEmail || hasTenant) {
        $('report-warnings').textContent = 'Warning: your edited preview still looks like it contains a GUID, email, or onmicrosoft domain. Remove it before opening GitHub.';
      } else {
        $('report-warnings').textContent = 'No raw GUIDs, emails, or onmicrosoft domains detected in preview.';
      }
    });
    $('report-confirm').addEventListener('change', (e) => {
      $('report-open').disabled = !e.target.checked;
    });
    $('report-open').addEventListener('click', () => {
      try {
        const res = D.buildIssueUrl(
          'https://github.com/avd-ops/avd-ops',
          `[deploy-stepper] Issue on step ${state.step}`,
          $('report-preview').value,
          buildRedactionContext(),
          { previewConfirmed: $('report-confirm').checked }
        );
        const url = typeof res === 'string' ? res : res.url;
        window.open(url, '_blank', 'noopener,noreferrer');
        $('report-status').textContent = res.trimmed ? 'Issue URL opened (body trimmed to fit URL limit).' : 'Issue URL opened in a new tab.';
      } catch (err) {
        $('report-status').textContent = `Refused: ${err.message}`;
      }
    });

    // Wipe ALL sensitive/CAF form fields, file inputs, status previews, and in-memory state on pagehide (best-effort for bfcache/restore).
    const wipeTransientState = () => {
      [
        'cfg-sub', 'cfg-tenant', 'cfg-approved-subs', 'cfg-existing-vnet', 'cfg-subnet-id',
        'cfg-nva-ip', 'cfg-appgroups', 'cfg-kv-name', 'cfg-kv-admin-user', 'cfg-kv-admin-pass',
        'cfg-identifier', 'cfg-vmprefix', 'cfg-runid',
        'cfg-caf-workload', 'cfg-caf-env', 'cfg-caf-req-tags', 'cfg-caf-tags', 'cfg-rg-overrides',
        'cfg-mon-sub', 'cfg-dns-sub', 'cfg-ro-subs', 'cfg-audit-retention', 'cfg-ingestion-gb',
        'paste-preflight', 'paste-networking', 'paste-shared', 'paste-hostpool', 'paste-cleanup',
        'report-desc', 'report-terms', 'report-preview',
      ].forEach((id) => {
        const el = $(id);
        if (!el) return;
        if ('value' in el) el.value = '';
        else el.textContent = '';
      });
      if ($('cfg-caf-delimiter')) $('cfg-caf-delimiter').value = '__unset__';
      if ($('cfg-host-placement')) $('cfg-host-placement').value = 'azure';
      ['intake-file', 'state-load-file', 'caf-org-file', 'caf-stamp-file'].forEach((id) => {
        const el = $(id);
        if (el) el.value = '';
      });
      [
        'intake-file-name', 'intake-error', 'caf-org-file-name', 'caf-stamp-file-name',
        'caf-error', 'caf-config-error', 'state-status', 'handoff-status', 'handoff-preview',
        'byo-handoff-status', 'byo-handoff-preview', 'byo-l3-error',
        'cli-config-status', 'report-status', 'report-warnings',
      ].forEach((id) => {
        const el = $(id);
        if (el) el.textContent = '';
      });
      ['intake-kv', 'caf-kv', 'teardown-inventory', 'byo-billing-list', 'byo-teardown-list', 'byo-arc-checklist', 'byo-learn-links', 'reply-preflight', 'reply-networking', 'reply-shared', 'reply-hostpool', 'reply-cleanup'].forEach((id) => {
        const el = $(id);
        if (el) clearEl(el);
      });
      ['intake-preview', 'caf-preview', 'byo-handoff-panel', 'byo-l3-error', 'reply-preflight', 'reply-networking', 'reply-shared', 'reply-hostpool', 'reply-cleanup'].forEach((id) => {
        const el = $(id);
        if (el) el.classList.add('hidden');
      });
      ['cmd-preflight', 'cmd-resume-3', 'cmd-resume-4', 'cmd-resume-5', 'cmd-networking', 'cmd-shared', 'cmd-hostpool', 'cmd-teardown'].forEach((id) => {
        const el = $(id);
        if (el) el.textContent = '';
      });

      state.intake = null;
      state.cafOrgBinding = null;
      state.cafStampBinding = null;
      state.outputs = D.normalizeOutputs({});
      state.stageStates = { predeploy: null, networking: null, sharedServices: null, deploy: null, cleanup: null };
      state.unknownCeilings = {};
      state.config.hostPlacement = 'azure';
      state.config.connectivity = 'connected';
      state.config.profileStorageType = '';
      state.config.subscriptionId = '';
      state.config.tenantId = '';
      state.config.approvedSubscriptionsText = '';
      state.config.existingVnetResourceId = '';
      state.config.virtualMachineSubnetResourceId = '';
      state.config.nvaIpAddress = '';
      state.config.appGroupSecurityGroupsText = '';
      state.config.keyVaultName = '';
      state.config.kvAdminUserSecret = '';
      state.config.kvAdminPassSecret = '';
      state.config.identifier = 'avdlab';
      state.config.virtualMachineNamePrefix = 'avdl';
      state.config.labRunId = 'lab-001';
      state.config.cafWorkload = '';
      state.config.cafEnv = '';
      state.config.cafDelimiter = '__unset__';
      state.config.cafRequiredTagKeysText = '';
      state.config.cafTagsText = '';
      state.config.cafRgOverridesText = '';
      state.config.monitoringSubscriptionId = '';
      state.config.privateDnsZonesSubscriptionId = '';
      state.config.readOnlyPlatformSubscriptionsText = '';
      state.config.auditRetentionDays = '';
      state.config.estimatedMonthlyIngestionGb = '';
    };

    window.addEventListener('pagehide', wipeTransientState);
    window.addEventListener('pageshow', (event) => {
      if (event.persisted) {
        syncFormFromState();
        renderAll();
      }
    });

    // Legacy portal reference sanity
    if (!LEGACY_PORTAL_URL) return;
  }

  $('pinned-sha-label').textContent = (DATA.snapshot && DATA.snapshot.ref) || D.PINNED_SHA;
  updatePublicHostBanner();
  syncFormFromState();
  bindEvents();
  renderAll();
})();
