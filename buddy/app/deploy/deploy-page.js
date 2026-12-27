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
      config: {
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

  function buildCoreConfig() {
    const c = state.config;
    const approved = getApprovedSubscriptions();
    const storageBackend = c.storageBackend === 'azurefiles' ? 'azureFiles' : c.storageBackend;
    return {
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

  function canUnlockDeploy() {
    return getEstimate().canProceed && isPreflightReady();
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

  function syncMatrixControls() {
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
    const est = getEstimate();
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

    const tbody = $('cost-rows');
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

    const warnBox = $('cost-warnings');
    clearEl(warnBox);
    for (const w of est.warnings) {
      const box = makeEl('div', { class: 'callout caution' });
      box.appendChild(makeEl('p', null, w));
      warnBox.appendChild(box);
    }

    const gate = $('spend-gate-status');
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
    const cfg = buildCoreConfig();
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
    const cfg = buildCoreConfig();
    const ctx = buildRedactionContext();
    try {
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
    return { known, prefixes, extraTerms };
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
      if (stageKey === 'predeploy' && res.state.status === 'ready' && getEstimate().canProceed) {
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
      handleIntakeFile(f);
    });
    $('intake-clear').addEventListener('click', () => {
      state.intake = null;
      $('intake-file-name').textContent = '';
      $('intake-preview').classList.add('hidden');
    });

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

    // Paste parsing actions
    $('parse-preflight').addEventListener('click', () => handlePaste('paste-preflight', 'reply-preflight', 'predeploy'));
    $('clear-paste-preflight').addEventListener('click', () => { $('paste-preflight').value = ''; });
    $('parse-networking').addEventListener('click', () => handlePaste('paste-networking', 'reply-networking', 'networking'));
    $('parse-shared').addEventListener('click', () => handlePaste('paste-shared', 'reply-shared', 'sharedServices'));
    $('parse-hostpool').addEventListener('click', () => handlePaste('paste-hostpool', 'reply-hostpool', 'deploy'));
    $('parse-cleanup').addEventListener('click', () => handlePaste('paste-cleanup', 'reply-cleanup', 'cleanup'));

    // CLI config export (deploy-config/v1)
    if ($('dl-cli-config')) {
      $('dl-cli-config').addEventListener('click', () => {
        try {
          const cliCfg = D.buildDeployConfig(buildCoreConfig());
          downloadJson('deploy-config.json', cliCfg);
          $('cli-config-status').textContent = 'Exported deploy-config.json (deploy-config/v1).';
        } catch (err) {
          $('cli-config-status').textContent = `Export blocked: ${err.message}`;
        }
      });
    }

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

    // Wipe sensitive form fields and in-memory outputs on pagehide so bfcache/restore never retains IDs.
    window.addEventListener('pagehide', () => {
      ['cfg-sub', 'cfg-tenant', 'cfg-approved-subs', 'cfg-existing-vnet', 'cfg-subnet-id', 'cfg-nva-ip', 'cfg-appgroups', 'paste-preflight', 'paste-networking', 'paste-shared', 'paste-hostpool', 'paste-cleanup'].forEach((id) => {
        const el = $(id);
        if (el) el.value = '';
      });
      state.outputs = D.normalizeOutputs({});
      state.config.subscriptionId = '';
      state.config.tenantId = '';
      state.config.approvedSubscriptionsText = '';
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
