/* Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
   portal.js: the assessment portal's page wiring (docs/assessment-portal-spec.md). The logic lives in
   assess-core.js; this file reads the form, shows results and keeps progress in memory (with explicit local
   JSON export/import via avdcs-portal-state/v1). It makes no network request: downloads are local blob URLs. */
(function () {
  'use strict';
  const core = window.AssessCore;
  const engine = window.AvdOpsEngine || {};
  // A copy published into a subscription names its repo and ref (portal-config.js); the defaults otherwise.
  const source = core.setSource(window.AVDCS_PORTAL_CONFIG, engine.blocks);
  if (source.ignored.length) {
    const note = document.createElement('p');
    note.className = 'errors';
    note.textContent = `This copy's portal-config.js holds a value the page refused (${source.ignored.join(', ')}), so the commands use ${core.repoWebUrl()}.`;
    document.querySelector('.wz-main').prepend(note);
  }
  const $ = (id) => document.getElementById(id);
  // The wizard's steps, in order, each in one of the five stages (the list's groups). Discover takes four screens.
  const STEPS = [
    { id: 'collect', stage: 'collect', label: 'Inventory' },
    { id: 'regions', stage: 'discover', label: 'Regions' },
    { id: 'network', stage: 'discover', label: 'Network and identity' },
    { id: 'hours', stage: 'discover', label: 'Working hours' },
    { id: 'people', stage: 'discover', label: 'Users and use cases' },
    { id: 'analyze', stage: 'analyze', label: 'Validator' },
    { id: 'review', stage: 'review', label: 'Findings' },
    { id: 'plan', stage: 'plan', label: 'Remediation' }];
  const IDS = STEPS.map((s) => s.id);
  const NAMES = { collect: 'Collect', discover: 'Discover', analyze: 'Analyze', review: 'Review', plan: 'Plan' };
  const LEGACY_KEY = 'avdcs-portal-v1';

  // Progress, settings, answers and notes stay in memory only for this visit (never persisted in localStorage).
  let state = { step: 'collect', settings: {}, collect: null, facts: null, analyze: null, answers: {}, notes: {}, intakeBuilt: false };
  const stageOf = () => (STEPS.find((s) => s.id === state.step) || STEPS[0]).stage;
  const save = () => {};

  function showLegacyStateNotice() {
    let rawLegacy = null;
    try { rawLegacy = localStorage.getItem(LEGACY_KEY); } catch (e) { rawLegacy = null; }
    if (!rawLegacy) return;
    let exportJson = '';
    try {
      const parsed = core.parseSafeJson(rawLegacy, core.PORTAL_STATE_MAX_BYTES);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (parsed.stage && !parsed.step) { parsed.step = parsed.stage === 'discover' ? 'regions' : parsed.stage; delete parsed.stage; }
        exportJson = core.exportPortalState(parsed, { redact: engine.redact }).json;
      }
    } catch (e) { exportJson = ''; }
    try { localStorage.removeItem(LEGACY_KEY); } catch (e) { /* storage blocked */ }

    const box = document.createElement('div');
    box.className = 'errors';
    box.setAttribute('role', 'status');
    const msg = document.createElement('p');
    msg.textContent = 'Browser localStorage persistence (avdcs-portal-v1) has been retired and cleared for privacy. Export your progress as JSON in Settings if you want to save it between visits.';
    box.append(msg);
    const acts = document.createElement('div');
    acts.className = 'actions';
    if (exportJson) {
      const dl = document.createElement('a');
      dl.className = 'btnlink secondary';
      dl.download = 'avdcs-portal-state-legacy.json';
      dl.href = URL.createObjectURL(new Blob([exportJson], { type: 'application/json' }));
      dl.textContent = 'Download cleared legacy state JSON';
      acts.append(dl);
    }
    const dismiss = document.createElement('button');
    dismiss.type = 'button';
    dismiss.className = 'secondary';
    dismiss.textContent = 'Dismiss';
    dismiss.addEventListener('click', () => box.remove());
    acts.append(dismiss);
    box.append(acts);
    document.querySelector('.wz-main').prepend(box);
  }
  showLegacyStateNotice();

  // ---- Settings ----
  const SETTINGS = ['subscriptions', 'validationSubscription', 'resourceGroup'];
  // Settings and Report a problem open as sheets over the step, one at a time; Escape or the backdrop closes the
  // open one and focus goes back to the control that opened it. The page behind an open sheet is inert, so Tab
  // stays in the sheet.
  let opener = null;
  const SHEETS = { settings: ['settings-panel', 'settings-link'], report: ['report-panel', 'report-link'] };
  const sheetOpen = () => Object.keys(SHEETS).find((k) => !$(SHEETS[k][0]).classList.contains('hidden'));
  function showSheet(name, open) {
    for (const k of Object.keys(SHEETS)) {
      const on = open && k === name;
      $(SHEETS[k][0]).classList.toggle('hidden', !on);
      $(SHEETS[k][1]).setAttribute('aria-expanded', String(on));
    }
    $('sheet-backdrop').classList.toggle('hidden', !open);
    for (const n of document.querySelectorAll('main.wz-layout, nav.wz-nav, .after')) n.inert = !!open;
  }
  function toggleSettings(open, focus) {
    if (open && !sheetOpen()) opener = document.activeElement;
    showSheet('settings', open);
    if (open) (focus || $('subscriptions')).focus();
  }
  function closeSheet() {
    const k = sheetOpen();
    if (!k) return;
    showSheet(k, false);
    (opener && opener.isConnected ? opener : $(SHEETS[k][1])).focus();
    opener = null;
  }
  $('settings-link').addEventListener('click', () => toggleSettings(sheetOpen() !== 'settings'));
  $('settings-close').addEventListener('click', closeSheet);
  $('sheet-backdrop').addEventListener('click', closeSheet);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && sheetOpen()) closeSheet(); });
  // "Change" on a command's Run in line opens Settings at the Run in choice.
  document.addEventListener('click', (ev) => {
    if (ev.target.closest('[data-runin-change]')) toggleSettings(true, document.querySelector('input[name="runin-where"]:checked'));
  });
  for (const id of SETTINGS) {
    $(id).value = state.settings[id] || '';
    $(id).addEventListener('input', () => { state.settings[id] = $(id).value; save(); renderCommands(); });
  }
  if (Array.isArray(state.settings.planes) && state.settings.planes.length) {
    for (const i of document.querySelectorAll('#planes input')) i.checked = state.settings.planes.includes(i.value);
  }
  for (const i of document.querySelectorAll('#planes input')) {
    i.addEventListener('change', () => {
      state.settings.planes = [...document.querySelectorAll('#planes input:checked')].map((el) => el.value);
      save(); renderCommands();
    });
  }
  $('reset').addEventListener('click', () => {
    if (!window.confirm('Clear the in-memory progress, answers, notes and settings?')) return;
    try { localStorage.removeItem(LEGACY_KEY); } catch (e) { /* nothing saved */ }
    location.reload();
  });
  if ($('state-export')) {
    $('state-export').addEventListener('click', () => {
      try {
        const exported = core.exportPortalState(state, { redact: engine.redact });
        blobLink('state-export-download', exported.json, 'application/json');
        $('state-export-download').click();
        if ($('state-io-status')) $('state-io-status').textContent = 'Exported redacted avdcs-portal-state/v1 JSON.';
      } catch (e) {
        if ($('state-io-status')) $('state-io-status').textContent = e.message;
      }
    });
  }
  if ($('state-import')) {
    $('state-import').addEventListener('change', async () => {
      if ($('state-io-status')) $('state-io-status').textContent = '';
      try {
        const f = await readFile($('state-import'), core.PORTAL_STATE_MAX_BYTES);
        const text = new TextDecoder().decode(f.buffer);
        const imported = core.importPortalState(text);
        if (!imported.state) throw new Error(imported.error);
        state = imported.state;
        for (const id of SETTINGS) $(id).value = state.settings[id] || '';
        for (const i of document.querySelectorAll('#planes input')) {
          i.checked = !Array.isArray(state.settings.planes) || !state.settings.planes.length || state.settings.planes.includes(i.value);
        }
        renderCommands(); fillDiscover(); renderCollect(); renderAnalyze();
        if (state.review && state.review.reviewedOn) $('reviewedOn').value = state.review.reviewedOn;
        renderReview(); go(state.step, false);
        if ($('state-io-status')) $('state-io-status').textContent = `Loaded ${f.name} (${kb(f.size)}).`;
      } catch (e) {
        if ($('state-io-status')) $('state-io-status').textContent = e.message;
      }
      $('state-import').value = '';
    });
  }

  // ---- Run in (avd-ops docs/design-system.md, "Run in") ----
  // Kept under one key for every avd-ops portal, in this browser only; blocked storage means the default.
  let runIn = core.validRunIn(null);
  try { runIn = core.validRunIn(JSON.parse(localStorage.getItem('avd-ops-runin') || 'null')); } catch (e) { /* storage blocked: the default */ }
  function syncRunIn() {
    const bash = document.querySelector('input[name="runin-shell"][value="bash"]');
    bash.disabled = runIn.where === 'windows';
    bash.parentNode.title = bash.disabled ? 'On Windows the commands run in PowerShell 7' : '';
    for (const i of document.querySelectorAll('input[name="runin-where"], input[name="runin-shell"]')) i.checked = i.value === runIn.where || i.value === runIn.shell;
    $('runin-note').textContent = [runIn.where === 'cloudshell' ? (runIn.shell === 'bash' ? 'These blocks need Cloud Shell\'s Bash prompt (you@Azure:~$). If it shows PS /home/you>, type bash first.' : 'These blocks need Cloud Shell\'s PowerShell prompt (PS /home/you>). If it shows you@Azure:~$, type pwsh first.') : '',
      runIn.where === 'windows' ? 'Windows runs the commands in PowerShell 7.' : '',
      runIn.where === 'cloudshell' ? '' : 'Each block signs in to Azure with a device code if this machine is not signed in yet.'].filter(Boolean).join(' ');
    for (const l of document.querySelectorAll('.runin-where')) l.textContent = `${core.PLACES[runIn.where]}, ${runIn.shell === 'bash' ? 'Bash' : 'PowerShell'}`;
    for (const pre of document.querySelectorAll('pre[data-raw]')) paint(pre);
  }
  for (const i of document.querySelectorAll('input[name="runin-where"], input[name="runin-shell"]')) {
    i.addEventListener('change', () => {
      runIn = core.validRunIn(Object.assign({}, runIn, { [i.name === 'runin-where' ? 'where' : 'shell']: i.value }));
      try { localStorage.setItem('avd-ops-runin', JSON.stringify(runIn)); } catch (e) { /* storage blocked: lasts this visit */ }
      syncRunIn();
    });
  }
  // A block for the place and shell chosen: the text, the prompt, Not tested yet, and what the machine needs.
  function paint(pre) {
    const raw = pre.dataset.raw, sup = core.support(raw, runIn), term = pre.closest('.term');
    let text;
    try {
      text = sup.status === 'no' ? `# This step runs ${sup.blockedBy.join(', ')}, which does not run on ${sup.place} in ${sup.shell === 'bash' ? 'Bash' : 'PowerShell'}. Run it in Cloud Shell.` : core.forRunIn(raw, runIn);
    } catch (e) { text = `# ${e.message} Use PowerShell for this block.`; }
    pre.textContent = text;
    term.dataset.shell = sup.shell;
    const head = term.querySelector('.term-head');
    let pill = head.querySelector('.untested');
    if (sup.status === 'untested' && !pill) { pill = document.createElement('span'); pill.className = 'untested'; pill.textContent = 'Not tested yet'; head.insertBefore(pill, head.querySelector('button')); }
    if (sup.status !== 'untested' && pill) pill.remove();
    let req = term.nextElementSibling && term.nextElementSibling.classList.contains('requires') ? term.nextElementSibling : null;
    if (sup.requires.length) {
      if (!req) { req = document.createElement('p'); req.className = 'requires'; term.after(req); }
      req.textContent = sup.requires.join(', ');
    } else if (req) req.remove();
  }
  function showCommand(id, raw) { const pre = $(id); pre.dataset.raw = raw; paint(pre); }

  // ---- Commands ----
  function setCommand(id, build) {
    let raw;
    try { raw = build(); } catch (e) { raw = `# ${e.message} Fix it in Assessment settings.`; }
    showCommand(id, raw);
  }
  function renderCommands() {
    setCommand('collect-cmd', () => core.collectCommand(state.settings));
    setCommand('analyze-cmd', () => core.analyzeCommand(state.settings));
    setCommand('reader-cmd', () => core.readerCommand());
  }
  document.addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-copy]');
    if (!btn) return;
    const text = $(btn.dataset.copy).textContent;
    const done = () => { btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = 'Copy'; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, () => selectText(btn.dataset.copy));
    else selectText(btn.dataset.copy);
  });
  function selectText(id) {
    const r = document.createRange(); r.selectNodeContents($(id));
    const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
  }

  // ---- Results ----
  const WORD = { good: 'Done', ok: 'Check', poor: 'Not done' };
  function renderResult(id, stopId, summary) {
    const box = $(id);
    box.replaceChildren();
    $(stopId).classList.remove('good', 'ok', 'poor');
    if (!summary) return;
    $(stopId).classList.add(summary.result);
    // The answer reads like a reply: the verdict first, the headline, then what was read behind "+ more".
    const reply = document.createElement('div'); reply.className = 'reply';
    const bl = document.createElement('p'); bl.className = `bl ${summary.result}`; bl.textContent = WORD[summary.result];
    const head = document.createElement('p'); head.textContent = summary.headline;
    reply.append(bl, head); box.append(reply);
    if (summary.rows.length) {
      const more = document.createElement('details'); more.className = 'more';
      const sum = document.createElement('summary'); sum.textContent = 'What it read';
      more.append(sum); reply.append(more);
      const wrap = document.createElement('div'); wrap.className = 'table-wrap';
      const table = document.createElement('table'); table.className = 'kv';
      const body = document.createElement('tbody');
      for (const [k, v] of summary.rows) {
        const tr = document.createElement('tr');
        const a = document.createElement('td'); a.textContent = k;
        const b = document.createElement('td'); b.textContent = String(v);
        tr.append(a, b); body.append(tr);
      }
      table.append(body); wrap.append(table); more.append(wrap);
    }
  }
  function renderCollect() {
    renderResult('collect-result', 'collect-paste-stop', state.collect ? core.summarizeCollect(state.collect, state.facts) : null);
  }
  function renderAnalyze() {
    renderResult('analyze-result', 'analyze-paste-stop', state.analyze ? core.summarizeAnalyze(state.analyze) : null);
  }
  // The last output read at each stage, masked via assess-core + redact.js, for a report. Raw paste is dropped immediately.
  const pasted = {};
  function takePaste(id, stage) {
    const raw = $(id).value;
    $(id).value = '';
    const masked = core.maskSensitiveText(raw, { preserveHashes: true });
    pasted[stage] = engine.redact ? engine.redact.maskSecrets(masked).text : masked;
    return core.latestStates(raw);
  }
  $('collect-read').addEventListener('click', () => {
    const s = takePaste('collect-paste', 'collect');
    state.collect = s.collect || null; state.facts = s.facts || null;
    const sum = core.summarizeCollect(state.collect, state.facts);
    if (sum.estate) { state.answers.estate = sum.estate; $('estate').value = sum.estate; }
    save(); renderCollect(); renderSteps();
    if (!state.collect) renderResult('collect-result', 'collect-paste-stop', sum);
  });
  $('analyze-read').addEventListener('click', () => {
    state.analyze = takePaste('analyze-paste', 'analyze').analyze || null;
    save(); renderAnalyze(); renderSteps();
    if (!state.analyze) renderResult('analyze-result', 'analyze-paste-stop', core.summarizeAnalyze(null));
  });

  // ---- Report a problem (spec decision 5): redacted here by the engine's redact.js, then GitHub's form ----
  let reportEdited = false;
  function stageHeadline() {
    const st = stageOf();
    if (st === 'collect' && state.collect) return core.summarizeCollect(state.collect, state.facts).headline;
    if (st === 'analyze' && state.analyze) return core.summarizeAnalyze(state.analyze).headline;
    return '';
  }
  function reportTerms() { return $('report-terms').value.split(',').map((t) => t.trim()).filter(Boolean); }
  function buildReport() {
    if (!engine.redact) { $('report-body').value = ''; $('report-summary').textContent = 'The redaction script did not load, so this page cannot build a report.'; return null; }
    const output = $('report-output').checked ? (pasted[stageOf()] || '') : '';
    $('report-output').disabled = !pasted[stageOf()];
    return core.buildReport({ description: $('report-desc').value, stage: NAMES[stageOf()], headline: stageHeadline(), output, settings: state.settings, extraTerms: reportTerms(), runIn }, engine.redact);
  }
  function renderReport() {
    const r = buildReport();
    if (!r) return;
    if (!reportEdited) $('report-body').value = r.body;
    $('report-summary').textContent = `${core.reportSummary(r.redaction, engine.redact)}${reportEdited ? ' You edited the report: it is redacted again when you open the issue.' : ''}`;
    $('report-status').textContent = '';
  }
  // What goes out: the body as shown, redacted once more, so a value typed into it after the first pass is caught too.
  function finalReport() {
    const r = buildReport();
    if (!r) return null;
    const opts = core.reportOptions(state.settings, reportTerms());
    const preTitle = core.maskSensitiveText(r.title, { preserveHashes: true });
    const preBody = core.maskSensitiveText($('report-body').value, { preserveHashes: true });
    const title = engine.redact.redact(preTitle, opts).text;
    const body = engine.redact.redact(preBody, opts).text;
    return { title, body };
  }
  function toggleReport(open) {
    if (open && !sheetOpen()) opener = document.activeElement;
    showSheet('report', open);
    if (open) { reportEdited = false; $('report-ok').checked = false; $('report-submit').disabled = true; renderReport(); $('report-desc').focus(); }
  }
  $('report-link').addEventListener('click', () => toggleReport(sheetOpen() !== 'report'));
  $('report-close').addEventListener('click', closeSheet);
  for (const id of ['report-desc', 'report-terms']) $(id).addEventListener('input', renderReport);
  // Taking the output in or out rebuilds the report, so an edited copy can't keep output the box says is left out.
  $('report-output').addEventListener('change', () => {
    const had = reportEdited;
    reportEdited = false; $('report-ok').checked = false; $('report-submit').disabled = true;
    renderReport();
    if (had) $('report-status').textContent = 'The report was rebuilt, so your edits to it are gone.';
  });
  $('report-body').addEventListener('input', () => { reportEdited = true; $('report-ok').checked = false; $('report-submit').disabled = true; });
  $('report-ok').addEventListener('change', () => { $('report-submit').disabled = !$('report-ok').checked; });
  $('report-submit').addEventListener('click', () => {
    const r = finalReport();
    if (!r) return;
    let link;
    try {
      const repoUrl = core.repoWebUrl();
      if (new URL(repoUrl).origin !== 'https://github.com') throw new Error('Issue reports only open on https://github.com.');
      link = engine.redact.issueUrl(repoUrl, r.title, r.body);
      if (new URL(link.url).origin !== 'https://github.com') throw new Error('Issue link origin mismatch.');
    } catch (e) { $('report-status').textContent = e.message; return; }
    window.open(link.url, '_blank', 'noopener');
    $('report-status').textContent = link.trimmed ? `The report was too long for a GitHub link, so part of it was cut (${link.trimmed} lines). Copy the report and paste it into the issue if they matter.` : 'Opened GitHub in a new tab.';
  });
  $('report-copy').addEventListener('click', () => {
    const r = finalReport();
    if (!r) return;
    const done = () => { $('report-status').textContent = 'Copied.'; };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(r.body).then(done, () => { $('report-body').select(); });
    else $('report-body').select();
  });

  // ---- Discover ----
  const TEXT = ['estate', 'answeredOn', 'residencyRegions', 'preferredRegions', 'existingHub', 'identityConstraints', 'start', 'end', 'timeZone'];
  const today = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
  let linecheckEntries = [];
  function readAnswers() {
    const a = {};
    for (const id of TEXT) a[id] = $(id).value.trim();
    a.residencyRequired = $('residencyRequired').checked;
    a.days = [...document.querySelectorAll('#days input:checked')].map((i) => i.value);
    if (state.settings.cloud === 'usgov') a.cloud = 'usgov';
    const lc = core.summarizeLinecheckExports(linecheckEntries);
    if (lc) {
      if (lc.reportedSymptoms && lc.reportedSymptoms.length) a.reportedSymptoms = lc.reportedSymptoms;
      if (lc.userNetworks && lc.userNetworks.length) a.userNetworks = lc.userNetworks;
      if (lc.userSentiment) a.userSentiment = lc.userSentiment;
    } else {
      if (Array.isArray(state.answers.reportedSymptoms) && state.answers.reportedSymptoms.length) a.reportedSymptoms = state.answers.reportedSymptoms;
      if (Array.isArray(state.answers.userNetworks) && state.answers.userNetworks.length) a.userNetworks = state.answers.userNetworks;
      if (state.answers.userSentiment) a.userSentiment = state.answers.userSentiment;
    }
    return a;
  }
  function renderLinecheckSummary() {
    const box = $('linecheck-summary');
    if (!box) return;
    box.replaceChildren();
    const lc = core.summarizeLinecheckExports(linecheckEntries);
    const sent = lc ? lc.userSentiment : state.answers.userSentiment;
    const nets = lc ? lc.userNetworks : state.answers.userNetworks;
    const syms = lc ? lc.reportedSymptoms : state.answers.reportedSymptoms;
    if (!sent && (!nets || !nets.length)) {
      box.classList.add('hidden');
      return;
    }
    box.classList.remove('hidden');
    const text = lc ? lc.headline : `User sentiment loaded (${sent ? sent.sampleBand : 'banded'} samples${syms && syms.length ? `, symptoms: ${syms.join(', ')}` : ''}).`;
    const clearBtn = document.createElement('button');
    clearBtn.type = 'button'; clearBtn.className = 'linkbtn'; clearBtn.textContent = 'Clear';
    clearBtn.addEventListener('click', () => {
      linecheckEntries = [];
      delete state.answers.reportedSymptoms;
      delete state.answers.userNetworks;
      delete state.answers.userSentiment;
      if ($('linecheck-name')) $('linecheck-name').textContent = '';
      if ($('linecheck-error')) $('linecheck-error').textContent = '';
      save(); renderLinecheckSummary(); renderReview();
    });
    const span = document.createElement('span'); span.className = 'muted'; span.textContent = text;
    box.append(span, clearBtn);
  }
  function readNotes() {
    const n = {};
    for (const t of document.querySelectorAll('[data-note]')) n[t.dataset.note] = t.value;
    return n;
  }
  function fillDiscover() {
    const a = state.answers;
    for (const id of TEXT) if (a[id] !== undefined && a[id] !== '') $(id).value = a[id];
    if (!$('answeredOn').value) $('answeredOn').value = today();
    if (!$('timeZone').value) { try { $('timeZone').value = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { /* no Intl */ } }
    $('residencyRequired').checked = a.residencyRequired === true;
    if (Array.isArray(a.days)) for (const i of document.querySelectorAll('#days input')) i.checked = a.days.includes(i.value);
    for (const t of document.querySelectorAll('[data-note]')) t.value = state.notes[t.dataset.note] || '';
    syncResidency();
    renderLinecheckSummary();
  }
  function syncResidency() { $('residencyRegions').disabled = !$('residencyRequired').checked; }
  for (const sec of document.querySelectorAll('.wz-stage.discover')) {
    sec.addEventListener('input', () => { state.answers = readAnswers(); state.notes = readNotes(); syncResidency(); save(); });
    sec.addEventListener('change', () => { state.answers = readAnswers(); syncResidency(); save(); });
  }

  let urls = {};
  function blobLink(id, text, type) {
    if (urls[id]) URL.revokeObjectURL(urls[id]);
    urls[id] = URL.createObjectURL(new Blob([text], { type }));
    $(id).href = urls[id];
  }
  $('notes-download').addEventListener('click', () => {
    blobLink('notes-download', core.notesMarkdown(readAnswers(), readNotes(), today()), 'text/markdown');
  });
  $('intake-build').addEventListener('click', () => {
    const { intake, errors } = core.buildIntake(readAnswers());
    for (const id of TEXT.concat(['days'])) $(id).removeAttribute('aria-invalid');
    const box = $('intake-errors'); box.replaceChildren();
    if (!intake) {
      $('intake-out').classList.add('hidden');
      const div = document.createElement('div'); div.className = 'errors'; div.setAttribute('role', 'alert');
      const p = document.createElement('strong'); p.textContent = 'intake.json needs a few more answers:';
      const ul = document.createElement('ul');
      for (const e of errors) { const li = document.createElement('li'); li.textContent = e.message; ul.append(li); if ($(e.field)) $(e.field).setAttribute('aria-invalid', 'true'); }
      div.append(p, ul); box.append(div);
      // The first answer missing may be on another Discover screen: go there, then to the field.
      const first = errors.find((e) => $(e.field));
      if (first) { go($(first.field).closest('.wz-stage').dataset.step, false); $(first.field).focus(); }
      state.intakeBuilt = false; save(); renderSteps();
      return;
    }
    showCommand('intake-cmd', core.intakeCommand(intake));
    blobLink('intake-download', JSON.stringify(intake, null, 2) + '\n', 'application/json');
    $('intake-out').classList.remove('hidden');
    state.intakeBuilt = true; save(); renderSteps();
  });

  // ---- Review ----
  // The report summary (C21 holds no names), the hash, the decisions and the private finding notes stay in this
  // browser; the files themselves are read and dropped.
  const rv = () => (state.review = state.review || { assessment: null, sha256: '', rows: [], notes: {}, built: false, file: '', prior: '' });
  const OUTCOME_WORD = { pass: 'Pass', warn: 'Warn', gap: 'Gap', unknown: 'Unknown', 'not-applicable': 'N/A' };
  const DISPOSITIONS = [['fix', 'Fix'], ['accept', 'Accept'], ['defer', 'Defer']];
  let priorReview = null;

  function readFile(input, maxBytes) {
    const limit = maxBytes || core.STATUS_MAX_BYTES;
    return new Promise((resolve, reject) => {
      const f = input.files && input.files[0];
      if (!f) return reject(new Error('No file chosen.'));
      if (f.size > limit) return reject(new Error(`That file is larger than the ${Math.round(limit / 1024)} KB limit.`));
      const r = new FileReader();
      r.onload = () => resolve({ name: f.name, size: f.size, buffer: r.result });
      r.onerror = () => reject(new Error('The browser could not read the file.'));
      r.readAsArrayBuffer(f);
    });
  }
  function readFiles(input) {
    const files = input.files ? [...input.files] : [];
    if (!files.length) return Promise.reject(new Error('No file chosen.'));
    return Promise.all(files.map((f) => new Promise((resolve, reject) => {
      if (f.size > core.STATUS_MAX_BYTES) return reject(new Error('That file is larger than an avd-linecheck export should be (2 MB).'));
      const r = new FileReader();
      r.onload = () => resolve({ name: f.name, size: f.size, buffer: r.result });
      r.onerror = () => reject(new Error('The browser could not read the file.'));
      r.readAsArrayBuffer(f);
    })));
  }
  const kb = (n) => (n < 1024 ? `${n} bytes` : `${(n / 1024).toFixed(1)} KB`);
  for (const id of ['assessment-drop', 'prior-drop', 'linecheck-drop']) {
    const el = $(id);
    if (!el) continue;
    el.addEventListener('dragover', (e) => { e.preventDefault(); el.classList.add('over'); });
    el.addEventListener('dragleave', () => el.classList.remove('over'));
    el.addEventListener('drop', (e) => {
      e.preventDefault(); el.classList.remove('over');
      const input = el.querySelector('input[type=file]');
      if (e.dataTransfer && e.dataTransfer.files.length) { input.files = e.dataTransfer.files; input.dispatchEvent(new Event('change')); }
    });
  }
  if ($('linecheck-file')) {
    $('linecheck-file').addEventListener('change', async () => {
      $('linecheck-error').textContent = '';
      try {
        const files = await readFiles($('linecheck-file'));
        const defaultKind = $('linecheck-kind') ? $('linecheck-kind').value : 'office';
        const added = [];
        for (const f of files) {
          const text = new TextDecoder().decode(f.buffer);
          const { entries, error } = core.parseLinecheckExport(text, defaultKind);
          if (error) throw new Error(`${f.name}: ${error}`);
          added.push(...entries);
        }
        linecheckEntries.push(...added);
        $('linecheck-name').textContent = `${linecheckEntries.length} sample(s) loaded`;
        state.answers = readAnswers();
        save(); renderLinecheckSummary(); renderReview();
      } catch (e) { $('linecheck-error').textContent = e.message; }
      $('linecheck-file').value = '';
    });
  }
  $('assessment-file').addEventListener('change', async () => {
    $('assessment-error').textContent = ''; $('assessment-name').textContent = '';
    try {
      const f = await readFile($('assessment-file'));
      const text = new TextDecoder().decode(f.buffer);
      const { assessment, error } = core.parseAssessment(text);
      if (!assessment) throw new Error(error);
      const r = rv();
      r.assessment = assessment; r.sha256 = await core.sha256Hex(f.buffer); r.file = `${f.name}, ${kb(f.size)}`; r.built = false;
      r.rows = core.startReview(assessment, priorReview);
      if (!$('reviewedOn').value) $('reviewedOn').value = today();
      save(); renderReview(); renderSteps();
    } catch (e) { $('assessment-error').textContent = e.message; }
    $('assessment-file').value = '';
  });
  $('prior-file').addEventListener('change', async () => {
    $('prior-error').textContent = ''; $('prior-name').textContent = '';
    try {
      const f = await readFile($('prior-file'));
      let doc;
      try { doc = core.parseSafeJson(new TextDecoder().decode(f.buffer), core.STATUS_MAX_BYTES); } catch (e) {
        throw new Error(e && /depth|prototype|bytes/i.test(e.message) ? e.message : 'This isn\'t JSON.');
      }
      if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.schema !== 'avd-assessment-review/v1') throw new Error('This isn\'t an avd-assessment-review/v1 file.');
      const r = rv();
      if (r.assessment && doc.estate !== r.assessment.estate) throw new Error('This review is for another estate.');
      priorReview = doc; r.prior = `${f.name}, ${kb(f.size)}`;
      if (r.assessment) { r.rows = core.startReview(r.assessment, priorReview); r.built = false; }
      save(); renderReview(); renderSteps();
    } catch (e) { $('prior-error').textContent = e.message; }
    $('prior-file').value = '';
  });
  $('hide-pass').addEventListener('change', () => renderReview());

  function el(tag, props, children) {
    const n = document.createElement(tag);
    Object.assign(n, props || {});
    for (const c of children || []) n.append(c);
    return n;
  }
  function formatNaChip(nb) {
    if (!nb || !nb.total) return '';
    const parts = [];
    if (nb.waived) parts.push(`${nb.waived} waived`);
    if (nb.attested) parts.push(`${nb.attested} attested`);
    if (nb.substituted) parts.push(`${nb.substituted} substituted`);
    if (nb.structural) parts.push(`${nb.structural} structural`);
    if (nb.other) parts.push(`${nb.other} other`);
    return parts.length ? `${nb.total} N/A (${parts.join(', ')})` : `${nb.total} N/A`;
  }
  function naClassFor(reason) {
    if (reason === 'waived') return 'na-waived';
    if (reason === 'not-applicable-declared') return 'na-attested';
    if (reason === 'substituted-third-party' || reason === 'satisfied-by-alternate') return 'na-substituted';
    if (reason === 'not-applicable-structural') return 'na-structural';
    return '';
  }
  function renderDesignPanel(summary) {
    const box = $('review-design');
    const hint = $('review-interrogate-hint');
    if (!box) return;
    box.replaceChildren();
    if (!summary || !summary.hasData) {
      box.classList.add('hidden');
      if (hint) hint.classList.remove('hidden');
      return;
    }
    if (hint) hint.classList.add('hidden');
    box.classList.remove('hidden');
    const head = el('div', { className: 'design-head' }, [
      el('h3', { textContent: 'Scoped design analysis & constraints' })
    ]);
    const meta = el('div', { className: 'result-line' });
    if (summary.isMixed) {
      const dist = Object.entries(summary.presetDistribution).map(([k, v]) => `${v} ${k}`).join(', ');
      meta.append(el('span', { className: 'design-chip design-mixed', textContent: dist ? `Mixed (${dist})` : 'Mixed estate' }));
    } else if (summary.presetLabel) {
      meta.append(el('span', { className: 'design-chip', textContent: `Track: ${summary.presetLabel}` }));
    }
    if (summary.provisional) meta.append(el('span', { className: 'design-chip design-warn', textContent: 'Provisional' }));
    if (summary.interrogation) {
      const st = summary.interrogation.status;
      if (st === 'unsupported-environment') meta.append(el('span', { className: 'design-chip design-bad', textContent: 'Unsupported environment' }));
      else if (st) meta.append(el('span', { className: 'design-chip', textContent: `Interrogation: ${st}` }));
      if (summary.interrogation.costGuardOutcome) meta.append(el('span', { className: 'design-chip', textContent: `Cost guard: ${summary.interrogation.costGuardOutcome}` }));
    }
    if (summary.scopeDigest) {
      const short = summary.scopeDigest.length > 19 ? `${summary.scopeDigest.slice(0, 19)}...` : summary.scopeDigest;
      meta.append(el('code', { className: 'design-chip', textContent: `Digest: ${short}`, title: summary.scopeDigest }));
    }
    box.append(head, meta);
    if (summary.scopes.length) {
      const grid = el('div', { className: 'scope-grid' });
      for (const sc of summary.scopes) {
        const card = el('div', { className: 'scope-card' });
        const top = el('div', { className: 'scope-top' }, [
          el('code', { textContent: sc.scopeId }),
          el('span', { className: 'design-chip', textContent: sc.scopeKind })
        ]);
        card.append(top);
        const facts = [];
        if (sc.presetLabel) facts.push(`preset: ${sc.presetLabel}`);
        if (sc.isolationClass) facts.push(`isolation: ${sc.isolationClass}`);
        if (sc.availabilityClass) facts.push(`availability: ${sc.availabilityClass}`);
        if (facts.length) card.append(el('small', { textContent: facts.join(' | ') }));
        if (sc.provisional) card.append(el('span', { className: 'design-chip design-warn', textContent: 'provisional' }));
        if (sc.earE5) {
          const d = el('details', { className: 'prior-metrics' });
          d.append(el('summary', { textContent: 'Uncalibrated prior metrics (prior)' }));
          const pct = sc.earE5.insufficient ? 'Insufficient (<4 applicable)' : (sc.earE5.score !== null ? `${Math.round(sc.earE5.score * 100)}%` : 'N/A');
          const cov = sc.earE5.coverage !== null ? `${Math.round(sc.earE5.coverage * 100)}%` : 'N/A';
          const counts = sc.earE5.active !== null && sc.earE5.applicable !== null ? `${sc.earE5.active}/${sc.earE5.applicable}` : 'n/a';
          const flags = ['standing: prior (uncalibrated)'];
          if (sc.earE5.provisional) flags.push('provisional');
          if (sc.earE5.insufficient) flags.push('insufficient');
          d.append(
            el('div', { className: 'prior-row', textContent: `EAR_E5: ${pct} (${counts} active/applicable, coverage ${cov})` }),
            el('div', { className: 'prior-note', textContent: flags.join(' | ') })
          );
          card.append(d);
        }
        if (sc.fixedOverheadRatio) {
          const d = el('details', { className: 'prior-metrics' });
          d.append(el('summary', { textContent: 'Uncalibrated prior metrics (prior)' }));
          const fPct = sc.fixedOverheadRatio.ratio !== null ? `${Math.round(sc.fixedOverheadRatio.ratio * 100)}%` : 'N/A';
          const idle = sc.fixedOverheadRatio.idleMonthlyUsd !== null ? `$${sc.fixedOverheadRatio.idleMonthlyUsd.toFixed(0)}/mo` : 'N/A';
          d.append(
            el('div', { className: 'prior-row', textContent: `FOR: ${fPct} (idle fixed: ${idle})` }),
            el('div', { className: 'prior-note', textContent: `standing: ${sc.fixedOverheadRatio.standing || 'prior'} (uncalibrated)` })
          );
          card.append(d);
        }
        grid.append(card);
      }
      box.append(grid);
    }
    if (summary.constraintResults.length) {
      const wrap = el('div', { className: 'table-wrap design-constraints' });
      wrap.setAttribute('tabindex', '0');
      wrap.setAttribute('role', 'region');
      wrap.setAttribute('aria-label', 'Constraint results');
      const tbl = el('table');
      tbl.append(el('thead', {}, [el('tr', {}, [
        el('th', { scope: 'col', textContent: 'Rule' }),
        el('th', { scope: 'col', textContent: 'Scope' }),
        el('th', { scope: 'col', textContent: 'Outcome' }),
        el('th', { scope: 'col', textContent: 'Class / resolutions' })
      ])]));
      const tb = el('tbody');
      for (const cr of summary.constraintResults) {
        const out = String(cr.outcome || 'unresolved');
        const cls = out === 'allowed' ? 'o-pass' : (out === 'blocked' || out === 'violation' ? 'o-gap' : 'o-warn');
        const resText = [cr.class || '', Array.isArray(cr.resolutions) && cr.resolutions.length ? cr.resolutions.join(', ') : ''].filter(Boolean).join(' - ');
        tb.append(el('tr', {}, [
          el('td', {}, [el('code', { textContent: String(cr.ruleId || '') })]),
          el('td', {}, [el('code', { textContent: String(cr.scopeId || '') })]),
          el('td', {}, [el('span', { className: `outcome ${cls}`, textContent: out })]),
          el('td', { textContent: resText || (cr.waivable ? 'waivable' : '-') })
        ]));
      }
      tbl.append(tb);
      wrap.append(tbl);
      box.append(wrap);
    }
  }

  function renderReview() {
    const r = rv();
    $('assessment-name').textContent = r.file || '';
    $('prior-name').textContent = r.prior || '';
    $('review-body').classList.toggle('hidden', !r.assessment);
    if (!r.assessment) return;
    const c = r.assessment.counts;
    const decided = r.rows.filter((x) => x.disposition).length;
    const designSummary = core.summarizeDesignAnalysis(r.assessment);
    const resByCheck = new Map((r.assessment.results || []).map((x) => [x.check, x]));
    const summaryNodes = [
      el('span', { className: 'muted', textContent: `${r.assessment.estate}, ${r.rows.length} checks:` }),
      ...['gap', 'warn', 'unknown', 'pass'].map((o) => el('span', { className: `outcome o-${o}`, textContent: `${c[o]} ${OUTCOME_WORD[o]}` }))
    ];
    const naChip = formatNaChip(designSummary.naBreakdown);
    if (naChip) summaryNodes.push(el('span', { className: 'outcome o-not-applicable', textContent: naChip }));
    summaryNodes.push(el('span', { className: 'muted', textContent: `${decided} decided` }));
    $('review-summary').replaceChildren(...summaryNodes);
    const planeBox = $('review-planes');
    if (planeBox) {
      planeBox.replaceChildren();
      if (r.assessment.planes) {
        planeBox.append(el('span', { className: 'muted', textContent: 'Control planes:' }));
        for (const p of core.PLANES) {
          const ps = r.assessment.planes[p];
          if (!ps) continue;
          const label = core.PLANE_LABELS[p] || p;
          const pct = ps.score !== null && ps.score !== undefined ? `${Math.round(ps.score * 100)}%` : 'not assessed';
          planeBox.append(el('span', { className: 'muted', textContent: `${label}: ${pct}` }));
        }
      }
    }
    const sentBox = $('review-sentiment');
    if (sentBox) {
      sentBox.replaceChildren();
      const corr = core.correlateSentimentWithAssessment(
        state.answers.userSentiment ? { userSentiment: state.answers.userSentiment, reportedSymptoms: state.answers.reportedSymptoms } : null,
        r.assessment
      );
      sentBox.classList.toggle('hidden', !corr);
      if (corr) {
        const badgeClass = corr.outcome === 'gap' ? 'o-gap' : corr.outcome === 'warn' ? 'o-warn' : 'o-pass';
        sentBox.append(
          el('span', { className: `outcome ${badgeClass}`, textContent: corr.label }),
          el('span', { className: 'muted', textContent: corr.detail })
        );
      }
    }
    renderDesignPanel(designSummary);
    const diagBox = $('review-diagram');
    if (diagBox) {
      diagBox.replaceChildren();
      const model = core.buildAsIsDiagramModel(r.assessment, state.answers);
      if (model) {
        const planeGrid = el('div', { className: 'diag-grid' });
        for (const p of model.planes) {
          planeGrid.append(el('div', { className: 'diag-card' }, [
            el('strong', { textContent: p.label }),
            el('span', { className: `outcome o-${p.worst}`, textContent: OUTCOME_WORD[p.worst] || p.worst }),
            el('small', { textContent: `${p.counts.gap} gap, ${p.counts.warn} warn, ${p.counts.pass} pass` })
          ]));
        }
        const zoneGrid = el('div', { className: 'diag-grid' });
        for (const z of model.zones) {
          const topStr = z.topFindings.map((f) => `${f.check} (${f.outcome})`).join(', ') || 'All checks passing';
          zoneGrid.append(el('div', { className: 'diag-card' }, [
            el('strong', { textContent: z.label }),
            el('span', { className: `outcome o-${z.worst}`, textContent: OUTCOME_WORD[z.worst] || z.worst }),
            el('small', { textContent: `${z.counts.gap} gap, ${z.counts.warn} warn, ${z.counts.pass} pass` }),
            el('small', { textContent: topStr })
          ]));
        }
        diagBox.append(planeGrid, zoneGrid);
        blobLink('diagram-svg-download', core.buildAsIsSvg(r.assessment, state.answers), 'image/svg+xml');
        blobLink('diagram-mmd-download', core.buildAsIsMermaid(r.assessment, state.answers), 'text/plain');
        blobLink('diagram-drawio-download', core.buildAsIsDrawio(r.assessment, state.answers), 'application/xml');
      }
    }
    const hide = $('hide-pass').checked;
    const body = $('findings');
    body.replaceChildren();
    r.rows.forEach((row, i) => {
      const tr = el('tr');
      const res = resByCheck.get(row.check) || null;
      if (core.shouldHideFindingRow(row, res, hide)) tr.className = 'hidden-pass';
      const name = `d-${i}`;
      const title = core.checkTitle(row.check);
      const check = el('td', { className: 'check' }, [el('strong', { textContent: title }), el('code', { textContent: row.parentPlane || row.plane ? `${row.check} (${core.PLANE_LABELS[row.plane] || row.plane})` : row.check })]);
      if (res && res.inputProvenance) check.append(el('span', { className: 'prov-tag', textContent: core.PROVENANCE_LABELS[res.inputProvenance] || res.inputProvenance }));
      if (row.carriedForward) check.append(el('span', { className: 'carried', textContent: 'Carried forward: take a second look' }));
      const naMod = row.outcome === 'not-applicable' && res && res.reason ? ` ${naClassFor(res.reason)}` : '';
      const outLabel = row.outcome === 'not-applicable' && res && res.reason && core.NA_REASON_LABELS[res.reason] ? core.NA_REASON_LABELS[res.reason] : OUTCOME_WORD[row.outcome];
      const outcome = el('td', {}, [el('span', { className: `outcome o-${row.outcome}${naMod}`, textContent: outLabel })]);
      outcome.dataset.label = 'Outcome';
      const isNa = row.outcome === 'not-applicable';
      const seg = el('div', { className: 'segmented' });
      seg.setAttribute('role', 'radiogroup'); seg.setAttribute('aria-label', `Decision for ${title}`);
      for (const [v, label] of DISPOSITIONS) {
        const input = el('input', { type: 'radio', name, value: v, checked: row.disposition === v, disabled: isNa });
        input.addEventListener('change', () => {
          row.disposition = v; row.carriedForward = false;
          if (!core.REASONS[v].includes(row.reason)) row.reason = core.REASONS[v].length === 1 ? core.REASONS[v][0] : '';
          if (v === 'fix') delete row.reviewBy;
          r.built = false; save(); renderReview(); renderSteps();
          const again = document.querySelector(`input[name="${name}"][value="${v}"]`); if (again) again.focus();
        });
        seg.append(el('label', {}, [input, el('span', { textContent: label })]));
      }
      const decision = el('td', {}, [seg]); decision.dataset.label = 'Decision';
      const sel = el('select', { disabled: !row.disposition });
      sel.setAttribute('aria-label', `Reason for ${title}`);
      sel.append(el('option', { value: '', textContent: row.disposition ? 'Choose a reason' : 'Decide first' }));
      for (const code of row.disposition ? core.REASONS[row.disposition] : []) sel.append(el('option', { value: code, textContent: core.REASON_LABELS[code], selected: row.reason === code }));
      sel.addEventListener('change', () => { row.reason = sel.value; row.carriedForward = false; r.built = false; save(); });
      const reason = el('td', {}, [sel]); reason.dataset.label = 'Reason';
      const by = el('input', { type: 'text', value: row.reviewBy || '', placeholder: 'YYYY-MM-DD', disabled: row.disposition === 'fix' || !row.disposition, autocomplete: 'off' });
      by.setAttribute('aria-label', `Review ${title} again by`);
      by.addEventListener('input', () => { if (by.value.trim()) row.reviewBy = by.value.trim(); else delete row.reviewBy; r.built = false; save(); });
      const reviewBy = el('td', {}, [by]); reviewBy.dataset.label = 'Review by';
      const note = el('textarea', { className: 'prose', value: r.notes[row.check] || '' });
      note.setAttribute('aria-label', `Private note on ${title}`);
      note.addEventListener('input', () => { r.notes[row.check] = note.value; save(); });
      const noteCell = el('td', {}, [note]); noteCell.dataset.label = 'Private note';
      tr.append(check, outcome, decision, reason, reviewBy, noteCell);
      body.append(tr);
    });
    $('review-out').classList.toggle('hidden', !r.built);
  }
  $('notes-download-2').addEventListener('click', () => {
    blobLink('notes-download-2', core.notesMarkdown(readAnswers(), readNotes(), today(), rv().notes), 'text/markdown');
  });
  $('review-build').addEventListener('click', async () => {
    const r = rv();
    const { review, errors } = core.buildReview(r.assessment, r.sha256, r.rows, $('reviewedOn').value.trim());
    const box = $('review-errors'); box.replaceChildren();
    if (!review) {
      r.built = false; $('review-out').classList.add('hidden');
      box.append(el('div', { className: 'errors' }, [el('strong', { textContent: 'review.json needs a little more:' }), el('ul', {}, errors.map((e) => el('li', { textContent: e })))]));
      box.firstChild.setAttribute('role', 'alert');
      save(); renderSteps();
      return;
    }
    showCommand('review-cmd', core.reviewCommand(review));
    blobLink('review-download', core.reviewText(review), 'application/json');
    r.built = true; r.reviewedOn = review.reviewedOn; r.reviewSha = await core.sha256Hex(core.reviewText(review)); save();
    $('review-out').classList.remove('hidden'); renderSteps();
  });

  // ---- Plan ----
  // Built from the report summary and the decisions already in this browser, and the pinned method in
  // assess-catalog.js. The review only counts once review.json is built; its hash is taken from the same bytes
  // the download and the block write.
  const catalog = window.AssessCatalog;
  const pl = () => (state.plan = state.plan || { built: false, plannedOn: '', key: '' });
  const CHANGE_WORD = { 'lz-parameter': 'Parameter', 'lz-setting': 'Setting', manual: 'Manual' };
  // What a built plan depends on: the report, the built review and the date. A change to any of them makes it stale.
  const planKey = () => { const r = rv(); return JSON.stringify([r.sha256, !!r.built, r.reviewSha || '', r.built ? r.reviewedOn : '', r.built ? r.rows : [], pl().plannedOn]); };
  async function currentPlan() {
    const r = rv();
    let review = null;
    if (r.built && r.assessment) {
      review = core.buildReview(r.assessment, r.sha256, r.rows, r.reviewedOn || '').review;
      if (!review) return { plan: null, skipped: [], errors: ['The saved review can\'t be rebuilt: open Review and build review.json again.'] };
      if (!r.reviewSha) { r.reviewSha = await core.sha256Hex(core.reviewText(review)); save(); }
    }
    return core.buildPlan(r.assessment, r.sha256, review, r.reviewSha || '', catalog, pl().plannedOn);
  }
  function changeCell(ch) {
    if (ch.kind === 'manual') return el('span', { textContent: core.CODE_SHORT[ch.code] || ch.code });
    return el('span', {}, [el('strong', { textContent: `${CHANGE_WORD[ch.kind]} ` }), el('code', { textContent: ch.to !== undefined ? `${ch.name} = ${JSON.stringify(ch.to)}` : ch.name })]);
  }
  function fillPlanOut(plan, skipped) {
    showCommand('plan-cmd', core.planCommand(plan));
    blobLink('plan-download', JSON.stringify(plan, null, 2) + '\n', 'application/json');
    blobLink('plan-md-download', core.planMarkdown(plan, skipped, catalog), 'text/markdown');
  }
  let planRun = 0;
  async function renderPlan() {
    const r = rv(), p = pl(), run = ++planRun;
    $('plan-empty').classList.toggle('hidden', !!r.assessment);
    $('plan-body').classList.toggle('hidden', !r.assessment);
    if (!r.assessment) return;
    if (!p.plannedOn) { p.plannedOn = today(); save(); }
    if ($('plannedOn').value.trim() !== p.plannedOn) $('plannedOn').value = p.plannedOn;
    const { plan, skipped, errors } = await currentPlan();
    if (run !== planRun) return; // a newer render started while this one waited
    const undecided = r.rows.some((x) => x.disposition) && !r.built;
    $('plan-review-note').textContent = r.built ? 'Uses your review: Fix rows are planned, Accept and Defer rows are left out, and findings you didn\'t decide are planned as not reviewed.'
      : undecided ? 'You have decisions in Review that aren\'t built into review.json yet, so they don\'t count here. Build review.json to use them; until then every finding that isn\'t a pass is planned.'
        : 'No review yet, so every finding that isn\'t a pass is planned, marked not reviewed.';
    const body = $('plan-items'); body.replaceChildren(); $('plan-skipped').replaceChildren();
    if (p.built && p.key !== planKey()) { p.built = false; save(); renderSteps(); }
    $('plan-out').classList.toggle('hidden', !(p.built && plan));
    if (!plan) { $('plan-summary').replaceChildren(el('span', { className: 'muted', textContent: errors.join(' ') })); return; }
    if (p.built) fillPlanOut(plan, skipped);
    $('plan-summary').replaceChildren(el('span', { className: 'muted', textContent: `${plan.estate}: ${plan.items.length} to change, ${skipped.length} left out, method version ${plan.basis.method}` }));
    for (const it of plan.items) {
      const title = core.titleOf(it.check, catalog);
      const planeCell = el('td', { textContent: core.PLANE_LABELS[it.plane] || it.plane || 'Azure' }); planeCell.dataset.label = 'Plane';
      const check = el('td', { className: 'check' }, [el('strong', { textContent: title }), el('code', { textContent: it.check })]);
      if (it.source === 'unreviewed') check.append(el('span', { className: 'carried', textContent: 'Not reviewed' }));
      const outcome = el('td', {}, [el('span', { className: `outcome o-${it.outcome}`, textContent: `${OUTCOME_WORD[it.outcome]}, ${it.severity}` })]); outcome.dataset.label = 'Outcome';
      const change = el('td', {}, [changeCell(it.change)]); change.dataset.label = 'Change';
      const why = el('td', {}, it.claims.map((c) => el('code', { textContent: c }))); why.dataset.label = 'Why';
      const order = el('td', { textContent: String(it.order) }); order.dataset.label = 'Order';
      body.append(el('tr', {}, [order, planeCell, check, outcome, change, why]));
    }
    if (skipped.length) {
      $('plan-skipped').append(el('p', { className: 'label', textContent: 'Left out' }), el('ul', {}, skipped.map((s) => el('li', { textContent: `${core.titleOf(s.check, catalog)} (${s.check}, ${OUTCOME_WORD[s.outcome]}): ${core.skippedWhy(s)}` }))));
    }
  }
  let planTimer = 0;
  $('plannedOn').addEventListener('input', () => {
    pl().plannedOn = $('plannedOn').value.trim(); save();
    clearTimeout(planTimer); planTimer = setTimeout(() => { renderPlan(); renderSteps(); }, 300);
  });
  $('plan-build').addEventListener('click', async () => {
    const p = pl();
    p.plannedOn = $('plannedOn').value.trim();
    const { plan, skipped, errors } = await currentPlan();
    const box = $('plan-errors'); box.replaceChildren();
    if (!plan) {
      p.built = false; $('plan-out').classList.add('hidden');
      box.append(el('div', { className: 'errors' }, [el('strong', { textContent: 'plan.json needs a little more:' }), el('ul', {}, errors.map((e) => el('li', { textContent: e })))]));
      box.firstChild.setAttribute('role', 'alert');
      save(); renderSteps();
      return;
    }
    fillPlanOut(plan, skipped);
    p.built = true; p.key = planKey(); save();
    $('plan-out').classList.remove('hidden'); renderSteps();
  });

  // ---- Stepper ----
  // Every Discover screen is done once intake.json is built.
  const isDone = { collect: () => !!(state.collect && state.collect.status !== 'failed'), discover: () => !!state.intakeBuilt, analyze: () => !!(state.analyze && state.analyze.status !== 'failed'), review: () => !!(state.review && state.review.built), plan: () => !!(state.plan && state.plan.built && state.plan.key === planKey()) };
  // The steps, grouped by stage, twice: as the list down the left on a wide screen (#steps) and as the progress
  // bar over the step on a narrow one (#steps-bar), where each stage is as wide as its steps.
  function renderSteps() {
    const list = $('steps'), bar = $('steps-bar');
    list.replaceChildren(); bar.replaceChildren();
    let phase = null, segs = null, group = '';
    STEPS.forEach((s, i) => {
      const current = s.id === state.step, done = !current && isDone[s.stage]();
      if (s.stage !== group) {
        group = s.stage;
        const g = el('li', { className: 'group', textContent: NAMES[s.stage] }); g.setAttribute('aria-hidden', 'true'); list.append(g);
        phase = el('li', { className: 'phase' }); phase.dataset.steps = '0';
        segs = el('div', { className: 'segs' }); phase.append(el('span', { className: 'phase-name', textContent: NAMES[s.stage] }), segs); bar.append(phase);
      }
      phase.dataset.steps = String(Number(phase.dataset.steps) + 1);
      if (current) phase.classList.add('now');
      const label = `${i + 1}. ${s.label}${done ? ', done' : ''}`;
      const mark = current ? ' current' : done ? ' done' : '';
      const item = el('button', { className: `step${mark}` }, [el('span', { className: 'n', textContent: done ? '\u2713' : String(i + 1) }), el('span', { className: 'lbl', textContent: s.label })]);
      const seg = el('button', { className: `seg${mark}`, title: `${i + 1}. ${s.label}` });
      for (const b of [item, seg]) {
        b.type = 'button';
        b.setAttribute('aria-current', current ? 'step' : 'false');
        b.setAttribute('aria-label', label);
        b.addEventListener('click', () => go(s.id, true));
      }
      list.append(el('li', {}, [item])); segs.append(seg);
    });
    const i = IDS.indexOf(state.step);
    $('back').disabled = i === 0;
    $('next').disabled = i === IDS.length - 1;
    $('next').textContent = i < IDS.length - 1 ? `Next: ${STEPS[i + 1].label} \u2192` : 'Next \u2192';
    $('where').textContent = `${NAMES[stageOf()]} \u00b7 step ${i + 1} of ${IDS.length}`;
  }
  function go(step, focus) {
    if (!IDS.includes(step)) step = 'collect';
    state.step = step; save();
    for (const s of IDS) $(`stage-${s}`).classList.toggle('hidden', s !== step);
    if (step === 'plan') renderPlan();
    renderSteps();
    if (focus) { const h = $(`${step}-title`); h.setAttribute('tabindex', '-1'); h.focus(); }
  }
  $('back').addEventListener('click', () => go(IDS[Math.max(0, IDS.indexOf(state.step) - 1)], true));
  $('next').addEventListener('click', () => go(IDS[Math.min(IDS.length - 1, IDS.indexOf(state.step) + 1)], true));

  renderCommands(); syncRunIn(); fillDiscover(); renderCollect(); renderAnalyze();
  if (state.review && state.review.reviewedOn) $('reviewedOn').value = state.review.reviewedOn;
  renderReview(); go(state.step, false);
})();
