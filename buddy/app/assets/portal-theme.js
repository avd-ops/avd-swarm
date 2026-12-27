/* avd-ops portal theme v1.0.0. Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
   CSP-safe theme and dev-mode toggle for Zone A portals and Workbench (docs/assessment-portal-spec.md).
   Load synchronously in <head> without defer. Zero dynamic style elements, zero HTML-string sinks. */
(function () {
  var root = document.documentElement;
  var KEY = 'avd-ops-theme';
  var DEV_KEY = 'avd-ops-devmode';
  var ADOPTER_KEY = 'avd-ops-adopter-theme';
  root.classList.add('js');

  function syncColorScheme() {
    var t = root.getAttribute('data-theme');
    var val = (t === 'light' || t === 'dark') ? t : 'light dark';
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (!meta && document.head) {
      meta = document.createElement('meta');
      meta.setAttribute('name', 'color-scheme');
      document.head.appendChild(meta);
    }
    if (meta) meta.setAttribute('content', val);
  }

  try {
    var saved = localStorage.getItem(KEY);
    if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved);
  } catch (e) { /* storage blocked */ }
  syncColorScheme();

  try {
    var savedDev = localStorage.getItem(DEV_KEY);
    root.setAttribute('data-dev', savedDev === 'on' ? 'on' : 'off');
  } catch (e) {
    root.setAttribute('data-dev', 'off');
  }

  function isDark() {
    var t = root.getAttribute('data-theme');
    if (t) return t === 'dark';
    try { return window.matchMedia('(prefers-color-scheme: dark)').matches; } catch (e) { return false; }
  }

  function isDev() {
    return root.getAttribute('data-dev') === 'on';
  }

  function applyDev(on) {
    var next = Boolean(on);
    root.setAttribute('data-dev', next ? 'on' : 'off');
    var shells = document.querySelectorAll('.shell');
    for (var i = 0; i < shells.length; i++) shells[i].classList.toggle('dev-on', next);
    var devs = document.querySelectorAll('.shell .dev');
    var msg = next ? 'Hide contract and decision IDs (dev mode on)' : 'Show contract and decision IDs (dev mode)';
    for (var j = 0; j < devs.length; j++) {
      devs[j].setAttribute('aria-pressed', next ? 'true' : 'false');
      devs[j].setAttribute('aria-label', msg);
      devs[j].setAttribute('title', msg);
    }
    var nodes = document.querySelectorAll('[data-dev-text][data-pub-text]');
    for (var k = 0; k < nodes.length; k++) {
      nodes[k].textContent = next ? nodes[k].getAttribute('data-dev-text') : nodes[k].getAttribute('data-pub-text');
    }
    try { window.dispatchEvent(new CustomEvent('avd-ops-devmode', { detail: { dev: next } })); } catch (e) { /* old browser */ }
  }

  window.AvdOpsDev = {
    isOn: isDev,
    set: function (on) {
      var next = Boolean(on);
      try { localStorage.setItem(DEV_KEY, next ? 'on' : 'off'); } catch (e) { /* storage blocked */ }
      applyDev(next);
    }
  };

  function wire() {
    applyDev(isDev());
    var devs = document.querySelectorAll('.shell .dev');
    for (var d = 0; d < devs.length; d++) {
      devs[d].addEventListener('click', function () {
        window.AvdOpsDev.set(!isDev());
      });
    }

    var theme = document.querySelector('.shell .theme');
    var label = function () {
      if (theme) theme.setAttribute('aria-label', isDark() ? 'Switch to light theme' : 'Switch to dark theme');
    };
    if (theme) {
      label();
      theme.addEventListener('click', function () {
        var next = isDark() ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        syncColorScheme();
        try { localStorage.setItem(KEY, next); } catch (e) { /* storage blocked */ }
        label();
        try { document.dispatchEvent(new CustomEvent('avd-ops-adopter-theme', { detail: { theme: next } })); } catch (e) { /* old browser */ }
      });
      try { window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', label); } catch (e) { /* old browser */ }
    }

    try {
      window.addEventListener('storage', function (e) {
        if (!e) return;
        if (e.key === KEY) {
          if (e.newValue === 'light' || e.newValue === 'dark') root.setAttribute('data-theme', e.newValue);
          else root.removeAttribute('data-theme');
          syncColorScheme();
          label();
          try { document.dispatchEvent(new CustomEvent('avd-ops-adopter-theme', { detail: { theme: e.newValue || 'system' } })); } catch (err) { /* old browser */ }
        } else if (e.key === DEV_KEY) {
          applyDev(e.newValue === 'on');
        } else if (e.key === ADOPTER_KEY) {
          try { document.dispatchEvent(new CustomEvent('avd-ops-adopter-theme', { detail: { theme: isDark() ? 'dark' : 'light' } })); } catch (err) { /* old browser */ }
        }
      });
    } catch (e) { /* storage blocked */ }

    var notice = document.querySelector('.shell header.bar .notice');
    if (notice) {
      document.addEventListener('pointerdown', function (e) { if (notice.open && !notice.contains(e.target)) notice.open = false; });
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && notice.open) {
          notice.open = false;
          var sum = notice.querySelector('summary');
          if (sum) sum.focus();
        }
      });
      notice.addEventListener('focusout', function (e) {
        if (notice.open && e.relatedTarget && !notice.contains(e.relatedTarget)) notice.open = false;
      });
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
  else wire();
}());
