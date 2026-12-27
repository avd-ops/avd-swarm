/* CSP-safe theme and dev-mode helper for site/deploy/ (ADR 0064).
 * Replaces site/assets/theme.js on /deploy/ so no dynamic <style> injection (applyAdopter) runs under style-src 'self'.
 * Stores ONLY non-sensitive UI preferences (avd-ops-theme, avd-ops-devmode) in localStorage.
 * Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
 */
(function () {
  'use strict';

  const root = document.documentElement;
  const THEME_KEY = 'avd-ops-theme';
  const DEV_KEY = 'avd-ops-devmode';
  root.classList.add('js');

  function getMeta() {
    return document.querySelector('meta[name="color-scheme"]');
  }

  function systemPrefersDark() {
    try {
      return window.matchMedia('(prefers-color-scheme: dark)').matches;
    } catch (e) {
      return false;
    }
  }

  function readStorage(key) {
    try {
      return localStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }

  function getMode() {
    const saved = readStorage(THEME_KEY);
    return saved === 'light' || saved === 'dark' ? saved : 'system';
  }

  function isDarkRendered() {
    const mode = getMode();
    if (mode === 'dark') return true;
    if (mode === 'light') return false;
    return systemPrefersDark();
  }

  function applyTheme(mode) {
    const meta = getMeta();
    if (mode === 'light' || mode === 'dark') {
      root.setAttribute('data-theme', mode);
      if (meta) meta.setAttribute('content', mode);
    } else {
      root.removeAttribute('data-theme');
      if (meta) meta.setAttribute('content', 'light dark');
    }
  }

  function setMode(mode) {
    if (mode === 'light' || mode === 'dark') {
      try { localStorage.setItem(THEME_KEY, mode); } catch (e) { /* storage blocked */ }
      applyTheme(mode);
    } else {
      try { localStorage.removeItem(THEME_KEY); } catch (e) { /* storage blocked */ }
      applyTheme('system');
    }
  }

  // Two-state header toggle: flip to opposite of rendered scheme; if that matches OS, remove stored override.
  function toggleHeaderTheme() {
    const next = isDarkRendered() ? 'light' : 'dark';
    const sys = systemPrefersDark() ? 'dark' : 'light';
    if (next === sys) {
      setMode('system');
      return 'system';
    }
    setMode(next);
    return next;
  }

  function isDev() {
    return root.getAttribute('data-dev') === 'on';
  }

  function applyDev(on) {
    root.setAttribute('data-dev', on ? 'on' : 'off');
    const shells = document.querySelectorAll('.shell');
    for (let i = 0; i < shells.length; i++) shells[i].classList.toggle('dev-on', on);
  }

  function setDev(on) {
    const next = Boolean(on);
    try { localStorage.setItem(DEV_KEY, next ? 'on' : 'off'); } catch (e) { /* storage blocked */ }
    applyDev(next);
  }

  // Initial synchronous apply in <head> to prevent FOUC.
  applyTheme(getMode());
  const savedDev = readStorage(DEV_KEY);
  if (savedDev === 'on' || savedDev === 'off') applyDev(savedDev === 'on');

  window.addEventListener('storage', function (e) {
    if (e.key === THEME_KEY) applyTheme(getMode());
    if (e.key === DEV_KEY) {
      const next = readStorage(DEV_KEY);
      if (next === 'on' || next === 'off') applyDev(next === 'on');
    }
  });

  window.AvdOpsDeployTheme = {
    getMode: getMode,
    setMode: setMode,
    toggleHeaderTheme: toggleHeaderTheme,
    isDarkRendered: isDarkRendered,
    systemPrefersDark: systemPrefersDark,
    isDev: isDev,
    setDev: setDev,
  };
})();
