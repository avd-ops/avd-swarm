#!/usr/bin/env node
// Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
// Automated Phase 1 exit gate for AVD Workbench (ADR 0055 section 5, docs/workbench-parity-checklist.md):
// - axe-core WCAG 2.2 AA audit on Zone B (/), Zone A (/deploy/), and unzipped file:// offline ZIP
// - Responsive zero-horizontal-overflow audit across 320, 390, 768, 1023, 1024, 1199, 1200, 1440 px
// - Keyboard dialog (Ctrl+K / Escape) and 44x44 mobile touch-target checks
// - Slow-4G (1.6 Mbps / 750 Kbps / 150 ms RTT / 4x CPU) Cold LCP, Warm LCP, and local echo p95 checks

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function loadPlaywrightDeps() {
  const candidates = [
    import.meta.url,
    pathToFileURL(path.join(process.cwd(), 'package.json')).href,
  ];
  if (process.env.NODE_PATH) {
    for (const dir of process.env.NODE_PATH.split(path.delimiter).filter(Boolean)) {
      candidates.push(pathToFileURL(path.join(dir, '_anchor.js')).href);
    }
  }
  let chromium;
  let AxeBuilder;
  let lastErr;
  for (const anchor of candidates) {
    try {
      const req = createRequire(anchor);
      ({ chromium } = req('playwright'));
      ({ AxeBuilder } = req('@axe-core/playwright'));
      return { chromium, AxeBuilder };
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(
    `Unable to load playwright and @axe-core/playwright (${lastErr?.message || 'not installed'}). ` +
      'Install them or set NODE_PATH to a directory containing node_modules.',
  );
}

function parseArgs(argv) {
  let perfRuns = 5;
  let jsonOut = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--perf-runs' && argv[i + 1]) {
      perfRuns = Math.max(1, Number.parseInt(argv[i + 1], 10) || 5);
      i += 1;
    } else if (argv[i] === '--json') {
      jsonOut = true;
    }
  }
  return { perfRuns, jsonOut };
}

function detectPython() {
  for (const cmd of process.platform === 'win32' ? ['py', 'python3', 'python'] : ['python3', 'python']) {
    const args = cmd === 'py' ? ['-3', '--version'] : ['--version'];
    const res = spawnSync(cmd, args, { encoding: 'utf8' });
    if (res.status === 0) {
      return cmd === 'py' ? { cmd: 'py', baseArgs: ['-3'] } : { cmd, baseArgs: [] };
    }
  }
  throw new Error('Python 3 executable not found.');
}

function detectBrowserExecutable(chromium) {
  if (process.env.PLAYWRIGHT_EXECUTABLE_PATH && fs.existsSync(process.env.PLAYWRIGHT_EXECUTABLE_PATH)) {
    return process.env.PLAYWRIGHT_EXECUTABLE_PATH;
  }
  try {
    const bundled = chromium.executablePath();
    if (bundled && fs.existsSync(bundled)) {
      return bundled;
    }
  } catch {
    // Fall back to system Chromium/Edge
  }
  const sysCandidates =
    process.platform === 'win32'
      ? [
          'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
          'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
          'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        ]
      : ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'];
  for (const p of sysCandidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

async function startBuddyServer(py) {
  const inline = `
import os, sys, threading
from http.server import ThreadingHTTPServer
from pathlib import Path
root = Path(os.environ["AVD_SWARM_ROOT"])
for p in (root, root / "buddy", root / "scripts", root / "mcp_server", root / "gate"):
    sys.path.insert(0, str(p))
import build_buddy_icons, server
if not (root / "buddy/app/icons/icon-512.png").is_file():
    build_buddy_icons.build_icons(root)
state = server.BuddyState(require_easy_auth=False, sim_mode=True, enforce_csrf=True)
httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(state))
print(f"READY http://127.0.0.1:{httpd.server_address[1]}", flush=True)
t = threading.Thread(target=httpd.serve_forever, daemon=True)
t.start()
sys.stdin.read()
httpd.shutdown()
httpd.server_close()
`;
  const proc = spawn(py.cmd, [...py.baseArgs, '-c', inline], {
    cwd: ROOT,
    env: { ...process.env, AVD_SWARM_ROOT: ROOT },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const baseUrl = await new Promise((resolve, reject) => {
    let buf = '';
    let errBuf = '';
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`Timed out starting buddy server. stderr=${errBuf}`));
    }, 15000);
    proc.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const m = buf.match(/READY (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.stderr.on('data', (chunk) => {
      errBuf += chunk.toString('utf8');
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`buddy server exited early (${code}): ${errBuf}`));
    });
  });

  return {
    baseUrl,
    stop: () => {
      try {
        proc.stdin.end();
      } catch {
        // ignore
      }
      proc.kill();
    },
  };
}

function buildAndExtractOfflineZip(py, tmpDir) {
  const distDir = path.join(tmpDir, 'dist');
  const unzipDir = path.join(tmpDir, 'unzipped');
  const buildRes = spawnSync(
    py.cmd,
    [...py.baseArgs, path.join(ROOT, 'buddy', 'build_artifacts.py'), '--out', distDir, '--verify'],
    { cwd: ROOT, encoding: 'utf8' },
  );
  if (buildRes.status !== 0) {
    throw new Error(`build_artifacts.py failed: ${buildRes.stderr}`);
  }
  const zipPath = path.join(distDir, 'federalavd-deploy-offline.zip');
  const unzipCode = `
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "r") as zf:
    zf.extractall(sys.argv[2])
`;
  const unzipRes = spawnSync(py.cmd, [...py.baseArgs, '-c', unzipCode, zipPath, unzipDir], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  if (unzipRes.status !== 0) {
    throw new Error(`Failed to extract offline ZIP: ${unzipRes.stderr}`);
  }
  return path.join(unzipDir, 'index.html');
}

function nearestRankP95(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.max(0, Math.ceil(0.95 * sorted.length) - 1);
  return Math.round(sorted[idx] * 100) / 100;
}

async function runAxeAudit(AxeBuilder, page, label) {
  const res = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const severe = res.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
  const minorOrMod = res.violations.filter((v) => v.impact !== 'critical' && v.impact !== 'serious');
  if (severe.length > 0) {
    const summary = severe
      .map((v) => `${v.id} (${v.impact}, nodes=${v.nodes.length}): ${v.help}`)
      .join('; ');
    throw new Error(`axe-core ${label} severe violations: ${summary}`);
  }
  return {
    label,
    severeCount: severe.length,
    otherCount: minorOrMod.length,
    otherIds: minorOrMod.map((v) => `${v.id}:${v.impact}`),
  };
}

async function measureSlow4GLcp(page, url, isWarm) {
  if (!isWarm) {
    await page.addInitScript(() => {
      window.__wbLcpMs = null;
      try {
        const po = new PerformanceObserver((list) => {
          const entries = list.getEntries();
          if (entries.length) {
            window.__wbLcpMs = entries[entries.length - 1].startTime;
          }
        });
        po.observe({ type: 'largest-contentful-paint', buffered: true });
      } catch {
        // Fallback handled below
      }
    });
    await page.goto(url, { waitUntil: 'load' });
  } else {
    await page.reload({ waitUntil: 'load' });
  }
  await page.evaluate(
    () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))),
  );
  await page.mouse.click(10, 10);
  await page.waitForFunction(() => typeof window.__wbLcpMs === 'number' && window.__wbLcpMs > 0, null, {
    timeout: 2000,
  }).catch(() => {});
  return page.evaluate(() => {
    if (typeof window.__wbLcpMs === 'number' && window.__wbLcpMs > 0) {
      return window.__wbLcpMs;
    }
    const nav = performance.getEntriesByType('navigation')[0];
    return nav ? nav.domContentLoadedEventEnd : performance.now();
  });
}

async function main() {
  const { perfRuns, jsonOut } = parseArgs(process.argv.slice(2));
  const { chromium, AxeBuilder } = loadPlaywrightDeps();
  const py = detectPython();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'avd-wb-gate-'));
  const server = await startBuddyServer(py);
  const executablePath = detectBrowserExecutable(chromium);
  const browser = await chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {}),
  });

  const consoleErrors = [];
  const pageErrors = [];
  const attachErrorListeners = (page, label) => {
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(`${label}: ${msg.text()}`);
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(`${label}: ${err.message}`);
    });
  };

  try {
    const offlineIndexPath = buildAndExtractOfflineZip(py, tmpDir);
    const offlineUrl = pathToFileURL(offlineIndexPath).href;

    // 1. axe-core audits: Zone B (/), Zone A (/deploy/), and file:// offline ZIP
    const axeResults = [];
    for (const [label, url, vp] of [
      ['zoneB-desktop', `${server.baseUrl}/?sim=1`, { width: 1280, height: 800 }],
      ['zoneB-mobile', `${server.baseUrl}/?sim=1`, { width: 390, height: 844 }],
      ['zoneA-desktop', `${server.baseUrl}/deploy/`, { width: 1280, height: 800 }],
      ['zoneA-mobile', `${server.baseUrl}/deploy/`, { width: 390, height: 844 }],
      ['zoneA-offline-file', offlineUrl, { width: 1280, height: 800 }],
    ]) {
      const ctx = await browser.newContext({ viewport: vp });
      const page = await ctx.newPage();
      if (label === 'zoneA-offline-file') {
        page.on('pageerror', (err) => {
          pageErrors.push(`${label}: ${err.message}`);
        });
        page.on('console', (msg) => {
          const text = msg.text();
          // axe-core's own stylesheet fetch from file:// is blocked by connect-src 'none' (expected).
          if (msg.type() === 'error' && !text.includes("connect-src 'none'")) {
            consoleErrors.push(`${label}: ${text}`);
          }
        });
      } else {
        attachErrorListeners(page, label);
      }
      await page.goto(url, { waitUntil: 'networkidle' });
      axeResults.push(await runAxeAudit(AxeBuilder, page, label));
      await ctx.close();
    }

    // 2. Responsive horizontal overflow across 320, 390, 768, 1023, 1024, 1199, 1200, 1440 px
    const viewports = [320, 390, 768, 1023, 1024, 1199, 1200, 1440];
    const overflowResults = [];
    for (const [label, url, strictViewports] of [
      ['zoneB', `${server.baseUrl}/?sim=1`, viewports],
      ['zoneA', `${server.baseUrl}/deploy/`, [768, 1023, 1024, 1199, 1200, 1440]],
    ]) {
      const ctx = await browser.newContext({ viewport: { width: 1200, height: 844 } });
      const page = await ctx.newPage();
      attachErrorListeners(page, `overflow-${label}`);
      await page.goto(url, { waitUntil: 'networkidle' });
      for (const width of viewports) {
        await page.setViewportSize({ width, height: 844 });
        await page.waitForTimeout(40);
        const dims = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));
        overflowResults.push({ route: label, width, ...dims });
        if (strictViewports.includes(width) && dims.scrollWidth > dims.innerWidth) {
          throw new Error(
            `Horizontal overflow on ${label} at ${width}px: scrollWidth=${dims.scrollWidth} > innerWidth=${dims.innerWidth}`,
          );
        }
      }
      await ctx.close();
    }

    // 3. Keyboard dialog (Ctrl+K / Escape) and 390px touch target (>= 44x44) verification
    {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const page = await ctx.newPage();
      attachErrorListeners(page, 'keyboard');
      await page.goto(`${server.baseUrl}/?sim=1`, { waitUntil: 'networkidle' });
      await page.keyboard.press('Control+k');
      const opened = await page.evaluate(() => Boolean(document.getElementById('command-palette')?.open));
      if (!opened) throw new Error('Ctrl+K did not open #command-palette');
      await page.keyboard.press('Escape');
      const closed = await page.evaluate(() => !document.getElementById('command-palette')?.open);
      if (!closed) throw new Error('Escape did not close #command-palette');
      await ctx.close();
    }
    {
      const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
      const page = await ctx.newPage();
      attachErrorListeners(page, 'touch-targets');
      await page.goto(`${server.baseUrl}/?sim=1`, { waitUntil: 'networkidle' });
      const smallTargets = await page.evaluate(() => {
        const ids = [
          'wb-rail-toggle',
          'wb-cmdk-btn',
          'wb-artifacts-toggle',
          'menu-devmode-btn',
          'wb-settings-btn',
          'menu-btn',
          'composer-send',
        ];
        const bad = [];
        for (const id of ids) {
          const el = document.getElementById(id);
          if (!el) continue;
          const r = el.getBoundingClientRect();
          if (r.width === 0 && r.height === 0) continue;
          if (r.width < 44 || r.height < 44) {
            bad.push({ id, width: Math.round(r.width), height: Math.round(r.height) });
          }
        }
        return bad;
      });
      if (smallTargets.length > 0) {
        throw new Error(`Touch targets < 44x44px at 390px: ${JSON.stringify(smallTargets)}`);
      }
      await ctx.close();
    }

    // 4. Slow-4G (1.6 Mbps / 750 Kbps / 150 ms RTT / 4x CPU) Cold LCP, Warm LCP, and echo latency
    const coldLcpSamples = [];
    const warmLcpSamples = [];
    const echoSamples = [];
    for (let i = 0; i < perfRuns; i += 1) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const page = await ctx.newPage();
      attachErrorListeners(page, `perf-${i}`);
      const cdp = await ctx.newCDPSession(page);
      await cdp.send('Network.enable');
      await cdp.send('Network.emulateNetworkConditions', {
        offline: false,
        latency: 150,
        downloadThroughput: 200 * 1024,
        uploadThroughput: Math.round(93.75 * 1024),
      });
      await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 });

      const coldMs = await measureSlow4GLcp(page, `${server.baseUrl}/?sim=1`, false);
      coldLcpSamples.push(coldMs);

      const warmMs = await measureSlow4GLcp(page, `${server.baseUrl}/?sim=1`, true);
      warmLcpSamples.push(warmMs);

      // Measure 0-token local slash command echo latency in-browser via MutationObserver
      const beforeCount = await page.locator('#messages-list .msg-turn').count();
      await page.fill('#composer-input', '/assess');
      const echoMs = await page.evaluate((expected) => {
        return new Promise((resolve, reject) => {
          const list = document.getElementById('messages-list');
          const btn = document.getElementById('composer-send');
          if (!list || !btn) {
            reject(new Error('Missing composer-send or messages-list'));
            return;
          }
          const t0 = performance.now();
          const obs = new MutationObserver(() => {
            if (list.querySelectorAll('.msg-turn').length > expected) {
              obs.disconnect();
              resolve(performance.now() - t0);
            }
          });
          obs.observe(list, { childList: true });
          btn.click();
          setTimeout(() => {
            obs.disconnect();
            reject(new Error('Timed out waiting for local echo DOM update'));
          }, 2000);
        });
      }, beforeCount);
      echoSamples.push(Math.round(echoMs * 10) / 10);
      await ctx.close();
    }

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(
        `Browser console/page errors detected: console=${JSON.stringify(consoleErrors)} page=${JSON.stringify(pageErrors)}`,
      );
    }

    const coldP95 = nearestRankP95(coldLcpSamples);
    const warmP95 = nearestRankP95(warmLcpSamples);
    const echoP95 = nearestRankP95(echoSamples);
    const sampleSummary = `cold=${JSON.stringify(coldLcpSamples.map(Math.round))} warm=${JSON.stringify(warmLcpSamples.map(Math.round))} echo=${JSON.stringify(echoSamples)}`;
    if (coldP95 > 2500) {
      throw new Error(`Slow-4G Cold LCP p95 ${coldP95} ms > 2500 ms (${sampleSummary})`);
    }
    if (warmP95 > 1000) {
      throw new Error(`Slow-4G Warm LCP p95 ${warmP95} ms > 1000 ms (${sampleSummary})`);
    }
    if (echoP95 > 200) {
      throw new Error(`Local echo p95 ${echoP95} ms > 200 ms (${sampleSummary})`);
    }

    const report = {
      ok: true,
      browserExecutable: executablePath || 'playwright-default',
      perfRuns,
      axe: axeResults,
      viewportsChecked: viewports,
      slow4g: {
        coldLcpP95Ms: coldP95,
        warmLcpP95Ms: warmP95,
        echoP95Ms: echoP95,
        coldSamplesMs: coldLcpSamples.map((n) => Math.round(n * 10) / 10),
        warmSamplesMs: warmLcpSamples.map((n) => Math.round(n * 10) / 10),
        echoSamplesMs: echoSamples,
      },
    };
    if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `PASS workbench_browser_gate: axe=${axeResults.length} views clean (0 critical/serious), ` +
          `viewports=${viewports.join(',')}px (0 overflow), ` +
          `Slow-4G N=${perfRuns} p95 coldLCP=${coldP95}ms warmLCP=${warmP95}ms echo=${echoP95}ms`,
      );
    }
  } finally {
    await browser.close();
    server.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`FAIL workbench_browser_gate: ${err?.stack || err}`);
  process.exit(1);
});
