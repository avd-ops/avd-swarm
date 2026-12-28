/* AVD Workbench Phase 1 3-pane controller (docs/workbench-spec.md).
   Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
   Zero innerHTML (Trusted Types native compliance); https:-only links; zero in-app approve buttons;
   handles Tier 1 #token= fragment exchange, CSRF token sharing, Ctrl+K dialog, Artifact tabs, and @-mentions. */

(function (global) {
  "use strict";

  const DEMO_ARTIFACTS = {
    posture: {
      schemaVersion: "estate-posture/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        planes: [
          { id: "azure", status: "ok", gapCount: 1 },
          { id: "entra", status: "ok", gapCount: 1 },
          { id: "intune", status: "ok", gapCount: 1 },
          { id: "m365", status: "ok", gapCount: 1 },
          { id: "power-platform", status: "ok", gapCount: 1 }
        ],
        poolSummaries: [
          { poolRef: "hp-pooled-01", hostCount: 4, healthyCount: 4, activeSessions: 18, status: "healthy" }
        ],
        poolCount: 1,
        activeL1Quarantines: [
          {
            hostRef: "sh-pooled-05",
            readOnly: true,
            revertCountdownSeconds: 720,
            autoscaleDoubleBillingRisk: true,
            l3ChecklistRef: "l3-sec-hold-01"
          }
        ],
        quarantineCount: 1,
        logAnalyticsMeters: {
          dailyQuotaGb: 0.05,
          billingAccountPaygGb: "unknown",
          estimatedBillableIngestionGb: 0,
          paidScanGb: 0,
          overQuotaDetected: false
        }
      }
    },
    plan: {
      schemaVersion: "plan-gate-inspector/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        planId: "plan-20261108-01",
        fullPlanHash64: "9a4f1c2e8b1034d567e890ab12cd34ef567890abcdef1234567890abcdef1234",
        actionId: "host.restart-agent",
        actionKind: "host-action",
        autonomyTier: "L2",
        gateStatus: "ready",
        blastRadius: "1 of 6 session hosts (0 active sessions)",
        preconditions: [
          { name: "allowNewSession", status: "pass", blocking: false },
          { name: "heartbeatFresh", status: "pass", blocking: false },
          { name: "powerLocked", status: "pass", blocking: false },
          { name: "scalingExcluded", status: "pass", blocking: false },
          { name: "serviceHealthClear", status: "pass", blocking: false }
        ],
        rollback: "Restore allowNewSession=true on sh-pooled-03",
        approvalRoute: "https://github.com/avd-ops/avd-swarm/actions?plan=plan-20261108-01"
      }
    },
    evidence: {
      schemaVersion: "evidence-console/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        queries: [
          { kqlId: "wvd-agent-health-latest-7d", tablePlan: "analytics", status: "dry-run", maxTimespan: "P7D", rowCap: 200, estimatedScanGb: 0.5 },
          { kqlId: "wvd-session-diagnostics-basic-24h", tablePlan: "basic", status: "refused", maxTimespan: "PT24H", rowCap: 100, estimatedScanGb: 5.0 }
        ],
        logAnalyticsCap: { prepaidBasicAuxGb: 0, analyticsDailyQuotaGb: 0.05 },
        snippets: []
      }
    },
    deploy: {
      schemaVersion: "deploy-blueprint/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        parametersFilePath: "parameters/demo-eus2.parameters.json",
        cloudEnvironment: "commercial",
        validationStatus: "passed",
        monthlyEstimateUsd: 0
      }
    },
    benchmark: {
      schemaVersion: "benchmark-optimize/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        curveMode: "paired-ab",
        source: "synthetic",
        verdict: "inconclusive",
        completionRate: 1.0,
        timeoutRate: 0.0,
        costSettled: true
      }
    }
  };

  const ADOPTER_THEME_KEY = "avd-ops-adopter-theme";
  const VALID_PALETTES = new Set(["teal", "cobalt", "slate", "forest", "amber"]);
  const VALID_FONTS = new Set(["grotesk-inter", "grotesk-plex", "system-sans", "editorial-serif", "grotesk-sans"]);
  const DEFAULT_HOSTED_ZONE_A_BASE = "https://avd-ops.app/workbench/";
  const STATIC_LEARN_ALLOWLIST = new Set([
    "https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview",
    "https://learn.microsoft.com/azure/virtual-desktop/hybrid-overview",
    "https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid",
    "https://learn.microsoft.com/azure/virtual-desktop/licensing",
    "https://learn.microsoft.com/azure/azure-local/concepts/billing",
    "https://learn.microsoft.com/azure/azure-local/manage/disconnected-operations-overview",
    "https://learn.microsoft.com/azure/azure-arc/servers/overview"
  ]);
  const PLACEMENT_LABELS = {
    "azure": "Azure",
    "azure-local": "Azure Local",
    "avd-hybrid": "AVD Hybrid",
    "mixed": "Mixed"
  };
  let runtimeTier = "demo";
  let isUnauthenticated = false;
  let hostedStaticBaseUrl = DEFAULT_HOSTED_ZONE_A_BASE;

  function safeStaticBaseUrl(rawUrl) {
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol !== "https:" || u.username || u.password || u.port) return DEFAULT_HOSTED_ZONE_A_BASE;
      const href = u.origin + u.pathname;
      return href.endsWith("/") ? href : href + "/";
    } catch (_err) {
      return DEFAULT_HOSTED_ZONE_A_BASE;
    }
  }

  function resolveZoneAHref(subpath) {
    const clean = String(subpath || "").replace(/^\/+/, "");
    if (runtimeTier === "hosted") {
      return hostedStaticBaseUrl + clean;
    }
    return clean;
  }

  function readAdopterTheme() {
    try {
      const raw = window.localStorage.getItem(ADOPTER_THEME_KEY);
      if (!raw) return { presetId: "teal", fontId: "grotesk-inter" };
      const parsed = JSON.parse(raw);
      return {
        presetId: parsed && VALID_PALETTES.has(parsed.presetId) ? parsed.presetId : "teal",
        fontId: parsed && VALID_FONTS.has(parsed.fontId) ? parsed.fontId : "grotesk-inter"
      };
    } catch (_err) {
      return { presetId: "teal", fontId: "grotesk-inter" };
    }
  }

  function applyAdopterTheme(cfg) {
    if (typeof document === "undefined" || !document.documentElement) return;
    const root = document.documentElement;
    if (cfg.presetId && cfg.presetId !== "teal") root.setAttribute("data-palette", cfg.presetId);
    else root.removeAttribute("data-palette");
    if (cfg.fontId && cfg.fontId !== "grotesk-inter") root.setAttribute("data-font", cfg.fontId);
    else root.removeAttribute("data-font");
  }

  function wireAdopterTheme() {
    const current = readAdopterTheme();
    applyAdopterTheme(current);
    const paletteSel = document.getElementById("setting-palette");
    const fontSel = document.getElementById("setting-font");
    if (paletteSel) paletteSel.value = current.presetId;
    if (fontSel) fontSel.value = current.fontId;

    function persist() {
      const next = {
        presetId: paletteSel && VALID_PALETTES.has(paletteSel.value) ? paletteSel.value : "teal",
        fontId: fontSel && VALID_FONTS.has(fontSel.value) ? fontSel.value : "grotesk-inter"
      };
      applyAdopterTheme(next);
      try {
        window.localStorage.setItem(ADOPTER_THEME_KEY, JSON.stringify(next));
      } catch (_err) {
        // storage blocked
      }
    }

    if (paletteSel) paletteSel.addEventListener("change", persist);
    if (fontSel) fontSel.addEventListener("change", persist);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function safeApprovalHref(rawUrl) {
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol !== "https:" || u.hostname !== "github.com" || u.username || u.password || u.port) return null;
      if (u.pathname.includes("%2f") || u.pathname.includes("%2F")) return null;
      if (!u.pathname.startsWith("/avd-ops/")) return null;
      return u.toString();
    } catch (_err) {
      return null;
    }
  }

  function safeLearnHref(rawUrl) {
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol !== "https:" || u.username || u.password || u.port) return null;
      if (u.hostname !== "learn.microsoft.com" || u.search || u.hash) return null;
      const href = u.toString();
      return STATIC_LEARN_ALLOWLIST.has(href) ? href : null;
    } catch (_err) {
      return null;
    }
  }

  function renderPosture(env) {
    const root = document.getElementById("wb-posture-body");
    if (!root) return;
    if (env && typeof env.runtimeTier === "string" && env.runtimeTier) {
      runtimeTier = env.runtimeTier;
    }
    root.replaceChildren();
    const p = (env && env.payload) || {};
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + ((env && env.schemaVersion) || "estate-posture/v1") + " · redacted: " + String(Boolean(env && env.redacted))));

    const poolHead = el("h3", "wb-art-h", "Host pools (" + String(p.poolCount || 0) + " post-exclusion)");
    root.appendChild(poolHead);
    const poolList = el("ul", "wb-art-list");
    let hasHybridPool = false;
    for (const pool of p.poolSummaries || []) {
      const row = el("li", "wb-art-row");
      row.appendChild(document.createTextNode(
        String(pool.poolRef || "pool-unknown") + " · " + String(pool.healthyCount ?? 0) + "/" + String(pool.hostCount ?? 0) + " healthy · " + String(pool.activeSessions ?? 0) + " sessions"
      ));
      if (pool && typeof pool.hostPlacement === "string" && Object.prototype.hasOwnProperty.call(PLACEMENT_LABELS, pool.hostPlacement)) {
        row.appendChild(document.createTextNode(" "));
        row.appendChild(el("span", "wb-placement-badge", PLACEMENT_LABELS[pool.hostPlacement]));
        if (pool.hostPlacement === "avd-hybrid") {
          hasHybridPool = true;
        }
      }
      poolList.appendChild(row);
    }
    root.appendChild(poolList);

    if (p.azureLocal && typeof p.azureLocal === "object" && !Array.isArray(p.azureLocal)) {
      root.appendChild(el("h3", "wb-art-h", "Azure Local & Arc posture"));
      const azCard = el("div", "wb-art-card");
      const al = p.azureLocal;
      azCard.appendChild(el("div", "wb-art-sub", "Clusters: " + String(Number(al.clusters) || 0) + " (23H2+: " + String(Number(al.clustersRegistered23h2Plus) || 0) + ")"));
      azCard.appendChild(el("div", "wb-art-sub", "Custom locations: " + String(Number(al.customLocations) || 0) + " · VM instances: " + String(Number(al.vmInstances) || 0)));
      azCard.appendChild(el("div", "wb-art-sub", "Connected Machine agent connected: " + String(Number(al.connectedMachineAgentConnected) || 0)));
      root.appendChild(azCard);
    }

    if (p.hybridIdleSpendWarning === true || hasHybridPool) {
      const warnCard = el("div", "wb-art-card wb-caution-card");
      warnCard.appendChild(el("strong", "", "AVD Hybrid idle-spend warning"));
      warnCard.appendChild(el("div", "wb-art-sub", "External hypervisor/cloud schedules own 24/7 idle-cost control on avd-hybrid pools (AVD Autoscale and Start VM on Connect are ignored)."));
      root.appendChild(warnCard);
    }

    const l1Head = el("h3", "wb-art-h", "L1 quarantines — read-only (" + String(p.quarantineCount || 0) + ")");
    root.appendChild(l1Head);
    for (const q of p.activeL1Quarantines || []) {
      const card = el("div", "wb-art-card wb-caution-card");
      card.appendChild(el("strong", "", q.hostRef + " (alert-only observer)"));
      const mins = Math.ceil((Number(q.revertCountdownSeconds) || 0) / 60);
      card.appendChild(el("div", "wb-art-sub", "Auto-revert countdown: " + mins + "m"));
      card.appendChild(el("div", "wb-art-sub", "Autoscale double-billing check: " + (q.autoscaleDoubleBillingRisk ? "active" : "clear")));
      root.appendChild(card);
    }

    const meters = p.logAnalyticsMeters || {};
    root.appendChild(el("h3", "wb-art-h", "Log Analytics meters"));
    const mCard = el("div", "wb-art-card");
    mCard.appendChild(el("div", "wb-art-sub", "Daily Analytics quota: " + String(meters.dailyQuotaGb ?? 0.05) + " GB"));
    mCard.appendChild(el("div", "wb-art-sub", "Billing Account PAYG: " + String(meters.billingAccountPaygGb ?? "unknown")));
    mCard.appendChild(el("div", "wb-art-sub", "Paid scan GB: " + String(meters.paidScanGb ?? 0)));
    root.appendChild(mCard);

    root.appendChild(el("h3", "wb-art-h", "Assess & status tools (Zone A)"));
    const assessLink = el("a", "cta ghost wb-route-link", "Open Assessment portal");
    assessLink.setAttribute("href", resolveZoneAHref("assess/"));
    if (runtimeTier === "hosted") {
      assessLink.target = "_blank";
      assessLink.rel = "noopener noreferrer";
    }
    root.appendChild(assessLink);

    const statusLink = el("a", "cta ghost wb-route-link", "Open Estate status dashboard");
    statusLink.setAttribute("href", resolveZoneAHref("status/"));
    if (runtimeTier === "hosted") {
      statusLink.target = "_blank";
      statusLink.rel = "noopener noreferrer";
    }
    root.appendChild(statusLink);
  }

  function renderPlan(env) {
    const root = document.getElementById("wb-plan-body");
    if (!root) return;
    root.replaceChildren();
    const p = (env && env.payload) || {};
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + (p.autonomyTier || "L2") + " out-of-band · zero approve button"));

    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", (p.actionId || "unknown") + " (" + (p.gateStatus || "preview") + ")"));
    card.appendChild(el("p", "wb-art-sub", "Plan ID: " + (p.planId || "unknown")));
    card.appendChild(el("p", "wb-art-sub", "Blast radius: " + (p.blastRadius || "single-host")));
    const hashEl = el("code", "wb-hash-full", String(p.fullPlanHash64 || ""));
    card.appendChild(hashEl);
    root.appendChild(card);

    root.appendChild(el("h3", "wb-art-h", "Preconditions (unknown = blocking)"));
    const preList = el("ul", "wb-art-list");
    for (const pre of p.preconditions || []) {
      const mark = pre.status === "pass" ? "[x]" : (pre.status === "unknown" ? "[?]" : "[!]");
      preList.appendChild(el("li", "wb-art-row", mark + " " + pre.name + " (" + pre.status + ")"));
    }
    root.appendChild(preList);

    root.appendChild(el("p", "wb-art-sub", "Rollback: " + String(p.rollback || "explicit rollback required")));

    const href = safeApprovalHref(p.approvalRoute);
    if (href) {
      const link = el("a", "cta ghost wb-route-link", "Review and approve in GitHub");
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer nofollow";
      root.appendChild(link);
    }
  }

  function renderEvidence(env) {
    const root = document.getElementById("wb-evidence-body");
    if (!root) return;
    root.replaceChildren();
    const p = (env && env.payload) || {};
    const cap = p.logAnalyticsCap || {};
    root.appendChild(el("p", "wb-art-meta", "Basic/Aux prepaid cap: " + String(cap.prepaidBasicAuxGb ?? 0) + " GB · Analytics quota: " + String(cap.analyticsDailyQuotaGb ?? 0.05) + " GB/day"));
    const list = el("ul", "wb-art-list");
    for (const q of p.queries || []) {
      const row = el("li", "wb-art-row wb-art-stack");
      row.appendChild(el("strong", "", q.kqlId));
      row.appendChild(el("span", "wb-art-sub", q.tablePlan + " · " + q.status + " · max " + q.maxTimespan + " · est " + q.estimatedScanGb + " GB"));
      list.appendChild(row);
    }
    root.appendChild(list);
  }

  function renderDeploy(env) {
    const root = document.getElementById("wb-deploy-body");
    if (!root) return;
    root.replaceChildren();
    const p = (env && env.payload) || {};
    const isByo = Boolean(
      (env && env.schemaVersion === "byo-blueprint/v1") ||
      p.deployerContract === "none" ||
      p.schema === "byo-deployer-handoff/v1"
    );

    if (isByo) {
      root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + ((env && env.schemaVersion) || "byo-blueprint/v1") + " · BYO deployer handoff"));
      const card = el("div", "wb-art-card");
      const titleRow = el("div", "");
      titleRow.appendChild(el("strong", "", "BYO Deployer Handoff"));
      if (typeof p.hostPlacement === "string" && Object.prototype.hasOwnProperty.call(PLACEMENT_LABELS, p.hostPlacement)) {
        titleRow.appendChild(document.createTextNode(" "));
        titleRow.appendChild(el("span", "wb-placement-badge", PLACEMENT_LABELS[p.hostPlacement]));
      }
      card.appendChild(titleRow);
      card.appendChild(el("p", "wb-art-sub", "deployerContract: none · reasonCode: " + String(p.reasonCode || "byo-deployer-required")));
      if (p.reason) {
        card.appendChild(el("p", "wb-art-sub", String(p.reason)));
      }
      card.appendChild(el("p", "wb-art-sub", "Cloud: " + String(p.cloud || "commercial") + " · Connectivity: " + String(p.connectivity || "connected") + " · Identity: " + String(p.identityConstraints || "undecided") + " · Profile storage: " + String(p.profileStorageType || "local-smb")));
      root.appendChild(card);

      if (p.hostPlacement === "avd-hybrid" || p.hostPlacement === "mixed") {
        const warnCard = el("div", "wb-art-card wb-caution-card");
        warnCard.appendChild(el("strong", "", "AVD Hybrid idle-spend warning"));
        warnCard.appendChild(el("div", "wb-art-sub", "External hypervisor/cloud schedules own 24/7 idle-cost control (AVD Autoscale and Start VM on Connect are ignored)."));
        root.appendChild(warnCard);
      }

      if (Array.isArray(p.billingDisclosures) && p.billingDisclosures.length > 0) {
        root.appendChild(el("h3", "wb-art-h", "Billing disclosures"));
        const bList = el("ul", "wb-art-list");
        for (const item of p.billingDisclosures) {
          if (!item || typeof item !== "object") continue;
          const li = el("li", "wb-art-row wb-art-stack");
          const status = item.pricingStatus === "manual-ceiling" && Number(item.manualCeilingUsd) > 0
            ? "manual ceiling: $" + String(item.manualCeilingUsd)
            : String(item.pricingStatus || "unknown");
          li.appendChild(el("strong", "", String(item.area || item.id || "Billing") + " (" + status + ")"));
          li.appendChild(el("span", "wb-art-sub", String(item.note || "")));
          bList.appendChild(li);
        }
        root.appendChild(bList);
      }

      if (Array.isArray(p.teardownDisclosures) && p.teardownDisclosures.length > 0) {
        root.appendChild(el("h3", "wb-art-h", "Teardown & residual-cost disclosures"));
        const tList = el("ul", "wb-art-list");
        for (const item of p.teardownDisclosures) {
          if (!item || typeof item !== "object") continue;
          const li = el("li", "wb-art-row wb-art-stack");
          li.appendChild(el("strong", "", String(item.item || item.id || "Teardown")));
          li.appendChild(el("span", "wb-art-sub", String(item.detail || "")));
          tList.appendChild(li);
        }
        root.appendChild(tList);
      }

      if (Array.isArray(p.arcOnboardingChecklist) && p.arcOnboardingChecklist.length > 0) {
        root.appendChild(el("h3", "wb-art-h", "Arc onboarding checklist"));
        const aList = el("ul", "wb-art-list");
        for (const step of p.arcOnboardingChecklist) {
          if (!step || typeof step !== "object") continue;
          const li = el("li", "wb-art-row wb-art-stack");
          const reqLabel = step.required ? "required" : "optional";
          li.appendChild(el("strong", "", String(step.plane || "host") + " · " + reqLabel));
          li.appendChild(el("span", "wb-art-sub", String(step.step || "")));
          aList.appendChild(li);
        }
        root.appendChild(aList);
      }

      if (Array.isArray(p.learnLinks) && p.learnLinks.length > 0) {
        const validLinks = [];
        for (const rawUrl of p.learnLinks) {
          const href = safeLearnHref(rawUrl);
          if (href) validLinks.push(href);
        }
        if (validLinks.length > 0) {
          root.appendChild(el("h3", "wb-art-h", "Microsoft Learn references"));
          const lList = el("ul", "wb-art-list");
          for (const href of validLinks) {
            const li = el("li", "wb-art-row");
            const a = el("a", "wb-route-link", href);
            a.href = href;
            a.target = "_blank";
            a.rel = "noopener noreferrer nofollow";
            li.appendChild(a);
            lList.appendChild(li);
          }
          root.appendChild(lList);
        }
      }

      root.appendChild(el("p", "wb-art-sub", "Zero write path in UI; BYO deployer handoff emits no automated Bicep/HCL templates."));
      const link = el("a", "cta ghost wb-route-link", "Open FederalAVD deploy stepper");
      link.setAttribute("href", "deploy/");
      root.appendChild(link);
      return;
    }

    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + ((env && env.schemaVersion) || "deploy-blueprint/v1") + " · read-only preview"));
    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", String(p.parametersFilePath || "parameters/demo.parameters.json")));
    card.appendChild(el("p", "wb-art-sub", "Cloud: " + String(p.cloudEnvironment || "commercial") + " · Validated: " + String(p.validationStatus || p.status || "checked")));
    const price = p.priceEstimate || {};
    if (price.monthlyUsd !== undefined) {
      card.appendChild(el("p", "wb-art-sub", "Monthly estimate: $" + String(price.monthlyUsd) + " (" + String(price.source || "retail") + ")"));
    } else if (p.monthlyEstimateUsd !== undefined) {
      card.appendChild(el("p", "wb-art-sub", "Monthly estimate: $" + String(p.monthlyEstimateUsd)));
    }
    root.appendChild(card);
    root.appendChild(el("p", "wb-art-sub", "Zero write path in UI; export creates an allowlisted draft PR bundle only."));
    const link = el("a", "cta ghost wb-route-link", "Open FederalAVD deploy stepper");
    link.setAttribute("href", "deploy/");
    root.appendChild(link);
  }

  function renderBenchmark(env) {
    const root = document.getElementById("wb-benchmark-body");
    if (!root) return;
    root.replaceChildren();
    const p = (env && env.payload) || {};
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + (env.schemaVersion || "benchmark-optimize/v1") + " · " + String(p.curveMode || "paired-ab")));
    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", "Verdict: " + String(p.verdict || p.status || "evaluated")));
    card.appendChild(el("p", "wb-art-sub", "Source: " + String(p.source || "synthetic") + " · Cost settled: " + String(Boolean(p.costSettled))));
    const metrics = p.metrics || p;
    if (metrics.completionRate !== undefined) {
      card.appendChild(el("p", "wb-art-sub", "Completion: " + String(Math.round(Number(metrics.completionRate) * 100)) + "% · Timeouts: " + String(Math.round(Number(metrics.timeoutRate || 0) * 100)) + "%"));
    }
    root.appendChild(card);
  }

  async function loadArtifact(kind) {
    const renderers = {
      posture: renderPosture,
      plan: renderPlan,
      evidence: renderEvidence,
      deploy: renderDeploy,
      benchmark: renderBenchmark
    };
    const renderer = renderers[kind];
    if (!renderer) return;
    let isSim = false;
    try {
      isSim = new URLSearchParams(window.location.search).get("sim") === "1";
    } catch (_err) {
      isSim = false;
    }
    if (isSim) {
      renderer(DEMO_ARTIFACTS[kind]);
      return;
    }
    if (isUnauthenticated) {
      return;
    }
    try {
      const res = await fetch("/api/artifacts/" + encodeURIComponent(kind), {
        headers: { Accept: "application/json" },
        cache: "no-store"
      });
      if (res.status === 401) {
        isUnauthenticated = true;
        return;
      }
      if (res.ok) {
        const data = await res.json();
        renderer(data);
        return;
      }
    } catch (_err) {
      // Static demo fallback
    }
    renderer(DEMO_ARTIFACTS[kind]);
  }

  function selectTab(kind, opts) {
    const tabs = Array.from(document.querySelectorAll(".wb-tab"));
    for (const t of tabs) {
      const active = t.getAttribute("data-tab") === kind;
      t.setAttribute("aria-selected", active ? "true" : "false");
      if (active && opts && opts.focus) t.focus();
      const panel = document.getElementById("panel-" + t.getAttribute("data-tab"));
      if (panel) {
        panel.hidden = !active;
        if (active) panel.setAttribute("tabindex", "0");
        else panel.removeAttribute("tabindex");
      }
    }
    loadArtifact(kind);
    if (opts && opts.openPane) {
      const pane = document.getElementById("artifact-pane");
      if (pane) pane.classList.add("open");
      const btn = document.getElementById("wb-artifacts-toggle");
      if (btn) btn.setAttribute("aria-expanded", "true");
    }
  }

  async function exchangeLocalFragmentToken() {
    const hash = window.location.hash || "";
    if (!hash.startsWith("#token=")) return;
    const tok = decodeURIComponent(hash.slice("#token=".length));
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    if (!tok) return;
    try {
      await fetch("/api/local/exchange", {
        method: "POST",
        headers: { "X-AVD-Bootstrap-Token": tok }
      });
    } catch (_err) {
      // Handled by normal auth screen fallback
    }
  }

  function wireDialog() {
    const dlg = document.getElementById("command-palette");
    const openBtn = document.getElementById("wb-cmdk-btn");
    const search = document.getElementById("cmd-palette-input");
    const items = Array.from(document.querySelectorAll(".wb-cmd-item"));
    if (!dlg) return;

    function openPalette() {
      if (!dlg.open) dlg.showModal();
      if (search) {
        search.value = "";
        filterItems("");
        search.focus();
      }
    }

    function filterItems(q) {
      const needle = String(q || "").trim().toLowerCase();
      for (const item of items) {
        item.hidden = Boolean(needle && !item.textContent.toLowerCase().includes(needle));
      }
    }

    if (openBtn && !("commandForElement" in HTMLButtonElement.prototype)) {
      openBtn.addEventListener("click", openPalette);
    }

    document.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        openPalette();
      }
    });

    if (search) {
      search.addEventListener("input", () => filterItems(search.value));
    }

    // Light-dismiss fallback for browsers lacking <dialog closedby="any">
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      let pressedOutside = false;
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      dlg.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dlg.close(); });
    }

    dlg.addEventListener("close", () => { dlg.returnValue = ""; });

    for (const item of items) {
      item.addEventListener("click", () => {
        const cmd = item.getAttribute("data-cmd") || "";
        dlg.close();
        if (cmd.startsWith("artifact:")) {
          selectTab(cmd.slice("artifact:".length), { openPane: true });
        } else if (cmd.startsWith("slash:")) {
          const input = document.getElementById("composer-input");
          if (input) {
            input.value = cmd.slice("slash:".length);
            input.focus();
          }
        } else if (cmd === "nav:status") {
          const pill = document.getElementById("switch-pill");
          if (pill) pill.click();
        } else if (cmd === "nav:settings") {
          const settingsBtn = document.getElementById("wb-settings-btn");
          if (settingsBtn) settingsBtn.click();
        }
      });
    }
  }

  function wireWorkbench() {
    const tabs = Array.from(document.querySelectorAll(".wb-tab"));
    for (let i = 0; i < tabs.length; i += 1) {
      tabs[i].addEventListener("click", () => selectTab(tabs[i].getAttribute("data-tab")));
      tabs[i].addEventListener("keydown", (ev) => {
        let next = -1;
        if (ev.key === "ArrowRight") next = (i + 1) % tabs.length;
        if (ev.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
        if (ev.key === "Home") next = 0;
        if (ev.key === "End") next = tabs.length - 1;
        if (next >= 0) {
          ev.preventDefault();
          selectTab(tabs[next].getAttribute("data-tab"), { focus: true });
        }
      });
    }

    document.querySelectorAll("[data-open-artifact]").forEach((btn) => {
      btn.addEventListener("click", () => selectTab(btn.getAttribute("data-open-artifact"), { openPane: true }));
    });

    const toggleBtn = document.getElementById("wb-artifacts-toggle");
    const closeBtn = document.getElementById("wb-art-close");
    const pane = document.getElementById("artifact-pane");
    if (toggleBtn && pane) {
      toggleBtn.addEventListener("click", () => {
        const nextOpen = !pane.classList.contains("open");
        pane.classList.toggle("open", nextOpen);
        toggleBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      });
    }
    if (closeBtn && pane) {
      closeBtn.addEventListener("click", () => {
        pane.classList.remove("open");
        if (toggleBtn) toggleBtn.setAttribute("aria-expanded", "false");
      });
    }

    document.querySelectorAll("[data-slash]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = document.getElementById("composer-input");
        if (input) {
          input.value = btn.getAttribute("data-slash") || "";
          input.focus();
        }
      });
    });

    document.querySelectorAll("[data-mention]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = document.getElementById("composer-input");
        if (input) {
          const tok = btn.getAttribute("data-mention") || "";
          input.value = (input.value ? input.value + " " : "") + tok + " ";
          input.focus();
        }
      });
    });

    wireAdopterTheme();
    wireDialog();
    selectTab("posture");
  }

  async function detectRuntimeTier() {
    if (typeof window.AVD_WORKBENCH_STATIC_URL === "string" && window.AVD_WORKBENCH_STATIC_URL) {
      hostedStaticBaseUrl = safeStaticBaseUrl(window.AVD_WORKBENCH_STATIC_URL);
    }
    const params = new URLSearchParams(window.location.search);
    const host = (window.location.hostname || "").toLowerCase();
    if (
      window.location.protocol === "file:" ||
      params.get("sim") === "1" ||
      params.get("demo") === "1" ||
      host.endsWith(".github.io") ||
      host === "buddy.avd-ops.dev" ||
      host === "avd-ops.app"
    ) {
      runtimeTier = "demo";
      return;
    }
    try {
      const res = await fetch("/api/status", {
        headers: { Accept: "application/json" },
        cache: "no-store"
      });
      if (res.status === 401) {
        isUnauthenticated = true;
        return;
      }
      if (res.ok) {
        isUnauthenticated = false;
        const statusData = await res.json();
        if (statusData && typeof statusData.runtimeTier === "string" && statusData.runtimeTier) {
          runtimeTier = statusData.runtimeTier;
        }
        if (statusData && typeof statusData.zoneABaseUrl === "string" && statusData.zoneABaseUrl) {
          hostedStaticBaseUrl = safeStaticBaseUrl(statusData.zoneABaseUrl);
        }
      }
    } catch (_err) {
      // Static or offline fallback preserves relative links
    }
  }

  applyAdopterTheme(readAdopterTheme());

  const exportedApi = {
    PLACEMENT_LABELS: PLACEMENT_LABELS,
    STATIC_LEARN_ALLOWLIST: STATIC_LEARN_ALLOWLIST,
    safeLearnHref: safeLearnHref,
    renderPosture: renderPosture,
    renderDeploy: renderDeploy
  };
  if (typeof module === "object" && module && module.exports) {
    module.exports = exportedApi;
  }
  if (global) {
    global.AvdWorkbench = exportedApi;
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", async () => {
      await exchangeLocalFragmentToken();
      await detectRuntimeTier();
      wireWorkbench();
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
