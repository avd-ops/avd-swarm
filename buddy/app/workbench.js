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
        approvalRoute: "https://github.com/avd-ops/avd-swarm/actions?plan=plan-20261108-01",
        oversight: (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.DEMO_PLAN_OVERSIGHT) || {
          level: "L2",
          ceilingLevel: "L2",
          promotionEligible: false,
          scores: {
            reversibility: 1,
            blastRadius: 1,
            securityAndIdentity: 2,
            cost: 0,
            userImpact: 1,
            confidence: 1,
            novelty: 2
          },
          overriddenFactors: ["securityAndIdentity"],
          reasons: ["Host drain requires out-of-band approval in GitHub."]
        },
        stateDiff: (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.DEMO_PLAN_STATE_DIFF) || {
          boundPlanHash64: "9a4f1c2e8b1034d567e890ab12cd34ef567890abcdef1234567890abcdef1234",
          rows: [
            { field: "allowNewSession", before: true, after: false, status: "changed", untrustedPreview: false },
            { field: "agentServiceState", before: "unknown", after: "restarting", status: "unknown", untrustedPreview: false },
            { field: "expectedEffect", before: null, after: "Drains sh-pooled-03 and restarts RDAgentBootLoader service.", status: "changed", untrustedPreview: true }
          ],
          truncatedFields: [],
          hasUnknownBaseline: true
        }
      }
    },
    mission: (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.missionOverview) || {
      schemaVersion: "mission-overview/v1",
      layer: 1,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      redacted: true,
      _untrusted: true,
      payload: {
        missionId: "msn-demo000000000000000000000001",
        goal: { title: "Mission Overview", line: "No mission loaded yet." },
        attention: [],
        threads: [],
        specialists: [],
        trace: [],
        droppedCount: 0,
        closeout: {
          status: "completed",
          costStatus: "zero_deterministic",
          tokenCostUsd: 0,
          bindingRemainingUsd: 0,
          claimCounts: { supported: 0, citationVerified: 0, unsupported: 0, unchecked: 0 },
          pendingPlansCount: 0
        }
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
    },
    placement: (global.AVD_BUDDY_FIXTURES && (global.AVD_BUDDY_FIXTURES.DEMO_WORKLOAD_PLACEMENT || global.AVD_BUDDY_FIXTURES.workloadPlacement)) || null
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
  const SVG_NS = "http://www.w3.org/2000/svg";
  const CENTER_ATTENTION_CODES = new Set([
    "kill_switch_active",
    "needs_you_out_of_band",
    "stalled_specialist",
    "tool_timeout",
    "budget_cap_hit",
    "c26_cloud_blocked"
  ]);
  const MISSION_ONLY_ATTENTION_CODES = new Set([
    "f5_empty_retrieval",
    "unconfirmed_claims",
    "provider_failover",
    "replay_truncated"
  ]);
  const THREAD_STATUS_ORDER = { blocked: 0, active: 1, verifying: 2, done: 3 };
  const ALLOWED_ARTIFACT_TABS = new Set(["posture", "mission", "plan", "evidence", "deploy", "benchmark", "placement"]);
  const SAFE_ID_RE = /^[A-Za-z0-9_.:@-]{1,96}$/;
  const BIDI_CTRL_RE = /[\u0000-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
  const PLAN_HASH64_RE = /^[0-9a-f]{64}$/;
  const CLAIM_LABELS = {
    supported: "Supported",
    citation_verified: "Citation verified",
    unsupported: "Unsupported",
    unchecked: "Unchecked"
  };
  const OVERSIGHT_FACTORS = [
    ["reversibility", "Reversibility"],
    ["blastRadius", "Blast radius"],
    ["securityAndIdentity", "Security & identity"],
    ["cost", "Cost"],
    ["userImpact", "User impact"],
    ["confidence", "Confidence"],
    ["novelty", "Novelty"]
  ];
  const SPECIALIST_SHORT = {
    "readiness": "Readiness",
    "deploy": "Deploy",
    "hosts-and-cloudpcs": "Hosts",
    "intune-policy": "Intune",
    "images-and-apps": "Images",
    "users-and-access": "Access",
    "cost-and-licensing": "Cost"
  };

  function createLookupMap() {
    if (typeof Map === "function") return new Map();
    return {
      _d: Object.create(null),
      get(k) { return this._d[k]; },
      set(k, v) { this._d[k] = v; },
      has(k) { return Object.prototype.hasOwnProperty.call(this._d, k); },
      clear() { this._d = Object.create(null); }
    };
  }

  let runtimeTier = "demo";
  let isUnauthenticated = false;
  let hostedStaticBaseUrl = DEFAULT_HOSTED_ZONE_A_BASE;
  let missionEnabled = true;
  let placementEnabled = true;
  let currentMissionEnv = null;
  let currentPlacementEnv = null;
  let activeTab = "posture";
  let traceDrawerEl = null;
  let lastHighlightedEl = null;
  const traceBySeq = createLookupMap();
  const traceByRefId = createLookupMap();
  const evidenceByRefId = createLookupMap();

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

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        node.setAttribute(key, String(attrs[key]));
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function appendDevId(parent, code) {
    parent.appendChild(document.createTextNode(" "));
    parent.appendChild(el("span", "dev-id", "(" + code + ")"));
  }

  function validateSteerId(rawId) {
    if (typeof rawId !== "string") return null;
    if (!rawId || rawId.length > 96) return null;
    if (rawId.indexOf("/") !== -1 || rawId.indexOf("\\") !== -1) return null;
    if (BIDI_CTRL_RE.test(rawId)) return null;
    if (!SAFE_ID_RE.test(rawId)) return null;
    return rawId;
  }

  function prefillComposerDraft(action, targetType, rawId) {
    const safeId = validateSteerId(rawId);
    if (!safeId) return false;
    const prefix = targetType === "plan"
      ? (safeId.startsWith("plan-") ? "" : "plan-")
      : (targetType === "seq" ? (safeId.startsWith("seq-") ? "" : "seq-") : "");
    const token = "@" + prefix + safeId;
    let draft = "";
    if (action === "challenge") {
      draft = "/redteam " + token + " check rollback preconditions";
    } else if (action === "explain") {
      draft = "Explain why " + token;
    } else {
      draft = "Ask about " + token;
    }
    const input = document.getElementById("composer-input");
    if (!input) return false;
    input.value = draft;
    if (typeof input.focus === "function") input.focus();
    return true;
  }

  function makeSteerBar(targetType, rawId) {
    const safeId = validateSteerId(rawId);
    if (!safeId) return null;
    const bar = el("div", "wb-steer-bar");
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "Draft steering prompts");
    const defs = [
      ["ask", "Ask about this"],
      ["challenge", "Challenge"],
      ["explain", "Explain why"]
    ];
    for (const pair of defs) {
      const btn = el("button", "wb-steer-btn", pair[1]);
      btn.type = "button";
      btn.addEventListener("click", () => {
        prefillComposerDraft(pair[0], targetType, safeId);
      });
      bar.appendChild(btn);
    }
    return bar;
  }

  function highlightNode(node) {
    if (lastHighlightedEl && lastHighlightedEl.classList) {
      lastHighlightedEl.classList.remove("wb-cite-highlight");
    }
    if (!node) return;
    lastHighlightedEl = node;
    if (node.classList) node.classList.add("wb-cite-highlight");
    if (typeof node.scrollIntoView === "function") {
      node.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function jumpToCitation(rawRef) {
    const key = validateSteerId(String(rawRef || ""));
    if (!key) return false;
    if (evidenceByRefId.has(key)) {
      pendingHighlightRef = key;
      selectTab("evidence", { openPane: true });
      highlightNode(evidenceByRefId.get(key));
      return true;
    }
    if (missionEnabled && (traceByRefId.has(key) || traceBySeq.has(key))) {
      pendingHighlightRef = key;
      selectTab("mission", { openPane: true });
      if (traceDrawerEl) traceDrawerEl.open = true;
      highlightNode(traceByRefId.has(key) ? traceByRefId.get(key) : traceBySeq.get(key));
      return true;
    }
    return false;
  }

  function buildSpecialistFlowSvg(specialists, claimCounts) {
    const specs = Array.isArray(specialists) ? specialists.slice(0, 7) : [];
    const counts = claimCounts || {};
    const totalIssues = (Number(counts.unsupported) || 0) + (Number(counts.unchecked) || 0);
    const labelSummary = "Mission flow: Coordinator to " + String(specs.length) + " specialist(s) to Claim Check";
    const svg = svgEl("svg", {
      role: "img",
      viewBox: "0 0 360 96",
      class: "wb-flow-svg",
      "aria-label": labelSummary
    });
    svg.appendChild(svgEl("title", null, labelSummary));

    const coordX = 6;
    const coordY = 30;
    const coordW = 72;
    const coordH = 36;
    const claimX = 282;
    const claimY = 30;
    const claimW = 72;
    const claimH = 36;
    const specX = 122;
    const specW = 116;

    const count = specs.length || 1;
    const gap = count > 4 ? 2 : 4;
    const availH = 88 - gap * (count - 1);
    const nodeH = Math.max(11, Math.min(26, Math.floor(availH / count)));
    const totalH = count * nodeH + (count - 1) * gap;
    const startY = Math.floor((96 - totalH) / 2);

    const nodesGroup = svgEl("g");
    const edgesGroup = svgEl("g");
    svg.appendChild(edgesGroup);
    svg.appendChild(nodesGroup);

    if (specs.length === 0) {
      edgesGroup.appendChild(svgEl("line", {
        x1: coordX + coordW, y1: 48, x2: claimX, y2: 48, class: "wb-flow-edge"
      }));
    } else {
      for (let i = 0; i < specs.length; i += 1) {
        const sp = specs[i] || {};
        const status = typeof sp.status === "string" ? sp.status : "queued";
        const y = startY + i * (nodeH + gap);
        const cy = y + Math.floor(nodeH / 2);
        edgesGroup.appendChild(svgEl("line", {
          x1: coordX + coordW, y1: 48, x2: specX, y2: cy, class: "wb-flow-edge"
        }));
        edgesGroup.appendChild(svgEl("line", {
          x1: specX + specW, y1: cy, x2: claimX, y2: 48, class: "wb-flow-edge"
        }));
        const g = svgEl("g", { class: "wb-flow-node wb-flow-node--" + status });
        g.appendChild(svgEl("rect", { x: specX, y: y, width: specW, height: nodeH, rx: 4 }));
        const shortName = SPECIALIST_SHORT[sp.id] || String(sp.id || "spec");
        const statusLabels = {
          queued: "WAIT",
          running: "RUN",
          verifying: "CHECK",
          done: "DONE",
          failed: "FAIL",
          skipped: "SKIP"
        };
        const statusTag = statusLabels[status] || status.toUpperCase().slice(0, 5);
        g.appendChild(svgEl("text", {
          x: specX + 6,
          y: cy + 3,
          class: "wb-flow-label"
        }, shortName + " · " + statusTag));
        nodesGroup.appendChild(g);
      }
    }

    const coordG = svgEl("g", { class: "wb-flow-node wb-flow-node--done" });
    coordG.appendChild(svgEl("rect", { x: coordX, y: coordY, width: coordW, height: coordH, rx: 5 }));
    coordG.appendChild(svgEl("text", { x: coordX + 36, y: coordY + 16, "text-anchor": "middle", class: "wb-flow-label" }, "Coord."));
    coordG.appendChild(svgEl("text", { x: coordX + 36, y: coordY + 28, "text-anchor": "middle", class: "wb-flow-label" }, "OK"));
    nodesGroup.appendChild(coordG);

    const claimClass = totalIssues > 0 ? "wb-flow-node wb-flow-node--verifying" : "wb-flow-node wb-flow-node--done";
    const claimG = svgEl("g", { class: claimClass });
    claimG.appendChild(svgEl("rect", { x: claimX, y: claimY, width: claimW, height: claimH, rx: 5 }));
    claimG.appendChild(svgEl("text", { x: claimX + 36, y: claimY + 16, "text-anchor": "middle", class: "wb-flow-label" }, "Claims"));
    claimG.appendChild(svgEl("text", {
      x: claimX + 36,
      y: claimY + 28,
      "text-anchor": "middle",
      class: "wb-flow-label"
    }, totalIssues > 0 ? String(totalIssues) + " OPEN" : "CLEAR"));
    nodesGroup.appendChild(claimG);

    return svg;
  }

  function formatUsdOrNA(val) {
    if (val === null || val === undefined || typeof val !== "number" || !Number.isFinite(val)) return "n/a";
    return "$" + val.toFixed(2);
  }

  function renderMission(env) {
    const root = document.getElementById("wb-mission-body");
    if (!root) return;
    root.replaceChildren();
    traceBySeq.clear();
    traceByRefId.clear();
    traceDrawerEl = null;
    if (!missionEnabled) return;

    const p = (env && env.payload) || {};
    currentMissionEnv = env || null;

    const meta = el("p", "wb-art-meta", "Layer " + String(env && env.layer !== undefined ? env.layer : 1) + " · " + ((env && env.schemaVersion) || "mission-overview/v1") + " · read-only");
    root.appendChild(meta);

    // Goal & progress
    const goal = p.goal || {};
    const threads = Array.isArray(p.threads) ? p.threads.slice() : [];
    const doneCount = threads.filter((t) => t && t.status === "done").length;
    const overviewCard = el("div", "wb-art-card wb-mission-overview");
    overviewCard.appendChild(el("strong", "wb-mission-title", String(goal.title || "Mission Overview")));
    overviewCard.appendChild(el("p", "wb-art-sub", String(goal.line || "Deterministic read-only mission summary.")));

    const progressWrap = el("div", "wb-mission-progress");
    const pct = threads.length > 0 ? Math.round((doneCount / threads.length) * 100) : 0;
    const barLabel = threads.length > 0
      ? String(doneCount) + "/" + String(threads.length) + " threads done (" + String(pct) + "%)"
      : "0 active threads (empty state)";
    progressWrap.appendChild(el("span", "wb-art-sub", barLabel));
    const meter = el("progress", "wb-mission-bar");
    meter.setAttribute("max", String(threads.length || 1));
    meter.setAttribute("value", String(doneCount));
    meter.setAttribute("aria-label", barLabel);
    progressWrap.appendChild(meter);
    overviewCard.appendChild(progressWrap);
    const placeBadge = el("button", "wb-steer-btn wb-mission-place-badge", "Open Placement & TCO");
    placeBadge.type = "button";
    placeBadge.id = "wb-mission-placement-badge";
    placeBadge.hidden = !placementEnabled;
    placeBadge.addEventListener("click", () => selectTab("placement", { openPane: true }));
    overviewCard.appendChild(placeBadge);
    root.appendChild(overviewCard);

    // Pure-SVG specialist flow strip
    const closeout = p.closeout || {};
    const claimCounts = closeout.claimCounts || {};
    root.appendChild(el("h3", "wb-art-h", "Execution flow"));
    root.appendChild(buildSpecialistFlowSvg(p.specialists, claimCounts));

    // Mission-only attention notices
    const attention = Array.isArray(p.attention) ? p.attention : [];
    const missionNotes = attention.filter((a) => a && MISSION_ONLY_ATTENTION_CODES.has(a.reasonCode));
    const dropped = Number(p.droppedCount) || 0;
    if (missionNotes.length > 0 || dropped > 0) {
      const noteCard = el("div", "wb-art-card wb-caution-card");
      noteCard.appendChild(el("strong", "", "Mission notices"));
      if (dropped > 0) {
        noteCard.appendChild(el("p", "wb-art-sub", "replay_truncated: " + String(dropped) + " earlier trace event(s) evicted to stay within 32 KB."));
      }
      for (const note of missionNotes) {
        if (note.reasonCode === "replay_truncated" && dropped > 0) continue;
        noteCard.appendChild(el("p", "wb-art-sub", String(note.reasonCode) + ": " + String(note.summary || "")));
      }
      root.appendChild(noteCard);
    }

    // Outcome-grouped thread cards ordered blocked -> active -> verifying -> done
    root.appendChild(el("h3", "wb-art-h", "Outcome threads (" + String(threads.length) + ")"));
    if (threads.length === 0) {
      root.appendChild(el("p", "wb-art-sub wb-mission-empty", "No outcome threads recorded for this mission."));
    } else {
      const sortedThreads = threads
        .map((t, idx) => ({ t: t || {}, idx: idx }))
        .sort((a, b) => {
          const oa = Object.prototype.hasOwnProperty.call(THREAD_STATUS_ORDER, a.t.status) ? THREAD_STATUS_ORDER[a.t.status] : 9;
          const ob = Object.prototype.hasOwnProperty.call(THREAD_STATUS_ORDER, b.t.status) ? THREAD_STATUS_ORDER[b.t.status] : 9;
          return oa !== ob ? oa - ob : a.idx - b.idx;
        });
      const list = el("div", "wb-mission-threads");
      for (const entry of sortedThreads) {
        const th = entry.t;
        const card = el("div", "wb-art-card wb-mission-thread wb-mission-thread--" + String(th.status || "active"));
        const head = el("div", "wb-mission-thread-head");
        head.appendChild(el("strong", "", String(th.title || th.id || "Thread")));
        head.appendChild(el("span", "wb-mission-status", String(th.status || "active")));
        card.appendChild(head);
        card.appendChild(el("p", "wb-art-sub", String(th.outcome || "")));
        if (Array.isArray(th.specialists) && th.specialists.length > 0) {
          card.appendChild(el("span", "wb-art-meta", "Specialists: " + th.specialists.join(", ")));
        }
        const steer = makeSteerBar("ref", th.id);
        if (steer) card.appendChild(steer);
        list.appendChild(card);
      }
      root.appendChild(list);
    }

    // Roster summary (zero peer messages)
    const specs = Array.isArray(p.specialists) ? p.specialists : [];
    root.appendChild(el("h3", "wb-art-h", "Specialist roster (" + String(specs.length) + ")"));
    if (specs.length === 0) {
      root.appendChild(el("p", "wb-art-sub", "No specialists dispatched."));
    } else {
      const roster = el("ul", "wb-art-list wb-mission-roster");
      for (const sp of specs) {
        const steps = sp && sp.stepsUsed !== undefined ? " · steps " + String(sp.stepsUsed) : "";
        roster.appendChild(el("li", "wb-art-row", String(sp.id || "unknown") + " · " + String(sp.status || "queued") + steps));
      }
      root.appendChild(roster);
    }

    // Collapsible trace drawer
    const trace = Array.isArray(p.trace) ? p.trace : [];
    const drawer = el("details", "wb-trace-drawer");
    drawer.appendChild(el("summary", "wb-trace-summary", "Trace drawer (" + String(trace.length) + " events" + (dropped > 0 ? ", " + String(dropped) + " dropped" : "") + ")"));
    if (dropped > 0) {
      drawer.appendChild(el("p", "wb-art-sub wb-caution-card", "replay_truncated: showing newest " + String(trace.length) + " event(s); " + String(dropped) + " earlier event(s) dropped."));
    }
    const traceList = el("ol", "wb-trace-list");
    for (const ev of trace) {
      if (!ev || typeof ev !== "object") continue;
      const seqStr = String(ev.seq !== undefined ? ev.seq : "");
      const row = el("li", "wb-trace-row");
      const head = el("div", "wb-trace-head");
      head.appendChild(el("span", "wb-trace-seq", "#" + seqStr));
      head.appendChild(el("strong", "wb-trace-actor", String(ev.actor || "coordinator")));
      head.appendChild(el("span", "wb-art-meta", String(ev.kind || "tool_call")));
      if (ev.claimStatus && Object.prototype.hasOwnProperty.call(CLAIM_LABELS, ev.claimStatus)) {
        head.appendChild(el("span", "wb-claim-badge wb-claim--" + ev.claimStatus, CLAIM_LABELS[ev.claimStatus]));
      }
      row.appendChild(head);
      row.appendChild(el("p", "wb-art-sub", String(ev.summary || "")));

      if (typeof ev.refId === "string" && validateSteerId(ev.refId)) {
        const refBtn = el("button", "wb-cite-pill", ev.refId);
        refBtn.type = "button";
        refBtn.addEventListener("click", () => {
          jumpToCitation(ev.refId);
        });
        row.appendChild(refBtn);
        traceByRefId.set(ev.refId, row);
      }

      const steer = makeSteerBar("seq", seqStr);
      if (steer) row.appendChild(steer);
      if (seqStr) traceBySeq.set(seqStr, row);
      traceList.appendChild(row);
    }
    drawer.appendChild(traceList);
    traceDrawerEl = drawer;
    root.appendChild(drawer);

    // Closeout summary
    root.appendChild(el("h3", "wb-art-h", "Closeout summary"));
    const closeCard = el("div", "wb-art-card wb-mission-closeout");
    closeCard.appendChild(el("div", "wb-art-sub", "Status: " + String(closeout.status || "completed") + " · Cost: " + String(closeout.costStatus || "zero_deterministic")));
    closeCard.appendChild(el("div", "wb-art-sub", "Token cost: " + formatUsdOrNA(closeout.tokenCostUsd) + " · Remaining cap: " + formatUsdOrNA(closeout.bindingRemainingUsd)));
    closeCard.appendChild(el("div", "wb-art-sub", "Pending plans (out-of-band): " + String(Number(closeout.pendingPlansCount) || 0)));

    const badgeRow = el("div", "wb-claim-counts");
    const countPairs = [
      ["supported", claimCounts.supported],
      ["citation_verified", claimCounts.citationVerified],
      ["unsupported", claimCounts.unsupported],
      ["unchecked", claimCounts.unchecked]
    ];
    for (const pair of countPairs) {
      badgeRow.appendChild(el("span", "wb-claim-badge wb-claim--" + pair[0], CLAIM_LABELS[pair[0]] + ": " + String(Number(pair[1]) || 0)));
    }
    closeCard.appendChild(badgeRow);
    root.appendChild(closeCard);
  }

  function renderAttentionStrip(missionEnv) {
    const strip = document.getElementById("wb-attention-strip");
    if (!strip) return;
    strip.replaceChildren();
    if (!missionEnabled || !missionEnv || !missionEnv.payload) {
      strip.hidden = true;
      return;
    }
    const p = missionEnv.payload;
    const attention = Array.isArray(p.attention) ? p.attention : [];
    const centerAlerts = attention.filter((a) => a && CENTER_ATTENTION_CODES.has(a.reasonCode));
    const threads = Array.isArray(p.threads) ? p.threads : [];
    const specs = Array.isArray(p.specialists) ? p.specialists : [];
    const isActive = threads.some((t) => t && t.status === "active") || specs.some((s) => s && s.status === "running");

    if (!isActive && centerAlerts.length === 0) {
      strip.hidden = true;
      return;
    }
    strip.hidden = false;

    if (isActive) {
      const done = threads.filter((t) => t && t.status === "done").length;
      const progChip = el("button", "wb-attention-chip wb-attention-chip--active", "Mission active · " + String(done) + "/" + String(threads.length) + " done");
      progChip.type = "button";
      progChip.addEventListener("click", () => selectTab("mission", { openPane: true }));
      strip.appendChild(progChip);
    }

    for (const alert of centerAlerts) {
      const chip = el("button", "wb-attention-chip wb-attention-chip--" + String(alert.reasonCode), "");
      chip.type = "button";
      chip.appendChild(document.createTextNode(String(alert.summary || alert.reasonCode)));
      if (alert.reasonCode === "c26_cloud_blocked") {
        appendDevId(chip, "C26");
      }
      if (alert.reasonCode === "needs_you_out_of_band") {
        chip.addEventListener("click", () => selectTab("plan", { openPane: true }));
      } else {
        chip.addEventListener("click", () => selectTab("mission", { openPane: true }));
      }
      strip.appendChild(chip);
    }
  }

  function renderInbox(items, inboxStatus) {
    const list = document.getElementById("wb-inbox-list");
    if (!list) return;
    list.replaceChildren();
    if (!Array.isArray(items) || items.length === 0 || inboxStatus === "unavailable") {
      list.appendChild(el("li", "wb-inbox-empty", "No signals loaded yet."));
      return;
    }
    let rendered = 0;
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      const rawTab = typeof item.artifactTab === "string" ? item.artifactTab : "";
      if (!ALLOWED_ARTIFACT_TABS.has(rawTab)) continue;
      if (rawTab === "mission" && !missionEnabled) continue;
      const title = typeof item.title === "string" ? item.title.trim() : "";
      if (!title) continue;
      const li = document.createElement("li");
      const btn = el("button", "wb-inbox-item", title);
      btn.type = "button";
      if (typeof item.detail === "string" && item.detail.trim()) {
        btn.setAttribute("title", item.detail.trim());
      }
      btn.addEventListener("click", () => selectTab(rawTab, { openPane: true }));
      li.appendChild(btn);
      list.appendChild(li);
      rendered += 1;
    }
    if (rendered === 0) {
      list.appendChild(el("li", "wb-inbox-empty", "No signals loaded yet."));
    }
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
    const fullHash = String(p.fullPlanHash64 || "");
    const hashEl = el("code", "wb-hash-full", fullHash);
    card.appendChild(hashEl);
    const planToken = PLAN_HASH64_RE.test(fullHash) ? fullHash.slice(0, 12) : String(p.planId || "");
    const planSteer = makeSteerBar("plan", planToken);
    if (planSteer) card.appendChild(planSteer);
    root.appendChild(card);

    root.appendChild(el("h3", "wb-art-h", "Preconditions (unknown = blocking)"));
    const preList = el("ul", "wb-art-list");
    for (const pre of p.preconditions || []) {
      const mark = pre.status === "pass" ? "[x]" : (pre.status === "unknown" ? "[?]" : "[!]");
      preList.appendChild(el("li", "wb-art-row", mark + " " + pre.name + " (" + pre.status + ")"));
    }
    root.appendChild(preList);

    // Before/After State Diff table bound strictly to fullPlanHash64
    if (p.stateDiff && typeof p.stateDiff === "object") {
      const diff = p.stateDiff;
      const diffHead = el("h3", "wb-art-h", "Before/After state diff");
      appendDevId(diffHead, "C11");
      root.appendChild(diffHead);

      const boundHash = String(diff.boundPlanHash64 || "");
      const hashMismatch = !PLAN_HASH64_RE.test(fullHash) || boundHash !== fullHash;
      if (hashMismatch) {
        const warn = el("div", "wb-art-card wb-caution-card");
        warn.appendChild(el("strong", "", "Blocking: state diff hash mismatch"));
        warn.appendChild(el("p", "wb-art-sub", "stateDiff.boundPlanHash64 does not match fullPlanHash64. Do not rely on this preview."));
        root.appendChild(warn);
      } else if (diff.hasUnknownBaseline) {
        const warn = el("div", "wb-art-card wb-caution-card");
        warn.appendChild(el("strong", "", "Blocking: unknown baseline field(s)"));
        warn.appendChild(el("p", "wb-art-sub", "Missing or unknown baseline values must be verified before out-of-band approval."));
        root.appendChild(warn);
      }

      const table = el("table", "wb-diff-table");
      const thead = document.createElement("thead");
      const hRow = document.createElement("tr");
      for (const col of ["Field", "Before", "After", "Status"]) {
        hRow.appendChild(el("th", "", col));
      }
      thead.appendChild(hRow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const r of Array.isArray(diff.rows) ? diff.rows : []) {
        if (!r || typeof r !== "object") continue;
        const rowClass = r.status === "unknown"
          ? "wb-diff-row wb-diff-row--unknown"
          : (r.status === "changed" ? "wb-diff-row wb-diff-row--changed" : "wb-diff-row");
        const tr = el("tr", rowClass);
        const fieldTd = el("td", "", String(r.field || ""));
        if (r.untrustedPreview) {
          fieldTd.appendChild(document.createTextNode(" "));
          fieldTd.appendChild(el("span", "wb-claim-badge wb-claim--unchecked", "untrusted preview"));
        }
        const beforeText = r.status === "unknown" || r.before === "unknown" || (r.before === null && !r.untrustedPreview)
          ? "unknown (blocking)"
          : (r.before === null ? "—" : String(r.before));
        const afterText = r.after === null ? "—" : String(r.after);
        tr.appendChild(fieldTd);
        tr.appendChild(el("td", "", beforeText));
        tr.appendChild(el("td", "", afterText));
        tr.appendChild(el("td", "", hashMismatch ? "unverified" : String(r.status || "unknown")));
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      root.appendChild(table);

      if (Array.isArray(diff.truncatedFields) && diff.truncatedFields.length > 0) {
        root.appendChild(el("p", "wb-art-meta", "Truncated diff fields (" + String(diff.truncatedFields.length) + "): " + diff.truncatedFields.join(", ")));
      }
    }

    // 7-factor L0-L3 oversight rubric
    if (p.oversight && typeof p.oversight === "object") {
      const ov = p.oversight;
      const ovHead = el("h3", "wb-art-h", "Oversight rubric (L0–L3)");
      appendDevId(ovHead, "C15");
      root.appendChild(ovHead);

      const ovCard = el("div", "wb-art-card");
      ovCard.appendChild(el("strong", "", "Level: " + String(ov.level || "L2") + " · Ceiling: " + String(ov.ceilingLevel || "L2") + " · Promotion eligible: " + (ov.promotionEligible ? "yes" : "no")));

      const grid = el("div", "wb-oversight-grid");
      const scores = ov.scores && typeof ov.scores === "object" ? ov.scores : {};
      const overridden = new Set(Array.isArray(ov.overriddenFactors) ? ov.overriddenFactors : []);
      for (const pair of OVERSIGHT_FACTORS) {
        const key = pair[0];
        const label = pair[1];
        const cell = el("div", overridden.has(key) ? "wb-oversight-cell wb-oversight-cell--override" : "wb-oversight-cell");
        cell.appendChild(el("span", "wb-oversight-name", label + (overridden.has(key) ? " *" : "")));
        const val = scores[key];
        cell.appendChild(el("strong", "wb-oversight-score", (val !== undefined && val !== null ? String(val) : "2") + "/3"));
        grid.appendChild(cell);
      }
      ovCard.appendChild(grid);

      if (Array.isArray(ov.overriddenFactors) && ov.overriddenFactors.length > 0) {
        ovCard.appendChild(el("p", "wb-art-meta", "* Overridden by gate evidence: " + ov.overriddenFactors.join(", ")));
      }
      for (const reason of Array.isArray(ov.reasons) ? ov.reasons : []) {
        ovCard.appendChild(el("p", "wb-art-sub", String(reason)));
      }
      root.appendChild(ovCard);
    }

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
    evidenceByRefId.clear();
    const p = (env && env.payload) || {};
    const cap = p.logAnalyticsCap || {};
    const metaEl = el("p", "wb-art-meta", "Basic/Aux prepaid cap: " + String(cap.prepaidBasicAuxGb ?? 0) + " GB · Analytics quota: " + String(cap.analyticsDailyQuotaGb ?? 0.05) + " GB/day");
    appendDevId(metaEl, "C15");
    root.appendChild(metaEl);
    const list = el("ul", "wb-art-list");
    for (const q of p.queries || []) {
      const row = el("li", "wb-art-row wb-art-stack");
      row.appendChild(el("strong", "", q.kqlId));
      row.appendChild(el("span", "wb-art-sub", q.tablePlan + " · " + q.status + " · max " + q.maxTimespan + " · est " + q.estimatedScanGb + " GB"));
      if (typeof q.kqlId === "string" && validateSteerId(q.kqlId)) {
        evidenceByRefId.set(q.kqlId, row);
      }
      list.appendChild(row);
    }
    root.appendChild(list);

    if (p.timelineCard) {
      const slot = el("div", "wb-trace-list");
      slot.id = "wb-monitoring-timeline-slot";
      root.appendChild(slot);
      if (global.AvdMonitoringCard) {
        global.AvdMonitoringCard.renderSessionTimelineCard(slot, p.timelineCard);
      } else {
        ensureMonitoringCardLoaded().then((loaded) => {
          if (loaded && slot.isConnected) {
            loaded.renderSessionTimelineCard(slot, p.timelineCard);
          }
        });
      }
    }
  }

  let monitoringCardLoadPromise = null;
  function ensureMonitoringCardLoaded() {
    if (global.AvdMonitoringCard) {
      return Promise.resolve(global.AvdMonitoringCard);
    }
    if (monitoringCardLoadPromise) {
      return monitoringCardLoadPromise;
    }
    monitoringCardLoadPromise = new Promise((resolve) => {
      if (typeof document === "undefined" || !document.head) {
        resolve(null);
        return;
      }
      const script = document.createElement("script");
      script.src = "monitoring-card.js?v=1";
      script.defer = true;
      script.addEventListener("load", () => {
        resolve(global.AvdMonitoringCard || null);
      }, { once: true });
      script.addEventListener("error", () => {
        monitoringCardLoadPromise = null;
        resolve(null);
      }, { once: true });
      document.head.appendChild(script);
    });
    return monitoringCardLoadPromise;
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

  function renderPlacement(env) {
    const root = document.getElementById("wb-placement-body");
    if (!root) return;
    root.replaceChildren();
    if (!placementEnabled) return;
    const s = String, u = formatUsdOrNA;
    function card(cls, title, lines) {
      const c = el("div", cls);
      c.appendChild(el("strong", "", title));
      for (const ln of lines) if (ln) c.appendChild(el("div", "wb-art-sub", ln));
      root.appendChild(c);
    }
    if (!env || env.error || !env.payload || !env.payload.plan) {
      root.appendChild(el("p", "wb-art-meta", "Layer 0 · workload-placement/v1 · unavailable"));
      card("wb-art-card wb-caution-card", "Workload placement unavailable", [s((env && (env.message || env.detail || env.error)) || "Unavailable.")]);
      return;
    }
    currentPlacementEnv = env;
    const p = env.payload, plan = p.plan || {}, est = plan.estateSummary || {}, ux = p.uxGateSummary || {}, tco = plan.tcoDisclosure || {};
    const cohorts = Array.isArray(plan.cohorts) ? plan.cohorts : [];
    const stale = Boolean(plan.stalePriceSnapshot) || p.sourceStatus !== "ok" || (Array.isArray(p.sourceWarnings) && p.sourceWarnings.length > 0);
    root.appendChild(el("p", "wb-art-meta", "Layer " + s(env.layer ?? 0) + " · " + s(env.schemaVersion || "workload-placement/v1") + " · redacted: " + s(Boolean(env.redacted))));
    card(stale ? "wb-art-card wb-caution-card" : "wb-art-card",
      "Source: " + s(p.sourceStatus || "ok") + (plan.stalePriceSnapshot ? " (stale)" : ""),
      [
        s(plan.cloudEnvironment || "") + " · " + s(plan.region || "") + " · " + s(p.targetFocus || "all") + " · " + s(p.mode || "demo"),
        "Priced: " + s(plan.pricedAtUtc || "") + " · " + s(plan.pricingBasis || ""),
        plan.sovereignNotice ? s(plan.sovereignNotice) : ""
      ]);
    if (typeof p.aiBudgetNote === "string" && p.aiBudgetNote.trim()) {
      card("wb-art-card wb-place-note-card", "AI budget note", [p.aiBudgetNote.trim()]);
    }
    card("wb-art-card", "Recurring TCO", [
      "Priced: " + u(est.pricedCompleteTotalUsd) + "/mo · Partial: " + u(est.partialSubtotalUsd) + "/mo · Unpriced: " + s(Number(est.unpricedCohortCount) || 0),
      "k>=10: " + s(Boolean(tco.survivingCohortsOnly)) + (plan.hasSuppressedSmallCohorts ? " (suppressed)" : "")
    ]);
    card("wb-art-card wb-place-lz-card", "Layer C FOR (landing-zone)", [
      u(est.forStandingLandingZoneMonthlyUsd) + "/mo · Preset: " + s(tco.includedForPreset || "none") + " · Separate from per-pool sort"
    ]);
    const blk = Number(ux.blockedCohortCount) || 0;
    const uxLines = Array.isArray(ux.reasons) && ux.reasons.length ? ["Reasons: " + ux.reasons.join(", ")] : [];
    for (const c of cohorts) {
      const r = c && c.currentVsRightsized;
      if (r) uxLines.push(s(c.cohortId || "") + ": " + s(r.currentVmSku || r.currentTarget || "") + " (" + s(r.currentHostCount ?? "?") + "h, " + u(r.currentMonthlyTco) + ") -> " + s(r.rightsizedVmSku || r.rightsizedTarget || "") + " (" + s(r.rightsizedHostCount ?? "?") + "h, " + u(r.rightsizedMonthlyTco) + ") · " + s(r.downsizeStatus || "allowed"));
    }
    card(blk > 0 ? "wb-art-card wb-caution-card" : "wb-art-card", "UX gate: " + (blk > 0 ? s(blk) + " blocked" : "clear"), uxLines);
    const traps = Array.isArray(p.riTrapCohorts) ? p.riTrapCohorts : [];
    if (traps.length) {
      card("wb-art-card wb-caution-card", "RI-trap (" + s(traps.length) + ")", traps.map((t) =>
        s(t.cohortId || "") + " · " + s(t.candidateId || "") + ": " + s(t.autoscaleDutyCyclePct ?? 0) + "% < " + s(t.breakEvenUtilizationPct ?? 0) + "%"));
    }
    const elims = [];
    for (const coh of cohorts) {
      if (!coh) continue;
      root.appendChild(el("h3", "wb-art-h", s(coh.cohortId || "cohort") + " · " + s(coh.personaId || "") + (coh.userCount !== undefined ? " · " + s(coh.userCount) + "u" : "") + " · " + s(coh.regionalCapacityStatus || "")));
      const cands = (Array.isArray(coh.candidates) ? coh.candidates.slice() : []).sort((a, b) =>
        (typeof a.recurringMonthlyTco === "number" ? a.recurringMonthlyTco : Infinity) -
        (typeof b.recurringMonthlyTco === "number" ? b.recurringMonthlyTco : Infinity));
      const tbl = el("table", "wb-diff-table"), thead = document.createElement("thead"), hr = document.createElement("tr"), tbody = document.createElement("tbody");
      for (const col of ["Candidate", "Target", "Ops", "Pareto", "Monthly"]) hr.appendChild(el("th", "", col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      for (const c of cands) {
        if (!c) continue;
        const tr = el("tr", c.isParetoOptimal ? "wb-diff-row wb-place-pareto" : "wb-diff-row");
        for (const v of [s(c.candidateId || c.target || ""), s(c.target || ""), s(c.opsOverheadTier || ""), c.isParetoOptimal ? "Optimal" : "—", typeof c.recurringMonthlyTco === "number" ? u(c.recurringMonthlyTco) : s(c.status || "quote")]) {
          tr.appendChild(el("td", "", v));
        }
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      root.appendChild(tbl);
      for (const e of Array.isArray(coh.eliminatedTargets) ? coh.eliminatedTargets : []) elims.push(e);
    }
    root.appendChild(el("h3", "wb-art-h", "Why Not (" + s(elims.length) + ")"));
    if (!elims.length) {
      root.appendChild(el("p", "wb-art-sub", "None."));
    } else {
      const ul = el("ul", "wb-art-list");
      for (const e of elims) {
        if (!e) continue;
        const li = el("li", "wb-art-row wb-art-stack");
        li.appendChild(el("strong", "", s(e.target || "") + " [" + s(e.stage || "") + "]"));
        li.appendChild(el("span", "wb-art-sub", s(e.ruleId || "") + " · " + s(e.citationId || "") + " — " + s(e.reason || "")));
        ul.appendChild(li);
      }
      root.appendChild(ul);
    }
  }

  let pendingHighlightRef = null;

  function applyPendingHighlight(tabKind) {
    if (!pendingHighlightRef) return;
    const key = pendingHighlightRef;
    if (tabKind === "evidence" && evidenceByRefId.has(key)) {
      pendingHighlightRef = null;
      highlightNode(evidenceByRefId.get(key));
    } else if (tabKind === "mission") {
      const node = traceByRefId.has(key) ? traceByRefId.get(key) : (traceBySeq.has(key) ? traceBySeq.get(key) : null);
      if (node) {
        pendingHighlightRef = null;
        if (traceDrawerEl) traceDrawerEl.open = true;
        highlightNode(node);
      }
    }
  }

  function setMissionEnabled(enabled) {
    missionEnabled = Boolean(enabled);
    const tab = document.getElementById("tab-mission");
    const panel = document.getElementById("panel-mission");
    const strip = document.getElementById("wb-attention-strip");
    if (tab) tab.hidden = !missionEnabled;
    if (!missionEnabled) {
      if (panel) panel.hidden = true;
      if (strip) {
        strip.hidden = true;
        strip.replaceChildren();
      }
      if (activeTab === "mission") {
        selectTab("posture");
      }
    } else if (currentMissionEnv) {
      renderAttentionStrip(currentMissionEnv);
    }
  }

  function setPlacementEnabled(enabled) {
    placementEnabled = Boolean(enabled);
    const tab = document.getElementById("tab-placement");
    const panel = document.getElementById("panel-placement");
    const badge = document.getElementById("wb-mission-placement-badge");
    if (tab) tab.hidden = !placementEnabled;
    if (badge) badge.hidden = !placementEnabled;
    if (typeof document.querySelector === "function") {
      for (const cmd of ["artifact:placement", "slash:/rightsize", "slash:/place"]) {
        const ci = document.querySelector('.wb-cmd-item[data-cmd="' + cmd + '"]');
        if (ci) ci.hidden = !placementEnabled;
      }
    }
    if (!placementEnabled) {
      if (panel) panel.hidden = true;
      const body = document.getElementById("wb-placement-body");
      if (body) body.replaceChildren();
      if (activeTab === "placement") {
        selectTab("posture");
      }
    }
  }

  function onMissionUpdate(missionEnv) {
    if (!missionEnabled || !missionEnv || typeof missionEnv !== "object") return;
    currentMissionEnv = missionEnv;
    renderAttentionStrip(missionEnv);
    if (activeTab === "mission" || document.getElementById("wb-mission-body")) {
      renderMission(missionEnv);
      applyPendingHighlight("mission");
    }
  }

  function onPlacementUpdate(placementEnv) {
    if (!placementEnabled || !placementEnv || typeof placementEnv !== "object") return;
    currentPlacementEnv = placementEnv;
    if (activeTab === "placement" || document.getElementById("wb-placement-body")) {
      renderPlacement(placementEnv);
    }
  }

  function onStatusUpdate(statusData) {
    if (!statusData || typeof statusData !== "object") return;
    if (typeof statusData.runtimeTier === "string" && statusData.runtimeTier) {
      runtimeTier = statusData.runtimeTier;
    }
    if (typeof statusData.missionOverviewEnabled === "boolean") {
      setMissionEnabled(statusData.missionOverviewEnabled);
    }
    if (typeof statusData.workloadPlacementEnabled === "boolean") {
      setPlacementEnabled(statusData.workloadPlacementEnabled);
    }
    if (Object.prototype.hasOwnProperty.call(statusData, "inboxItems") || Object.prototype.hasOwnProperty.call(statusData, "inboxStatus")) {
      renderInbox(statusData.inboxItems, statusData.inboxStatus);
    }
    if (statusData.missionOverview && typeof statusData.missionOverview === "object") {
      onMissionUpdate(statusData.missionOverview);
    }
  }

  function getMissionFixture() {
    if (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.missionOverview) {
      return global.AVD_BUDDY_FIXTURES.missionOverview;
    }
    return DEMO_ARTIFACTS.mission;
  }

  async function loadArtifact(kind, opts) {
    const renderers = {
      posture: renderPosture,
      mission: renderMission,
      plan: renderPlan,
      evidence: renderEvidence,
      deploy: renderDeploy,
      benchmark: renderBenchmark,
      placement: renderPlacement
    };
    const renderer = renderers[kind];
    if (!renderer) return;
    if (kind === "mission" && !missionEnabled) return;
    if (kind === "placement" && !placementEnabled) {
      setPlacementEnabled(false);
      return;
    }
    let isSim = false;
    try {
      isSim = new URLSearchParams(window.location.search).get("sim") === "1";
    } catch (_err) {
      isSim = false;
    }
    const placeFallback = currentPlacementEnv || DEMO_ARTIFACTS.placement;
    if (isSim) {
      const env = kind === "mission" ? (currentMissionEnv || getMissionFixture()) : (kind === "placement" ? placeFallback : DEMO_ARTIFACTS[kind]);
      renderer(env);
      if (kind === "mission") renderAttentionStrip(env);
      applyPendingHighlight(kind);
      return;
    }
    if (isUnauthenticated) return;
    const routeName = kind === "placement" ? "workload-placement" : kind;
    const focusParam = kind === "placement" && opts && opts.targetFocus ? "?focus=" + encodeURIComponent(String(opts.targetFocus)) : "";
    try {
      const res = await fetch("/api/artifacts/" + encodeURIComponent(routeName) + focusParam, {
        headers: { Accept: "application/json" },
        cache: "no-store"
      });
      if (res.status === 401) {
        isUnauthenticated = true;
        return;
      }
      if (kind === "placement" && res.status === 404) {
        try {
          const eb = await res.json();
          if (eb && eb.error === "workload-placement-disabled") {
            setPlacementEnabled(false);
            return;
          }
        } catch (_e) { /* fall through */ }
      }
      if (res.ok) {
        const data = await res.json();
        if (kind === "placement" && (!data || data.schemaVersion !== "workload-placement/v1")) {
          renderPlacement({ error: "tier2-placement-unavailable" });
          return;
        }
        renderer(data);
        if (kind === "mission") renderAttentionStrip(data);
        applyPendingHighlight(kind);
        return;
      }
    } catch (_err) { /* fallback */ }
    if (kind === "placement") {
      renderPlacement({ error: "tier2-placement-unavailable" });
      return;
    }
    const fallback = kind === "mission" ? (currentMissionEnv || getMissionFixture()) : DEMO_ARTIFACTS[kind];
    renderer(fallback);
    if (kind === "mission") renderAttentionStrip(fallback);
    applyPendingHighlight(kind);
  }

  function selectTab(kind, opts) {
    if (kind === "mission" && !missionEnabled) {
      kind = "posture";
    }
    if (kind === "placement" && !placementEnabled) {
      kind = "posture";
    }
    activeTab = kind;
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
    if (!(opts && opts.skipLoad)) loadArtifact(kind, opts);
    if (opts && (opts.openPane || opts.open)) {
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
        const cmd = item.getAttribute("data-cmd") || "";
        const disabledPlacement = !placementEnabled && (cmd === "artifact:placement" || cmd === "slash:/rightsize" || cmd === "slash:/place");
        item.hidden = disabledPlacement || Boolean(needle && !item.textContent.toLowerCase().includes(needle));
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
    let isSim = false;
    try {
      const p = new URLSearchParams(window.location.search);
      isSim = p.get("sim") === "1" || p.get("demo") === "1";
    } catch (_err) {
      isSim = false;
    }
    if (isSim && global.AVD_BUDDY_FIXTURES) {
      renderInbox(global.AVD_BUDDY_FIXTURES.inboxItems || (global.AVD_BUDDY_FIXTURES.INITIAL_STATUS && global.AVD_BUDDY_FIXTURES.INITIAL_STATUS.inboxItems), "ok");
      if (global.AVD_BUDDY_FIXTURES.missionOverview) {
        onMissionUpdate(global.AVD_BUDDY_FIXTURES.missionOverview);
      }
    }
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
        onStatusUpdate(statusData);
      }
    } catch (_err) {
      // Static or offline fallback preserves relative links
    }
  }

  applyAdopterTheme(readAdopterTheme());

  const bridgeApi = {
    onStatusUpdate: onStatusUpdate,
    onMissionUpdate: onMissionUpdate,
    onPlacementUpdate: onPlacementUpdate,
    setMissionEnabled: setMissionEnabled,
    setPlacementEnabled: setPlacementEnabled,
    selectTab: selectTab,
    renderInbox: renderInbox
  };

  const exportedApi = {
    PLACEMENT_LABELS: PLACEMENT_LABELS,
    STATIC_LEARN_ALLOWLIST: STATIC_LEARN_ALLOWLIST,
    CENTER_ATTENTION_CODES: CENTER_ATTENTION_CODES,
    MISSION_ONLY_ATTENTION_CODES: MISSION_ONLY_ATTENTION_CODES,
    safeLearnHref: safeLearnHref,
    renderPosture: renderPosture,
    renderMission: renderMission,
    renderPlan: renderPlan,
    renderEvidence: renderEvidence,
    renderDeploy: renderDeploy,
    renderBenchmark: renderBenchmark,
    renderPlacement: renderPlacement,
    renderAttentionStrip: renderAttentionStrip,
    renderInbox: renderInbox,
    prefillComposerDraft: prefillComposerDraft,
    setMissionEnabled: setMissionEnabled,
    setPlacementEnabled: setPlacementEnabled,
    selectTab: selectTab,
    loadArtifact: loadArtifact,
    jumpToCitation: jumpToCitation
  };
  if (typeof module === "object" && module && module.exports) {
    module.exports = exportedApi;
  }
  if (global) {
    global.AvdWorkbench = exportedApi;
    global.AVDWorkbenchBridge = bridgeApi;
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", async () => {
      await exchangeLocalFragmentToken();
      await detectRuntimeTier();
      wireWorkbench();
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
