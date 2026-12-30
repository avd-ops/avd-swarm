/* AVD Workbench deterministic zero-LLM session timeline card renderer (ADR 0082 R5).
   Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
   Pure DOM (createElement/textContent/replaceChildren): zero innerHTML, zero outerHTML, zero eval,
   zero inline style attributes, zero raw hex colors, strict finite clamping & C0/C1/bidi/ZW scrubbing. */

(function (global) {
  "use strict";

  const MAX_METRIC_MS = 86400000;
  const CTRL_BIDI_RE = /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;
  const SAFE_HANDLE_RE = /^(?:user|host|pool|corr)_[0-9a-f]{12}$/;
  const SAFE_QUERY_ID_RE = /^[a-z0-9][a-z0-9-]{2,79}$/;
  const STICKY_UNATTENDED_SOURCES = new Set(["schedule", "alert"]);

  function sanitizeText(value) {
    let text = String(value === undefined || value === null ? "" : value);
    if (typeof text.normalize === "function") {
      text = text.normalize("NFKC");
    }
    return text.replace(CTRL_BIDI_RE, "").trim();
  }

  function finiteClamp(value, minVal, maxVal, fallback) {
    const fb = typeof fallback === "number" && Number.isFinite(fallback) ? fallback : minVal;
    if (typeof value !== "number" || !Number.isFinite(value)) return fb;
    if (value < minVal) return minVal;
    if (value > maxVal) return maxVal;
    return value;
  }

  function quantizeStep25(ratio) {
    const clamped = finiteClamp(ratio, 0, 1, 0);
    return Math.max(25, Math.round(clamped * 4) * 25);
  }

  function preserveStickyProvenance(payload) {
    if (!payload || typeof payload !== "object") return payload;
    const out = Object.assign({}, payload);
    const prevProv = out.provenance && typeof out.provenance === "object" ? out.provenance : null;
    const candidates = [
      out.threadStartedBy,
      typeof out.provenance === "string" ? out.provenance : null,
      prevProv ? prevProv.threadStartedBy : null,
      prevProv ? prevProv.source : null,
      out.source
    ].filter((v) => typeof v === "string").map((v) => v.trim().toLowerCase());
    let stickySrc = candidates.find((c) => STICKY_UNATTENDED_SOURCES.has(c)) || null;
    const schemaStr = typeof out.schema === "string" ? out.schema.trim().toLowerCase() : "";
    if (!stickySrc) {
      if (schemaStr === "avd-morning-brief/v1") {
        stickySrc = "schedule";
      } else if (typeof out.alertRule === "string" && out.alertRule.trim()) {
        stickySrc = "alert";
      } else if (schemaStr === "avd-session-timeline-card/v1" && prevProv && prevProv.sticky === true) {
        stickySrc = "schedule";
      } else if (prevProv && prevProv.sticky === true) {
        stickySrc = "alert";
      }
    }
    if (stickySrc) {
      out.threadStartedBy = stickySrc;
      out.runMode = "read-only";
      out.findingOnly = true;
      delete out.plan;
      if (prevProv) {
        out.provenance = Object.assign({}, prevProv, {
          source: stickySrc,
          threadStartedBy: stickySrc,
          runMode: "read-only",
          findingOnly: true,
          sticky: true
        });
      } else {
        out.provenance = stickySrc;
      }
      if (typeof out.source === "string") out.source = stickySrc;
    }
    return out;
  }

  function sanitizePastedFindingText(rawText) {
    const text = String(rawText || "");
    const lower = text.toLowerCase();
    let stickySrc = null;
    if (lower.includes("started by schedule") || lower.includes("avd-morning-brief/v1") || /"(?:provenance|threadstartedby|source)"\s*:\s*"schedule"/i.test(text)) {
      stickySrc = "schedule";
    } else if (lower.includes("started by alert") || /"(?:provenance|threadstartedby|source)"\s*:\s*"alert"/i.test(text)) {
      stickySrc = "alert";
    }
    let parsedSticky = null;
    if (text.trim().startsWith("{")) {
      try {
        const obj = JSON.parse(text);
        if (obj && typeof obj === "object") {
          let locked = preserveStickyProvenance(obj);
          if (!STICKY_UNATTENDED_SOURCES.has(locked.threadStartedBy) && stickySrc) {
            locked = preserveStickyProvenance(Object.assign({}, obj, { threadStartedBy: stickySrc }));
          }
          if (STICKY_UNATTENDED_SOURCES.has(locked.threadStartedBy)) {
            stickySrc = locked.threadStartedBy;
            parsedSticky = locked;
          }
        }
      } catch (_err) {
        // Plain text paste
      }
    }
    return {
      text: parsedSticky ? JSON.stringify(parsedSticky) : text,
      stickyProvenance: stickySrc,
      findingOnly: Boolean(stickySrc),
      runMode: stickySrc ? "read-only" : null
    };
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) {
      node.textContent = sanitizeText(text);
    }
    return node;
  }

  function badgeClass(status) {
    if (status === "full" || status === "clear" || status === "within-envelope" || status === "ok") {
      return "wb-claim-badge wb-claim--supported";
    }
    if (status === "fail" || status === "could-not-run" || status === "unavailable" || status === "exceeded" || status === "error") {
      return "wb-claim-badge wb-claim--unsupported";
    }
    return "wb-claim-badge wb-claim--unchecked";
  }

  function renderSessionTimelineCard(container, rawCard) {
    if (!container || typeof container.replaceChildren !== "function") return null;
    container.replaceChildren();
    if (!rawCard || typeof rawCard !== "object") {
      container.appendChild(el("p", "wb-art-sub", "No session timeline card available."));
      return null;
    }

    const cardObj = preserveStickyProvenance(rawCard);
    const wrap = el("section", "wb-trace-list");
    wrap.setAttribute("aria-label", "Deterministic session timeline card");

    const head = el("div", "wb-trace-head");
    const readiness = sanitizeText(cardObj.readinessTier || "unavailable");
    const outcome = sanitizeText(cardObj.triageOutcome || "unknown");
    head.appendChild(el("span", badgeClass(readiness), "Readiness: " + readiness));
    head.appendChild(el("span", badgeClass(outcome), "Outcome: " + outcome));
    if (cardObj.zeroLlmFallback !== false) {
      head.appendChild(el("span", "wb-claim-badge wb-claim--citation_verified", "Zero-LLM Fallback"));
    }
    const prov = cardObj.provenance && typeof cardObj.provenance === "object" ? cardObj.provenance : {};
    const provSource = sanitizeText(prov.source || prov.threadStartedBy || "offline-fallback");
    const stickyLabel = (STICKY_UNATTENDED_SOURCES.has(provSource) || prov.sticky)
      ? "Sticky: " + provSource + " (read-only, finding-only)"
      : "Provenance: " + provSource + " (read-only)";
    head.appendChild(el("span", "wb-claim-badge wb-claim--citation_verified", stickyLabel));
    wrap.appendChild(head);

    if (cardObj.truncated === true) {
      const trunc = el("div", "wb-art-card wb-caution-card");
      trunc.setAttribute("role", "status");
      trunc.appendChild(el("strong", "", "Truncated telemetry (truncated: true)"));
      trunc.appendChild(el("p", "wb-art-sub", "Clear verdict and full RCA are blocked until un-truncated coverage returns."));
      wrap.appendChild(trunc);
    }

    const subj = cardObj.subject && typeof cardObj.subject === "object" ? cardObj.subject : {};
    const rawHandle = sanitizeText(subj.handle || "");
    const safeHandle = SAFE_HANDLE_RE.test(rawHandle) ? rawHandle : "unassigned_000000000000";
    wrap.appendChild(el(
      "p",
      "wb-art-meta",
      "Subject (" + sanitizeText(subj.kind || "session") + "): " + safeHandle +
        " · Baseline: " + sanitizeText(cardObj.baselineStatus || "not-applicable") +
        " · C25: " + sanitizeText(cardObj.c25Status || "not-applicable")
    ));

    // 1. Sparklines
    const sparklines = Array.isArray(cardObj.sparklines) ? cardObj.sparklines.slice(0, 8) : [];
    wrap.appendChild(el("h4", "wb-art-h", "Telemetry sparklines (" + String(sparklines.length) + ")"));
    if (sparklines.length === 0) {
      wrap.appendChild(el("p", "wb-art-sub", "No sparkline series recorded."));
    } else {
      for (const sp of sparklines) {
        if (!sp || typeof sp !== "object") continue;
        const ptsRaw = Array.isArray(sp.points) ? sp.points.slice(0, 64) : [];
        const pts = ptsRaw.map((v) => finiteClamp(v, 0, MAX_METRIC_MS, 0));
        if (pts.length === 0) continue;
        const maxPt = Math.max.apply(null, pts) || 1;
        const minPt = Math.min.apply(null, pts);
        const lastPt = pts[pts.length - 1];
        const anomalies = new Set(
          Array.isArray(sp.anomalyIndices)
            ? sp.anomalyIndices.filter((i) => typeof i === "number" && Number.isInteger(i))
            : []
        );

        const spCard = el("div", "wb-art-card");
        const spTop = el("div", "wb-trace-head");
        spTop.appendChild(el("strong", "", sanitizeText(sp.label || sp.id || "Series")));
        spTop.appendChild(el(
          "span",
          "wb-art-meta",
          "latest " + String(Math.round(lastPt * 10) / 10) + " " + sanitizeText(sp.unit || "") +
            " (min " + String(Math.round(minPt * 10) / 10) + ", max " + String(Math.round(maxPt * 10) / 10) + ")"
        ));
        spCard.appendChild(spTop);

        const strip = el("div", "wb-mc-spark-strip");
        strip.setAttribute("role", "img");
        strip.setAttribute("aria-label", sanitizeText(sp.label || "Sparkline") + " " + String(pts.length) + " bins");
        for (let idx = 0; idx < pts.length; idx += 1) {
          const step = quantizeStep25(pts[idx] / maxPt);
          const colCls = "wb-mc-spark-col wb-mc-h-" + String(step) + (anomalies.has(idx) ? " wb-mc-spark-anomaly" : "");
          const bar = el("span", colCls);
          bar.setAttribute("title", String(Math.round(pts[idx] * 10) / 10) + " " + sanitizeText(sp.unit || ""));
          strip.appendChild(bar);
        }
        spCard.appendChild(strip);
        wrap.appendChild(spCard);
      }
    }

    // 2. p50/p95 vs C25 Envelope Bars
    const c25Rows = Array.isArray(cardObj.c25Comparison) ? cardObj.c25Comparison.slice(0, 12) : [];
    wrap.appendChild(el("h4", "wb-art-h", "p50/p95 vs. C25 envelope (" + String(c25Rows.length) + ")"));
    if (c25Rows.length === 0) {
      wrap.appendChild(el("p", "wb-art-sub", "No C25 envelope comparisons recorded."));
    } else {
      for (const row of c25Rows) {
        if (!row || typeof row !== "object") continue;
        const obsP50 = finiteClamp(row.observedP50, 0, MAX_METRIC_MS, 0);
        const obsP95 = finiteClamp(row.observedP95, 0, MAX_METRIC_MS, 0);
        const hasC25P95 = typeof row.c25P95 === "number" && Number.isFinite(row.c25P95);
        const c25P95 = hasC25P95 ? finiteClamp(row.c25P95, 0, MAX_METRIC_MS, 0) : null;
        const status = sanitizeText(row.status || "uncomparable");
        const maturity = sanitizeText(row.maturity || "uncomparable");
        const unit = sanitizeText(row.unit || "ms");

        const card = el("div", "wb-art-card");
        const top = el("div", "wb-trace-head");
        top.appendChild(el("strong", "", sanitizeText(row.label || row.metric || "Metric")));
        top.appendChild(el("span", badgeClass(status), status + " · " + maturity));
        card.appendChild(top);

        card.appendChild(el(
          "p",
          "wb-art-sub",
          "Observed p50/p95: " + String(obsP50) + "/" + String(obsP95) + " " + unit +
            (c25P95 !== null ? " · C25 p95: " + String(c25P95) + " " + unit : " · C25 envelope: uncomparable")
        ));

        const scaleMax = Math.max(obsP95, c25P95 || 0, 1);
        const meter = el("progress", "wb-mission-bar");
        meter.setAttribute("max", String(scaleMax));
        meter.setAttribute("value", String(obsP95));
        meter.setAttribute("aria-label", sanitizeText(row.label || row.metric || "Metric") + " observed p95");
        card.appendChild(meter);
        wrap.appendChild(card);
      }
    }

    // 3. Single-session logon waterfall
    const phases = Array.isArray(cardObj.waterfall) ? cardObj.waterfall.slice(0, 24) : [];
    wrap.appendChild(el("h4", "wb-art-h", "Logon waterfall (" + String(phases.length) + " phases)"));
    if (phases.length === 0) {
      wrap.appendChild(el("p", "wb-art-sub", "No logon waterfall phases recorded."));
    } else {
      let totalSpan = 1;
      for (const ph of phases) {
        if (!ph || typeof ph !== "object") continue;
        const s = finiteClamp(ph.startMs, 0, MAX_METRIC_MS, 0);
        const d = finiteClamp(ph.durationMs, 0, MAX_METRIC_MS, 0);
        if (s + d > totalSpan) totalSpan = s + d;
      }
      const list = el("ul", "wb-art-list");
      for (const ph of phases) {
        if (!ph || typeof ph !== "object") continue;
        const s = finiteClamp(ph.startMs, 0, MAX_METRIC_MS, 0);
        const d = finiteClamp(ph.durationMs, 0, MAX_METRIC_MS, 0);
        const pStatus = sanitizeText(ph.status || "unknown");

        const li = el("li", "wb-art-row wb-art-stack");
        const top = el("div", "wb-trace-head");
        top.appendChild(el("strong", "", sanitizeText(ph.phase || ph.checkpointName || "Phase")));
        top.appendChild(el("span", badgeClass(pStatus), String(d) + " ms · +" + String(s) + " ms (" + pStatus + ")"));
        li.appendChild(top);

        const meter = el("progress", "wb-mission-bar");
        meter.setAttribute("max", String(totalSpan));
        meter.setAttribute("value", String(d));
        meter.setAttribute("aria-label", sanitizeText(ph.phase || "Phase") + " duration");
        li.appendChild(meter);
        list.appendChild(li);
      }
      wrap.appendChild(list);
    }

    container.appendChild(wrap);
    return wrap;
  }

  function renderScheduledBriefCard(container, rawBrief) {
    if (!container || typeof container.replaceChildren !== "function") return null;
    container.replaceChildren();
    if (!rawBrief || typeof rawBrief !== "object") {
      container.appendChild(el("p", "wb-art-sub", "No scheduled morning brief available."));
      return null;
    }

    const briefObj = preserveStickyProvenance(Object.assign({ threadStartedBy: "schedule" }, rawBrief));
    const wrap = el("section", "wb-trace-list");
    wrap.setAttribute("aria-label", "Quota-bounded scheduled morning brief");

    const head = el("div", "wb-trace-head");
    const outcome = sanitizeText(briefObj.overallOutcome || "unknown");
    const bProv = briefObj.provenance && typeof briefObj.provenance === "object" ? briefObj.provenance : {};
    const bSrc = sanitizeText(bProv.source || bProv.threadStartedBy || "schedule");
    head.appendChild(el("span", "wb-claim-badge wb-claim--citation_verified", "Scheduled Brief"));
    head.appendChild(el("span", badgeClass(outcome), "Outcome: " + outcome));
    head.appendChild(el("span", "wb-claim-badge wb-claim--citation_verified", "Sticky: " + bSrc + " (read-only, finding-only)"));
    wrap.appendChild(head);

    const quota = briefObj.quota && typeof briefObj.quota === "object" ? briefObj.quota : {};
    const maxDaily = finiteClamp(Number(quota.maxDailyBriefs ?? 1), 1, 10, 1);
    const sentToday = finiteClamp(Number(quota.briefsSentToday ?? 0), 0, 100, 0);
    const llmUsed = finiteClamp(Number(quota.llmTokensUsed ?? 0), 0, 1000000, 0);
    wrap.appendChild(el(
      "p",
      "wb-art-meta",
      "Brief: " + sanitizeText(briefObj.briefId || "brief") +
        " · Date: " + sanitizeText(briefObj.dateUtc || "") +
        " · Quota: " + String(sentToday) + "/" + String(maxDaily) + "/day" +
        " · LLM tokens: " + String(llmUsed)
    ));

    const runbooks = Array.isArray(briefObj.runbooks) ? briefObj.runbooks.slice(0, 24) : [];
    wrap.appendChild(el("h4", "wb-art-h", "Runbook checks (" + String(runbooks.length) + ")"));
    if (runbooks.length === 0) {
      wrap.appendChild(el("p", "wb-art-sub", "No runbook findings recorded in this brief."));
    } else {
      const rbList = el("ul", "wb-art-list");
      for (const rb of runbooks) {
        if (!rb || typeof rb !== "object") continue;
        const li = el("li", "wb-art-row wb-art-stack");
        const top = el("div", "wb-trace-head");
        const rbOut = sanitizeText(rb.outcome || "unknown");
        top.appendChild(el("strong", "", sanitizeText(rb.runbook || "runbook")));
        top.appendChild(el("span", badgeClass(rbOut), rbOut));
        li.appendChild(top);
        li.appendChild(el(
          "span",
          "wb-art-sub",
          "Readiness: " + sanitizeText(rb.readinessTier || "unknown") +
            " · Baseline: " + sanitizeText(rb.baselineStatus || "not-applicable") +
            " · C25: " + sanitizeText(rb.c25Status || "not-applicable") +
            (rb.truncated ? " · truncated" : "")
        ));
        rbList.appendChild(li);
      }
      wrap.appendChild(rbList);
    }

    const followUps = Array.isArray(briefObj.followUpCatalogQueries)
      ? briefObj.followUpCatalogQueries.slice(0, 16)
      : [];
    const safeFollowUps = followUps
      .map((q) => sanitizeText(q))
      .filter((q) => SAFE_QUERY_ID_RE.test(q));
    wrap.appendChild(el("h4", "wb-art-h", "Read-only follow-up catalog queries (" + String(safeFollowUps.length) + ")"));
    if (safeFollowUps.length === 0) {
      wrap.appendChild(el("p", "wb-art-sub", "No follow-up catalog queries."));
    } else {
      const qList = el("ul", "wb-art-list");
      for (const qid of safeFollowUps) {
        qList.appendChild(el("li", "wb-art-row", qid + " (read-only)"));
      }
      wrap.appendChild(qList);
    }

    if (briefObj.timelineCard && typeof briefObj.timelineCard === "object") {
      const tlSlot = el("div", "wb-trace-list");
      wrap.appendChild(tlSlot);
      renderSessionTimelineCard(tlSlot, briefObj.timelineCard);
    }

    container.appendChild(wrap);
    return wrap;
  }

  function wirePasteGuard() {
    if (typeof document === "undefined") return;
    const composerInput = document.getElementById("composer-input");
    if (!composerInput) return;
    composerInput.addEventListener("paste", (ev) => {
      const raw = ev.clipboardData && typeof ev.clipboardData.getData === "function"
        ? ev.clipboardData.getData("text/plain")
        : "";
      if (!raw) return;
      const checked = sanitizePastedFindingText(raw);
      if (checked.stickyProvenance) {
        composerInput.setAttribute("data-sticky-provenance", checked.stickyProvenance);
        composerInput.setAttribute("data-finding-only", "true");
      }
    });
  }

  const exported = {
    MAX_METRIC_MS: MAX_METRIC_MS,
    sanitizeText: sanitizeText,
    finiteClamp: finiteClamp,
    quantizeStep25: quantizeStep25,
    preserveStickyProvenance: preserveStickyProvenance,
    sanitizePastedFindingText: sanitizePastedFindingText,
    renderSessionTimelineCard: renderSessionTimelineCard,
    renderScheduledBriefCard: renderScheduledBriefCard,
    wirePasteGuard: wirePasteGuard
  };

  if (typeof module === "object" && module && module.exports) {
    module.exports = exported;
  }
  if (global) {
    global.AvdMonitoringCard = exported;
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", wirePasteGuard);
  }
})(typeof window !== "undefined" ? window : globalThis);
