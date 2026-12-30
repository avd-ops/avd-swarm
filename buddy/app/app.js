/* avd-buddy client application (docs/buddy-app.md).
   Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
   Front end only: holds no token, secret or estate data in browser storage; renders plans from the plan store with
   a single external GitHub link and no in-app approval button; enforces voice/calm rules before rendering any aside. */

(function () {
  "use strict";

  const SETTINGS_KEY = "avd-buddy-settings";
  const HARD_STEADY_EVENTS = new Set([
    "plan-shown",
    "approval-pending",
    "destructive-step",
    "kill-switch",
    "security-finding",
    "data-loss-risk",
    "gate-refused"
  ]);

  const DEFAULT_SETTINGS = {
    humor: "light",
    depth: "short",
    voice: "off",
    theme: "system",
    installDismissed: false,
    stance: "brief"
  };

  const LEGACY_MODE_TO_STANCE = {
    chief_of_staff: "brief",
    buddy: "brief",
    red_team: "challenge",
    guru: "explain"
  };

  const IDLE_PAUSE_MS = 10 * 60 * 1000;
  const POLL_INITIAL_MS = 1500;
  const POLL_MAX_INTERVAL_MS = 10000;
  const POLL_BACKOFF_FACTOR = 1.5;
  const POLL_WALL_CAP_MS = 120000;
  const POLL_MAX_ATTEMPTS = 24;
  const STANCE_META = {
    brief: {
      label: "Brief",
      title: "AVD Assistant",
      greeting: "AVD Assistant — your AVD Workbench Chief of Staff. Ask anything; I adapt stance automatically.",
      placeholder: "Ask AVD Assistant...",
      starters: [
        "What needs attention?",
        "Why max sessions = 8?",
        "Challenge drain plan"
      ]
    },
    challenge: {
      label: "Review",
      title: "AVD Assistant",
      greeting: "AVD Assistant — reviewing risks, rollback, and assumptions (hard-steady, zero levity).",
      placeholder: "Paste a plan or change to challenge...",
      starters: [
        "Stress-test drain plan",
        "Check assumptions",
        "Back to priorities"
      ]
    },
    explain: {
      label: "Deep dive",
      title: "AVD Assistant",
      greeting: "AVD Assistant — grounded in the pinned second brain and Microsoft Learn.",
      placeholder: "Ask how or why something works...",
      starters: [
        "Why max sessions = 8?",
        "Idle host billing?",
        "Back to priorities"
      ]
    }
  };

  const PIVOT_CHIPS = [
    { stance: "challenge", label: "Challenge this", prompt: "Challenge this" },
    { stance: "explain", label: "Explain why", prompt: "Explain why" },
    { stance: "brief", label: "Back to priorities", prompt: "Back to priorities" }
  ];

  const state = {
    settings: loadSettings(),
    simMode: false,
    simOffline: false,
    status: {
      switchPosition: "run",
      switchMeaning: "Normal operation. Agents may read and propose plans; approved plans may run.",
      tokenSpendUsd: 0,
      tokenCapUsd: 5.0,
      waitingItems: []
    },
    history: [],
    turns: [],
    finishedAnswers: 0,
    repliesSinceAside: 99,
    deferredInstallPrompt: null,
    waitingServiceWorker: null,
    draftInMemory: "",
    listening: false,
    recognition: null,
    speakingTurnId: null,
    idlePaused: false,
    idleTimerId: null,
    activePollController: null
  };

  function loadSettings() {
    try {
      const raw = window.localStorage.getItem(SETTINGS_KEY);
      if (!raw) {
        return Object.assign({}, DEFAULT_SETTINGS);
      }
      const parsed = JSON.parse(raw);
      const migratedStance = STANCE_META[parsed.stance]
        ? parsed.stance
        : (LEGACY_MODE_TO_STANCE[parsed.assistantMode] || "brief");
      return {
        humor: parsed.humor === "off" ? "off" : "light",
        depth: parsed.depth === "longer" ? "longer" : "short",
        voice: parsed.voice === "on" || parsed.voice === "auto" ? parsed.voice : "off",
        theme: parsed.theme === "light" || parsed.theme === "dark" ? parsed.theme : "system",
        installDismissed: Boolean(parsed.installDismissed),
        stance: migratedStance
      };
    } catch (_err) {
      return Object.assign({}, DEFAULT_SETTINGS);
    }
  }

  function saveSettings() {
    try {
      const allowed = new Set([SETTINGS_KEY, "avd-ops-theme", "avd-ops-adopter-theme", "avd-ops-runin", "avd-ops-devmode"]);
      for (let i = window.localStorage.length - 1; i >= 0; i -= 1) {
        const key = window.localStorage.key(i);
        if (key && !allowed.has(key)) {
          window.localStorage.removeItem(key);
        }
      }
      window.localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
    } catch (_err) {
      // Ignore storage quota / private browsing errors
    }
  }

  function applyThemeSetting(themeChoice) {
    const root = document.documentElement;
    if (themeChoice === "light" || themeChoice === "dark") {
      root.setAttribute("data-theme", themeChoice);
    } else {
      root.removeAttribute("data-theme");
    }
  }

  function isDevMode() {
    if (window.AvdOpsDev && typeof window.AvdOpsDev.isOn === "function") {
      return Boolean(window.AvdOpsDev.isOn());
    }
    try {
      return window.localStorage.getItem("avd-ops-devmode") === "on";
    } catch (_err) {
      return false;
    }
  }

  function syncDevModeUI() {
    const on = isDevMode();
    document.documentElement.setAttribute("data-devmode", on ? "on" : "off");
    const devSelect = document.getElementById("setting-devmode");
    if (devSelect) {
      devSelect.value = on ? "on" : "off";
    }
    const menuDevBtn = document.getElementById("menu-devmode-btn");
    if (menuDevBtn) {
      const label = on
        ? "Developer mode: On (contract and decision IDs shown)"
        : "Developer mode: Off (show contract and decision IDs)";
      menuDevBtn.setAttribute("aria-pressed", on ? "true" : "false");
      menuDevBtn.setAttribute("aria-label", label);
      menuDevBtn.setAttribute("title", on ? "Developer mode: On" : "Developer mode: Off");
    }
  }

  function setDevMode(on) {
    if (window.AvdOpsDev && typeof window.AvdOpsDev.set === "function") {
      window.AvdOpsDev.set(Boolean(on));
    } else {
      try {
        window.localStorage.setItem("avd-ops-devmode", on ? "on" : "off");
      } catch (_err) {
        // Ignore storage errors
      }
      document.documentElement.setAttribute("data-devmode", on ? "on" : "off");
    }
    syncDevModeUI();
    renderMessages();
  }

  function isOffline() {
    return state.simOffline || (typeof navigator !== "undefined" && navigator.onLine === false);
  }

  function isStandaloneMode() {
    return (
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator.standalone === true
    );
  }

  function isAppleMobile() {
    const ua = (navigator.userAgent || "").toLowerCase();
    return /iphone|ipad|ipod/.test(ua);
  }

  function getSpeechRecognitionCtor() {
    if (typeof window === "undefined") {
      return null;
    }
    return window.SpeechRecognition || window.webkitSpeechRecognition || null;
  }

  function hasSpeechSynthesis() {
    return (
      typeof window !== "undefined" &&
      "speechSynthesis" in window &&
      typeof window.SpeechSynthesisUtterance === "function"
    );
  }

  function syncSpeakButtons() {
    document.querySelectorAll(".msg-speak-btn").forEach((btn) => {
      const tid = btn.getAttribute("data-turn-id") || "";
      const active = Boolean(state.speakingTurnId && state.speakingTurnId === tid);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
      btn.setAttribute("aria-label", active ? "Stop reading answer" : "Read answer aloud");
      btn.textContent = active ? "Stop" : "Speak";
    });
  }

  function stopSpeaking() {
    if (typeof window !== "undefined" && "speechSynthesis" in window && window.speechSynthesis) {
      try {
        window.speechSynthesis.cancel();
      } catch (_err) {
        // Ignore browser synthesis errors
      }
    }
    state.speakingTurnId = null;
    syncSpeakButtons();
  }

  function buildSpokenText(turn, _resolvedMode) {
    // ADR 0073 F16: never read asides or hard-steady/challenge turns aloud.
    return String(turn.answer || "").replace(/`/g, "");
  }

  function speakTurn(turn, resolvedMode) {
    if (!turn || state.settings.voice === "off") {
      return;
    }
    if (resolvedMode === "hard-steady" || turn.stance === "challenge") {
      stopSpeaking();
      return;
    }
    if (state.status.switchPosition === "halt-agents" || state.status.switchPosition === "halt-all") {
      stopSpeaking();
      return;
    }
    const turnId = String(turn.id || "");
    if (state.speakingTurnId && state.speakingTurnId === turnId) {
      stopSpeaking();
      return;
    }
    stopSpeaking();
    const text = buildSpokenText(turn, resolvedMode).trim();
    if (!text) {
      return;
    }
    state.speakingTurnId = turnId;
    syncSpeakButtons();
    if (!hasSpeechSynthesis()) {
      announcePolite("Voice read-aloud is not supported in this browser.");
      state.speakingTurnId = null;
      syncSpeakButtons();
      return;
    }
    try {
      const utterance = new window.SpeechSynthesisUtterance(text);
      utterance.lang = document.documentElement.lang || "en-US";
      utterance.onend = () => {
        if (state.speakingTurnId === turnId) {
          state.speakingTurnId = null;
          syncSpeakButtons();
        }
      };
      utterance.onerror = () => {
        if (state.speakingTurnId === turnId) {
          state.speakingTurnId = null;
          syncSpeakButtons();
        }
      };
      window.speechSynthesis.speak(utterance);
    } catch (_err) {
      state.speakingTurnId = null;
      syncSpeakButtons();
    }
  }

  function stopListening() {
    if (state.recognition) {
      try {
        state.recognition.stop();
      } catch (_err) {
        // Ignore
      }
      state.recognition = null;
    }
    state.listening = false;
    updateVoiceUI();
  }

  function toggleListening() {
    if (state.listening) {
      stopListening();
      return;
    }
    if (
      state.settings.voice === "off" ||
      isOffline() ||
      state.status.switchPosition === "halt-agents" ||
      state.status.switchPosition === "halt-all"
    ) {
      return;
    }
    const RecognitionCtor = getSpeechRecognitionCtor();
    if (!RecognitionCtor) {
      announcePolite("Speech recognition is not supported in this browser.");
      updateVoiceUI();
      return;
    }
    stopSpeaking();
    try {
      const recognition = new RecognitionCtor();
      recognition.lang = document.documentElement.lang || "en-US";
      recognition.interimResults = false;
      recognition.maxAlternatives = 1;
      recognition.continuous = false;
      recognition.onresult = (event) => {
        const results = event && event.results;
        if (!results || !results[0] || !results[0][0]) {
          return;
        }
        const transcript = String(results[0][0].transcript || "").trim();
        if (!transcript) {
          return;
        }
        const inputEl = document.getElementById("composer-input");
        if (inputEl && !inputEl.disabled) {
          const existing = inputEl.value.trim();
          inputEl.value = existing ? existing + " " + transcript : transcript;
          state.draftInMemory = inputEl.value;
          inputEl.focus();
          announcePolite("Dictated into composer: " + transcript);
        }
      };
      recognition.onend = () => {
        state.listening = false;
        state.recognition = null;
        updateVoiceUI();
      };
      recognition.onerror = () => {
        state.listening = false;
        state.recognition = null;
        updateVoiceUI();
      };
      state.recognition = recognition;
      state.listening = true;
      updateVoiceUI();
      recognition.start();
    } catch (_err) {
      state.listening = false;
      state.recognition = null;
      updateVoiceUI();
    }
  }

  function updateVoiceUI() {
    const micBtn = document.getElementById("composer-mic");
    if (!micBtn) {
      return;
    }
    const voiceEnabled = state.settings.voice !== "off";
    micBtn.hidden = !voiceEnabled;
    if (!voiceEnabled) {
      micBtn.setAttribute("aria-pressed", "false");
      micBtn.textContent = "Mic";
      return;
    }
    const halted =
      state.status.switchPosition === "halt-agents" || state.status.switchPosition === "halt-all";
    const supported = Boolean(getSpeechRecognitionCtor());
    micBtn.disabled = isOffline() || halted || !supported;
    micBtn.setAttribute("aria-pressed", state.listening ? "true" : "false");
    micBtn.setAttribute(
      "aria-label",
      !supported
        ? "Microphone dictation unavailable in this browser"
        : state.listening
          ? "Stop microphone dictation"
          : "Dictate question with microphone"
    );
    micBtn.textContent = state.listening ? "Stop mic" : "Mic";
  }

  function resolveTurnMode(turn) {
    if (state.status.switchPosition !== "run") {
      return "hard-steady";
    }
    if (turn.plan || turn.stance === "challenge") {
      return "hard-steady";
    }
    const events = Array.isArray(turn.events) ? turn.events : [];
    for (const ev of events) {
      if (HARD_STEADY_EVENTS.has(ev)) {
        return "hard-steady";
      }
    }
    if (turn.mode === "hard-steady" || turn.mode === "soft-steady") {
      return turn.mode;
    }
    return "light";
  }

  function canShowAside(turn, resolvedMode) {
    if (!turn.aside || typeof turn.aside !== "string") {
      return false;
    }
    if (state.settings.humor === "off") {
      return false;
    }
    if (turn.stance === "challenge" || resolvedMode !== "light") {
      return false;
    }
    const text = turn.aside.trim();
    if (!text || text.length > 140) {
      return false;
    }
    if ((text.match(/[.!?](\s|$)/g) || []).length > 1) {
      return false;
    }
    if (/\d|https?:\/\/|www\.|`|\/subscriptions\/|[0-9a-f]{8}-[0-9a-f]{4}-|\b[0-9a-f]{32}\b|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|app|gov|us|mil|edu|cloud|azure|local|internal)\b/i.test(text)) {
      return false;
    }
    return true;
  }

  function appendSafeFormattedText(container, text) {
    const parts = String(text || "").split(/(`[^`]+`)/g);
    for (const part of parts) {
      if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        const code = document.createElement("code");
        code.textContent = part.slice(1, -1);
        container.appendChild(code);
      } else if (part) {
        container.appendChild(document.createTextNode(part));
      }
    }
  }

  const _LEARN_HOSTS = new Set(["learn.microsoft.com"]);
  const _APPROVAL_HOSTS = new Set(["github.com", "avd-ops.dev", "avd-ops.app"]);
  function _urlOk(u, hosts) {
    if (typeof u !== "string" || !u || /[\s\\\x00-\x1f\x7f]/.test(u)) return "";
    if (/^https:\/\/[^/?#]*[:@]/i.test(u)) return "";
    try {
      const p = new URL(u);
      return p.protocol === "https:" && hosts.has(p.hostname) && !p.port && !p.username && !p.password ? p.href : "";
    } catch (_e) { return ""; }
  }
  const safeLearnHref = (u) => _urlOk(u, _LEARN_HOSTS);
  const safeApprovalHref = (u) => (typeof u === "string" && u.startsWith("/workbench/") && !/[\s\\\x00-\x1f\x7f]/.test(u) && !u.includes("..") ? u : _urlOk(u, _APPROVAL_HOSTS));

  function createPlanCardElement(plan) {
    const card = document.createElement("article");
    card.className = "plan-card";
    card.setAttribute("aria-label", "Proposed change plan " + String(plan.planId || ""));

    const header = document.createElement("div");
    header.className = "plan-card-header";

    const title = document.createElement("h3");
    title.className = "plan-card-title";
    title.textContent = "Proposed plan: " + String(plan.action || "");

    const fullHash = String(plan.planHash || "");
    const hashPrefix = fullHash.slice(0, 12);
    const meta = document.createElement("span");
    meta.className = "plan-id-meta";
    meta.textContent = "ID: " + String(plan.planId || "") + " · Hash: " + fullHash;
    meta.title = "Short hash: " + hashPrefix;
    meta.setAttribute("aria-label", "Plan " + String(plan.planId || "") + " hash " + fullHash + " (short " + hashPrefix + ")");

    header.appendChild(title);
    header.appendChild(meta);
    card.appendChild(header);

    const dl = document.createElement("dl");
    dl.className = "plan-dl";

    function addRow(termText, buildValue) {
      const dt = document.createElement("dt");
      dt.textContent = termText;
      const dd = document.createElement("dd");
      buildValue(dd);
      dl.appendChild(dt);
      dl.appendChild(dd);
    }

    addRow("Action", (dd) => {
      const code = document.createElement("code");
      code.textContent = String(plan.action || "");
      dd.appendChild(code);
    });

    addRow("Targets", (dd) => {
      const targets = Array.isArray(plan.targets) ? plan.targets.join(", ") : String(plan.targets || "");
      dd.textContent = targets;
    });

    addRow("Why", (dd) => {
      dd.textContent = String(plan.why || "");
    });

    addRow("Expected effect", (dd) => {
      dd.textContent = String(plan.expectedEffect || "");
    });

    addRow("Blast radius", (dd) => {
      dd.textContent = String(plan.blastRadius || "");
    });

    addRow("Gate results", (dd) => {
      const ul = document.createElement("ul");
      ul.className = "gate-list";
      const gates = Array.isArray(plan.gateResults) ? plan.gateResults : [];
      const dev = isDevMode();
      for (const g of gates) {
        const li = document.createElement("li");
        const pass = g.outcome === "pass";
        li.className = "gate-item " + (pass ? "gate-pass" : "gate-fail");
        const gateText = dev && g.devText ? g.devText : g.text;
        li.textContent = String(g.gate || "") + " — " + String(gateText || (pass ? "Pass" : "Fail"));
        ul.appendChild(li);
      }
      dd.appendChild(ul);
    });

    addRow("Rollback", (dd) => {
      const code = document.createElement("code");
      code.textContent = String(plan.rollback || "");
      dd.appendChild(code);
    });

    addRow("Expiry", (dd) => {
      dd.textContent = String(plan.expiry || "");
    });

    addRow("Plan ID & hash", (dd) => {
      const code = document.createElement("code");
      code.textContent = String(plan.planId || "") + " (" + fullHash + ")";
      code.title = "Short hash: " + hashPrefix;
      dd.appendChild(code);
    });

    card.appendChild(dl);

    const verifyNote = document.createElement("p");
    verifyNote.className = "plan-verify-note";
    verifyNote.textContent =
      "Before approving in GitHub, check that the approval run displays plan ID " +
      String(plan.planId || "") +
      " and hash " +
      fullHash +
      " (prefix " +
      hashPrefix +
      "). AVD Assistant never approves changes inside the app.";
    card.appendChild(verifyNote);

    const approveUrl = safeApprovalHref(String(plan.approveUrl || ""));
    if (approveUrl) {
      let hostLabel = "github.com";
      try {
        hostLabel = new URL(approveUrl, "https://avd-ops.app").host;
      } catch (_err) {
        hostLabel = "github.com";
      }

      const link = document.createElement("a");
      link.className = "plan-github-link";
      link.href = approveUrl;
      link.target = "_blank";
      link.rel = "noopener noreferrer nofollow";
      link.textContent = "Review and approve in GitHub (" + hostLabel + ") ↗";
      card.appendChild(link);
    }

    return card;
  }

  function renderTurnElement(turn) {
    const wrapper = document.createElement("div");
    wrapper.className = "msg-turn";

    if (turn.handoff) {
      const note = document.createElement("div");
      note.className = "chat-handoff-pill";
      note.textContent = String(turn.answer || "");
      wrapper.appendChild(note);
      return wrapper;
    }

    if (turn.operatorText) {
      const opBubble = document.createElement("div");
      opBubble.className = "msg-operator";
      opBubble.textContent = String(turn.operatorText);
      wrapper.appendChild(opBubble);
    }

    const buddyRow = document.createElement("div");
    buddyRow.className = "msg-buddy";

    const avatar = document.createElement("img");
    avatar.src = "icons/avatar.svg";
    avatar.alt = "";
    avatar.className = "buddy-avatar";
    avatar.width = 32;
    avatar.height = 32;
    buddyRow.appendChild(avatar);

    const body = document.createElement("div");
    body.className = "msg-buddy-body";

    const resolvedMode = resolveTurnMode(turn);

    const metaRow = document.createElement("div");
    metaRow.className = "msg-meta-row";

    const sender = document.createElement("span");
    sender.className = "msg-sender";
    sender.textContent = "Assistant";

    const stanceKey = STANCE_META[turn.stance]
      ? turn.stance
      : (LEGACY_MODE_TO_STANCE[turn.assistantMode] || state.settings.stance || "brief");
    const stanceLabel = STANCE_META[stanceKey].label;
    const badgeParts = [stanceLabel];
    if (turn.sourceBadge) {
      badgeParts.push(String(turn.sourceBadge));
    } else {
      badgeParts.push("mode: " + resolvedMode);
    }

    const modeBadge = document.createElement("span");
    modeBadge.className = "msg-mode-badge";
    modeBadge.textContent = badgeParts.join(" · ");

    metaRow.appendChild(sender);
    metaRow.appendChild(modeBadge);

    if (!turn.thinking && state.settings.voice !== "off" && resolvedMode !== "hard-steady" && stanceKey !== "challenge") {
      const speakBtn = document.createElement("button");
      speakBtn.type = "button";
      speakBtn.className = "msg-speak-btn";
      const turnId = String(turn.id || "");
      const isSpeaking = Boolean(state.speakingTurnId && state.speakingTurnId === turnId);
      speakBtn.setAttribute("data-turn-id", turnId);
      speakBtn.setAttribute("aria-pressed", isSpeaking ? "true" : "false");
      speakBtn.setAttribute("aria-label", isSpeaking ? "Stop reading answer" : "Read answer aloud");
      speakBtn.textContent = isSpeaking ? "Stop" : "Speak";
      speakBtn.addEventListener("click", () => {
        speakTurn(turn, resolvedMode);
      });
      metaRow.appendChild(speakBtn);
    }

    body.appendChild(metaRow);

    const answerP = document.createElement("p");
    answerP.className = "msg-answer";
    if (turn.thinking) {
      answerP.textContent = "Waking Assistant...";
      body.appendChild(answerP);
      buddyRow.appendChild(body);
      wrapper.appendChild(buddyRow);
      return wrapper;
    }

    appendSafeFormattedText(answerP, turn.answer || "");
    body.appendChild(answerP);

    if (turn.modeBlock && typeof turn.modeBlock === "object") {
      const mb = turn.modeBlock;
      const mbCard = document.createElement("div");
      mbCard.className = "mode-block-card";

      if (mb.kind === "red_team" || mb.kind === "challenge") {
        const risks = mb.risks || [];
        if (risks.length > 0) {
          const eb = document.createElement("span");
          eb.className = "eyebrow";
          eb.textContent = "Risks surfaced";
          mbCard.appendChild(eb);
          const ul = document.createElement("ul");
          for (const item of risks) {
            const li = document.createElement("li");
            li.textContent = String(item);
            ul.appendChild(li);
          }
          mbCard.appendChild(ul);
        }
        const extraSections = [
          { title: "Assumptions", items: mb.assumptions || [] },
          { title: "Questions before approval", items: mb.questions || [] }
        ].filter((s) => s.items.length > 0);
        if (extraSections.length > 0) {
          const det = document.createElement("details");
          det.className = "msg-details";
          const sum = document.createElement("summary");
          sum.textContent = "Assumptions & questions";
          det.appendChild(sum);
          for (const sec of extraSections) {
            const eb = document.createElement("span");
            eb.className = "eyebrow";
            eb.textContent = sec.title;
            det.appendChild(eb);
            const ul = document.createElement("ul");
            for (const item of sec.items) {
              const li = document.createElement("li");
              li.textContent = String(item);
              ul.appendChild(li);
            }
            det.appendChild(ul);
          }
          mbCard.appendChild(det);
        }
        if (mb.footer) {
          const fp = document.createElement("p");
          fp.className = "mode-block-footer";
          fp.textContent = String(mb.footer);
          mbCard.appendChild(fp);
        }
        body.appendChild(mbCard);
      } else if (mb.kind === "triage" && Array.isArray(mb.items) && mb.items.length > 0) {
        const eb = document.createElement("span");
        eb.className = "eyebrow";
        eb.textContent = "Prioritized triage";
        mbCard.appendChild(eb);
        const ul = document.createElement("ul");
        for (const item of mb.items) {
          const li = document.createElement("li");
          li.textContent = String(item.title || "");
          ul.appendChild(li);
        }
        mbCard.appendChild(ul);
        body.appendChild(mbCard);
      } else if (mb.kind === "guru") {
        if (Array.isArray(mb.docs) && mb.docs.length > 0) {
          const ul = document.createElement("ul");
          ul.className = "mode-block-list";
          for (const doc of mb.docs) {
            const li = document.createElement("li");
            const strong = document.createElement("strong");
            strong.textContent = `[${String(doc.source || "brain")}] ${String(doc.title || doc.docId || "")}`;
            li.appendChild(strong);
            if (doc.summary) {
              const span = document.createElement("span");
              span.textContent = ` — ${String(doc.summary)}`;
              li.appendChild(span);
            }
            ul.appendChild(li);
          }
          mbCard.appendChild(ul);
        }
        if (Array.isArray(mb.snippets)) {
          for (const snip of mb.snippets) {
            const sc = document.createElement("div");
            sc.className = snip.unverified ? "snippet-card snippet-unverified" : "snippet-card";
            const lbl = document.createElement("span");
            lbl.className = "eyebrow";
            lbl.textContent = String(snip.label || "unverified, not for pasting");
            sc.appendChild(lbl);
            const bq = document.createElement("blockquote");
            bq.className = "snippet-quote";
            bq.textContent = String(snip.code || "");
            sc.appendChild(bq);
            if (snip.copyable === true && navigator.clipboard) {
              const copyBtn = document.createElement("button");
              copyBtn.type = "button";
              copyBtn.className = "buddy-small-btn";
              copyBtn.textContent = "Copy snippet";
              copyBtn.addEventListener("click", () => {
                navigator.clipboard.writeText(String(snip.code || ""));
              });
              sc.appendChild(copyBtn);
            }
            mbCard.appendChild(sc);
          }
        }
        if (mb.canSynthesize && turn.operatorText) {
          const synBtn = document.createElement("button");
          synBtn.type = "button";
          synBtn.className = "synthesize-btn";
          synBtn.textContent = "Synthesize with AI (uses tokens)";
          synBtn.addEventListener("click", () => {
            submitQuestion(turn.operatorText, { synthesize: true });
          });
          mbCard.appendChild(synBtn);
        }
        if (mbCard.childNodes.length > 0) {
          body.appendChild(mbCard);
        }
      }
    }

    const hasCitations = Array.isArray(turn.citations) && turn.citations.length > 0;
    const hasLearn = Array.isArray(turn.learnLinks) && turn.learnLinks.length > 0;
    if (hasCitations || hasLearn) {
      const refDetails = document.createElement("details");
      refDetails.className = "msg-details";
      const refSummary = document.createElement("summary");
      const totalRefs = (hasCitations ? turn.citations.length : 0) + (hasLearn ? turn.learnLinks.length : 0);
      refSummary.textContent = "Sources & links (" + totalRefs + ")";
      refDetails.appendChild(refSummary);

      if (hasCitations) {
        const citBox = document.createElement("div");
        citBox.className = "msg-citations";
        const eyebrow = document.createElement("span");
        eyebrow.className = "eyebrow";
        eyebrow.textContent = "Sources cited";
        citBox.appendChild(eyebrow);
        const ul = document.createElement("ul");
        const dev = isDevMode();
        for (const c of turn.citations) {
          const li = document.createElement("li");
          const citLabel = dev && c.devLabel ? c.devLabel : c.label;
          li.textContent = String(citLabel || c.id || "");
          ul.appendChild(li);
        }
        citBox.appendChild(ul);
        refDetails.appendChild(citBox);
      }

      if (hasLearn) {
        const learnBox = document.createElement("div");
        learnBox.className = "msg-learn";
        const eyebrow = document.createElement("span");
        eyebrow.className = "eyebrow";
        eyebrow.textContent = "Learn more";
        learnBox.appendChild(eyebrow);
        const ul = document.createElement("ul");
        for (const item of turn.learnLinks) {
          const href = safeLearnHref(String(item.url || ""));
          if (!href) continue;
          const li = document.createElement("li");
          const a = document.createElement("a");
          a.href = href;
          // Teaching links open in system browser so standalone PWA isn't trapped (docs/buddy-app.md section 3).
          a.target = "_blank";
          a.rel = "noopener noreferrer nofollow";
          a.textContent = String(item.title || href);
          const hostSpan = document.createElement("span");
          hostSpan.className = "learn-link-host";
          hostSpan.textContent = " (learn.microsoft.com ↗)";
          li.appendChild(a);
          li.appendChild(hostSpan);
          ul.appendChild(li);
        }
        learnBox.appendChild(ul);
        refDetails.appendChild(learnBox);
      }

      body.appendChild(refDetails);
    }

    if (turn.plan) {
      body.appendChild(createPlanCardElement(turn.plan));
    }

    if (canShowAside(turn, resolvedMode)) {
      const asideBox = document.createElement("aside");
      asideBox.className = "msg-aside";
      asideBox.setAttribute("aria-label", "aside");
      const label = document.createElement("span");
      label.className = "eyebrow";
      label.textContent = "aside";
      const textSpan = document.createElement("span");
      textSpan.textContent = turn.aside.trim();
      asideBox.appendChild(label);
      asideBox.appendChild(textSpan);
      body.appendChild(asideBox);
    }

    // Subtle 1-click pivot chips (ADR 0073: implicit by default, explicit on demand).
    const pivotWrap = document.createElement("div");
    pivotWrap.className = "follow-ups stance-pivots";
    pivotWrap.setAttribute("role", "group");
    pivotWrap.setAttribute("aria-label", "Adjust assistant stance");
    for (const chip of PIVOT_CHIPS) {
      if (chip.stance === stanceKey) {
        continue;
      }
      const pbtn = document.createElement("button");
      pbtn.type = "button";
      pbtn.className = "follow-up-btn";
      pbtn.setAttribute("data-stance-pivot", chip.stance);
      pbtn.textContent = chip.label;
      pbtn.addEventListener("click", () => {
        submitQuestion(turn.operatorText || chip.prompt, { chipStance: chip.stance });
      });
      pivotWrap.appendChild(pbtn);
    }
    body.appendChild(pivotWrap);

    if (resolvedMode !== "hard-steady" && Array.isArray(turn.followUps) && turn.followUps.length > 0) {
      const fuWrap = document.createElement("div");
      fuWrap.className = "follow-ups";
      for (const promptText of turn.followUps) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "follow-up-btn";
        btn.textContent = String(promptText);
        btn.addEventListener("click", () => submitQuestion(String(promptText)));
        fuWrap.appendChild(btn);
      }
      body.appendChild(fuWrap);
    }

    buddyRow.appendChild(body);
    wrapper.appendChild(buddyRow);
    return wrapper;
  }

  function renderMessages() {
    const listEl = document.getElementById("messages-list");
    const emptyEl = document.getElementById("empty-state");
    if (!listEl || !emptyEl) {
      return;
    }
    listEl.textContent = "";
    emptyEl.hidden = state.turns.length > 0;
    for (const turn of state.turns) {
      listEl.appendChild(renderTurnElement(turn));
    }
    maybeUpdateInstallHint();
  }

  function maybeUpdateInstallHint() {
    const hintEl = document.getElementById("install-hint");
    const bodyEl = document.getElementById("install-hint-body");
    const installBtn = document.getElementById("install-pwa-btn");
    const menuInstallBtn = document.getElementById("menu-install-btn");
    if (menuInstallBtn) {
      menuInstallBtn.hidden = isStandaloneMode();
    }
    if (!hintEl || !bodyEl || !installBtn) {
      return;
    }
    if (state.settings.installDismissed || isStandaloneMode()) {
      hintEl.hidden = true;
      return;
    }
    hintEl.hidden = false;
    if (isAppleMobile()) {
      bodyEl.textContent =
        "On iPhone or iPad in Safari: tap Share, then tap Add to Home Screen. Only the app shell is cached; on a shared device, sign out when done.";
      installBtn.hidden = true;
    } else if (state.deferredInstallPrompt) {
      bodyEl.textContent =
        "Install avd-assistant on your home screen for full-screen access. Only the app shell is cached; on a shared device, sign out when done.";
      installBtn.hidden = false;
    } else {
      bodyEl.textContent =
        "Install avd-assistant from your browser menu (Install app / Add to Home screen). Only the app shell is cached; on a shared device, sign out when done.";
      installBtn.hidden = true;
    }
  }

  function renderSwitchAndStatus() {
    const pos = state.status.switchPosition || "run";
    const pill = document.getElementById("switch-pill");
    const pillText = document.getElementById("switch-pill-text");
    const banner = document.getElementById("switch-banner");
    const bannerText = document.getElementById("switch-banner-text");
    document.querySelectorAll("[data-stance-pivot]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextStance = btn.getAttribute("data-stance-pivot") || "brief";
        setStancePill(nextStance, { silent: true });
      });
    });

    const idleResumeBtn = document.getElementById("idle-resume-btn");
    if (idleResumeBtn) {
      idleResumeBtn.addEventListener("click", () => {
        resetIdleTimer();
        if (!state.simMode && !isOffline()) {
          fetch("/api/status").catch(() => {});
        }
      });
    }

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.idlePaused) {
        resetIdleTimer();
      }
    });

    setStancePill(state.settings.stance, { silent: true });
    resetIdleTimer();

    const composerForm = document.getElementById("composer-form");
    const haltAgentsCard = document.getElementById("halt-agents-card");
    const statusBadge = document.getElementById("status-switch-badge");
    const statusName = document.getElementById("status-switch-name");
    const statusMeaning = document.getElementById("status-switch-meaning");
    const spendLine = document.getElementById("status-spend-line");
    const spendFill = document.getElementById("status-spend-fill");
    const waitingList = document.getElementById("status-waiting-list");

    const posClass = "pos-" + pos;
    if (pill && pillText) {
      pill.className = "switch-pill " + posClass;
      pillText.textContent = pos;
      pill.setAttribute("aria-label", "Switch: " + pos + ". Open kill switch status");
    }

    if (statusBadge && statusName) {
      statusBadge.className = "switch-pill " + posClass;
      statusName.textContent = pos;
    }

    const meanings = (window.AVD_BUDDY_FIXTURES && window.AVD_BUDDY_FIXTURES.SWITCH_MEANINGS) || {};
    const meaningText = state.status.switchMeaning || meanings[pos] || "";
    if (statusMeaning) {
      statusMeaning.textContent = meaningText;
    }

    if (banner && bannerText) {
      if (pos === "run") {
        banner.hidden = true;
      } else {
        banner.hidden = false;
        banner.className = "switch-banner " + (pos === "halt-actions" ? "banner-caution" : "banner-bad");
        bannerText.textContent = "Kill switch is at " + pos + " — " + meaningText;
      }
    }

    if (composerForm) {
      composerForm.hidden = pos === "halt-agents" || pos === "halt-all";
    }
    if (haltAgentsCard) {
      haltAgentsCard.hidden = pos !== "halt-agents";
    }
    if (pos === "halt-agents" || pos === "halt-all") {
      stopListening();
      stopSpeaking();
    }
    updateVoiceUI();

    const spent = Number(state.status.tokenSpendUsd || 0);
    const cap = Number(state.status.tokenCapUsd || 5.0);
    if (spendLine) {
      spendLine.textContent = "$" + spent.toFixed(2) + " of $" + cap.toFixed(2) + " daily cap";
    }
    if (spendFill) {
      const pct = cap > 0 ? Math.min(100, Math.round((spent / cap) * 100)) : 0;
      spendFill.style.width = pct + "%";
    }

    if (waitingList) {
      waitingList.textContent = "";
      const items = Array.isArray(state.status.waitingItems) ? state.status.waitingItems : [];
      if (items.length === 0) {
        const li = document.createElement("li");
        li.textContent = "Nothing waiting on the operator right now.";
        waitingList.appendChild(li);
      } else {
        for (const item of items) {
          const li = document.createElement("li");
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "waiting-link-btn";
          btn.textContent = String(item.title || "");
          btn.addEventListener("click", () => {
            openThreadById(item.threadId);
          });
          li.appendChild(btn);
          waitingList.appendChild(li);
        }
      }
    }

    const estateCard = document.getElementById("status-estate-card");
    const estateSummary = document.getElementById("status-estate-summary");
    const estateBadge = document.getElementById("status-estate-badge");
    const estatePlanes = document.getElementById("status-estate-planes");
    const estateMeter = document.getElementById("status-estate-meter");
    const estateFindings = document.getElementById("status-estate-findings");
    const estate = state.status.estate;
    if (estateCard && estate && Array.isArray(estate.planes)) {
      estateCard.hidden = false;
      if (estateSummary) {
        estateSummary.textContent =
          "Estate " + String(estate.estate || "estate") + " · snapshot " + String(estate.collectedAt || "");
      }
      if (estateBadge) {
        const st = String(estate.overallStatus || "pass");
        estateBadge.className =
          "estate-score-pill" + (st === "fail" ? " is-fail" : st === "warn" ? " is-warn" : "");
        estateBadge.textContent = String(estate.overallScorePct || 0) + "% " + st.toUpperCase();
      }
      if (estatePlanes) {
        estatePlanes.textContent = "";
        for (const p of estate.planes) {
          const li = document.createElement("li");
          li.className = "estate-plane-row";
          const nameSpan = document.createElement("span");
          nameSpan.className = "estate-plane-name";
          nameSpan.textContent = String(p.name || p.id);
          const countSpan = document.createElement("span");
          countSpan.className = "estate-plane-counts";
          countSpan.textContent =
            String(p.scorePct || 0) + "% · " + String(p.pass || 0) + " pass · " + String(p.warn || 0) + " warn · " + String(p.fail || 0) + " fail";
          li.appendChild(nameSpan);
          li.appendChild(countSpan);
          estatePlanes.appendChild(li);
        }
      }
      if (estateMeter && estate.meterAudit) {
        const m = estate.meterAudit;
        estateMeter.textContent =
          "Meter audit: " +
          String(m.runningSessionHosts || 0) +
          " running hosts · " +
          String(m.unattachedDisks || 0) +
          " unattached disks · " +
          String(m.orphanedNics || 0) +
          " orphaned NICs · " +
          String(m.publicIps || 0) +
          " public IPs";
      }
      if (estateFindings) {
        estateFindings.textContent = "";
        const findings = Array.isArray(estate.topFindings) ? estate.topFindings : [];
        for (const f of findings) {
          const row = document.createElement("div");
          row.className = "estate-finding-row";
          const txt = document.createElement("span");
          txt.textContent = "[" + String(f.checkId || "") + "] " + String(f.title || "");
          const askBtn = document.createElement("button");
          askBtn.type = "button";
          askBtn.className = "buddy-small-btn";
          askBtn.textContent = "Ask AVD Assistant";
          askBtn.addEventListener("click", () => {
            showScreen("chat");
            submitQuestion(String(f.askPrompt || "Explain finding " + String(f.checkId || "")));
          });
          row.appendChild(txt);
          row.appendChild(askBtn);
          estateFindings.appendChild(row);
        }
      }
    } else if (estateCard) {
      estateCard.hidden = true;
    }

    const resetBlock = (window.AVD_BUDDY_FIXTURES && window.AVD_BUDDY_FIXTURES.CLOUD_SHELL_RESET_BLOCK) || "";
    for (const id of ["halt-agents-code", "status-reset-code", "halted-screen-code"]) {
      const el = document.getElementById(id);
      if (el) {
        el.textContent = resetBlock;
      }
    }

    if (pos === "halt-all") {
      showScreen("halted");
    }
  }

  function renderHistory() {
    const listEl = document.getElementById("history-list");
    if (!listEl) {
      return;
    }
    listEl.textContent = "";
    for (const item of state.history) {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item-btn";
      const titleSpan = document.createElement("span");
      titleSpan.textContent = String(item.title || "");
      const metaSpan = document.createElement("span");
      metaSpan.className = "history-item-meta";
      metaSpan.textContent = String(item.updatedAt || "");
      btn.appendChild(titleSpan);
      btn.appendChild(metaSpan);
      btn.addEventListener("click", () => {
        openHistoryItem(item);
      });
      li.appendChild(btn);
      listEl.appendChild(li);
    }
  }

  function openHistoryItem(item) {
    const fixtures = window.AVD_BUDDY_FIXTURES;
    if (fixtures && item.presetKey && fixtures.PRESET_TURNS[item.presetKey]) {
      state.turns = [Object.assign({}, fixtures.PRESET_TURNS[item.presetKey])];
      state.finishedAnswers = Math.max(1, state.finishedAnswers);
      renderMessages();
    }
    const panel = document.getElementById("history-panel");
    if (panel) {
      panel.classList.remove("open");
    }
    const railToggleBtn = document.getElementById("wb-rail-toggle");
    if (railToggleBtn) {
      railToggleBtn.setAttribute("aria-expanded", "false");
    }
    showScreen("chat");
  }

  function openThreadById(threadId) {
    const found = state.history.find((h) => h.id === threadId);
    if (found) {
      openHistoryItem(found);
      return;
    }
    showScreen("chat");
  }

  function showScreen(screenName) {
    const map = {
      chat: "screen-chat",
      status: "screen-status",
      settings: "screen-settings",
      halted: "screen-halted",
      signin: "screen-signin"
    };
    for (const [key, id] of Object.entries(map)) {
      const el = document.getElementById(id);
      if (el) {
        el.hidden = key !== screenName;
      }
    }
    const settingsBtn = document.getElementById("wb-settings-btn");
    if (settingsBtn) {
      if (screenName === "settings") {
        settingsBtn.setAttribute("aria-current", "page");
      } else if (typeof settingsBtn.removeAttribute === "function") {
        settingsBtn.removeAttribute("aria-current");
      }
    }
    const dropdown = document.getElementById("top-menu");
    const menuBtn = document.getElementById("menu-btn");
    if (dropdown && menuBtn) {
      dropdown.hidden = true;
      menuBtn.setAttribute("aria-expanded", "false");
    }
  }

  function updateOfflineUI() {
    const offline = isOffline();
    const banner = document.getElementById("offline-banner");
    const sendBtn = document.getElementById("composer-send");
    const inputEl = document.getElementById("composer-input");
    const simToggle = document.getElementById("sim-offline-toggle");
    if (banner) {
      banner.hidden = !offline;
    }
    if (sendBtn) {
      sendBtn.disabled = offline;
    }
    if (inputEl) {
      inputEl.disabled = offline;
    }
    if (simToggle) {
      simToggle.setAttribute("aria-pressed", offline ? "true" : "false");
    }
    if (offline) {
      stopListening();
    }
    updateVoiceUI();
  }

  function announcePolite(message) {
    const announcer = document.getElementById("live-announcer");
    if (announcer) {
      announcer.textContent = message;
    }
  }

  function setStancePill(stanceKey, _opts) {
    const valid = STANCE_META[stanceKey] ? stanceKey : "brief";
    const meta = STANCE_META[valid];
    state.settings.stance = valid;
    saveSettings();
    const pillText = document.getElementById("stance-pill-text");
    if (pillText) {
      pillText.textContent = meta.label;
    }
    const inputEl = document.getElementById("composer-input");
    if (inputEl) {
      inputEl.placeholder = meta.placeholder;
    }
    const wTitle = document.getElementById("welcome-title");
    if (wTitle) {
      wTitle.textContent = meta.title;
    }
    const wSub = document.getElementById("welcome-sub");
    if (wSub) {
      wSub.textContent = meta.greeting;
    }
    const startersEl = document.getElementById("starter-prompts");
    if (startersEl && Array.isArray(meta.starters)) {
      startersEl.replaceChildren();
      for (const promptText of meta.starters) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "follow-up-btn";
        b.setAttribute("data-prompt", promptText);
        b.textContent = promptText;
        b.addEventListener("click", () => submitQuestion(promptText));
        startersEl.appendChild(b);
      }
    }
  }

  function resetIdleTimer() {
    if (state.idleTimerId) {
      window.clearTimeout(state.idleTimerId);
    }
    if (state.idlePaused) {
      state.idlePaused = false;
      const idleBanner = document.getElementById("idle-pause-banner");
      if (idleBanner) {
        idleBanner.hidden = true;
      }
    }
    state.idleTimerId = window.setTimeout(() => {
      state.idlePaused = true;
      if (state.activePollController) {
        try {
          state.activePollController.abort();
        } catch (_err) {
          // ignore
        }
        state.activePollController = null;
      }
      const idleBanner = document.getElementById("idle-pause-banner");
      if (idleBanner) {
        idleBanner.hidden = false;
      }
    }, IDLE_PAUSE_MS);
  }

  function waitWithAbort(ms, signal) {
    return new Promise((resolve) => {
      if (signal && signal.aborted) {
        resolve();
        return;
      }
      const tid = window.setTimeout(() => {
        if (signal && typeof signal.removeEventListener === "function") {
          signal.removeEventListener("abort", onAbort);
        }
        resolve();
      }, ms);
      function onAbort() {
        window.clearTimeout(tid);
        resolve();
      }
      if (signal && typeof signal.addEventListener === "function") {
        signal.addEventListener("abort", onAbort, { once: true });
      }
    });
  }

  function forwardMissionUpdate(missionEnv) {
    if (missionEnv && window.AVDWorkbenchBridge && typeof window.AVDWorkbenchBridge.onMissionUpdate === "function") {
      window.AVDWorkbenchBridge.onMissionUpdate(missionEnv);
    }
  }

  function forwardStatusUpdate(statusData) {
    if (statusData && window.AVDWorkbenchBridge && typeof window.AVDWorkbenchBridge.onStatusUpdate === "function") {
      window.AVDWorkbenchBridge.onStatusUpdate(statusData);
    }
  }

  function forwardTurnArtifact(turnResult) {
    if (!turnResult || typeof turnResult !== "object") {
      return;
    }
    const bridge = window.AVDWorkbenchBridge;
    if (!bridge) {
      return;
    }
    if (turnResult.placement && typeof bridge.onPlacementUpdate === "function") {
      bridge.onPlacementUpdate(turnResult.placement);
    }
    if (turnResult.artifactTab && typeof bridge.selectTab === "function") {
      bridge.selectTab(turnResult.artifactTab, { openPane: true, skipLoad: Boolean(turnResult.placement) });
    }
  }

  async function submitQuestion(text, opts) {
    resetIdleTimer();
    const options = opts || {};
    // Rule 6: Never send later when offline.
    if (isOffline()) {
      updateOfflineUI();
      return;
    }
    if (state.status.switchPosition === "halt-agents" || state.status.switchPosition === "halt-all") {
      return;
    }
    const trimmed = String(text || "").trim();
    if (!trimmed) {
      return;
    }

    stopListening();
    stopSpeaking();

    const inputEl = document.getElementById("composer-input");
    const stickyProv = inputEl && inputEl.dataset ? (inputEl.dataset.stickyProvenance || "") : "";
    const stickyFindingOnly = Boolean(inputEl && inputEl.dataset && inputEl.dataset.findingOnly === "true");
    if (inputEl) {
      inputEl.value = "";
      if (inputEl.dataset) {
        delete inputEl.dataset.stickyProvenance;
        delete inputEl.dataset.findingOnly;
      }
    }
    state.draftInMemory = trimmed;

    const idempotencyKey = "idem-" + Date.now() + "-" + Math.random().toString(16).slice(2, 10);
    const chipStance = options && options.chipStance ? options.chipStance : undefined;

    // Under 200ms local echo and thinking line (docs/buddy-app.md section 9).
    const pendingTurn = {
      id: "pending-" + Date.now(),
      operatorText: trimmed,
      stance: chipStance || state.settings.stance || "brief",
      thinking: true,
      mode: "light",
      events: []
    };
    state.turns.push(pendingTurn);
    renderMessages();

    if (state.simMode) {
      const fixtures = window.AVD_BUDDY_FIXTURES;
      const sm = /^(\/[a-z]+)(?:\s+.*)?$/i.exec(trimmed);
      const sc = sm ? sm[1].toLowerCase() : "";
      if (sc === "/budget" || sc === "/rightsize" || sc === "/cost" || sc === "/place") {
        const placeOn = state.status.workloadPlacementEnabled !== false;
        const isBudget = sc === "/budget" || (sc === "/cost" && !placeOn);
        const focus = sc.slice(1);
        const matched = {
          id: "turn-" + focus + "-" + Date.now(),
          operatorText: trimmed,
          stance: "brief",
          stanceSource: "slash",
          sourceBadge: "0 tokens · rule-based",
          mode: "light",
          events: [],
          artifactTab: isBudget || !placeOn ? "posture" : "placement",
          answer: isBudget
            ? ("AI spend: $" + Number(state.status.tokenSpendUsd || 0).toFixed(2) + " / $" + Number(state.status.tokenCapUsd || 5).toFixed(2) + " daily cap (0 tokens).")
            : (placeOn
              ? ("Opened placement (" + focus + ") at 0 tokens." + (sc === "/cost" ? " Run /budget for AI token caps." : ""))
              : "Workload placement is disabled (AVD_WORKLOAD_PLACEMENT=0)."),
          citations: [{ id: "slash-" + focus, label: sc + " (0 tokens)" }],
          learnLinks: [],
          aside: null,
          plan: null
        };
        setStancePill("brief", { silent: true });
        state.turns[state.turns.length - 1] = matched;
        state.finishedAnswers += 1;
        state.draftInMemory = "";
        renderMessages();
        forwardTurnArtifact(matched);
        announcePolite("AVD Assistant answered: " + matched.answer);
        return;
      }
      const base = fixtures.matchFixtureReply(trimmed);
      const inferredStance = chipStance
        || (base.plan || /challenge|red.?team|stress.?test|risk|delete|drain/i.test(trimmed) ? "challenge"
          : (/why|how|what is|explain|compare|fslogix/i.test(trimmed) ? "explain" : (base.stance || "brief")));
      const matched = Object.assign({}, base, {
        stance: inferredStance,
        stanceSource: chipStance ? "chip" : (base.stanceSource || "keyword"),
        sourceBadge: "0 tokens · rule-based"
      });
      if (inferredStance === "challenge") {
        matched.aside = null;
        matched.mode = "hard-steady";
        matched.modeBlock = {
          kind: "challenge",
          checksRun: 4,
          risks: [],
          assumptions: ["Plan hash matches the GitHub approve run."],
          questions: ["Have active user sessions on target hosts been verified?"],
          footer: "These 4 checks found nothing. This is not a gate result."
        };
      }
      const rMode = resolveTurnMode(matched);
      if (canShowAside(matched, rMode) && state.repliesSinceAside >= 2) {
        state.repliesSinceAside = 0;
      } else {
        matched.aside = null;
        state.repliesSinceAside += 1;
      }
      setStancePill(inferredStance, { silent: true });
      state.turns[state.turns.length - 1] = matched;
      state.finishedAnswers += 1;
      state.draftInMemory = "";
      renderMessages();
      if (fixtures && fixtures.missionOverview) {
        forwardMissionUpdate(fixtures.missionOverview);
      }
      announcePolite("AVD Assistant answered: " + matched.answer);
      if (state.settings.voice === "auto") {
        speakTurn(matched, rMode);
      }
      return;
    }

    try {
      const postHeaders = { "Content-Type": "application/json" };
      if (state.status && state.status.csrfToken) {
        postHeaders["X-AVD-CSRF"] = state.status.csrfToken;
      }
      const turnPayload = {
        question: trimmed,
        idempotencyKey: idempotencyKey,
        synthesize: Boolean(options && options.synthesize),
        humor: state.settings.humor
      };
      if (chipStance) {
        turnPayload.stance = chipStance;
      }
      if (stickyProv) {
        turnPayload.stickyProvenance = stickyProv;
        turnPayload.stickyFindingOnly = stickyFindingOnly;
      }
      const startRes = await fetch("/api/turns", {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify(turnPayload)
      });
      if (startRes.status === 401) {
        showSignInWithDraft();
        return;
      }
      if (!startRes.ok) {
        throw new Error("Turn request failed");
      }
      const startData = await startRes.json();
      const turnId = startData.turnId;
      let turnResult = startData.turn || null;
      if (turnResult && turnResult.missionOverview) {
        forwardMissionUpdate(turnResult.missionOverview);
      }
      if (startData.missionOverview) {
        forwardMissionUpdate(startData.missionOverview);
      }
      let after = 0;
      let intervalMs = POLL_INITIAL_MS;
      let attempts = 0;
      const startedAt = Date.now();
      let stoppedReason = "";
      const pollController = typeof AbortController === "function" ? new AbortController() : null;
      state.activePollController = pollController;
      const onVisibilityChange = () => {
        if (document.hidden && pollController) {
          try {
            pollController.abort();
          } catch (_err) {
            // ignore
          }
        }
      };
      document.addEventListener("visibilitychange", onVisibilityChange);

      try {
        while (!turnResult || turnResult.status === "running") {
          if (state.idlePaused) {
            stoppedReason = "Polling paused after inactivity. Refresh when ready.";
            break;
          }
          if (document.hidden) {
            stoppedReason = "Polling paused while tab is hidden. Return and retry to check status.";
            break;
          }
          if (attempts >= POLL_MAX_ATTEMPTS || (Date.now() - startedAt) >= POLL_WALL_CAP_MS) {
            stoppedReason = "Polling stopped at the safety limit (2 minutes). Please retry later.";
            break;
          }
          if (attempts > 0) {
            await waitWithAbort(intervalMs, pollController ? pollController.signal : null);
            intervalMs = Math.min(POLL_MAX_INTERVAL_MS, Math.round(intervalMs * POLL_BACKOFF_FACTOR));
            if (state.idlePaused) {
              stoppedReason = "Polling paused after inactivity. Refresh when ready.";
              break;
            }
            if (document.hidden) {
              stoppedReason = "Polling paused while tab is hidden. Return and retry to check status.";
              break;
            }
          }
          attempts += 1;
          const fetchOpts = pollController ? { signal: pollController.signal } : {};
          let pollRes;
          try {
            pollRes = await fetch("/api/turns/" + encodeURIComponent(turnId) + "?after=" + after, fetchOpts);
          } catch (pollErr) {
            if (pollErr && pollErr.name === "AbortError") {
              stoppedReason = state.idlePaused
                ? "Polling paused after inactivity. Refresh when ready."
                : "Polling paused while tab is hidden. Return and retry to check status.";
              break;
            }
            throw pollErr;
          }
          if (pollRes.status === 401) {
            showSignInWithDraft();
            return;
          }
          if (pollRes.status === 429) {
            stoppedReason = "Rate limit reached (HTTP 429). Polling stopped; wait a moment before retrying.";
            break;
          }
          if (pollRes.status >= 500) {
            stoppedReason = "Service temporarily unavailable (HTTP " + String(pollRes.status) + "). Polling stopped; retry shortly.";
            break;
          }
          if (!pollRes.ok) {
            throw new Error("Turn poll failed");
          }
          const pollData = await pollRes.json();
          if (pollData.nextAfter !== undefined && pollData.nextAfter !== null) {
            after = pollData.nextAfter;
          }
          if (pollData.missionOverview) {
            forwardMissionUpdate(pollData.missionOverview);
          }
          if (pollData.turn && pollData.turn.missionOverview) {
            forwardMissionUpdate(pollData.turn.missionOverview);
          }
          if (pollData.done && pollData.turn) {
            turnResult = pollData.turn;
            break;
          }
        }
      } finally {
        document.removeEventListener("visibilitychange", onVisibilityChange);
        if (state.activePollController === pollController) {
          state.activePollController = null;
        }
      }

      if (stoppedReason && (!turnResult || turnResult.status === "running")) {
        turnResult = {
          id: turnId || ("stopped-" + Date.now()),
          operatorText: trimmed,
          stance: pendingTurn.stance,
          mode: "soft-steady",
          events: [],
          answer: stoppedReason,
          citations: [],
          learnLinks: [],
          aside: null,
          followUps: [],
          plan: null
        };
      }

      state.turns[state.turns.length - 1] = turnResult;
      state.finishedAnswers += 1;
      state.draftInMemory = "";
      renderMessages();
      forwardTurnArtifact(turnResult);
      announcePolite("AVD Assistant answered: " + (turnResult.answer || ""));
      if (state.settings.voice === "auto") {
        speakTurn(turnResult, resolveTurnMode(turnResult));
      }
    } catch (_err) {
      state.turns.pop();
      renderMessages();
      showScreen("halted");
    }
  }

  function showSignInWithDraft() {
    const note = document.getElementById("signin-draft-note");
    if (note) {
      if (state.draftInMemory) {
        note.hidden = false;
        note.textContent = "Sign in again to continue. Your draft message is held in memory only for this tab.";
      } else {
        note.hidden = true;
      }
    }
    showScreen("signin");
  }

  async function tripKillSwitch(targetPosition, confirmationText) {
    const feedback = document.getElementById("trip-feedback");
    if (confirmationText.trim() !== targetPosition) {
      if (feedback) {
        feedback.textContent = "Type \"" + targetPosition + "\" exactly to confirm tripping the switch.";
      }
      return;
    }

    if (state.simMode) {
      setSimSwitchPosition(targetPosition);
      if (feedback) {
        feedback.textContent = "Kill switch tripped to " + targetPosition + ".";
      }
      return;
    }

    try {
      const tripHeaders = { "Content-Type": "application/json" };
      if (state.status && state.status.csrfToken) {
        tripHeaders["X-AVD-CSRF"] = state.status.csrfToken;
      }
      const res = await fetch("/api/switch/trip", {
        method: "POST",
        headers: tripHeaders,
        body: JSON.stringify({
          position: targetPosition,
          confirm: confirmationText.trim()
        })
      });
      if (res.status === 401) {
        showSignInWithDraft();
        return;
      }
      if (!res.ok) {
        throw new Error("Trip failed");
      }
      const data = await res.json();
      state.status.switchPosition = data.switchPosition || targetPosition;
      state.status.switchMeaning = data.switchMeaning || "";
      renderSwitchAndStatus();
      renderMessages();
    } catch (_err) {
      showScreen("halted");
    }
  }

  function setSimSwitchPosition(pos) {
    const fixtures = window.AVD_BUDDY_FIXTURES;
    state.status.switchPosition = pos;
    state.status.switchMeaning = (fixtures && fixtures.SWITCH_MEANINGS[pos]) || "";
    const confirmBox = document.getElementById("trip-confirm-box");
    if (confirmBox) {
      confirmBox.hidden = true;
    }
    renderSwitchAndStatus();
    renderMessages();
    if (pos !== "halt-all") {
      showScreen("chat");
    }
  }

  async function signOut() {
    stopListening();
    stopSpeaking();
    state.turns = [];
    state.history = [];
    state.draftInMemory = "";
    try {
      window.sessionStorage.clear();
    } catch (_err) {
      // Ignore
    }
    saveSettings();
    if (window.caches && typeof window.caches.keys === "function") {
      try {
        const keys = await window.caches.keys();
        await Promise.all(keys.map((k) => window.caches.delete(k)));
      } catch (_err) {
        // Ignore
      }
    }
    if (!state.simMode) {
      const loHeaders = { "Content-Type": "application/json" };
      if (state.status && state.status.csrfToken) {
        loHeaders["X-AVD-CSRF"] = state.status.csrfToken;
      }
      try {
        await fetch("/api/logout", { method: "POST", headers: loHeaders });
      } catch (_err) {
        // Ignore network error during logout cleanup
      }
      window.location.assign("/.auth/logout");
      return;
    }
    renderMessages();
    showScreen("signin");
  }

  function enableSimMode() {
    const fixtures = window.AVD_BUDDY_FIXTURES;
    state.simMode = true;
    if (fixtures) {
      state.status = Object.assign({}, fixtures.INITIAL_STATUS);
      state.history = fixtures.HISTORY_ITEMS.slice();
    }
    const simBar = document.getElementById("sim-bar");
    if (simBar) {
      simBar.hidden = false;
    }
    renderSwitchAndStatus();
    renderHistory();
    renderMessages();
    forwardStatusUpdate(state.status);
    if (fixtures && fixtures.missionOverview) {
      forwardMissionUpdate(fixtures.missionOverview);
    }
    showScreen("chat");
  }

  async function bootstrap() {
    applyThemeSetting(state.settings.theme);

    const humorSelect = document.getElementById("setting-humor");
    const depthSelect = document.getElementById("setting-depth");
    const voiceSelect = document.getElementById("setting-voice");
    const themeSelect = document.getElementById("setting-theme");
    if (humorSelect) {
      humorSelect.value = state.settings.humor;
    }
    if (depthSelect) {
      depthSelect.value = state.settings.depth;
    }
    if (voiceSelect) {
      voiceSelect.value = state.settings.voice;
    }
    if (themeSelect) {
      themeSelect.value = state.settings.theme;
    }
    syncDevModeUI();
    updateVoiceUI();

    const params = new URLSearchParams(window.location.search);
    const host = (window.location.hostname || "").toLowerCase();
    if (
      params.get("sim") === "1" ||
      params.get("demo") === "1" ||
      host.endsWith(".github.io") ||
      host === "buddy.avd-ops.dev" ||
      host === "avd-ops.app"
    ) {
      enableSimMode();
      return;
    }

    try {
      const res = await fetch("/api/status", { headers: { Accept: "application/json" } });
      if (res.status === 401) {
        showScreen("signin");
        return;
      }
      if (res.status === 404) {
        // Static hosting without /api (such as GitHub Pages demo): run in public demo simulation mode.
        enableSimMode();
        return;
      }
      if (!res.ok) {
        showScreen("halted");
        return;
      }
      const statusData = await res.json();
      state.simMode = Boolean(statusData.simMode);
      state.status = statusData;
      const simBar = document.getElementById("sim-bar");
      if (simBar) {
        simBar.hidden = !state.simMode;
      }

      const histRes = await fetch("/api/history", { headers: { Accept: "application/json" } });
      if (histRes.ok) {
        const histData = await histRes.json();
        state.history = Array.isArray(histData.items) ? histData.items : [];
      }
      renderSwitchAndStatus();
      renderHistory();
      renderMessages();
      forwardStatusUpdate(statusData);
    } catch (_err) {
      if (window.location.protocol === "file:") {
        enableSimMode();
      } else {
        renderSwitchAndStatus();
        showScreen("halted");
      }
    }
  }

  const DISABLE_ROOT_SW_V1 = true;

  function isRootServiceWorkerScope() {
    try {
      return new URL("./", window.location.href).pathname === "/";
    } catch (_err) {
      return true;
    }
  }

  function unregisterRootServiceWorkers() {
    if (!("serviceWorker" in navigator) || typeof navigator.serviceWorker.getRegistrations !== "function") {
      return;
    }
    navigator.serviceWorker
      .getRegistrations()
      .then((regs) => {
        regs.forEach((reg) => {
          try {
            const scopePath = new URL(reg.scope, window.location.origin).pathname;
            if (scopePath === "/") {
              reg.unregister();
            }
          } catch (_err) {
            // Ignore malformed registration scopes
          }
        });
      })
      .catch(() => {});
  }

  function registerServiceWorker() {
    if (!("serviceWorker" in navigator) || window.location.protocol === "file:") {
      return;
    }
    if (DISABLE_ROOT_SW_V1 && isRootServiceWorkerScope()) {
      unregisterRootServiceWorkers();
      return;
    }
    let swUrl = "sw.js";
    if (window.trustedTypes && typeof window.trustedTypes.createPolicy === "function") {
      try {
        const policy = window.trustedTypes.defaultPolicy || window.trustedTypes.createPolicy("default", {
          createScriptURL: (url) => (url === "sw.js" ? url : "")
        });
        swUrl = policy.createScriptURL("sw.js");
      } catch (_err) {
        return;
      }
    }
    navigator.serviceWorker
      .register(swUrl, { scope: "./" })
      .then((reg) => {
        if (reg.waiting) {
          state.waitingServiceWorker = reg.waiting;
          const banner = document.getElementById("sw-update-banner");
          if (banner) {
            banner.hidden = false;
          }
        }
        reg.addEventListener("updatefound", () => {
          const installing = reg.installing;
          if (!installing) {
            return;
          }
          installing.addEventListener("statechange", () => {
            if (installing.state === "installed" && navigator.serviceWorker.controller) {
              state.waitingServiceWorker = installing;
              const banner = document.getElementById("sw-update-banner");
              if (banner) {
                banner.hidden = false;
              }
            }
          });
        });
      })
      .catch(() => {
        // Service worker registration is optional in non-HTTPS test runners
      });
  }

  function wireEvents() {
    const brandBtn = document.getElementById("brand-settings-btn");
    if (brandBtn) {
      brandBtn.addEventListener("click", () => showScreen("chat"));
    }

    const switchPill = document.getElementById("switch-pill");
    if (switchPill) {
      switchPill.addEventListener("click", () => showScreen("status"));
    }

    const bannerStatusBtn = document.getElementById("switch-banner-status-btn");
    if (bannerStatusBtn) {
      bannerStatusBtn.addEventListener("click", () => showScreen("status"));
    }

    const menuBtn = document.getElementById("menu-btn");
    const dropdown = document.getElementById("top-menu");
    const simBarWrap = document.getElementById("sim-bar");
    const installHintWrap = document.getElementById("install-hint");
    const railToggleBtn = document.getElementById("wb-rail-toggle");

    function closeTopPopovers(returnFocus) {
      if (dropdown && menuBtn && !dropdown.hidden) {
        const hadFocus = dropdown.contains(document.activeElement);
        dropdown.hidden = true;
        menuBtn.setAttribute("aria-expanded", "false");
        if (returnFocus && hadFocus) {
          menuBtn.focus();
        }
      }
      for (const detailsEl of [simBarWrap, installHintWrap]) {
        if (detailsEl && detailsEl.open) {
          const hadFocus = detailsEl.contains(document.activeElement);
          detailsEl.open = false;
          if (returnFocus && hadFocus) {
            const summary = detailsEl.querySelector("summary");
            if (summary) {
              summary.focus();
            }
          }
        }
      }
    }

    if (menuBtn && dropdown) {
      menuBtn.addEventListener("click", () => {
        const nextHidden = !dropdown.hidden;
        if (!nextHidden) {
          closeTopPopovers(false);
        }
        dropdown.hidden = nextHidden;
        menuBtn.setAttribute("aria-expanded", nextHidden ? "false" : "true");
      });
    }

    document.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-nav");
        if (target === "history") {
          if (window.innerWidth >= 768) {
            toggleHistory(false);
          } else {
            const panel = document.getElementById("history-panel");
            if (panel) {
              const nextOpen = panel.classList.toggle("open");
              if (railToggleBtn) {
                railToggleBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
              }
            }
          }
          if (dropdown && menuBtn) {
            dropdown.hidden = true;
            menuBtn.setAttribute("aria-expanded", "false");
          }
          return;
        }
        if (target) {
          showScreen(target);
        }
      });
    });

    const closeHistBtn = document.getElementById("close-history-btn");
    const workspaceEl = document.querySelector(".buddy-workspace");
    function toggleHistory(forceCollapse) {
      const panel = document.getElementById("history-panel");
      if (!panel) {
        return;
      }
      if (window.innerWidth >= 768 && workspaceEl) {
        const nextCollapsed = typeof forceCollapse === "boolean"
          ? forceCollapse
          : !workspaceEl.classList.contains("history-collapsed");
        workspaceEl.classList.toggle("history-collapsed", nextCollapsed);
        if (closeHistBtn) {
          closeHistBtn.textContent = nextCollapsed ? "\u203a" : "\u2039";
          closeHistBtn.setAttribute("aria-expanded", nextCollapsed ? "false" : "true");
          closeHistBtn.setAttribute("aria-label", nextCollapsed ? "Expand history" : "Collapse history");
        }
        if (railToggleBtn) {
          railToggleBtn.setAttribute("aria-expanded", nextCollapsed ? "false" : "true");
        }
      } else {
        const nextOpen = typeof forceCollapse === "boolean" ? !forceCollapse : !panel.classList.contains("open");
        panel.classList.toggle("open", nextOpen);
        if (railToggleBtn) {
          railToggleBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
        }
      }
    }
    if (closeHistBtn) {
      closeHistBtn.addEventListener("click", () => toggleHistory());
    }
    if (railToggleBtn) {
      railToggleBtn.addEventListener("click", () => toggleHistory());
    }

    document.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || typeof target.closest !== "function") {
        return;
      }
      if (dropdown && menuBtn && !dropdown.hidden && !target.closest(".buddy-menu-wrap")) {
        dropdown.hidden = true;
        menuBtn.setAttribute("aria-expanded", "false");
      }
      for (const detailsEl of [simBarWrap, installHintWrap]) {
        if (detailsEl && detailsEl.open && !detailsEl.contains(target)) {
          detailsEl.open = false;
        }
      }
      if (window.innerWidth < 768) {
        const panel = document.getElementById("history-panel");
        if (
          panel &&
          panel.classList.contains("open") &&
          !panel.contains(target) &&
          !target.closest("#wb-rail-toggle") &&
          !target.closest('[data-nav="history"]')
        ) {
          panel.classList.remove("open");
          if (railToggleBtn) {
            railToggleBtn.setAttribute("aria-expanded", "false");
          }
        }
      }
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape") {
        return;
      }
      closeTopPopovers(true);
      if (window.innerWidth < 768) {
        const panel = document.getElementById("history-panel");
        if (panel && panel.classList.contains("open")) {
          const hadFocus = panel.contains(document.activeElement);
          panel.classList.remove("open");
          if (railToggleBtn) {
            railToggleBtn.setAttribute("aria-expanded", "false");
            if (hadFocus) {
              railToggleBtn.focus();
            }
          }
        }
      }
    });

    const newChatBtn = document.getElementById("new-chat-btn");
    if (newChatBtn) {
      newChatBtn.addEventListener("click", () => {
        stopListening();
        stopSpeaking();
        state.turns = [];
        renderMessages();
        showScreen("chat");
      });
    }

    document.querySelectorAll("[data-prompt]").forEach((btn) => {
      btn.addEventListener("click", () => {
        submitQuestion(btn.getAttribute("data-prompt") || "");
      });
    });

    const idleResumeBtn = document.getElementById("idle-resume-btn");
    if (idleResumeBtn) {
      idleResumeBtn.addEventListener("click", () => {
        resetIdleTimer();
        if (!state.simMode && !isOffline()) {
          fetch("/api/status").catch(() => {});
        }
      });
    }

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.idlePaused) {
        resetIdleTimer();
      }
    });

    setStancePill(state.settings.stance, { silent: true });
    resetIdleTimer();

    const composerForm = document.getElementById("composer-form");
    const composerInput = document.getElementById("composer-input");
    const composerMic = document.getElementById("composer-mic");
    if (composerForm && composerInput) {
      composerForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        submitQuestion(composerInput.value);
      });
      // Hardware keyboard on iPad/desktop: Enter sends, Shift+Enter adds a line (docs/buddy-app.md section 5).
      composerInput.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" && !ev.shiftKey) {
          ev.preventDefault();
          submitQuestion(composerInput.value);
        }
      });
    }
    if (composerMic) {
      composerMic.addEventListener("click", () => {
        toggleListening();
      });
    }

    // Install hint events
    window.addEventListener("beforeinstallprompt", (ev) => {
      ev.preventDefault();
      state.deferredInstallPrompt = ev;
      maybeUpdateInstallHint();
    });

    const dismissInstallBtn = document.getElementById("dismiss-install-btn");
    if (dismissInstallBtn) {
      dismissInstallBtn.addEventListener("click", () => {
        state.settings.installDismissed = true;
        saveSettings();
        maybeUpdateInstallHint();
      });
    }

    const installPwaBtn = document.getElementById("install-pwa-btn");
    const menuInstallBtn = document.getElementById("menu-install-btn");
    async function triggerInstallAction() {
      if (state.deferredInstallPrompt) {
        state.deferredInstallPrompt.prompt();
        state.deferredInstallPrompt = null;
        state.settings.installDismissed = true;
        saveSettings();
        maybeUpdateInstallHint();
        return;
      }
      const hintEl = document.getElementById("install-hint");
      if (hintEl) {
        hintEl.hidden = false;
        hintEl.open = true;
      }
    }
    if (installPwaBtn) {
      installPwaBtn.addEventListener("click", triggerInstallAction);
    }
    if (menuInstallBtn) {
      menuInstallBtn.addEventListener("click", () => {
        if (dropdown && menuBtn) {
          dropdown.hidden = true;
          menuBtn.setAttribute("aria-expanded", "false");
        }
        triggerInstallAction();
      });
    }

    // Kill switch trip confirmation events
    const openTripBtn = document.getElementById("open-trip-confirm-btn");
    const tripBox = document.getElementById("trip-confirm-box");
    const cancelTripBtn = document.getElementById("cancel-trip-btn");
    const tripSelect = document.getElementById("trip-target-select");
    const tripExpectedCode = document.getElementById("trip-expected-code");
    const tripInput = document.getElementById("trip-confirm-input");
    const confirmTripBtn = document.getElementById("confirm-trip-btn");

    if (openTripBtn && tripBox) {
      openTripBtn.addEventListener("click", () => {
        tripBox.hidden = false;
      });
    }
    if (cancelTripBtn && tripBox) {
      cancelTripBtn.addEventListener("click", () => {
        tripBox.hidden = true;
      });
    }
    if (tripSelect && tripExpectedCode && tripInput) {
      tripSelect.addEventListener("change", () => {
        tripExpectedCode.textContent = tripSelect.value;
        tripInput.placeholder = tripSelect.value;
      });
    }
    if (confirmTripBtn && tripSelect && tripInput) {
      confirmTripBtn.addEventListener("click", () => {
        tripKillSwitch(tripSelect.value, tripInput.value);
      });
    }

    // Settings changes
    const humorSelect = document.getElementById("setting-humor");
    if (humorSelect) {
      humorSelect.addEventListener("change", () => {
        state.settings.humor = humorSelect.value === "off" ? "off" : "light";
        saveSettings();
        renderMessages();
      });
    }
    const depthSelect = document.getElementById("setting-depth");
    if (depthSelect) {
      depthSelect.addEventListener("change", () => {
        state.settings.depth = depthSelect.value === "longer" ? "longer" : "short";
        saveSettings();
      });
    }
    const voiceSelect = document.getElementById("setting-voice");
    if (voiceSelect) {
      voiceSelect.addEventListener("change", () => {
        const val = voiceSelect.value;
        state.settings.voice = ["off", "on", "auto"].includes(val) ? val : "off";
        if (state.settings.voice === "off") {
          stopListening();
          stopSpeaking();
        }
        saveSettings();
        updateVoiceUI();
        renderMessages();
      });
    }
    const themeSelect = document.getElementById("setting-theme");
    if (themeSelect) {
      themeSelect.addEventListener("change", () => {
        state.settings.theme = themeSelect.value;
        saveSettings();
        applyThemeSetting(state.settings.theme);
      });
    }
    const devSelect = document.getElementById("setting-devmode");
    if (devSelect) {
      devSelect.addEventListener("change", () => {
        setDevMode(devSelect.value === "on");
      });
    }
    const menuDevBtn = document.getElementById("menu-devmode-btn");
    if (menuDevBtn) {
      menuDevBtn.addEventListener("click", () => {
        setDevMode(!isDevMode());
      });
    }
    window.addEventListener("avd-ops-devmode", () => {
      syncDevModeUI();
      renderMessages();
    });

    // Sign out buttons
    for (const id of ["menu-signout-btn", "settings-signout-btn"]) {
      const btn = document.getElementById(id);
      if (btn) {
        btn.addEventListener("click", () => signOut());
      }
    }

    // Retry service & enter sim buttons
    const retryBtn = document.getElementById("retry-service-btn");
    if (retryBtn) {
      retryBtn.addEventListener("click", () => {
        if (state.simMode) {
          setSimSwitchPosition("run");
        } else {
          bootstrap();
        }
      });
    }
    const enterSimBtn = document.getElementById("enter-sim-btn");
    if (enterSimBtn) {
      enterSimBtn.addEventListener("click", () => enableSimMode());
    }

    // Service worker update reload button
    const swReloadBtn = document.getElementById("sw-reload-btn");
    if (swReloadBtn) {
      swReloadBtn.addEventListener("click", () => {
        if (state.waitingServiceWorker) {
          state.waitingServiceWorker.postMessage({ type: "SKIP_WAITING" });
        }
        window.location.reload();
      });
    }

    // Simulation bar preset and switch buttons
    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-preset");
        const fixtures = window.AVD_BUDDY_FIXTURES;
        if (fixtures && key && fixtures.PRESET_TURNS[key]) {
          if (state.status.switchPosition === "halt-all") {
            setSimSwitchPosition("run");
          }
          const presetTurn = Object.assign({}, fixtures.PRESET_TURNS[key]);
          const resolvedMode = resolveTurnMode(presetTurn);
          if (canShowAside(presetTurn, resolvedMode) && state.repliesSinceAside >= 2) {
            state.repliesSinceAside = 0;
          } else {
            presetTurn.aside = null;
            state.repliesSinceAside += 1;
          }
          setStancePill(presetTurn.stance || "brief", { silent: true });
          state.turns.push(presetTurn);
          state.finishedAnswers += 1;
          renderMessages();
          showScreen("chat");
          if (state.settings.voice === "auto") {
            speakTurn(presetTurn, resolvedMode);
          }
        }
      });
    });

    document.querySelectorAll("[data-sim-switch]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const pos = btn.getAttribute("data-sim-switch") || "run";
        setSimSwitchPosition(pos);
      });
    });

    const simOfflineBtn = document.getElementById("sim-offline-toggle");
    if (simOfflineBtn) {
      simOfflineBtn.addEventListener("click", () => {
        state.simOffline = !state.simOffline;
        updateOfflineUI();
      });
    }

    window.addEventListener("online", updateOfflineUI);
    window.addEventListener("offline", updateOfflineUI);
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireEvents();
    updateOfflineUI();
    registerServiceWorker();
    bootstrap();
  });
})();
