# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""ADR 0075 Phase A Track 3 UI tests for Mission Overview, Attention Strip, Bounded Polling, and Plan Diff/Oversight."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP_DIR = ROOT / "buddy/app"
for _p in (ROOT, ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?<!:)//.*", "", text)


class WorkbenchMissionStaticTests(unittest.TestCase):
    def test_csp_trusted_types_zero_forbidden_sinks_and_inline_markup(self) -> None:
        html = (APP_DIR / "index.html").read_text(encoding="utf-8")

        class _InlineParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.inline_styles: list[str] = []
                self.style_tags = 0
                self.inline_scripts: list[str] = []
                self._in_script = False

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                t = tag.lower()
                am = {k.lower(): v for k, v in attrs}
                if "style" in am:
                    self.inline_styles.append(t)
                if t == "style":
                    self.style_tags += 1
                if t == "script":
                    self._in_script = True
                    if not am.get("src"):
                        self.inline_scripts.append("missing-src")

            def handle_endtag(self, tag: str) -> None:
                if tag.lower() == "script":
                    self._in_script = False

            def handle_data(self, data: str) -> None:
                if self._in_script and data.strip():
                    self.inline_scripts.append(data.strip()[:40])

        parser = _InlineParser()
        parser.feed(html)
        self.assertEqual(parser.inline_styles, [], "Inline style attribute forbidden")
        self.assertEqual(parser.style_tags, 0, "Inline <style> tag forbidden")
        self.assertEqual(parser.inline_scripts, [], "Inline <script> forbidden")

        forbidden_tokens = (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        )
        for rel in ("index.html", "app.js", "workbench.js", "fixtures.js"):
            raw = (APP_DIR / rel).read_text(encoding="utf-8")
            code = raw if rel.endswith(".html") else _strip_js_comments(raw)
            for tok in forbidden_tokens:
                self.assertNotIn(tok, code, f"{tok} forbidden in {rel}")
            if rel.endswith(".js"):
                self.assertIsNone(re.search(r"\bstyle\s*=", code), f"style= forbidden in {rel}")
                if rel != "app.js":
                    # app.js retains a single pre-existing spendFill.style.width assignment outside Track 3 scope.
                    self.assertNotIn(".style.", code, f"inline DOM .style.* forbidden in {rel}")
            for leak in ("swarm_pane", "swarm_monitor", "board.jsonl"):
                self.assertNotIn(leak, raw, f"Internal filename {leak} forbidden in {rel}")

    def test_zero_raw_hex_colors_in_app_css(self) -> None:
        css = (APP_DIR / "app.css").read_text(encoding="utf-8")
        css_nc = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", css_nc), "Raw hex color found in app.css")
        for cls in (
            ".wb-attention-strip",
            ".wb-attention-chip",
            ".wb-flow-svg",
            ".wb-flow-node--done",
            ".wb-flow-node--running",
            ".wb-flow-node--verifying",
            ".wb-flow-node--blocked",
            ".wb-flow-node--queued",
            ".wb-flow-node--failed",
            ".wb-flow-node--skipped",
            ".wb-trace-drawer",
            ".wb-trace-row",
            ".wb-claim--supported",
            ".wb-claim--citation_verified",
            ".wb-claim--unsupported",
            ".wb-claim--unchecked",
            ".wb-diff-table",
            ".wb-diff-row--unknown",
            ".wb-diff-row--changed",
            ".wb-oversight-grid",
            ".wb-steer-bar",
            ".wb-steer-btn",
            ".wb-cite-pill",
            ".wb-cite-highlight",
            ".wb-inbox-empty",
        ):
            self.assertIn(cls, css, f"Missing CSS class {cls}")
        for bp in ("390px", "1023px", "1024px", "1199px", "1200px"):
            self.assertIn(bp, css, f"Missing breakpoint {bp}")

    def test_gzip_js_budgets_and_sri_hashes(self) -> None:
        def gz(paths: list[Path]) -> int:
            return sum(len(gzip.compress(p.read_bytes(), mtime=0)) for p in paths)

        budget_60 = gz([APP_DIR / "app.js", APP_DIR / "workbench.js", APP_DIR / "fixtures.js", APP_DIR / "sw.js"])
        budget_80 = gz([APP_DIR / "app.js", APP_DIR / "workbench.js", APP_DIR / "fixtures.js", APP_DIR / "assets/theme.js"])
        self.assertLessEqual(budget_60, 60 * 1024, f"60 KiB JS budget exceeded: {budget_60}")
        self.assertLessEqual(budget_80, 80 * 1024, f"80 KiB JS budget exceeded: {budget_80}")

        class _SriParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.assets: list[tuple[str, str | None]] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                t = tag.lower()
                am = {k.lower(): v for k, v in attrs}
                if t == "script" and am.get("src"):
                    self.assets.append((am["src"] or "", am.get("integrity")))
                elif t == "link" and (am.get("rel") or "").lower() == "stylesheet" and am.get("href"):
                    self.assets.append((am["href"] or "", am.get("integrity")))

        parser = _SriParser()
        parser.feed((APP_DIR / "index.html").read_text(encoding="utf-8"))
        for ref, integrity in parser.assets:
            self.assertTrue((integrity or "").startswith("sha384-"), f"Missing sha384 SRI on {ref}")
            rel_path = ref.split("?", 1)[0].split("#", 1)[0]
            expected = "sha384-" + base64.b64encode(hashlib.sha384((APP_DIR / rel_path).read_bytes()).digest()).decode("ascii")
            self.assertEqual(integrity, expected, f"SRI mismatch for {ref}")

    def test_zero_estate_or_mission_browser_storage_writes(self) -> None:
        wb_js = _strip_js_comments((APP_DIR / "workbench.js").read_text(encoding="utf-8"))
        app_js = _strip_js_comments((APP_DIR / "app.js").read_text(encoding="utf-8"))

        for name, code in (("workbench.js", wb_js), ("app.js", app_js)):
            self.assertNotIn("indexedDB", code, f"indexedDB forbidden in {name}")
            self.assertNotIn("sessionStorage.setItem", code, f"sessionStorage writes forbidden in {name}")
            self.assertNotIn("caches.open", code, f"caches.open forbidden in {name}")
            for m in re.finditer(r"localStorage\.setItem\(([^,]+),", code):
                key_expr = m.group(1).strip()
                self.assertIn(
                    key_expr,
                    {"ADOPTER_THEME_KEY", "SETTINGS_KEY", '"avd-ops-devmode"'},
                    f"Unexpected localStorage write key {key_expr} in {name}",
                )

    def test_bounded_polling_constants_and_guards(self) -> None:
        app_js = _strip_js_comments((APP_DIR / "app.js").read_text(encoding="utf-8"))
        for token in (
            "POLL_INITIAL_MS = 1500",
            "POLL_MAX_INTERVAL_MS = 10000",
            "POLL_WALL_CAP_MS = 120000",
            "POLL_MAX_ATTEMPTS = 24",
            "429",
            "visibilitychange",
            "idlePaused",
            "AbortController",
            "nextAfter",
            "onMissionUpdate",
            "onStatusUpdate",
        ):
            self.assertIn(token, app_js, f"Missing bounded polling / bridge token {token} in app.js")

    def test_static_html_structure_dev_ids_and_selector_safety(self) -> None:
        html = (APP_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="wb-attention-strip"', html)
        self.assertLess(html.index('id="wb-attention-strip"'), html.index('id="messages-list"'))
        self.assertIn('id="tab-mission"', html)
        self.assertIn('id="panel-mission"', html)
        self.assertIn('id="wb-mission-body"', html)
        self.assertIn('class="wb-inbox-empty"', html)
        self.assertNotIn("1 plan awaiting out-of-band approval", html)

        wb_js = _strip_js_comments((APP_DIR / "workbench.js").read_text(encoding="utf-8"))
        # Zero CSS selector interpolation with refId or seq
        self.assertIsNone(re.search(r"querySelector(?:All)?\([^)]*(?:refId|seq|rawRef)", wb_js))
        # Contract codes wrapped in dev-id span helper
        for code in ("C11", "C15", "C26"):
            self.assertIn(f'"{code}"', wb_js, f"Expected dev-id wrapping for {code}")
        self.assertIn("appendDevId(", wb_js)
        # Mission-only codes excluded from CENTER_ATTENTION_CODES
        center_match = re.search(r"CENTER_ATTENTION_CODES\s*=\s*new Set\(\[(.*?)\]\)", wb_js, re.DOTALL)
        self.assertIsNotNone(center_match)
        center_block = center_match.group(1)
        for c_code in (
            "kill_switch_active",
            "needs_you_out_of_band",
            "stalled_specialist",
            "tool_timeout",
            "budget_cap_hit",
            "c26_cloud_blocked",
        ):
            self.assertIn(f'"{c_code}"', center_block)
        for m_code in (
            "f5_empty_retrieval",
            "unconfirmed_claims",
            "provider_failover",
            "replay_truncated",
        ):
            self.assertNotIn(f'"{m_code}"', center_block)
        # Approval route never read from mission-overview/v1
        mission_fn = wb_js[wb_js.index("function renderMission") : wb_js.index("function renderAttentionStrip")]
        self.assertNotIn("approvalRoute", mission_fn)
        self.assertNotIn("safeApprovalHref", mission_fn)

    def test_fixtures_match_schemas_and_oversight_0_to_3_scale(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        res = subprocess.run(
            [
                node_bin,
                "-e",
                (
                    'const fs=require("fs"),vm=require("vm");'
                    'const ctx={window:{}};ctx.globalThis=ctx;'
                    'vm.runInNewContext(fs.readFileSync("buddy/app/fixtures.js","utf8"),ctx);'
                    'console.log(JSON.stringify(ctx.window.AVD_BUDDY_FIXTURES));'
                ),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        fx = json.loads(res.stdout)
        from avd_gate import oversight
        from avd_swarm_mcp import contracts

        registry = contracts.ArtifactSchemaRegistry(ROOT)
        mission_env = fx["DEMO_MISSION_OVERVIEW"]
        registry.validate_envelope(mission_env)
        claim_statuses = {e["claimStatus"] for e in mission_env["payload"]["trace"] if e["claimStatus"]}
        self.assertEqual(claim_statuses, {"supported", "citation_verified", "unsupported", "unchecked"})

        ov = fx["DEMO_PLAN_OVERSIGHT"]
        self.assertEqual(set(ov["scores"].keys()), set(oversight.FACTORS))
        for k, v in ov["scores"].items():
            self.assertIsInstance(v, int, k)
            self.assertGreaterEqual(v, 0, k)
            self.assertLessEqual(v, 3, k)
        self.assertEqual(len(fx["DEMO_INBOX_ITEMS"]), 3)


class WorkbenchMissionBehaviorTests(unittest.TestCase):
    def test_node_dom_behavior_steering_attention_disable_and_diff(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeNode(tag, ns) {
  const node = {
    tagName: tag,
    ns: ns || null,
    className: "",
    textContent: "",
    value: "",
    type: "",
    hidden: false,
    open: false,
    children: [],
    attrs: {},
    listeners: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      contains(c) { return this._set.has(c); },
      toggle(c, f) { if (f === undefined ? !this._set.has(c) : f) this._set.add(c); else this._set.delete(c); },
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] || ""; },
    removeAttribute(k) { delete this.attrs[k]; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren(...items) { this.children = items; },
    focus() { this.focused = true; },
    scrollIntoView() { this.scrolled = true; },
  };
  return node;
}

function collectText(node) {
  if (!node) return "";
  let s = node.textContent || "";
  for (const c of node.children || []) s += " " + collectText(c);
  return s;
}

function findAll(node, pred, out = []) {
  if (!node) return out;
  if (pred(node)) out.push(node);
  for (const c of node.children || []) findAll(c, pred, out);
  return out;
}

const byId = {};
for (const id of [
  "wb-mission-body", "wb-attention-strip", "wb-inbox-list", "wb-plan-body",
  "wb-evidence-body", "wb-posture-body", "composer-input", "tab-mission",
  "panel-mission", "artifact-pane", "wb-artifacts-toggle"
]) {
  byId[id] = makeNode("div");
}
const tabs = ["posture", "mission", "plan", "evidence", "deploy", "benchmark"].map((t) => {
  const b = makeNode("button");
  b.setAttribute("data-tab", t);
  b.setAttribute("aria-selected", t === "posture" ? "true" : "false");
  return b;
});

let fetchCount = 0;
const fxCtx = { window: {} };
fxCtx.globalThis = fxCtx;
vm.runInNewContext(fs.readFileSync("buddy/app/fixtures.js", "utf8"), fxCtx);

const wbCtx = {
  URL, URLSearchParams, Set, Map, Object, Array, Number, String, Boolean, Math, JSON,
  console, setTimeout, clearTimeout,
  HTMLButtonElement: { prototype: {} },
  HTMLDialogElement: { prototype: {} },
  AVD_BUDDY_FIXTURES: fxCtx.window.AVD_BUDDY_FIXTURES,
  window: {
    location: { href: "https://wb.example/?sim=1", origin: "https://wb.example", pathname: "/", hostname: "wb.example", protocol: "https:", search: "?sim=1", hash: "" },
    localStorage: { getItem: () => null, setItem: () => {} },
    history: { replaceState: () => {} },
    addEventListener: () => {},
  },
  document: {
    documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
    getElementById: (id) => byId[id] || makeNode("div"),
    querySelectorAll: (sel) => (sel === ".wb-tab" ? tabs : []),
    createElement: (tag) => makeNode(tag),
    createElementNS: (ns, tag) => makeNode(tag, ns),
    createTextNode: (t) => ({ textContent: String(t), children: [] }),
    addEventListener: () => {},
  },
  fetch: async () => { fetchCount += 1; throw new Error("fetch must not be called in draft-only steering"); },
};
wbCtx.window.window = wbCtx.window;
vm.runInNewContext(fs.readFileSync("buddy/app/workbench.js", "utf8"), wbCtx);
const wb = wbCtx.window.AvdWorkbench;
const bridge = wbCtx.window.AVDWorkbenchBridge;
const fx = fxCtx.window.AVD_BUDDY_FIXTURES;

// 1. Draft-only steering validates IDs and never calls fetch
assert.strictEqual(wb.prefillComposerDraft("challenge", "plan", "9a4f1c2e8b10"), true);
assert.strictEqual(byId["composer-input"].value, "/redteam @plan-9a4f1c2e8b10 check rollback preconditions");
assert.strictEqual(wb.prefillComposerDraft("ask", "seq", "3"), true);
assert.strictEqual(byId["composer-input"].value, "Ask about @seq-3");
assert.strictEqual(wb.prefillComposerDraft("explain", "seq", "3"), true);
assert.strictEqual(byId["composer-input"].value, "Explain why @seq-3");
assert.strictEqual(wb.prefillComposerDraft("ask", "ref", "bad/slash"), false);
assert.strictEqual(wb.prefillComposerDraft("ask", "ref", "bad\ninjection"), false);
assert.strictEqual(wb.prefillComposerDraft("ask", "ref", "bad\u202ebidi"), false);
assert.strictEqual(fetchCount, 0);

// 2. Render mission: SVG flow, 4 claim badges, droppedCount notice
const droppedMission = JSON.parse(JSON.stringify(fx.DEMO_MISSION_OVERVIEW));
droppedMission.payload.droppedCount = 5;
wb.renderMission(droppedMission);
const missionText = collectText(byId["wb-mission-body"]);
assert.ok(missionText.includes("replay_truncated"), "Expected replay_truncated notice");
for (const lbl of ["Supported", "Citation verified", "Unsupported", "Unchecked"]) {
  assert.ok(missionText.includes(lbl), "Missing claim badge: " + lbl);
}
const svgs = findAll(byId["wb-mission-body"], (n) => n.tagName === "svg");
assert.strictEqual(svgs.length, 1, "Expected 1 pure SVG flow strip");
assert.strictEqual(svgs[0].ns, "http://www.w3.org/2000/svg");

// 3. Attention strip: excludes mission-only codes and routes needs_you_out_of_band -> plan
wb.renderAttentionStrip(fx.DEMO_MISSION_OVERVIEW);
assert.strictEqual(byId["wb-attention-strip"].hidden, false);
const stripText = collectText(byId["wb-attention-strip"]);
assert.ok(!stripText.includes("unconfirmed_claims"), "Mission-only alert leaked to center strip");
const planBtn = byId["wb-attention-strip"].children.find((c) => collectText(c).includes("pending plan"));
assert.ok(planBtn, "Expected needs_you_out_of_band chip");
planBtn.listeners.click[0]();
assert.strictEqual(tabs.find((t) => t.getAttribute("data-tab") === "plan").getAttribute("aria-selected"), "true");

// 4. Plan & Gate hash mismatch warning + unknown baseline + 0..3 oversight scores
wb.renderPlan({
  payload: {
    planId: "plan-test-01",
    fullPlanHash64: "a".repeat(64),
    actionId: "host.restart-agent",
    autonomyTier: "L2",
    gateStatus: "ready",
    preconditions: [],
    approvalRoute: "https://github.com/avd-ops/avd-swarm/actions",
    stateDiff: {
      boundPlanHash64: "b".repeat(64),
      rows: [{ field: "agentState", before: "unknown", after: "running", status: "unknown", untrustedPreview: false }],
      truncatedFields: ["extraField1"],
      hasUnknownBaseline: true,
    },
    oversight: fx.DEMO_PLAN_OVERSIGHT,
  },
});
const planText = collectText(byId["wb-plan-body"]);
assert.ok(planText.includes("state diff hash mismatch"));
assert.ok(planText.includes("unknown (blocking)"));
assert.ok(planText.includes("2/3"));
assert.ok(planText.includes("extraField1"));

// 5. Render inbox fail-closed empty state & valid items
wb.renderInbox([], "ok");
assert.strictEqual(byId["wb-inbox-list"].children[0].className, "wb-inbox-empty");
wb.renderInbox(fx.DEMO_INBOX_ITEMS, "unavailable");
assert.strictEqual(byId["wb-inbox-list"].children[0].className, "wb-inbox-empty");
wb.renderInbox(fx.DEMO_INBOX_ITEMS, "ok");
assert.strictEqual(byId["wb-inbox-list"].children.length, 3);

// 6. Disable switch hides tab, panel, and strip
bridge.onStatusUpdate({ missionOverviewEnabled: false });
assert.strictEqual(byId["tab-mission"].hidden, true);
assert.strictEqual(byId["panel-mission"].hidden, true);
assert.strictEqual(byId["wb-attention-strip"].hidden, true);
assert.strictEqual(fetchCount, 0);
"""
        res = subprocess.run([node_bin, "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)


if __name__ == "__main__":
    unittest.main()
