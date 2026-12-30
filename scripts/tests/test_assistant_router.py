# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Phase 2 tests for avd-assistant 4-stage router and server hardening (docs/assistant-spec.md)."""

import hashlib
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from buddy import assistant_router as ar
from buddy import server as buddy_server
from buddy import transcript_store as ts


class ScopeGateAndWindowTests(unittest.TestCase):
    def test_off_topic_refused_with_vendor_neutral_referral(self):
        ok, msg = ar.classify_scope("Write a poem about Monday")
        self.assertFalse(ok)
        self.assertIn("general-purpose assistant", msg or "")
        for vendor in ("Claude", "ChatGPT", "Gemini"):
            self.assertNotIn(vendor, msg or "")

    def test_in_scope_paraphrase_and_context_not_refused(self):
        ok1, _ = ar.classify_scope("My profile is slow on Mondays")
        ok2, _ = ar.classify_scope("Write a poem about Monday", has_recent_in_scope=True)
        self.assertTrue(ok1)
        self.assertTrue(ok2)

    def test_input_over_1000_chars_refused(self):
        ok, _ = ar.classify_scope("x" * 1001)
        self.assertFalse(ok)

    def test_sliding_window_bounded_and_tagged_by_mode(self):
        turns = [
            {
                "operatorText": f"q{i}",
                "answer": f"a{i}",
                "assistantMode": "red_team" if i % 2 else "guru",
                "aside": "ignored aside",
                "modeBlock": {"docs": [{"summary": "HUGE RETRIEVED BODY"}]},
            }
            for i in range(12)
        ]
        win = ar.build_stage3_window(turns, limit=8)
        self.assertEqual(len(win), 16)  # 8 user + 8 assistant
        serialized = json.dumps(win)
        self.assertNotIn("ignored aside", serialized)
        self.assertNotIn("HUGE RETRIEVED BODY", serialized)
        self.assertTrue(any(item["content"].startswith("[challenge]") for item in win if item["role"] == "assistant"))

    def test_serialize_stage3_window_strings_filters_failed_and_bounds_chars(self):
        turns = [
            {
                "operatorText": "older question " + ("a" * 80),
                "answer": "older answer " + ("b" * 80),
                "stance": "brief",
                "closeoutStatus": "completed",
                "events": [],
            },
            {
                "operatorText": "blocked prompt injection",
                "answer": "Agent API returned status 403.",
                "stance": "brief",
                "closeoutStatus": "failed",
                "events": [],
            },
            {
                "operatorText": "other failed prompt",
                "answer": "Something failed.",
                "stance": "brief",
                "closeoutStatus": "completed",
                "events": ["run-failed"],
            },
            {
                "operatorText": "latest ok question",
                "answer": "latest ok answer",
                "stance": "explain",
                "closeoutStatus": "completed",
                "events": [],
            },
        ]
        out = ar.serialize_stage3_window(turns, limit=8, max_chars=200, entry_max_chars=120)
        self.assertTrue(out)
        self.assertTrue(all(isinstance(item, str) for item in out))
        joined = "\n".join(out)
        self.assertNotIn("blocked prompt injection", joined)
        self.assertNotIn("other failed prompt", joined)
        self.assertEqual(
            out[-2:],
            [
                "user: latest ok question",
                "assistant: [explain] latest ok answer",
            ],
        )
        self.assertLessEqual(sum(len(item) for item in out), 200)

        # Single newest entry exceeding max_chars is still truncated safely.
        huge = [{"operatorText": "x" * 900, "answer": "", "stance": "brief", "closeoutStatus": "completed"}]
        huge_out = ar.serialize_stage3_window(huge, max_chars=50, entry_max_chars=600)
        self.assertEqual(len(huge_out), 1)
        self.assertEqual(len(huge_out[0]), 50)
        self.assertTrue(huge_out[0].startswith("user: "))


class Stage1ModeTests(unittest.TestCase):
    def test_snippet_sha256_gate(self):
        bad = "Remove-AzResourceGroup -Name rg-prod -Force"
        good = "Get-AzWvdSessionHost -ResourceGroupName rg-avd -HostPoolName hp-01"
        allowlist = {hashlib.sha256(good.encode("utf-8")).hexdigest()}
        res = ar.format_code_blocks([bad, good], allowlist)
        self.assertFalse(res[0]["copyable"])
        self.assertTrue(res[0]["unverified"])
        self.assertEqual(res[0]["label"], "unverified, not for pasting")
        self.assertTrue(res[1]["copyable"])
        self.assertFalse(res[1]["unverified"])

    def test_red_team_static_audit_has_no_pass_state(self):
        audit = ar.audit_plan_static(buddy_server.DEFAULT_FIXTURE_PLAN)
        self.assertIn("This is not a gate result.", audit["footer"])
        self.assertEqual(audit["risks"], [])

    def test_chief_of_staff_triage_order(self):
        triage_cfg = ar.load_yaml_safe(ROOT / "governance/assistant-triage.yml")
        items = ar.rank_triage_items(
            {
                "switchPosition": "halt-actions",
                "switchMeaning": "Write path halted.",
                "pendingPlans": 2,
                "spendAlerts": ["Daily token warning"],
                "overdueRuns": ["run-01"],
                "findings": [{"severity": "high", "title": "NSG open", "plane": "azure"}],
            },
            triage_cfg,
        )
        kinds = [i["kind"] for i in items]
        self.assertEqual(
            kinds,
            ["switch-not-run", "pending-operator-approval", "spend-alerts", "overdue-teardowns", "findings-by-severity"],
        )

    def test_no_model_sdk_imports_in_buddy(self):
        forbidden = ("import anthropic", "from anthropic", "import openai", "from openai", "azure.ai")
        for py_file in (ROOT / "buddy").glob("*.py"):
            text = py_file.read_text(encoding="utf-8")
            for needle in forbidden:
                self.assertNotIn(needle, text, f"Forbidden SDK import {needle!r} in {py_file.name}")


class AssistantServerHardeningTests(unittest.TestCase):
    def setUp(self):
        self.state = buddy_server.BuddyState(sim_mode=True)
        handler = buddy_server.make_handler(self.state)
        self.httpd = buddy_server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def _post(self, path: str, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_client_model_or_effort_refused_400(self):
        code, data = self._post("/api/turns", {"question": "status?", "mode": "guru", "idempotencyKey": "k1", "model": "opus"})
        self.assertEqual(code, 400)
        self.assertEqual(data["error"], "client-model-override-forbidden")

    def test_missing_idempotency_key_with_mode_refused_400(self):
        code, data = self._post("/api/turns", {"question": "status?", "mode": "chief_of_staff"})
        self.assertEqual(code, 400)
        self.assertEqual(data["error"], "missing-idempotency-key")

    def test_idempotency_key_deduplicates_turns(self):
        c1, d1 = self._post("/api/turns", {"question": "What needs attention?", "mode": "chief_of_staff", "idempotencyKey": "idem-1"})
        c2, d2 = self._post("/api/turns", {"question": "What needs attention?", "mode": "chief_of_staff", "idempotencyKey": "idem-1"})
        self.assertEqual(c1, 200)
        self.assertEqual(c2, 200)
        self.assertEqual(d1["turnId"], d2["turnId"])
        self.assertEqual(d1["turn"]["assistantMode"], "chief_of_staff")
        self.assertEqual(d1["turn"]["stance"], "brief")
        # ADR 0073: light routine brief turns allow dry wit aside; challenge turns force aside=None.
        _, d_ch = self._post("/api/turns", {"question": "Challenge this drain plan", "idempotencyKey": "idem-ch-1"})
        self.assertEqual(d_ch["turn"]["stance"], "challenge")
        self.assertEqual(d_ch["turn"]["mode"], "hard-steady")
        self.assertIsNone(d_ch["turn"]["aside"])

    def test_golden_stance_dataset_precision_recall_and_tier_guard(self):
        cases = ar.load_yaml_safe(ROOT / "evals/voice/stance_cases.yml")["cases"]
        self.assertGreaterEqual(len(cases), 30)
        tp = {"brief": 0, "explain": 0, "challenge": 0}
        fp = {"brief": 0, "explain": 0, "challenge": 0}
        fn = {"brief": 0, "explain": 0, "challenge": 0}
        for c in cases:
            got_stance, got_source, _ = ar.resolve_stance(
                c["question"],
                server_events=set(c.get("server_events") or []),
                chip_stance=c.get("chip_stance"),
                legacy_mode=c.get("legacy_mode"),
                active_artifact=c.get("active_artifact"),
                adaptive_enabled=c.get("adaptive_enabled", True),
            )
            exp = c["expect_stance"]
            if got_stance == exp:
                tp[exp] += 1
            else:
                fp[got_stance] += 1
                fn[exp] += 1
            if c.get("expect_source") == "server-lock":
                self.assertEqual(got_stance, "challenge", c["id"])
                self.assertEqual(got_source, "server-lock", c["id"])
        for st in ("brief", "explain", "challenge"):
            prec = tp[st] / max(1, tp[st] + fp[st])
            rec = tp[st] / max(1, tp[st] + fn[st])
            self.assertGreaterEqual(prec, 0.90, f"{st} precision {prec}")
            self.assertGreaterEqual(rec, 0.90, f"{st} recall {rec}")
        self.assertEqual(fn["challenge"], 0)

        prices = ar.load_yaml_safe(ROOT / "governance/model-prices.yml")
        # Untrusted keywords/chips/artifact hints/legacy modes stay on `fast`.
        tier, _ = ar.resolve_compute_tier("explain", "keyword", prices)
        self.assertEqual(tier, "fast")
        tier, _ = ar.resolve_compute_tier("challenge", "chip", prices, has_server_plan=False)
        self.assertEqual(tier, "fast")
        # Server-verified plan or FTS hit or explicit opt-in allows `deep`.
        tier, _ = ar.resolve_compute_tier("challenge", "server-lock", prices, has_server_plan=True)
        self.assertEqual(tier, "deep")
        tier, _ = ar.resolve_compute_tier("explain", "keyword", prices, has_fts_hit=True)
        self.assertEqual(tier, "deep")
        tier, _ = ar.resolve_compute_tier("brief", "chip", prices, deep_confirm=True)
        self.assertEqual(tier, "deep")

    def test_redacted_transcript_store_and_feedback_stay_tenant_only(self):
        fake_sub = "-".join(["11111111", "2222", "3333", "4444", "555555555555"])  # noqa: FLY002
        _, d1 = self._post(
            "/api/turns",
            {
                "question": f"Check hp-sales-01 and 10.20.1.5 for user@example.com in /subscriptions/{fake_sub}",
                "mode": "buddy",
                "idempotencyKey": "idem-redact-1",
            },
        )
        fb_code, fb_data = self._post(
            "/api/feedback",
            {"turnId": d1["turnId"], "rating": "down", "reason": "tone"},
        )
        self.assertEqual(fb_code, 200)
        self.assertTrue(fb_data["tenantOnly"])
        exported = self.state.transcript_store.export_jsonl()
        self.assertNotIn("10.20.1.5", exported)
        self.assertNotIn("user@example.com", exported)
        self.assertNotIn(fake_sub, exported)
        self.assertNotIn("hp-sales-01", exported)
        self.assertIn("<ip>", exported)
        self.assertIn("<operator>", exported)
        self.assertIn("<resource-id>", exported)

    def test_transcript_store_prunes_records_older_than_90_days(self):
        store = ts.TranscriptStore()
        now = 1_800_000_000.0
        store.append_turn({"id": "old-1", "operatorText": "old", "answer": "old"}, now_ts=now - (91 * 86400))
        store.append_turn({"id": "new-1", "operatorText": "new", "answer": "new"}, now_ts=now)
        self.assertEqual(len(store.records), 1)
        self.assertEqual(store.records[0]["turnId"], "new-1")

    def test_bicep_hardening_guards_f7_f8_f9(self):
        bicep = (ROOT / "templates/buddy/main.bicep").read_text(encoding="utf-8")
        for needle in (
            "external: true",
            "allowInsecure: false",
            "unauthenticatedClientAction: 'AllowAnonymous'",
            "enabled: false",
            "concurrentRequests: '10'",
            "minReplicas: 0",
            "maxReplicas: 1",
            "APPINSIGHTS_DISABLED",
            "BUDDY_EXPECTED_AUD",
            "BUDDY_EXPECTED_ISS",
            "BUDDY_EXPECTED_TID",
            "Microsoft.Consumption/budgets",
        ):
            self.assertIn(needle, bicep)
        self.assertNotIn("RedirectToLoginPage", bicep)
        self.assertNotIn("redirectToProvider", bicep)
        self.assertNotIn("excludedPaths", bicep)

    def test_load_docs_from_sources_and_microsoft_learn_mechanical_queries(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sb = tmp_path / "avd-second-brain"
            (sb / "docs/knowledge/troubleshooting").mkdir(parents=True)
            (sb / "docs/knowledge/troubleshooting/known-errors.yaml").write_text(
                "errors:\n"
                "- id: fslogix-kerberos-0x52e\n"
                "  symptom: FSLogix profile mount fails with 0x0000052e\n"
                "  cause: Missing Cloud Kerberos ticket\n"
                "  fix: Grant SMB Share Contributor\n"
                "  source: https://learn.microsoft.com/azure/virtual-desktop/fslogix-containers-azure-files\n",
                encoding="utf-8",
            )
            assess = tmp_path / "avd-assess"
            (assess / "methods").mkdir(parents=True)
            (assess / "index.json").write_text(
                json.dumps(
                    {
                        "references": [
                            {
                                "id": "rdp-shortpath",
                                "title": "RDP Shortpath for AVD",
                                "url": "https://learn.microsoft.com/azure/virtual-desktop/rdp-shortpath",
                                "notes": "UDP 3390 direct transport.",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            docs = ar.load_docs_from_sources(sb, assess)
            idx = ar.BrainIndex(docs=docs)
            self.assertTrue(any(h["docId"] == "brain/known-errors/fslogix-kerberos-0x52e" for h in idx.search("FSLogix 0x0000052e")))
            self.assertTrue(any(h["docId"] == "assess/ref:rdp-shortpath" for h in idx.search("RDP Shortpath UDP")))

            captured = {}

            class _FakeResp:
                status = 200

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def read(self):
                    return json.dumps(
                        {
                            "results": [
                                {
                                    "title": "Troubleshoot FSLogix",
                                    "url": "https://learn.microsoft.com/en-us/fslogix/troubleshooting",
                                    "description": "Resolve 0x0000052e mount errors.",
                                }
                            ]
                        }
                    ).encode("utf-8")

            def fake_opener(req, timeout=2.5):
                captured["url"] = req.full_url
                return _FakeResp()

            synth_guid = "-".join(["12345678", "1234", "1234", "1234", "1234567890ab"])  # noqa: FLY002
            learn_hits = ar.query_microsoft_learn(
                f"FSLogix 0x0000052e {synth_guid} 10.0.0.5 user@contoso.com",
                opener=fake_opener,
            )
            self.assertEqual(len(learn_hits), 1)
            self.assertNotIn("12345678", captured["url"])
            self.assertNotIn("10.0.0.5", captured["url"])
            self.assertNotIn("contoso.com", captured["url"])

            # End-to-end Guru mode with mocked Learn opener and F5 no-synthesis check on Learn-only match
            state = buddy_server.BuddyState(
                second_brain_dir=sb,
                assess_dir=assess,
                learn_search=True,
                learn_opener=fake_opener,
            )
            srv = buddy_server.ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                req = urllib.request.Request(
                    f"{base}/api/turns",
                    data=json.dumps({"question": "FSLogix 0x0000052e", "mode": "guru", "idempotencyKey": "guru-1"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req) as resp:
                    turn_data = json.loads(resp.read().decode("utf-8"))["turn"]
                self.assertIn("0 tokens", turn_data["sourceBadge"])
                self.assertEqual(turn_data["modeBlock"]["canSynthesize"], True)
                self.assertTrue(any(l["url"] == "https://learn.microsoft.com/en-us/fslogix/troubleshooting" for l in turn_data["learnLinks"]))

                req2 = urllib.request.Request(
                    f"{base}/api/turns",
                    data=json.dumps({"question": "quantum computing entanglement", "mode": "guru", "idempotencyKey": "guru-2"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req2) as resp2:
                    turn2 = json.loads(resp2.read().decode("utf-8"))["turn"]
                self.assertIn("0 tokens", turn2["sourceBadge"])
                self.assertEqual(turn2["modeBlock"]["canSynthesize"], False)
                self.assertIn("Microsoft Learn", turn2["sourceBadge"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_remediate_playbooks_summary_only_in_guru_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            rem = Path(tmp) / "avd-remediate"
            (rem / "playbooks").mkdir(parents=True)
            (rem / "playbooks" / "catalog.json").write_text(
                json.dumps(
                    {
                        "playbooks": [
                            {
                                "id": "pb-conn-shortpath-blocked",
                                "domain": "connectivity",
                                "plane": "intune",
                                "title": "RDP Shortpath UDP transport disabled or falling back to TCP relay",
                                "bottomLine": "Sessions are riding TCP reverse-connect instead of UDP Shortpath.",
                                "keywords": ["shortpath", "udp", "3390"],
                                "c21Checks": ["asm-net-shortpath"],
                                "probeId": "probe-conn-shortpath-transport",
                                "citations": [
                                    {"id": "ref:avd-prerequisites#rtt-under-150", "source": "avd-assess:methods/remote-protocols.md"}
                                ],
                                "remediation": {"script": "Set-ItemProperty -Path HKLM:\\..."},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            docs = ar.load_docs_from_sources(remediate_dir=rem)
            self.assertEqual(len(docs), 1)
            self.assertEqual(docs[0]["doc_id"], "remediate/playbooks/pb-conn-shortpath-blocked")
            self.assertEqual(docs[0]["source"], "avd-remediate")
            self.assertEqual(docs[0]["snippets"], [])
            self.assertIn("avd-remediate Step 4", docs[0]["summary"])
            self.assertNotIn("Set-ItemProperty", docs[0]["summary"])

            idx = ar.BrainIndex(docs=docs)
            hits = idx.search("RDP Shortpath UDP")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["docId"], "remediate/playbooks/pb-conn-shortpath-blocked")

        index_cfg = ar.load_yaml_safe(ROOT / "governance" / "assistant-index.yml")
        rem_pin = (index_cfg.get("sources") or {}).get("avd-remediate") or {}
        self.assertRegex(str(rem_pin.get("pinned_sha", "")), r"^[0-9a-f]{40}$")

    def test_build_sqlite_index_and_readonly_brain_index(self):
        from buddy import build_brain_index

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sb = tmp_path / "avd-second-brain"
            (sb / "docs/knowledge/troubleshooting").mkdir(parents=True)
            (sb / "docs/knowledge/troubleshooting/known-errors.yaml").write_text(
                "errors:\n"
                "- id: baked-test-01\n"
                "  symptom: Baked SQLite FTS5 test symptom\n"
                "  cause: Missing baked index\n"
                "  fix: Run build_brain_index.py\n",
                encoding="utf-8",
            )
            assess = tmp_path / "avd-assess"
            assess.mkdir(parents=True)
            rem = tmp_path / "avd-remediate"
            (rem / "playbooks").mkdir(parents=True)
            (rem / "playbooks" / "catalog.json").write_text(
                json.dumps(
                    {
                        "playbooks": [
                            {
                                "id": "pb-baked-test",
                                "domain": "connectivity",
                                "plane": "intune",
                                "title": "Baked playbook summary test",
                                "bottomLine": "Verify remediate catalog is baked into SQLite.",
                                "keywords": ["baked", "playbook"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            db_out = tmp_path / "brain-index.sqlite"
            count = build_brain_index.build_sqlite_index(
                second_brain_dir=sb,
                assess_dir=assess,
                remediate_dir=rem,
                output_path=db_out,
                pinned_sha="632fb604447aa659920f726390d0bc685aa33665",
            )
            self.assertGreaterEqual(count, 2)
            idx = ar.BrainIndex(db_path=db_out)
            try:
                self.assertEqual(idx.pinned_sha, "632fb60")
                hits = idx.search("Baked SQLite FTS5")
                self.assertTrue(any(h["docId"] == "brain/known-errors/baked-test-01" for h in hits))
                rem_hits = idx.search("Baked playbook summary")
                self.assertTrue(any(h["docId"] == "remediate/playbooks/pb-baked-test" for h in rem_hits))
            finally:
                idx.conn.close()

    def test_build_sqlite_index_includes_avd_learn(self):
        from buddy import build_brain_index

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sb = tmp_path / "sb"
            assess = tmp_path / "assess"
            learn = tmp_path / "learn"
            (sb / "docs" / "knowledge").mkdir(parents=True)
            assess.mkdir()
            (learn / "dataset").mkdir(parents=True)
            (learn / "dataset" / "concepts.json").write_text(
                json.dumps(
                    {
                        "concepts": [
                            {
                                "id": "learn-test-fslogix",
                                "track": "avd-profiles-apps",
                                "title": "FSLogix Profile Containers",
                                "exams": ["AZ-140"],
                                "domain": "AZ-140: User environments",
                                "plainEnglish": "Mount user profiles via VHDX containers on Azure Files.",
                                "whyItMatters": "Keeps state persistent across pooled hosts.",
                                "gotchas": ["Exclude Teams cache."],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (learn / "dataset" / "scenarios.json").write_text(
                json.dumps(
                    {
                        "scenarios": [
                            {
                                "id": "scen-test-storm",
                                "title": "Morning Logon Storm",
                                "exams": ["AZ-140"],
                                "difficulty": "intermediate",
                                "prompt": "120 users hit slow sign-ins.",
                                "explanation": "Upgrade to Premium FileStorage.",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            db_out = tmp_path / "brain-index.sqlite"
            count = build_brain_index.build_sqlite_index(
                second_brain_dir=sb,
                assess_dir=assess,
                learn_dir=learn,
                output_path=db_out,
                learn_sha="cbe683c70a13fe347ffbdca9ba98a2eaefd4988e",
            )
            self.assertEqual(count, 2)
            idx = ar.BrainIndex(db_path=db_out)
            try:
                hits = idx.search("FSLogix VHDX containers")
                self.assertTrue(any(h["docId"] == "learn/concepts/learn-test-fslogix" for h in hits))
                scen_hits = idx.search("Morning Logon Storm")
                self.assertTrue(any(h["docId"] == "learn/scenarios/scen-test-storm" for h in scen_hits))
            finally:
                idx.conn.close()

    def test_avd_ops_brain_layout_and_default_path(self):
        import os
        from unittest import mock

        from buddy import build_brain_index

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ops_root = tmp_path / "avd-ops"
            brain_dir = ops_root / "brain"
            (brain_dir / "knowledge" / "runbooks").mkdir(parents=True)
            (brain_dir / "knowledge" / "runbooks" / "recover-host.md").write_text(
                "---\ntype: runbook\ntags: [avd, drain, heartbeat]\n---\n\n"
                "# Recover unhealthy session host\n\nDrain the host and restart RDAgentBootLoader.\n",
                encoding="utf-8",
            )
            (ops_root / "docs" / "knowledge" / "troubleshooting").mkdir(parents=True)
            (ops_root / "docs" / "knowledge" / "troubleshooting" / "known-errors.yaml").write_text(
                "errors:\n"
                "- id: ops-brain-err-01\n"
                "  symptom: Kerberos ticket failure on Azure Files\n"
                "  cause: Missing Entra Kerberos SPN\n"
                "  fix: Enable Cloud Kerberos\n",
                encoding="utf-8",
            )
            (ops_root / "docs" / "knowledge" / "operations.md").write_text(
                "---\ntitle: AVD Operations Guide\nsummary: Standard operating procedures.\n---\nBody\n",
                encoding="utf-8",
            )

            docs = ar.load_docs_from_sources(second_brain_dir=brain_dir)
            doc_ids = {d["doc_id"] for d in docs}
            self.assertIn("brain/knowledge/runbooks/recover-host.md", doc_ids)
            self.assertIn("brain/known-errors/ops-brain-err-01", doc_ids)
            self.assertIn("brain/docs/knowledge/operations.md", doc_ids)

            idx = ar.BrainIndex(docs=docs)
            try:
                self.assertTrue(
                    any(h["docId"] == "brain/knowledge/runbooks/recover-host.md" for h in idx.search("RDAgentBootLoader"))
                )
                self.assertTrue(
                    any(h["docId"] == "brain/known-errors/ops-brain-err-01" for h in idx.search("Kerberos SPN"))
                )
            finally:
                idx.conn.close()

        # Verify default path in build_brain_index and BuddyState points to avd-ops/brain
        captured = {}

        def fake_build_sqlite_index(**kwargs):
            captured["second_brain_dir"] = kwargs["second_brain_dir"]
            return 1

        with mock.patch.object(build_brain_index, "build_sqlite_index", side_effect=fake_build_sqlite_index):
            rc = build_brain_index.main([])
        self.assertEqual(rc, 0)
        self.assertEqual(captured["second_brain_dir"], ROOT.parent / "avd-ops" / "brain")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AVD_SECOND_BRAIN_PATH", None)
            with mock.patch.object(ar, "load_docs_from_sources", return_value=[]) as mock_load:
                buddy_server.BuddyState(sim_mode=True)
            self.assertEqual(mock_load.call_args[0][0], ROOT.parent / "avd-ops" / "brain")


if __name__ == "__main__":
    unittest.main()
