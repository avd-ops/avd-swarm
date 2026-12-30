# Unit tests for ADR 0075 Phase B PR 1 persistent MissionStore, JobStore, caps, TTL, and redaction.
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
from __future__ import annotations

import gzip
import io
import json
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "gateway", ROOT / "runner", ROOT / "mcp_server", ROOT / "spikes" / "s1a" / "agent_api"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mission_store
from avd_gateway.ledger import MemoryEntityStore
from avd_gateway.operator_assertion import derive_operator_hash
from avd_swarm_mcp.contracts import ArtifactSchemaRegistry
from avd_swarm_mcp.egress import EgressChokepoint
from avd_swarm_mcp.mission_overview import (
    build_mission_overview_envelope,
    generate_mission_id,
)

TID_A = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid-a"))
OID_A = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/oid-a"))
TID_B = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid-b"))
OID_B = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/oid-b"))


def _sample_envelope(mid: str, note: str = "summary") -> dict:
    egress = EgressChokepoint(egress_mode="redacted", repo_root=ROOT)
    schemas = ArtifactSchemaRegistry(ROOT)
    return build_mission_overview_envelope(
        egress=egress,
        schemas=schemas,
        mission_id=mid,
        goal={"title": "AVD Check", "line": note},
        closeout_status="completed",
        cost_status="settled",
        token_cost_usd=0.01,
        runtime_tier="hosted",
    )


class TestMissionStoreValidationAndSecurity(unittest.TestCase):
    def test_validate_mission_id_rejects_traversal_double_encoding_and_reserved(self) -> None:
        good = generate_mission_id()
        self.assertEqual(mission_store.validate_mission_id(good), good)
        for bad in (
            "",
            "../etc/passwd",
            "msn-%252f00000000000000000000",
            "CON-0000000000000000000000",
            "msn-abc?x=1",
            "short",
        ):
            with self.assertRaises(mission_store.MissionValidationError):
                mission_store.validate_mission_id(bad)

    def test_validate_blob_endpoint_allowlist(self) -> None:
        self.assertEqual(
            mission_store.validate_blob_endpoint("https://avdswarmtest01.blob.core.windows.net/"),
            "https://avdswarmtest01.blob.core.windows.net",
        )
        for bad in (
            "http://avdswarmtest01.blob.core.windows.net",
            "https://evil.example.com",
            "https://169.254.169.254/latest",
        ):
            with self.assertRaises(mission_store.MissionStoreError):
                mission_store.validate_blob_endpoint(bad)

    def test_gzip_bomb_rejected(self) -> None:
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
            gz.write(b'{"x":"' + b"A" * (mission_store.MAX_GZIP_DECOMPRESSED_BYTES + 1024) + b'"}')
        with self.assertRaises(mission_store.MissionStoreError):
            mission_store.decompress_record(buf.getvalue())

    def test_jsonl_escaping_single_line(self) -> None:
        line = mission_store.format_jsonl_line({"text": "a\nb\rc\u2028d\u2029e"})
        self.assertNotIn("\n", line)
        self.assertNotIn("\r", line)
        self.assertNotIn("\u2028", line)
        self.assertNotIn("\u2029", line)

    def test_rate_limiter_lru_and_global_cap(self) -> None:
        lim = mission_store.SlidingWindowRateLimiter(
            max_requests=2, window_seconds=60.0, max_keys=2, global_max_requests=3
        )
        self.assertEqual(lim.allow("a", now=0.0)[0], True)
        self.assertEqual(lim.allow("a", now=1.0)[0], True)
        self.assertEqual(lim.allow("a", now=2.0)[0], False)
        self.assertEqual(lim.allow("b", now=3.0)[0], True)
        # Global cap of 3 reached.
        self.assertEqual(lim.allow("c", now=4.0)[0], False)


class TestMemoryAndBlobMissionStore(unittest.IsolatedAsyncioTestCase):
    async def test_ownership_legacy_ttl_redaction_and_stripping(self) -> None:
        now = [1_700_000_000.0]
        store = mission_store.MemoryMissionStore(repo_root=ROOT, clock=lambda: now[0])
        mid = generate_mission_id()
        env = _sample_envelope(mid, note="contact admin@contoso.com at 10.2.3.4")
        saved = await store.save_mission(tid=TID_A, oid=OID_A, envelope=env)
        for forbidden in ("tenantId", "operatorOid", "operatorHash"):
            self.assertNotIn(forbidden, saved)
        self.assertNotIn("admin@contoso.com", json.dumps(saved))

        # Cross-operator and cross-tenant reads return None (404).
        self.assertIsNone(await store.get_mission(mid, tid=TID_B, oid=OID_A))
        self.assertIsNone(await store.get_mission(mid, tid=TID_A, oid=OID_B))

        # Feedback is redacted and stripped of ownership metadata.
        updated = await store.record_feedback(
            mid, tid=TID_A, oid=OID_A, rating="down", reason="email bob@contoso.com failed"
        )
        self.assertIsNotNone(updated)
        self.assertNotIn("bob@contoso.com", json.dumps(updated))
        self.assertNotIn("tenantId", updated)

        # JSONL export contains no raw GUIDs or tenantId/operatorOid.
        exported = await store.export_jsonl(tid=TID_A, oid=OID_A)
        self.assertNotIn(TID_A, exported)
        self.assertNotIn(OID_A, exported)
        self.assertNotIn("tenantId", exported)

        # Legacy record missing tenantId/operatorOid fails closed.
        legacy_mid = generate_mission_id()
        op_hash = derive_operator_hash(TID_A, OID_A)
        store.seed_raw_record(
            f"{op_hash}/{legacy_mid}.json.gz",
            {"missionId": legacy_mid, "operatorHash": op_hash, "createdUtc": mission_store.utc_now_iso(now[0]), "envelope": env},
        )
        self.assertIsNone(await store.get_mission(legacy_mid, tid=TID_A, oid=OID_A))

        # 90-day read expiry deletes and decrements counters.
        now[0] += (91 * 86400)
        self.assertIsNone(await store.get_mission(mid, tid=TID_A, oid=OID_A))

    async def test_per_operator_prune_and_global_507_no_cross_eviction(self) -> None:
        now = [1_700_000_000.0]
        m1 = generate_mission_id()
        m2 = generate_mission_id()
        m3 = generate_mission_id()
        # Size caps so 1 blob fits per operator, 2 blobs fit globally.
        probe = len(mission_store.compress_record({
            "tenantId": TID_A, "operatorOid": OID_A, "operatorHash": derive_operator_hash(TID_A, OID_A),
            "missionId": m1, "createdUtc": mission_store.utc_now_iso(now[0]), "updatedUtc": mission_store.utc_now_iso(now[0]),
            "envelope": _sample_envelope(m1), "feedback": [],
        }))
        store = mission_store.MemoryMissionStore(
            global_cap_bytes=int(probe * 2.2),
            per_operator_cap_bytes=int(probe * 1.4),
            repo_root=ROOT,
            clock=lambda: now[0],
        )
        await store.save_mission(tid=TID_A, oid=OID_A, envelope=_sample_envelope(m1))
        now[0] += 10
        await store.save_mission(tid=TID_A, oid=OID_A, envelope=_sample_envelope(m2))
        # m1 pruned (same operator), m2 remains.
        self.assertIsNone(await store.get_mission(m1, tid=TID_A, oid=OID_A))
        self.assertIsNotNone(await store.get_mission(m2, tid=TID_A, oid=OID_A))

        # Operator B saves 1 blob -> total fits.
        now[0] += 10
        await store.save_mission(tid=TID_B, oid=OID_B, envelope=_sample_envelope(m3))
        # Operator B exceeding global cap raises MissionStorageCapError (507) without evicting A.
        store.per_operator_cap_bytes = probe * 10
        with self.assertRaises(mission_store.MissionStorageCapError):
            await store.save_mission(tid=TID_B, oid=OID_B, envelope=_sample_envelope(generate_mission_id()))
        self.assertIsNotNone(await store.get_mission(m2, tid=TID_A, oid=OID_A))

    async def test_blob_mission_store_rest_roundtrip_rollback_and_reconcile(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        blobs: dict[str, bytes] = {}

        class _FakeResp:
            def __init__(self, status_code: int, *, content: bytes = b"", text: str = "") -> None:
                self.status_code = status_code
                self.content = content
                self.text = text

        class _FakeAsyncClient:
            async def request(self, method: str, url: str, **kwargs):
                assert kwargs.get("follow_redirects") is False
                parsed = urlsplit(url)
                qs = parse_qs(parsed.query)
                if qs.get("comp") == ["list"]:
                    items = "".join(
                        f"<Blob><Name>{name.removeprefix('/missions/')}</Name>"
                        f"<Properties><Content-Length>{len(data)}</Content-Length></Properties></Blob>"
                        for name, data in blobs.items()
                    )
                    xml = f"<EnumerationResults><Blobs>{items}</Blobs><NextMarker/></EnumerationResults>"
                    return _FakeResp(200, text=xml)
                if method == "PUT":
                    blobs[parsed.path] = kwargs.get("content", b"")
                    return _FakeResp(201)
                if method == "GET":
                    if parsed.path not in blobs:
                        return _FakeResp(404)
                    return _FakeResp(200, content=blobs[parsed.path])
                if method == "DELETE":
                    blobs.pop(parsed.path, None)
                    return _FakeResp(202)
                return _FakeResp(405)

        state = MemoryEntityStore()

        async def tok() -> str:
            return "fake-token"

        bstore = mission_store.BlobMissionStore(
            blob_endpoint="https://avdswarmtest01.blob.core.windows.net",
            container="missions",
            state_store=state,
            token_provider=tok,
            http_client=_FakeAsyncClient(),
            repo_root=ROOT,
        )
        mid = generate_mission_id()
        saved = await bstore.save_mission(tid=TID_A, oid=OID_A, envelope=_sample_envelope(mid))
        self.assertEqual(saved["missionId"], mid)
        fetched = await bstore.get_mission(mid, tid=TID_A, oid=OID_A)
        self.assertIsNotNone(fetched)
        self.assertNotIn("tenantId", fetched)

        # Simulate out-of-band lifecycle delete -> reconcile heals counters to 0.
        blobs.clear()
        total, _ = await bstore.reconcile_usage()
        self.assertEqual(total, 0)

        # Compensating rollback deletes uploaded blob if state Table batch fails.
        with mock.patch.object(state, "batch", side_effect=RuntimeError("table down")), self.assertRaises(RuntimeError):
            await bstore.save_mission(tid=TID_A, oid=OID_A, envelope=_sample_envelope(generate_mission_id()))
        self.assertEqual(len(blobs), 0)

    async def test_blob_mission_store_httpx_raw_gzip_and_storage_headers(self) -> None:
        if mission_store.httpx is None:
            self.skipTest("httpx not installed")
        httpx = mission_store.httpx
        blobs: dict[str, tuple[bytes, dict[str, str]]] = {}
        seen_put_headers: list[dict[str, str]] = []
        seen_get_headers: list[dict[str, str]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            hdrs = {k.lower(): v for k, v in request.headers.items()}
            if request.method == "PUT":
                seen_put_headers.append(hdrs)
                stored_hdrs = {"Content-Type": hdrs.get("content-type", "application/octet-stream")}
                if "content-encoding" in hdrs:
                    stored_hdrs["Content-Encoding"] = hdrs["content-encoding"]
                blobs[path] = (request.content, stored_hdrs)
                return httpx.Response(201)
            if request.method == "GET":
                seen_get_headers.append(hdrs)
                if path not in blobs:
                    return httpx.Response(404)
                body, stored_hdrs = blobs[path]
                return httpx.Response(200, headers=stored_hdrs, content=body)
            return httpx.Response(405)

        state = MemoryEntityStore()

        async def tok() -> str:
            return "fake-token"

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            bstore = mission_store.BlobMissionStore(
                blob_endpoint="https://avdswarmtest01.blob.core.windows.net",
                container="missions",
                state_store=state,
                token_provider=tok,
                http_client=client,
                repo_root=ROOT,
            )
            mid = generate_mission_id()
            await bstore.save_mission(tid=TID_A, oid=OID_A, envelope=_sample_envelope(mid))
            self.assertEqual(len(seen_put_headers), 1)
            put_h = seen_put_headers[0]
            self.assertTrue(put_h.get("x-ms-date"))
            self.assertEqual(put_h.get("x-ms-version"), mission_store.BLOB_API_VERSION)
            self.assertEqual(put_h.get("x-ms-blob-type"), "BlockBlob")
            self.assertEqual(put_h.get("content-type"), "application/gzip")
            self.assertNotIn("content-encoding", put_h)

            fetched = await bstore.get_mission(mid, tid=TID_A, oid=OID_A)
            latest = await bstore.get_latest_mission(tid=TID_A, oid=OID_A)
            self.assertIsNotNone(fetched)
            self.assertIsNotNone(latest)
            self.assertEqual(fetched["missionId"], mid)
            self.assertEqual(latest["missionId"], mid)
            self.assertGreaterEqual(len(seen_get_headers), 2)
            for get_h in seen_get_headers:
                self.assertTrue(get_h.get("x-ms-date"))
                self.assertEqual(get_h.get("accept-encoding"), "identity")

            stored_body = next(iter(blobs.values()))[0]
            self.assertTrue(stored_body.startswith(b"\x1f\x8b"))

    def test_job_store_bounds_trace_and_recovers_stale_running(self) -> None:
        now = [1000.0]
        entity_store = MemoryEntityStore()
        jstore = mission_store.JobStore(entity_store=entity_store, stale_running_s=60, clock=lambda: now[0])
        huge_events = [{"seq": i, "actorId": "hosts", "kind": "tool_call", "summary": "x" * 2000} for i in range(1, 45)]
        jstore.put_job("job-1", {"status": "running", "operatorHash": "abc", "traceEvents": huge_events})
        ent, _ = entity_store.get("jobs", "job-1")
        self.assertLessEqual(len(ent["traceEventsJson"].encode("utf-8")), mission_store.MAX_TRACE_JSON_BYTES)

        # Advance past stale_running_s -> marked failed worker_restarted.
        now[0] += 120.0
        recovered = jstore.get_job("job-1", active_tasks=set())
        self.assertEqual(recovered["status"], "failed")
        self.assertEqual(recovered["error"]["reason"], "worker_restarted")

        # Persisted idempotency cache survives fresh JobStore instance.
        jstore.put_idempotency("idem-1", "abc", {"id": "job-1", "status": "running"})
        jstore2 = mission_store.JobStore(entity_store=entity_store)
        self.assertEqual(jstore2.get_idempotency("idem-1")[1]["id"], "job-1")

    def test_purge_expired_table_rows(self) -> None:
        store = MemoryEntityStore()
        store.batch("nonces", [
            ("create", "old", {"expiresAt": 100}, None),
            ("create", "new", {"expiresAt": 999999}, None),
        ])
        removed = mission_store.purge_expired_table_rows(store, "nonces", now_ts=500.0)
        self.assertEqual(removed, 1)
        self.assertIsNone(store.get("nonces", "old")[0])
        self.assertIsNotNone(store.get("nonces", "new")[0])


if __name__ == "__main__":
    unittest.main()
