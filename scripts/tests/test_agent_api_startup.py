# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline startup & route-wiring tests for spikes/s1a/agent_api/main.py.

Catches module-load errors (such as guarded(..., allow_buddy=True) signature mismatches)
and verifies buddy vs operator caller auth on guarded() routes with zero cloud/token spend.
"""

from __future__ import annotations

import ast
import asyncio
from contextlib import asynccontextmanager
import importlib
import inspect
import json
import os
import re
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for rel in ("gateway", "runner", "spikes/s1a/agent_api"):
    path_str = str(ROOT / rel)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)


def _install_stubs() -> dict[str, types.ModuleType | None]:
    """Install lightweight stubs only for third-party packages absent in minimal CI."""
    saved: dict[str, types.ModuleType | None] = {}

    def stub(name: str, attrs: dict | None = None) -> types.ModuleType:
        if name not in saved:
            saved[name] = sys.modules.get(name)
        mod = types.ModuleType(name)
        for k, v in (attrs or {}).items():
            setattr(mod, k, v)
        sys.modules[name] = mod
        return mod

    class _PyJWTError(Exception):
        pass

    class _FakeResponse:
        def __init__(self, body=b"", status_code=200, headers=None, media_type="", content=None):
            self.body = body if content is None else content
            self.content = content
            self.status_code = status_code
            self.headers = dict(headers or {})
            self.media_type = media_type

    class _FakeRoute:
        def __init__(self, path, endpoint, methods=None):
            self.path = path
            self.endpoint = endpoint
            self.methods = list(methods or ["GET"])

    class _FakeStarlette:
        def __init__(self, routes=None):
            self.routes = list(routes or [])

    class _FakeCredential:
        def __init__(self, *args, **kwargs):
            pass

    class _FakeAnthropic:
        def __init__(self, *args, **kwargs):
            pass

    @asynccontextmanager
    async def _fake_streamable_http_client(
        url: str,
        *,
        http_client=None,
        terminate_on_close: bool = True,
        max_sse_event_size: int | None = 1048576,
    ):
        yield (None, None)

    class _FakeAESGCM:
        def __init__(self, key):
            self._key = bytes(key)

        def encrypt(self, nonce, data, associated_data):
            return bytes(data) + b".stubtag"

        def decrypt(self, nonce, data, associated_data):
            if not bytes(data).endswith(b".stubtag"):
                raise ValueError("invalid tag")
            return bytes(data[:-8])

    needed = {
        "anthropic": {"AsyncAnthropicFoundry": _FakeAnthropic, "AsyncAnthropic": _FakeAnthropic},
        "cryptography": {},
        "cryptography.hazmat": {},
        "cryptography.hazmat.primitives": {},
        "cryptography.hazmat.primitives.ciphers": {},
        "cryptography.hazmat.primitives.ciphers.aead": {"AESGCM": _FakeAESGCM},
        "httpx": {"AsyncClient": object},
        "jwt": {"PyJWTError": _PyJWTError, "PyJWKClient": lambda *a, **kw: object(), "decode": lambda *a, **kw: {}},
        "uvicorn": {"run": lambda *a, **kw: None},
        "azure": {},
        "azure.identity": {"ManagedIdentityCredential": _FakeCredential},
        "azure.identity.aio": {"ManagedIdentityCredential": _FakeCredential},
        "mcp": {"ClientSession": object},
        "mcp.client": {},
        "mcp.client.streamable_http": {"streamable_http_client": _fake_streamable_http_client},
        "starlette": {},
        "starlette.applications": {"Starlette": _FakeStarlette},
        "starlette.requests": {"Request": object},
        "starlette.responses": {"JSONResponse": _FakeResponse, "Response": _FakeResponse},
        "starlette.routing": {"Route": _FakeRoute},
    }
    for mod_name, attrs in needed.items():
        try:
            importlib.import_module(mod_name)
        except ImportError:
            stub(mod_name, attrs)
    return saved


def _restore_stubs(saved: dict[str, types.ModuleType | None]) -> None:
    for name, orig in saved.items():
        if orig is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = orig


class AgentApiStartupTests(unittest.TestCase):
    def setUp(self):
        self._saved_modules = _install_stubs()
        self._saved_main = sys.modules.pop("main", None)
        env = {
            "AZURE_TENANT_ID": "tenant-test",
            "BLUEPRINT_APP_ID": "blueprint-test",
            "UAMI_CLIENT_ID": "uami-test",
            "MCP_APP_ID": "mcp-test",
            "MCP_URL": "https://mcp.example.invalid",
            "OPERATOR_OID": "operator-oid-1",
            "BUDDY_CALLER_OID": "buddy-uami-oid-1",
            "MODEL_PROVIDER": "anthropic",
            "MODEL_PRICES_FILE": str(ROOT / "governance" / "model-prices.yml"),
        }
        self._env_patch = mock.patch.dict(os.environ, env, clear=False)
        self._env_patch.start()
        self.main = importlib.import_module("main")

    def tearDown(self):
        sys.modules.pop("main", None)
        if self._saved_main is not None:
            sys.modules["main"] = self._saved_main
        self._env_patch.stop()
        _restore_stubs(self._saved_modules)

    def test_app_constructs_with_expected_routes(self):
        ordered_paths = [route.path for route in self.main.app.routes]
        paths = set(ordered_paths)
        self.assertEqual(
            paths,
            {
                "/healthz",
                "/setup",
                "/claude-check",
                "/synthesize",
                "/fanout",
                "/ask",
                "/ask/{job_id}",
                "/missions/latest",
                "/missions/export",
                "/missions/{mission_id}",
                "/missions/{mission_id}/feedback",
                "/api/artifacts/workload-placement",
                "/monitoring/rehydrate",
                "/monitoring/brief",
                "/cost",
                "/stop",
                "/runbook",
                "/runbook/findings",
                "/mcp",
            },
        )
        # Static mission routes MUST precede parameterized /missions/{mission_id}.
        param_idx = ordered_paths.index("/missions/{mission_id}")
        self.assertLess(ordered_paths.index("/missions/latest"), param_idx)
        self.assertLess(ordered_paths.index("/missions/export"), param_idx)

    def test_healthz_answers_ok(self):
        resp = asyncio.run(self.main.health(object()))
        self.assertEqual(resp.status_code, 200)
        body = resp.body if isinstance(resp.body, dict) else json.loads(resp.body)
        self.assertTrue(body["ok"])
        self.assertEqual(body["modelProvider"], "anthropic")

    def test_guarded_allows_buddy_only_when_allow_buddy_is_true(self):
        async def ok_handler(_request):
            return self.main.JSONResponse({"ok": True}, status_code=200)

        operator_only = self.main.guarded(ok_handler)
        buddy_allowed = self.main.guarded(ok_handler, allow_buddy=True)

        buddy_claims = {"oid": "buddy-uami-oid-1", "idtyp": "app"}
        operator_claims = {"oid": "operator-oid-1", "scp": "Mcp.Tools.ReadWrite"}
        stranger_claims = {"oid": "stranger-oid-9", "idtyp": "app"}

        with mock.patch.object(self.main, "verified_claims", return_value=buddy_claims):
            self.assertEqual(asyncio.run(operator_only(object())).status_code, 401)
            self.assertEqual(asyncio.run(buddy_allowed(object())).status_code, 200)

        with mock.patch.object(self.main, "verified_claims", return_value=operator_claims):
            self.assertEqual(asyncio.run(operator_only(object())).status_code, 200)
            self.assertEqual(asyncio.run(buddy_allowed(object())).status_code, 200)

        with mock.patch.object(self.main, "verified_claims", return_value=stranger_claims):
            self.assertEqual(asyncio.run(operator_only(object())).status_code, 401)
            self.assertEqual(asyncio.run(buddy_allowed(object())).status_code, 401)

    def test_agent_api_third_party_imports_are_in_requirements(self):
        agent_api_dir = ROOT / "spikes" / "s1a" / "agent_api"
        req_text = (agent_api_dir / "requirements.txt").read_text(encoding="utf-8")
        pinned = {
            re.split(r"[=<>!\[]", line.strip(), maxsplit=1)[0].lower()
            for line in req_text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        import_to_pkg = {
            "anthropic": "anthropic",
            "azure": "azure-identity",
            "cryptography": "pyjwt",
            "httpx": "httpx",
            "jwt": "pyjwt",
            "mcp": "mcp",
            "yaml": "pyyaml",
            # Provided transitively by mcp[cli]/mcp in the container runtime:
            "starlette": "mcp",
            "uvicorn": "mcp",
        }
        local_modules = (
            {p.stem for p in agent_api_dir.glob("*.py")}
            | {p.stem for p in (ROOT / "scripts").glob("*.py")}
            | {"avd_concierge", "avd_gateway", "avd_runner", "avd_gate", "avd_swarm_mcp"}
        )
        for py_file in sorted(agent_api_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    roots = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    roots = [node.module.split(".")[0]]
                else:
                    continue
                for mod in roots:
                    if mod in sys.stdlib_module_names or mod in local_modules:
                        continue
                    pkg = import_to_pkg.get(mod, mod.lower())
                    self.assertIn(
                        pkg,
                        pinned,
                        f"{py_file.name} imports {mod!r}, which must be pinned in spikes/s1a/agent_api/requirements.txt",
                    )

    def test_streamable_http_client_calls_use_http_client_not_headers(self):
        sig = inspect.signature(
            importlib.import_module("mcp.client.streamable_http").streamable_http_client
        )
        self.assertIn("http_client", sig.parameters)
        self.assertNotIn("headers", sig.parameters)

        for path in (
            ROOT / "spikes" / "s1a" / "agent_api" / "main.py",
            ROOT / "spikes" / "s1a" / "tools" / "list_mcp_tools.py",
        ):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("streamablehttp_client", src, path.name)
            tree = ast.parse(src, filename=str(path))
            calls = [
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "streamable_http_client"
            ]
            self.assertGreater(len(calls), 0, f"expected streamable_http_client call in {path.name}")
            for call in calls:
                kw_names = {kw.arg for kw in call.keywords}
                self.assertIn("http_client", kw_names, f"{path.name} must pass http_client=")
                self.assertNotIn("headers", kw_names, f"{path.name} must not pass headers=")
            with_items = [
                item
                for node in ast.walk(tree)
                if isinstance(node, ast.AsyncWith)
                for item in node.items
                if isinstance(item.context_expr, ast.Call)
                and isinstance(item.context_expr.func, ast.Name)
                and item.context_expr.func.id == "streamable_http_client"
            ]
            self.assertEqual(len(with_items), len(calls), f"{path.name} must use async with streamable_http_client(...)")
            for item in with_items:
                self.assertIsInstance(item.optional_vars, ast.Tuple, f"{path.name} must unpack (read, write)")
                self.assertEqual(
                    len(item.optional_vars.elts),
                    2,
                    f"{path.name} must unpack 2 values from mcp==2.3.0 streamable_http_client",
                )

    def test_mcp_types_snake_case_fields_and_specialist_tool_entry(self):
        import specialists

        for path in (
            ROOT / "spikes" / "s1a" / "agent_api" / "main.py",
            ROOT / "spikes" / "s1a" / "tools" / "list_mcp_tools.py",
        ):
            src = path.read_text(encoding="utf-8")
            for legacy_attr in (".nextCursor", ".isError", ".readOnlyHint", ".destructiveHint"):
                self.assertNotIn(legacy_attr, src, f"{path.name} must not access {legacy_attr} directly")

        try:
            mcp_types = importlib.import_module("mcp.types")
        except ImportError:
            return

        ann = mcp_types.ToolAnnotations(read_only_hint=True, destructive_hint=False)
        tool = mcp_types.Tool(
            name="virtualdesktop_hostpool_list",
            description="List host pools",
            input_schema={"type": "object", "properties": {"subscription": {"type": "string"}}, "required": ["subscription"]},
            annotations=ann,
        )
        page = mcp_types.ListToolsResult(tools=[tool], next_cursor="cursor-2")
        call_res = mcp_types.CallToolResult(content=[], is_error=True)

        self.assertEqual(page.next_cursor, "cursor-2")
        self.assertTrue(tool.annotations.read_only_hint)
        self.assertFalse(tool.annotations.destructive_hint)
        self.assertTrue(call_res.is_error)

        entry = specialists._mcp_tool_entry(tool, default_scope={"subscription": "sub-1"})
        self.assertEqual(entry["name"], "virtualdesktop_hostpool_list")
        self.assertEqual(entry["input_schema"]["required"], [])


if __name__ == "__main__":
    unittest.main()
