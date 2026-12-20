# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Offline tests for Windows az.cmd resolution in spikes/s1a/tools/{list_mcp_tools,run_evals}.py."""

from __future__ import annotations

import importlib
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for rel in ("spikes/s1a/tools", "runner", "scripts", "spend"):
    path_str = str(ROOT / rel)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)


def _install_tool_stubs() -> dict[str, types.ModuleType | None]:
    saved: dict[str, types.ModuleType | None] = {}
    needed = {
        "httpx": {"AsyncClient": object, "Client": object},
        "mcp": {"ClientSession": object},
        "mcp.client": {},
        "mcp.client.streamable_http": {"streamable_http_client": object},
    }
    for name, attrs in needed.items():
        try:
            importlib.import_module(name)
        except ImportError:
            saved[name] = sys.modules.get(name)
            mod = types.ModuleType(name)
            for k, v in attrs.items():
                setattr(mod, k, v)
            sys.modules[name] = mod
    return saved


def _restore_stubs(saved: dict[str, types.ModuleType | None]) -> None:
    for name, orig in saved.items():
        if orig is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = orig


class SpikeCliToolsTests(unittest.TestCase):
    def setUp(self):
        self._saved = _install_tool_stubs()
        self.list_mcp_tools = importlib.import_module("list_mcp_tools")
        self.run_evals = importlib.import_module("run_evals")

    def tearDown(self):
        _restore_stubs(self._saved)

    def test_cli_token_resolves_az_via_shutil_which(self):
        az_cmd = r"C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd"
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="tok-123\n", stderr="")

        for mod in (self.list_mcp_tools, self.run_evals):
            with self.subTest(module=mod.__name__):
                with (
                    mock.patch.object(mod.shutil, "which", return_value=az_cmd) as which_mock,
                    mock.patch.object(mod.subprocess, "run", return_value=completed) as run_mock,
                ):
                    token = mod.cli_token("api://app-1/Mcp.Tools.ReadWrite")
                self.assertEqual(token, "tok-123")
                which_mock.assert_called_once_with("az")
                called_cmd = run_mock.call_args.args[0]
                self.assertEqual(called_cmd[0], az_cmd)

    def test_runner_drill_and_spend_guard_resolve_az_via_shutil_which(self):
        from avd_runner import cli as runner_cli
        import run_s2_drill
        import spend_guard

        az_cmd = r"C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd"
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout='{"ok": true}', stderr="")
        drill = run_s2_drill._AzureBackend(
            subscription="sub-1",
            resource_group="rg-1",
            host_pool="hp-1",
            session_host="sh-1",
            target_digest="sha256:0000",
        )

        targets = (
            ("avd_runner.cli", runner_cli, lambda: runner_cli.az("account", "show")),
            ("run_s2_drill", run_s2_drill, lambda: drill._az_json("account", "show")),
            ("spend_guard", spend_guard, lambda: spend_guard.az("account", "show")),
        )
        for name, mod, call in targets:
            with self.subTest(module=name):
                with (
                    mock.patch.object(mod.shutil, "which", return_value=az_cmd) as which_mock,
                    mock.patch.object(mod.subprocess, "run", return_value=completed) as run_mock,
                ):
                    call()
                which_mock.assert_called_once_with("az")
                self.assertEqual(run_mock.call_args.args[0][0], az_cmd)

                with (
                    mock.patch.object(mod.shutil, "which", return_value=None),
                    mock.patch.object(mod.subprocess, "run", side_effect=FileNotFoundError),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Azure CLI"):
                        call()

    def test_run_evals_exits_on_424_session_not_ready(self):
        import tempfile

        class _FakeApiError(Exception):
            def __init__(self, status_code: int, text: str):
                super().__init__(text)
                self.status_code = status_code
                self.response = types.SimpleNamespace(text=text, headers={"x-request-id": "req-1"})

        fake_openai = types.SimpleNamespace(
            responses=types.SimpleNamespace(
                create=mock.Mock(side_effect=_FakeApiError(424, '{"error":{"code":"session_not_ready"}}'))
            )
        )
        fake_projects = types.ModuleType("azure.ai.projects")
        fake_projects.AIProjectClient = mock.Mock(
            return_value=types.SimpleNamespace(get_openai_client=mock.Mock(return_value=fake_openai))
        )
        fake_identity = types.ModuleType("azure.identity")
        fake_identity.AzureCliCredential = mock.Mock(return_value=object())
        fake_openai_pkg = types.ModuleType("openai")
        fake_openai_pkg.APIStatusError = _FakeApiError

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "evals.jsonl"
            argv = [
                "run_evals.py",
                "--project-endpoint",
                "https://foundry.services.ai.azure.com/api/projects/spike",
                "--out",
                str(out_path),
                "--only",
                "q01,q02",
            ]
            with (
                mock.patch.dict(
                    sys.modules,
                    {
                        "azure": types.ModuleType("azure"),
                        "azure.ai": types.ModuleType("azure.ai"),
                        "azure.ai.projects": fake_projects,
                        "azure.identity": fake_identity,
                        "openai": fake_openai_pkg,
                    },
                ),
                mock.patch.object(sys, "argv", argv),
                self.assertRaises(SystemExit) as ctx,
            ):
                self.run_evals.main()
            self.assertIn("HTTP 424", str(ctx.exception))
            self.assertEqual(fake_openai.responses.create.call_count, 1)
            self.assertIn("session_not_ready", out_path.read_text(encoding="utf-8"))

    def test_run_evals_records_response_error_and_exits_on_failed_status(self):
        import json
        import tempfile

        fake_resp = types.SimpleNamespace(
            status="failed",
            usage=None,
            output_text="",
            error=types.SimpleNamespace(
                model_dump=lambda: {"code": "server_error", "message": "Native workflow execution failed."}
            ),
            incomplete_details=None,
        )
        fake_openai = types.SimpleNamespace(responses=types.SimpleNamespace(create=mock.Mock(return_value=fake_resp)))
        fake_projects = types.ModuleType("azure.ai.projects")
        fake_projects.AIProjectClient = mock.Mock(
            return_value=types.SimpleNamespace(get_openai_client=mock.Mock(return_value=fake_openai))
        )
        fake_identity = types.ModuleType("azure.identity")
        fake_identity.AzureCliCredential = mock.Mock(return_value=object())
        fake_openai_pkg = types.ModuleType("openai")
        fake_openai_pkg.APIStatusError = Exception

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "evals.jsonl"
            argv = [
                "run_evals.py",
                "--project-endpoint",
                "https://foundry.services.ai.azure.com/api/projects/spike",
                "--out",
                str(out_path),
                "--only",
                "q01",
            ]
            with (
                mock.patch.dict(
                    sys.modules,
                    {
                        "azure": types.ModuleType("azure"),
                        "azure.ai": types.ModuleType("azure.ai"),
                        "azure.ai.projects": fake_projects,
                        "azure.identity": fake_identity,
                        "openai": fake_openai_pkg,
                    },
                ),
                mock.patch.object(sys, "argv", argv),
                self.assertRaises(SystemExit) as ctx,
            ):
                self.run_evals.main()
            self.assertIn("failed", str(ctx.exception))
            rows = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "failed")
            self.assertEqual(rows[0]["error"]["code"], "server_error")

    def test_get_spike_token_filters_deployment_dimension(self):
        script = (ROOT / "spikes/s1a/scripts/Get-SpikeToken.ps1").read_text(encoding="utf-8")
        self.assertIn("dimensions[].value", script)
        self.assertIn("modeldeploymentname", script)

    def test_list_tools_sets_cold_start_timeout_and_retries_exception_group(self):
        import asyncio

        captured_timeouts = []

        class _FakeAsyncClient:
            def __init__(self, **kwargs):
                captured_timeouts.append(kwargs.get("timeout"))

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class _FakeStreamCtx:
            async def __aenter__(self):
                return ("read", "write")

            async def __aexit__(self, *args):
                return False

        class _FakeSession:
            def __init__(self, _read, _write):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                tool = types.SimpleNamespace(
                    name="hostpool_list",
                    annotations=types.SimpleNamespace(read_only_hint=True, destructive_hint=False),
                )
                return types.SimpleNamespace(tools=[tool], next_cursor=None, nextCursor=None)

        calls = 0

        def _fake_stream(_url, http_client=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise BaseExceptionGroup("TaskGroup", [TimeoutError("ReadTimeout")])
            return _FakeStreamCtx()

        sleeps = []

        async def _fake_sleep(delay):
            sleeps.append(delay)

        with (
            mock.patch.object(self.list_mcp_tools.httpx, "AsyncClient", _FakeAsyncClient),
            mock.patch.object(self.list_mcp_tools, "streamable_http_client", side_effect=_fake_stream),
            mock.patch.object(self.list_mcp_tools, "ClientSession", _FakeSession),
        ):
            tools = asyncio.run(
                self.list_mcp_tools.list_tools_with_retry(
                    "https://mcp.example.invalid", "tok", retry_delay=10.0, sleep=_fake_sleep
                )
            )

        self.assertEqual(len(tools), 1)
        self.assertGreaterEqual(captured_timeouts[0], 60.0)
        self.assertEqual(sleeps, [10.0])

    def test_run_evals_fetch_session_logs_parses_sse_redacts_and_stops_on_idle(self):
        closed = []

        class _FakeStream:
            def __init__(self, chunks):
                self._chunks = iter(chunks)

            def __iter__(self):
                return self._chunks

            def close(self):
                closed.append(True)

        dotted = "aaaa1111bbbb2222.cccc3333dddd4444.eeee5555ffff6666"
        chunks = [
            b'event: log\ndata: {"stream":"stderr","message":"Bearer secret123 failed"}\n\n',
            f'event: log\ndata: {{"stream":"stdout","message":"tok={dotted}"}}\n\n'.encode("utf-8"),
            b'event: log\ndata: {"stream":"status","message":"No logs since last 60 seconds"}\n\n',
            b'event: log\ndata: {"stream":"stdout","message":"should-not-read"}\n\n',
        ]
        sessions = [
            types.SimpleNamespace(
                agent_session_id="sess-99",
                version_indicator={"agent_version": "3"},
            )
        ]
        fake_agents = types.SimpleNamespace(
            list_sessions=mock.Mock(return_value=sessions),
            get_session_log_stream=mock.Mock(return_value=_FakeStream(chunks)),
        )
        fake_project = types.SimpleNamespace(agents=fake_agents)

        lines = self.run_evals.fetch_session_logs(fake_project, "avdswarm-spike", max_lines=10)
        self.assertEqual(len(lines), 2)
        self.assertIn("Bearer ***", lines[0])
        self.assertNotIn("secret123", lines[0])
        self.assertNotIn(dotted, lines[1])
        self.assertTrue(closed)
        fake_agents.get_session_log_stream.assert_called_once_with("avdswarm-spike", "3", "sess-99", read_timeout=3)

    def test_run_evals_fetch_session_logs_keeps_trailing_tail_when_exceeding_max_lines(self):
        chunks = [
            f'event: log\ndata: {{"stream":"stderr","message":"startup line {i}"}}\n\n'.encode("utf-8")
            for i in range(1, 6)
        ] + [
            b'event: log\ndata: {"stream":"stderr","message":"ERROR: root cause exception"}\n\n',
            b'event: log\ndata: {"stream":"status","message":"No logs since last 60 seconds"}\n\n',
        ]
        sessions = [
            types.SimpleNamespace(
                agent_session_id="sess-tail",
                version_indicator={"agent_version": "1"},
            )
        ]
        fake_agents = types.SimpleNamespace(
            list_sessions=mock.Mock(return_value=sessions),
            get_session_log_stream=mock.Mock(return_value=iter(chunks)),
        )
        fake_project = types.SimpleNamespace(agents=fake_agents)

        lines = self.run_evals.fetch_session_logs(fake_project, "avdswarm-spike", max_lines=3)
        self.assertEqual(len(lines), 3)
        self.assertIn("startup line 4", lines[0])
        self.assertIn("startup line 5", lines[1])
        self.assertIn("ERROR: root cause exception", lines[2])

    def test_run_evals_attaches_session_logs_on_failed_response(self):
        import json
        import tempfile

        fake_resp = types.SimpleNamespace(
            status="failed",
            usage=None,
            output_text="",
            agent_session_id="sess-abc",
            error=types.SimpleNamespace(
                model_dump=lambda: {"code": "server_error", "message": "Native workflow execution failed."}
            ),
            incomplete_details=None,
        )
        fake_openai = types.SimpleNamespace(responses=types.SimpleNamespace(create=mock.Mock(return_value=fake_resp)))
        fake_agents = types.SimpleNamespace(
            list_sessions=mock.Mock(
                return_value=[types.SimpleNamespace(agent_session_id="sess-abc", version_indicator={"agent_version": "2"})]
            ),
            get_session_log_stream=mock.Mock(
                return_value=iter([b'data: {"stream":"stderr","message":"ERROR: boom on Bearer tok42"}\n\n'])
            ),
        )
        fake_projects = types.ModuleType("azure.ai.projects")
        fake_projects.AIProjectClient = mock.Mock(
            return_value=types.SimpleNamespace(
                get_openai_client=mock.Mock(return_value=fake_openai),
                agents=fake_agents,
            )
        )
        fake_identity = types.ModuleType("azure.identity")
        fake_identity.AzureCliCredential = mock.Mock(return_value=object())
        fake_openai_pkg = types.ModuleType("openai")
        fake_openai_pkg.APIStatusError = Exception

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "evals.jsonl"
            argv = [
                "run_evals.py",
                "--project-endpoint",
                "https://foundry.services.ai.azure.com/api/projects/spike",
                "--out",
                str(out_path),
                "--only",
                "q01",
            ]
            with (
                mock.patch.dict(
                    sys.modules,
                    {
                        "azure": types.ModuleType("azure"),
                        "azure.ai": types.ModuleType("azure.ai"),
                        "azure.ai.projects": fake_projects,
                        "azure.identity": fake_identity,
                        "openai": fake_openai_pkg,
                    },
                ),
                mock.patch.object(sys, "argv", argv),
                self.assertRaises(SystemExit),
            ):
                self.run_evals.main()

            rows = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(rows[0]["sessionLogsTail"]), 1)
            self.assertIn("Bearer ***", rows[0]["sessionLogsTail"][0])
            self.assertNotIn("tok42", rows[0]["sessionLogsTail"][0])
            logs_text = (Path(tmp) / "evals-session-logs.txt").read_text(encoding="utf-8")
            self.assertIn("=== q01 (avdswarm-spike) ===", logs_text)
            self.assertIn("Bearer ***", logs_text)

    def test_connect_spike_agent_foundry_rbac_and_propagation_wait(self):
        connect_ps1 = (ROOT / "spikes/s1a/scripts/Connect-SpikeAgent.ps1").read_text(encoding="utf-8")
        start_ps1 = (ROOT / "spikes/s1a/scripts/Start-Spike.ps1").read_text(encoding="utf-8")
        invoke_ps1 = (ROOT / "spikes/s1a/Invoke-Spike.ps1").read_text(encoding="utf-8")

        self.assertIn("$FoundryId = ''", connect_ps1)
        self.assertIn("$PropagationWaitSeconds = 60", connect_ps1)
        self.assertIn("Get-SpikeRoleId -Names @('Foundry User', 'Azure AI User')", connect_ps1)
        self.assertIn("5e0bd9bd-7b93-4f28-af87-19fc36ad61bd", connect_ps1)
        self.assertIn("foundryId", start_ps1)
        self.assertEqual(invoke_ps1.count("$connectArgs['FoundryId'] = $s.foundryId"), 2)

    def test_invoke_spike_passes_scope_flags_without_swarm_flags(self):
        invoke_ps1 = (ROOT / "spikes/s1a/Invoke-Spike.ps1").read_text(encoding="utf-8")
        self.assertEqual(
            invoke_ps1.count("'--scope-subscription', $account.id, '--scope-resource-group', $s.resourceGroup"),
            2,
        )
        self.assertNotIn("--swarm-subscription", invoke_ps1)

    def test_get_spike_token_skips_501_not_implemented_metric(self):
        import json
        import os
        import shutil
        import tempfile

        script_path = ROOT / "spikes/s1a/scripts/Get-SpikeToken.ps1"
        script_text = script_path.read_text(encoding="utf-8")
        self.assertIn(r"\b501\b|NotImplemented|Not Implemented", script_text)
        self.assertIn("skipped = @($skipped)", script_text)

        pwsh = shutil.which("pwsh")
        if not pwsh:
            self.skipTest("pwsh not installed")

        fake_az_py = """\
import json, sys

args = sys.argv[1:]
if args[:3] == ["cognitiveservices", "account", "show"]:
    print(json.dumps("/subscriptions/sub-test-1/resourceGroups/rg-test-spike/providers/Microsoft.CognitiveServices/accounts/foundry-test"))
    sys.exit(0)
if args[:3] == ["monitor", "metrics", "list-definitions"]:
    print(json.dumps([
        {"name": "ProcessedPromptTokens", "dims": ["ModelDeploymentName"]},
        {"name": "ModelRouterCacheReportedInputTokens", "dims": ["ModelDeploymentName"]},
    ]))
    sys.exit(0)
if args[:3] == ["monitor", "metrics", "list"]:
    metric = args[args.index("--metric") + 1]
    if metric == "ModelRouterCacheReportedInputTokens":
        sys.stderr.write("HttpResponseError: (501) Not Implemented\\n")
        sys.exit(1)
    print(json.dumps({
        "value": [{
            "timeseries": [{
                "metadatavalues": [{"name": {"value": "modeldeploymentname"}, "value": "gpt-4.1-nano"}],
                "data": [{"total": 120}, {"total": 30}],
            }]
        }]
    }))
    sys.exit(0)
sys.stderr.write(f"unexpected az args: {args}\\n")
sys.exit(2)
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            az_py = tmp_path / "fake_az.py"
            az_py.write_text(fake_az_py, encoding="utf-8")
            if os.name == "nt":
                wrapper = tmp_path / "az.cmd"
                wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{az_py}" %*\r\n', encoding="utf-8")
            else:
                wrapper = tmp_path / "az"
                wrapper.write_text(f'#!/usr/bin/env sh\nexec "{sys.executable}" "{az_py}" "$@"\n', encoding="utf-8")
                wrapper.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
            completed = subprocess.run(
                [pwsh, "-NoProfile", "-NonInteractive", "-File", str(script_path), "-FoundryName", "foundry-test"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
            last_line = [ln for ln in completed.stdout.splitlines() if ln.strip()][-1]
            payload = json.loads(last_line)
            self.assertEqual(payload["step"], "spike-tokens")
            self.assertEqual(payload["skipped"], ["ModelRouterCacheReportedInputTokens"])
            self.assertEqual(len(payload["rows"]), 1)
            self.assertEqual(payload["rows"][0]["metric"], "ProcessedPromptTokens")
            self.assertEqual(payload["rows"][0]["deployment"], "gpt-4.1-nano")
            self.assertEqual(payload["rows"][0]["total"], 150)


if __name__ == "__main__":
    unittest.main()
