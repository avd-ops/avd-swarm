# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline deterministic unit tests for the five read-only Win365 Microsoft Graph handlers (M4)."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import sys
import unittest
from datetime import UTC, datetime
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

try:
    import httpx
except ImportError:  # pragma: no cover - minimal CI installs only PyYAML
    httpx = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[2]
for rel in ("gateway", "runner", "mcp_server", "spikes/s1a/agent_api"):
    path_str = str(ROOT / rel)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

import mcp_tool_server
import runbook_endpoint
import win365_graph
from avd_runner import api as runner_api
from avd_runner import runbook as runner_runbook
from avd_swarm_mcp.tools import FROZEN_TOOL_ALLOWLIST


class _CaseInsensitiveHeaders(dict):
    def get(self, key: str, default=None):
        lower = key.lower()
        for k, v in self.items():
            if str(k).lower() == lower:
                return v
        return default


class _FakeRequest:
    def __init__(
        self, method: str, url: str, headers: dict[str, str] | None = None
    ) -> None:
        self.method = method
        self.url = url
        self.headers = _CaseInsensitiveHeaders(headers or {})


class _FakeResponse:
    def __init__(
        self,
        status_code: int,
        *,
        json_data=None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self._content = content
        self.headers = _CaseInsensitiveHeaders(headers or {})

    def json(self):
        if self._content is not None:
            return json.loads(self._content.decode("utf-8"))
        return self._json_data


class _FakeAsyncClient:
    def __init__(self, handler) -> None:
        self._handler = handler

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    async def get(
        self, url: str, headers: dict[str, str] | None = None
    ) -> _FakeResponse:
        return self._handler(_FakeRequest("GET", url, headers=headers))


def _mock_client(handler):
    return _FakeAsyncClient(handler)


class Win365GraphReadHandlersTests(unittest.TestCase):
    def test_frozen_tool_allowlist_invariant_unchanged(self):
        self.assertEqual(len(FROZEN_TOOL_ALLOWLIST), 11)

    def test_all_five_handlers_commercial_and_usgov(self):
        for cloud_env, expected_host in (
            ("commercial", "graph.microsoft.com"),
            ("usgov", "graph.microsoft.us"),
        ):
            with self.subTest(cloud_env=cloud_env):
                seen_requests: list[tuple[str, str, str]] = []

                def handler(
                    request: _FakeRequest,
                    seen: list[tuple[str, str, str]] = seen_requests,
                ) -> _FakeResponse:
                    seen.append(
                        (
                            request.method,
                            request.url,
                            request.headers.get("authorization", ""),
                        )
                    )
                    path = request.url.split("?", 1)[0]
                    if path.endswith("/cloudPCs"):
                        return _FakeResponse(
                            200,
                            json_data={
                                "value": [
                                    {
                                        "id": "cpc-01",
                                        "displayName": "Cloud PC - alice@contoso.com",
                                        "userPrincipalName": "alice@contoso.com",
                                        "status": "provisioned",
                                        "servicePlanName": "Enterprise 4vCPU 16GB 256GB",
                                    },
                                    {
                                        "id": "cpc-02",
                                        "displayName": "Cloud PC 02",
                                        "status": "provisioning",
                                    },
                                ]
                            },
                        )
                    if path.endswith("/provisioningPolicies"):
                        return _FakeResponse(
                            200,
                            json_data={
                                "value": [
                                    {
                                        "id": "pol-01",
                                        "displayName": "Win365-Baseline",
                                        "localAdminEnabled": False,
                                        "enableSingleSignOn": True,
                                        "domainJoinConfigurations": [
                                            {
                                                "domainJoinType": "hybridAzureADJoin",
                                                "onPremisesConnectionId": "anc-01",
                                                "adDomainName": "corp.contoso.com",
                                            }
                                        ],
                                    },
                                    {
                                        "id": "pol-02",
                                        "displayName": "Win365-Dev",
                                        "localAdminEnabled": True,
                                        "enableSingleSignOn": False,
                                    },
                                ]
                            },
                        )
                    if path.endswith("/userSettings"):
                        return _FakeResponse(
                            200,
                            json_data={
                                "value": [
                                    {
                                        "id": "us-01",
                                        "displayName": "Standard-User-Settings",
                                        "localAdminEnabled": False,
                                        "restorePointSetting": {
                                            "frequencyInHours": 12,
                                            "userRestoreEnabled": True,
                                        },
                                    },
                                    {
                                        "id": "us-02",
                                        "displayName": "Admin-User-Settings",
                                        "localAdminEnabled": True,
                                        "restorePointSetting": {
                                            "frequencyInHours": 0,
                                            "userRestoreEnabled": False,
                                        },
                                    },
                                ]
                            },
                        )
                    if path.endswith("/onPremisesConnections"):
                        return _FakeResponse(
                            200,
                            json_data={
                                "value": [
                                    {
                                        "id": "anc-01",
                                        "displayName": "ANC-East",
                                        "adDomainName": "corp.contoso.com",
                                        "organizationalUnit": "OU=CloudPC,DC=contoso,DC=com",
                                        "healthCheckStatus": "failed",
                                        "inUse": True,
                                        "healthCheckStatusDetail": {
                                            "healthChecks": [
                                                {
                                                    "status": "passed",
                                                    "displayName": "DNS",
                                                },
                                                {
                                                    "status": "failed",
                                                    "displayName": "AD Join",
                                                },
                                                {
                                                    "status": "failed",
                                                    "displayName": "Subnet",
                                                },
                                            ]
                                        },
                                    },
                                    {
                                        "id": "anc-02",
                                        "displayName": "ANC-West",
                                        "healthCheckStatus": "passed",
                                        "inUse": False,
                                    },
                                ]
                            },
                        )
                    if path.endswith("/subscribedSkus"):
                        return _FakeResponse(
                            200,
                            json_data={
                                "value": [
                                    {
                                        "skuId": "00000000-0000-0000-0000-000000000000",
                                        "skuPartNumber": "CPC_E_4C_16GB_256GB",
                                        "capabilityStatus": "Enabled",
                                        "consumedUnits": 7,
                                        "prepaidUnits": {
                                            "enabled": 10,
                                            "suspended": 0,
                                            "warning": 0,
                                        },
                                        "servicePlans": [
                                            {"servicePlanName": "CPC_4C_16GB_256GB"}
                                        ],
                                    },
                                    {
                                        "skuId": "11111111-1111-1111-1111-111111111111",
                                        "skuPartNumber": "WINDOWS_365_FRONTLINE_2C_8GB",
                                        "capabilityStatus": "Enabled",
                                        "consumedUnits": 2,
                                        "prepaidUnits": {
                                            "enabled": 5,
                                            "suspended": 0,
                                            "warning": 1,
                                        },
                                    },
                                    {
                                        "skuId": "22222222-2222-2222-2222-222222222222",
                                        "skuPartNumber": "ENTERPRISEPACK",
                                        "capabilityStatus": "Enabled",
                                        "consumedUnits": 100,
                                        "prepaidUnits": {
                                            "enabled": 150,
                                            "suspended": 0,
                                            "warning": 0,
                                        },
                                    },
                                ]
                            },
                        )
                    return _FakeResponse(404, json_data={"error": {"code": "NotFound"}})

                async def run_all(env: str = cloud_env):
                    async with _mock_client(handler) as client:
                        cpc = await win365_graph.execute_win365_read_tool(
                            "cloudpc_list",
                            {},
                            token="tok-test",
                            cloud_env=env,
                            client=client,
                        )
                        pol = await win365_graph.execute_win365_read_tool(
                            "cloudpc_provisioning_policy_list",
                            {},
                            token="tok-test",
                            cloud_env=env,
                            client=client,
                        )
                        uset = await win365_graph.execute_win365_read_tool(
                            "cloudpc_user_settings_list",
                            {},
                            token="tok-test",
                            cloud_env=env,
                            client=client,
                        )
                        anc = await win365_graph.execute_win365_read_tool(
                            "cloudpc_anc_list",
                            {},
                            token="tok-test",
                            cloud_env=env,
                            client=client,
                        )
                        lic = await win365_graph.execute_win365_read_tool(
                            "win365_license_utilization",
                            {},
                            token="tok-test",
                            cloud_env=env,
                            client=client,
                        )
                    return cpc, pol, uset, anc, lic

                cpc, pol, uset, anc, lic = asyncio.run(run_all())

                self.assertEqual(len(seen_requests), 5)
                for idx, (method, url, auth) in enumerate(seen_requests):
                    self.assertEqual(method, "GET")
                    expected_ver = "beta" if idx == 0 else "v1.0"
                    self.assertTrue(
                        url.startswith(f"https://{expected_host}/{expected_ver}/"), url
                    )
                    self.assertEqual(auth, "Bearer tok-test")

                # cloudpc_list + PII scrubbing
                self.assertEqual(cpc["count"], 2)
                self.assertEqual(
                    cpc["provisioningStatuses"], {"provisioned": 1, "provisioning": 1}
                )
                self.assertEqual(
                    cpc["source"],
                    f"https://{expected_host}/beta/deviceManagement/virtualEndpoint/cloudPCs",
                )
                cpc_serialized = json.dumps(cpc)
                self.assertNotIn("alice@contoso.com", cpc_serialized)
                self.assertNotIn("userPrincipalName", cpc_serialized)

                # cloudpc_provisioning_policy_list + domain scrubbing
                self.assertEqual(pol["count"], 2)
                self.assertEqual(pol["localAdminEnabled"], 1)
                self.assertEqual(
                    [item["localAdminEnabled"] for item in pol["items"]], [0, 1]
                )
                self.assertNotIn("corp.contoso.com", json.dumps(pol))

                # cloudpc_user_settings_list
                self.assertEqual(uset["count"], 2)
                self.assertEqual(uset["localAdminEnabled"], 1)
                self.assertEqual(uset["restorePointEnabled"], 1)

                # cloudpc_anc_list + OU/domain scrubbing
                self.assertEqual(anc["count"], 2)
                self.assertEqual(anc["failedChecks"], 2)
                self.assertEqual(anc["inUseCount"], 1)
                self.assertEqual(
                    [item["failedChecks"] for item in anc["items"]], [2, 0]
                )
                anc_serialized = json.dumps(anc)
                self.assertNotIn("corp.contoso.com", anc_serialized)
                self.assertNotIn("organizationalUnit", anc_serialized)

                # win365_license_utilization
                self.assertEqual(lic["count"], 2)
                self.assertEqual(lic["totalEnabled"], 15)
                self.assertEqual(lic["totalConsumed"], 9)
                self.assertEqual(lic["totalAvailable"], 6)
                self.assertEqual(
                    [item["skuPartNumber"] for item in lic["items"]],
                    ["CPC_E_4C_16GB_256GB", "WINDOWS_365_FRONTLINE_2C_8GB"],
                )

    def test_cloudpc_health_runbook_evaluates_handler_outputs(self):
        runbooks = runner_api.load_all(ROOT)
        rb = runbooks["hosts.cloudpc-health"]

        def clear_handler(request: _FakeRequest) -> _FakeResponse:
            if request.url.endswith("/onPremisesConnections"):
                return _FakeResponse(
                    200,
                    json_data={
                        "value": [{"id": "anc-1", "healthCheckStatus": "passed"}]
                    },
                )
            return _FakeResponse(
                200, json_data={"value": [{"id": "pol-1", "localAdminEnabled": False}]}
            )

        def finding_handler(request: _FakeRequest) -> _FakeResponse:
            if request.url.endswith("/onPremisesConnections"):
                return _FakeResponse(
                    200,
                    json_data={
                        "value": [{"id": "anc-1", "healthCheckStatus": "failed"}]
                    },
                )
            return _FakeResponse(
                200, json_data={"value": [{"id": "pol-1", "localAdminEnabled": True}]}
            )

        async def fetch_pair(handler):
            async with _mock_client(handler) as client:
                ancs = await win365_graph.execute_win365_read_tool(
                    "cloudpc_anc_list",
                    {},
                    token="tok",
                    cloud_env="commercial",
                    client=client,
                )
                pols = await win365_graph.execute_win365_read_tool(
                    "cloudpc_provisioning_policy_list",
                    {},
                    token="tok",
                    cloud_env="commercial",
                    client=client,
                )
            return {
                "ancs": runbook_endpoint.rows_from_tool_text(json.dumps(ancs)),
                "policies": runbook_endpoint.rows_from_tool_text(json.dumps(pols)),
            }

        clear_eval = runner_runbook.evaluate(rb, asyncio.run(fetch_pair(clear_handler)))
        self.assertEqual(clear_eval["outcome"], "clear")
        self.assertEqual(clear_eval["investigate"], [])

        finding_eval = runner_runbook.evaluate(
            rb, asyncio.run(fetch_pair(finding_handler))
        )
        self.assertEqual(finding_eval["outcome"], "finding")
        self.assertEqual(finding_eval["investigate"], ["failedAncChecks"])

    def test_next_link_pagination_and_origin_validation(self):
        pages_seen: list[str] = []

        def paged_handler(request: _FakeRequest) -> _FakeResponse:
            pages_seen.append(request.url)
            if "skiptoken=page2" in request.url:
                return _FakeResponse(
                    200, json_data={"value": [{"id": "cpc-2", "status": "provisioned"}]}
                )
            return _FakeResponse(
                200,
                json_data={
                    "value": [{"id": "cpc-1", "status": "provisioned"}],
                    "@odata.nextLink": "https://graph.microsoft.us/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=page2",
                },
            )

        async def run_paged():
            async with _mock_client(paged_handler) as client:
                return await win365_graph.execute_win365_read_tool(
                    "cloudpc_list", {}, token="tok", cloud_env="usgov", client=client
                )

        res = asyncio.run(run_paged())
        self.assertEqual(res["count"], 2)
        self.assertEqual(len(pages_seen), 2)

        bad_links = [
            "http://graph.microsoft.com/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=2",
            "https://evil.example.com/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=2",
            "https://graph.microsoft.us/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=2",
            "https://user@graph.microsoft.com/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=2",
            "https://graph.microsoft.com:8443/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=2",
        ]
        for bad_link in bad_links:
            with self.subTest(bad_link=bad_link):

                def bad_next_handler(
                    _request: _FakeRequest, link=bad_link
                ) -> _FakeResponse:
                    return _FakeResponse(
                        200,
                        json_data={"value": [{"id": "cpc-1"}], "@odata.nextLink": link},
                    )

                async def run_bad():
                    async with _mock_client(bad_next_handler) as client:
                        return await win365_graph.execute_win365_read_tool(
                            "cloudpc_list",
                            {},
                            token="tok",
                            cloud_env="commercial",
                            client=client,
                        )

                with self.assertRaises(win365_graph.Win365GraphError):
                    asyncio.run(run_bad())

        # Bounded pagination fail-closed when max_pages is exceeded
        def infinite_handler(_request: _FakeRequest) -> _FakeResponse:
            return _FakeResponse(
                200,
                json_data={
                    "value": [{"id": "cpc-1"}],
                    "@odata.nextLink": "https://graph.microsoft.com/beta/deviceManagement/virtualEndpoint/cloudPCs?$skiptoken=loop",
                },
            )

        async def run_loop():
            async with _mock_client(infinite_handler) as client:
                return await win365_graph.execute_win365_read_tool(
                    "cloudpc_list",
                    {},
                    token="tok",
                    cloud_env="commercial",
                    client=client,
                    max_pages=2,
                )

        with self.assertRaises(win365_graph.Win365GraphError):
            asyncio.run(run_loop())

    def test_429_retry_after_int_http_date_and_exhaustion(self):
        # 1. Integer Retry-After (including clamped large value) + fallback exponential backoff
        sleeps: list[float] = []
        attempts = 0

        def throttle_then_ok(_request: _FakeRequest) -> _FakeResponse:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return _FakeResponse(429, headers={"Retry-After": "2"})
            if attempts == 2:
                return _FakeResponse(429, headers={"Retry-After": "120"})
            if attempts == 3:
                return _FakeResponse(429)
            return _FakeResponse(
                200, json_data={"value": [{"id": "cpc-ok", "status": "provisioned"}]}
            )

        async def run_throttled():
            async with _mock_client(throttle_then_ok) as client:
                return await win365_graph.execute_win365_read_tool(
                    "cloudpc_list",
                    {},
                    token="tok",
                    cloud_env="commercial",
                    client=client,
                    sleep_fn=sleeps.append,
                    max_retries=3,
                    max_retry_delay_s=30.0,
                )

        res = asyncio.run(run_throttled())
        self.assertEqual(res["count"], 1)
        self.assertEqual(sleeps, [2.0, 30.0, 4.0])

        # 2. HTTP-date Retry-After
        now_ts = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC).timestamp()
        future_http_date = format_datetime(
            datetime(2026, 12, 28, 12, 0, 11, tzinfo=UTC), usegmt=True
        )
        date_sleeps: list[float] = []
        date_attempts = 0

        def date_throttle(_request: _FakeRequest) -> _FakeResponse:
            nonlocal date_attempts
            date_attempts += 1
            if date_attempts == 1:
                return _FakeResponse(429, headers={"Retry-After": future_http_date})
            return _FakeResponse(200, json_data={"value": []})

        async def run_date_throttled():
            async with _mock_client(date_throttle) as client:
                return await win365_graph.execute_win365_read_tool(
                    "cloudpc_list",
                    {},
                    token="tok",
                    cloud_env="commercial",
                    client=client,
                    sleep_fn=date_sleeps.append,
                    now_fn=lambda: now_ts,
                )

        asyncio.run(run_date_throttled())
        self.assertEqual(date_sleeps, [11.0])

        # 3. Retry exhaustion fails closed
        exhaust_sleeps: list[float] = []

        def always_429(_request: _FakeRequest) -> _FakeResponse:
            return _FakeResponse(429, headers={"Retry-After": "1"})

        async def run_exhaust():
            async with _mock_client(always_429) as client:
                return await win365_graph.execute_win365_read_tool(
                    "cloudpc_list",
                    {},
                    token="tok",
                    cloud_env="commercial",
                    client=client,
                    sleep_fn=exhaust_sleeps.append,
                    max_retries=2,
                )

        with self.assertRaises(win365_graph.Win365GraphError):
            asyncio.run(run_exhaust())
        self.assertEqual(exhaust_sleeps, [1.0, 1.0])

    def test_auth_server_errors_and_malformed_json_fail_closed(self):
        for status_code in (401, 403, 500, 502):
            with self.subTest(status_code=status_code):

                def err_handler(
                    _request: _FakeRequest, code=status_code
                ) -> _FakeResponse:
                    return _FakeResponse(code, json_data={"error": {"code": "Denied"}})

                async def run_err():
                    async with _mock_client(err_handler) as client:
                        return await win365_graph.execute_win365_read_tool(
                            "cloudpc_list",
                            {},
                            token="tok",
                            cloud_env="commercial",
                            client=client,
                        )

                with self.assertRaises(win365_graph.Win365GraphError):
                    asyncio.run(run_err())

        # Malformed JSON & non-object JSON
        for body in (b"not-json{", b"[]"):
            with self.subTest(body=body):

                def bad_json(_request: _FakeRequest, raw=body) -> _FakeResponse:
                    return _FakeResponse(200, content=raw)

                async def run_bad_json():
                    async with _mock_client(bad_json) as client:
                        return await win365_graph.execute_win365_read_tool(
                            "cloudpc_list",
                            {},
                            token="tok",
                            cloud_env="commercial",
                            client=client,
                        )

                with self.assertRaises(win365_graph.Win365GraphError):
                    asyncio.run(run_bad_json())

        # Unknown tool, missing token, unknown cloud_env
        with self.assertRaises(win365_graph.Win365GraphError):
            asyncio.run(
                win365_graph.execute_win365_read_tool("cloudpc_delete", {}, token="tok")
            )
        with self.assertRaises(win365_graph.Win365GraphError):
            asyncio.run(
                win365_graph.execute_win365_read_tool("cloudpc_list", {}, token="")
            )
        with self.assertRaises(win365_graph.Win365GraphError):
            asyncio.run(
                win365_graph.execute_win365_read_tool(
                    "cloudpc_list", {}, token="tok", cloud_env="mars"
                )
            )

    def test_nullable_and_missing_fields_handled_safely(self):
        def sparse_handler(request: _FakeRequest) -> _FakeResponse:
            path = request.url.split("?", 1)[0]
            if path.endswith("/cloudPCs"):
                return _FakeResponse(200, json_data={"value": None})
            if path.endswith("/provisioningPolicies"):
                return _FakeResponse(
                    200,
                    json_data={
                        "value": [{"id": "pol-null", "localAdminEnabled": None}]
                    },
                )
            if path.endswith("/userSettings"):
                return _FakeResponse(
                    200,
                    json_data={
                        "value": [
                            {
                                "id": "us-null",
                                "localAdminEnabled": None,
                                "restorePointSetting": None,
                            },
                            {
                                "id": "us-empty-rps",
                                "restorePointSetting": {"frequencyInHours": None},
                            },
                        ]
                    },
                )
            if path.endswith("/onPremisesConnections"):
                return _FakeResponse(
                    200,
                    json_data={
                        "value": [
                            {
                                "id": "anc-null",
                                "healthCheckStatus": None,
                                "healthCheckStatusDetail": None,
                                "inUse": None,
                            },
                            {
                                "id": "anc-null-checks",
                                "healthCheckStatus": "passed",
                                "healthCheckStatusDetail": {"healthChecks": None},
                            },
                        ]
                    },
                )
            if path.endswith("/subscribedSkus"):
                return _FakeResponse(
                    200,
                    json_data={
                        "value": [
                            {
                                "skuId": "sku-null",
                                "skuPartNumber": "CLOUD_PC_ENTERPRISE_2C",
                                "prepaidUnits": None,
                                "consumedUnits": None,
                                "servicePlans": None,
                            }
                        ]
                    },
                )
            return _FakeResponse(200, json_data={})

        async def run_sparse():
            async with _mock_client(sparse_handler) as client:
                return (
                    await win365_graph.execute_win365_read_tool(
                        "cloudpc_list", {}, token="t", client=client
                    ),
                    await win365_graph.execute_win365_read_tool(
                        "cloudpc_provisioning_policy_list", {}, token="t", client=client
                    ),
                    await win365_graph.execute_win365_read_tool(
                        "cloudpc_user_settings_list", {}, token="t", client=client
                    ),
                    await win365_graph.execute_win365_read_tool(
                        "cloudpc_anc_list", {}, token="t", client=client
                    ),
                    await win365_graph.execute_win365_read_tool(
                        "win365_license_utilization", {}, token="t", client=client
                    ),
                )

        cpc, pol, uset, anc, lic = asyncio.run(run_sparse())
        self.assertEqual(cpc["items"], [])
        self.assertEqual(pol["localAdminEnabled"], 0)
        self.assertEqual(
            (uset["localAdminEnabled"], uset["restorePointEnabled"]), (0, 0)
        )
        self.assertEqual((anc["failedChecks"], anc["inUseCount"]), (0, 0))
        self.assertEqual(
            (
                lic["count"],
                lic["totalEnabled"],
                lic["totalConsumed"],
                lic["totalAvailable"],
            ),
            (1, 0, 0, 0),
        )

    def test_optional_httpx_mock_transport_when_installed(self):
        if httpx is None:
            self.skipTest("httpx not installed in minimal CI environment")

        def transport_handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.method, "GET")
            return httpx.Response(
                200, json={"value": [{"id": "cpc-httpx", "status": "provisioned"}]}
            )

        async def run_httpx():
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(transport_handler)
            ) as client:
                return await win365_graph.execute_win365_read_tool(
                    "cloudpc_list",
                    {},
                    token="tok-httpx",
                    cloud_env="commercial",
                    client=client,
                )

        out = asyncio.run(run_httpx())
        self.assertEqual(out["count"], 1)


class MainAndMcpWiringTests(unittest.TestCase):
    def setUp(self):
        try:
            from test_agent_api_startup import _install_stubs, _restore_stubs
        except ImportError:
            from scripts.tests.test_agent_api_startup import (
                _install_stubs,
                _restore_stubs,
            )

        self._install_stubs = _install_stubs
        self._restore_stubs = _restore_stubs
        self._saved_modules = _install_stubs()
        self._saved_main = sys.modules.pop("main", None)
        env = {
            "AZURE_TENANT_ID": "tenant-test",
            "BLUEPRINT_APP_ID": "blueprint-test",
            "UAMI_CLIENT_ID": "uami-test",
            "MCP_APP_ID": "mcp-test",
            "MCP_URL": "https://mcp.example.invalid",
            "OPERATOR_OID": "operator-oid-1",
            "RUNBOOK_IDENTITY_APP_ID": "runbook-app-1",
            "CLOUD_ENVIRONMENT": "usgov",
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
        self._restore_stubs(self._saved_modules)

    def test_main_dispatches_win365_tools_in_runbook_tool_and_mcp_endpoint(self):
        captured: list[tuple[str, str, str]] = []

        async def fake_agent_token(identity_app_id: str, scope: str) -> str:
            captured.append(("token", identity_app_id, scope))
            return "graph-token-1"

        async def fake_win365_exec(
            name: str, args: dict, *, token: str, cloud_env: str, graph_endpoint: str
        ) -> dict:
            captured.append((name, cloud_env, graph_endpoint))
            self.assertEqual(token, "graph-token-1")
            return {
                "items": [{"id": "cpc-1"}],
                "count": 1,
                "source": f"{graph_endpoint}/v1.0/x",
            }

        with (
            mock.patch.object(
                self.main, "agent_identity_token", side_effect=fake_agent_token
            ),
            mock.patch.object(
                win365_graph, "execute_win365_read_tool", side_effect=fake_win365_exec
            ),
        ):
            out_str = asyncio.run(self.main.runbook_tool("cloudpc_list", {}))
            self.assertEqual(json.loads(out_str)["count"], 1)

            class _FakeRequest:
                def __init__(self, body):
                    self._body = body

                async def json(self):
                    return self._body

            with mock.patch.object(
                self.main,
                "verified_claims",
                return_value={"oid": "operator-oid-1", "scp": "Mcp.Tools.ReadWrite"},
            ):
                resp = asyncio.run(
                    self.main.mcp_endpoint(
                        _FakeRequest(
                            {
                                "jsonrpc": "2.0",
                                "id": 11,
                                "method": "tools/call",
                                "params": {
                                    "name": "win365_license_utilization",
                                    "arguments": {},
                                },
                            }
                        )
                    )
                )
            self.assertEqual(resp.status_code, 200)
            body = resp.body if isinstance(resp.body, dict) else json.loads(resp.body)
            self.assertEqual(body["result"]["content"][0]["json"]["count"], 1)

        self.assertIn(
            ("token", "runbook-app-1", "https://graph.microsoft.us/.default"), captured
        )
        self.assertIn(("cloudpc_list", "usgov", "https://graph.microsoft.us"), captured)
        self.assertIn(
            ("win365_license_utilization", "usgov", "https://graph.microsoft.us"),
            captured,
        )

    def test_mcp_tool_server_fails_closed_on_read_tool_error(self):
        policy = mcp_tool_server.load_mcp_policy(ROOT)
        sre_caller = policy["callers"]["sre-agent"]

        async def failing_tool(_name: str, _args: dict):
            raise win365_graph.Win365GraphError("Graph GET failed with status 403")

        status, body = asyncio.run(
            mcp_tool_server.handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": "cloudpc_list", "arguments": {}},
                },
                caller=sre_caller,
                read_flag=lambda: "run",
                execute_read_tool=failing_tool,
                root=ROOT,
            )
        )
        self.assertEqual(status, 502)
        self.assertIn("Win365GraphError", body["error"]["message"])


if __name__ == "__main__":
    unittest.main()
