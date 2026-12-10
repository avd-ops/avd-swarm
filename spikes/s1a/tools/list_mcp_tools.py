# avd-swarm S1a spike: list the Azure MCP Server's tools. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Q3 evidence: every tool the server exposes, with its read-only and destructive hints.

Runs in Cloud Shell as you, with a delegated token for the MCP server's Entra app (the app
pre-authorizes the Azure CLI). Exits 1 if any tool isn't marked read-only.

    python list_mcp_tools.py --url <CONTAINER_APP_URL> --app-id <MCP app client ID>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


DEFAULT_HTTP_TIMEOUT = 120.0


def cli_token(scope: str) -> str:
    print(f"Getting a token for {scope} from the Azure CLI...", flush=True)
    az = shutil.which("az") or "az"
    result = subprocess.run(
        [az, "account", "get-access-token", "--scope", scope, "--query", "accessToken", "-o", "tsv"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        sys.exit(f"az account get-access-token failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout.strip()


def _is_transient_mcp_error(exc: BaseException) -> bool:
    if isinstance(exc, BaseExceptionGroup):
        return bool(exc.exceptions) and all(_is_transient_mcp_error(sub) for sub in exc.exceptions)
    transient_types = tuple(
        cls for cls in (
            TimeoutError,
            getattr(httpx, "TimeoutException", None),
            getattr(httpx, "ConnectError", None),
            getattr(httpx, "RemoteProtocolError", None),
        )
        if isinstance(cls, type)
    )
    if transient_types and isinstance(exc, transient_types):
        return True
    response = getattr(exc, "response", None)
    status_code = getattr(response, "status_code", None)
    return isinstance(status_code, int) and status_code in (429, 502, 503, 504)


async def list_tools(url: str, token: str, timeout: float = DEFAULT_HTTP_TIMEOUT) -> list[dict]:
    print(f"Listing tools at {url}...", flush=True)
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=timeout) as http_client:
        async with streamable_http_client(url, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = []
                cursor = None
                while True:  # page until the server stops returning a cursor (lesson 0008)
                    page = await session.list_tools(cursor=cursor) if cursor else await session.list_tools()
                    for tool in page.tools:
                        hints = tool.annotations
                        read_only = getattr(hints, "read_only_hint", None)
                        if read_only is None:
                            read_only = getattr(hints, "readOnlyHint", None)
                        destructive = getattr(hints, "destructive_hint", None)
                        if destructive is None:
                            destructive = getattr(hints, "destructiveHint", None)
                        tools.append({
                            "name": tool.name,
                            "readOnly": read_only,
                            "destructive": destructive,
                        })
                    cursor = getattr(page, "next_cursor", None)
                    if cursor is None:
                        cursor = getattr(page, "nextCursor", None)
                    if not cursor or not page.tools:
                        return tools


async def list_tools_with_retry(
    url: str,
    token: str,
    *,
    max_attempts: int = 3,
    retry_delay: float = 10.0,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    sleep=asyncio.sleep,
) -> list[dict]:
    for attempt in range(1, max_attempts + 1):
        try:
            return await list_tools(url, token, timeout=timeout)
        except Exception as exc:
            if attempt >= max_attempts or not _is_transient_mcp_error(exc):
                raise
            print(
                f"MCP Container App cold-start/transient error (attempt {attempt}/{max_attempts}), retrying in {retry_delay:.0f}s...",
                file=sys.stderr,
                flush=True,
            )
            await sleep(retry_delay)
    raise RuntimeError("unreachable")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True, help="The MCP endpoint, the Container App URL")
    parser.add_argument("--app-id", required=True, help="Client ID of the MCP server's Entra app")
    args = parser.parse_args()

    token = cli_token(f"api://{args.app_id}/Mcp.Tools.ReadWrite")
    tools = asyncio.run(list_tools_with_retry(args.url.rstrip("/"), token))
    for tool in tools:
        print(f"{tool['name']:<60} readOnly={tool['readOnly']} destructive={tool['destructive']}")
    print(json.dumps({"step": "list-mcp-tools", "count": len(tools), "tools": tools}))
    not_read_only = [t["name"] for t in tools if t["readOnly"] is not True]
    if not_read_only:
        print(f"RESULT Q3 FAIL: {len(not_read_only)} tool(s) not marked read-only: {', '.join(not_read_only)}")
        sys.exit(1)
    print(f"RESULT Q3 PASS: {len(tools)} tools, all marked read-only")


if __name__ == "__main__":
    main()
