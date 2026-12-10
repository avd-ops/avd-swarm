# avd-swarm S1a spike: Q1, call each Foundry deployment once with an Entra token (no key).
# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Q1 evidence: each deployment answers a test prompt through Foundry with an Entra token (no key).

OpenAI-in-Foundry (default):
    python test_models.py --project-endpoint <url> --deployment gpt-4.1-nano --deployment gpt-4.1-mini

Claude-in-Foundry:
    python test_models.py --resource <foundry account name> --deployment claude-opus-5-5 --deployment claude-haiku-5-5
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from azure.identity import AzureCliCredential, get_bearer_token_provider


def test_openai_deployments(project_endpoint: str, deployments: list[str]) -> bool:
    from azure.ai.projects import AIProjectClient
    from openai import APIStatusError

    project = AIProjectClient(endpoint=project_endpoint, credential=AzureCliCredential(), allow_preview=True)
    client = project.get_openai_client()
    failed = False
    for deployment in deployments:
        print(f"Calling {deployment}...", flush=True)
        response = None
        for attempt in range(1, 9):
            try:
                response = client.responses.create(
                    model=deployment,
                    max_output_tokens=256,
                    input="Reply with one short sentence: which model are you?",
                )
                break
            except APIStatusError as error:
                body = error.response.text if error.response is not None else ""
                if error.status_code == 404 and "Project not found" in body and attempt < 8:
                    print(f"Foundry project not propagated yet (404, attempt {attempt}/8); retrying in 15s...", flush=True)
                    time.sleep(15)
                    continue
                failed = True
                headers = error.response.headers if error.response is not None else {}
                print(json.dumps({
                    "step": "test-model",
                    "deployment": deployment,
                    "status": error.status_code,
                    "body": body,
                    "requestId": headers.get("x-request-id") or headers.get("apim-request-id"),
                }))
                break
        if response is None:
            continue
        usage = response.usage
        print(json.dumps({
            "step": "test-model",
            "deployment": deployment,
            "status": response.status,
            "inputTokens": getattr(usage, "input_tokens", None),
            "outputTokens": getattr(usage, "output_tokens", None),
            "text": response.output_text or "",
        }))
    return failed


def test_anthropic_deployments(resource: str, deployments: list[str]) -> bool:
    from anthropic import APIStatusError, AnthropicFoundry

    token_provider = get_bearer_token_provider(AzureCliCredential(), "https://ai.azure.com/.default")
    client = AnthropicFoundry(resource=resource, azure_ad_token_provider=token_provider)
    failed = False
    for deployment in deployments:
        print(f"Calling {deployment}...", flush=True)
        try:
            message = client.messages.create(
                model=deployment,
                max_tokens=256,
                messages=[{"role": "user", "content": "Reply with one short sentence: which model are you?"}],
            )
        except APIStatusError as error:
            failed = True
            print(json.dumps({
                "step": "test-model",
                "deployment": deployment,
                "status": error.status_code,
                "body": error.response.text,
                "requestId": error.response.headers.get("request-id"),
            }))
            continue
        text = "".join(block.text for block in message.content if block.type == "text")
        print(json.dumps({
            "step": "test-model",
            "deployment": deployment,
            "stopReason": message.stop_reason,
            "inputTokens": message.usage.input_tokens,
            "outputTokens": message.usage.output_tokens,
            "text": text,
        }))
    return failed


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-endpoint", default="", help="Foundry project endpoint (for OpenAI-in-Foundry models)")
    parser.add_argument("--resource", default="", help="Foundry account name (for Claude-in-Foundry models)")
    parser.add_argument("--deployment", action="append", required=True)
    args = parser.parse_args()

    if not args.project_endpoint and not args.resource:
        parser.error("Give --project-endpoint (OpenAI-in-Foundry) or --resource (Claude-in-Foundry)")

    if args.project_endpoint:
        failed = test_openai_deployments(args.project_endpoint, args.deployment)
    else:
        failed = test_anthropic_deployments(args.resource, args.deployment)

    print("RESULT Q1 FAIL" if failed else "RESULT Q1 PASS: every deployment answered with an Entra token")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
