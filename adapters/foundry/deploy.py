# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Offline-testable P1 hardened Foundry hosted-agent deployer (stdlib only).

Implements runtime env guards from Azure/agent-landing-zone (OTEL IMDS/statsbeat crash fixes,
content-recording contract, reserved env var bans, quoted string cpu/memory), Invocations v1.0.0
protocol pinning, exact-FQDN HTTPS:443 egress validation, immutable sha256 image digest pinning,
idle_timeout_seconds=120, and fail-closed Prompt Shields + spend-cap checks.

Usage:
    python3 adapters/foundry/deploy.py --dry-run --specialist hosts ...
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from egress import validate_egress_rules, validate_fqdn, validate_image_digest_ref  # noqa: E402

ALLOWED_SPECIALISTS: tuple[str, ...] = ("hosts", "cost")
ALLOWED_CPU: tuple[str, ...] = ("0.25", "0.5", "1", "2")
ALLOWED_MEMORY: tuple[str, ...] = ("0.5Gi", "1Gi", "2Gi", "4Gi")

REQUIRED_RUNTIME_ENV: dict[str, str] = {
    "OTEL_EXPERIMENTAL_RESOURCE_DETECTORS": "",
    "APPLICATIONINSIGHTS_STATSBEAT_DISABLED_ALL": "true",
    "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "false",
}

FORBIDDEN_ENV_EXACT: frozenset[str] = frozenset(
    {
        "AZURE_TRACING_GEN_AI_CONTENT_RECORDING_ENABLED",
        "OTEL_INSTRUMENTATION_GENAI_CONTENT_RECORDING_ENABLED",
        "APPLICATIONINSIGHTS_CONNECTION_STRING",
    }
)
FORBIDDEN_ENV_PREFIXES: tuple[str, ...] = ("FOUNDRY_", "AGENT_")

PROJECT_ENDPOINT_ENV_VAR = "AVDSWARM_PROJECT_ENDPOINT"
REQUIRED_PROTOCOL = "invocations"
REQUIRED_PROTOCOL_VERSION = "1.0.0"
REQUIRED_IDLE_TIMEOUT_SECONDS = 120
MAX_DAILY_SPEND_CAP_USD = 5.0
DEFAULT_DAILY_SPEND_CAP_USD = "3.00"
PRICED_OPENAI_MODELS: frozenset[str] = frozenset({"gpt-4.1-mini", "gpt-4.1-nano", "gpt-4o-mini"})

UUID_RE = re.compile(r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
RG_NAME_RE = re.compile(r"\A[A-Za-z0-9._()-]{1,90}\Z")
SPEND_RUN_RE = re.compile(r"\A[A-Za-z0-9._-]{3,80}\Z")

STANDING_METER_WARNING = (
    "Standing meters apply while deployed: ACR Basic (~$5.07/mo + $0.10/GB/mo Data Stored + "
    "$0.0001/s Task vCPU) and OTLP Application Insights -> Log Analytics ingestion ($2.76/GB above "
    "5 GB/mo shared billing-account grant; OTEL env vars do NOT disable OTLP export — cap "
    "workspaceCapping.dailyQuotaGb <= 0.05/day or 0.5/day). Hosted-agent compute bills allocated "
    "vCPU/memory including idle time up to idle_timeout_seconds=120 unless reaped."
)


def _validate_https_url(url: Any, field_name: str) -> str:
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise ValueError(f"{field_name} must be a non-empty URL string without whitespace.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(f"{field_name} must be an https:// URL with an exact hostname and no userinfo.")
    if parsed.port not in (None, 443):
        raise ValueError(f"{field_name} must use port 443.")
    validate_fqdn(parsed.hostname)
    return url


def _validate_spend_cap(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("TOKEN_SPEND_CAP_USD must be a non-empty decimal string.")
    try:
        amount = float(value)
    except ValueError as exc:
        raise ValueError(f"TOKEN_SPEND_CAP_USD is not a valid number: {value!r}") from exc
    if not math.isfinite(amount) or amount <= 0 or amount > MAX_DAILY_SPEND_CAP_USD:
        raise ValueError(
            f"TOKEN_SPEND_CAP_USD must be finite and in (0, {MAX_DAILY_SPEND_CAP_USD:.2f}], got {value!r}."
        )
    return f"{amount:.2f}"


def validate_env_vars(env: dict[str, str], *, dry_run: bool = False) -> dict[str, str]:
    """Validate runtime env vars against IMDS/statsbeat, content-capture, and reserved-key rules."""
    if not isinstance(env, dict):
        raise ValueError("environment_variables must be a mapping.")
    checked: dict[str, str] = {}
    for key, val in env.items():
        if not isinstance(key, str) or not key:
            raise ValueError(f"Environment variable name must be a non-empty string, got {key!r}.")
        if not isinstance(val, str):
            raise ValueError(f"Environment variable {key!r} value must be a string, got {type(val).__name__}.")
        upper = key.upper()
        if upper in FORBIDDEN_ENV_EXACT:
            raise ValueError(f"Forbidden environment variable {key!r} must not be set on Foundry hosted agents.")
        if any(upper.startswith(prefix) for prefix in FORBIDDEN_ENV_PREFIXES):
            raise ValueError(
                f"Reserved environment variable {key!r} starts with forbidden prefix {FORBIDDEN_ENV_PREFIXES}."
            )
        checked[key] = val

    for req_key, req_val in REQUIRED_RUNTIME_ENV.items():
        if req_key not in checked:
            raise ValueError(f"Missing required runtime environment variable {req_key!r}.")
        if checked[req_key] != req_val:
            raise ValueError(f"Required environment variable {req_key!r} must be {req_val!r}, got {checked[req_key]!r}.")

    if checked.get("ADAPTER_FOUNDRY_ENABLED") != "true":
        raise ValueError("ADAPTER_FOUNDRY_ENABLED must be 'true'.")
    if checked.get("PROMPT_SHIELDS_MODE") != "enforce":
        raise ValueError("PROMPT_SHIELDS_MODE must be 'enforce' (never 'observe' or unset).")
    if checked.get("MODEL_PRICES_FILE") != "governance/model-prices.yml":
        raise ValueError("MODEL_PRICES_FILE must be 'governance/model-prices.yml'.")
    if checked.get("GATEWAY_CONFIG_FILE") != "governance/gateway.yml":
        raise ValueError("GATEWAY_CONFIG_FILE must be 'governance/gateway.yml'.")

    _validate_https_url(checked.get(PROJECT_ENDPOINT_ENV_VAR), PROJECT_ENDPOINT_ENV_VAR)
    _validate_https_url(checked.get("CONTENT_SAFETY_ENDPOINT"), "CONTENT_SAFETY_ENDPOINT")
    _validate_spend_cap(checked.get("TOKEN_SPEND_CAP_USD"))

    if not dry_run:
        if "SKIP_KILL_SWITCH_CHECK" in checked and checked["SKIP_KILL_SWITCH_CHECK"].strip():
            raise ValueError("SKIP_KILL_SWITCH_CHECK is forbidden outside --dry-run.")
        sub = checked.get("SWARM_SUBSCRIPTION", "")
        rg = checked.get("SWARM_RESOURCE_GROUP", "")
        if not UUID_RE.fullmatch(sub):
            raise ValueError("SWARM_SUBSCRIPTION must be a valid UUID outside --dry-run.")
        if not RG_NAME_RE.fullmatch(rg):
            raise ValueError("SWARM_RESOURCE_GROUP must be a valid resource group name outside --dry-run.")

    return checked


def build_hosted_agent_definition(
    *,
    specialist: str,
    image: str,
    project_endpoint: str,
    content_safety_endpoint: str,
    mcp_url: str,
    egress_rules: list[dict[str, Any]],
    cpu: str = "0.5",
    memory: str = "1Gi",
    idle_timeout_seconds: int = REQUIRED_IDLE_TIMEOUT_SECONDS,
    protocol: str = REQUIRED_PROTOCOL,
    protocol_version: str = REQUIRED_PROTOCOL_VERSION,
    model_family: str = "openai",
    model_deployment: str = "gpt-4.1-mini",
    prompt_shields_mode: str = "enforce",
    token_spend_cap_usd: str = DEFAULT_DAILY_SPEND_CAP_USD,
    swarm_subscription: str = "",
    swarm_resource_group: str = "",
    spend_run_id: str = "",
    extra_env: dict[str, str] | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Build and strictly validate a P1 Foundry hosted-agent deployment payload."""
    if specialist not in ALLOWED_SPECIALISTS:
        raise ValueError(f"specialist must be one of {ALLOWED_SPECIALISTS}, got {specialist!r}.")
    validated_image = validate_image_digest_ref(image)

    if not isinstance(cpu, str) or cpu not in ALLOWED_CPU:
        raise ValueError(f"cpu must be a quoted string in {ALLOWED_CPU}, got {cpu!r} ({type(cpu).__name__}).")
    if not isinstance(memory, str) or memory not in ALLOWED_MEMORY:
        raise ValueError(f"memory must be a quoted string in {ALLOWED_MEMORY}, got {memory!r} ({type(memory).__name__}).")
    if isinstance(idle_timeout_seconds, bool) or idle_timeout_seconds != REQUIRED_IDLE_TIMEOUT_SECONDS:
        raise ValueError(f"idle_timeout_seconds must be exactly {REQUIRED_IDLE_TIMEOUT_SECONDS} (F7).")
    if protocol != REQUIRED_PROTOCOL or protocol_version != REQUIRED_PROTOCOL_VERSION:
        raise ValueError(
            f"FR9: only protocol {REQUIRED_PROTOCOL!r} version {REQUIRED_PROTOCOL_VERSION!r} is permitted."
        )

    if model_family == "anthropic":
        raise ValueError(
            "F2/Q2: Foundry Claude lacks verified CCU pricing and outer spend cap; "
            "use model_family='openai' with a priced model (gpt-4.1-mini) for P1."
        )
    if model_family != "openai":
        raise ValueError(f"Unsupported model_family {model_family!r}; expected 'openai'.")
    if model_deployment not in PRICED_OPENAI_MODELS:
        raise ValueError(f"Unpriced OpenAI model {model_deployment!r}; allowed: {sorted(PRICED_OPENAI_MODELS)}.")

    validated_project_url = _validate_https_url(project_endpoint, "project_endpoint")
    validated_cs_url = _validate_https_url(content_safety_endpoint, "content_safety_endpoint")
    validated_mcp_url = _validate_https_url(mcp_url, "mcp_url")
    validated_egress = validate_egress_rules(egress_rules)
    if len(validated_egress) < 2:
        raise ValueError("egress_rules must declare at least the tool-layer and model-endpoint destinations.")
    allowed_hosts = {r["fqdn"] for r in validated_egress}
    for required_host in (
        (urlparse(validated_mcp_url).hostname or "").lower(),
        (urlparse(validated_project_url).hostname or "").lower(),
    ):
        if required_host not in allowed_hosts:
            raise ValueError(f"egress_rules is missing required destination host {required_host!r}.")

    if not dry_run and (not isinstance(spend_run_id, str) or not SPEND_RUN_RE.fullmatch(spend_run_id)):
        raise ValueError("spend_run_id is required outside --dry-run (e.g. a valid spend_guard run ID).")

    env_vars: dict[str, str] = {
        **REQUIRED_RUNTIME_ENV,
        "ADAPTER_FOUNDRY_ENABLED": "true",
        "MODEL_FAMILY": model_family,
        "MODEL_DEPLOYMENT": model_deployment,
        PROJECT_ENDPOINT_ENV_VAR: validated_project_url,
        "CONTENT_SAFETY_ENDPOINT": validated_cs_url,
        "MCP_URL": validated_mcp_url,
        "PROMPT_SHIELDS_MODE": prompt_shields_mode,
        "TOKEN_SPEND_CAP_USD": token_spend_cap_usd,
        "MODEL_PRICES_FILE": "governance/model-prices.yml",
        "GATEWAY_CONFIG_FILE": "governance/gateway.yml",
    }
    if swarm_subscription:
        env_vars["SWARM_SUBSCRIPTION"] = swarm_subscription
    if swarm_resource_group:
        env_vars["SWARM_RESOURCE_GROUP"] = swarm_resource_group
    if extra_env:
        for k, v in extra_env.items():
            if k in env_vars and env_vars[k] != v:
                raise ValueError(f"extra_env must not override controlled variable {k!r}.")
            env_vars[k] = v

    checked_env = validate_env_vars(env_vars, dry_run=dry_run)

    return {
        "agentName": f"avdswarm-{specialist}",
        "specialist": specialist,
        "spendRunId": spend_run_id or None,
        "standingMeterWarning": STANDING_METER_WARNING,
        "definition": {
            "image": validated_image,
            "cpu": cpu,
            "memory": memory,
            "idle_timeout_seconds": REQUIRED_IDLE_TIMEOUT_SECONDS,
            "protocol_versions": [{"protocol": REQUIRED_PROTOCOL, "version": REQUIRED_PROTOCOL_VERSION}],
            "environment_variables": checked_env,
            "egress": {
                "mode": "Enforced",
                "defaultAction": "Deny",
                "allowedDestinations": validated_egress,
            },
        },
    }


def deploy_hosted_agent(payload: dict[str, Any], *, client: Any = None, dry_run: bool = True) -> dict[str, Any]:
    """Validate and optionally submit a hosted-agent payload via an injectable Foundry client."""
    definition = payload.get("definition")
    if not isinstance(definition, dict):
        raise ValueError("payload.definition must be a mapping.")
    if "code_configuration" in definition:
        raise ValueError("remote_build / code_configuration uploads are forbidden; use an immutable sha256 image.")
    validate_image_digest_ref(definition.get("image"))
    validate_env_vars(definition.get("environment_variables", {}), dry_run=dry_run)

    if dry_run:
        return {"mode": "dry-run", "validated": True, "payload": payload}
    if not payload.get("spendRunId"):
        raise ValueError("spendRunId is required for non-dry-run deployments.")
    if client is None:
        raise RuntimeError("No Foundry client supplied. Use --dry-run offline or inject a verified client.")
    result = client.create_hosted_agent(payload["agentName"], definition)
    return {"mode": "applied", "agentName": payload["agentName"], "result": result}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Validate and build a P1 hardened Foundry hosted-agent payload.")
    parser.add_argument("--specialist", required=True, choices=ALLOWED_SPECIALISTS)
    parser.add_argument("--image", required=True, help="Immutable <registry>/<repo>@sha256:<64-hex> image reference.")
    parser.add_argument("--project-endpoint", required=True)
    parser.add_argument("--content-safety-endpoint", required=True)
    parser.add_argument("--mcp-url", required=True)
    parser.add_argument("--egress-json", required=True, help="JSON list of {fqdn, protocol, port, purpose} objects.")
    parser.add_argument("--cpu", default="0.5")
    parser.add_argument("--memory", default="1Gi")
    parser.add_argument("--model-family", default="openai")
    parser.add_argument("--model-deployment", default="gpt-4.1-mini")
    parser.add_argument("--prompt-shields-mode", default="enforce")
    parser.add_argument("--token-spend-cap", default=DEFAULT_DAILY_SPEND_CAP_USD)
    parser.add_argument("--swarm-subscription", default="")
    parser.add_argument("--swarm-resource-group", default="")
    parser.add_argument("--spend-run-id", default="")
    parser.add_argument("--dry-run", action="store_true", help="Emit validated JSON plan without calling Azure.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        egress_rules = json.loads(args.egress_json)
        payload = build_hosted_agent_definition(
            specialist=args.specialist,
            image=args.image,
            project_endpoint=args.project_endpoint,
            content_safety_endpoint=args.content_safety_endpoint,
            mcp_url=args.mcp_url,
            egress_rules=egress_rules,
            cpu=args.cpu,
            memory=args.memory,
            model_family=args.model_family,
            model_deployment=args.model_deployment,
            prompt_shields_mode=args.prompt_shields_mode,
            token_spend_cap_usd=args.token_spend_cap,
            swarm_subscription=args.swarm_subscription,
            swarm_resource_group=args.swarm_resource_group,
            spend_run_id=args.spend_run_id,
            dry_run=args.dry_run,
        )
        output = deploy_hosted_agent(payload, dry_run=args.dry_run)
    except (ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
