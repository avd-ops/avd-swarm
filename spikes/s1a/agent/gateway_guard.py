# avd-swarm S1a hosted agent gateway guard. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""ADR-0009 controls for the optional Foundry hosted-agent adapter (`adapters/foundry`).

Enforces:
1. Off by default (`ADAPTER_FOUNDRY_ENABLED` must be truthy).
2. Kill-switch flag check (`avd_gateway.flag`) before every turn and model call; fails closed
   at `halt-agents`, `halt-all`, or when the flag is unreadable/missing.
3. Provider allowlist (`avd_gateway.providers.usable`) and spend cap (`avd_gateway.meter.Meter`)
   against `governance/model-prices.yml` (`azure-openai` for OpenAI-in-Foundry, `foundry` for Claude).
4. Optional Prompt Shields scan (`avd_gateway.shield.Shield`) when `CONTENT_SAFETY_ENDPOINT` is set.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def _repo_root(here: Path) -> Path | None:
    """Returns the repo root when running from spikes/s1a/agent/, or None in a flat container."""
    return here.parents[2] if len(here.parents) > 2 else None


_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _repo_root(_HERE)
_REPO_GATEWAY = (_REPO_ROOT / "gateway") if _REPO_ROOT is not None else None
if (_HERE / "avd_gateway").is_dir() and str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
elif _REPO_GATEWAY is not None and _REPO_GATEWAY.is_dir() and str(_REPO_GATEWAY) not in sys.path:
    sys.path.insert(0, str(_REPO_GATEWAY))

from avd_gateway import flag as flags
from avd_gateway.meter import Meter, SpendRefused, estimate_input_tokens
from avd_gateway.prices import PriceBook
from avd_gateway.providers import usable
from avd_gateway.shield import (
    DEFAULT_F0_DAILY_LIMIT,
    F0MonthlyBudget,
    Shield,
    ShieldAuthError,
    ShieldQuotaExhausted,
)
from avd_gateway.shield import (
    MODES as SHIELD_MODES,
)
from avd_gateway.shield import (
    SCOPE as CONTENT_SAFETY_SCOPE,
)

TRUTHY = frozenset({"1", "true", "yes", "on"})
MODEL_FAMILIES = ("openai", "anthropic")
PROVIDER_BY_FAMILY = {
    "openai": "azure-openai",
    "anthropic": "foundry",
}


def is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in TRUTHY


def resolve_model_family(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    family = (env.get("MODEL_FAMILY") or "openai").strip().lower()
    if family not in MODEL_FAMILIES:
        raise ValueError(f"MODEL_FAMILY must be one of {MODEL_FAMILIES}, not {family!r}")
    return family


def _governance_file(env_var: str, filename: str, environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    explicit = (env.get(env_var) or "").strip()
    if explicit:
        candidate = Path(explicit)
        if candidate.is_file() or candidate.is_absolute():
            return candidate
        for base in (_HERE, _REPO_ROOT):
            if base is not None and (base / candidate).is_file():
                return base / candidate
        return candidate
    bundled = _HERE / "governance" / filename
    if bundled.is_file() or _REPO_ROOT is None:
        return bundled
    return _REPO_ROOT / "governance" / filename


def default_prices_path(environ: Mapping[str, str] | None = None) -> Path:
    return _governance_file("MODEL_PRICES_FILE", "model-prices.yml", environ)


def _default_refusals(environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    cfg_path = _governance_file("GATEWAY_CONFIG_FILE", "gateway.yml", environ)
    if cfg_path.is_file():
        import yaml

        data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        return flags.refusals(data)
    return flags.REQUIRED_REFUSALS


def _arm_get_json_factory(cloud: str):
    import httpx
    from azure.identity import DefaultAzureCredential

    scope = f"{flags.arm_endpoint(cloud)}/.default"
    cred = DefaultAzureCredential()

    def get_json(url: str) -> dict:
        token = cred.get_token(scope).token
        resp = httpx.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=15)
        resp.raise_for_status()
        return resp.json()

    return get_json


def _content_safety_post(url: str, headers: dict, body: dict) -> Any:
    import httpx

    async def _post() -> dict:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(url, headers=headers, json=body)
            if resp.status_code == 429:
                raise ShieldQuotaExhausted("Content Safety HTTP 429 (F0 quota/rate exhausted)")
            if resp.status_code == 403:
                raise ShieldAuthError("Content Safety HTTP 403 (authentication/RBAC failure)")
            if resp.status_code != 200:
                raise RuntimeError(f"Content Safety HTTP {resp.status_code}")
            return resp.json()

    return _post()


def _content_safety_token_provider():
    from azure.identity.aio import DefaultAzureCredential

    cred = DefaultAzureCredential()

    async def _token() -> str:
        return (await cred.get_token(CONTENT_SAFETY_SCOPE)).token

    return _token


def extract_usage_dict(result: Any, fallback_input_tokens: int) -> dict[str, int]:
    """Extracts gateway-compatible token counts from a ChatResponse, falling back conservatively."""
    usage_obj = getattr(result, "usage_details", None) or getattr(result, "usage", None)
    if usage_obj is None:
        return {"input_tokens": fallback_input_tokens, "output_tokens": 0}
    if isinstance(usage_obj, dict):
        inp = usage_obj.get("input_token_count", usage_obj.get("input_tokens", fallback_input_tokens))
        out = usage_obj.get("output_token_count", usage_obj.get("output_tokens", 0))
        cached = usage_obj.get("cached_input_tokens", usage_obj.get("cache_read_input_tokens", 0))
    else:
        inp = getattr(usage_obj, "input_token_count", getattr(usage_obj, "input_tokens", fallback_input_tokens))
        out = getattr(usage_obj, "output_token_count", getattr(usage_obj, "output_tokens", 0))
        cached = getattr(usage_obj, "cached_input_tokens", getattr(usage_obj, "cache_read_input_tokens", 0))
    return {
        "input_tokens": int(inp or 0),
        "output_tokens": int(out or 0),
        "cache_read_input_tokens": int(cached or 0),
        "cache_creation_input_tokens": 0,
    }


@dataclass
class FoundryGatewayGuard:
    adapter_enabled: bool
    model_family: str
    provider_name: str
    meter: Meter
    refuse_at: tuple[str, ...]
    flag_reader: flags.FlagReader | None = None
    require_flag: bool = True
    shield: Shield | None = None

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        flag_reader: flags.FlagReader | None = None,
        shield: Shield | None = None,
    ) -> FoundryGatewayGuard:
        env = os.environ if environ is None else environ
        family = resolve_model_family(env)
        provider = PROVIDER_BY_FAMILY[family]
        prices = PriceBook.load(default_prices_path(env))
        cap_usd = float(env.get("TOKEN_SPEND_CAP_USD") or "5")
        meter = Meter(cap_usd=cap_usd, prices=prices, provider=provider)
        refuse_at = _default_refusals(env)

        skip_flag = is_truthy(env.get("SKIP_KILL_SWITCH_CHECK"))
        reader = flag_reader
        if reader is None and not skip_flag:
            sub = (env.get("SWARM_SUBSCRIPTION") or "").strip()
            rg = (env.get("SWARM_RESOURCE_GROUP") or "").strip()
            if sub and rg:
                cloud = (env.get("CLOUD_ENVIRONMENT") or "commercial").strip().lower()
                tag = (env.get("SWITCH_TAG") or "avd-swarm-switch").strip()
                reader = flags.arm_flag_reader(_arm_get_json_factory(cloud), sub, rg, tag, cloud=cloud)

        cs_mode = (env.get("PROMPT_SHIELDS_MODE") or "observe").strip().lower()
        if cs_mode not in SHIELD_MODES:
            raise ValueError(f"PROMPT_SHIELDS_MODE must be one of {SHIELD_MODES}, not {cs_mode!r}")
        cs_endpoint = (env.get("CONTENT_SAFETY_ENDPOINT") or "").strip()
        f0_daily = int(env.get("F0_DAILY_LIMIT") or DEFAULT_F0_DAILY_LIMIT)
        active_shield = shield or Shield(
            endpoint=cs_endpoint,
            token=_content_safety_token_provider() if cs_endpoint else (lambda: _empty_token()),
            post=_content_safety_post,
            mode=cs_mode,
            budget=F0MonthlyBudget(daily_limit=f0_daily) if cs_endpoint else None,
        )
        return cls(
            adapter_enabled=is_truthy(env.get("ADAPTER_FOUNDRY_ENABLED")),
            model_family=family,
            provider_name=provider,
            meter=meter,
            refuse_at=refuse_at,
            flag_reader=reader,
            require_flag=not skip_flag,
            shield=active_shield,
        )

    def check_access(self) -> str:
        """Enforces off-by-default adapter toggle and fail-closed kill-switch position."""
        if not self.adapter_enabled:
            raise SpendRefused("foundry adapter is off by default (set ADAPTER_FOUNDRY_ENABLED=true to enable)")
        if self.flag_reader is not None:
            return flags.check(self.flag_reader, self.refuse_at)
        if self.require_flag:
            raise SpendRefused("kill switch flag is not configured (set SWARM_SUBSCRIPTION and SWARM_RESOURCE_GROUP)")
        return "spike-no-switch"

    def reserve_call(self, model: str, input_chars: int, max_tokens: int) -> tuple[int, int]:
        """Checks kill switch, adapter provider, and worst-case spend cap before a model call."""
        self.check_access()
        usable(self.provider_name, model, {"foundry"})
        est_input = estimate_input_tokens(max(1, input_chars))
        reservation = self.meter.reserve(model, est_input, max_tokens)
        return reservation, est_input

    def book_call(self, reservation: int, model: str, result: Any, est_input: int) -> float:
        usage = extract_usage_dict(result, est_input)
        return self.meter.book(reservation, model, usage)

    def release_call(self, reservation: int) -> None:
        self.meter.release(reservation)

    async def before_turn(self, text: str, models: tuple[str, ...]) -> None:
        """Runs pre-turn adapter, kill-switch, price, and Prompt Shields checks."""
        self.check_access()
        if self.meter.stopped:
            raise SpendRefused(f"stopped: {self.meter.stopped}")
        for model in models:
            usable(self.provider_name, model, {"foundry"})
            if not self.meter.prices.has(self.provider_name, model):
                raise SpendRefused(f"no price for {self.provider_name}/{model}")
        if self.shield is not None and self.shield.on:
            await self.shield.scan_prompt(text, "coordinator")


async def _empty_token() -> str:
    return ""


def serialize_messages_chars(messages: Any) -> int:
    try:
        return len(json.dumps([str(m) for m in (messages or [])]))
    except Exception:
        return 1024
