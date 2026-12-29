# avd-swarm gateway: pinned model prices. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Prices from governance/model-prices.yml, never from code (spend.md section 3.7 item 2).

A model with no row is refused. A row is looked up by provider and model ID, so the same model served
by two providers (Anthropic's API, Claude in Foundry) is priced by whoever serves the call.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
import re
from typing import Callable

FIELDS = ("input", "output", "cacheRead", "cacheWrite")
DEFAULT_TTL_DAYS = 30
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _utc_today() -> date:
    return datetime.now(timezone.utc).date()


def _parse_read_date(raw: object) -> date | None:
    if raw is None or isinstance(raw, (bool, datetime)):
        return None
    if isinstance(raw, date):
        return raw
    if isinstance(raw, str) and _ISO_DATE_RE.fullmatch(raw):
        try:
            return date.fromisoformat(raw)
        except ValueError:
            return None
    return None


class SpendRefused(Exception):
    """A model call the gateway won't allow: stopped, over a cap, an unknown caller or an unpriced model."""


class PriceExpiredError(SpendRefused):
    """A provider's price read date is missing, malformed, in the future (>1 day), or past its TTL."""


@dataclass(frozen=True)
class Row:
    input: float
    output: float
    cache_read: float
    cache_write: float

    def as_tuple(self) -> tuple[float, float, float, float]:
        return (self.input, self.output, self.cache_read, self.cache_write)


@dataclass(frozen=True)
class Price:
    base: Row
    long_threshold: int | None = None
    long: Row | None = None

    def row_for(self, prompt_tokens: int) -> Row:
        if self.long and prompt_tokens > self.long_threshold:
            return self.long
        return self.base


def _row(data: dict, where: str) -> Row:
    values = []
    for name in FIELDS:
        value = data.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ValueError(f"{where}: {name} must be a price of zero or more")
        values.append(float(value))
    return Row(*values)


class PriceBook:
    """Prices per (provider, model). Build it with load() or from_dict()."""

    def __init__(
        self,
        prices: dict[tuple[str, str], Price],
        *,
        read_dates: dict[str, date | None] | None = None,
        ttl_days: int = DEFAULT_TTL_DAYS,
        clock: Callable[[], date] | None = None,
    ):
        if isinstance(ttl_days, bool) or not isinstance(ttl_days, int) or ttl_days <= 0:
            raise ValueError("ttl_days must be a positive integer")
        self._prices = dict(prices)
        self._read_dates: dict[str, date | None] = dict(read_dates or {})
        self.ttl_days = ttl_days
        self._clock: Callable[[], date] = clock if clock is not None else _utc_today

    @classmethod
    def from_dict(
        cls,
        data: dict,
        *,
        ttl_days: int = DEFAULT_TTL_DAYS,
        clock: Callable[[], date] | None = None,
    ) -> "PriceBook":
        if data.get("currency") != "USD" or data.get("unit") != "per-million-tokens":
            raise ValueError("model prices must be USD per-million-tokens")
        prices = {}
        read_dates: dict[str, date | None] = {}
        for provider, block in (data.get("providers") or {}).items():
            read_dates[provider] = _parse_read_date((block or {}).get("read"))
            for model, row in ((block or {}).get("models") or {}).items():
                where = f"{provider}/{model}"
                long = row.get("longContext")
                if long is None:
                    prices[(provider, model)] = Price(_row(row, where))
                else:
                    threshold = long.get("threshold")
                    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold <= 0:
                        raise ValueError(f"{where}: longContext.threshold must be a positive integer")
                    prices[(provider, model)] = Price(_row(row, where), threshold, _row(long, where + " longContext"))
        return cls(prices, read_dates=read_dates, ttl_days=ttl_days, clock=clock)

    @classmethod
    def load(
        cls,
        path: str | Path,
        *,
        ttl_days: int = DEFAULT_TTL_DAYS,
        clock: Callable[[], date] | None = None,
    ) -> "PriceBook":
        import yaml  # only the loader needs PyYAML; the rest of the package is stdlib
        return cls.from_dict(
            yaml.safe_load(Path(path).read_text(encoding="utf-8")),
            ttl_days=ttl_days,
            clock=clock,
        )

    def _check_freshness(self, provider: str) -> None:
        read_date = self._read_dates.get(provider)
        if read_date is None:
            raise PriceExpiredError(
                f"{provider}: price read date is missing or malformed; refusing call"
            )
        today = self._clock()
        if isinstance(today, datetime):
            today = today.date()
        age_days = (today - read_date).days
        if age_days < -1:
            raise PriceExpiredError(
                f"{provider}: price read date {read_date.isoformat()} is more than 1 day in the future "
                f"(today {today.isoformat()}); refusing call"
            )
        if age_days > self.ttl_days:
            raise PriceExpiredError(
                f"{provider}: price read date {read_date.isoformat()} expired "
                f"({age_days} days > {self.ttl_days}-day TTL); refusing call"
            )

    def has(self, provider: str, model: str) -> bool:
        return (provider, model) in self._prices

    def models(self, provider: str) -> list[str]:
        return sorted(m for p, m in self._prices if p == provider)

    def row(self, provider: str, model: str, prompt_tokens: int, *, check_freshness: bool = True) -> Row:
        price = self._prices.get((provider, model))
        if price is None:
            raise SpendRefused(f"{provider}/{model} has no price in governance/model-prices.yml; refusing to call it")
        if check_freshness:
            self._check_freshness(provider)
        return price.row_for(prompt_tokens)

    def is_non_upward_fallback(
        self,
        primary_provider: str,
        primary_model: str,
        fallback_provider: str,
        fallback_model: str,
        prompt_tokens: int = 0,
    ) -> bool:
        """True iff fallback input/output/cache_write (and longContext where present) are <= primary."""
        if isinstance(prompt_tokens, bool) or not isinstance(prompt_tokens, int) or prompt_tokens < 0:
            raise SpendRefused("prompt_tokens must be a non-negative integer")
        primary = self._prices.get((primary_provider, primary_model))
        fallback = self._prices.get((fallback_provider, fallback_model))
        if primary is None:
            raise SpendRefused(
                f"{primary_provider}/{primary_model} has no price in governance/model-prices.yml; refusing"
            )
        if fallback is None:
            raise SpendRefused(
                f"{fallback_provider}/{fallback_model} has no price in governance/model-prices.yml; refusing"
            )
        self._check_freshness(primary_provider)
        self._check_freshness(fallback_provider)
        probe_points = {prompt_tokens}
        for price in (primary, fallback):
            if price.long is not None and price.long_threshold is not None:
                probe_points.add(price.long_threshold + 1)
        for tokens in sorted(probe_points):
            pr = primary.row_for(tokens)
            fb = fallback.row_for(tokens)
            if fb.input > pr.input or fb.output > pr.output or fb.cache_write > pr.cache_write:
                return False
        return True

    def cost_usd(self, provider: str, model: str, usage: dict) -> float:
        """What one response cost, from its usage (input_tokens is the uncached remainder).
        Post-call settlement skips freshness checks so a midnight TTL rollover after dispatch never drops billing.
        """
        if not isinstance(usage, dict):
            raise SpendRefused("usage must be a mapping")
        counts = {}
        for key in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"):
            val = usage.get(key, 0)
            if val is None:
                val = 0
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise SpendRefused(f"usage.{key} must be a non-negative integer")
            counts[key] = val
        fresh = counts["input_tokens"]
        read = counts["cache_read_input_tokens"]
        write = counts["cache_creation_input_tokens"]
        out = counts["output_tokens"]
        r = self.row(provider, model, fresh + read + write, check_freshness=False)
        return (fresh * r.input + out * r.output + read * r.cache_read + write * r.cache_write) / 1_000_000

    def worst_case_usd(self, provider: str, model: str, input_tokens: int, max_tokens: int) -> float:
        """Priced as if every input token were a cache write, the dearest kind of input."""
        if (
            isinstance(input_tokens, bool)
            or not isinstance(input_tokens, int)
            or input_tokens < 0
            or isinstance(max_tokens, bool)
            or not isinstance(max_tokens, int)
            or max_tokens <= 0
        ):
            raise SpendRefused("input_tokens must be a non-negative integer and max_tokens must be a positive integer")
        r = self.row(provider, model, input_tokens, check_freshness=True)
        return (input_tokens * max(r.input, r.cache_write) + max_tokens * r.output) / 1_000_000
