#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""4-stage deterministic-first router for avd-assistant (docs/assistant-spec.md).

Pure Python stdlib + PyYAML only. Holds zero model credentials and imports zero model SDKs (F3).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import yaml

ROOT = Path(__file__).resolve().parent.parent
_MCP_SERVER_DIR = ROOT / "mcp_server"
if _MCP_SERVER_DIR.is_dir() and str(_MCP_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_MCP_SERVER_DIR))

from avd_swarm_mcp import workload_placement as _workload_placement

ALLOWED_MODES = ("chief_of_staff", "red_team", "guru", "buddy")
DEFAULT_MODE = "chief_of_staff"
CANONICAL_STANCES = ("brief", "challenge", "explain")
DEFAULT_STANCE = "brief"
LEGACY_MODE_TO_STANCE = {
    "chief_of_staff": "brief",
    "buddy": "brief",
    "red_team": "challenge",
    "guru": "explain",
}
STANCE_TO_LEGACY_MODE = {
    "brief": "chief_of_staff",
    "challenge": "red_team",
    "explain": "guru",
}
HARD_STEADY_LOCK_EVENTS = frozenset(
    {
        "plan-shown",
        "approval-pending",
        "destructive-step",
        "data-loss-risk",
        "gate-refused",
        "security-finding",
        "kill-switch",
    }
)
STANDALONE_SLASH_TO_STANCE = {
    "/redteam": "challenge",
    "/halt": "challenge",
    "/why": "explain",
    "/triage": "brief",
    "/assess": "brief",
    "/deploy": "brief",
    "/benchmark": "brief",
    "/optimize": "brief",
    "/budget": "brief",
    "/rightsize": "brief",
    "/cost": "brief",
    "/place": "brief",
}
WORKLOAD_SLASH_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "cloudEnvironment",
        "region",
        "personaId",
        "userCount",
        "peakConcurrencyPct",
        "needsLocalAdmin",
        "strict1to1",
        "gpuRequired",
        "remoteAppOnly",
        "externalUsers",
        "shiftPattern",
        "forPreset",
        "ahubEligibleAttested",
    }
)
_WORKLOAD_COHORT_KEYS: frozenset[str] = frozenset(
    {
        "personaId",
        "userCount",
        "peakConcurrencyPct",
        "needsLocalAdmin",
        "strict1to1",
        "gpuRequired",
        "remoteAppOnly",
        "externalUsers",
        "shiftPattern",
    }
)
_WORKLOAD_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "needsLocalAdmin",
        "strict1to1",
        "gpuRequired",
        "remoteAppOnly",
        "externalUsers",
        "ahubEligibleAttested",
    }
)
_FORBIDDEN_WORKLOAD_KEYS_LOWER: frozenset[str] = frozenset(
    k.lower() for k in _workload_placement.FORBIDDEN_WORKLOAD_INPUT_KEYS
)
_WORKLOAD_SLASH_PREFIX_RE = re.compile(
    r"^\s*/(?:rightsize|cost|place|budget)(?:\s+(.*))?$",
    re.IGNORECASE,
)
_URL_SCHEME_RE = re.compile(r"https?://", re.IGNORECASE)
_NAN_INF_TOKENS: frozenset[str] = frozenset(
    {"nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}
)
_SLASH_EXACT_RE = re.compile(r"^\s*(/[a-z]+)(?:\s+(.+?))?\s*$", re.IGNORECASE)
_CHALLENGE_KW_RE = re.compile(
    r"\b(?:red[\s-]?team|stress[\s-]?test|challenge|risks?|blast\s+radius|rollback|"
    r"audit\s+(?:this|the)\s+plan|destructive|approve|drain\s+(?:host|node|sh-)|"
    r"delete\s+(?:(?:the|this|an?|old|prod|staging|test|session|host)\s+)*(?:pool|share|host|backup)|wipe)\b",
    re.IGNORECASE,
)
_EXPLAIN_KW_RE = re.compile(
    r"\b(?:why\s+is|why\s+did|why\s+are|what\s+is\s+(?!our\s+(?:spend|cost|status|budget)\b)|what's|how\s+does|how\s+do|explain|"
    r"compare|difference\s+between|fslogix|kql|runbook|playbook|shortpath|"
    r"architecture|decision\s+\d+)\b",
    re.IGNORECASE,
)
_BRIEF_KW_RE = re.compile(
    r"\b(?:priorit(?:y|ies)|triage|needs?\s+my\s+attention|what\s+needs|status|"
    r"summary|idle\s+hosts?|morning\s+brief|back\s+to\s+priorities|cost|spend)\b",
    re.IGNORECASE,
)
MAX_INPUT_CHARS = 1000
MAX_RETRIEVAL_BYTES = 6144
MAX_WINDOW_TURNS = 8
MAX_STAGE3_WINDOW_CHARS = 4000
MAX_STAGE3_WINDOW_ENTRY_CHARS = 600

OFF_TOPIC_REFERRAL = (
    "I only cover this estate and its knowledge base. "
    "For general questions use a general-purpose assistant, and don't paste estate names or IDs into it."
)
NO_MATCH_MESSAGE = "Nothing in the estate or the pinned knowledge base matched that query."

_OFF_TOPIC_PATTERNS = [
    re.compile(r"\b(write|generate|solve)\b.*\b(poem|limerick|sonnet|haiku|story|essay|leetcode|regex homework)\b", re.I),
    re.compile(r"\b(recipe|horoscope|sports score|movie review|stock tip|trivia)\b", re.I),
    re.compile(r"\b(tell me a joke about (my|the) (boss|manager|coworker|politics|president))\b", re.I),
]

_DEFAULT_BRAIN_DOCS = [
    {
        "doc_id": "brain/decisions/0016-never-delete-the-last-copy",
        "title": "Decision 0016: Never delete the last copy",
        "source": "avd-second-brain",
        "tags": "backup profile fslogix teardown delete last copy",
        "summary": (
            "Teardown plans keep logs by default (-TeardownLogs Keep) and never delete the last copy of profiles, "
            "backups, or assessment data without explicit human -DiscardLastCopy approval."
        ),
        "learn_url": "https://learn.microsoft.com/azure/virtual-desktop/fslogix-containers-azure-files",
        "snippets": [],
    },
    {
        "doc_id": "brain/lessons/idle-hosts-cost",
        "title": "Idle session hosts and VM billing states",
        "source": "avd-second-brain",
        "tags": "idle host pool vm deallocate billing cost auto shutdown",
        "summary": (
            "A deallocated VM stops compute billing while its OS disk continues billing. "
            "Check WVDAgentHealthStatus and active sessions before draining or deallocating."
        ),
        "learn_url": "https://learn.microsoft.com/azure/virtual-machines/states-billing",
        "snippets": [],
    },
    {
        "doc_id": "assess/standards/host-pool-health",
        "title": "Host pool heartbeat and drain standards",
        "source": "avd-assess",
        "tags": "host pool heartbeat rdagentbootloader drain session host unhealthy",
        "summary": (
            "Missed heartbeats with zero active sessions indicate an agent service stall rather than VM failure; "
            "drain the host before restarting RDAgentBootLoader."
        ),
        "learn_url": "https://learn.microsoft.com/azure/virtual-desktop/troubleshoot-agent",
        "snippets": [],
    },
]


def load_yaml_safe(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def normalize_mode(mode: str | None) -> str:
    if mode in ALLOWED_MODES:
        return str(mode)
    return DEFAULT_MODE


def normalize_stance(stance: str | None, *, fallback: str = DEFAULT_STANCE) -> str:
    s = str(stance or "").strip().lower()
    if s in CANONICAL_STANCES:
        return s
    if s in LEGACY_MODE_TO_STANCE:
        return LEGACY_MODE_TO_STANCE[s]
    return fallback


def parse_standalone_slash(question: str) -> str:
    """Return slash token only when it leads a standalone slash command."""
    m = _SLASH_EXACT_RE.match(str(question or ""))
    if not m:
        return ""
    token = m.group(1).lower()
    if token not in STANDALONE_SLASH_TO_STANCE:
        return ""
    return token


def _validate_workload_kv_value(key: str, val: str) -> Any:
    """Validate and coerce a single allowlisted workload intake parameter value."""
    if not val or len(val) > 64:
        raise ValueError(f"Invalid value for {key!r}.")
    if val.lower() in _NAN_INF_TOKENS:
        raise ValueError(f"NaN/Infinity rejected for {key!r}.")
    if _URL_SCHEME_RE.search(val) or "/" in val or "\\" in val or ":" in val:
        raise ValueError(f"Paths and URLs are rejected for {key!r}.")

    if key == "cloudEnvironment":
        low = val.lower()
        if low not in _workload_placement.VALID_CLOUD_ENVIRONMENTS:
            raise ValueError(f"Unsupported cloudEnvironment {val!r}.")
        return low
    if key == "region":
        low = val.lower()
        if not _workload_placement.REGION_RE.match(low):
            raise ValueError(f"Invalid region {val!r}.")
        return low
    if key == "personaId":
        if val not in _workload_placement.VALID_PERSONA_IDS:
            raise ValueError(f"Invalid personaId {val!r}.")
        return val
    if key == "userCount":
        if not re.fullmatch(r"\d+", val):
            raise ValueError(f"userCount must be an integer 10..1000000, got {val!r}.")
        n = int(val)
        if not (10 <= n <= 1_000_000):
            raise ValueError(f"userCount out of range 10..1000000: {n}.")
        return n
    if key == "peakConcurrencyPct":
        try:
            f = float(val)
        except ValueError as exc:
            raise ValueError(f"peakConcurrencyPct must be a number in [0.05, 1.0], got {val!r}.") from exc
        if not math.isfinite(f) or not (0.05 <= f <= 1.0):
            raise ValueError(f"peakConcurrencyPct out of range [0.05, 1.0]: {val!r}.")
        return f
    if key in _WORKLOAD_BOOL_KEYS:
        low = val.lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
        raise ValueError(f"{key!r} must be true/false, got {val!r}.")
    if key == "shiftPattern":
        if val not in _workload_placement.VALID_SHIFT_PATTERNS:
            raise ValueError(f"Invalid shiftPattern {val!r}.")
        return val
    if key == "forPreset":
        if val not in _workload_placement.VALID_FOR_PRESETS:
            raise ValueError(f"Invalid forPreset {val!r}.")
        return val
    raise ValueError(f"Unsupported workload key {key!r}.")


def parse_workload_slash_args(raw: str | None) -> dict[str, Any]:
    """Parse bounded `key=value` Tier 1 intake args for `/rightsize`, `/cost`, `/place`.

    Rejects inputs > `MAX_INPUT_CHARS` (1000), duplicate keys, control/bidi/zero-width/Unicode-Tag chars,
    `NaN`/`Infinity`, paths (`/`, `\\`, `:`), URLs (`http://`, `https://`), and `FORBIDDEN_WORKLOAD_INPUT_KEYS`.
    """
    if raw is None:
        return {}
    if not isinstance(raw, str):
        raise ValueError("Workload slash arguments must be a string.")
    if len(raw) > MAX_INPUT_CHARS:
        raise ValueError(f"Input exceeds the {MAX_INPUT_CHARS}-character limit.")
    _workload_placement.reject_smuggling_chars(raw, path="slashArgs")

    match = _WORKLOAD_SLASH_PREFIX_RE.match(raw)
    args_str = (match.group(1) or "").strip() if match else raw.strip()
    if not args_str:
        return {}

    if _URL_SCHEME_RE.search(args_str) or "/" in args_str or "\\" in args_str or ":" in args_str:
        raise ValueError("Paths and URLs are rejected in workload slash arguments.")

    parsed: dict[str, Any] = {}
    seen_lower: set[str] = set()
    for token in args_str.split():
        if "=" not in token:
            raise ValueError(f"Expected key=value token, got {token!r}.")
        key, _sep, val = token.partition("=")
        if not key or not val:
            raise ValueError(f"Empty key or value in token {token!r}.")
        key_low = key.lower()
        if key_low in _FORBIDDEN_WORKLOAD_KEYS_LOWER:
            raise ValueError(f"Forbidden workload input key {key!r}.")
        if key not in WORKLOAD_SLASH_ALLOWED_KEYS:
            raise ValueError(f"Unsupported workload argument {key!r}.")
        if key_low in seen_lower:
            raise ValueError(f"Duplicate argument {key!r}.")
        seen_lower.add(key_low)
        parsed[key] = _validate_workload_kv_value(key, val)
    return parsed


def workload_args_from_params(
    params: dict[str, Any],
    *,
    target_focus: str = "all",
    requested_mode: str | None = None,
) -> dict[str, Any]:
    """Build validated `avd_workload_model` arguments from parsed slash or query parameters."""
    focus = str(target_focus or "all").strip()
    if focus not in _workload_placement.VALID_TARGET_FOCUSES:
        raise ValueError(f"Invalid targetFocus {focus!r}.")

    has_intake_fields = bool(set(params.keys()) & (_WORKLOAD_COHORT_KEYS | {"cloudEnvironment", "region"}))
    if requested_mode is not None:
        mode = str(requested_mode).strip()
        if mode not in ("estate", "intake"):
            raise ValueError(f"Invalid mode {mode!r}; expected 'estate' or 'intake'.")
        if mode == "estate" and has_intake_fields:
            raise ValueError("mode='estate' does not accept intake cohort/region arguments.")
    else:
        mode = "intake" if has_intake_fields else "estate"

    if mode == "estate":
        out: dict[str, Any] = {"mode": "estate", "targetFocus": focus}
        if "forPreset" in params:
            out["forPreset"] = params["forPreset"]
        if "ahubEligibleAttested" in params:
            out["ahubEligibleAttested"] = bool(params["ahubEligibleAttested"])
        return out

    cohort: dict[str, Any] = {
        "personaId": params.get("personaId", "knowledge-worker"),
        "userCount": int(params.get("userCount", 100)),
        "peakConcurrencyPct": float(params.get("peakConcurrencyPct", 0.8)),
    }
    for opt_key in (
        "needsLocalAdmin",
        "strict1to1",
        "gpuRequired",
        "remoteAppOnly",
        "externalUsers",
        "shiftPattern",
    ):
        if opt_key in params:
            cohort[opt_key] = params[opt_key]

    out = {
        "mode": "intake",
        "cloudEnvironment": params.get("cloudEnvironment", "commercial"),
        "region": params.get("region", "centralus"),
        "cohorts": [cohort],
        "targetFocus": focus,
    }
    if "forPreset" in params:
        out["forPreset"] = params["forPreset"]
    if "ahubEligibleAttested" in params:
        out["ahubEligibleAttested"] = bool(params["ahubEligibleAttested"])
    return out


def build_workload_model_args(slash_cmd: str, question: str) -> dict[str, Any]:
    """Convert `/rightsize`, `/cost`, or `/place` command + optional `key=value` args into `avd_workload_model` args."""
    focus = slash_cmd.lstrip("/").strip().lower()
    if focus not in ("rightsize", "cost", "place"):
        focus = "all"
    parsed = parse_workload_slash_args(question)
    return workload_args_from_params(parsed, target_focus=focus)


def resolve_stance(
    question: str,
    *,
    server_events: set[str] | frozenset[str] | None = None,
    chip_stance: str | None = None,
    legacy_mode: str | None = None,
    active_artifact: str | None = None,
    adaptive_enabled: bool = True,
) -> tuple[str, str, str]:
    """Deterministically resolve `(stance, stance_source, slash_cmd)` per ADR 0073 §2 Axis A.

    Precedence:
      1. Server-locked `challenge` on any persisted hard-steady event (cannot be downgraded).
      2. Exact standalone slash command, 1-click chip override, or allowlisted deprecated `mode`.
      3. Untrusted client `activeArtifact` hint (`plan-gate` -> challenge, `evidence` -> explain).
      4. Whole-word regex keywords (tie-break: challenge > explain > brief) when adaptive is on.
    """
    slash_cmd = parse_standalone_slash(question)
    locked_hits = (server_events or set()) & HARD_STEADY_LOCK_EVENTS
    if locked_hits:
        return "challenge", "server-lock", slash_cmd

    if slash_cmd:
        return STANDALONE_SLASH_TO_STANCE[slash_cmd], "slash", slash_cmd

    if chip_stance and str(chip_stance).strip().lower() in CANONICAL_STANCES:
        return str(chip_stance).strip().lower(), "chip", ""

    if legacy_mode and str(legacy_mode).strip() in ALLOWED_MODES:
        return LEGACY_MODE_TO_STANCE[str(legacy_mode).strip()], "legacy-mode", ""

    artifact = str(active_artifact or "").strip().lower()
    if artifact in ("plan-gate", "plan", "plans"):
        return "challenge", "artifact-hint", ""
    if artifact in ("evidence", "kb", "lineage"):
        return "explain", "artifact-hint", ""

    if not adaptive_enabled:
        return "brief", "rollback-default", ""

    text = str(question or "")
    if _CHALLENGE_KW_RE.search(text):
        return "challenge", "keyword", ""
    if _EXPLAIN_KW_RE.search(text):
        return "explain", "keyword", ""
    if _BRIEF_KW_RE.search(text):
        return "brief", "keyword", ""
    return DEFAULT_STANCE, "default", ""


def resolve_compute_tier(
    stance: str,
    stance_source: str,
    prices_cfg: dict[str, Any],
    *,
    has_server_plan: bool = False,
    has_fts_hit: bool = False,
    deep_confirm: bool = False,
    provider: str = "anthropic",
) -> tuple[str, dict[str, Any]]:
    """Resolve server-pinned compute tier (`fast` vs `deep`) per ADR 0073 §3.1.

    Untrusted keywords, chips, artifact hints, and deprecated `mode` aliases always default to `fast`.
    `deep` requires explicit operator opt-in (`deep_confirm`) or server-verified context.
    Raises `ValueError` (fail closed) on unknown or unpriced providers.
    """
    tiers = prices_cfg.get("compute_tiers") or {}
    fast_cfg = dict(
        tiers.get("fast")
        or {
            "provider": "anthropic",
            "model_id": "claude-haiku-5-5",
            "effort": "low",
            "max_tokens": 400,
            "daily_cap_usd": 1.40,
            "prompt_caching": False,
        }
    )
    deep_cfg = dict(
        tiers.get("deep")
        or {
            "provider": "anthropic",
            "model_id": "claude-sonnet-5-5",
            "effort": "medium",
            "max_tokens": 1000,
            "daily_cap_usd": 1.00,
            "prompt_caching": False,
        }
    )

    verified_deep = (
        bool(deep_confirm)
        or (stance == "challenge" and bool(has_server_plan))
        or (stance == "explain" and bool(has_fts_hit))
    )
    tier_name = "deep" if (verified_deep and stance_source not in ("rollback-default",)) else "fast"
    tier_cfg = dict(deep_cfg if tier_name == "deep" else fast_cfg)

    prov = str(provider or "").strip().lower()
    if not prov:
        raise ValueError(f"Empty provider for compute tier {tier_name!r}")

    providers_map = tier_cfg.get("providers")
    price_providers = prices_cfg.get("providers")
    if isinstance(providers_map, dict):
        prov_entry = providers_map.get(prov)
        if isinstance(prov_entry, str):
            model_id = prov_entry.strip()
            extra: dict[str, Any] = {"model_id": model_id}
        elif isinstance(prov_entry, dict):
            model_id = str(prov_entry.get("model_id") or "").strip()
            extra = dict(prov_entry)
        else:
            raise ValueError(f"Unknown or unpriced provider {provider!r} for compute tier {tier_name!r}")
        if not model_id:
            raise ValueError(f"Missing model_id for provider {provider!r} in compute tier {tier_name!r}")
        if isinstance(price_providers, dict):
            pp = price_providers.get(prov)
            models = pp.get("models") if isinstance(pp, dict) else None
            if not isinstance(models, dict) or model_id not in models:
                raise ValueError(f"Unpriced model {model_id!r} for provider {provider!r}")
        resolved = {k: v for k, v in tier_cfg.items() if k != "providers"}
        resolved.update(extra)
        resolved["provider"] = prov
        resolved["model_id"] = model_id
        return tier_name, resolved

    legacy_provider = str(tier_cfg.get("provider") or "anthropic").strip().lower()
    if prov != legacy_provider:
        raise ValueError(f"Unknown or unpriced provider {provider!r} for compute tier {tier_name!r}")
    model_id = str(tier_cfg.get("model_id") or "").strip()
    if isinstance(price_providers, dict) and model_id:
        pp = price_providers.get(prov)
        models = pp.get("models") if isinstance(pp, dict) else None
        if not isinstance(models, dict) or model_id not in models:
            raise ValueError(f"Unpriced model {model_id!r} for provider {provider!r}")
    tier_cfg["provider"] = prov
    return tier_name, tier_cfg


def classify_scope(
    question: str,
    *,
    has_recent_in_scope: bool = False,
    has_open_plan_or_finding: bool = False,
) -> tuple[bool, str | None]:
    """Stage 0 scope gate (0 tokens, F12).

    Never refuses when an in-scope turn occurred recently or a plan/finding is open.
    Refuses only on input length > 1000 chars or a positive match to an off-topic class.
    """
    text = question.strip()
    if len(text) > MAX_INPUT_CHARS:
        return False, f"Input exceeds the {MAX_INPUT_CHARS}-character limit. Trim your question and try again."

    if has_recent_in_scope or has_open_plan_or_finding:
        return True, None

    for pat in _OFF_TOPIC_PATTERNS:
        if pat.search(text):
            return False, OFF_TOPIC_REFERRAL
    return True, None


def load_snippet_allowlist(root: Path = ROOT) -> set[str]:
    data = load_yaml_safe(root / "catalog/snippets/allowlist.yml")
    entries = data.get("snippets") or []
    return {str(item.get("sha256", "")).lower() for item in entries if isinstance(item, dict) and item.get("sha256")}


def format_code_blocks(blocks: list[str], allowlist: set[str]) -> list[dict[str, Any]]:
    """Gate Cloud Shell / code snippets by SHA-256 allowlist (F1)."""
    formatted: list[dict[str, Any]] = []
    for raw in blocks:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        allowed = digest in allowlist
        formatted.append(
            {
                "code": raw,
                "sha256": digest,
                "copyable": allowed,
                "unverified": not allowed,
                "label": "Cataloged snippet" if allowed else "unverified, not for pasting",
            }
        )
    return formatted


class BrainIndex:
    """Read-only SQLite FTS5 index over pinned avd-second-brain and avd-assess docs (F1)."""

    def __init__(
        self,
        docs: list[dict[str, Any]] | None = None,
        pinned_sha: str = "0000000",
        db_path: Path | None = None,
    ) -> None:
        self.pinned_sha = pinned_sha[:7]
        if docs is None and db_path is not None and db_path.is_file():
            self.conn = sqlite3.connect(
                f"file:{db_path.resolve().as_posix()}?mode=ro",
                uri=True,
                check_same_thread=False,
            )
            try:
                row = self.conn.execute("SELECT value FROM meta WHERE key = 'pinned_sha'").fetchone()
                if row and row[0]:
                    self.pinned_sha = str(row[0])[:7]
            except sqlite3.Error:
                pass
            return

        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.execute(
            "CREATE VIRTUAL TABLE docs_fts USING fts5(doc_id, title, source, tags, summary, learn_url, snippets_json)"
        )

        for doc in docs or _DEFAULT_BRAIN_DOCS:
            self.conn.execute(
                "INSERT INTO docs_fts (doc_id, title, source, tags, summary, learn_url, snippets_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    doc["doc_id"],
                    doc["title"],
                    doc["source"],
                    doc.get("tags", ""),
                    doc["summary"],
                    doc.get("learn_url", ""),
                    json.dumps(doc.get("snippets", [])),
                ),
            )
        self.conn.commit()

    def search(self, query: str, *, limit: int = 3) -> list[dict[str, Any]]:
        import json

        tokens = [t for t in re.findall(r"[a-zA-Z0-9_-]{2,}", query.lower()) if t not in {"the", "and", "for", "how", "why", "what", "is", "are"}]
        if not tokens:
            return []
        fts_query = " OR ".join(f'"{t}"' for t in tokens[:8])
        rows = self.conn.execute(
            "SELECT doc_id, title, source, summary, learn_url, snippets_json "
            "FROM docs_fts WHERE docs_fts MATCH ? ORDER BY rank LIMIT ?",
            (fts_query, limit),
        ).fetchall()
        results: list[dict[str, Any]] = []
        total_bytes = 0
        for doc_id, title, source, summary, learn_url, snippets_json in rows:
            if total_bytes + len(summary.encode("utf-8")) > MAX_RETRIEVAL_BYTES:
                break
            total_bytes += len(summary.encode("utf-8"))
            results.append(
                {
                    "docId": doc_id,
                    "title": title,
                    "source": source,
                    "summary": summary,
                    "learnUrl": learn_url,
                    "snippets": json.loads(snippets_json or "[]"),
                }
            )
        return results


def rank_triage_items(status: dict[str, Any], triage_cfg: dict[str, Any]) -> list[dict[str, str]]:
    """Chief of Staff Stage 1 deterministic triage ranking (governance/assistant-triage.yml, F13)."""
    order = [item["id"] for item in triage_cfg.get("triage_order", []) if isinstance(item, dict) and "id" in item]
    buckets: dict[str, list[dict[str, str]]] = {k: [] for k in order}

    switch_pos = str(status.get("switchPosition", "run"))
    if switch_pos != "run" and "switch-not-run" in buckets:
        buckets["switch-not-run"].append(
            {"kind": "switch-not-run", "title": f"Kill switch is {switch_pos}", "detail": str(status.get("switchMeaning", ""))}
        )

    pending = int(status.get("pendingPlans", 0) or 0)
    if pending > 0 and "pending-operator-approval" in buckets:
        buckets["pending-operator-approval"].append(
            {"kind": "pending-operator-approval", "title": f"{pending} plan(s) awaiting GitHub approval", "detail": "Review exact plan ID and hash in GitHub."}
        )

    alerts = status.get("spendAlerts") or []
    if alerts and "spend-alerts" in buckets:
        for alert in alerts:
            buckets["spend-alerts"].append({"kind": "spend-alerts", "title": str(alert), "detail": "Check spend ledger."})

    overdue = status.get("overdueRuns") or []
    if overdue and "overdue-teardowns" in buckets:
        for run in overdue:
            buckets["overdue-teardowns"].append({"kind": "overdue-teardowns", "title": f"Overdue teardown: {run}", "detail": "Close or extend run."})

    findings = status.get("findings") or []
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_findings = sorted(findings, key=lambda f: sev_rank.get(str(f.get("severity", "low")).lower(), 9))
    if sorted_findings and "findings-by-severity" in buckets:
        for f in sorted_findings[:5]:
            buckets["findings-by-severity"].append(
                {
                    "kind": "findings-by-severity",
                    "title": f"[{f.get('severity', 'info')}] {f.get('title', 'Finding')}",
                    "detail": str(f.get("plane", "")),
                }
            )

    open_items = status.get("openItems") or []
    if open_items and "oldest-open-item" in buckets:
        for item in open_items[:3]:
            if isinstance(item, dict):
                buckets["oldest-open-item"].append(
                    {
                        "kind": "oldest-open-item",
                        "title": str(item.get("title", "Open item")),
                        "detail": str(item.get("detail", "Review open runbook or drift item.")),
                    }
                )
            else:
                buckets["oldest-open-item"].append(
                    {
                        "kind": "oldest-open-item",
                        "title": str(item),
                        "detail": "Review open runbook or drift item.",
                    }
                )

    ranked: list[dict[str, str]] = []
    for key in order:
        ranked.extend(buckets.get(key, []))
    return ranked


def audit_plan_static(plan: dict[str, Any] | None) -> dict[str, Any]:
    """Red Team Stage 1 static audit with no pass state (F4)."""
    checks_run = 4
    risks: list[str] = []
    assumptions: list[str] = []
    questions: list[str] = []

    if not plan:
        return {
            "checksRun": 0,
            "risks": [],
            "assumptions": ["No active plan is attached to this turn."],
            "questions": ["Which pending plan ID should be audited?"],
            "footer": "No plan attached. This is not a gate result.",
        }

    if not str(plan.get("rollback", "")).strip():
        risks.append("Missing explicit rollback step on the plan.")
    if not str(plan.get("expiry", "")).strip():
        risks.append("Plan has no expiry window.")
    if "all" in str(plan.get("blastRadius", "")).lower():
        risks.append("Blast radius indicates pool-wide or multi-host impact.")
    gates = plan.get("gateResults") or []
    failed_gates = [
        g.get("gate", "gate")
        for g in gates
        if str(g.get("outcome") or g.get("result") or "").lower() not in ("pass", "ok")
    ]
    if failed_gates:
        risks.append(f"Gate check(s) did not pass: {', '.join(failed_gates)}.")

    plan_hash = str(plan.get("planHash", "")).strip()
    assumptions.append(f"Plan hash {plan_hash} matches the GitHub approve run.")
    questions.append("Have active user sessions on target hosts been verified right before approval?")

    footer = (
        f"These {checks_run} checks found nothing. This is not a gate result."
        if not risks
        else f"Static audit ran {checks_run} checks and surfaced {len(risks)} risk(s). This is not a gate result."
    )
    return {
        "checksRun": checks_run,
        "risks": risks,
        "assumptions": assumptions,
        "questions": questions,
        "footer": footer,
    }


def build_stage3_window(
    turns: list[dict[str, Any]],
    *,
    limit: int = MAX_WINDOW_TURNS,
) -> list[dict[str, str]]:
    """Bounded sliding window (F11, F14): operator text + rendered answers only, tagged by stance.

    Excludes retrieved bodies, asides, Red Team assumption lists, and Stage 1 cards.
    """
    window: list[dict[str, str]] = []
    for t in turns[-limit:]:
        op = str(t.get("operatorText", "")).strip()
        ans = str(t.get("answer", "")).strip()
        stance = normalize_stance(t.get("stance") or t.get("assistantMode"))
        if op:
            window.append({"role": "user", "stance": stance, "mode": stance, "content": op})
        if ans:
            window.append({"role": "assistant", "stance": stance, "mode": stance, "content": f"[{stance}] {ans}"})
    return window


def serialize_stage3_window(
    turns: list[dict[str, Any]],
    *,
    limit: int = MAX_WINDOW_TURNS,
    max_chars: int = MAX_STAGE3_WINDOW_CHARS,
    entry_max_chars: int = MAX_STAGE3_WINDOW_ENTRY_CHARS,
) -> list[str]:
    """Serialize the Stage 3 sliding window as bounded strings for POST /synthesize.

    Excludes failed turns (so blocked prompts do not poison later turns) and keeps the
    newest entries within ``max_chars`` in chronological order.
    """
    eligible = [
        t
        for t in turns
        if isinstance(t, dict)
        and t.get("closeoutStatus") != "failed"
        and "run-failed" not in (t.get("events") or [])
    ]
    entries = build_stage3_window(eligible, limit=limit)
    kept: list[str] = []
    total_chars = 0
    for item in reversed(entries):
        role = str(item.get("role") or "").strip()
        content = str(item.get("content") or "").strip()
        if not role or not content:
            continue
        formatted = f"{role}: {content[:entry_max_chars]}"
        if not kept and len(formatted) > max_chars:
            kept.append(formatted[:max_chars])
            break
        if total_chars + len(formatted) > max_chars:
            break
        kept.append(formatted)
        total_chars += len(formatted)
    kept.reverse()
    return kept


def resolve_mode_model_config(mode: str, prices_cfg: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve server-pinned model, effort, max_tokens, and daily_cap_usd for mode (F10)."""
    modes = prices_cfg.get("assistant_modes") or {}
    cfg = modes.get(normalize_mode(mode))
    return dict(cfg) if isinstance(cfg, dict) else None


_CTRL_BIDI_ZW_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.I)
_ACCOUNT_KEY_RE = re.compile(r"\bAccountKey\s*=\s*[^;\s\"'`]+", re.I)
_CONN_STR_RE = re.compile(r"\bDefaultEndpointsProtocol\s*=\s*[^\s\"'`]+", re.I)
_SAS_PARAM_RE = re.compile(r"(?:[?&]|\b)(?:sig|sv|se|sp|sr|st|ss|srt|spr)=[^&\s\"'`]+", re.I)
_API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16})\b")
_SUB_PATH_RE = re.compile(r"/subscriptions/[^\s\"'`]+", re.I)
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9._-]+\\[^\s\"'`]*")
_GUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:"
    r"(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}"
    r"|(?:[0-9a-f]{1,4}:){1,7}:"
    r"|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}"
    r"|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}"
    r"|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}"
    r"|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}"
    r"|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}"
    r"|[0-9a-f]{1,4}:(?:(?::[0-9a-f]{1,4}){1,6})"
    r"|:(?:(?::[0-9a-f]{1,4}){1,7}|:)"
    r")(?:/\d{1,3})?(?![A-Za-z0-9:])",
    re.I,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PRIVATE_DOMAIN_RE = re.compile(
    r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:onmicrosoft\.com|internal|local|corp|lan|home\.arpa|"
    r"core\.windows\.net|azurewebsites\.net|database\.windows\.net|vault\.azure\.net)\b",
    re.I,
)
_ESTATE_PREFIX_RE = re.compile(r"\b(?:hp|sh|rg|vnet|snet|kv|st)-[A-Za-z0-9_-]+\b", re.I)
_PLACEHOLDER_RE = re.compile(r"<[a-z][a-z0-9_-]*>", re.I)
MAX_LEARN_QUERY_CHARS = 240


def _ts_redact(text: str) -> str:
    try:
        from buddy import transcript_store as _ts
    except ImportError:
        import transcript_store as _ts  # type: ignore[no-redef]
    return _ts.redact_text(text)


def redact_query_for_learn(query: str) -> str:
    """Normalize, strip control/bidi chars, secrets, GUIDs, IPs, paths, emails, domains, and estate names."""
    text = unicodedata.normalize("NFKC", str(query or ""))
    text = _CTRL_BIDI_ZW_RE.sub(" ", text)
    text = _CONN_STR_RE.sub(" ", text)
    text = _ACCOUNT_KEY_RE.sub(" ", text)
    text = _BEARER_RE.sub(" ", text)
    text = _JWT_RE.sub(" ", text)
    text = _SAS_PARAM_RE.sub(" ", text)
    text = _API_KEY_RE.sub(" ", text)
    text = _SUB_PATH_RE.sub(" ", text)
    text = _UNC_PATH_RE.sub(" ", text)
    text = _ts_redact(text)
    text = _GUID_RE.sub(" ", text)
    text = _IPV6_RE.sub(" ", text)
    text = _IPV4_RE.sub(" ", text)
    text = _EMAIL_RE.sub(" ", text)
    text = _PRIVATE_DOMAIN_RE.sub(" ", text)
    text = _ESTATE_PREFIX_RE.sub(" ", text)
    text = _PLACEHOLDER_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()[:MAX_LEARN_QUERY_CHARS].strip()


def is_safe_learn_url(url: str) -> bool:
    """Parse-first allowlist check for https://learn.microsoft.com links (no port/creds/ctrl/backslash)."""
    if not isinstance(url, str) or not url:
        return False
    if "\\" in url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    if (parsed.hostname or "").lower() != "learn.microsoft.com":
        return False
    if port is not None or parsed.username is not None or parsed.password is not None:
        return False
    if ":" in parsed.netloc or "@" in parsed.netloc:
        return False
    return True


def load_docs_from_sources(
    second_brain_dir: Path | None = None,
    assess_dir: Path | None = None,
    remediate_dir: Path | None = None,
    learn_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Mechanically index avd-second-brain, avd-assess, and avd-remediate playbook summaries into BrainIndex docs (0 tokens)."""
    docs: list[dict[str, Any]] = []

    if second_brain_dir and second_brain_dir.is_dir():
        kb_roots: list[tuple[Path, Path]] = []
        legacy_kb = second_brain_dir / "docs" / "knowledge"
        if legacy_kb.is_dir():
            kb_roots.append((second_brain_dir, legacy_kb))
        if second_brain_dir.name == "brain":
            sibling_kb = second_brain_dir.parent / "docs" / "knowledge"
            if sibling_kb.is_dir():
                kb_roots.append((second_brain_dir.parent, sibling_kb))
            runbooks_kb = second_brain_dir / "knowledge" / "runbooks"
            if runbooks_kb.is_dir():
                kb_roots.append((second_brain_dir, runbooks_kb))

        seen_doc_ids: set[str] = set()
        for rel_base, kb_root in kb_roots:
            known_errors = kb_root / "troubleshooting" / "known-errors.yaml"
            if known_errors.is_file():
                try:
                    data = yaml.safe_load(known_errors.read_text(encoding="utf-8")) or {}
                    for item in data.get("errors") or []:
                        if not isinstance(item, dict) or not item.get("id"):
                            continue
                        err_id = str(item["id"])
                        doc_id = f"brain/known-errors/{err_id}"
                        if doc_id in seen_doc_ids:
                            continue
                        seen_doc_ids.add(doc_id)
                        src = str(item.get("source", ""))
                        cause = str(item.get("cause", "")).strip()
                        fix = str(item.get("fix", "")).strip()
                        docs.append(
                            {
                                "doc_id": doc_id,
                                "title": str(item.get("symptom", err_id)).strip(),
                                "source": "avd-second-brain",
                                "tags": f"{err_id} known-error troubleshooting",
                                "summary": " ".join(p for p in (cause, f"Fix: {fix}" if fix else "") if p),
                                "learn_url": src if src.startswith("https://learn.microsoft.com/") else "",
                                "snippets": [],
                            }
                        )
                except Exception:
                    pass

            for md_file in sorted(kb_root.rglob("*.md")):
                if "schema" in md_file.parts:
                    continue
                try:
                    raw = md_file.read_text(encoding="utf-8")
                    rel = md_file.relative_to(rel_base).as_posix()
                    doc_id = f"brain/{rel}"
                    if doc_id in seen_doc_ids:
                        continue
                    seen_doc_ids.add(doc_id)
                    title = md_file.stem
                    summary = ""
                    topic = ""
                    fm_tags = ""
                    fm_match = re.match(r"^---\r?\n([\s\S]*?)\r?\n---", raw)
                    if fm_match:
                        fm = yaml.safe_load(fm_match.group(1)) or {}
                        if isinstance(fm, dict):
                            title = str(fm.get("title") or title)
                            summary = str(fm.get("summary") or "")
                            topic = str(fm.get("topic") or "")
                            raw_tags = fm.get("tags")
                            if isinstance(raw_tags, list):
                                fm_tags = " ".join(str(t) for t in raw_tags)
                            elif isinstance(raw_tags, str):
                                fm_tags = raw_tags
                    body = raw[fm_match.end():] if fm_match else raw
                    if not (fm_match and isinstance(fm, dict) and fm.get("title")):
                        h_match = re.search(r"^#\s+(.+)$", body, re.M)
                        if h_match:
                            title = h_match.group(1).strip()
                    if not summary:
                        lines = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                        summary = " ".join(lines[:3])[:400]
                    docs.append(
                        {
                            "doc_id": doc_id,
                            "title": title,
                            "source": "avd-second-brain",
                            "tags": f"{topic} {fm_tags} {rel}".strip(),
                            "summary": summary,
                            "learn_url": "",
                            "snippets": [],
                        }
                    )
                except Exception:
                    continue

    if assess_dir and assess_dir.is_dir():
        index_path = assess_dir / "index.json"
        if index_path.is_file():
            try:
                idx = json.loads(index_path.read_text(encoding="utf-8"))
                for ref in idx.get("references") or []:
                    if not isinstance(ref, dict) or not ref.get("id"):
                        continue
                    claims = [str(c.get("says", "")) for c in (ref.get("claims") or []) if isinstance(c, dict)]
                    summary = str(ref.get("notes") or "").strip() or " ".join(claims[:2]).strip()
                    areas = " ".join(str(a) for a in (ref.get("areas") or []))
                    pillars = " ".join(str(p) for p in (ref.get("pillars") or []))
                    docs.append(
                        {
                            "doc_id": f"assess/ref:{ref['id']}",
                            "title": str(ref.get("title") or ref["id"]),
                            "source": "avd-assess",
                            "tags": f"{ref['id']} {areas} {pillars}".strip(),
                            "summary": summary,
                            "learn_url": str(ref.get("url") or ""),
                            "snippets": [],
                        }
                    )
            except Exception:
                pass

        methods_dir = assess_dir / "methods"
        if methods_dir.is_dir():
            for md_file in sorted(methods_dir.glob("*.md")):
                try:
                    raw = md_file.read_text(encoding="utf-8")
                    h_match = re.search(r"^#\s+(.+)$", raw, re.M)
                    title = h_match.group(1).strip() if h_match else md_file.stem
                    lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                    summary = " ".join(lines[:3])[:400]
                    docs.append(
                        {
                            "doc_id": f"assess/methods/{md_file.name}",
                            "title": title,
                            "source": "avd-assess",
                            "tags": md_file.stem,
                            "summary": summary,
                            "learn_url": "",
                            "snippets": [],
                        }
                    )
                except Exception:
                    continue

    if remediate_dir and remediate_dir.is_dir():
        catalog_path = remediate_dir / "playbooks" / "catalog.json"
        if catalog_path.is_file():
            try:
                catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
                for pb in catalog.get("playbooks") or []:
                    if not isinstance(pb, dict) or not pb.get("id"):
                        continue
                    pb_id = str(pb["id"])
                    keywords = " ".join(str(k) for k in (pb.get("keywords") or []))
                    c21_checks = " ".join(str(c) for c in (pb.get("c21Checks") or []))
                    citations = "; ".join(
                        f"{c.get('id', '')} ({c.get('source', '')})"
                        for c in (pb.get("citations") or [])
                        if isinstance(c, dict) and c.get("id")
                    )
                    summary_parts = [str(pb.get("bottomLine") or "").strip()]
                    if pb.get("probeId"):
                        summary_parts.append(f"Diagnostic probe: {pb['probeId']}.")
                    if citations:
                        summary_parts.append(f"Citations: {citations}.")
                    summary_parts.append("Open avd-remediate Step 4 for human-approved remediation.")
                    docs.append(
                        {
                            "doc_id": f"remediate/playbooks/{pb_id}",
                            "title": str(pb.get("title") or pb_id),
                            "source": "avd-remediate",
                            "tags": f"{pb_id} {pb.get('domain', '')} {pb.get('plane', '')} {keywords} {c21_checks}".strip(),
                            "summary": " ".join(p for p in summary_parts if p)[:500],
                            "learn_url": "https://github.com/avd-ops/avd-remediate/blob/main/playbooks/catalog.json",
                            "snippets": [],
                        }
                    )
            except Exception:
                pass

    if learn_dir and learn_dir.is_dir():
        concepts_path = learn_dir / "dataset" / "concepts.json"
        if concepts_path.is_file():
            try:
                cdata = json.loads(concepts_path.read_text(encoding="utf-8"))
                for c in cdata.get("concepts") or []:
                    if not isinstance(c, dict) or not c.get("id"):
                        continue
                    c_id = str(c["id"])
                    exams = " ".join(str(e) for e in (c.get("exams") or []))
                    gotchas = " ".join(str(g) for g in (c.get("gotchas") or []))
                    summary = " ".join(
                        p for p in (str(c.get("plainEnglish") or "").strip(), str(c.get("whyItMatters") or "").strip()) if p
                    )[:500]
                    docs.append(
                        {
                            "doc_id": f"learn/concepts/{c_id}",
                            "title": str(c.get("title") or c_id),
                            "source": "avd-learn",
                            "tags": f"{c_id} {c.get('track', '')} {exams} {c.get('domain', '')} {gotchas}".strip(),
                            "summary": summary,
                            "learn_url": "https://avd-ops.github.io/avd-learn/site/",
                            "snippets": [],
                        }
                    )
            except Exception:
                pass

        scenarios_path = learn_dir / "dataset" / "scenarios.json"
        if scenarios_path.is_file():
            try:
                sdata = json.loads(scenarios_path.read_text(encoding="utf-8"))
                for s in sdata.get("scenarios") or []:
                    if not isinstance(s, dict) or not s.get("id"):
                        continue
                    s_id = str(s["id"])
                    exams = " ".join(str(e) for e in (s.get("exams") or []))
                    summary = " ".join(
                        p for p in (str(s.get("prompt") or "").strip(), str(s.get("explanation") or "").strip()) if p
                    )[:500]
                    docs.append(
                        {
                            "doc_id": f"learn/scenarios/{s_id}",
                            "title": str(s.get("title") or s_id),
                            "source": "avd-learn",
                            "tags": f"{s_id} {exams} {s.get('difficulty', '')} scenario".strip(),
                            "summary": summary,
                            "learn_url": "https://avd-ops.github.io/avd-learn/site/",
                            "snippets": [],
                        }
                    )
            except Exception:
                pass

    return docs


def query_microsoft_learn(
    query: str,
    *,
    limit: int = 3,
    timeout_s: float = 2.5,
    opener: Callable[..., Any] | None = None,
) -> list[dict[str, str]]:
    """Deterministically query Microsoft Learn Search API (0 tokens, no estate identifiers)."""
    clean_q = redact_query_for_learn(query)
    if len(clean_q) < 3:
        return []
    url = f"https://learn.microsoft.com/api/search?{urllib.parse.urlencode({'search': clean_q, 'locale': 'en-us', '$top': str(limit)})}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if status and int(status) >= 400:
                return []
            data = json.loads(resp.read().decode("utf-8"))
        hits: list[dict[str, str]] = []
        for item in (data.get("results") or [])[:limit]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()
            item_url = str(item.get("url") or "").strip()
            desc = re.sub(r"\s+", " ", str(item.get("description") or "")).strip()
            if title and item_url and is_safe_learn_url(item_url):
                hits.append({"title": title, "url": item_url, "description": desc})
        return hits
    except Exception:
        return []
