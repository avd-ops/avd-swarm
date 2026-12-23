# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Egress chokepoint for avd-swarm-mcp (mcp-server-spec.md sections 5-6).

- Default `--egress-mode redacted`: allowlist egress, per-session 256-bit CSPRNG HMAC-SHA256 pseudonymization
  (held in memory only, discarded on exit), IPv4/IPv6/SAS/bearer/connection-string/storage-key/registration-token
  scrubbing.
- Opt-in `--egress-mode raw-local`: hard-refused on Hosted HTTP; on `stdio` requires external env var
  `AVD_SWARM_MCP_RAW_LOCAL_VAULT_SHA256` OR `--i-understand-raw-egress=<sha256-of-vault-path>` (never mcp.json).
  Stamps `RAW-LOCAL UNREDACTED` in every `content` header and `meta.egressMode = "raw-local"`.
- Ghost Trap exclusion (Decision 0047): enforced under BOTH `redacted` and `raw-local` before aggregate counts.
- Per-response random-nonce `<untrusted_avd_data nonce="...">` framing with NFKC normalization and stripping of
  bidi, zero-width, and Unicode Tag characters across Tools, Resources, and Prompts.
- F1 snippet verifier (`templateSha256` + `renderedSha256`, rejects `'`, newlines, C0/C1, bidi, Tag, zero-width).
- F4 verdict-phrase UX guard loaded from `governance/buddy-voice.yml` (NFKC + case-folded).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sys
import unicodedata
from pathlib import Path
from typing import Any

import yaml

from . import SCRUBBER_VERSION
from .confinement import canonical_vault_path_sha256

RAW_LOCAL_ENV_VAR = "AVD_SWARM_MCP_RAW_LOCAL_VAULT_SHA256"
RAW_LOCAL_HEADER = "[RAW-LOCAL UNREDACTED - host locality cannot be verified by the server]"

# Characters stripped during NFKC untrusted-data framing (and REJECTED by F1 snippet check).
_STRIP_CTRL_RE = re.compile(
    "["
    "\u200b-\u200f"  # zero-width + LRM/RLM
    "\u202a-\u202e"  # bidi embedding/override
    "\u2060-\u2069"  # word joiner + bidi isolates
    "\u061c"         # Arabic letter mark
    "\ufeff"         # BOM / ZWNBSP
    "\U000e0000-\U000e007f"  # Unicode Tag block
    "]"
)
_F1_FORBIDDEN_RE = re.compile(
    "["
    "'"
    "\r\n"
    "\x00-\x1f"
    "\x7f-\x9f"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\u061c"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)
_DELIMITER_TAG_RE = re.compile(r"</?\s*untrusted_avd_data\b[^>]*>", re.IGNORECASE)

# Scrubbing patterns for redacted mode.
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
    r"|:(?::[0-9a-fA-F]{1,4}){1,7}"
    r")(?![0-9a-fA-F:])"
)
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_SAS_RE = re.compile(r"(?i)(^|[\s?&;])(sig|se|sv|sp|sr|st|skoid|sktid|skt|ske)=([^&\s;\"']+)")
_CONN_STR_RE = re.compile(
    r"(?i)(DefaultEndpointsProtocol|AccountKey|SharedAccessSignature|SharedAccessKey|Password|Pwd)\s*=\s*[^;\s\"']+"
)
_SUB_ID_RE = re.compile(r"(?i)(/subscriptions/)([0-9a-f-]{8,36}|[A-Za-z0-9_-]{8,})")
_STORAGE_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])")
_REG_TOKEN_RE = re.compile(r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")


class EgressPolicyError(ValueError):
    """Raised when `raw-local` is requested without satisfying the external opt-in gate or on Hosted HTTP."""


def resolve_egress_mode(
    requested_mode: str,
    *,
    transport: str = "stdio",
    vault_path: Path | None = None,
    env_hash: str = "",
    cli_ack_hash: str = "",
) -> str:
    """Validate and resolve the active egress mode (`redacted` default; `raw-local` strictly gated)."""
    mode = (requested_mode or "redacted").strip().lower()
    if mode not in ("redacted", "raw-local"):
        raise EgressPolicyError(f"Unsupported --egress-mode {requested_mode!r}; expected 'redacted' or 'raw-local'.")
    if mode == "redacted":
        return "redacted"
    if transport != "stdio":
        raise EgressPolicyError("raw-local egress mode is hard-refused on Hosted HTTP transport.")
    if vault_path is None:
        raise EgressPolicyError("raw-local egress mode requires an explicit --vault path.")
    expected = canonical_vault_path_sha256(vault_path)
    provided = (env_hash or cli_ack_hash or "").strip().lower()
    if not provided or not hmac.compare_digest(provided, expected):
        raise EgressPolicyError(
            f"raw-local refused: set {RAW_LOCAL_ENV_VAR}=<sha256-of-vault-path> externally "
            "or pass --i-understand-raw-egress=<sha256-of-vault-path>."
        )
    print(
        f"avd-swarm-mcp WARNING: {RAW_LOCAL_HEADER} (egressMode=raw-local active for vault hash {expected[:12]})",
        file=sys.stderr,
    )
    return "raw-local"


def is_ghost_trap_record(record: Any) -> bool:
    """Return True if a host/pool/workspace/quarantine record is a Decision 0047 Ghost Trap / canary."""
    if not isinstance(record, dict):
        return False
    if record.get("ghostTrap") is True or record.get("canary") is True:
        return True
    tags = record.get("tags")
    if isinstance(tags, dict):
        for k, v in tags.items():
            if str(k).strip().lower() == "avd-security-canary" and str(v).strip().lower() == "true":
                return True
    elif isinstance(tags, list):
        for item in tags:
            if isinstance(item, str) and item.strip().lower().replace(" ", "") == "avd-security-canary=true":
                return True
    raw_str = str(record.get("label") or record.get("tag") or "").strip().lower().replace(" ", "")
    return raw_str == "avd-security-canary=true"


def exclude_ghost_traps(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter out Ghost Trap / canary records BEFORE aggregate counts (both redacted and raw-local)."""
    return [r for r in records if not is_ghost_trap_record(r)]


def normalize_untrusted_text(text: str) -> str:
    """NFKC-normalize and strip bidi, zero-width, and Unicode Tag characters; neutralize fake delimiters."""
    norm = unicodedata.normalize("NFKC", str(text or ""))
    cleaned = _STRIP_CTRL_RE.sub("", norm)
    # Neutralize any embedded delimiter tag attempts (mixed case, extra whitespace, closing tags).
    cleaned = _DELIMITER_TAG_RE.sub("[neutralized-delimiter]", cleaned)
    return cleaned


def wrap_untrusted_data(text: str, *, egress_mode: str = "redacted", nonce: str | None = None) -> str:
    """Wrap output text in a per-response random-nonce `<untrusted_avd_data>` frame."""
    tok = nonce or secrets.token_hex(16)
    body = normalize_untrusted_text(text)
    header = f"{RAW_LOCAL_HEADER}\n" if egress_mode == "raw-local" else ""
    return f"{header}<untrusted_avd_data nonce=\"{tok}\">\n{body}\n</untrusted_avd_data nonce=\"{tok}\">"


def verify_f1_snippet(command: str, template_sha256: str, allowlist_shas: set[str]) -> dict[str, Any]:
    """Verify an F1 command snippet: reject forbidden control/quote/bidi chars (never strip) and hash final text."""
    if _F1_FORBIDDEN_RE.search(command):
        raise ValueError("F1 snippet rejected: contains forbidden quote, newline, C0/C1, bidi, Tag, or zero-width char.")
    rendered_sha = hashlib.sha256(command.encode("utf-8")).hexdigest()
    verified = template_sha256.lower() in {s.lower() for s in allowlist_shas}
    return {
        "templateSha256": template_sha256.lower(),
        "renderedSha256": rendered_sha,
        "verified": verified,
        "copyAllowed": verified,
        "command": command,
    }


def load_verdict_phrases(repo_root: Path) -> list[str]:
    """Load F4 verdict phrases from `governance/buddy-voice.yml`."""
    path = repo_root / "governance" / "buddy-voice.yml"
    if not path.is_file():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return [str(p) for p in (data.get("verdict_phrases") or []) if isinstance(p, str) and p.strip()]


def apply_f4_guard(text: str, verdict_phrases: list[str]) -> str:
    """NFKC + case-fold UX guard replacing banned approval/safety verdict phrases in rendered summaries."""
    out = normalize_untrusted_text(text)
    # Sort longest-first so "safe to approve" is replaced before "safe".
    for phrase in sorted(verdict_phrases, key=len, reverse=True):
        norm_phrase = unicodedata.normalize("NFKC", phrase)
        pat = re.compile(r"(?<![\w-])" + re.escape(norm_phrase) + r"(?![\w-])", re.IGNORECASE)
        out = pat.sub("[verdict-withheld]", out)
    return out


class EgressChokepoint:
    """Session-scoped scrubber and framer applying allowlist egress, HMAC pseudonyms, F4, and nonce framing."""

    def __init__(self, *, egress_mode: str = "redacted", repo_root: Path | None = None) -> None:
        self.egress_mode = egress_mode
        # 256-bit CSPRNG per-session HMAC key held strictly in memory, discarded on exit.
        self._hmac_key = secrets.token_bytes(32)
        self.verdict_phrases = load_verdict_phrases(repo_root) if repo_root else []

    def pseudonymize(self, value: str, prefix: str = "id") -> str:
        digest = hmac.new(self._hmac_key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"{prefix}-{digest}"

    def scrub_string(self, text: str) -> str:
        norm = normalize_untrusted_text(text)
        if self.egress_mode == "raw-local":
            return norm
        out = _BEARER_RE.sub("Bearer <redacted-token>", norm)
        out = _REG_TOKEN_RE.sub("<redacted-jwt>", out)
        out = _STORAGE_KEY_RE.sub("<redacted-key>", out)
        out = _CONN_STR_RE.sub(lambda m: f"{m.group(1)}=<redacted>", out)
        out = _SAS_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
        out = _SUB_ID_RE.sub(lambda m: f"{m.group(1)}{self.pseudonymize(m.group(2), 'sub')}", out)
        out = _EMAIL_RE.sub(lambda m: self.pseudonymize(m.group(0), "usr"), out)
        out = _GUID_RE.sub(lambda m: self.pseudonymize(m.group(0), "guid"), out)
        out = _IPV4_RE.sub("<redacted-ip4>", out)
        out = _IPV6_RE.sub("<redacted-ip6>", out)
        return out

    def filter_and_scrub(self, value: Any, *, allow_keys: set[str] | None = None) -> Any:
        """Recursively scrub strings and optionally enforce `llmEgress: allowed` field allowlists on dicts."""
        if isinstance(value, str):
            return self.scrub_string(value)
        if isinstance(value, dict):
            # Honor optional producer marker: exclude nested items marked llmEgress == "deny".
            if value.get("llmEgress") == "deny":
                return None
            out: dict[str, Any] = {}
            for k, v in value.items():
                if self.egress_mode == "redacted" and allow_keys is not None and k not in allow_keys:
                    continue
                if k == "llmEgress":
                    continue
                cleaned = self.filter_and_scrub(v, allow_keys=None)
                if cleaned is not None:
                    out[k] = cleaned
            return out
        if isinstance(value, list):
            cleaned_list: list[Any] = []
            for item in value:
                if is_ghost_trap_record(item):
                    continue
                cleaned = self.filter_and_scrub(item, allow_keys=allow_keys)
                if cleaned is not None:
                    cleaned_list.append(cleaned)
            return cleaned_list
        return value

    def envelope_meta(self) -> dict[str, Any]:
        return {
            "scrubberVersion": SCRUBBER_VERSION,
            "egressMode": self.egress_mode,
            "untrusted": True,
        }

    def frame_summary(self, headline: str) -> str:
        safe = apply_f4_guard(self.scrub_string(headline), self.verdict_phrases)
        return wrap_untrusted_data(safe, egress_mode=self.egress_mode)
