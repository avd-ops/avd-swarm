# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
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
import json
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
MAX_ARC_OUTPUT_BYTES = 4096
_TRUNCATED_MARKER = "...[truncated]"
_ARC_EXECUTION_STATES = frozenset({"Succeeded", "Failed", "Canceled", "Running", "Unknown"})

# Characters stripped during NFKC untrusted-data framing (and REJECTED by F1 snippet check).
_STRIP_CTRL_RE = re.compile(
    "["
    "\u00ad"         # soft hyphen
    "\u034f"         # combining grapheme joiner
    "\u180e"         # Mongolian vowel separator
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
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b(?!\.\d)"
)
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
_IPV6_BRACKETED_RE = re.compile(r"\[([0-9a-fA-F:]+)\](?::\d{1,5})?")
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16})(?![A-Za-z0-9_-])"
)
_SAS_RE = re.compile(r"(?i)(^|[\s?&;])(sig|se|sv|sp|sr|st|skoid|sktid|skt|ske)=([^&\s;\"']+)")
_REG_TOKEN_KV_KEYS = r"registrationInfo\.token|registrationToken|registration_token"
_ALWAYS_BARRED_DICT_KEYS = frozenset({"registrationtoken", "registration_token", "registrationinfo.token"})
_URL_QUERY_SECRET_RE = re.compile(
    rf"(?i)([?&])({_REG_TOKEN_KV_KEYS}|token|code|api-key|secret|access_token|x-functions-key)=([^&\s;\"']+)"
)
_SECRET_KV_KEYS = (
    f"{_REG_TOKEN_KV_KEYS}|"
    "DefaultEndpointsProtocol|AccountKey|SharedAccessSignature|SharedAccessKeyName|SharedAccessKey"
    "|ClientSecret|client_secret|ApiKey|api_key|SasToken|sas_token|PrivateKey|private_key"
    "|RunAsPassword|Password|Pwd|Secret|AccessToken|access_token|Token"
)
_CONN_STR_RE = re.compile(
    rf"""(?i)\b({_SECRET_KV_KEYS})\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^;&\s"']+)"""
)
_COLON_SECRET_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(["']?)({_SECRET_KV_KEYS})\1\s*:\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}}\]"']+)"""
)
_REG_TOKEN_CONN_RE = re.compile(
    rf"""(?i)\b({_REG_TOKEN_KV_KEYS})\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^;&\s"']+)"""
)
_REG_TOKEN_COLON_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(["']?)({_REG_TOKEN_KV_KEYS})\1\s*:\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}}\]"']+)"""
)
_REG_INFO_NESTED_TOKEN_RE = re.compile(
    r"""(?is)((["']?)registrationInfo\2\s*:\s*\{[^{}]*?)(["']?)token\3\s*:\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]"']+)"""
)
_SUB_ID_RE = re.compile(r"(?i)(/subscriptions/)([0-9a-f-]{8,36}|[A-Za-z0-9_-]{8,})")
_STORAGE_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])")
_REG_TOKEN_RE = re.compile(r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")

# SMB / UNC paths (backslash and forward-slash, excluding http(s):// etc.).
_UNC_BS_RE = re.compile(r"\\\\[^\s\\/\"'<>;,|)\]]+\\[^\s\\/\"'<>;,|)\]]+(?:\\[^\s\"'<>;,|)\]]*)*")
_UNC_FS_RE = re.compile(
    r"(?:(?i:smb:)(?=//)|(?<![A-Za-z0-9+.:/-]))//[^\s/\\\"'<>;,|)\]]+/[^\s/\\\"'<>;,|)\]]+(?:/[^\s\"'<>;,|)\]]*)*"
)

# Sovereign and Vault endpoints (stripped BEFORE generic hostnames).
_SOVEREIGN_CORE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+core\.(?:usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)(?![A-Za-z0-9_.-])"
)
_VAULT_ENDPOINT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+vault\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z]{2,63}(?![A-Za-z0-9_.-])"
)
_SOVEREIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)(?![A-Za-z0-9_.-])"
)

# Hostname KV declarations and multi-label FQDN patterns.
_HOST_KV_KEYS = "hostname|hostName|computerName|machineName|nodeName|serverName|fqdn|dnsHostName"
_HOST_KV_EQ_RE = re.compile(
    rf"""(?i)\b({_HOST_KV_KEYS})\s*=\s*(?:"[^"]*"|'[^']*'|[^\s,;"'&]+)"""
)
_HOST_KV_COLON_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(["']?)({_HOST_KV_KEYS})\1\s*:\s*(?:"[^"]*"|'[^']*'|[^\s,;}}\]"']+)"""
)
_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9_.-])"
)
_INTERNAL_HOST_TLDS = frozenset(
    {"local", "internal", "corp", "lan", "home", "arpa", "localdomain", "intranet", "ad"}
)
_CLOUD_HOST_SUFFIXES = ("cloudapp.azure.com", "azurewebsites.net", "windows.net")
_ALLOWED_PUBLIC_DOMAINS = frozenset(
    {"learn.microsoft.com", "avd-ops.dev", "avd-ops.app", "github.com"}
)
_ALLOWED_FILE_EXTENSIONS = frozenset(
    {"yml", "yaml", "json", "ps1", "py", "md", "bicep", "sh", "js", "css", "html", "sqlite"}
)
_ALLOWED_NAMESPACE_PREFIXES = frozenset({"host", "microsoft", "system", "c11", "c12"})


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


def _replace_bracketed_ipv6(match: re.Match[str]) -> str:
    inner = match.group(1)
    if _IPV6_RE.fullmatch(inner):
        return "<redacted-ip6>"
    return match.group(0)


def _replace_fqdn(match: re.Match[str]) -> str:
    host = match.group(0)
    lower = host.lower()
    labels = lower.split(".")
    tld = labels[-1]
    first = labels[0]
    if tld in _INTERNAL_HOST_TLDS or any(
        lower == suffix or lower.endswith("." + suffix) for suffix in _CLOUD_HOST_SUFFIXES
    ):
        return "<redacted-host>"
    if lower in _ALLOWED_PUBLIC_DOMAINS:
        return host
    if tld in _ALLOWED_FILE_EXTENSIONS:
        return host
    if first in _ALLOWED_NAMESPACE_PREFIXES:
        return host
    return "<redacted-host>"


def _serialize_untrusted_field(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        try:
            return json.dumps(val, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(val)
    return str(val)


def truncate_utf8_bytes(text: str, max_bytes: int = MAX_ARC_OUTPUT_BYTES) -> tuple[str, bool]:
    """Truncate `text` to at most `max_bytes` UTF-8 bytes without splitting multi-byte code points."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer.")
    raw = str(text or "")
    encoded = raw.encode("utf-8")
    if len(encoded) <= max_bytes:
        return raw, False
    if max_bytes == 0:
        return "", True
    if max_bytes < len(_TRUNCATED_MARKER):
        return "..."[:max_bytes], True
    budget = max_bytes - len(_TRUNCATED_MARKER)
    prefix = encoded[:budget].decode("utf-8", errors="ignore")
    return prefix + _TRUNCATED_MARKER, True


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

    def _scrub_redacted(
        self,
        norm: str,
        *,
        known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
    ) -> str:
        out = _BEARER_RE.sub("Bearer <redacted-token>", norm)
        out = _REG_TOKEN_RE.sub("<redacted-jwt>", out)
        out = _TOKEN_PREFIX_RE.sub("<redacted-token>", out)
        out = _STORAGE_KEY_RE.sub("<redacted-key>", out)
        out = _CONN_STR_RE.sub(lambda m: f"{m.group(1)}=<redacted>", out)
        out = _COLON_SECRET_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}: {m.group(1)}<redacted>{m.group(1)}"
            if m.group(1)
            else f"{m.group(2)}: <redacted>",
            out,
        )
        out = _SAS_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
        out = _URL_QUERY_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
        out = _SUB_ID_RE.sub(lambda m: f"{m.group(1)}{self.pseudonymize(m.group(2), 'sub')}", out)
        out = _EMAIL_RE.sub(lambda m: self.pseudonymize(m.group(0), "usr"), out)
        out = _GUID_RE.sub(lambda m: self.pseudonymize(m.group(0), "guid"), out)
        out = _UNC_BS_RE.sub("<redacted-unc>", out)
        out = _UNC_FS_RE.sub("<redacted-unc>", out)
        out = _SOVEREIGN_CORE_RE.sub("<redacted-sovereign-endpoint>", out)
        out = _VAULT_ENDPOINT_RE.sub("<redacted-vault-endpoint>", out)
        out = _SOVEREIGN_RE.sub("<redacted-sovereign-endpoint>", out)
        out = _IPV4_RE.sub("<redacted-ip4>", out)
        out = _IPV6_BRACKETED_RE.sub(_replace_bracketed_ipv6, out)
        out = _IPV6_RE.sub("<redacted-ip6>", out)
        out = _HOST_KV_EQ_RE.sub(lambda m: f"{m.group(1)}=<redacted-host>", out)
        out = _HOST_KV_COLON_RE.sub(lambda m: f"{m.group(2)}=<redacted-host>", out)
        unique_hosts = sorted(
            {
                normalize_untrusted_text(str(h)).strip()
                for h in known_hostnames
                if str(h or "").strip()
            },
            key=len,
            reverse=True,
        )
        for host in unique_hosts:
            if len(host) < 2 or host.lower() in _ALLOWED_PUBLIC_DOMAINS:
                continue
            pat = re.compile(rf"(?i)(?<![A-Za-z0-9_-]){re.escape(host)}(?![A-Za-z0-9_-])")
            out = pat.sub("<redacted-host>", out)
        out = _FQDN_RE.sub(_replace_fqdn, out)
        return out

    def _scrub_always_barred(self, norm: str) -> str:
        """Redact secrets strictly barred across ALL egress modes (including `raw-local`)."""
        out = _REG_TOKEN_RE.sub("<redacted-jwt>", norm)
        out = _REG_TOKEN_CONN_RE.sub(lambda m: f"{m.group(1)}=<redacted>", out)
        out = _REG_TOKEN_COLON_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}: {m.group(1)}<redacted>{m.group(1)}"
            if m.group(1)
            else f"{m.group(2)}: <redacted>",
            out,
        )
        out = _REG_INFO_NESTED_TOKEN_RE.sub(
            lambda m: f"{m.group(1)}{m.group(3)}token{m.group(3)}: {m.group(3)}<redacted>{m.group(3)}"
            if m.group(3)
            else f"{m.group(1)}token: <redacted>",
            out,
        )
        return out

    def scrub_string(self, text: str) -> str:
        norm = normalize_untrusted_text(text)
        if self.egress_mode == "raw-local":
            return self._scrub_always_barred(norm)
        return self._scrub_redacted(norm)

    def _scrub_and_truncate_internal(
        self,
        text: str,
        *,
        max_bytes: int = MAX_ARC_OUTPUT_BYTES,
        known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
        force_redact: bool = False,
    ) -> tuple[str, bool]:
        norm = normalize_untrusted_text(text)
        if self.egress_mode == "raw-local" and not force_redact:
            scrubbed = self._scrub_always_barred(norm)
        else:
            scrubbed = self._scrub_redacted(norm, known_hostnames=known_hostnames)
        return truncate_utf8_bytes(scrubbed, max_bytes=max_bytes)

    def scrub_and_truncate(
        self,
        text: str,
        *,
        max_bytes: int = MAX_ARC_OUTPUT_BYTES,
        known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
    ) -> tuple[str, bool]:
        """Redact untrusted text BEFORE truncating to at most `max_bytes` UTF-8 bytes."""
        return self._scrub_and_truncate_internal(
            text,
            max_bytes=max_bytes,
            known_hostnames=known_hostnames,
            force_redact=False,
        )

    def sanitize_arc_instance_view(
        self,
        instance_view: Any,
        *,
        max_output_bytes: int = MAX_ARC_OUTPUT_BYTES,
        known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
    ) -> dict[str, Any]:
        """Treat Arc `instanceView` output strictly as untrusted data; always redact-before-truncate."""
        if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes < 0:
            raise ValueError("max_output_bytes must be a non-negative integer.")
        cap = min(max_output_bytes, MAX_ARC_OUTPUT_BYTES)

        if isinstance(instance_view, dict):
            iv = instance_view
            if (
                "instanceView" in iv
                and isinstance(iv["instanceView"], dict)
                and "executionState" not in iv
                and "output" not in iv
            ):
                iv = iv["instanceView"]
            raw_state = iv.get("executionState")
            exec_state = raw_state if isinstance(raw_state, str) and raw_state in _ARC_EXECUTION_STATES else "Unknown"
            raw_exit = iv.get("exitCode")
            exit_code = int(raw_exit) if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
            raw_out = _serialize_untrusted_field(iv.get("output") if "output" in iv else iv.get("stdout", ""))
            raw_err = _serialize_untrusted_field(iv.get("error") if "error" in iv else iv.get("stderr", ""))
        elif instance_view is None:
            exec_state = "Unknown"
            exit_code = None
            raw_out = ""
            raw_err = ""
        else:
            exec_state = "Unknown"
            exit_code = None
            raw_out = _serialize_untrusted_field(instance_view)
            raw_err = ""

        redacted_out, out_trunc = self._scrub_and_truncate_internal(
            raw_out,
            max_bytes=cap,
            known_hostnames=known_hostnames,
            force_redact=True,
        )
        redacted_err, err_trunc = self._scrub_and_truncate_internal(
            raw_err,
            max_bytes=cap,
            known_hostnames=known_hostnames,
            force_redact=True,
        )
        return {
            "executionState": exec_state,
            "exitCode": exit_code,
            "redactedOutput": redacted_out,
            "redactedError": redacted_err,
            "outputBytes": len(redacted_out.encode("utf-8")),
            "errorBytes": len(redacted_err.encode("utf-8")),
            "truncated": bool(out_trunc or err_trunc),
            "redacted": True,
            "_untrusted": True,
        }

    def filter_and_scrub(
        self,
        value: Any,
        *,
        allow_keys: set[str] | None = None,
        _in_reg_info: bool = False,
    ) -> Any:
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
                k_lower = k.lower() if isinstance(k, str) else ""
                if (
                    k_lower in _ALWAYS_BARRED_DICT_KEYS
                    or k_lower.endswith(".registrationinfo.token")
                    or (_in_reg_info and k_lower == "token")
                ):
                    out[k] = "<redacted>"
                    continue
                cleaned = self.filter_and_scrub(
                    v,
                    allow_keys=None,
                    _in_reg_info=(k_lower == "registrationinfo"),
                )
                if cleaned is not None:
                    out[k] = cleaned
            return out
        if isinstance(value, list):
            cleaned_list: list[Any] = []
            for item in value:
                if is_ghost_trap_record(item):
                    continue
                cleaned = self.filter_and_scrub(item, allow_keys=allow_keys, _in_reg_info=_in_reg_info)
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
