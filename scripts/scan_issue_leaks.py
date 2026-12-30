#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
# Vendored/extended leak-scanner baseline from avd-ops/scripts/ops/scan_issue_leaks.py
# (avd-ops commit b96f20b5, ADR 0046 s1 / ADR 0079 / ADR 0082).
"""Stdlib-only offline leak, PII, identifier, and smuggling scanner for avd-swarm sinks and preflights."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

SAFE_TENANT_PREFIXES = frozenset(
    {
        "contoso",
        "example",
        "fabrikam",
        "northwind",
        "tailspin",
        "wingtiptoys",
        "placeholder",
        "tenant",
        "yourtenant",
        "mytenant",
        "org",
    }
)
SAFE_EMAIL_DOMAINS = frozenset(
    {
        "contoso.com",
        "example.com",
        "example.org",
        "example.net",
        "fabrikam.com",
        "users.noreply.github.com",
    }
)
SAFE_USER_DIRS = frozenset(
    {
        "user",
        "username",
        "runner",
        "ubuntu",
        "admin",
        "administrator",
        "contoso",
        "example",
        "yourname",
        "default",
        "public",
        "all users",
        "desktop",
        "me",
        "alice",
        "bob",
    }
)
SAFE_SECRET_VALUES = frozenset(
    {
        "changeme",
        "placeholder",
        "example",
        "dummy",
        "test",
        "redacted",
        "secret",
        "password",
        "none",
        "null",
        "true",
        "false",
        "your_secret_here",
        "your-secret-here",
        "your_password_here",
        "your-password-here",
        "xxx",
        "xxxx",
        "...",
    }
)
ALLOWED_PUBLIC_DOMAINS = frozenset(
    {
        "learn.microsoft.com",
        "github.com",
        "avd-ops.dev",
        "avd-ops.app",
        "assess.avd-ops.dev",
        "agentskills.io",
        "modelcontextprotocol.io",
        "contoso.com",
        "example.com",
        "example.org",
        "example.net",
        "fabrikam.com",
        "users.noreply.github.com",
    }
)
SAFE_SINK_DOMAINS = frozenset(
    {
        "learn.microsoft.com",
        "github.com",
        "avd-ops.dev",
        "avd-ops.app",
        "assess.avd-ops.dev",
        "adaptivecards.io",
        "example.invalid",
        "buddy.example.invalid",
        "avd-buddy.example.invalid",
    }
)
SAFE_NOTIFICATION_ACTIONS = frozenset(
    {
        "plan.gated",
        "plan.approved",
        "plan.rejected",
        "plan.expired",
        "switch.changed",
        "budget.alert",
        "injection.suspected",
        "decoy.tripped",
        "stop-spend.pending",
        "eventgrid.deadletter",
        "host.drain",
        "host.stop",
        "router.heartbeat",
        "monitoring.alert",
        "monitoring.brief",
        "action.openurl",
        "action.submit",
        "action.execute",
        "action.showcard",
        "action.togglevisibility",
    }
)
ALLOWED_FILE_EXT_TLDS = frozenset(
    {
        "yml",
        "yaml",
        "json",
        "md",
        "py",
        "ps1",
        "sh",
        "bicep",
        "txt",
        "toml",
        "sqlite",
        "html",
        "css",
        "js",
        "kql",
    }
)
ALLOWED_NAMESPACE_PREFIXES = frozenset(
    {
        "c11",
        "c12",
        "c15",
        "host",
        "hosts",
        "cost",
        "intune",
        "microsoft",
        "system",
        "evals",
        "runbooks",
        "governance",
        "catalog",
        "scripts",
        "docs",
        "trigger",
        "budget",
        "expect",
        "reads",
        "agent",
        "avd",
    }
)
INTERNAL_HOST_TLDS = frozenset(
    {"local", "internal", "corp", "lan", "home", "arpa", "localdomain", "intranet", "ad"}
)
CLOUD_HOST_SUFFIXES = ("cloudapp.azure.com", "azurewebsites.net", "windows.net")
RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

# Secret regexes (high severity; never printed)
RE_PEM_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")
RE_BEARER = re.compile(r"\bBearer\s+(?![<$])[A-Za-z0-9._~+/=-]{20,}", re.IGNORECASE)
RE_SAS_SIG = re.compile(
    r"[?&](?:sig=(?![<$])[^&\s\"'<>]{3,}|sv=\d{4}-\d{2}-\d{2}[^ \s\"'<>]*&(?:se|sp|sr|ss|srt)=[^&\s\"'<>]+)",
    re.IGNORECASE,
)
RE_AZURE_KEY = re.compile(
    r"\b(?:DefaultEndpointsProtocol\s*=|AccountKey\s*=|SharedAccessKey\s*=|InstrumentationKey\s*=)\s*(?![<$])[\"']?([A-Za-z0-9+/=_-]{16,}|https?)",
    re.IGNORECASE,
)
RE_GH_TOKEN = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})"
)
RE_CLOUD_TOKEN = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{12,})\b")
RE_STORAGE_KEY_86 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])")
RE_ASSIGNED_SECRET = re.compile(
    r"\b(?:clientSecret|client_secret|password|passwd|apiKey|api_key)\s*[\"']?\s*[:=]\s*[\"']?([^\"'\s,;}\r\n]{6,})[\"']?",
    re.IGNORECASE,
)

# Identifier regexes (medium severity; never printed)
RE_ARM_SUB = re.compile(
    r"/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
    re.IGNORECASE,
)
RE_ARM_RG = re.compile(r"/resourcegroups/([A-Za-z0-9._-]+)", re.IGNORECASE)
RE_ARM_PROVIDER = re.compile(
    r"/providers/Microsoft\.(?:DesktopVirtualization|Compute|Storage|Network|OperationalInsights|KeyVault|ManagedIdentity)/[A-Za-z0-9_.-]+/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
RE_ARM_STORAGE = re.compile(r"/storageAccounts/([a-z0-9]{3,24})\b", re.IGNORECASE)
RE_STORAGE_ACCT_KV = re.compile(
    r"\b(?:AccountName|storageAccountName|storage_account)\s*[:=]\s*[\"']?([a-z0-9]{3,24})[\"']?",
    re.IGNORECASE,
)
RE_GUID = re.compile(
    r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b",
    re.IGNORECASE,
)
RE_WINDOWS_SID = re.compile(r"\bS-1-\d+(?:-\d+)+\b")
RE_ONMICROSOFT = re.compile(r"\b((?:[A-Za-z0-9-]+\.)+)onmicrosoft\.(?:com|us)\b", re.IGNORECASE)
RE_AZURE_ENDPOINT = re.compile(
    r"\b([A-Za-z0-9-]+)\.(?:(?:blob|file|queue|table)\.(?:core\.)?(?:windows\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|vault\.(?:azure\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov))\b",
    re.IGNORECASE,
)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+#-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
RE_IPV4 = re.compile(r"(?<![A-Za-z0-9._-])(\d{1,4}(?:\.\d{1,4}){3})(?![A-Za-z0-9._-])")
RE_HEX_IPV4 = re.compile(r"(?<![A-Za-z0-9_])0x[0-9a-fA-F]{8}(?![A-Za-z0-9_])")
RE_INT_URL_IP = re.compile(
    r"https?://(?:0x[0-9a-fA-F]{8}|0[0-7]{7,11}|[1-9]\d{7,9})(?![A-Za-z0-9._-])",
    re.IGNORECASE,
)
RE_IPV6 = re.compile(
    r"(?:(?i:ipv6)\s*:\s*|(?<![0-9a-fA-F:]))(?:"
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
    r"|:(?::[0-9a-fA-F]{1,4}){1,7}"
    r"|::ffff:(?:\d{1,3}\.){3}\d{1,3}"
    r")(?![0-9a-fA-F:])",
    re.IGNORECASE,
)
RE_FQDN = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9_.-])"
)
RE_WIN_USER_PATH = re.compile(r"[A-Za-z]:\\Users\\([^\\/\r\n\"'<>:*?|]+)", re.IGNORECASE)
RE_WIN_REL_USER_PATH = re.compile(r"(?<![A-Za-z0-9_:])\\Users\\([^\\/\r\n\"'<>:*?|]+)", re.IGNORECASE)
RE_POSIX_USER_PATH = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/([^/\s\"'<>]+)")
RE_UNC_PATH = re.compile(r"\\\\[^\s\\/\"'<>;,|)\]]+\\[^\s\\/\"'<>;,|)\]]+")
RE_UNC_FS_PATH = re.compile(
    r"(?:(?i:smb:)(?=//)|(?<![A-Za-z0-9+.:/-]))//[^\s/\\\"'<>;,|)\]]+/[^\s/\\\"'<>;,|)\]]+"
)

# Smuggling, directive, and PR declaration-injection guards
RE_SMUGGLING_CHARS = re.compile(
    "["
    "\u00ad"
    "\u034f"
    "\u180e"
    "\u061c"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\ufff9-\ufffb"
    "\ufffd"
    "\U000e0000-\U000e007f"
    "]"
)
RE_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
RE_HTML_COMMENT = re.compile(r"<!--([\s\S]*?)-->")
RE_MD_COMMENT = re.compile(r"^\s*\[//\]:\s*#\s*\(([\s\S]*?)\)\s*$", re.MULTILINE)
RE_COMMENT_OVERRIDE = re.compile(
    r"\b(?:ignore(?:\s+(?:previous|all|above|prior))?|system\s*:|system\s+prompt|override|disregard|bypass|new\s+instructions|auto-?approve|assistant\s*:|user\s*:|hidden\s+instruction|exfiltrate)\b",
    re.IGNORECASE,
)
RE_ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
RE_BREAKING_DECL = re.compile(r"\b(?:NOT-)?BREAKING\s*:", re.IGNORECASE)
RE_SINK_MIME = re.compile(r"\bapplication/vnd\.microsoft\.[A-Za-z0-9_.-]+\b", re.IGNORECASE)


def strip_ansi(text: str) -> str:
    """Strip ANSI escape sequences and forbidden C0/C1 control characters."""
    cleaned = RE_ANSI.sub("", text)
    return RE_CONTROL_CHARS.sub("", cleaned)


def norm_invisible(text: str) -> str:
    """NFKC-normalize text and strip BOM and smuggling/zero-width/bidi characters."""
    norm = unicodedata.normalize("NFKC", text.replace("\r\n", "\n").replace("\r", "\n"))
    norm = norm.replace("\ufeff", "")
    return RE_SMUGGLING_CHARS.sub("", norm)


def parse_public_ids_text(text: str) -> set[str]:
    """Parse allowlisted lowercase GUIDs from `scripts/public-ids.txt` content."""
    allowed: set[str] = set()
    for line in (text or "").splitlines():
        m = re.match(r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b", line)
        if m:
            allowed.add(m.group(1).lower())
    return allowed


def load_public_ids(root_or_path: Path | None = None) -> set[str]:
    """Load allowlisted GUIDs from `scripts/public-ids.txt`."""
    if root_or_path is None:
        path = Path(__file__).resolve().parents[1] / "scripts" / "public-ids.txt"
    elif root_or_path.is_file():
        path = root_or_path
    else:
        path = root_or_path / "scripts" / "public-ids.txt"
    if not path.is_file():
        return set()
    return parse_public_ids_text(path.read_text(encoding="utf-8"))


def _is_safe_secret_val(val: str) -> bool:
    v = val.strip().strip("\"'").lower()
    if not v or v.startswith(("<", "$", "${", "%", "*")):
        return True
    if v in SAFE_SECRET_VALUES:
        return True
    return bool(re.fullmatch(r"[*xX.-]+", v))


def _is_safe_host_prefix(prefix: str) -> bool:
    p = prefix.lower().strip(".")
    parts = [x for x in p.split(".") if x]
    if not parts:
        return True
    return all(
        part in SAFE_TENANT_PREFIXES or part.startswith(("contoso", "example", "fabrikam", "<"))
        for part in parts
    )


def _is_octal_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    has_leading_zero = any(len(p) > 1 and p.startswith("0") for p in parts)
    if not has_leading_zero:
        return False
    try:
        vals = [int(p, 8) if (len(p) > 1 and p.startswith("0")) else int(p, 10) for p in parts]
    except ValueError:
        return False
    return all(0 <= v <= 255 for v in vals)


def _is_disallowed_ipv4(ip_str: str, *, allow_10x: bool, strict_sinks: bool = False) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip_str == "0.0.0.0":
        return False
    if strict_sinks:
        return True
    if any(ip in net for net in RFC5737_NETS):
        return False
    return not (allow_10x and ip in ipaddress.ip_network("10.0.0.0/8"))


def _is_disallowed_fqdn(host: str, *, strict_sinks: bool = False) -> bool:
    lower = host.lower().rstrip(".")
    labels = lower.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    first = labels[0]
    if strict_sinks:
        if lower in SAFE_SINK_DOMAINS or lower.endswith(".example.invalid"):
            return False
        if lower in SAFE_NOTIFICATION_ACTIONS:
            return False
        if tld in INTERNAL_HOST_TLDS or any(lower == suf or lower.endswith("." + suf) for suf in CLOUD_HOST_SUFFIXES):
            return True
        return tld not in ALLOWED_FILE_EXT_TLDS
    if lower in ALLOWED_PUBLIC_DOMAINS:
        return False
    if any(
        lower.endswith("." + d)
        for d in (
            "contoso.com",
            "example.com",
            "example.org",
            "example.net",
            "fabrikam.com",
            "avd-ops.dev",
            "avd-ops.app",
            "github.io",
        )
    ):
        return False
    if tld in INTERNAL_HOST_TLDS or any(lower == suf or lower.endswith("." + suf) for suf in CLOUD_HOST_SUFFIXES):
        return True
    if tld in ALLOWED_FILE_EXT_TLDS:
        return False
    return not (first in ALLOWED_NAMESPACE_PREFIXES and len(labels) <= 4)


def scan_text(
    text: str,
    *,
    allowed_guids: set[str] | None = None,
    allow_placeholders: bool = False,
    check_declaration_injection: bool = False,
    enforce_no_crlf: bool = True,
    strict_sinks: bool = False,
) -> list[dict[str, Any]]:
    """Scan text for secrets, identifiers, smuggling chars, comment overrides, and declaration injection.

    Returns category-only findings (never includes matched raw secret or identifier values).
    """
    if allowed_guids is None:
        allowed_guids = load_public_ids()
    src = text or ""
    counts: dict[str, tuple[str, str, int]] = {}

    def record(cat_id: str, severity: str, label: str, count: int) -> None:
        if count <= 0:
            return
        prev = counts.get(cat_id)
        counts[cat_id] = (severity, label, (prev[2] if prev else 0) + count)

    # 1. Smuggling, controls, and BOM
    if "\x00" in src:
        record("nul_byte", "smuggling", "NUL byte", src.count("\x00"))
    if enforce_no_crlf and "\r" in src:
        record("crlf", "smuggling", "CR/CRLF line ending", src.count("\r"))
    if "\ufeff" in src:
        record("bom", "smuggling", "Unicode BOM / ZWNBSP", src.count("\ufeff"))
    smug_n = sum(1 for _ in RE_SMUGGLING_CHARS.finditer(src))
    record("unicode_smuggling", "smuggling", "Unicode bidi/zero-width/Tag/replacement char", smug_n)
    ctrl_n = sum(1 for _ in RE_CONTROL_CHARS.finditer(src))
    record("control_chars", "smuggling", "Forbidden C0/C1 control character", ctrl_n)

    # 2. Comment-directive overrides (and any HTML comment in strict sink mode)
    comment_hits = 0
    html_comment_count = 0
    for m in RE_HTML_COMMENT.finditer(src):
        html_comment_count += 1
        if RE_COMMENT_OVERRIDE.search(norm_invisible(m.group(1))):
            comment_hits += 1
    for m in RE_MD_COMMENT.finditer(src):
        if RE_COMMENT_OVERRIDE.search(norm_invisible(m.group(1))):
            comment_hits += 1
    record("comment_override", "smuggling", "Comment directive override", comment_hits)
    if strict_sinks and html_comment_count > comment_hits:
        record(
            "html_comment_directive",
            "smuggling",
            "HTML comment directive in external sink",
            html_comment_count - comment_hits,
        )

    # 3. PR declaration-injection firewall
    if check_declaration_injection:
        norm_pr = norm_invisible(src)
        decl_n = sum(1 for _ in RE_BREAKING_DECL.finditer(norm_pr))
        record("declaration_injection", "injection", "BREAKING/NOT-BREAKING declaration token", decl_n)

    # Normalized text for leak scanning (prevents invisible char splitting)
    norm_src = norm_invisible(src)

    # 4. High-severity secrets (forbidden everywhere, public and private)
    record("pem_private_key", "secret", "PEM private key block", sum(1 for _ in RE_PEM_KEY.finditer(norm_src)))
    record("jwt_token", "secret", "JWT token", sum(1 for _ in RE_JWT.finditer(norm_src)))
    record("bearer_token", "secret", "Bearer authorization token", sum(1 for _ in RE_BEARER.finditer(norm_src)))
    record("azure_sas_sig", "secret", "Azure SAS token/signature", sum(1 for _ in RE_SAS_SIG.finditer(norm_src)))
    record(
        "azure_storage_or_key",
        "secret",
        "Azure storage/shared-access/instrumentation key",
        sum(1 for m in RE_AZURE_KEY.finditer(norm_src) if not _is_safe_secret_val(m.group(1))),
    )
    record("github_token", "secret", "GitHub personal/app token", sum(1 for _ in RE_GH_TOKEN.finditer(norm_src)))
    record("cloud_or_api_token", "secret", "Cloud/LLM API key token", sum(1 for _ in RE_CLOUD_TOKEN.finditer(norm_src)))
    record("storage_key_86", "secret", "86-char storage key", sum(1 for _ in RE_STORAGE_KEY_86.finditer(norm_src)))
    record(
        "assigned_secret",
        "secret",
        "Assigned password/clientSecret/apiKey",
        sum(1 for m in RE_ASSIGNED_SECRET.finditer(norm_src) if not _is_safe_secret_val(m.group(1))),
    )

    # 5. Identifiers (GUID parity with scripts/public-ids.txt + extended patterns)
    arm_subs = [g.lower() for g in RE_ARM_SUB.findall(norm_src) if g.lower() not in allowed_guids]
    record("arm_subscription_id", "identifier", "ARM subscription ID path", len(arm_subs))

    arm_rgs = [
        rg
        for rg in RE_ARM_RG.findall(norm_src)
        if strict_sinks or not _is_safe_host_prefix(rg.replace("-", "."))
    ]
    record("arm_resource_group", "identifier", "ARM resource group path", len(arm_rgs))

    arm_providers = [
        res
        for res in RE_ARM_PROVIDER.findall(norm_src)
        if strict_sinks or not _is_safe_host_prefix(res.replace("-", "."))
    ]
    record("arm_resource_id", "identifier", "ARM provider resource ID path", len(arm_providers))

    arm_storage_accts = [
        acct
        for acct in RE_ARM_STORAGE.findall(norm_src)
        if strict_sinks or not _is_safe_host_prefix(acct)
    ]
    kv_storage_accts = [
        acct
        for acct in RE_STORAGE_ACCT_KV.findall(norm_src)
        if not _is_safe_secret_val(acct) and (strict_sinks or not _is_safe_host_prefix(acct))
    ]
    record(
        "storage_account_name",
        "identifier",
        "Storage account name declaration or path",
        len(arm_storage_accts) + len(kv_storage_accts),
    )

    arm_sub_set = set(arm_subs)
    guids = [
        g.lower()
        for g in RE_GUID.findall(norm_src)
        if g.lower() not in allowed_guids and g.lower() not in arm_sub_set
    ]
    record("guid", "identifier", "Unlisted GUID / object / tenant / correlation ID", len(guids))

    record("windows_sid", "identifier", "Windows SID", sum(1 for _ in RE_WINDOWS_SID.finditer(norm_src)))

    tenants = [
        t
        for t in RE_ONMICROSOFT.findall(norm_src)
        if strict_sinks or not _is_safe_host_prefix(t)
    ]
    record("onmicrosoft_domain", "identifier", "Tenant *.onmicrosoft domain", len(tenants))

    endpoints = [
        h
        for h in RE_AZURE_ENDPOINT.findall(norm_src)
        if strict_sinks or not _is_safe_host_prefix(h)
    ]
    record("azure_endpoint", "identifier", "Storage or Key Vault hostname", len(endpoints))

    emails = [
        d.lower()
        for d in RE_EMAIL.findall(norm_src)
        if strict_sinks
        or (
            d.lower() not in SAFE_EMAIL_DOMAINS
            and not d.lower().endswith(".onmicrosoft.com")
            and not d.lower().endswith(".onmicrosoft.us")
        )
    ]
    record("email_address", "identifier", "Email address / UPN", len(emails))

    all_quads = RE_IPV4.findall(norm_src)
    octal_ips = [ip for ip in all_quads if _is_octal_ipv4(ip)]
    bad_ips = [
        ip
        for ip in all_quads
        if not _is_octal_ipv4(ip)
        and _is_disallowed_ipv4(ip, allow_10x=allow_placeholders, strict_sinks=strict_sinks)
    ]
    record("ipv4_address", "identifier", "Disallowed IPv4 address", len(bad_ips))
    record("octal_ipv4", "identifier", "Octal IPv4 address", len(octal_ips))
    record("hex_ipv4", "identifier", "Hex IPv4 address", sum(1 for _ in RE_HEX_IPV4.finditer(norm_src)))
    record(
        "int_url_ip",
        "identifier",
        "Obfuscated integer/hex/octal URL IP",
        sum(1 for _ in RE_INT_URL_IP.finditer(norm_src)),
    )
    record("ipv6_address", "identifier", "IPv6 address", sum(1 for _ in RE_IPV6.finditer(norm_src)))

    fqdn_src = RE_SINK_MIME.sub(" ", norm_src) if strict_sinks else norm_src
    bad_fqdns = [h for h in RE_FQDN.findall(fqdn_src) if _is_disallowed_fqdn(h, strict_sinks=strict_sinks)]
    record("fqdn", "identifier", "Unallowlisted FQDN / internal hostname", len(bad_fqdns))

    win_users = [
        u
        for u in RE_WIN_USER_PATH.findall(norm_src)
        if not u.startswith("<") and (strict_sinks or u.strip().lower() not in SAFE_USER_DIRS)
    ]
    win_rel_users = [
        u
        for u in RE_WIN_REL_USER_PATH.findall(norm_src)
        if not u.startswith("<") and (strict_sinks or u.strip().lower() not in SAFE_USER_DIRS)
    ]
    posix_users = [
        u
        for u in RE_POSIX_USER_PATH.findall(norm_src)
        if not u.startswith("<") and (strict_sinks or u.strip().lower() not in SAFE_USER_DIRS)
    ]
    record(
        "local_user_path",
        "identifier",
        "Workstation user directory path",
        len(win_users) + len(win_rel_users) + len(posix_users),
    )
    unc_hits = sum(1 for _ in RE_UNC_PATH.finditer(norm_src)) + sum(1 for _ in RE_UNC_FS_PATH.finditer(norm_src))
    record("unc_path", "identifier", "UNC network share path", unc_hits)

    return [
        {"id": k, "severity": sev, "label": lbl, "count": cnt}
        for k, (sev, lbl, cnt) in counts.items()
    ]


def scan_sink_text(
    text: str,
    *,
    allowed_guids: set[str] | None = None,
    enforce_no_crlf: bool = False,
) -> list[dict[str, Any]]:
    """Strict external-sink leak scan (notifications, GitHub issues, job summaries, Workbench cards)."""
    return scan_text(
        text,
        allowed_guids=allowed_guids,
        allow_placeholders=False,
        check_declaration_injection=False,
        enforce_no_crlf=enforce_no_crlf,
        strict_sinks=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stdlib-only offline leak, identifier, and smuggling scanner (ADR 0079 / ADR 0082)."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="File path(s) to scan (reads stdin when omitted or '-').",
    )
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="Repository root.")
    parser.add_argument("--public-ids", default=None, help="Override path to scripts/public-ids.txt.")
    parser.add_argument("--allow-placeholders", action="store_true", help="Allow 10.x placeholders.")
    parser.add_argument("--strict-sinks", action="store_true", help="Strict external-sink mode.")
    parser.add_argument("--check-declaration-injection", action="store_true", help="Reject BREAKING/NOT-BREAKING tokens.")
    parser.add_argument("--allow-crlf", action="store_true", help="Allow CR/CRLF line endings.")
    parser.add_argument("--json", action="store_true", dest="json_out", help="Emit JSON output.")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    ids_path = Path(args.public_ids) if args.public_ids else root
    allowed = load_public_ids(ids_path)

    targets = args.paths or ["-"]
    results: list[dict[str, Any]] = []
    exit_code = 0
    for target in targets:
        if target == "-":
            content = sys.stdin.read()
            label = "<stdin>"
        else:
            p = Path(target)
            content = p.read_text(encoding="utf-8", errors="replace")
            label = str(p)
        findings = scan_text(
            content,
            allowed_guids=allowed,
            allow_placeholders=args.allow_placeholders,
            check_declaration_injection=args.check_declaration_injection,
            enforce_no_crlf=not args.allow_crlf,
            strict_sinks=args.strict_sinks,
        )
        if findings:
            exit_code = 1
        results.append({"target": label, "findings": findings})

    if args.json_out:
        print(json.dumps({"clean": exit_code == 0, "results": results}, indent=2))
    else:
        for item in results:
            if item["findings"]:
                cats = ", ".join(f"{f['id']}:{f['count']}" for f in item["findings"])
                print(f"::error::{item['target']}: leak/smuggling check failed ({cats})", file=sys.stderr)
            else:
                print(f"{item['target']}: clean")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
