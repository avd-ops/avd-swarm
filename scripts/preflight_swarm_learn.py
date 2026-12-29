#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
# Vendored/extended leak-scanner baseline from avd-ops/scripts/ops/scan_issue_leaks.py
# (avd-ops commit b96f20b5, ADR 0046 s1 / ADR 0079).
"""Stdlib-only offline preflight for the avd-swarm `swarm-learn` skill (ADR 0079).

Enforces:
- Verified `governance/protected-paths.json` sidecar (schema + sourceSha256 against
  `governance/protected-paths.yml` bytes) plus hardcoded self-protection for
  `scripts/preflight_swarm_learn.py`, `governance/protected-paths.json`,
  `evals/baselines/**`, `evals/voice/stance_cases.yml`, `spikes/s1a/evals/**`,
  and existing runbooks tracked on `<base>`.
- Escalation of protected-path requests into flagged local proposal artifacts (`exit 1`).
- Signal-quality gate: observed failure/correction + append-only `evals/` regression
  case with `--eval-delta-proof` (`baseFailed: true`, `headPassed: true`), OR
  `--pure-kb-lesson` strictly for local `handoff/` stubs targeting `avd-ops/docs/knowledge/`.
- Merge-base append-only `evals/` verification via `sys.executable` `yaml.safe_load`
  subprocess probe (failing closed if PyYAML is absent; zero partial YAML parser).
- Fail-closed validation of new `realpath`-confined `runbooks/<agent>/<single-segment>.md`
  (`trigger: {manual: true, runMode: read-only}`, `onFail: report` default, `tablePlan: analytics`
  with finite positive `maxScanGb`, allowlisted tools, `budget.tokensUsd <= 0.50`,
  and aggregate daily scheduled `tokensUsd` reporting).
- Allowlisted local `handoff/` stubs targeting `avd-ops/docs/knowledge/` (hard-failing
  `avd-second-brain` and `avd-ops/brain/knowledge/`).
- Strict `$AVD_PRIVATE_REPO` trust-anchor JSON verification via `gh repo view`,
  `GH_HOST` check, canonical `git remote get-url origin` binding, and `--pre-push`.
- Hardened leak, `scripts/public-ids.txt` GUID parity, Unicode smuggling, comment
  directive, PR `BREAKING:`/`NOT-BREAKING:` declaration-injection, 64 KiB / 256 KiB
  size caps, ANSI-stripped 1-screen Capture Preview, and hash-bound `--confirm-sha256`
  + interactive TTY `--apply`.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import sys
import unicodedata
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

SIDECAR_SCHEMA = "avd-swarm-protected-paths-sidecar/v1"
SIDECAR_REL_PATH = "governance/protected-paths.json"
PROTECTED_YML_REL_PATH = "governance/protected-paths.yml"
PROPOSAL_SCHEMA = "avd-swarm-protected-proposal/v1"
HANDOFF_SCHEMA = "avd-swarm-handoff-stub/v1"

MAX_FILE_BYTES = 65536
MAX_TOTAL_BYTES = 262144
NEW_RUNBOOK_MAX_TOKENS_USD = 0.50
MIN_PURE_KB_RATIONALE_CHARS = 40

PURE_KB_JUSTIFICATIONS = frozenset(
    {
        "upstream-doc-fact",
        "architecture-convention",
        "operator-glossary",
        "cost-note",
    }
)

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

HARDCODED_PROTECTED_PATTERNS = (
    "scripts/preflight_swarm_learn.py",
    "governance/protected-paths.json",
    "evals/baselines/**",
    "evals/voice/stance_cases.yml",
    "spikes/s1a/evals/**",
)

ALLOWED_EVAL_APPEND_FILES = frozenset(
    {
        "evals/agents/cases.yml",
        "evals/rag/cases.yml",
        "evals/voice/cases.yml",
    }
)
ALLOWED_EVAL_PREFIXES = ("evals/agents/", "evals/rag/", "evals/voice/")
NEW_RUNBOOK_PATH_RE = re.compile(r"\Arunbooks/([a-z0-9_-]+)/([a-z0-9][a-z0-9-]*)\.md\Z")
PRIVATE_REPO_RE = re.compile(r"\A(?!-)[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")

ALLOWED_HANDOFF_KEYS = frozenset(
    {
        "schema",
        "targetRepo",
        "targetPath",
        "lessonKind",
        "title",
        "summary",
        "evidenceRefs",
        "justification",
        "rationale",
        "createdAtUtc",
        "pureKbLesson",
    }
)
FORBIDDEN_HANDOFF_KEYS = frozenset(
    {
        "rawProse",
        "rawTranscript",
        "rawLog",
        "rawText",
        "transcript",
        "body",
        "content",
    }
)
ALLOWED_KB_REPOS = frozenset({"avd-ops/avd-ops"})
FORBIDDEN_KB_SINKS = ("avd-second-brain", "avd-ops/brain/knowledge")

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
RE_SAS_SIG = re.compile(r"[?&]sig=(?![<$])[^&\s\"'<>]{10,}", re.IGNORECASE)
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
RE_GUID = re.compile(
    r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b",
    re.IGNORECASE,
)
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
RE_POSIX_USER_PATH = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/([^/\s\"'<>]+)")
RE_UNC_PATH = re.compile(r"\\\\[^\s\\/\"'<>;,|)\]]+\\[^\s\\/\"'<>;,|)\]]+")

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
    r"\b(?:ignore(?:\s+(?:previous|all|above|prior))?|system\s*:|system\s+prompt|override|disregard|bypass|new\s+instructions|auto-?approve|assistant\s*:|user\s*:)",
    re.IGNORECASE,
)
RE_ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
RE_BREAKING_DECL = re.compile(r"\b(?:NOT-)?BREAKING\s*:", re.IGNORECASE)


class PreflightError(ValueError):
    """Fail-closed preflight error."""


def _strip_ansi(text: str) -> str:
    cleaned = RE_ANSI.sub("", text)
    return RE_CONTROL_CHARS.sub("", cleaned)


def _norm_invisible(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text.replace("\r\n", "\n").replace("\r", "\n"))
    norm = norm.replace("\ufeff", "")
    return RE_SMUGGLING_CHARS.sub("", norm)


def _is_windows_reserved_name(segment: str) -> bool:
    s = segment.strip().upper()
    if s in WINDOWS_RESERVED_NAMES:
        return True
    stem = s.split(".", 1)[0]
    return stem in WINDOWS_RESERVED_NAMES


def _has_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse)


def _assert_no_symlink_ancestors(path: Path, label: str) -> None:
    cur = Path(os.path.abspath(str(path)))
    anchor = Path(cur.anchor) if cur.anchor else Path("/")
    while cur != anchor:
        if sys.platform != "win32" and cur in (Path("/var"), Path("/tmp")):
            break
        if _has_reparse_or_symlink(cur):
            raise PreflightError(f"{label}: path or ancestor {cur.name!r} is a symlink or junction")
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _strip_win_extended(raw: str) -> str:
    if raw.startswith("\\\\?\\"):
        if raw.upper().startswith("\\\\?\\UNC\\"):
            raise PreflightError("UNC path is forbidden")
        return raw[4:]
    return raw


def _confine_relative_path(root: Path, raw_rel: str, *, allow_missing: bool = False) -> tuple[str, Path]:
    """Validate and realpath-confine a repo-relative path (no symlinks, junctions, ADS, UNC, or reserved names)."""
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        raise PreflightError("Path must be a non-empty string")
    if "\x00" in raw_rel or RE_CONTROL_CHARS.search(raw_rel) or RE_SMUGGLING_CHARS.search(raw_rel):
        raise PreflightError("Path contains forbidden control or smuggling characters")
    if "\\" in raw_rel or raw_rel.startswith("/") or ":" in raw_rel:
        raise PreflightError(f"Path {raw_rel!r} must be relative POSIX without backslashes, drive letters, or ADS")
    parts = [p for p in raw_rel.split("/") if p != ""]
    if not parts or "//" in raw_rel or raw_rel.endswith("/"):
        raise PreflightError(f"Path {raw_rel!r} has empty segments")
    for part in parts:
        if part in (".", ".."):
            raise PreflightError(f"Path {raw_rel!r} contains traversal segment")
        if _is_windows_reserved_name(part):
            raise PreflightError(f"Path {raw_rel!r} contains Windows reserved name {part!r}")

    root_real = Path(_strip_win_extended(os.path.realpath(root)))
    cur = root
    for part in parts:
        cur = cur / part
        if _has_reparse_or_symlink(cur):
            raise PreflightError(f"Path {raw_rel!r} traverses a symlink or reparse point")
    if not allow_missing and not cur.exists():
        raise PreflightError(f"Path {raw_rel!r} does not exist")
    if cur.exists() and cur.is_dir():
        raise PreflightError(f"Path {raw_rel!r} is a directory, expected a file")

    target_real = Path(_strip_win_extended(os.path.realpath(cur)))
    root_cf = os.path.normcase(str(root_real))
    target_cf = os.path.normcase(str(target_real))
    if target_cf != root_cf and not target_cf.startswith(root_cf.rstrip("\\/") + os.sep):
        raise PreflightError(f"Path {raw_rel!r} escapes repository root")
    return "/".join(parts), cur


def _read_no_follow_bytes(path: Path, rel_label: str) -> bytes:
    if _has_reparse_or_symlink(path):
        raise PreflightError(f"{rel_label}: symlinks and junctions are forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise PreflightError(f"{rel_label}: unable to open safely ({exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PreflightError(f"{rel_label}: not a regular file")
        if st.st_size > MAX_FILE_BYTES:
            raise PreflightError(f"{rel_label}: exceeds {MAX_FILE_BYTES} byte limit ({st.st_size} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise PreflightError(f"{rel_label}: exceeds {MAX_FILE_BYTES} byte limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _decode_utf8_text(raw: bytes, label: str, *, allow_crlf: bool = False) -> str:
    if b"\x00" in raw:
        raise PreflightError(f"{label}: binary NUL byte rejected")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise PreflightError(f"{label}: UTF-8 BOM forbidden")
    if not allow_crlf and b"\r" in raw:
        raise PreflightError(f"{label}: CR/CRLF line endings forbidden")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PreflightError(f"{label}: invalid UTF-8 ({exc})") from exc
    if "\ufeff" in text:
        raise PreflightError(f"{label}: mid-file BOM forbidden")
    return text


_YAML_SUBPROCESS_CODE = r"""
import json, sys
try:
    import yaml
except Exception as exc:
    sys.stderr.write(f"PyYAML unavailable: {exc}\n")
    sys.exit(2)

class UniqueKeyLoader(yaml.SafeLoader):
    pass

def _construct_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        except TypeError:
            pass
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)

payload = json.loads(sys.stdin.read())
out = []
for item in payload:
    text = item["text"]
    strict = bool(item.get("strict_unique", False))
    try:
        if strict:
            val = yaml.load(text, Loader=UniqueKeyLoader)
        else:
            val = yaml.safe_load(text)
    except Exception as exc:
        sys.stderr.write(f"YAML parse error in {item.get('label', '<input>')}: {exc}\n")
        sys.exit(1)
    out.append(val)
sys.stdout.write(json.dumps(out))
"""


def _yaml_safe_load_batch(
    items: list[tuple[str, str, bool]],
    *,
    python_exe: str | None = None,
) -> list[Any]:
    """Parse one or more YAML documents strictly via subprocess `yaml.safe_load` (fails closed)."""
    if not items:
        return []
    exe = python_exe or sys.executable
    req_json = json.dumps([{"label": lbl, "text": txt, "strict_unique": uniq} for lbl, txt, uniq in items])
    proc = subprocess.run(
        [exe, "-c", _YAML_SUBPROCESS_CODE],
        input=req_json,
        capture_output=True,
        text=True,
        shell=False,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "unknown YAML subprocess failure").strip()
        raise PreflightError(f"YAML verification failed (fail closed): {detail}")
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise PreflightError(f"YAML subprocess returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, list) or len(parsed) != len(items):
        raise PreflightError("YAML subprocess output count mismatch")
    return parsed


def _matches_pattern(path: str, pattern: str) -> bool:
    p_cf = path.casefold()
    pat_cf = pattern.casefold()
    if pat_cf.endswith("/**"):
        return p_cf.startswith(pat_cf[:-2])
    return fnmatch.fnmatchcase(p_cf, pat_cf)


def _load_protected_sidecar(root: Path, *, python_exe: str | None = None) -> dict[str, Any]:
    yml_rel, yml_path = _confine_relative_path(root, PROTECTED_YML_REL_PATH)
    json_rel, json_path = _confine_relative_path(root, SIDECAR_REL_PATH)
    yml_raw = _read_no_follow_bytes(yml_path, yml_rel)
    yml_text = _decode_utf8_text(yml_raw, yml_rel)
    expected_sha = hashlib.sha256(yml_raw).hexdigest()

    json_raw = _read_no_follow_bytes(json_path, json_rel)
    json_text = _decode_utf8_text(json_raw, json_rel)
    try:
        sidecar = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise PreflightError(f"{SIDECAR_REL_PATH}: invalid JSON ({exc})") from exc

    if not isinstance(sidecar, dict):
        raise PreflightError(f"{SIDECAR_REL_PATH}: sidecar must be a JSON object")
    if sidecar.get("schema") != SIDECAR_SCHEMA:
        raise PreflightError(
            f"{SIDECAR_REL_PATH}: schema mismatch (expected {SIDECAR_SCHEMA!r}, got {sidecar.get('schema')!r})"
        )
    if sidecar.get("sourcePath") != PROTECTED_YML_REL_PATH:
        raise PreflightError(f"{SIDECAR_REL_PATH}: sourcePath mismatch")
    if sidecar.get("sourceSha256") != expected_sha:
        raise PreflightError(
            f"{SIDECAR_REL_PATH}: stale or mismatched sourceSha256 (run python3 scripts/check_protected_paths.py --write)"
        )
    for key in ("agents", "protected", "append_only"):
        val = sidecar.get(key)
        if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
            raise PreflightError(f"{SIDECAR_REL_PATH}: {key!r} must be a list of non-empty strings")

    yml_doc = _yaml_safe_load_batch([(yml_rel, yml_text, True)], python_exe=python_exe)[0]
    if not isinstance(yml_doc, dict) or set(yml_doc.keys()) != {"agents", "protected", "append_only"}:
        raise PreflightError(f"{PROTECTED_YML_REL_PATH}: invalid top-level keys")
    for key in ("agents", "protected", "append_only"):
        if sidecar[key] != yml_doc[key]:
            raise PreflightError(
                f"{SIDECAR_REL_PATH}: {key!r} list does not match {PROTECTED_YML_REL_PATH}"
            )
    for req_pat in ("mcp_server/**", "spikes/**"):
        if req_pat not in sidecar["protected"]:
            raise PreflightError(f"{SIDECAR_REL_PATH}: protected must include {req_pat!r}")
    return sidecar


def _load_public_ids(root: Path) -> set[str]:
    rel, path = _confine_relative_path(root, "scripts/public-ids.txt")
    raw = _read_no_follow_bytes(path, rel)
    text = _decode_utf8_text(raw, rel)
    allowed: set[str] = set()
    for line in text.splitlines():
        m = re.match(r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b", line)
        if m:
            allowed.add(m.group(1).lower())
    return allowed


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


def _is_disallowed_ipv4(ip_str: str, *, allow_10x: bool) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip_str == "0.0.0.0":
        return False
    if any(ip in net for net in RFC5737_NETS):
        return False
    return not (allow_10x and ip in ipaddress.ip_network("10.0.0.0/8"))


def _is_disallowed_fqdn(host: str) -> bool:
    lower = host.lower().rstrip(".")
    labels = lower.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    first = labels[0]
    if lower in ALLOWED_PUBLIC_DOMAINS:
        return False
    if any(lower.endswith("." + d) for d in ("contoso.com", "example.com", "example.org", "example.net", "fabrikam.com", "avd-ops.dev", "avd-ops.app", "github.io")):
        return False
    if tld in INTERNAL_HOST_TLDS or any(lower == suf or lower.endswith("." + suf) for suf in CLOUD_HOST_SUFFIXES):
        return True
    if tld in ALLOWED_FILE_EXT_TLDS:
        return False
    return not (first in ALLOWED_NAMESPACE_PREFIXES and len(labels) <= 4)


def scan_text(
    text: str,
    *,
    allowed_guids: set[str],
    allow_placeholders: bool = False,
    check_declaration_injection: bool = False,
    enforce_no_crlf: bool = True,
) -> list[dict[str, Any]]:
    """Scan text for secrets, identifiers, smuggling chars, comment overrides, and declaration injection.

    Returns category-only findings (never includes matched raw secret or identifier values).
    """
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

    # 2. Comment-directive overrides
    comment_hits = 0
    for m in RE_HTML_COMMENT.finditer(src):
        if RE_COMMENT_OVERRIDE.search(_norm_invisible(m.group(1))):
            comment_hits += 1
    for m in RE_MD_COMMENT.finditer(src):
        if RE_COMMENT_OVERRIDE.search(_norm_invisible(m.group(1))):
            comment_hits += 1
    record("comment_override", "smuggling", "Comment directive override", comment_hits)

    # 3. PR declaration-injection firewall
    if check_declaration_injection:
        norm_pr = _norm_invisible(src)
        decl_n = sum(1 for _ in RE_BREAKING_DECL.finditer(norm_pr))
        record("declaration_injection", "injection", "BREAKING/NOT-BREAKING declaration token", decl_n)

    # Normalized text for leak scanning (prevents invisible char splitting)
    norm_src = _norm_invisible(src)

    # 4. High-severity secrets (forbidden everywhere, public and private)
    record("pem_private_key", "secret", "PEM private key block", sum(1 for _ in RE_PEM_KEY.finditer(norm_src)))
    record("jwt_token", "secret", "JWT token", sum(1 for _ in RE_JWT.finditer(norm_src)))
    record("bearer_token", "secret", "Bearer authorization token", sum(1 for _ in RE_BEARER.finditer(norm_src)))
    record("azure_sas_sig", "secret", "Azure SAS signature", sum(1 for _ in RE_SAS_SIG.finditer(norm_src)))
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
        rg for rg in RE_ARM_RG.findall(norm_src) if not _is_safe_host_prefix(rg.replace("-", "."))
    ]
    record("arm_resource_group", "identifier", "ARM resource group path", len(arm_rgs))

    arm_sub_set = set(arm_subs)
    guids = [
        g.lower()
        for g in RE_GUID.findall(norm_src)
        if g.lower() not in allowed_guids and g.lower() not in arm_sub_set
    ]
    record("guid", "identifier", "Unlisted GUID / object / tenant ID", len(guids))

    tenants = [t for t in RE_ONMICROSOFT.findall(norm_src) if not _is_safe_host_prefix(t)]
    record("onmicrosoft_domain", "identifier", "Tenant *.onmicrosoft domain", len(tenants))

    endpoints = [h for h in RE_AZURE_ENDPOINT.findall(norm_src) if not _is_safe_host_prefix(h)]
    record("azure_endpoint", "identifier", "Storage or Key Vault hostname", len(endpoints))

    emails = [
        d.lower()
        for d in RE_EMAIL.findall(norm_src)
        if d.lower() not in SAFE_EMAIL_DOMAINS
        and not d.lower().endswith(".onmicrosoft.com")
        and not d.lower().endswith(".onmicrosoft.us")
    ]
    record("email_address", "identifier", "Email address / UPN", len(emails))

    all_quads = RE_IPV4.findall(norm_src)
    octal_ips = [ip for ip in all_quads if _is_octal_ipv4(ip)]
    bad_ips = [ip for ip in all_quads if not _is_octal_ipv4(ip) and _is_disallowed_ipv4(ip, allow_10x=allow_placeholders)]
    record("ipv4_address", "identifier", "Disallowed IPv4 address", len(bad_ips))
    record("octal_ipv4", "identifier", "Octal IPv4 address", len(octal_ips))
    record("hex_ipv4", "identifier", "Hex IPv4 address", sum(1 for _ in RE_HEX_IPV4.finditer(norm_src)))
    record("int_url_ip", "identifier", "Obfuscated integer/hex/octal URL IP", sum(1 for _ in RE_INT_URL_IP.finditer(norm_src)))
    record("ipv6_address", "identifier", "IPv6 address", sum(1 for _ in RE_IPV6.finditer(norm_src)))

    bad_fqdns = [h for h in RE_FQDN.findall(norm_src) if _is_disallowed_fqdn(h)]
    record("fqdn", "identifier", "Unallowlisted FQDN / internal hostname", len(bad_fqdns))

    win_users = [
        u for u in RE_WIN_USER_PATH.findall(norm_src) if u.strip().lower() not in SAFE_USER_DIRS and not u.startswith("<")
    ]
    posix_users = [
        u for u in RE_POSIX_USER_PATH.findall(norm_src) if u.strip().lower() not in SAFE_USER_DIRS and not u.startswith("<")
    ]
    record("local_user_path", "identifier", "Workstation user directory path", len(win_users) + len(posix_users))
    record("unc_path", "identifier", "UNC network share path", sum(1 for _ in RE_UNC_PATH.finditer(norm_src)))

    return [
        {"id": k, "severity": sev, "label": lbl, "count": cnt}
        for k, (sev, lbl, cnt) in counts.items()
    ]


def _git_run(root: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=20,
        check=False,
    )
    if check and proc.returncode != 0:
        raise PreflightError(f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
    return proc


def _resolve_merge_base(root: Path, base: str) -> str:
    proc = _git_run(root, ["merge-base", base, "HEAD"], check=False)
    if proc.returncode != 0:
        raise PreflightError(f"Cannot resolve git merge-base {base!r} HEAD: {(proc.stderr or proc.stdout).strip()}")
    sha = proc.stdout.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        raise PreflightError(f"Unexpected merge-base SHA: {sha!r}")
    return sha


def _git_show_bytes(root: Path, rev: str, rel_path: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "-C", str(root), "show", f"{rev}:{rel_path}"],
        capture_output=True,
        shell=False,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _tracked_files_under(root: Path, rev: str, prefix: str) -> set[str]:
    proc = _git_run(root, ["ls-tree", "-r", "--name-only", rev, "--", prefix], check=False)
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _git_diff_name_status(root: Path, merge_base: str) -> list[tuple[str, list[str]]]:
    proc = _git_run(root, ["diff", "--name-status", "-M", "-C", merge_base], check=True)
    changes: list[tuple[str, list[str]]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0][:1]
        changes.append((status, parts[1:]))
    return changes


def _git_untracked_files(root: Path) -> list[str]:
    proc = _git_run(root, ["ls-files", "--others", "--exclude-standard"], check=True)
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _split_front_matter(text: str, rel_label: str) -> tuple[str, str]:
    if not text.startswith("---\n"):
        raise PreflightError(f"{rel_label}: runbook must start with '---' front matter")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise PreflightError(f"{rel_label}: runbook front matter missing closing '---'")
    return text[4:end], text[end + 5 :]


def _collect_existing_eval_ids(root: Path, *, skip_rel: str | None = None, python_exe: str | None = None) -> set[str]:
    yaml_items: list[tuple[str, str, bool]] = []
    evals_root = root / "evals"
    if evals_root.is_dir():
        for path in sorted(evals_root.rglob("*")):
            if not path.is_file() or _has_reparse_or_symlink(path):
                continue
            rel = path.relative_to(root).as_posix()
            if rel == skip_rel or rel.startswith("evals/baselines/"):
                continue
            if not rel.endswith((".yml", ".yaml", ".json")):
                continue
            raw = _read_no_follow_bytes(path, rel)
            txt = _decode_utf8_text(raw, rel)
            yaml_items.append((rel, txt, False))
    docs = _yaml_safe_load_batch(yaml_items, python_exe=python_exe)
    ids: set[str] = set()
    for doc in docs:
        if isinstance(doc, dict) and isinstance(doc.get("cases"), list):
            for c in doc["cases"]:
                if isinstance(c, dict) and isinstance(c.get("id"), str) and c["id"]:
                    ids.add(c["id"])
    return ids


def _validate_eval_cases_append_only(
    root: Path,
    rel: str,
    status: str,
    merge_base: str,
    cand_text: str,
    *,
    python_exe: str | None = None,
) -> tuple[list[str], int]:
    """Verify `evals/*/cases.yml` is strictly append-only vs merge-base via `yaml.safe_load`."""
    if status == "A":
        cand_doc = _yaml_safe_load_batch([(rel, cand_text, True)], python_exe=python_exe)[0]
        if not isinstance(cand_doc, dict) or not isinstance(cand_doc.get("cases"), list) or not cand_doc["cases"]:
            raise PreflightError(f"{rel}: new cases file must define a non-empty 'cases' list")
        existing_ids = _collect_existing_eval_ids(root, skip_rel=rel, python_exe=python_exe)
        added_ids: list[str] = []
        for idx, c in enumerate(cand_doc["cases"]):
            if not isinstance(c, dict) or not isinstance(c.get("id"), str) or not c["id"].strip():
                raise PreflightError(f"{rel}: case #{idx} missing non-empty string 'id'")
            cid = c["id"].strip()
            if cid in existing_ids or cid in added_ids:
                raise PreflightError(f"{rel}: duplicate eval case id {cid!r}")
            added_ids.append(cid)
        return added_ids, len(cand_doc["cases"])

    if status != "M":
        raise PreflightError(f"{rel}: unsupported status {status!r} under evals/ (only append-only A/M allowed)")

    base_bytes = _git_show_bytes(root, merge_base, rel)
    if base_bytes is None:
        raise PreflightError(f"{rel}: cannot load merge-base revision {merge_base}")
    base_text = _decode_utf8_text(base_bytes, f"{merge_base}:{rel}")

    base_doc, cand_doc = _yaml_safe_load_batch(
        [(f"{merge_base}:{rel}", base_text, False), (rel, cand_text, True)],
        python_exe=python_exe,
    )
    if not isinstance(base_doc, dict) or not isinstance(cand_doc, dict):
        raise PreflightError(f"{rel}: top-level YAML must be a mapping")

    base_non_cases = {k: v for k, v in base_doc.items() if k != "cases"}
    cand_non_cases = {k: v for k, v in cand_doc.items() if k != "cases"}
    if base_non_cases != cand_non_cases:
        raise PreflightError(
            f"{rel}: non-'cases' top-level sections (e.g., fixtures) must remain strictly unchanged vs merge-base"
        )

    base_cases = base_doc.get("cases")
    cand_cases = cand_doc.get("cases")
    if not isinstance(base_cases, list) or not isinstance(cand_cases, list):
        raise PreflightError(f"{rel}: 'cases' must be a list")
    if len(cand_cases) <= len(base_cases):
        raise PreflightError(f"{rel}: append-only check requires at least 1 newly appended case")
    if cand_cases[: len(base_cases)] != base_cases:
        raise PreflightError(f"{rel}: existing cases before index {len(base_cases)} were modified, reordered, or deleted")

    other_ids = _collect_existing_eval_ids(root, skip_rel=rel, python_exe=python_exe)
    base_ids = {str(c.get("id")) for c in base_cases if isinstance(c, dict) and c.get("id")}
    seen_ids = other_ids | base_ids
    added_ids = []
    for idx, c in enumerate(cand_cases[len(base_cases) :], start=len(base_cases)):
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) or not c["id"].strip():
            raise PreflightError(f"{rel}: appended case #{idx} missing non-empty string 'id'")
        cid = c["id"].strip()
        if cid in seen_ids:
            raise PreflightError(f"{rel}: duplicate eval case id {cid!r}")
        seen_ids.add(cid)
        added_ids.append(cid)
    return added_ids, len(added_ids)


def _compute_daily_scheduled_tokens_usd(root: Path, *, python_exe: str | None = None) -> float:
    runbooks_dir = root / "runbooks"
    if not runbooks_dir.is_dir():
        return 0.0
    items: list[tuple[str, str, bool]] = []
    for path in sorted(runbooks_dir.rglob("*.md")):
        if path.name == "README.md" or _has_reparse_or_symlink(path):
            continue
        rel = path.relative_to(root).as_posix()
        txt = _decode_utf8_text(_read_no_follow_bytes(path, rel), rel)
        head, _ = _split_front_matter(txt, rel)
        items.append((rel, head, False))
    total = 0.0
    for meta in _yaml_safe_load_batch(items, python_exe=python_exe):
        if not isinstance(meta, dict):
            continue
        trig = meta.get("trigger") if isinstance(meta.get("trigger"), dict) else {}
        if "schedule" in trig:
            bud = meta.get("budget") if isinstance(meta.get("budget"), dict) else {}
            tok = bud.get("tokensUsd")
            if isinstance(tok, (int, float)) and not isinstance(tok, bool) and math.isfinite(tok):
                total += float(tok)
    return round(total, 4)


def _validate_new_runbook(
    root: Path,
    rel: str,
    text: str,
    *,
    confirm_investigate: bool,
    python_exe: str | None = None,
) -> dict[str, Any]:
    m = NEW_RUNBOOK_PATH_RE.match(rel)
    if not m:
        raise PreflightError(
            f"{rel}: new runbook path must match runbooks/<known-agent>/<single-segment>.md"
        )
    agent, segment = m.group(1), m.group(2)
    if _is_windows_reserved_name(segment):
        raise PreflightError(f"{rel}: runbook filename uses reserved Windows name {segment!r}")

    allow_rel = f"governance/allowlists/{agent}.yml"
    if not (root / allow_rel).is_file():
        raise PreflightError(f"{rel}: unknown agent {agent!r} (missing {allow_rel})")
    allow_conf_rel, allow_path = _confine_relative_path(root, allow_rel)
    allow_txt = _decode_utf8_text(_read_no_follow_bytes(allow_path, allow_conf_rel), allow_conf_rel)

    cat_rel, cat_path = _confine_relative_path(root, "catalog/kql/catalog.yml")
    cat_txt = _decode_utf8_text(_read_no_follow_bytes(cat_path, cat_rel), cat_rel)

    head, body = _split_front_matter(text, rel)
    meta, allow_doc, cat_doc = _yaml_safe_load_batch(
        [
            (f"{rel} (front matter)", head, True),
            (allow_conf_rel, allow_txt, False),
            (cat_rel, cat_txt, False),
        ],
        python_exe=python_exe,
    )

    if not isinstance(meta, dict):
        raise PreflightError(f"{rel}: front matter must be a YAML mapping")
    allowed_top = {"id", "version", "title", "trigger", "agent", "reads", "expect", "evidence", "cites", "budget"}
    unknown_top = sorted(set(meta.keys()) - allowed_top - {"proposes"})
    if unknown_top:
        raise PreflightError(f"{rel}: unknown front-matter key(s) {unknown_top}")
    if "proposes" in meta:
        raise PreflightError(f"{rel}: 'proposes:' is forbidden in routine swarm-learn runbooks")
    for req_key in ("id", "version", "title", "trigger", "agent", "reads", "expect", "budget"):
        if req_key not in meta:
            raise PreflightError(f"{rel}: missing required key {req_key!r}")
    if meta.get("agent") != agent:
        raise PreflightError(f"{rel}: agent {meta.get('agent')!r} must match directory {agent!r}")
    expected_id = f"{agent}.{segment}"
    if meta.get("id") != expected_id:
        raise PreflightError(f"{rel}: id {meta.get('id')!r} must equal {expected_id!r}")
    ver = meta.get("version")
    if isinstance(ver, bool) or not isinstance(ver, int) or ver < 1:
        raise PreflightError(f"{rel}: version must be an integer >= 1")
    if not isinstance(meta.get("title"), str) or not meta["title"].strip():
        raise PreflightError(f"{rel}: title must be non-empty text")
    if not re.search(r"^# \S", body, re.MULTILINE):
        raise PreflightError(f"{rel}: body must include a '# ' heading")

    trig = meta.get("trigger")
    if not isinstance(trig, dict):
        raise PreflightError(f"{rel}: trigger must be a mapping")
    if "schedule" in trig or "alert" in trig:
        raise PreflightError(f"{rel}: scheduled/alert runbooks escalate as protected-path proposals (manual: true only)")
    if set(trig.keys()) != {"manual", "runMode"} or trig.get("manual") is not True or trig.get("runMode") != "read-only":
        raise PreflightError(f"{rel}: trigger must be strictly {{manual: true, runMode: read-only}}")

    allow_tools = set((allow_doc or {}).get("tools") or [])
    allow_kql = set((allow_doc or {}).get("kql") or [])
    catalog_by_id = {
        entry["id"]: entry
        for entry in ((cat_doc or {}).get("queries") or [])
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
    }

    reads = meta.get("reads")
    if not isinstance(reads, list) or not reads:
        raise PreflightError(f"{rel}: reads must be a non-empty list")
    read_ids: set[str] = set()
    for idx, read in enumerate(reads):
        if not isinstance(read, dict):
            raise PreflightError(f"{rel}: reads[{idx}] must be a mapping")
        rid = read.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"[a-z][A-Za-z0-9_-]*", rid):
            raise PreflightError(f"{rel}: reads[{idx}].id must be a valid read identifier")
        if rid in read_ids:
            raise PreflightError(f"{rel}: duplicate reads id {rid!r}")
        read_ids.add(rid)
        if "tool" in read and "kql" in read:
            raise PreflightError(f"{rel}: reads[{idx}] cannot specify both tool and kql")
        if "tool" in read:
            tname = read["tool"]
            if not isinstance(tname, str) or tname not in allow_tools:
                raise PreflightError(f"{rel}: reads[{idx}].tool {tname!r} is not in {allow_rel}")
        elif "kql" in read:
            qid = read["kql"]
            if "kql_catalog_run" not in allow_tools:
                raise PreflightError(f"{rel}: agent {agent!r} lacks kql_catalog_run in {allow_rel}")
            if not isinstance(qid, str) or qid not in catalog_by_id:
                raise PreflightError(f"{rel}: reads[{idx}].kql {qid!r} is not in catalog/kql/catalog.yml")
            if qid not in allow_kql:
                raise PreflightError(f"{rel}: reads[{idx}].kql {qid!r} is not in {allow_rel}")
            cat_entry = catalog_by_id[qid]
            if cat_entry.get("tablePlan") != "analytics":
                raise PreflightError(
                    f"{rel}: KQL {qid!r} has tablePlan={cat_entry.get('tablePlan')!r} (must be 'analytics')"
                )
            max_scan = cat_entry.get("maxScanGb")
            if (
                isinstance(max_scan, bool)
                or not isinstance(max_scan, (int, float))
                or not math.isfinite(max_scan)
                or max_scan <= 0
            ):
                raise PreflightError(f"{rel}: KQL {qid!r} missing finite positive maxScanGb")
        else:
            raise PreflightError(f"{rel}: reads[{idx}] must declare 'tool' or 'kql'")

    expect = meta.get("expect")
    if not isinstance(expect, list) or not expect:
        raise PreflightError(f"{rel}: expect must be a non-empty list")
    investigate_count = 0
    for idx, fact in enumerate(expect):
        if not isinstance(fact, dict):
            raise PreflightError(f"{rel}: expect[{idx}] must be a mapping")
        if not isinstance(fact.get("fact"), str) or not re.fullmatch(r"[a-z][A-Za-z0-9_-]*", fact["fact"]):
            raise PreflightError(f"{rel}: expect[{idx}].fact must be a valid identifier")
        if fact.get("from") not in read_ids:
            raise PreflightError(f"{rel}: expect[{idx}].from {fact.get('from')!r} must match a reads[].id")
        if not isinstance(fact.get("measure"), str) or not re.fullmatch(
            r"rows|(?:sum|max|min):[A-Za-z][A-Za-z0-9_]*", fact["measure"]
        ):
            raise PreflightError(f"{rel}: expect[{idx}].measure is invalid")
        if fact.get("op") not in {"eq", "ne", "lt", "le", "gt", "ge"}:
            raise PreflightError(f"{rel}: expect[{idx}].op is invalid")
        val = fact.get("value")
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise PreflightError(f"{rel}: expect[{idx}].value must be a finite number")
        on_fail = fact.get("onFail")
        if on_fail == "report":
            continue
        if on_fail == "investigate":
            investigate_count += 1
            if not confirm_investigate:
                raise PreflightError(
                    f"{rel}: expect[{idx}].onFail: investigate requires --confirm-investigate (default is 'report')"
                )
        else:
            raise PreflightError(f"{rel}: expect[{idx}].onFail must be 'report' or 'investigate'")

    budget = meta.get("budget")
    if not isinstance(budget, dict) or set(budget.keys()) != {"tokensUsd"}:
        raise PreflightError(f"{rel}: budget must be {{tokensUsd: <number>}}")
    tok_usd = budget["tokensUsd"]
    if (
        isinstance(tok_usd, bool)
        or not isinstance(tok_usd, (int, float))
        or not math.isfinite(tok_usd)
        or tok_usd <= 0
        or tok_usd > NEW_RUNBOOK_MAX_TOKENS_USD
    ):
        raise PreflightError(
            f"{rel}: budget.tokensUsd={tok_usd!r} exceeds ceiling {NEW_RUNBOOK_MAX_TOKENS_USD:.2f}"
        )

    return {
        "id": expected_id,
        "agent": agent,
        "tokensUsd": float(tok_usd),
        "investigateCount": investigate_count,
    }


def _validate_handoff_target_path(raw_target_path: Any, rel_label: str) -> str:
    if not isinstance(raw_target_path, str) or not raw_target_path.strip():
        raise PreflightError(f"{rel_label}: targetPath must be a non-empty string")
    if (
        "\\" in raw_target_path
        or ":" in raw_target_path
        or "\x00" in raw_target_path
        or RE_CONTROL_CHARS.search(raw_target_path)
        or RE_SMUGGLING_CHARS.search(raw_target_path)
    ):
        raise PreflightError(f"{rel_label}: targetPath contains forbidden characters")
    cleaned = raw_target_path.strip()
    if cleaned.startswith("/") or cleaned.endswith("/") or "//" in cleaned:
        raise PreflightError(f"{rel_label}: targetPath {cleaned!r} must be relative without leading/trailing/empty slashes")
    segs = cleaned.split("/")
    for seg in segs:
        if not seg or seg in (".", "..") or _is_windows_reserved_name(seg):
            raise PreflightError(f"{rel_label}: targetPath {cleaned!r} contains unsafe segment {seg!r}")
    return "/".join(segs)


def _validate_handoff_stub(
    root: Path,
    stub_path_arg: str,
    *,
    allowed_guids: set[str],
) -> dict[str, Any]:
    raw_p = Path(stub_path_arg)
    if raw_p.is_absolute():
        root_real = Path(_strip_win_extended(os.path.realpath(root)))
        try:
            rel_arg = raw_p.resolve().relative_to(root_real).as_posix()
        except ValueError as exc:
            raise PreflightError(f"Handoff stub {stub_path_arg!r} must live under repo/handoff/") from exc
    else:
        rel_arg = stub_path_arg.replace("\\", "/")

    rel, path = _confine_relative_path(root, rel_arg)
    if not rel.startswith("handoff/"):
        raise PreflightError(f"Handoff stub {rel!r} must resolve under handoff/")
    raw = _read_no_follow_bytes(path, rel)
    text = _decode_utf8_text(raw, rel)

    leaks = scan_text(text, allowed_guids=allowed_guids, allow_placeholders=True)
    if leaks:
        cats = ", ".join(f"{c['id']}:{c['count']}" for c in leaks)
        raise PreflightError(f"{rel}: leak/smuggling check failed ({cats})")

    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PreflightError(f"{rel}: handoff stub must be valid JSON ({exc})") from exc
    if not isinstance(doc, dict):
        raise PreflightError(f"{rel}: handoff stub must be a JSON object")

    bad_keys = sorted((set(doc.keys()) & FORBIDDEN_HANDOFF_KEYS) | (set(doc.keys()) - ALLOWED_HANDOFF_KEYS))
    if bad_keys:
        raise PreflightError(f"{rel}: unallowlisted handoff field(s) {bad_keys}")
    if doc.get("schema") != HANDOFF_SCHEMA:
        raise PreflightError(f"{rel}: handoff schema must be {HANDOFF_SCHEMA!r}")

    target_repo = str(doc.get("targetRepo") or "").strip()
    raw_tp = doc.get("targetPath")
    for forbidden_sink in FORBIDDEN_KB_SINKS:
        if forbidden_sink in f"{target_repo}/{raw_tp}".lower() or forbidden_sink in text.lower():
            raise PreflightError(f"{rel}: forbidden KB sink {forbidden_sink!r} detected")

    target_path = _validate_handoff_target_path(raw_tp, rel)
    if target_repo in ALLOWED_KB_REPOS:
        if not target_path.startswith(("docs/knowledge/", "avd-ops/docs/knowledge/")):
            raise PreflightError(f"{rel}: KB handoff targetPath must live under avd-ops/docs/knowledge/")
    elif target_repo == "avd-ops/avd-assess":
        if not target_path.startswith(("evidence/", "observations/", "gaps/", "references/")):
            raise PreflightError(
                f"{rel}: avd-assess handoff targetPath must live under evidence/, observations/, gaps/, or references/"
            )
    else:
        raise PreflightError(f"{rel}: unsupported handoff targetRepo {target_repo!r}")

    return {
        "rel": rel,
        "targetRepo": target_repo,
        "targetPath": target_path,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def _extract_remote_owner_repo(remote_url: str, expected_host: str) -> tuple[str, str]:
    url = remote_url.strip()
    ssh_scp = re.match(r"^git@([^:]+):([^/]+/[^/]+?)(?:\.git)?/?$", url)
    if ssh_scp:
        host, slug = ssh_scp.group(1).lower(), ssh_scp.group(2)
        if host != expected_host.lower():
            raise PreflightError(f"git origin host {host!r} does not match pinned {expected_host!r}")
        return host, slug
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme in ("https", "ssh") and parsed.hostname:
        host = parsed.hostname.lower()
        if host != expected_host.lower():
            raise PreflightError(f"git origin host {host!r} does not match pinned {expected_host!r}")
        slug = parsed.path.lstrip("/")
        slug = slug.removesuffix(".git")
        slug = slug.rstrip("/")
        if not PRIVATE_REPO_RE.match(slug):
            raise PreflightError(f"git origin path {slug!r} is not a valid owner/repo slug")
        return host, slug
    raise PreflightError(f"Unsupported or unsafe git origin remote URL scheme: {parsed.scheme or 'unknown'}")


def verify_private_repo_trust_anchor(
    pinned_repo: str,
    *,
    private_checkout: Path | None = None,
    allowed_gh_host: str = "github.com",
    gh_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Fail-closed $AVD_PRIVATE_REPO verification via `gh repo view` JSON + remote origin binding."""
    repo = (pinned_repo or "").strip()
    if not PRIVATE_REPO_RE.match(repo):
        raise PreflightError(
            "Invalid $AVD_PRIVATE_REPO slug: must match ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ without leading '-'"
        )
    if ".." in repo:
        raise PreflightError("Invalid $AVD_PRIVATE_REPO slug: '..' is forbidden")

    gh_host_env = os.environ.get("GH_HOST", "").strip().lower()
    pinned_host = allowed_gh_host.strip().lower()
    if gh_host_env and gh_host_env != pinned_host:
        raise PreflightError(f"GH_HOST={gh_host_env!r} does not match pinned host {pinned_host!r}")

    runner = gh_runner or subprocess.run
    proc = runner(
        [
            "gh",
            "repo",
            "view",
            "--json",
            "nameWithOwner,id,visibility,isFork,viewerPermission",
            "--",
            repo,
        ],
        capture_output=True,
        text=True,
        shell=False,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        raise PreflightError(f"gh repo view failed for {repo!r} (exit {proc.returncode})")

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise PreflightError(f"gh repo view returned malformed JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise PreflightError("gh repo view output must be a single JSON object")

    if data.get("visibility") != "PRIVATE":
        raise PreflightError(f"Private repo trust-anchor failed: visibility={data.get('visibility')!r} != 'PRIVATE'")
    name_with_owner = data.get("nameWithOwner")
    if not isinstance(name_with_owner, str) or name_with_owner.casefold() != repo.casefold():
        raise PreflightError("Private repo trust-anchor failed: nameWithOwner mismatch")
    if data.get("isFork") is not False:
        raise PreflightError("Private repo trust-anchor failed: forked repositories are refused")
    perm = data.get("viewerPermission")
    if perm not in {"ADMIN", "MAINTAIN"}:
        raise PreflightError(f"Private repo trust-anchor failed: viewerPermission={perm!r} not ADMIN/MAINTAIN")
    node_id = data.get("id")
    if not isinstance(node_id, str) or not node_id.strip():
        raise PreflightError("Private repo trust-anchor failed: missing repository node id")

    remote_bound = False
    if private_checkout is not None:
        _assert_no_symlink_ancestors(private_checkout, "private_checkout")
        if not private_checkout.is_dir():
            raise PreflightError("Private checkout must be a real non-symlink directory")
        abs_p = os.path.normcase(os.path.abspath(private_checkout))
        real_p = os.path.normcase(_strip_win_extended(os.path.realpath(private_checkout)))
        if abs_p != real_p:
            raise PreflightError("Private checkout path traverses a symlink or junction")
        rem_proc = _git_run(private_checkout, ["remote", "get-url", "origin"], check=True)
        _, origin_slug = _extract_remote_owner_repo(rem_proc.stdout, pinned_host)
        if origin_slug.casefold() != repo.casefold():
            raise PreflightError(
                f"Private checkout origin {origin_slug!r} does not match pinned $AVD_PRIVATE_REPO {repo!r}"
            )
        remote_bound = True

    return {
        "nameWithOwner": name_with_owner,
        "id": node_id,
        "visibility": "PRIVATE",
        "isFork": False,
        "viewerPermission": perm,
        "ghHost": pinned_host,
        "remoteBound": remote_bound,
    }


def _emit_protected_proposal(
    root: Path,
    protected_hits: list[dict[str, str]],
    *,
    rationale: str,
    proposal_out: str | None,
    allowed_guids: set[str],
) -> dict[str, Any]:
    safe_rationale = _strip_ansi(rationale or "Operator-requested protected-path change escalated for maintainer review.").strip()
    if scan_text(safe_rationale, allowed_guids=allowed_guids, allow_placeholders=True):
        safe_rationale = "[redacted rationale: failed leak scan]"
    artifact = {
        "schema": PROPOSAL_SCHEMA,
        "flagged": True,
        "requiresMaintainerReview": True,
        "bundleIntoRoutineLearnPr": False,
        "paths": protected_hits,
        "rationale": safe_rationale[:512],
    }
    if proposal_out:
        out_p = Path(proposal_out)
        if out_p.is_absolute():
            root_real = Path(_strip_win_extended(os.path.realpath(root)))
            try:
                rel_out = out_p.resolve().relative_to(root_real).as_posix()
            except ValueError:
                rel_out = ""
        else:
            rel_out = proposal_out.replace("\\", "/")

        if rel_out:
            norm_rel, target_p = _confine_relative_path(root, rel_out, allow_missing=True)
            if not norm_rel.startswith("handoff/"):
                raise PreflightError(f"--proposal-out inside repo must live under handoff/ (got {norm_rel!r})")
            target_p.parent.mkdir(parents=True, exist_ok=True)
            target_p.write_bytes((json.dumps(artifact, indent=2) + "\n").encode("utf-8"))
            artifact["writtenTo"] = norm_rel
        else:
            _assert_no_symlink_ancestors(out_p, "--proposal-out")
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes((json.dumps(artifact, indent=2) + "\n").encode("utf-8"))
            artifact["writtenTo"] = str(out_p)
    return artifact


def _read_optional_text_arg(inline: str | None, file_path: str | None, label: str) -> str:
    if inline and file_path:
        raise PreflightError(f"Specify at most one of {label} or {label}-file")
    if file_path:
        p = Path(file_path)
        _assert_no_symlink_ancestors(p, f"{label}-file")
        if not p.is_file():
            raise PreflightError(f"{label}-file {file_path!r} missing or unsafe")
        raw = _read_no_follow_bytes(p, f"{label}-file")
        return _decode_utf8_text(raw, f"{label}-file", allow_crlf=True)
    return inline or ""


def _render_preview(verdict: dict[str, Any]) -> str:
    lines = [
        "=== swarm-learn Capture Preview ===",
        f"Mode: {'APPLY' if verdict.get('applied') else 'PREVIEW'} | Outcome: {verdict.get('status')}",
        f"Base: {verdict.get('base')} (merge-base: {str(verdict.get('mergeBase') or '')[:12]})",
        f"Classification: {verdict.get('classification')}",
        f"Staged files ({len(verdict.get('stagedFiles') or [])}, {verdict.get('totalBytes', 0)} bytes):",
    ]
    for item in verdict.get("stagedFiles") or []:
        lines.append(f"  - [{item['status']}] {item['path']} ({item['bytes']} B, sha256={item['sha256'][:12]})")
    if verdict.get("pureKbLesson"):
        pkb = verdict["pureKbLesson"]
        lines.append(f"[PURE-KB-LESSON] justification={pkb['justification']} target={pkb['targetPath']}")
    if verdict.get("handoffStubs"):
        for h in verdict["handoffStubs"]:
            lines.append(f"Handoff stub: {h['rel']} -> {h['targetRepo']}/{h['targetPath']}")
    if verdict.get("protectedProposal"):
        prop = verdict["protectedProposal"]
        lines.append(
            f"[PROTECTED-PATH ESCALATION PROPOSAL] {len(prop['paths'])} path(s) flagged; exit 1"
        )
    if verdict.get("privateRoute"):
        pr = verdict["privateRoute"]
        lines.append(
            f"Private repo verified: {pr['nameWithOwner']} (id={pr['id']}, perm={pr['viewerPermission']}, remoteBound={pr['remoteBound']})"
        )
    lines.append(f"Aggregate daily scheduled runbook budget: ${verdict.get('dailyScheduledTokensUsd', 0.0):.2f}")
    lines.append(f"Leak / smuggling / declaration scan: {verdict.get('leakStatus')}")
    lines.append(f"previewSha256: {verdict.get('previewSha256')}")
    lines.append(
        "Post-write checks: check_protected_paths.py, check_runbooks.py, check_evals.py, "
        "agentops_eval.py, check_actions.py, check_kill_switch.py, check_policy.py, "
        "check_adapters.py, check_workflows.py, unittest discover -s scripts/tests, check-no-ids.sh"
    )
    return _strip_ansi("\n".join(lines)) + "\n"


def _is_interactive_tty(stdin_is_tty: bool | None = None) -> bool:
    if stdin_is_tty is not None:
        return bool(stdin_is_tty)
    if not sys.stdin or not sys.stdin.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            import msvcrt

            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            mode = ctypes.c_uint()
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)) != 0)
        except (OSError, ValueError, AttributeError):
            return False
    return True


def run_preflight(
    *,
    root: Path,
    base: str = "origin/main",
    stage: list[str] | None = None,
    observed_failure: str | None = None,
    eval_delta_proof: str | None = None,
    pure_kb_lesson: bool = False,
    pure_kb_justification: str | None = None,
    pure_kb_rationale: str | None = None,
    handoff_stubs: list[str] | None = None,
    proposal_out: str | None = None,
    proposal_rationale: str | None = None,
    confirm_investigate: bool = False,
    private_repo_route: bool = False,
    private_repo: str | None = None,
    private_checkout: str | None = None,
    allowed_gh_host: str = "github.com",
    pre_push: bool = False,
    pr_title: str | None = None,
    pr_title_file: str | None = None,
    pr_body: str | None = None,
    pr_body_file: str | None = None,
    branch: str | None = None,
    commit_msg: str | None = None,
    confirm_sha256: str | None = None,
    apply: bool = False,
    stdin_is_tty: bool | None = None,
    gh_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    yaml_python_exe: str | None = None,
) -> tuple[dict[str, Any], int]:
    root = root.resolve()
    verdict: dict[str, Any] = {
        "schema": "avd-swarm-learn-preflight/v1",
        "status": "failed",
        "applied": False,
        "base": base,
        "mergeBase": None,
        "classification": "unknown",
        "stagedFiles": [],
        "totalBytes": 0,
        "dailyScheduledTokensUsd": 0.0,
        "leakStatus": "not-run",
        "errors": [],
        "previewSha256": "",
    }
    errors: list[str] = []

    try:
        sidecar = _load_protected_sidecar(root, python_exe=yaml_python_exe)
        allowed_guids = _load_public_ids(root)
        merge_base = _resolve_merge_base(root, base)
        verdict["mergeBase"] = merge_base
        verdict["dailyScheduledTokensUsd"] = _compute_daily_scheduled_tokens_usd(root, python_exe=yaml_python_exe)

        # Scan PR/git metadata for leaks, smuggling, and declaration injection.
        title_txt = _read_optional_text_arg(pr_title, pr_title_file, "--pr-title")
        body_txt = _read_optional_text_arg(pr_body, pr_body_file, "--pr-body")
        for label, txt, allow_crlf, check_decl in (
            ("pr_title", title_txt, True, True),
            ("pr_body", body_txt, True, True),
            ("branch", branch or "", False, False),
            ("commit_msg", commit_msg or "", True, False),
        ):
            if not txt:
                continue
            hits = scan_text(
                txt,
                allowed_guids=allowed_guids,
                allow_placeholders=True,
                check_declaration_injection=check_decl,
                enforce_no_crlf=not allow_crlf,
            )
            if hits:
                cats = ", ".join(f"{c['id']}:{c['count']}" for c in hits)
                errors.append(f"{label}: failed safety/declaration scan ({cats})")

        # Validate private repo route if requested or --pre-push.
        if private_repo_route or pre_push:
            pinned = private_repo if private_repo is not None else os.environ.get("AVD_PRIVATE_REPO", "")
            checkout_p = Path(private_checkout) if private_checkout else None
            verdict["privateRoute"] = verify_private_repo_trust_anchor(
                pinned,
                private_checkout=checkout_p,
                allowed_gh_host=allowed_gh_host,
                gh_runner=gh_runner,
            )

        # Collect git diff vs merge_base and validate staged files.
        diff_entries = _git_diff_name_status(root, merge_base)
        tracked_runbooks = _tracked_files_under(root, merge_base, "runbooks")
        protected_patterns = list(sidecar["protected"]) + list(HARDCODED_PROTECTED_PATTERNS)

        status_by_path: dict[str, str] = {}
        for st, paths in diff_entries:
            if st in ("D", "R", "C", "T"):
                for p in paths:
                    status_by_path[p] = st
            elif paths:
                status_by_path[paths[0]] = st

        requested_stage = [s.strip() for s in (stage or []) if s and s.strip()]
        if not requested_stage and not handoff_stubs and (private_repo_route or pre_push):
            if errors:
                raise PreflightError("; ".join(errors))
            verdict["classification"] = "private-route-verify"
            verdict["leakStatus"] = "clean"
            payload_canon = json.dumps(
                {
                    "base": base,
                    "mergeBase": merge_base,
                    "classification": "private-route-verify",
                    "privateRoute": verdict.get("privateRoute"),
                },
                sort_keys=True,
            ).encode("utf-8")
            verdict["previewSha256"] = hashlib.sha256(payload_canon).hexdigest()
            verdict["status"] = "passed"
            return verdict, 0

        # Check ALL repo diff/untracked entries (even when --stage names a subset).
        untracked_paths = _git_untracked_files(root)
        for u_path in untracked_paths:
            if u_path not in status_by_path and (
                any(_matches_pattern(u_path, pat) for pat in protected_patterns)
                or u_path.startswith(("evals/", "runbooks/"))
            ):
                status_by_path[u_path] = "A"

        staged_rel_list: list[str] = []
        for raw_s in requested_stage:
            rel_s, _ = _confine_relative_path(root, raw_s, allow_missing=True)
            staged_rel_list.append(rel_s)
        staged_set = set(staged_rel_list)

        protected_hits: list[dict[str, str]] = []
        for diff_path, diff_st in sorted(status_by_path.items()):
            if diff_path.startswith("evals/") and diff_st in ("D", "R", "C", "T"):
                errors.append(f"{diff_path}: status {diff_st!r} is forbidden under evals/ (strictly append-only)")
            if (
                diff_path in tracked_runbooks
                and diff_path.endswith(".md")
                and diff_path != "runbooks/README.md"
                and diff_path not in staged_set
            ):
                errors.append(f"{diff_path}: existing runbooks tracked on {base} are frozen")
            is_prot_diff = any(_matches_pattern(diff_path, pat) for pat in protected_patterns) or (
                diff_path in tracked_runbooks and diff_path.endswith(".md") and diff_path != "runbooks/README.md"
            )
            if is_prot_diff and diff_path not in staged_set:
                protected_hits.append({"path": diff_path, "status": diff_st, "reason": "unlisted-protected-diff"})
            elif staged_set and diff_path not in staged_set and diff_path.startswith(("evals/", "runbooks/")):
                errors.append(f"{diff_path}: changed in git diff vs {base} ({diff_st}) but omitted from --stage")

        if not staged_rel_list and not handoff_stubs:
            # Default to changed paths if caller omitted --stage
            staged_rel_list = sorted(status_by_path.keys())

        if not staged_rel_list and not handoff_stubs:
            raise PreflightError("No staged files or handoff stubs specified")

        # Validate handoff stubs and account for their byte size in MAX_TOTAL_BYTES.
        validated_handoffs: list[dict[str, Any]] = []
        seen_handoff_rels: set[str] = set()
        handoff_bytes_total = 0
        for stub in handoff_stubs or []:
            info = _validate_handoff_stub(root, stub, allowed_guids=allowed_guids)
            if info["rel"] not in seen_handoff_rels:
                seen_handoff_rels.add(info["rel"])
                validated_handoffs.append(info)
                handoff_bytes_total += int(info["bytes"])
        verdict["handoffStubs"] = validated_handoffs

        eval_staged: list[str] = []
        runbook_staged: list[str] = []
        staged_records: list[dict[str, Any]] = []
        total_bytes = handoff_bytes_total
        if total_bytes > MAX_TOTAL_BYTES:
            raise PreflightError(f"Total staged payload exceeds {MAX_TOTAL_BYTES} bytes")
        eval_added_ids: list[str] = []
        new_runbooks_meta: list[dict[str, Any]] = []

        for rel in staged_rel_list:
            st = status_by_path.get(rel)
            if st is None:
                # Determine whether tracked on merge_base
                tracked = _git_show_bytes(root, merge_base, rel) is not None
                st = "M" if tracked else "A"

            if st in ("D", "R", "C", "T"):
                errors.append(f"{rel}: status {st!r} is forbidden")
                continue

            # Check protected patterns & frozen existing runbooks.
            is_protected = any(_matches_pattern(rel, pat) for pat in protected_patterns)
            if rel in tracked_runbooks and rel.endswith(".md") and rel != "runbooks/README.md":
                is_protected = True
            if is_protected:
                protected_hits.append({"path": rel, "status": st, "reason": "protected-path"})
                continue

            if rel.startswith("handoff/"):
                raw_b = _read_no_follow_bytes(root / rel, rel)
                if rel not in seen_handoff_rels:
                    seen_handoff_rels.add(rel)
                    validated_handoffs.append(_validate_handoff_stub(root, rel, allowed_guids=allowed_guids))
                    total_bytes += len(raw_b)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise PreflightError(f"Total staged payload exceeds {MAX_TOTAL_BYTES} bytes")
                staged_records.append(
                    {
                        "path": rel,
                        "status": st,
                        "bytes": len(raw_b),
                        "sha256": hashlib.sha256(raw_b).hexdigest(),
                    }
                )
                continue

            _, file_path = _confine_relative_path(root, rel, allow_missing=False)
            raw_b = _read_no_follow_bytes(file_path, rel)
            total_bytes += len(raw_b)
            if total_bytes > MAX_TOTAL_BYTES:
                raise PreflightError(f"Total staged payload exceeds {MAX_TOTAL_BYTES} bytes")
            text = _decode_utf8_text(raw_b, rel)

            # Leak, GUID parity, smuggling, and comment-override scan.
            leak_hits = scan_text(text, allowed_guids=allowed_guids, allow_placeholders=False)
            if leak_hits:
                cats = ", ".join(f"{c['id']}:{c['count']}" for c in leak_hits)
                errors.append(f"{rel}: leak/smuggling check failed ({cats})")

            if rel.startswith("evals/"):
                if not any(rel.startswith(pref) for pref in ALLOWED_EVAL_PREFIXES):
                    errors.append(f"{rel}: outside allowed evals/{{agents,rag,voice}}/ directories")
                    continue
                fname_lower = Path(rel).name.lower()
                if not fname_lower.endswith((".yml", ".yaml", ".json")) or any(
                    tok in fname_lower for tok in ("baseline", "stance", "threshold", "runner", "config")
                ):
                    errors.append(f"{rel}: runners, threshold configs, baselines, and stance files are forbidden")
                    continue
                if st == "M" and rel not in ALLOWED_EVAL_APPEND_FILES:
                    errors.append(f"{rel}: modifying existing non-cases.yml file under evals/ is forbidden")
                    continue
                eval_staged.append(rel)
                if rel in ALLOWED_EVAL_APPEND_FILES or rel.endswith((".yml", ".yaml", ".json")):
                    added_ids, _ = _validate_eval_cases_append_only(
                        root, rel, st, merge_base, text, python_exe=yaml_python_exe
                    )
                    eval_added_ids.extend(added_ids)
            elif rel.startswith("runbooks/"):
                if st != "A":
                    errors.append(f"{rel}: existing runbooks are frozen (only new runbooks with status 'A' allowed)")
                    continue
                runbook_staged.append(rel)
                rb_info = _validate_new_runbook(
                    root, rel, text, confirm_investigate=confirm_investigate, python_exe=yaml_python_exe
                )
                new_runbooks_meta.append(rb_info)
            else:
                errors.append(f"{rel}: path is outside allowed swarm-learn write set (evals/, runbooks/, handoff/)")
                continue

            staged_records.append(
                {
                    "path": rel,
                    "status": st,
                    "bytes": len(raw_b),
                    "sha256": hashlib.sha256(raw_b).hexdigest(),
                }
            )

        verdict["stagedFiles"] = staged_records
        verdict["totalBytes"] = total_bytes
        verdict["handoffStubs"] = validated_handoffs
        verdict["evalAddedIds"] = eval_added_ids
        verdict["newRunbooks"] = new_runbooks_meta

        # Protected-path escalation fails exit 1 and emits a flagged local proposal artifact.
        if protected_hits:
            verdict["protectedProposal"] = _emit_protected_proposal(
                root,
                protected_hits,
                rationale=proposal_rationale or observed_failure or "",
                proposal_out=proposal_out,
                allowed_guids=allowed_guids,
            )
            verdict["classification"] = "protected-path-escalation"
            errors.append(
                "Protected path(s) requested: emitted flagged local proposal artifact (must not be bundled into routine swarm-learn PR)"
            )
            raise PreflightError("; ".join(errors))

        # Signal-quality & pure-kb-lesson gate.
        if pure_kb_lesson:
            if eval_staged or runbook_staged:
                raise PreflightError("--pure-kb-lesson is strictly for KB handoff-only captures (zero evals/ or runbooks/ staged)")
            if not validated_handoffs:
                raise PreflightError("--pure-kb-lesson requires a local handoff/ stub targeting avd-ops/docs/knowledge/")
            if not all(h["targetRepo"] in ALLOWED_KB_REPOS for h in validated_handoffs):
                raise PreflightError("--pure-kb-lesson handoff stub must target avd-ops/docs/knowledge/ only")
            if pure_kb_justification not in PURE_KB_JUSTIFICATIONS:
                raise PreflightError(
                    f"--pure-kb-justification must be one of {sorted(PURE_KB_JUSTIFICATIONS)}"
                )
            rationale_clean = _norm_invisible(pure_kb_rationale or "").strip()
            if len(rationale_clean) < MIN_PURE_KB_RATIONALE_CHARS:
                raise PreflightError(
                    f"--pure-kb-rationale must be at least {MIN_PURE_KB_RATIONALE_CHARS} characters"
                )
            rat_leaks = scan_text(rationale_clean, allowed_guids=allowed_guids, allow_placeholders=True)
            if rat_leaks:
                raise PreflightError("pure-kb-rationale failed leak/smuggling scan")
            verdict["pureKbLesson"] = {
                "justification": pure_kb_justification,
                "rationaleLength": len(rationale_clean),
                "targetPath": validated_handoffs[0]["targetPath"],
            }
            verdict["classification"] = "pure-kb-lesson"
        else:
            if not (observed_failure and observed_failure.strip()):
                raise PreflightError("Signal-quality gate: --observed-failure is required")
            obs_leaks = scan_text(observed_failure, allowed_guids=allowed_guids, allow_placeholders=True)
            if obs_leaks:
                raise PreflightError("--observed-failure failed leak/smuggling scan")
            if not eval_staged:
                raise PreflightError(
                    "Signal-quality gate: at least one append-only evals/ regression case is required (or use --pure-kb-lesson)"
                )
            if not eval_delta_proof:
                raise PreflightError("Signal-quality gate: --eval-delta-proof JSON is required (baseFailed: true, headPassed: true)")
            proof_p = Path(eval_delta_proof)
            _assert_no_symlink_ancestors(proof_p, "--eval-delta-proof")
            if not proof_p.is_file():
                raise PreflightError(f"--eval-delta-proof {eval_delta_proof!r} missing or unsafe")
            proof_txt = _decode_utf8_text(_read_no_follow_bytes(proof_p, "eval-delta-proof"), "eval-delta-proof", allow_crlf=True)
            try:
                proof = json.loads(proof_txt)
            except json.JSONDecodeError as exc:
                raise PreflightError(f"--eval-delta-proof invalid JSON ({exc})") from exc
            if not isinstance(proof, dict) or proof.get("baseFailed") is not True or proof.get("headPassed") is not True:
                raise PreflightError("--eval-delta-proof must assert baseFailed: true and headPassed: true")
            verdict["evalDeltaProof"] = {"baseFailed": True, "headPassed": True}
            verdict["classification"] = "eval+runbook" if runbook_staged else "eval-regression"

        if errors:
            raise PreflightError("; ".join(errors))

        verdict["leakStatus"] = "clean"
        preview_obj = {
            "base": base,
            "mergeBase": merge_base,
            "classification": verdict["classification"],
            "stagedFiles": staged_records,
            "handoffStubs": validated_handoffs,
            "pureKbLesson": verdict.get("pureKbLesson"),
            "evalDeltaProof": verdict.get("evalDeltaProof"),
            "prTitleHash": hashlib.sha256(title_txt.encode("utf-8")).hexdigest(),
            "prBodyHash": hashlib.sha256(body_txt.encode("utf-8")).hexdigest(),
        }
        preview_sha = hashlib.sha256(
            json.dumps(preview_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        verdict["previewSha256"] = preview_sha

        if apply:
            if not _is_interactive_tty(stdin_is_tty):
                raise PreflightError("--apply requires an interactive TTY confirmation")
            provided_sha = (confirm_sha256 or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", provided_sha) or not hmac.compare_digest(provided_sha, preview_sha):
                raise PreflightError("--apply requires --confirm-sha256 matching previewSha256")
            verdict["applied"] = True

        verdict["status"] = "passed"
        return verdict, 0

    except PreflightError as exc:
        msg = _strip_ansi(str(exc))
        if msg and msg not in errors:
            errors.append(msg)
        verdict["errors"] = errors
        verdict["status"] = "failed"
        return verdict, 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline stdlib-only preflight for swarm-learn (ADR 0079).")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="Repository root.")
    parser.add_argument("--base", default="origin/main", help="Git base ref (default: origin/main).")
    parser.add_argument("--stage", nargs="*", default=[], help="Candidate staged/changed repo-relative paths.")
    parser.add_argument("--target", action="append", default=[], help="Single target path (repeatable).")
    parser.add_argument("--observed-failure", default=None, help="Observed failure or operator correction note.")
    parser.add_argument("--eval-delta-proof", default=None, help="JSON proving baseFailed: true and headPassed: true.")
    parser.add_argument("--pure-kb-lesson", action="store_true", help="Allow KB-handoff-only capture without evals/.")
    parser.add_argument("--pure-kb-justification", choices=sorted(PURE_KB_JUSTIFICATIONS), default=None)
    parser.add_argument("--pure-kb-rationale", default=None)
    parser.add_argument("--handoff-stub", action="append", default=[], help="Local handoff JSON stub under handoff/.")
    parser.add_argument("--proposal-out", default=None, help="Optional path to write flagged protected-path proposal.")
    parser.add_argument("--proposal-rationale", default=None)
    parser.add_argument("--confirm-investigate", action="store_true", help="Confirm onFail: investigate in new runbook.")
    parser.add_argument("--private-repo-route", action="store_true", help="Verify $AVD_PRIVATE_REPO trust anchor.")
    parser.add_argument("--private-repo", default=None, help="Override $AVD_PRIVATE_REPO.")
    parser.add_argument("--private-checkout", default=None, help="Private checkout path for git remote origin check.")
    parser.add_argument("--allowed-gh-host", default="github.com", help="Pinned GitHub host (default: github.com).")
    parser.add_argument("--pre-push", action="store_true", help="Re-verify $AVD_PRIVATE_REPO immediately before push.")
    parser.add_argument("--pr-title", default=None)
    parser.add_argument("--pr-title-file", default=None)
    parser.add_argument("--pr-body", default=None)
    parser.add_argument("--pr-body-file", default=None)
    parser.add_argument("--branch", default=None)
    parser.add_argument("--commit-msg", default=None)
    parser.add_argument("--confirm-sha256", default=None)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--json", action="store_true", dest="json_out")
    args = parser.parse_args(argv)

    merged_stage = list(args.stage or []) + list(args.target or [])
    verdict, code = run_preflight(
        root=Path(args.root),
        base=args.base,
        stage=merged_stage,
        observed_failure=args.observed_failure,
        eval_delta_proof=args.eval_delta_proof,
        pure_kb_lesson=args.pure_kb_lesson,
        pure_kb_justification=args.pure_kb_justification,
        pure_kb_rationale=args.pure_kb_rationale,
        handoff_stubs=list(args.handoff_stub or []),
        proposal_out=args.proposal_out,
        proposal_rationale=args.proposal_rationale,
        confirm_investigate=args.confirm_investigate,
        private_repo_route=args.private_repo_route,
        private_repo=args.private_repo,
        private_checkout=args.private_checkout,
        allowed_gh_host=args.allowed_gh_host,
        pre_push=args.pre_push,
        pr_title=args.pr_title,
        pr_title_file=args.pr_title_file,
        pr_body=args.pr_body,
        pr_body_file=args.pr_body_file,
        branch=args.branch,
        commit_msg=args.commit_msg,
        confirm_sha256=args.confirm_sha256,
        apply=args.apply,
    )
    if args.json_out:
        print(json.dumps(verdict, indent=2))
    else:
        sys.stdout.write(_render_preview(verdict))
        if verdict.get("errors"):
            for err in verdict["errors"]:
                sys.stderr.write(f"::error::{_strip_ansi(err)}\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
