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
import ipaddress
import json
import math
import os
import re
import secrets
import sys
import unicodedata
from collections.abc import Callable, Iterable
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
    "\x00-\x1f"     # C0 controls
    "\x7f-\x9f"     # DEL + C1 controls
    "\u00ad"        # soft hyphen
    "\u034f"        # combining grapheme joiner
    "\u061c"        # Arabic letter mark
    "\u180e"        # Mongolian vowel separator
    "\u200b-\u200f" # zero-width + LRM/RLM
    "\u202a-\u202e" # bidi embedding/override
    "\u2060-\u2069" # word joiner + bidi isolates
    "\ufeff"        # BOM / ZWNBSP
    "\U000e0000-\U000e007f"  # Unicode Tag block
    "]"
)
_STRIP_CTRL_KEEP_NL_RE = re.compile(
    "["
    "\x00-\x09"     # C0 controls except \n (\x0a)
    "\x0b-\x1f"
    "\x7f-\x9f"     # DEL + C1 controls
    "\u00ad"
    "\u034f"
    "\u061c"
    "\u180e"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->|<!--[^\r\n]*")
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
_DELIMITER_TAG_RE = re.compile(r"</?\s*untrusted_avd_data\b(?:[^>]*>)?", re.IGNORECASE)
_UNTRUSTED_BANNER_RE = re.compile(r"<<<\s*UNTRUSTED_DATA(?:\s*[A-Za-z0-9_=-]*>>>)?", re.IGNORECASE)

VALID_IDENTIFIER_KINDS = frozenset({"user", "host", "pool", "ip", "corr"})
TYPED_HANDLE_RE = re.compile(r"^(?:user|ip|host|pool|corr)_[0-9a-f]{12}$")

_WINDOWS_SID_RE = re.compile(r"\bS-1-\d+(?:-\d+)+\b")
_WIN_USER_PROFILE_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\|(?<![A-Za-z0-9_:])\\Users\\)[^\\\s\"';,<>|]+(?:\\[^\s\"';,<>|]*)*",
    re.IGNORECASE,
)
_POSIX_USER_PROFILE_RE = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/[^\s\"';,<>|]+")
_PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_TELEMETRY_SAFE_BIN_EXTS = frozenset({"exe", "dll", "sys", "msi", "msix", "lnk"})

_WVD_COMMON_POLICY: dict[str, str] = {
    "UserName": "pseudonymize:user",
    "UserPrincipalName": "pseudonymize:user",
    "SessionHostResourceId": "pseudonymize:host",
    "SessionHostName": "pseudonymize:host",
    "Computer": "pseudonymize:host",
    "HostPoolName": "pseudonymize:pool",
    "PoolName": "pseudonymize:pool",
    "ClientSideIPAddress": "pseudonymize:ip",
    "ClientIP": "pseudonymize:ip",
    "IpAddress": "pseudonymize:ip",
    "CorrelationId": "pseudonymize:corr",
    "TimeGenerated": "allowed",
    "Timestamp": "allowed",
    "BucketStart": "allowed",
    "BinTime": "allowed",
    "DayBin": "allowed",
    "Type": "allowed",
    "SourceSystem": "allowed",
    "State": "allowed",
    "SessionHostOSVersion": "allowed",
    "SessionHostAgentVersion": "allowed",
    "SessionHostSxSStackVersion": "allowed",
    "SessionHostStatus": "allowed",
    "Status": "allowed",
    "AllowNewSession": "allowed",
    "ActiveSessions": "allowed",
    "InactiveSessions": "allowed",
    "TotalSessions": "allowed",
    "SessionCount": "allowed",
    "AvailableHosts": "allowed",
    "ShutdownHosts": "allowed",
    "ActiveHosts": "allowed",
    "ActiveConnections": "allowed",
    "ScalingOperations": "allowed",
    "AvdStatus": "allowed",
    "LastAvdReport": "allowed",
    "LastAmaHeartbeat": "allowed",
    "AmaCategory": "allowed",
    "AmaVersion": "allowed",
    "SilentAma": "allowed",
    "AmaStatus": "allowed",
    "CheckAMAConfiguration": "allowed",
    "Silent": "allowed",
    "Problem": "allowed",
    "LastReport": "allowed",
    "LastHeartBeat": "allowed",
    "AgentVersion": "allowed",
    "SessionHostHealthCheckResult": "scrubbed_text",
    "TransportType": "allowed",
    "EffectiveTransport": "allowed",
    "ConnectionType": "allowed",
    "ClientType": "allowed",
    "ClientVersion": "allowed",
    "ClientOS": "allowed",
    "GatewayRegion": "allowed",
    "SessionHostRegion": "allowed",
    "EstRoundTripTimeInMs": "allowed",
    "EstAvailableBandwidthKBps": "allowed",
    "RoundTripTimeMs": "allowed",
    "RttMs": "allowed",
    "RttP50Ms": "allowed",
    "RttP95Ms": "allowed",
    "BandwidthKBps": "allowed",
    "BandwidthP50KBps": "allowed",
    "CheckpointName": "allowed",
    "PhaseName": "allowed",
    "Name": "allowed",
    "Value": "allowed",
    "Parameters": "scrubbed_text",
    "Code": "allowed",
    "CodeSymbolic": "allowed",
    "ErrorCode": "allowed",
    "Message": "scrubbed_text",
    "Detail": "scrubbed_text",
    "ServiceError": "allowed",
    "Source": "allowed",
    "EventKind": "allowed",
    "DurationMs": "allowed",
    "TimeTakenMs": "allowed",
    "ElapsedP50Ms": "allowed",
    "ElapsedP95Ms": "allowed",
    "ActivityType": "allowed",
    "ResourceAlias": "allowed",
    "Count": "allowed",
    "Samples": "allowed",
    "SampleCount": "allowed",
    "P50Ms": "allowed",
    "P95Ms": "allowed",
    "LogonP50Ms": "allowed",
    "LogonP95Ms": "allowed",
    "LogonSamples": "allowed",
    "InputDelayP95Ms": "allowed",
    "BaselineValue": "allowed",
    "BaselineTrend": "allowed",
    "AnomalyScore": "allowed",
    "AnomalyFlag": "allowed",
    "CanaryEventCount": "allowed",
    "GhostTrapExcluded": "allowed",
    "CheckType": "allowed",
    "SignalCount": "allowed",
    "ErrorCount": "allowed",
    "Errors": "allowed",
    "ConnectionCount": "allowed",
    "Connections": "allowed",
    "SessionHosts": "allowed",
    "DistinctHosts": "allowed",
    "UdpShortpathConnections": "allowed",
    "UnmatchedConnections": "allowed",
    "UdpCount": "allowed",
    "TcpCount": "allowed",
    "ShortpathCount": "allowed",
    "TurnCount": "allowed",
    "StaleHostCount": "allowed",
    "ReportingHostCount": "allowed",
    "NamingMatch": "allowed",
    "HealthReports": "allowed",
    "LastHealthReport": "allowed",
    "LastConnection": "allowed",
    "FirstSeen": "allowed",
    "LastSeen": "allowed",
    "IsAgent": "allowed",
    "AgentType": "allowed",
}

TABLE_COLUMN_POLICIES: dict[str, dict[str, str]] = {
    "WVDConnections": dict(_WVD_COMMON_POLICY),
    "WVDCheckpoints": dict(_WVD_COMMON_POLICY),
    "WVDErrors": dict(_WVD_COMMON_POLICY),
    "WVDAgentHealthStatus": dict(_WVD_COMMON_POLICY),
    "WVDConnectionNetworkData": dict(_WVD_COMMON_POLICY),
    "Event": {
        "TimeGenerated": "allowed",
        "Timestamp": "allowed",
        "BucketStart": "allowed",
        "BinTime": "allowed",
        "EventID": "allowed",
        "EventLevelName": "allowed",
        "EventLevel": "allowed",
        "EventLog": "allowed",
        "Source": "allowed",
        "ProviderName": "allowed",
        "Channel": "allowed",
        "RecordNumber": "allowed",
        "Opcode": "allowed",
        "Task": "allowed",
        "Keywords": "allowed",
        "Count": "allowed",
        "EventCount": "allowed",
        "DistinctHosts": "allowed",
        "FirstSeen": "allowed",
        "LastSeen": "allowed",
        "ErrorCode": "allowed",
        "ReasonCode": "allowed",
        "Computer": "pseudonymize:host",
        "SessionHostName": "pseudonymize:host",
        "SessionHostResourceId": "pseudonymize:host",
        "HostPoolName": "pseudonymize:pool",
        "CorrelationId": "pseudonymize:corr",
        "RenderedDescription": "drop",
        "EventData": "drop",
    },
    "Perf": {
        "TimeGenerated": "allowed",
        "Timestamp": "allowed",
        "BucketStart": "allowed",
        "BinTime": "allowed",
        "ObjectName": "allowed",
        "CounterName": "allowed",
        "InstanceName": "scrubbed_text",
        "ProcessName": "scrubbed_text",
        "CounterValue": "allowed",
        "P50": "allowed",
        "P95": "allowed",
        "P95Value": "allowed",
        "AvgValue": "allowed",
        "MaxValue": "allowed",
        "MinValue": "allowed",
        "AvgDelayMs": "allowed",
        "P95DelayMs": "allowed",
        "MaxDelayMs": "allowed",
        "Samples": "allowed",
        "SampleCount": "allowed",
        "Count": "allowed",
        "Computer": "pseudonymize:host",
        "SessionHostName": "pseudonymize:host",
        "SessionHostResourceId": "pseudonymize:host",
        "HostPoolName": "pseudonymize:pool",
    },
    "StorageFileLogs": {
        "TimeGenerated": "allowed",
        "Timestamp": "allowed",
        "BucketStart": "allowed",
        "BinTime": "allowed",
        "OperationName": "allowed",
        "StatusCode": "allowed",
        "StatusText": "allowed",
        "Protocol": "allowed",
        "Category": "allowed",
        "DurationMs": "allowed",
        "ServerLatencyMs": "allowed",
        "E2ELatencyMs": "allowed",
        "RequestBodySize": "allowed",
        "ResponseBodySize": "allowed",
        "ThrottledCount": "allowed",
        "ErrorCount": "allowed",
        "Count": "allowed",
        "RequesterUpn": "pseudonymize:user",
        "UserPrincipalName": "pseudonymize:user",
        "UserName": "pseudonymize:user",
        "CallerIpAddress": "pseudonymize:ip",
        "ClientIP": "pseudonymize:ip",
        "IpAddress": "pseudonymize:ip",
        "CorrelationId": "pseudonymize:corr",
        "ObjectKey": "drop",
        "Uri": "drop",
        "AccountName": "drop",
        "StorageAccountName": "drop",
    },
    "SigninLogs": {
        "TimeGenerated": "allowed",
        "Timestamp": "allowed",
        "BucketStart": "allowed",
        "BinTime": "allowed",
        "ResultType": "allowed",
        "ResultDescription": "scrubbed_text",
        "ConditionalAccessStatus": "allowed",
        "AppDisplayName": "allowed",
        "ClientAppUsed": "allowed",
        "AuthenticationRequirement": "allowed",
        "IsInteractive": "allowed",
        "RiskLevelAggregated": "allowed",
        "RiskState": "allowed",
        "Count": "allowed",
        "UserId": "pseudonymize:user",
        "UserPrincipalName": "pseudonymize:user",
        "UserDisplayName": "drop",
        "IPAddress": "pseudonymize:ip",
        "IpAddress": "pseudonymize:ip",
        "ClientIP": "pseudonymize:ip",
        "CorrelationId": "pseudonymize:corr",
    },
    "_LogOperation": {
        "TimeGenerated": "allowed",
        "Timestamp": "allowed",
        "BinTime": "allowed",
        "OverQuotaEvents": "allowed",
        "TotalOperationEvents": "allowed",
        "LastSeen": "allowed",
        "Operation": "allowed",
        "Category": "allowed",
        "Level": "allowed",
        "Detail": "scrubbed_text",
        "Count": "allowed",
    },
    "Usage": {
        "TimeGenerated": "allowed",
        "Timestamp": "allowed",
        "BinTime": "allowed",
        "DataType": "allowed",
        "BillableGb": "allowed",
        "BillableGB": "allowed",
        "TotalMB": "allowed",
        "IsBillable": "allowed",
        "DaysObserved": "allowed",
        "LastSeen": "allowed",
        "Count": "allowed",
    },
}

# Scrubbing patterns for redacted mode.
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b(?!\.\d)"
)
_IPV6_RE = re.compile(
    r"(?i)(?<![0-9a-fA-F:])(?:"
    r"(?:0:){5}ffff:(?:\d{1,3}\.){3}\d{1,3}"
    r"|::ffff:(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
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
_ARM_STORAGE_ACCT_RE = re.compile(r"(?i)(/storageAccounts/)([a-z0-9]{3,24})\b")
_STORAGE_ACCT_KV_RE = re.compile(
    r"""(?i)\b(AccountName|storageAccountName|storage_account)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;&"'}]+)"""
)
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


_SIBLING_CONTAINER_KEYS = frozenset(
    {"items", "rows", "records", "tables", "value", "values", "results", "entries", "data"}
)
_TAG_CTX_KEYS = frozenset({"tags", "tag", "metadata", "properties", "label", "marker"})


def _has_canary_marker(container: Any, *, _depth: int = 0, _in_tag_ctx: bool = False) -> bool:
    if _depth > 16:
        return False
    if isinstance(container, dict):
        kv_key = str(
            container.get("Key") or container.get("key") or container.get("Name") or container.get("name") or ""
        ).strip().lower()
        if kv_key == "avd-security-canary":
            kv_val = str(container.get("Value") or container.get("value") or "").strip().lower()
            if kv_val == "true":
                return True
        for k, v in container.items():
            kl = str(k).strip().lower()
            if kl in _SIBLING_CONTAINER_KEYS:
                continue
            if kl == "avd-security-canary" and str(v).strip().lower() == "true":
                return True
            if kl in ("ghosttrap", "canary") and v is True:
                return True
            child_tag_ctx = _in_tag_ctx or (kl in _TAG_CTX_KEYS)
            if isinstance(v, (list, tuple)) and not child_tag_ctx:
                continue
            if _has_canary_marker(v, _depth=_depth + 1, _in_tag_ctx=child_tag_ctx):
                return True
    elif isinstance(container, (list, tuple)):
        if not _in_tag_ctx:
            return False
        for item in container:
            if _has_canary_marker(item, _depth=_depth + 1, _in_tag_ctx=True):
                return True
    elif isinstance(container, str):
        s = container.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                parsed = json.loads(s)
            except ValueError:
                parsed = None
            if parsed is not None and _has_canary_marker(parsed, _depth=_depth + 1, _in_tag_ctx=_in_tag_ctx):
                return True
        norm = s.lower().replace(" ", "").replace('"', "").replace("'", "")
        if "avd-security-canary=true" in norm or "avd-security-canary:true" in norm or "ghosttrap=true" in norm:
            return True
    return False


def is_ghost_trap_record(record: Any) -> bool:
    """Return True if a host/pool/workspace/quarantine record is a Decision 0047 Ghost Trap / canary."""
    if not isinstance(record, dict):
        return False
    for field in ("label", "tag", "Tag", "marker", "Marker"):
        raw_str = str(record.get(field) or "").strip().lower().replace(" ", "")
        if raw_str in ("avd-security-canary=true", "ghost-trap", "ghosttrap"):
            return True
    return _has_canary_marker(record)


def exclude_ghost_traps(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter out Ghost Trap / canary records BEFORE aggregate counts (both redacted and raw-local)."""
    return [r for r in records if not is_ghost_trap_record(r)]


def exclude_ghost_traps_with_count(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Filter out Ghost Trap / canary rows and return `(kept_rows, excluded_count)`."""
    kept = [r for r in rows if not is_ghost_trap_record(r)]
    return kept, len(rows) - len(kept)


def normalize_untrusted_text(text: str, *, preserve_newlines: bool = False) -> str:
    """NFKC-normalize and strip ANSI, C0/DEL/C1, bidi, zero-width, and format (Cf) chars; neutralize delimiters."""
    norm = unicodedata.normalize("NFKC", str(text or ""))
    # Strip full ANSI CSI/OSC escape sequences BEFORE C0 control stripping so `[31m` fragments are not left behind.
    norm = _ANSI_RE.sub("", norm)
    if preserve_newlines:
        norm = norm.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = _STRIP_CTRL_KEEP_NL_RE.sub("", norm)
    else:
        cleaned = _STRIP_CTRL_RE.sub("", norm)
    if any(unicodedata.category(ch) == "Cf" for ch in cleaned):
        cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")
    # Neutralize any embedded delimiter tag or banner attempts (mixed case, extra whitespace, closing tags).
    cleaned = _DELIMITER_TAG_RE.sub("[neutralized-delimiter]", cleaned)
    cleaned = _UNTRUSTED_BANNER_RE.sub("[neutralized-delimiter]", cleaned)
    return cleaned


def _scrub_arg_value(val: Any) -> Any:
    if isinstance(val, str):
        return normalize_untrusted_text(val)
    if isinstance(val, dict):
        return {
            (normalize_untrusted_text(k) if isinstance(k, str) else k): _scrub_arg_value(v)
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [_scrub_arg_value(item) for item in val]
    if isinstance(val, tuple):
        return [_scrub_arg_value(item) for item in val]
    return val


def scrub_operator_args(args: dict[str, Any]) -> dict[str, Any]:
    """Recursively normalize and scrub operator-entered string arguments before Prompt Shields or LLM dispatch."""
    if not isinstance(args, dict):
        raise TypeError("args must be a dict")
    scrubbed = _scrub_arg_value(args)
    assert isinstance(scrubbed, dict)
    return scrubbed


def _canonicalize_ip_literal(raw: str) -> str:
    s = raw.strip()
    if s.startswith("["):
        end = s.find("]")
        if end > 0:
            s = s[1:end]
    elif s.count(":") == 1 and "." in s:
        host_part, _, port_part = s.partition(":")
        if port_part.isdigit():
            s = host_part
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return raw.strip().lower()
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.compressed


def canonicalize_identifier(value: str, kind: str) -> str:
    """Canonicalize an identifier prior to single-pass HMAC pseudonymization."""
    kind_norm = str(kind or "").strip().lower()
    if kind_norm not in VALID_IDENTIFIER_KINDS:
        raise ValueError(f"Unsupported identifier kind {kind!r}; expected one of {sorted(VALID_IDENTIFIER_KINDS)}.")
    s = normalize_untrusted_text(str(value or "")).strip()
    if not s:
        return ""
    if kind_norm == "user":
        return s.lower()
    if kind_norm == "host":
        host = s.lower().rstrip(".")
        if "/" in host:
            parts = [p for p in host.split("/") if p]
            host = parts[-1] if parts else host
        host = host.rstrip(".")
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            return host.split(".", 1)[0] if "." in host else host
    if kind_norm == "pool":
        pool = s.lower().rstrip(".")
        if "/hostpools/" in pool:
            after = pool.split("/hostpools/", 1)[1]
            pool = after.split("/", 1)[0]
        elif "/" in pool:
            parts = [p for p in pool.split("/") if p]
            pool = parts[-1] if parts else pool
        return pool.rstrip(".")
    if kind_norm == "ip":
        return _canonicalize_ip_literal(s)
    # kind_norm == "corr"
    return s.strip("{}").strip().lower()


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


def _replace_telemetry_fqdn(match: re.Match[str]) -> str:
    host = match.group(0)
    lower = host.lower()
    tld = lower.rsplit(".", 1)[-1]
    if tld in _TELEMETRY_SAFE_BIN_EXTS:
        return host
    return _replace_fqdn(match)


def _replace_storage_acct_kv(match: re.Match[str]) -> str:
    sep = match.group(2)
    if sep == ":":
        return f"{match.group(1)}: <redacted-storage-account>"
    return f"{match.group(1)}=<redacted-storage-account>"


def scrub_telemetry_text(text: Any, *, preserve_newlines: bool = False) -> str:
    """Scrub HTML comments, SIDs, user paths, UNC shares, storage accounts, secrets, IPs, emails, GUIDs, and controls."""
    out = normalize_untrusted_text(_serialize_untrusted_field(text), preserve_newlines=preserve_newlines)
    if not out:
        return ""
    out = _HTML_COMMENT_RE.sub("", out)
    out = _PEM_BLOCK_RE.sub("<redacted-private-key>", out)
    out = _BEARER_RE.sub("Bearer <redacted-token>", out)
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
    out = _STORAGE_ACCT_KV_RE.sub(_replace_storage_acct_kv, out)
    out = _ARM_STORAGE_ACCT_RE.sub(r"\1<redacted-storage-account>", out)
    out = _SAS_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
    out = _URL_QUERY_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
    out = _WINDOWS_SID_RE.sub("<redacted-sid>", out)
    out = _WIN_USER_PROFILE_RE.sub("<redacted-user-path>", out)
    out = _POSIX_USER_PROFILE_RE.sub("<redacted-user-path>", out)
    out = _UNC_BS_RE.sub("<redacted-unc>", out)
    out = _UNC_FS_RE.sub("<redacted-unc>", out)
    out = _SUB_ID_RE.sub(lambda m: f"{m.group(1)}<redacted-sub>", out)
    out = _EMAIL_RE.sub("<redacted-user>", out)
    out = _GUID_RE.sub("<redacted-guid>", out)
    out = _SOVEREIGN_CORE_RE.sub("<redacted-sovereign-endpoint>", out)
    out = _VAULT_ENDPOINT_RE.sub("<redacted-vault-endpoint>", out)
    out = _SOVEREIGN_RE.sub("<redacted-sovereign-endpoint>", out)
    # Run IPv6 BEFORE IPv4 so IPv4-mapped IPv6 (`::ffff:192.0.2.10`) becomes `<redacted-ip6>`.
    out = _IPV6_BRACKETED_RE.sub(_replace_bracketed_ipv6, out)
    out = _IPV6_RE.sub("<redacted-ip6>", out)
    out = _IPV4_RE.sub("<redacted-ip4>", out)
    out = _HOST_KV_EQ_RE.sub(lambda m: f"{m.group(1)}=<redacted-host>", out)
    out = _HOST_KV_COLON_RE.sub(lambda m: f"{m.group(2)}=<redacted-host>", out)
    out = _FQDN_RE.sub(_replace_telemetry_fqdn, out)
    return out


class EgressChokepoint:
    """Session-scoped scrubber and framer applying allowlist egress, HMAC pseudonyms, F4, and nonce framing."""

    def __init__(
        self,
        *,
        egress_mode: str = "redacted",
        repo_root: Path | None = None,
        hmac_key: bytes | None = None,
    ) -> None:
        self.egress_mode = egress_mode
        if hmac_key is None:
            # 256-bit CSPRNG per-session HMAC key held strictly in memory, discarded on exit.
            self._hmac_key = os.urandom(32)
        else:
            if not isinstance(hmac_key, (bytes, bytearray)):
                raise ValueError("hmac_key must be bytes (>= 32 bytes).")
            key_bytes = bytes(hmac_key)
            if len(key_bytes) < 32:
                raise ValueError("hmac_key must be at least 32 bytes (256 bits).")
            if len(set(key_bytes)) < 4:
                raise ValueError("hmac_key is too weak (insufficient byte diversity).")
            self._hmac_key = key_bytes
        self.verdict_phrases = load_verdict_phrases(repo_root) if repo_root else []

    def pseudonymize(self, value: str, prefix: str = "id") -> str:
        digest = hmac.new(self._hmac_key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"{prefix}-{digest}"

    def pseudonymize_typed(self, kind: str, value: str) -> str:
        """Single-pass canonical HMAC-SHA256 handle (`<kind>_<12hex>`); never double-hashes existing handles."""
        kind_norm = str(kind or "").strip().lower()
        if kind_norm not in VALID_IDENTIFIER_KINDS:
            raise ValueError(f"Unsupported identifier kind {kind!r}; expected one of {sorted(VALID_IDENTIFIER_KINDS)}.")
        s = normalize_untrusted_text(str(value or "")).strip()
        if not s:
            return ""
        if TYPED_HANDLE_RE.fullmatch(s):
            return s
        canon = canonicalize_identifier(s, kind_norm)
        if not canon:
            return ""
        digest = hmac.new(
            self._hmac_key,
            f"{kind_norm}:{canon}".encode(),
            hashlib.sha256,
        ).hexdigest()[:12]
        return f"{kind_norm}_{digest}"

    def filter_and_pseudonymize_rows(
        self,
        table_name: str,
        rows: list[dict[str, Any]],
        *,
        allowlisted_event_fields: Iterable[str] | None = None,
        rehydration_collector: Callable[[str, str, str], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Apply typed-field table allowlisting, Ghost Trap exclusion, scrubbing, and single-pass pseudonymization."""
        if table_name not in TABLE_COLUMN_POLICIES:
            raise ValueError(f"Unsupported telemetry table {table_name!r}")
        policy = TABLE_COLUMN_POLICIES[table_name]
        extra_event_fields: set[str] = (
            {str(f) for f in allowlisted_event_fields} if (table_name == "Event" and allowlisted_event_fields) else set()
        )
        kept_rows = exclude_ghost_traps(list(rows or []))
        out_rows: list[dict[str, Any]] = []

        for row in kept_rows:
            if not isinstance(row, dict):
                continue
            clean_row: dict[str, Any] = {}
            for col, raw_val in row.items():
                disposition = policy.get(col)
                if col in extra_event_fields and (disposition is None or disposition == "drop"):
                    disposition = "scrubbed_text"
                if disposition is None or disposition == "drop":
                    continue
                if disposition.startswith("pseudonymize:"):
                    kind = disposition.split(":", 1)[1]
                    if raw_val is None:
                        clean_row[col] = None
                        continue
                    raw_str = normalize_untrusted_text(str(raw_val)).strip()
                    if not raw_str:
                        clean_row[col] = ""
                        continue
                    handle = self.pseudonymize_typed(kind, raw_str)
                    clean_row[col] = handle
                    if (
                        rehydration_collector is not None
                        and handle
                        and not TYPED_HANDLE_RE.fullmatch(raw_str)
                    ):
                        rehydration_collector(kind, handle, raw_str)
                elif disposition == "scrubbed_text":
                    if raw_val is None:
                        clean_row[col] = None
                    else:
                        clean_row[col] = scrub_telemetry_text(raw_val)
                elif disposition == "allowed":
                    if raw_val is None or isinstance(raw_val, (bool, int)):
                        clean_row[col] = raw_val
                    elif isinstance(raw_val, float):
                        clean_row[col] = raw_val if math.isfinite(raw_val) else None
                    elif isinstance(raw_val, str):
                        clean_row[col] = scrub_telemetry_text(raw_val)
                    else:
                        clean_row[col] = scrub_telemetry_text(raw_val)
            out_rows.append(clean_row)
        return out_rows

    def _scrub_redacted(
        self,
        norm: str,
        *,
        known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
    ) -> str:
        out = _HTML_COMMENT_RE.sub("", norm)
        out = _BEARER_RE.sub("Bearer <redacted-token>", out)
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
        out = _STORAGE_ACCT_KV_RE.sub(_replace_storage_acct_kv, out)
        out = _ARM_STORAGE_ACCT_RE.sub(r"\1<redacted-storage-account>", out)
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
        # Run IPv6 BEFORE IPv4 so IPv4-mapped IPv6 (`::ffff:192.0.2.10`) becomes `<redacted-ip6>`.
        out = _IPV6_BRACKETED_RE.sub(_replace_bracketed_ipv6, out)
        out = _IPV6_RE.sub("<redacted-ip6>", out)
        out = _IPV4_RE.sub("<redacted-ip4>", out)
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


def filter_and_pseudonymize_rows(
    table_name: str,
    rows: list[dict[str, Any]],
    *,
    chokepoint: EgressChokepoint | None = None,
    allowlisted_event_fields: Iterable[str] | None = None,
    rehydration_collector: Callable[[str, str, str], None] | None = None,
) -> list[dict[str, Any]]:
    """Module-level convenience wrapper for `EgressChokepoint.filter_and_pseudonymize_rows`."""
    eg = chokepoint or EgressChokepoint(egress_mode="redacted")
    return eg.filter_and_pseudonymize_rows(
        table_name,
        rows,
        allowlisted_event_fields=allowlisted_event_fields,
        rehydration_collector=rehydration_collector,
    )
