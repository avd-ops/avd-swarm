# avd-swarm gate: Azure Arc Run Command verification, execution hygiene, and output redaction (ADR 0069 Wave 2C).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Standalone (stdlib + PyYAML) Arc `Microsoft.HybridCompute/machines/runCommands` enforcement for `avd_gate`.

Must remain self-contained under `gate/avd_gate` with zero runtime dependency on `mcp_server`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]

ARC_API_VERSION = "2024-11-10-preview"
ARC_RESOURCE_TYPE = "Microsoft.HybridCompute/machines/runCommands"
ARC_HANDLER_EXTENSION_ID = "microsoft.cplat.core/runcommandhandlerwindows"
ARC_APPROVE_ENVIRONMENT = "approve-arc"
ARC_ALLOWED_HOST_PLACEMENTS = frozenset({"azure-local", "avd-hybrid"})
MIN_ARC_AGENT_VERSION = "1.33"
MAX_ARC_OUTPUT_BYTES = 4096
MAX_ARC_TIMEOUT_SECONDS = 300
_TRUNCATED_MARKER = "...[truncated]"

FORBIDDEN_ARC_PLAN_KEYS = (
    "parameters",
    "protectedParameters",
    "args",
    "inlineScript",
    "scriptUri",
    "outputBlobUri",
    "errorBlobUri",
    "outputBlobManagedIdentity",
    "errorBlobManagedIdentity",
)
_ALLOWED_EXECUTION_STATES = frozenset({"Succeeded", "Failed", "Canceled", "Running", "Unknown"})
_HEALTHY_HANDLER_STATES = frozenset({"succeeded", "installed", "enabled", "ready", "running", "ok"})
_FORBIDDEN_IDENTITIES = frozenset({"approve", "approve-restart-agent", "approve-power", "approve-group", "stop-spend"})

_SEMVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)*\Z")
_MACHINE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_RESOURCE_GROUP_RE = re.compile(r"^[A-Za-z0-9._()-]{1,90}\Z")
_CHILD_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]{1,47}\Z")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HEX_PREFIX_RE = re.compile(r"^[0-9a-fA-F]{16,64}\Z")

# Output redaction patterns (mirrors mcp_server/avd_swarm_mcp/egress.py without importing mcp_server).
_STRIP_CTRL_RE = re.compile(
    "["
    "\u00ad"
    "\u034f"
    "\u180e"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\u061c"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)
_DELIMITER_TAG_RE = re.compile(r"</?\s*untrusted_avd_data\b[^>]*>", re.IGNORECASE)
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
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&])(token|code|api-key|secret|access_token|x-functions-key)=([^&\s;\"']+)"
)
_SECRET_KV_KEYS = (
    "DefaultEndpointsProtocol|AccountKey|SharedAccessSignature|SharedAccessKeyName|SharedAccessKey"
    "|ClientSecret|client_secret|ApiKey|api_key|SasToken|sas_token|PrivateKey|private_key"
    "|RunAsPassword|Password|Pwd|Secret|AccessToken|access_token|Token"
)
_CONN_STR_RE = re.compile(
    rf"""(?i)\b({_SECRET_KV_KEYS})\s*=\s*(?:"[^"]*"|'[^']*'|[^;&\s"']+)"""
)
_COLON_SECRET_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(["']?)({_SECRET_KV_KEYS})\1\s*:\s*(?:"[^"]*"|'[^']*'|[^\s,;}}\]"']+)"""
)
_SUB_ID_RE = re.compile(r"(?i)(/subscriptions/)([0-9a-f-]{8,36}|[A-Za-z0-9_-]{8,})")
_STORAGE_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])")
_REG_TOKEN_RE = re.compile(r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
_UNC_BS_RE = re.compile(r"\\\\[^\s\\/\"'<>;,|)\]]+\\[^\s\\/\"'<>;,|)\]]+(?:\\[^\s\"'<>;,|)\]]*)*")
_UNC_FS_RE = re.compile(
    r"(?:(?i:smb:)(?=//)|(?<![A-Za-z0-9+.:/-]))//[^\s/\\\"'<>;,|)\]]+/[^\s/\\\"'<>;,|)\]]+(?:/[^\s\"'<>;,|)\]]*)*"
)
_SOVEREIGN_CORE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+core\.(?:usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)(?![A-Za-z0-9_.-])"
)
_VAULT_ENDPOINT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+vault\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z]{2,63}(?![A-Za-z0-9_.-])"
)
_SOVEREIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)(?![A-Za-z0-9_.-])"
)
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


def is_arc_runcommand_plan(plan: object, state: object = None) -> bool:
    """Return True when the plan routes through Azure Arc `Microsoft.HybridCompute/machines/runCommands`."""
    if not isinstance(plan, dict):
        return False
    action = plan.get("action")
    if action == "host.arc-diagnostics":
        return True
    if plan.get("transport") == "arcRunCommand":
        return True
    if "arcRunCommand" in plan and plan.get("arcRunCommand") is not None:
        return True
    st = (
        state
        if isinstance(state, dict)
        else (plan.get("preconditionState") if isinstance(plan.get("preconditionState"), dict) else {})
    )
    hp = st.get("hostPlacement") if st.get("hostPlacement") is not None else plan.get("hostPlacement")
    return action == "host.restart-agent" and hp in ARC_ALLOWED_HOST_PLACEMENTS


def parse_semver_tuple(raw: object) -> tuple[int, ...] | None:
    """Strictly parse a numeric dotted version (`major.minor[.patch...]`); rejects non-numeric/newline inputs."""
    if not isinstance(raw, str) or not _SEMVER_RE.fullmatch(raw):
        return None
    return tuple(int(part) for part in raw.split("."))


def semver_gte(actual: object, minimum: str = MIN_ARC_AGENT_VERSION) -> bool:
    """Return True iff `actual` and `minimum` parse as strict numeric semvers and `actual >= minimum`."""
    a = parse_semver_tuple(actual)
    m = parse_semver_tuple(minimum)
    if a is None or m is None:
        return False
    width = max(len(a), len(m))
    a_pad = a + (0,) * (width - len(a))
    m_pad = m + (0,) * (width - len(m))
    return a_pad >= m_pad


def _has_control_newline(value: object) -> bool:
    return isinstance(value, str) and any(ch in value for ch in ("\r", "\n", "\x00"))


def _find_forbidden_keys(obj: object, forbidden_lower: frozenset[str]) -> list[str]:
    matched: list[str] = []

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k.strip().lower() in forbidden_lower:
                    matched.append(k.strip())
                _walk(v)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item)

    _walk(obj)
    return matched


def _contains_forbidden_key(obj: object, forbidden_lower: frozenset[str]) -> bool:
    return bool(_find_forbidden_keys(obj, forbidden_lower))


def _parse_extension_list(raw: object, field_name: str) -> tuple[set[str] | None, list[str]]:
    if raw is None:
        return None, []
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return set(), []
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                return None, [f"arc: {field_name} malformed JSON array string"]
            if not isinstance(parsed, list) or not all(isinstance(entry, str) for entry in parsed):
                return None, [f"arc: {field_name} JSON array entries must be strings"]
            return {entry.strip().lower() for entry in parsed if entry.strip()}, []
        items = {part.strip().lower() for part in re.split(r"[,;\s]+", stripped) if part.strip()}
        return items, []
    if isinstance(raw, (list, tuple)):
        items = set()
        for entry in raw:
            if not isinstance(entry, str):
                return None, [f"arc: {field_name} entries must be strings"]
            cleaned = entry.strip().lower()
            if cleaned:
                items.add(cleaned)
        return items, []
    return None, [f"arc: {field_name} must be a list or string"]


def verify_pinned_script_lf_sha256(root: Path, script_rel: str, expected_sha256: str) -> list[str]:
    """Verify pinned PowerShell script exists under `catalog/actions/scripts/`, uses LF without BOM,
    starts with `#Requires -Version 5.1`, and matches `expected_sha256`."""
    if not isinstance(script_rel, str) or not script_rel.startswith("catalog/actions/scripts/"):
        return [f"arc: script path {script_rel!r} must live under catalog/actions/scripts/"]
    if _has_control_newline(script_rel) or Path(script_rel).is_absolute() or ".." in Path(script_rel).parts:
        return [f"arc: invalid script path {script_rel!r}"]
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
        return ["arc: pinned sha256 must be a 64-char lowercase hex digest"]

    scripts_root = (root / "catalog/actions/scripts").resolve()
    script_path = (root / script_rel).resolve()
    if not script_path.is_relative_to(scripts_root):
        return [f"arc: script path {script_rel!r} escapes catalog/actions/scripts/"]
    if not script_path.is_file():
        return [f"arc: pinned script {script_rel!r} is missing"]

    raw = script_path.read_bytes()
    errors: list[str] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"arc: pinned script {script_rel} must not contain a UTF-8 BOM")
    if b"\r\n" in raw or b"\r" in raw:
        errors.append(f"arc: pinned script {script_rel} must use LF line endings (no CR/CRLF)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        errors.append(f"arc: pinned script {script_rel} is not valid UTF-8")
        text = ""
    if text and not text.startswith("#Requires -Version 5.1"):
        errors.append(f"arc: pinned script {script_rel} must start with '#Requires -Version 5.1'")
    actual_sha = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha256):
        errors.append(f"arc: pinned script {script_rel} sha256 {actual_sha} does not match pin {expected_sha256}")
    return errors


def _load_policy_safe(root: Path) -> dict[str, Any] | None:
    path = root / "governance/policy.yml"
    if not path.is_file():
        path = REPO_ROOT / "governance/policy.yml"
    if not path.is_file():
        return None
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def arc_runcommand_refusals(
    plan: object,
    state: object,
    manifest: object,
    runner_env: dict | None = None,
    root: Path | None = None,
    policy: dict[str, Any] | None = None,
) -> list[str]:
    """Fail-closed Arc `runCommands` gate evaluation (standing, placement, preconditions, regexes, script SHA-256)."""
    if not isinstance(plan, dict):
        return ["arc: plan must be a mapping"]
    if not isinstance(manifest, dict):
        return ["arc: action manifest must be a mapping"]

    action = str(plan.get("action") or "")
    cat_arc = manifest.get("arcRunCommand")
    if not isinstance(cat_arc, dict):
        return [f"5a: action {action!r} does not permit arcRunCommand"]

    out: list[str] = []
    st = state if isinstance(state, dict) else {}
    plan_arc = plan.get("arcRunCommand")
    if plan_arc is not None and not isinstance(plan_arc, dict):
        out.append("arc: plan.arcRunCommand must be a mapping when supplied")

    # 1. Standing must remain 'guarded' across manifest, policy, and plan (no autonomy escalation).
    if cat_arc.get("standing") != "guarded":
        out.append(f"arc: manifest arcRunCommand.standing must be 'guarded' (got {cat_arc.get('standing')!r})")
    if (action == "host.arc-diagnostics" or "standing" in manifest) and manifest.get("standing") != "guarded":
        out.append(f"arc: manifest standing must be 'guarded' for {action!r}")

    base_root = root or REPO_ROOT
    loaded_policy = policy if isinstance(policy, dict) else _load_policy_safe(base_root)
    if (
        isinstance(loaded_policy, dict)
        and isinstance(loaded_policy.get("arcRunCommand"), dict)
        and loaded_policy["arcRunCommand"].get("standing") != "guarded"
    ):
        out.append("arc: governance/policy.yml arcRunCommand.standing must be 'guarded'")

    if "standing" in plan and plan.get("standing") != "guarded":
        out.append(f"arc: plan.standing override {plan.get('standing')!r} is refused; arcRunCommand requires 'guarded'")
    if isinstance(plan_arc, dict) and "standing" in plan_arc and plan_arc.get("standing") != "guarded":
        out.append(
            f"arc: plan.arcRunCommand.standing override {plan_arc.get('standing')!r} is refused; must be 'guarded'"
        )

    # 2. Host placement guardrails (azure refused; mixed fails closed except confirmed Arc on host.arc-diagnostics).
    raw_plan_hp = plan.get("hostPlacement")
    raw_state_hp = st.get("hostPlacement")
    effective_hp = raw_state_hp if raw_state_hp is not None else (raw_plan_hp if raw_plan_hp is not None else "azure")
    target_scope = str(st.get("targetScope") or plan.get("targetScope") or "")

    if effective_hp == "azure":
        out.append("arc: hostPlacement 'azure' is refused on arcRunCommand (use Azure VM runCommand)")
    elif effective_hp == "mixed":
        if action != "host.arc-diagnostics":
            out.append("arc: hostPlacement 'mixed' fails closed on mutations")
        else:
            confirmed_arc = (
                st.get("confirmedArcTarget") is True
                or st.get("isArcTarget") is True
                or st.get("isArcMachine") is True
                or str(st.get("targetKind") or "").strip().lower() in ("arc", "azure-local", "avd-hybrid")
                or "/providers/microsoft.hybridcompute/machines/" in target_scope.lower()
            )
            explicitly_non_arc = (
                st.get("confirmedArcTarget") is False
                or st.get("isArcTarget") is False
                or st.get("isArcMachine") is False
                or str(st.get("targetKind") or "").strip().lower() in ("azure", "azure-vm", "unknown", "mixed")
                or "/providers/microsoft.compute/virtualmachines/" in target_scope.lower()
            )
            if not (confirmed_arc and not explicitly_non_arc):
                out.append("arc: hostPlacement 'mixed' refuses host.arc-diagnostics unless target is confirmed Arc")
    elif effective_hp not in ARC_ALLOWED_HOST_PLACEMENTS:
        out.append(f"arc: hostPlacement {effective_hp!r} is not permitted for arcRunCommand")

    # 3. Microsoft.HybridCompute/machines/read preconditions (osType, agentStatus, semver, handler/blocklist).
    cat_pre = cat_arc.get("preconditions") if isinstance(cat_arc.get("preconditions"), dict) else {}
    req_os = str(cat_pre.get("osType") or "Windows")
    req_status = str(cat_pre.get("agentStatus") or "Connected")
    min_version = str(cat_pre.get("minAgentVersion") or MIN_ARC_AGENT_VERSION)

    if st.get("osType") != req_os:
        out.append(f"arc: osType must be {req_os!r} (got {st.get('osType')!r})")
    if st.get("agentStatus") != req_status:
        out.append(f"arc: agentStatus must be {req_status!r} (got {st.get('agentStatus')!r})")
    agent_version = st.get("agentVersion")
    if not semver_gte(agent_version, min_version):
        out.append(f"arc: agentVersion {agent_version!r} does not satisfy numeric semver >= {min_version!r}")

    if cat_pre.get("requireRunCommandHandlerEnabled", True) is True and st.get("runCommandHandlerEnabled") is not True:
        out.append(
            "arc: runCommandHandlerEnabled must be True (fail closed; note local azcmagent extensions.blocklist caveat)"
        )

    blocklist, blocklist_errs = _parse_extension_list(st.get("extensionsBlockList"), "extensionsBlockList")
    out.extend(blocklist_errs)
    if blocklist is not None and ARC_HANDLER_EXTENSION_ID in blocklist:
        out.append(
            f"arc: {ARC_HANDLER_EXTENSION_ID} is blocked in extensionsBlockList (local azcmagent blocklist overrides RBAC)"
        )

    allowlist, allowlist_errs = _parse_extension_list(st.get("extensionsAllowList"), "extensionsAllowList")
    out.extend(allowlist_errs)
    if allowlist is not None and len(allowlist) > 0 and ARC_HANDLER_EXTENSION_ID not in allowlist:
        out.append(f"arc: extensionsAllowList is non-empty and excludes {ARC_HANDLER_EXTENSION_ID}")

    for state_key in ("runCommandHandlerState", "handlerState", "provisioningState"):
        if state_key in st and st.get(state_key) is not None:
            val = st.get(state_key)
            if not isinstance(val, str) or val.strip().lower() not in _HEALTHY_HANDLER_STATES:
                out.append(f"arc: {state_key} {val!r} indicates handler or provisioning failure")

    # 4. Strict machineName, resourceGroup, and recursive runAsPassword checks.
    plan_machine = plan.get("machineName")
    state_machine = st.get("machineName")
    if plan_machine is not None and state_machine is not None and plan_machine != state_machine:
        out.append("arc: live machineName disagrees with plan machineName")
    machine_name = state_machine if state_machine is not None else plan_machine
    if (
        not isinstance(machine_name, str)
        or _has_control_newline(machine_name)
        or not _MACHINE_NAME_RE.fullmatch(machine_name)
    ):
        out.append("arc: machineName must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\Z without control/newline chars")

    plan_rg = plan.get("resourceGroup") if "resourceGroup" in plan else plan.get("resourceGroupName")
    state_rg = st.get("resourceGroup") if "resourceGroup" in st else st.get("resourceGroupName")
    if plan_rg is not None and state_rg is not None and plan_rg != state_rg:
        out.append("arc: live resourceGroup disagrees with plan resourceGroup")
    rg_name = state_rg if state_rg is not None else plan_rg
    if (
        not isinstance(rg_name, str)
        or _has_control_newline(rg_name)
        or not _RESOURCE_GROUP_RE.fullmatch(rg_name)
        or rg_name.endswith(".")
    ):
        out.append(
            "arc: resourceGroup must match ^[A-Za-z0-9._()-]{1,90}\\Z (not ending with '.') without control/newline chars"
        )

    if _contains_forbidden_key(plan, frozenset({"runaspassword"})) or _contains_forbidden_key(
        st, frozenset({"runaspassword"})
    ):
        out.append("arc: runAsPassword is strictly forbidden in automated Arc Run Command plans and state")
    if cat_arc.get("forbidRunAsPassword") is not True:
        out.append("arc: catalog arcRunCommand.forbidRunAsPassword must be true")
    if plan.get("forbidRunAsPassword") is False or (
        isinstance(plan_arc, dict) and plan_arc.get("forbidRunAsPassword") is False
    ):
        out.append("arc: forbidRunAsPassword cannot be overridden to false")

    # 5. Parameterless, inline-only, and bounded timeout/output enforcement (recursive & case-insensitive).
    forbidden_arc_lower = frozenset(k.lower() for k in (*FORBIDDEN_ARC_PLAN_KEYS, "commandId"))
    plan_for_source_check = {k: v for k, v in plan.items() if k != "evidence"}
    found_forbidden = sorted(
        set(
            _find_forbidden_keys(plan, forbidden_arc_lower)
            + _find_forbidden_keys(st, forbidden_arc_lower)
            + _find_forbidden_keys(plan_for_source_check, frozenset({"source"}))
            + _find_forbidden_keys(st, frozenset({"source"}))
        ),
        key=str.lower,
    )
    for forbidden_key in found_forbidden:
        out.append(f"5a: arcRunCommand forbids {forbidden_key!r} (static pinned inline-only script required)")

    if cat_arc.get("allowParameters") is not False:
        out.append("arc: catalog arcRunCommand.allowParameters must be false")
    if isinstance(plan_arc, dict) and "allowParameters" in plan_arc and plan_arc.get("allowParameters") is not False:
        out.append("arc: plan.arcRunCommand.allowParameters must be false")

    if cat_arc.get("apiVersion") != ARC_API_VERSION:
        out.append(f"arc: catalog arcRunCommand.apiVersion must be {ARC_API_VERSION!r}")
    if isinstance(plan_arc, dict) and "apiVersion" in plan_arc and plan_arc.get("apiVersion") != ARC_API_VERSION:
        out.append(f"arc: plan.arcRunCommand.apiVersion must be {ARC_API_VERSION!r}")

    if cat_arc.get("resourceType") != ARC_RESOURCE_TYPE:
        out.append(f"arc: catalog arcRunCommand.resourceType must be {ARC_RESOURCE_TYPE!r}")
    if isinstance(plan_arc, dict) and "resourceType" in plan_arc and plan_arc.get("resourceType") != ARC_RESOURCE_TYPE:
        out.append(f"arc: plan.arcRunCommand.resourceType must be {ARC_RESOURCE_TYPE!r}")

    if cat_arc.get("inlineOnly") is not True:
        out.append("arc: catalog arcRunCommand.inlineOnly must be true")
    if isinstance(plan_arc, dict) and "inlineOnly" in plan_arc and plan_arc.get("inlineOnly") is not True:
        out.append("arc: plan.arcRunCommand.inlineOnly must be true")

    cat_max_bytes = cat_arc.get("maxOutputBytes")
    if isinstance(cat_max_bytes, bool) or not isinstance(cat_max_bytes, int) or not (1 <= cat_max_bytes <= MAX_ARC_OUTPUT_BYTES):
        out.append(f"arc: catalog arcRunCommand.maxOutputBytes must be an integer in 1..{MAX_ARC_OUTPUT_BYTES}")
    if isinstance(plan_arc, dict) and "maxOutputBytes" in plan_arc:
        p_bytes = plan_arc.get("maxOutputBytes")
        if (
            isinstance(p_bytes, bool)
            or not isinstance(p_bytes, int)
            or not (1 <= p_bytes <= MAX_ARC_OUTPUT_BYTES)
            or (isinstance(cat_max_bytes, int) and not isinstance(cat_max_bytes, bool) and p_bytes > cat_max_bytes)
        ):
            out.append(f"arc: plan.arcRunCommand.maxOutputBytes must be an integer in 1..{MAX_ARC_OUTPUT_BYTES}")

    cat_timeout = cat_arc.get("timeoutInSeconds")
    if isinstance(cat_timeout, bool) or not isinstance(cat_timeout, int) or not (1 <= cat_timeout <= MAX_ARC_TIMEOUT_SECONDS):
        out.append(f"arc: catalog arcRunCommand.timeoutInSeconds must be an integer in 1..{MAX_ARC_TIMEOUT_SECONDS}")
    if isinstance(plan_arc, dict) and "timeoutInSeconds" in plan_arc:
        p_timeout = plan_arc.get("timeoutInSeconds")
        if (
            isinstance(p_timeout, bool)
            or not isinstance(p_timeout, int)
            or not (1 <= p_timeout <= MAX_ARC_TIMEOUT_SECONDS)
            or (isinstance(cat_timeout, int) and not isinstance(cat_timeout, bool) and p_timeout > cat_timeout)
        ):
            out.append(f"arc: plan.arcRunCommand.timeoutInSeconds must be an integer in 1..{MAX_ARC_TIMEOUT_SECONDS}")

    if cat_arc.get("asyncExecution") is not False:
        out.append("arc: catalog arcRunCommand.asyncExecution must be false")
    if isinstance(plan_arc, dict) and "asyncExecution" in plan_arc and plan_arc.get("asyncExecution") is not False:
        out.append("arc: plan.arcRunCommand.asyncExecution must be false")

    if cat_arc.get("deleteRunCommandAfter") is not True:
        out.append("arc: catalog arcRunCommand.deleteRunCommandAfter must be true")
    if isinstance(plan_arc, dict) and "deleteRunCommandAfter" in plan_arc and plan_arc.get("deleteRunCommandAfter") is not True:
        out.append("arc: plan.arcRunCommand.deleteRunCommandAfter must be true")

    if cat_arc.get("uniqueChildPerPlanHash") is not True:
        out.append("arc: catalog arcRunCommand.uniqueChildPerPlanHash must be true")
    if cat_arc.get("orphanedChildSweeper") is not True:
        out.append("arc: catalog arcRunCommand.orphanedChildSweeper must be true")

    # 6. Runner identity/environment separation and pinned script LF + SHA-256 verification.
    script_rel = str(cat_arc.get("script") or "")
    pinned_sha = str(cat_arc.get("sha256") or "")
    dedicated_id = str(cat_arc.get("identity") or "")
    dedicated_env = str(cat_arc.get("environment") or ARC_APPROVE_ENVIRONMENT)

    if not dedicated_id.startswith("approve-arc-") or dedicated_id in _FORBIDDEN_IDENTITIES:
        out.append(f"arc: catalog arcRunCommand.identity {dedicated_id!r} must be a dedicated approve-arc-* identity")
    if dedicated_env != ARC_APPROVE_ENVIRONMENT:
        out.append(f"arc: catalog arcRunCommand.environment must be {ARC_APPROVE_ENVIRONMENT!r}")

    if isinstance(plan_arc, dict):
        if "script" in plan_arc and plan_arc.get("script") != script_rel:
            out.append(f"arc: plan.arcRunCommand.script {plan_arc.get('script')!r} does not match catalog {script_rel!r}")
        if "sha256" in plan_arc and plan_arc.get("sha256") != pinned_sha:
            out.append("arc: plan.arcRunCommand.sha256 does not match catalog pin")
        if "identity" in plan_arc and plan_arc.get("identity") != dedicated_id:
            out.append(f"arc: plan.arcRunCommand.identity {plan_arc.get('identity')!r} does not match {dedicated_id!r}")
        if "environment" in plan_arc and plan_arc.get("environment") != dedicated_env:
            out.append(
                f"arc: plan.arcRunCommand.environment {plan_arc.get('environment')!r} does not match {dedicated_env!r}"
            )

    if "arcRunCommandSha256" in st and st.get("arcRunCommandSha256") != pinned_sha:
        out.append("arc: live arcRunCommandSha256 does not match catalog pin")
    if "runCommandSha256" in st and st.get("runCommandSha256") != pinned_sha:
        out.append("arc: live runCommandSha256 does not match catalog pin")

    if isinstance(runner_env, dict):
        if (
            "approveEnvironment" in runner_env
            and runner_env.get("approveEnvironment")
            and runner_env.get("approveEnvironment") != dedicated_env
        ):
            out.append(
                f"arc: runner approveEnvironment {runner_env.get('approveEnvironment')!r} must equal {dedicated_env!r}"
            )
        if (
            "approveIdentity" in runner_env
            and runner_env.get("approveIdentity")
            and runner_env.get("approveIdentity") != dedicated_id
        ):
            out.append(
                f"arc: runner approveIdentity {runner_env.get('approveIdentity')!r} must equal dedicated {dedicated_id!r}"
            )

    out.extend(verify_pinned_script_lf_sha256(base_root, script_rel, pinned_sha))
    return out


def build_arc_child_name(prefix: str, plan_hash: str) -> str:
    """Build deterministic unique child `runCommands/<name>` from `prefix` and `plan_hash[:16]`."""
    if not isinstance(prefix, str) or _has_control_newline(prefix) or not _PREFIX_RE.fullmatch(prefix):
        raise ValueError(f"arc: invalid childNamePrefix {prefix!r}")
    if not isinstance(plan_hash, str) or _has_control_newline(plan_hash) or not _HEX_PREFIX_RE.fullmatch(plan_hash):
        raise ValueError("arc: plan_hash must be at least 16 hexadecimal characters")
    name = f"{prefix}-{plan_hash[:16].lower()}"
    if not _CHILD_NAME_RE.fullmatch(name):
        raise ValueError(f"arc: invalid child resource name {name!r}")
    return name


def _normalize_untrusted_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", str(text or ""))
    cleaned = _STRIP_CTRL_RE.sub("", norm)
    return _DELIMITER_TAG_RE.sub("[neutralized-delimiter]", cleaned)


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


def _truncate_utf8_bytes(text: str, max_bytes: int = MAX_ARC_OUTPUT_BYTES) -> tuple[str, bool]:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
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


def redact_and_truncate_arc_output(
    text: str,
    *,
    max_bytes: int = MAX_ARC_OUTPUT_BYTES,
    known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
) -> tuple[str, bool]:
    """Redact secrets, hostnames, private/public IPs, SMB/UNC paths, and sovereign endpoints BEFORE truncating."""
    out = _normalize_untrusted_text(text)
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
    out = _SAS_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
    out = _URL_QUERY_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", out)
    out = _SUB_ID_RE.sub(lambda m: f"{m.group(1)}<redacted-sub>", out)
    out = _EMAIL_RE.sub("<redacted-email>", out)
    out = _GUID_RE.sub("<redacted-guid>", out)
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
        {_normalize_untrusted_text(str(h)).strip() for h in known_hostnames if str(h or "").strip()},
        key=len,
        reverse=True,
    )
    for host in unique_hosts:
        if len(host) < 2 or host.lower() in _ALLOWED_PUBLIC_DOMAINS:
            continue
        pat = re.compile(rf"(?i)(?<![A-Za-z0-9_-]){re.escape(host)}(?![A-Za-z0-9_-])")
        out = pat.sub("<redacted-host>", out)

    out = _FQDN_RE.sub(_replace_fqdn, out)
    return _truncate_utf8_bytes(out, max_bytes=max_bytes)


def _serialize_untrusted_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False, sort_keys=True)
        except TypeError:
            return str(value)
    return str(value)


def sanitize_arc_instance_view(
    instance_view: Any,
    *,
    max_output_bytes: int = MAX_ARC_OUTPUT_BYTES,
    known_hostnames: tuple[str, ...] | list[str] | set[str] = (),
) -> dict[str, Any]:
    """Return a structured, untrusted-data-marked, redacted summary of an Arc Run Command `instanceView`."""
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes < 0:
        raise ValueError("max_output_bytes must be a non-negative integer")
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
        exec_state = raw_state if isinstance(raw_state, str) and raw_state in _ALLOWED_EXECUTION_STATES else "Unknown"
        raw_exit = iv.get("exitCode")
        exit_code = int(raw_exit) if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
        raw_out_val = iv.get("output") if "output" in iv else iv.get("stdout", "")
        raw_err_val = iv.get("error") if "error" in iv else iv.get("stderr", "")
        raw_out = _serialize_untrusted_value(raw_out_val)
        raw_err = _serialize_untrusted_value(raw_err_val)
    elif instance_view is None:
        exec_state = "Unknown"
        exit_code = None
        raw_out = ""
        raw_err = ""
    else:
        exec_state = "Unknown"
        exit_code = None
        raw_out = _serialize_untrusted_value(instance_view)
        raw_err = ""

    redacted_out, out_trunc = redact_and_truncate_arc_output(
        raw_out,
        max_bytes=cap,
        known_hostnames=known_hostnames,
    )
    redacted_err, err_trunc = redact_and_truncate_arc_output(
        raw_err,
        max_bytes=cap,
        known_hostnames=known_hostnames,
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


def execute_arc_runcommand(
    plan: dict[str, Any],
    live_state: dict[str, Any],
    *,
    invoke_fn: Callable[[str, str, str, dict[str, Any]], Any],
    delete_fn: Callable[[str, str, str], Any],
    list_fn: Callable[[], Any] | None = None,
    plan_hash: str | None = None,
    root: Path | None = None,
    manifest: dict[str, Any] | None = None,
    runner_env: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Re-verify Arc preconditions and pinned script LF+SHA-256 right before `invoke_fn`, always clean up child
    `runCommands/<name>` via `try ... finally` (propagating cleanup failures), and return redacted output."""
    from .apply import canonical_plan_hash, load_action_catalog

    base_root = root or REPO_ROOT
    action = str(plan.get("action") or "") if isinstance(plan, dict) else ""
    resolved_manifest = manifest if isinstance(manifest, dict) else load_action_catalog(base_root).get(action)

    refusals = arc_runcommand_refusals(
        plan,
        live_state,
        resolved_manifest,
        runner_env=runner_env,
        root=base_root,
    )
    if refusals:
        raise ValueError("; ".join(refusals))

    assert isinstance(resolved_manifest, dict)
    cat_arc = resolved_manifest["arcRunCommand"]
    script_rel = str(cat_arc["script"])
    pinned_sha = str(cat_arc["sha256"])

    # Execution-time script LF + SHA-256 verification immediately before invoke_fn.
    exec_errs = verify_pinned_script_lf_sha256(base_root, script_rel, pinned_sha)
    if exec_errs:
        raise ValueError("; ".join(exec_errs))

    resolved_hash = plan_hash if plan_hash is not None else canonical_plan_hash(plan, live_state)
    prefix = str(cat_arc.get("childNamePrefix") or "avd-arc")
    child_name = build_arc_child_name(prefix, resolved_hash)

    rg = str(
        live_state.get("resourceGroup")
        if "resourceGroup" in live_state
        else live_state.get("resourceGroupName") or plan.get("resourceGroup") or plan.get("resourceGroupName") or ""
    )
    machine_name = str(live_state.get("machineName") or plan.get("machineName") or "")

    plan_arc = plan.get("arcRunCommand") if isinstance(plan.get("arcRunCommand"), dict) else {}
    timeout_secs = int(plan_arc.get("timeoutInSeconds") or cat_arc.get("timeoutInSeconds") or MAX_ARC_TIMEOUT_SECONDS)
    max_out_bytes = min(
        int(plan_arc.get("maxOutputBytes") or cat_arc.get("maxOutputBytes") or MAX_ARC_OUTPUT_BYTES),
        MAX_ARC_OUTPUT_BYTES,
    )

    # Optional pre-execution orphan sweep hook when caller supplies list_fn.
    if list_fn is not None:
        sweep_orphaned_runcommands(
            list_fn,
            delete_fn,
            prefix=prefix,
            active_plan_hashes=(resolved_hash,),
        )

    invoke_payload = {
        "apiVersion": ARC_API_VERSION,
        "resourceType": ARC_RESOURCE_TYPE,
        "script": script_rel,
        "scriptPath": str((base_root / script_rel).resolve()),
        "sha256": pinned_sha,
        "inlineOnly": True,
        "asyncExecution": False,
        "timeoutInSeconds": timeout_secs,
        "maxOutputBytes": max_out_bytes,
    }

    invoke_succeeded = False
    raw_result: Any = None
    try:
        raw_result = invoke_fn(rg, machine_name, child_name, invoke_payload)
        invoke_succeeded = True
    finally:
        try:
            delete_fn(rg, machine_name, child_name)
        except Exception as del_exc:
            if invoke_succeeded:
                raise RuntimeError(
                    f"arc: failed to delete child runCommand {child_name!r} after execution: {type(del_exc).__name__}"
                ) from del_exc
            raise RuntimeError(
                f"arc: execution failed and child runCommand {child_name!r} cleanup failed "
                f"({type(del_exc).__name__}; childResourceDeleted=False)"
            ) from del_exc

    sanitized = sanitize_arc_instance_view(
        raw_result,
        max_output_bytes=max_out_bytes,
        known_hostnames=(machine_name,),
    )
    return {
        **sanitized,
        "planHash": resolved_hash,
        "childName": child_name,
        "childResourceDeleted": True,
        "redactedOutputPresent": bool(sanitized["redactedOutput"]),
    }


def _record_age_seconds(item: dict[str, Any], now_utc: datetime) -> float | None:
    raw_age = item.get("ageSeconds")
    if isinstance(raw_age, (int, float)) and not isinstance(raw_age, bool):
        return float(raw_age)
    raw_created = item.get("createdUtc") or item.get("timestampUtc")
    if isinstance(raw_created, str) and raw_created.strip():
        try:
            dt = datetime.fromisoformat(raw_created.strip())
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return (now_utc - dt.astimezone(UTC)).total_seconds()
        except ValueError:
            return None
    return None


def sweep_orphaned_runcommands(
    list_fn: Callable[[], Any],
    delete_fn: Callable[[str, str, str], Any],
    *,
    prefix: str,
    active_plan_hashes: tuple[str, ...] | list[str] | set[str] = (),
    max_age_seconds: int = 900,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Delete stale child `runCommands/<name>` matching `prefix-` not in `active_plan_hashes`; return redacted counts."""
    if not isinstance(prefix, str) or not _PREFIX_RE.fullmatch(prefix):
        raise ValueError(f"arc: invalid sweeper prefix {prefix!r}")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 0:
        raise ValueError("arc: max_age_seconds must be a non-negative integer")

    active_suffixes = {
        str(h).strip()[:16].lower()
        for h in active_plan_hashes
        if isinstance(h, str) and len(h.strip()) >= 16
    }
    ref_now = now_utc or datetime.now(UTC)
    records = list_fn() or []

    scanned = 0
    deleted = 0
    failed = 0
    skipped_active = 0
    skipped_fresh = 0

    for item in records:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name.startswith(f"{prefix}-"):
            continue
        scanned += 1
        suffix = name[len(prefix) + 1 : len(prefix) + 17].lower()
        if suffix in active_suffixes:
            skipped_active += 1
            continue
        age = _record_age_seconds(item, ref_now)
        if age is not None and age < max_age_seconds:
            skipped_fresh += 1
            continue
        rg = str(item.get("resourceGroup") or item.get("resourceGroupName") or item.get("rg") or "")
        machine = str(item.get("machineName") or item.get("machine") or "")
        try:
            delete_fn(rg, machine, name)
            deleted += 1
        except Exception:  # noqa: BLE001
            failed += 1

    return {
        "prefix": prefix,
        "scannedCount": scanned,
        "deletedCount": deleted,
        "failedCount": failed,
        "skippedActiveCount": skipped_active,
        "skippedFreshCount": skipped_fresh,
        "redacted": True,
    }
