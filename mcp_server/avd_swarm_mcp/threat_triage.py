# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Deterministic read-only Threat-to-Estate Impact Triage (C39 `avd-threat-triage/v1`) and raw-capture firewall.

Pure Python standard library only (Guardrail 6): zero third-party imports, zero network calls, zero Azure writes.
Emits C39 (`avd-threat-triage/v1`) payloads correlated against pinned C38 (`contracts/threat-register.json`),
redacted C11/C34 estate snapshots, optional local `securityWaivers[]`, and split `azureCloud` + `graphCloud`
capability parity.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

THREAT_TRIAGE_SCHEMA = "avd-threat-triage/v1"
THREAT_TRIAGE_VERSION = "1.0.0"
MAX_WAIVER_DAYS = 180
SECRET_TOP_SECRET_MESSAGE = "not publicly documented — verify with Microsoft account team"

VALID_AZURE_CLOUDS = frozenset({"commercial", "azure-usgov", "azure-dod"})
VALID_GRAPH_CLOUDS = frozenset({"commercial", "m365-gcch", "m365-dod", "none"})
SECRET_CLOUD_ALIASES = frozenset(
    {
        "ussec",
        "usnat",
        "secret",
        "topsecret",
        "top secret",
        "top-secret",
        "top_secret",
        "azure-secret",
        "azure-topsecret",
        "not_supported",
    }
)
_NORMALIZED_SECRET_ALIASES = frozenset(re.sub(r"[\s_-]+", "", a) for a in SECRET_CLOUD_ALIASES)

PARITY_TO_C26: dict[str, bool | str | None] = {
    "Verified": True,
    "Unsupported": False,
    "Documented": "unknown",
    "Partial": "unknown",
    "Unknown": "unknown",
    "N/A": None,
}

_ISO_UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?Z$")
_THREAT_ID_RE = re.compile(r"^AVD-T\d{2}$")
_CONTROL_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Trojan Source bidi, zero-width, and invisible smuggling characters stripped at boundaries.
_INVISIBLE_BIDI_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]"
)
_REG_TOKEN_KV_RE = re.compile(
    r"""(?i)(registrationinfo\.token|registrationtoken|registration_token)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;}\]"']+)"""
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

# Raw-capture firewall patterns ("don't look directly into the trap").
_RAW_EVENT_ID_RE = re.compile(
    r"(?is)"
    r"(?:"
    r"<Event\b[^>]*xmlns=|"
    r"\b(?:EventID|EventId|event_id)\s*[:=]\s*['\"]?(?:4688|4104|4663)\b|"
    r"\b(?:4688|4104|4663)\b[^\n]{0,120}\b(?:NewProcessName|ParentProcessName|ScriptBlockText|CommandLine|SubjectUserName|ObjectName|AccessMask|SecurityEvent)\b|"
    r"\b(?:NewProcessName|ParentProcessName|ScriptBlockText)\s*[:=]"
    r")"
)
_GHOST_TRAP_RE = re.compile(
    r"(?is)"
    r"(?:"
    r"avd-security-canary\s*=\s*['\"]?true|"
    r"['\"]?ghostTrap['\"]?\s*:\s*true|"
    r"ghost[-_ ]trap\s+(?:content|lure|file|payload|contents)|"
    r"canary\s+file\s+contents"
    r")"
)
_RAW_FEED_RE = re.compile(
    r"(?is)"
    r"(?:"
    r"<(?:rss|feed)\b[^>]*>[\s\S]*<(?:item|entry|description)\b|"
    r"<cvrfdoc\b|['\"]DocumentTitle['\"]\s*:|"
    r"['\"]catalogVersion['\"]\s*:[\s\S]{0,400}['\"]vulnerabilities['\"]\s*:"
    r")"
)
_RAW_EVENT_KEYS = frozenset(
    {
        "eventid",
        "event_id",
        "scriptblocktext",
        "newprocessname",
        "parentprocessname",
        "commandline",
        "raweventlog",
        "raweventlogs",
        "rawguestevents",
        "guesteventlog",
        "securityeventxml",
    }
)
_GHOST_TRAP_KEYS = frozenset({"ghosttrap", "canary", "avd-security-canary", "ghosttrapcontent", "ghosttrapcontents"})
_RAW_FEED_KEYS = frozenset({"rawfeedbody", "unredactedfeed", "cvrfraw", "kevraw", "rssbody"})
_REG_TOKEN_KEYS = frozenset({"registrationtoken", "registrationinfo.token", "registration_token"})


class UnsupportedCloudError(ValueError):
    """Raised when Secret/Top Secret or unsupported cloud parity requires fail-closed handling."""


class RawCaptureFirewallError(ValueError):
    """Raised when raw guest logs, Ghost Trap contents, or unredacted feed bodies hit the firewall."""


def _utc_now(now_utc: datetime | str | None = None) -> datetime:
    if now_utc is None:
        return datetime.now(UTC)
    if isinstance(now_utc, datetime):
        dt = now_utc if now_utc.tzinfo is not None else now_utc.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    if isinstance(now_utc, str):
        parsed = parse_strict_utc(now_utc)
        if parsed is None:
            raise ValueError(f"Invalid UTC timestamp: {now_utc!r}")
        return parsed
    raise TypeError("now_utc must be datetime, ISO-8601 UTC string, or None")


def parse_strict_utc(value: Any) -> datetime | None:
    """Strictly parse `YYYY-MM-DDTHH:MM:SS(.f)?Z` with calendar-date validation (rejects 2026-02-30 etc.)."""
    if not isinstance(value, str):
        return None
    m = _ISO_UTC_RE.match(value.strip())
    if not m:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or ""
    micro = int((frac + "000000")[:6]) if frac else 0
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)
    except ValueError:
        return None


def load_c38_register(
    repo_root: Path | None = None,
    *,
    register_path: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Load pinned C38 (`contracts/threat-register.json`) and return `(register_dict, sha256_hex)`."""
    if register_path is not None:
        target = Path(register_path)
    else:
        root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
        target = root / "contracts" / "threat-register.json"
    raw_bytes = target.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "avd-threat-register/v1":
        raise ValueError(f"Invalid C38 threat register at {target}")
    return data, sha256_hex


# ---------------------------------------------------------------------------
# Raw-capture firewall ("don't look directly into the trap")
# ---------------------------------------------------------------------------


def strip_raw_capture_text(text: str) -> tuple[str, list[str]]:
    """Block/strip raw guest OS logs (4688/4104/4663), Ghost Trap contents, raw feeds, bidi chars, and reg tokens."""
    if not isinstance(text, str) or not text:
        return ("" if text is None else str(text)), []
    reasons: list[str] = []
    cleaned_bidi = _INVISIBLE_BIDI_RE.sub("", text)
    if cleaned_bidi != text:
        reasons.append("invisible_bidi_chars")
    out = unicodedata.normalize("NFKC", cleaned_bidi)

    if _GHOST_TRAP_RE.search(out):
        reasons.append("ghost_trap_content")
        return "[withheld: ghost-trap content blocked by raw-capture firewall]", list(dict.fromkeys(reasons))

    if _RAW_EVENT_ID_RE.search(out):
        reasons.append("raw_guest_event_log")
        return "[withheld: raw guest event log (4688/4104/4663) blocked by raw-capture firewall]", list(dict.fromkeys(reasons))

    if _RAW_FEED_RE.search(out):
        reasons.append("unredacted_external_feed")
        return "[withheld: unredacted external feed body blocked by raw-capture firewall]", list(dict.fromkeys(reasons))

    redacted = _REG_TOKEN_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)} <redacted-registration-token>", out)
    redacted = _JWT_RE.sub("<redacted-registration-token>", redacted)
    if redacted != out:
        reasons.append("registration_token_redacted")
    return redacted, list(dict.fromkeys(reasons))


def _is_raw_event_record(obj: dict[str, Any]) -> bool:
    lower_keys = {str(k).strip().lower(): v for k, v in obj.items()}
    if any(k in _RAW_EVENT_KEYS for k in lower_keys):
        ev_id = lower_keys.get("eventid") if "eventid" in lower_keys else lower_keys.get("event_id")
        if ev_id is not None and str(ev_id).strip() in ("4688", "4104", "4663"):
            return True
        if any(k in lower_keys for k in ("scriptblocktext", "newprocessname", "raweventlog", "raweventlogs", "rawguestevents", "guesteventlog", "securityeventxml")):
            return True
    return False


def _is_parsed_feed_obj(obj: dict[str, Any]) -> bool:
    """Detect parsed CISA KEV, MSRC CVRF/CSAF, or raw RSS/Atom feed JSON payloads."""
    lower_keys = {str(k).strip().lower(): v for k, v in obj.items()}
    if "catalogversion" in lower_keys and isinstance(lower_keys.get("vulnerabilities"), list):
        return True
    vulns = lower_keys.get("vulnerabilities")
    if isinstance(vulns, list) and any(
        isinstance(v, dict) and ("cveID" in v or "shortDescription" in v or "cve" in v)
        for v in vulns
    ):
        return True
    if "cveid" in lower_keys and any(k in lower_keys for k in ("shortdescription", "requiredaction", "vendorproject")):
        return True
    if "documenttitle" in lower_keys and ("vulnerability" in lower_keys or "producttree" in lower_keys):
        return True
    if isinstance(lower_keys.get("document"), dict) and isinstance(vulns, list):
        return True
    return "cve" in lower_keys and any(k in lower_keys for k in ("notes", "threats", "remediations"))


def _is_ghost_trap_obj(obj: dict[str, Any]) -> bool:
    if obj.get("ghostTrap") is True or obj.get("canary") is True:
        return True
    for k, v in obj.items():
        kl = str(k).strip().lower()
        if kl in _GHOST_TRAP_KEYS and v is not None and str(v).strip().lower() not in ("", "false", "0"):
            return True
    tags = obj.get("tags")
    if isinstance(tags, dict):
        for k, v in tags.items():
            if str(k).strip().lower() == "avd-security-canary" and str(v).strip().lower() == "true":
                return True
    elif isinstance(tags, list):
        for item in tags:
            if isinstance(item, str) and item.strip().lower().replace(" ", "") == "avd-security-canary=true":
                return True
    raw_label = str(obj.get("label") or obj.get("tag") or "").strip().lower().replace(" ", "")
    return raw_label == "avd-security-canary=true"


def sanitize_untrusted_payload(payload: Any, *, reject_raw: bool = False) -> tuple[Any, list[str]]:
    """Recursively strip or reject raw guest logs, Ghost Trap contents, raw feeds, bidi chars, and reg tokens."""
    reasons: list[str] = []

    def _walk(val: Any, *, parent_key: str = "") -> Any:
        if isinstance(val, str):
            cleaned, found = strip_raw_capture_text(val)
            if found:
                reasons.extend(found)
                if reject_raw and any(r in ("ghost_trap_content", "raw_guest_event_log", "unredacted_external_feed") for r in found):
                    raise RawCaptureFirewallError(f"Blocked by raw-capture firewall: {', '.join(found)}")
            return cleaned
        if isinstance(val, dict):
            if _is_ghost_trap_obj(val):
                reasons.append("ghost_trap_content")
                if reject_raw:
                    raise RawCaptureFirewallError("Blocked Ghost Trap payload by raw-capture firewall")
                return None
            if _is_raw_event_record(val):
                reasons.append("raw_guest_event_log")
                if reject_raw:
                    raise RawCaptureFirewallError("Blocked raw guest OS event log by raw-capture firewall")
                return None
            if _is_parsed_feed_obj(val):
                reasons.append("unredacted_external_feed")
                if reject_raw:
                    raise RawCaptureFirewallError("Blocked unredacted external feed body by raw-capture firewall")
                return None
            out_dict: dict[str, Any] = {}
            for k, v in val.items():
                raw_k = str(k)
                clean_k = _INVISIBLE_BIDI_RE.sub("", raw_k)
                if clean_k != raw_k:
                    reasons.append("invisible_bidi_chars")
                kl = clean_k.strip().lower()
                if kl in _RAW_FEED_KEYS:
                    reasons.append("unredacted_external_feed")
                    if reject_raw:
                        raise RawCaptureFirewallError("Blocked unredacted external feed body by raw-capture firewall")
                    out_dict[clean_k] = "[withheld: unredacted external feed body blocked by raw-capture firewall]"
                elif kl in _REG_TOKEN_KEYS or (parent_key == "registrationinfo" and kl == "token"):
                    if v is not None and v != "":
                        reasons.append("registration_token_redacted")
                        out_dict[clean_k] = "<redacted-registration-token>"
                    else:
                        out_dict[clean_k] = v
                else:
                    sub = _walk(v, parent_key=kl)
                    if sub is not None:
                        out_dict[clean_k] = sub
            return out_dict
        if isinstance(val, list):
            out_list = []
            for item in val:
                sub = _walk(item, parent_key=parent_key)
                if sub is not None:
                    out_list.append(sub)
            return out_list
        return val

    cleaned_payload = _walk(payload)
    dedup_reasons = list(dict.fromkeys(reasons))
    return cleaned_payload, dedup_reasons


# ---------------------------------------------------------------------------
# Split environment & C38 -> C26 parity conversion
# ---------------------------------------------------------------------------


def _c38_parity_key(plane: str) -> str:
    """Normalize C39 plane names (`azure-dod` / `m365-dod`) to C38 `cloudParity`/`proofByCloud` keys (`dod`)."""
    if plane in ("azure-dod", "m365-dod"):
        return "dod"
    return plane


def resolve_triage_environment(
    *,
    cloud: str | None = None,
    azure_cloud: str | None = None,
    graph_cloud: str | None = None,
) -> dict[str, Any]:
    """Resolve split Azure + Graph clouds without ever inferring `graphCloud` solely from `usgov`."""
    raw_cloud = (cloud or "").strip().lower()
    raw_az = (azure_cloud or "").strip().lower()
    raw_graph = (graph_cloud or "").strip().lower()

    norm_cloud = re.sub(r"[\s_-]+", "", raw_cloud)
    norm_az = re.sub(r"[\s_-]+", "", raw_az)
    norm_graph = re.sub(r"[\s_-]+", "", raw_graph)

    if (
        norm_cloud in _NORMALIZED_SECRET_ALIASES
        or norm_az in _NORMALIZED_SECRET_ALIASES
        or norm_graph in _NORMALIZED_SECRET_ALIASES
    ):
        return {
            "azureCloud": "not_supported",
            "graphCloud": "not_supported",
            "supported": False,
            "secretTopSecret": True,
            "graphFailClosed": True,
            "blockedReason": SECRET_TOP_SECRET_MESSAGE,
        }

    if raw_az:
        if raw_az not in VALID_AZURE_CLOUDS:
            raise ValueError(f"Unsupported azureCloud {azure_cloud!r}; expected one of {sorted(VALID_AZURE_CLOUDS)}")
        resolved_az = raw_az
    elif raw_cloud in ("", "commercial"):
        resolved_az = "commercial"
    elif raw_cloud in ("usgov", "azure-usgov"):
        resolved_az = "azure-usgov"
    elif raw_cloud in ("dod", "azure-dod"):
        resolved_az = "azure-dod"
    else:
        raise ValueError(f"Unsupported cloud {cloud!r}")

    # NEVER infer graphCloud from cloud='usgov' or azure_cloud='azure-usgov'.
    if not raw_graph or raw_graph == "none":
        resolved_graph = "none"
        graph_fail_closed = True
    elif raw_graph in VALID_GRAPH_CLOUDS:
        resolved_graph = raw_graph
        graph_fail_closed = False
    else:
        raise ValueError(f"Unsupported graphCloud {graph_cloud!r}; expected one of {sorted(VALID_GRAPH_CLOUDS)}")

    return {
        "azureCloud": resolved_az,
        "graphCloud": resolved_graph,
        "supported": True,
        "secretTopSecret": False,
        "graphFailClosed": graph_fail_closed,
        "blockedReason": None,
    }


def compute_evidence_freshness(
    proof_entry: dict[str, Any] | None,
    *,
    now_utc: datetime | str | None = None,
) -> str:
    """Dynamically compute `current | expired | none` from `verifiedUtc + reverifyAfterDays`."""
    if not isinstance(proof_entry, dict):
        return "none"
    if proof_entry.get("status") != "lab_verified":
        return "none"
    verified_dt = parse_strict_utc(proof_entry.get("verifiedUtc"))
    days = proof_entry.get("reverifyAfterDays")
    if verified_dt is None or isinstance(days, bool) or not isinstance(days, int) or not (1 <= days <= 365):
        return "none"
    now_dt = _utc_now(now_utc)
    if now_dt < verified_dt:
        return "none"
    expires_dt = verified_dt + timedelta(days=days)
    return "current" if now_dt <= expires_dt else "expired"


def convert_cloud_parity_to_c26(
    parity_state: str,
    proof_entry: dict[str, Any] | None = None,
    *,
    now_utc: datetime | str | None = None,
) -> tuple[bool | str | None, str]:
    """Normative 6-state C38 `cloudParity` -> 3-state C26 conversion (`True | False | 'unknown' | None`)."""
    freshness = compute_evidence_freshness(proof_entry, now_utc=now_utc)
    if parity_state == "N/A":
        return None, freshness
    if parity_state == "Unsupported":
        return False, freshness
    if parity_state == "Verified":
        if isinstance(proof_entry, dict) and proof_entry.get("status") == "lab_verified" and freshness == "current":
            return True, "current"
        return "unknown", freshness
    if parity_state in ("Documented", "Partial", "Unknown"):
        return "unknown", freshness
    return "unknown", freshness


def evaluate_c26_gate(
    threat: dict[str, Any],
    *,
    cloud: str | None = None,
    azure_cloud: str | None = None,
    graph_cloud: str | None = None,
    now_utc: datetime | str | None = None,
) -> dict[str, Any]:
    """Evaluate C26 write-gate capability for a C38 threat under split Azure/Graph plane resolution."""
    env = resolve_triage_environment(cloud=cloud, azure_cloud=azure_cloud, graph_cloud=graph_cloud)
    if not env["supported"]:
        return {
            "c26Value": "unknown",
            "evidenceFreshness": "none",
            "automatedWriteAllowed": False,
            "blockedReason": env["blockedReason"],
            "environment": {"azureCloud": env["azureCloud"], "graphCloud": env["graphCloud"]},
        }

    is_graph_threat = _threat_requires_graph_plane(threat)
    if is_graph_threat and env["graphFailClosed"]:
        return {
            "c26Value": "unknown",
            "evidenceFreshness": "none",
            "automatedWriteAllowed": False,
            "blockedReason": "graphCloud omitted or none; Graph/Entra/Intune checks fail closed to unknown",
            "environment": {"azureCloud": env["azureCloud"], "graphCloud": env["graphCloud"]},
        }

    plane = env["graphCloud"] if is_graph_threat else env["azureCloud"]
    parity_key = _c38_parity_key(plane)
    parity_state = (threat.get("cloudParity") or {}).get(parity_key, "Unknown")
    proof_entry = (threat.get("proofByCloud") or {}).get(parity_key)
    c26_val, freshness = convert_cloud_parity_to_c26(parity_state, proof_entry, now_utc=now_utc)
    allowed = c26_val is True and freshness == "current"
    reason: str | None = None
    if c26_val is False:
        reason = f"Unsupported in {plane} per C38 cloudParity"
    elif c26_val == "unknown":
        if parity_state == "Verified" and freshness != "current":
            reason = f"C38 proofByCloud[{plane}] is {freshness} (requires lab_verified and current)"
        else:
            reason = f"C38 cloudParity[{plane}]={parity_state!r} converts to C26 'unknown' (fail-closed for automated writes)"
    return {
        "c26Value": c26_val,
        "evidenceFreshness": freshness,
        "automatedWriteAllowed": allowed,
        "blockedReason": reason,
        "environment": {"azureCloud": env["azureCloud"], "graphCloud": env["graphCloud"]},
    }


# ---------------------------------------------------------------------------
# Strict waiver validation (private C39 detail vs aggregate-only public)
# ---------------------------------------------------------------------------


def evaluate_waivers(
    waivers: list[dict[str, Any]] | None,
    register: dict[str, Any],
    *,
    now_utc: datetime | str | None = None,
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, int]]:
    """Validate `securityWaivers[]` strictly without retaining `approvedBy` or `reason`.

    Returns `(by_pair, aggregate_counts)` where `by_pair[(controlId, threatId)]` has
    `{controlId, threatId, issuedUtc, expiresUtc, waiverStatus}` only.
    """
    now_dt = _utc_now(now_utc)
    control_waivable: dict[tuple[str, str], bool] = {}
    for threat in register.get("threats") or []:
        tid = str(threat.get("id") or "")
        for ctrl in threat.get("controls") or []:
            cid = str(ctrl.get("controlId") or "")
            if tid and cid:
                control_waivable[(cid, tid)] = bool(ctrl.get("waivable", False))

    by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates: set[tuple[str, str]] = set()
    entries = waivers if isinstance(waivers, list) else []

    for item in entries:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("controlId") or "").strip()
        tid = str(item.get("threatId") or "").strip()
        if not cid or not tid or not _CONTROL_ID_RE.match(cid) or not _THREAT_ID_RE.match(tid):
            continue
        pair = (cid, tid)
        if pair in by_pair:
            duplicates.add(pair)
            by_pair[pair]["waiverStatus"] = "invalid"
            continue

        issued_raw = str(item.get("issuedUtc") or "")
        expires_raw = str(item.get("expiresUtc") or "")
        issued_dt = parse_strict_utc(issued_raw)
        expires_dt = parse_strict_utc(expires_raw)

        status = "active"
        if (
            pair not in control_waivable
            or not control_waivable[pair]
            or issued_dt is None
            or expires_dt is None
            or issued_dt > expires_dt
            or (expires_dt - issued_dt) > timedelta(days=MAX_WAIVER_DAYS)
            or now_dt < issued_dt
        ):
            status = "invalid"
        elif now_dt > expires_dt:
            status = "expired"

        # Strictly omit approvedBy and free-text reason from C39 state.
        by_pair[pair] = {
            "controlId": cid,
            "threatId": tid,
            "issuedUtc": issued_raw,
            "expiresUtc": expires_raw,
            "waiverStatus": status,
        }

    for dup in duplicates:
        if dup in by_pair:
            by_pair[dup]["waiverStatus"] = "invalid"

    counts = {
        "activeWaiverCount": sum(1 for v in by_pair.values() if v["waiverStatus"] == "active"),
        "expiredWaiverCount": sum(1 for v in by_pair.values() if v["waiverStatus"] == "expired"),
        "invalidWaiverCount": sum(1 for v in by_pair.values() if v["waiverStatus"] == "invalid"),
    }
    return by_pair, counts


def summarize_waivers_public(
    waivers: list[dict[str, Any]] | None,
    register: dict[str, Any],
    *,
    now_utc: datetime | str | None = None,
) -> dict[str, int]:
    """Return aggregate-only waiver counts for public projection (never per-control tuples, `approvedBy`, or `reason`)."""
    _, counts = evaluate_waivers(waivers, register, now_utc=now_utc)
    return counts


# ---------------------------------------------------------------------------
# Correlation & C39 emission
# ---------------------------------------------------------------------------


def select_threats(
    register: dict[str, Any],
    *,
    query: str | None = None,
    threat_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Select active C38 threats matching `AVD-Txx` ID, `CVE-*`, or `KEV` ID."""
    threats = [t for t in (register.get("threats") or []) if t.get("status") != "retired"]
    if threat_ids:
        wanted = {str(x).strip().upper() for x in threat_ids if str(x).strip()}
        return [t for t in threats if str(t.get("id") or "").upper() in wanted]
    if query is None or not str(query).strip():
        return threats

    q = str(query).strip().lower()
    matched: list[dict[str, Any]] = []
    for threat in threats:
        tid = str(threat.get("id") or "").lower()
        if q == tid or re.search(rf"(?<![a-z0-9-]){re.escape(q)}(?![a-z0-9-])", tid):
            matched.append(threat)
            continue
        hit = False
        for link in threat.get("evidenceLinks") or []:
            hay = " ".join(
                str(link.get(k) or "") for k in ("id", "type", "summary", "url")
            ).lower()
            if q in hay:
                hit = True
                break
        if not hit:
            title_hay = str(threat.get("title") or "").lower()
            if q in title_hay:
                hit = True
        if hit:
            matched.append(threat)
    return matched


def _control_uses_graph_plane(control: dict[str, Any], threat: dict[str, Any]) -> bool:
    target = str(control.get("targetRef") or "").strip().lower()
    if target.startswith(("planes/entra/", "planes/intune/")):
        return True
    if target.startswith(("planes/security/", "hostpool.", "registrationinfo.", "securityprofile.", "fslogix.", "storagepublicnetworkaccess", "allowsharedkeyaccess", "recoveryservicesvault.", "contracts/", "tests/", "scripts/")):
        return False
    c11_paths = [str(p).lower() for p in ((threat.get("assess") or {}).get("c11Paths") or [])]
    return bool(c11_paths and all(p.startswith(("/entra/", "/intune/")) for p in c11_paths))


def _threat_requires_graph_plane(threat: dict[str, Any]) -> bool:
    controls = threat.get("controls") or []
    if controls and any(_control_uses_graph_plane(c, threat) for c in controls):
        return True
    c11_paths = [str(p).lower() for p in ((threat.get("assess") or {}).get("c11Paths") or [])]
    return bool(c11_paths and all(p.startswith(("/entra/", "/intune/")) for p in c11_paths))


def _recommended_tier(threat: dict[str, Any], status: str) -> str:
    if status in ("mitigated", "not_applicable", "waived"):
        return "none"
    contain = threat.get("contain") or {}
    l2 = contain.get("l2Playbook")
    if l2 == "P1":
        return "L2-P1"
    if l2 == "P2":
        return "L2-P2"
    if l2 == "P3":
        return "L2-P3"
    if contain.get("l1"):
        return "L1"
    l3 = str(contain.get("l3Checklist") or "")
    if l3 == "human-release-pin-hold" or (threat.get("id") == "AVD-T18"):
        return "human-pin-hold"
    if l3.startswith("P4-"):
        return "L3-P4"
    return "none"


def _index_c34_checks(c34: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(c34, dict):
        if isinstance(c34.get("checks"), dict):
            for k, v in c34["checks"].items():
                out[str(k)] = str(v).lower()
            return out
        rows = c34.get("checks") or c34.get("results") or []
    elif isinstance(c34, list):
        rows = c34
    else:
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        cid = row.get("id") or row.get("checkId") or row.get("check")
        val = row.get("outcome") or row.get("status")
        if cid and val is not None:
            out[str(cid)] = str(val).lower()
    return out


def _flatten_c11(c11: Any) -> dict[str, Any]:
    if not isinstance(c11, dict):
        return {}
    flat: dict[str, Any] = {}
    if isinstance(c11.get("facts"), dict):
        for k, v in c11["facts"].items():
            flat[str(k)] = v
    if isinstance(c11.get("paths"), dict):
        for k, v in c11["paths"].items():
            flat[str(k)] = v

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                nxt = f"{prefix}/{k}" if prefix else f"/{k}"
                if isinstance(v, (dict, list)):
                    _walk(v, nxt)
                else:
                    flat.setdefault(nxt, v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    item_id = item.get("name") or item.get("id")
                    seg = str(item_id) if item_id else "*"
                    _walk(item, f"{prefix}/{seg}")

    for top_k, top_v in c11.items():
        if top_k in ("facts", "paths", "schema", "version", "generatedUtc", "estate", "sourceSnapshot"):
            continue
        _walk(top_v, f"/{top_k}")
    return flat


def _path_matches_pattern(pattern: str, concrete: str) -> bool:
    pat_parts = [p for p in pattern.strip("/").split("/") if p]
    con_parts = [p for p in concrete.strip("/").split("/") if p]
    if len(pat_parts) != len(con_parts):
        return False
    return all(pp == "*" or pp == cp for pp, cp in zip(pat_parts, con_parts, strict=True))


_NEGATIVE_COUNTER_SEGMENTS = (
    "intuneconfigerrors",
    "intunenoncompliant",
    "nottrustedlaunch",
    "edrmissing",
    "managedidentitybroadrbac",
    "automationlocalauthenabled",
    "hostpublicrdp",
    "defaultoutboundaccess",
    "directuserassignments",
)
_DISABLED_IS_BAD_SEGMENTS = (
    "entrasso",
    "caavdrequiresmfa",
    "caavdrequirescompliantdevice",
    "caavdsigninfrequencyconfigured",
    "caavdbreakglassexcluded",
    "trustedlaunch",
    "wdacorapplockerenforced",
    "intunebaselineapplied",
    "sessionhosteastwestdenied",
    "sessionhostegressrestricted",
    "multisessionfilterpresent",
    "multisessionupdateringassigned",
    "localadmindisabled",
    "kerberosstorageprincipalsready",
    "immutablevaults",
    "flowlogsenabledsubnets",
)


def _c11_value_indicates_gap(key: str, val: Any) -> bool | None:
    """Return True if value indicates a gap, False if mitigated, or None if indeterminate."""
    low = key.lower()
    if any(seg in low for seg in _NEGATIVE_COUNTER_SEGMENTS):
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return val > 0
        if isinstance(val, list):
            return len(val) > 0
        if isinstance(val, str):
            return val.strip().lower() in ("true", "enabled", "present", "yes")
    if "sharedkeyaccess" in low:
        if isinstance(val, bool):
            return val  # allowSharedKeyAccess == True is a gap
        if isinstance(val, str):
            return val.strip().lower() in ("true", "enabled")
    if "publicnetworkaccess" in low and isinstance(val, str):
        return val.strip().lower() == "enabled"
    if any(seg in low for seg in _DISABLED_IS_BAD_SEGMENTS):
        if isinstance(val, bool):
            return not val
        if isinstance(val, (int, float)):
            return val == 0
        if isinstance(val, str):
            return val.strip().lower() in ("false", "disabled", "none", "off", "0")
    if "capolicies" in low and isinstance(val, (int, float)):
        return val == 0
    return None


def _assess_estate_control(
    control: dict[str, Any],
    threat: dict[str, Any],
    c34_map: dict[str, str],
    c11_flat: dict[str, Any],
) -> str:
    """Return 'affected' | 'mitigated' | 'insufficient_evidence' from redacted C34/C11 estate facts."""
    assess = threat.get("assess") or {}
    c34_ids = [str(x) for x in (assess.get("c34CheckIds") or [])]
    c11_paths = [str(x) for x in (assess.get("c11Paths") or [])]

    saw_mitigated = False
    saw_affected = False

    # Direct per-control override in C34 or C11 if present.
    ctrl_id = str(control.get("controlId") or "")
    if ctrl_id in c34_map:
        outcome = c34_map[ctrl_id]
        if outcome in ("fail", "gap", "affected", "warn"):
            return "affected"
        if outcome in ("pass", "mitigated", "ok"):
            return "mitigated"

    for cid in c34_ids:
        outcome = c34_map.get(cid)
        if outcome in ("fail", "gap", "affected", "warn"):
            saw_affected = True
        elif outcome in ("pass", "mitigated", "ok"):
            saw_mitigated = True

    if saw_affected:
        return "affected"

    for pat in c11_paths:
        for concrete_key, val in c11_flat.items():
            if concrete_key == pat or _path_matches_pattern(pat, concrete_key):
                verdict = _c11_value_indicates_gap(concrete_key, val)
                if verdict is True:
                    saw_affected = True
                elif verdict is False:
                    saw_mitigated = True

    if saw_affected:
        return "affected"
    if saw_mitigated:
        return "mitigated"
    return "insufficient_evidence"


def triage_threats(
    *,
    register: dict[str, Any] | None = None,
    c38_sha256: str | None = None,
    repo_root: Path | None = None,
    query: str | None = None,
    threat_ids: list[str] | None = None,
    cloud: str | None = None,
    azure_cloud: str | None = None,
    graph_cloud: str | None = None,
    c11: dict[str, Any] | None = None,
    c34: dict[str, Any] | list[dict[str, Any]] | None = None,
    security_waivers: list[dict[str, Any]] | None = None,
    is_lab: bool = False,
    workload_profile: str | None = None,
    hub_peered: bool | None = None,
    c11_ref: str | None = None,
    c34_ref: str | None = None,
    collected_utc: str | None = None,
    collection_status: str | None = None,
    now_utc: datetime | str | None = None,
    fail_on_unsupported_cloud: bool = True,
) -> dict[str, Any]:
    """Produce a deterministic C39 (`avd-threat-triage/v1`) assessment document."""
    now_dt = _utc_now(now_utc)
    generated_utc = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if register is None:
        register, loaded_sha = load_c38_register(repo_root)
        sha256_hex = c38_sha256 or loaded_sha
    else:
        sha256_hex = c38_sha256 or hashlib.sha256(
            json.dumps(register, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    env = resolve_triage_environment(cloud=cloud, azure_cloud=azure_cloud, graph_cloud=graph_cloud)
    if not env["supported"]:
        if fail_on_unsupported_cloud:
            raise UnsupportedCloudError(env["blockedReason"] or SECRET_TOP_SECRET_MESSAGE)
        return {
            "schema": THREAT_TRIAGE_SCHEMA,
            "version": THREAT_TRIAGE_VERSION,
            "generatedUtc": generated_utc,
            "c38Version": str(register.get("version") or "1.0.0"),
            "c38Sha256": sha256_hex,
            "unsupported": True,
            "blockedReason": env["blockedReason"] or SECRET_TOP_SECRET_MESSAGE,
            "environment": {
                "azureCloud": env["azureCloud"],
                "graphCloud": env["graphCloud"],
            },
            "sourceSnapshots": {"collectionStatus": "unsupported"},
            "findings": [],
        }

    # Enforce raw-capture firewall on any untrusted estate input before correlation.
    safe_c11, _ = sanitize_untrusted_payload(c11, reject_raw=False) if c11 is not None else (None, [])
    safe_c34, _ = sanitize_untrusted_payload(c34, reject_raw=False) if c34 is not None else (None, [])

    c34_map = _index_c34_checks(safe_c34)
    c11_flat = _flatten_c11(safe_c11)
    waiver_map, _ = evaluate_waivers(security_waivers, register, now_utc=now_dt)

    if collection_status:
        snap_status = collection_status
    elif safe_c11 is None and safe_c34 is None:
        snap_status = "not_collected"
    elif c34_map or c11_flat:
        snap_status = "collected_nonempty"
    else:
        snap_status = "collected_empty"

    source_snapshots: dict[str, Any] = {"collectionStatus": snap_status}
    if c11_ref:
        source_snapshots["c11Ref"] = str(c11_ref)[:240]
    if c34_ref:
        source_snapshots["c34Ref"] = str(c34_ref)[:240]
    if collected_utc and parse_strict_utc(collected_utc) is not None:
        source_snapshots["collectedUtc"] = collected_utc

    selected = select_threats(register, query=query, threat_ids=threat_ids)
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for threat in selected:
        tid = str(threat.get("id") or "")
        for control in threat.get("controls") or []:
            cid = str(control.get("controlId") or "")
            finding_id = f"{tid}:{cid}"[:64]
            if finding_id in seen_ids:
                continue
            seen_ids.add(finding_id)

            applicability = str(control.get("applicability") or "all")
            waiver_rec = waiver_map.get((cid, tid))
            waiver_status = waiver_rec["waiverStatus"] if waiver_rec else "none"

            is_graph = _control_uses_graph_plane(control, threat)
            blocked_reason: str | None = None

            if (
                (applicability == "prod-only" and is_lab)
                or (applicability == "pooled-only" and workload_profile in ("avd-personal", "personal", "win365"))
                or (applicability == "hub-peered-only" and hub_peered is False)
            ):
                finding_status = "not_applicable"
                freshness = "none"
            elif is_graph and env["graphFailClosed"]:
                finding_status = "blocked"
                freshness = "none"
                blocked_reason = "graphCloud omitted or none; Graph/Entra/Intune checks fail closed to unknown"
            else:
                plane = env["graphCloud"] if is_graph else env["azureCloud"]
                parity_key = _c38_parity_key(plane)
                parity_state = (threat.get("cloudParity") or {}).get(parity_key, "Unknown")
                proof_entry = (threat.get("proofByCloud") or {}).get(parity_key)
                c26_val, freshness = convert_cloud_parity_to_c26(parity_state, proof_entry, now_utc=now_dt)

                if c26_val is None:
                    finding_status = "not_applicable"
                elif c26_val is False:
                    finding_status = "blocked"
                    blocked_reason = f"Control unsupported in {plane} per C38 cloudParity"
                else:
                    estate_state = _assess_estate_control(control, threat, c34_map, c11_flat)
                    if waiver_status == "expired":
                        finding_status = "expired_waiver"
                    elif waiver_status == "invalid":
                        finding_status = "blocked"
                        blocked_reason = "Invalid or non-waivable security waiver rejected"
                    elif waiver_status == "active" and estate_state in ("affected", "insufficient_evidence"):
                        finding_status = "waived"
                    elif estate_state == "mitigated":
                        finding_status = "mitigated"
                    elif estate_state == "affected":
                        finding_status = "affected"
                    else:
                        finding_status = "insufficient_evidence"
                        blocked_reason = "No matching C11 or C34 evidence in supplied snapshot"

            entry: dict[str, Any] = {
                "findingId": finding_id,
                "threatId": tid,
                "controlId": cid,
                "status": finding_status,
                "evidenceFreshness": freshness,
                "waiverStatus": waiver_status,
                "recommendedTier": _recommended_tier(threat, finding_status),
            }
            if finding_status in ("blocked", "insufficient_evidence"):
                entry["blockedReason"] = (blocked_reason or "Fail-closed triage state")[:240]
            findings.append(entry)

    return {
        "schema": THREAT_TRIAGE_SCHEMA,
        "version": THREAT_TRIAGE_VERSION,
        "generatedUtc": generated_utc,
        "c38Version": str(register.get("version") or "1.0.0"),
        "c38Sha256": sha256_hex,
        "environment": {
            "azureCloud": env["azureCloud"],
            "graphCloud": env["graphCloud"],
        },
        "sourceSnapshots": source_snapshots,
        "findings": findings,
    }
