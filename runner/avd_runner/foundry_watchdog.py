# avd-swarm Foundry Git-diff data-plane watchdog: hourly drift detection (FR7).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Hourly Git-diff data-plane watchdog for Microsoft Foundry (spec section 3.4, FR7).

Git governs avd-swarm's repo files, not Foundry's hosted-agent, toolbox, or routine data plane. Any
portal edit, creator-identity routine, event trigger, reminder_preview tool, toolbox enablement,
non-Enforced/non-Deny egress, sessionExec enablement, conversation/session reuse, or Anthropic-hosted
Claude deployment must be detected and fail closed by tripping the kill switch to `halt-agents` (never
resetting to `run`).

Redacted output only: category and rule reason codes, never secrets, prompts, or Azure resource IDs (R17).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import yaml

from .api import load_all

TRIP_POSITION = "halt-agents"
FOUNDRY_DATA_API_VERSION = "2025-05-15-preview"
FOUNDRY_TOKEN_RESOURCE = "https://ai.azure.com"
_FORBIDDEN_TRIGGER_TYPES = {"event", "github-issue", "github-issues", "teams", "teams-message"}
_ALLOWED_ROUTINE_TRIGGERS = {"recurring", "timer"}
_FORBIDDEN_CLAUDE_HOSTING = {"anthropic-hosted", "hosted-on-anthropic", "anthropic-infrastructure"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses HTTP redirects on bearer-authenticated or webhook requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({msg})", headers, fp)


def _validate_https_url(url: str, name: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{name} must be a non-empty https:// URL")
    cleaned = url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"{name} must be an https:// URL")
    return cleaned


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def expected_dataplane_from_git(root: Path, *, routines_enabled: bool = False) -> dict[str, Any]:
    """Builds the expected Foundry data-plane contract from Git manifests and runbooks.

    `routines_enabled` defaults to False so P1 / Q3-cut state fails closed if any portal routine exists,
    regardless of `default: off` in `adapters/foundry-routines/adapter.yml`.
    """
    foundry_path = root / "adapters/foundry/adapter.yml"
    if not foundry_path.is_file():
        raise ValueError("adapters/foundry/adapter.yml is missing")
    foundry_manifest = _load_yaml(foundry_path)
    hardening = foundry_manifest.get("hardening") if isinstance(foundry_manifest.get("hardening"), dict) else {}

    specialists = hardening.get("specialists")
    if not isinstance(specialists, list) or not specialists:
        specialists = ["hosts", "cost"]

    raw_egress = hardening.get("egress") if isinstance(hardening.get("egress"), dict) else {}
    egress = {
        "mode": str(raw_egress.get("mode", "Enforced")),
        "defaultAction": str(raw_egress.get("defaultAction", "Deny")),
    }

    raw_claude = hardening.get("claudeHosting") if isinstance(hardening.get("claudeHosting"), dict) else {}
    allowed_claude = raw_claude.get("allowedVersions")
    if not isinstance(allowed_claude, list) or not allowed_claude:
        allowed_claude = ["hosted-on-azure"]
    p1_model = str(raw_claude.get("p1ProofModel", "gpt-4.1-mini"))

    expected_routines: list[dict[str, Any]] = []
    if routines_enabled:
        routines_manifest = _load_yaml(root / "adapters/foundry-routines/adapter.yml")
        r_hardening = (
            routines_manifest.get("hardening")
            if isinstance(routines_manifest.get("hardening"), dict)
            else {}
        )
        payload = r_hardening.get("payloadContract") if isinstance(r_hardening.get("payloadContract"), dict) else {}
        dispatch_id = str(r_hardening.get("dispatchIdentity", "agent-identity"))
        input_contract = str(payload.get("input", "runbook-id-only"))
        output_contract = str(payload.get("output", "finding-id-only"))
        for rid, rb in sorted(load_all(root).items()):
            trigger = rb.meta.get("trigger") or {}
            if trigger.get("runMode") == "read-only" and "schedule" in trigger:
                expected_routines.append(
                    {
                        "id": rid,
                        "agent": rb.meta["agent"],
                        "triggerType": "recurring",
                        "schedule": " ".join(str(trigger["schedule"]).split()),
                        "dispatchIdentity": dispatch_id,
                        "input": input_contract,
                        "output": output_contract,
                        "threadStartedBy": "schedule",
                    }
                )

    return {
        "routinesEnabled": bool(routines_enabled),
        "routines": expected_routines,
        "toolboxes": [],
        "agentVersions": {
            "specialists": [str(s) for s in specialists],
            "egress": egress,
            "sessionExec": bool(hardening.get("sessionExec", False)),
            "reuseConversationOrSession": bool(hardening.get("reuseConversationOrSession", False)),
            "contentRecording": bool((hardening.get("tracing") or {}).get("contentRecording", False))
            if isinstance(hardening.get("tracing"), dict)
            else False,
            "claudeHosting": {
                "allowedVersions": [str(v) for v in allowed_claude],
                "forbidAnthropicHosted": bool(raw_claude.get("forbidAnthropicHosted", True)),
                "p1ProofModel": p1_model,
            },
            "allowedModels": [p1_model],
        },
    }


def _tool_names(raw_tools: object) -> list[str]:
    if not isinstance(raw_tools, list):
        return []
    names: list[str] = []
    for item in raw_tools:
        if isinstance(item, str):
            names.append(item.strip())
        elif isinstance(item, dict):
            val = item.get("name") or item.get("id") or item.get("toolName")
            if isinstance(val, str):
                names.append(val.strip())
            for nested_key in ("function", "tool", "definition"):
                nested = item.get(nested_key)
                if isinstance(nested, str):
                    names.append(nested.strip())
                elif isinstance(nested, dict):
                    nested_name = nested.get("name") or nested.get("id")
                    if isinstance(nested_name, str):
                        names.append(nested_name.strip())
    return names


def _check_routines(expected: list[dict[str, Any]], live_routines: object, routines_enabled: bool) -> list[str]:
    issues: list[str] = []
    if not isinstance(live_routines, list):
        return ["FR7: live routines field is missing or not a list"]

    if not routines_enabled and live_routines:
        issues.append(f"FR7: {len(live_routines)} unexpected routine(s) present while routines_enabled=False")

    expected_by_id = {r["id"]: r for r in expected}
    seen_ids: set[str] = set()

    for idx, routine in enumerate(live_routines):
        if not isinstance(routine, dict):
            issues.append(f"FR7: live routine[{idx}] is not a mapping")
            continue
        rid = str(routine.get("id") or routine.get("runbookId") or routine.get("name") or f"unknown-{idx}")
        dispatch = str(routine.get("dispatchIdentity") or routine.get("identityType") or "").strip().lower()
        if dispatch and dispatch != "agent-identity":
            issues.append(f"F4: routine {rid} uses forbidden dispatchIdentity {dispatch!r}")
        elif not dispatch and routines_enabled:
            issues.append(f"F4: routine {rid} missing dispatchIdentity='agent-identity'")

        trig = str(routine.get("triggerType") or routine.get("trigger") or "").strip().lower()
        if trig in _FORBIDDEN_TRIGGER_TYPES or (trig and trig not in _ALLOWED_ROUTINE_TRIGGERS):
            issues.append(f"F5: routine {rid} uses forbidden triggerType {trig!r}")

        if "reminder_preview" in _tool_names(routine.get("tools")):
            issues.append(f"F6: routine {rid} includes forbidden reminder_preview tool")

        if routines_enabled:
            if rid not in expected_by_id:
                issues.append(f"FR7: unexpected portal-added routine {rid!r}")
                continue
            seen_ids.add(rid)
            exp = expected_by_id[rid]
            live_sched = " ".join(str(routine.get("schedule", "")).split())
            if live_sched != exp["schedule"]:
                issues.append(f"FR7: routine {rid} schedule modified")
            if "input" in routine and routine.get("input") != exp["input"]:
                issues.append(f"FR9: routine {rid} input contract modified")
            if "output" in routine and routine.get("output") != exp["output"]:
                issues.append(f"FR9: routine {rid} output contract modified")

    if routines_enabled:
        for missing_id in sorted(set(expected_by_id) - seen_ids):
            issues.append(f"FR7: expected routine {missing_id!r} missing from live data plane")

    return issues


def _check_toolboxes(expected_toolboxes: list[Any], live_toolboxes: object) -> list[str]:
    issues: list[str] = []
    if not isinstance(live_toolboxes, list):
        return ["FR24: live toolboxes field is missing or not a list"]
    if not expected_toolboxes and live_toolboxes:
        issues.append(f"FR24: {len(live_toolboxes)} toolbox(es) present when toolboxes are disabled in P1")
    for idx, tb in enumerate(live_toolboxes):
        if isinstance(tb, dict):
            tools = _tool_names(tb.get("tools") or tb.get("toolNames"))
            if "reminder_preview" in tools:
                issues.append(f"F6: toolbox[{idx}] includes forbidden reminder_preview tool")
    return issues


def _normalize_live_agents(raw: object) -> list[dict[str, Any]] | None:
    if isinstance(raw, list):
        return [a for a in raw if isinstance(a, dict)] if all(isinstance(a, dict) for a in raw) else None
    if isinstance(raw, dict):
        if "agents" in raw and isinstance(raw["agents"], list):
            return _normalize_live_agents(raw["agents"])
        out: list[dict[str, Any]] = []
        for k, v in raw.items():
            if not isinstance(v, dict):
                return None
            item = dict(v)
            item.setdefault("name", k)
            out.append(item)
        return out
    return None


def _is_anthropic_hosted(agent: dict[str, Any]) -> bool:
    candidates = [
        agent.get("claudeHosting"),
        agent.get("claudeVersion"),
        agent.get("hostingMode"),
        agent.get("modelHosting"),
        agent.get("provider"),
    ]
    if isinstance(agent.get("claudeHosting"), dict):
        ch = agent["claudeHosting"]
        if ch.get("anthropicHosted") is True:
            return True
        candidates.extend([ch.get("version"), ch.get("mode")])
    for val in candidates:
        if isinstance(val, str) and val.strip().lower() in _FORBIDDEN_CLAUDE_HOSTING:
            return True
    model = str(agent.get("model") or "").strip().lower()
    if "anthropic" in model:
        return True
    return False


def _check_agent_versions(expected_agents: dict[str, Any], live_agents_raw: object) -> list[str]:
    issues: list[str] = []
    agents = _normalize_live_agents(live_agents_raw)
    if agents is None:
        return ["FR7: live agentVersions field is missing or malformed"]

    allowed_specialists = set(expected_agents.get("specialists") or ())
    allowed_models = set(expected_agents.get("allowedModels") or ())
    exp_egress = expected_agents.get("egress") or {"mode": "Enforced", "defaultAction": "Deny"}
    seen_specialists: dict[str, int] = {}

    if allowed_specialists and not agents:
        issues.append("FR7: expected P1 specialist agent(s) missing from live agentVersions")

    for idx, agent in enumerate(agents):
        name = str(agent.get("specialist") or agent.get("agent") or agent.get("name") or f"unknown-{idx}")
        if name not in allowed_specialists:
            issues.append(f"FR7: unexpected hosted agent {name!r}")
        else:
            seen_specialists[name] = seen_specialists.get(name, 0) + 1
            if seen_specialists[name] > 1:
                issues.append(f"FR7: multiple active versions for specialist {name!r}")

        model = agent.get("model")
        deployment = agent.get("deployment")
        has_model = isinstance(model, str) and bool(model.strip())
        has_deployment = isinstance(deployment, str) and bool(deployment.strip())
        if allowed_models and not has_model and not has_deployment:
            issues.append(f"FR7: agent {name} is missing required model and deployment")
        if has_model and str(model) not in allowed_models:
            issues.append(f"FR7: agent {name} uses unexpected model {model!r}")
        elif model not in (None, "") and not has_model:
            issues.append(f"FR7: agent {name} uses invalid model {model!r}")
        if has_deployment and str(deployment) not in allowed_models:
            issues.append(f"FR7: agent {name} uses unexpected deployment {deployment!r}")
        elif deployment not in (None, "") and not has_deployment:
            issues.append(f"FR7: agent {name} uses invalid deployment {deployment!r}")

        if _is_anthropic_hosted(agent):
            issues.append(f"F14/FR8: agent {name} uses forbidden Anthropic-hosted Claude version")

        egress = agent.get("egress")
        if (
            not isinstance(egress, dict)
            or egress.get("mode") != exp_egress["mode"]
            or egress.get("defaultAction") != exp_egress["defaultAction"]
        ):
            issues.append(f"FR14: agent {name} egress must be mode=Enforced, defaultAction=Deny")

        if agent.get("sessionExec") not in (False, None):
            issues.append(f"FR7: agent {name} has sessionExec enabled")

        if (
            agent.get("reuseConversationOrSession") not in (False, None)
            or agent.get("reuseConversation") not in (False, None)
            or agent.get("reuseSession") not in (False, None)
        ):
            issues.append(f"FR9: agent {name} enables conversation or session reuse")

        tracing = agent.get("tracing") if isinstance(agent.get("tracing"), dict) else {}
        if (
            agent.get("contentRecording") not in (False, None)
            or tracing.get("contentRecording") not in (False, None)
            or tracing.get("traceFunctionWithEstateText") not in (False, None)
        ):
            issues.append(f"FR9: agent {name} enables trace content capture")

        if agent.get("toolboxEnabled") not in (False, None) or agent.get("toolboxes"):
            issues.append(f"FR24: agent {name} enables toolbox in P1")

        if "reminder_preview" in _tool_names(agent.get("tools")):
            issues.append(f"F6: agent {name} includes forbidden reminder_preview tool")

    return issues


def diff_dataplane(expected: dict[str, Any], live: object) -> dict[str, Any]:
    """Compares expected Git data-plane contract against a live Foundry snapshot; fails closed."""
    if not isinstance(live, dict):
        return {
            "drifted": True,
            "categories": {
                "routines": ["FR7: live snapshot is not a mapping"],
                "toolboxes": [],
                "agentVersions": [],
            },
            "tripPosition": TRIP_POSITION,
            "event": "foundry.dataplane.drift",
        }

    routines_issues = _check_routines(
        expected.get("routines") or [],
        live.get("routines"),
        bool(expected.get("routinesEnabled", False)),
    )
    toolbox_issues = _check_toolboxes(expected.get("toolboxes") or [], live.get("toolboxes"))
    agent_issues = _check_agent_versions(expected.get("agentVersions") or {}, live.get("agentVersions"))

    drifted = bool(routines_issues or toolbox_issues or agent_issues)
    return {
        "drifted": drifted,
        "categories": {
            "routines": routines_issues,
            "toolboxes": toolbox_issues,
            "agentVersions": agent_issues,
        },
        "tripPosition": TRIP_POSITION if drifted else None,
        "event": "foundry.dataplane.drift" if drifted else None,
    }


def run_watchdog(
    root: Path,
    *,
    read_live: Callable[[], dict[str, Any]],
    trip_switch: Callable[[str, str], None],
    routines_enabled: bool = False,
) -> dict[str, Any]:
    """Runs the hourly Git-diff data-plane check and trips `halt-agents` on drift or unreadable state."""
    expected = expected_dataplane_from_git(root, routines_enabled=routines_enabled)
    try:
        live = read_live()
    except Exception as exc:
        reason = f"foundry dataplane unreadable ({type(exc).__name__}); failing closed"
        trip_switch(TRIP_POSITION, reason)
        return {
            "drifted": True,
            "categories": {
                "routines": [],
                "toolboxes": [],
                "agentVersions": [f"FR7: live dataplane unreadable ({type(exc).__name__})"],
            },
            "tripPosition": TRIP_POSITION,
            "event": "foundry.dataplane.drift",
        }

    result = diff_dataplane(expected, live)
    if result["drifted"]:
        summary_parts = [
            f"{cat}={len(items)}"
            for cat, items in result["categories"].items()
            if items
        ]
        trip_switch(TRIP_POSITION, "foundry dataplane drift: " + ", ".join(summary_parts))
    return result


def read_live_dataplane(
    endpoint: str,
    *,
    token: Callable[[str], str] | None = None,
    send: Callable[[str, str, dict[str, str]], bytes] | None = None,
) -> dict[str, Any]:
    """Reads routines, toolboxes, and hosted-agent versions from a live Foundry project endpoint."""
    base = _validate_https_url(endpoint, "FOUNDRY_PROJECT_ENDPOINT")
    if token is None:
        from .cli import az_token

        token = az_token
    bearer = token(FOUNDRY_TOKEN_RESOURCE)
    headers = {"Authorization": f"Bearer {bearer}"}

    def _get(path: str) -> Any:
        url = f"{base}/{path.lstrip('/')}?api-version={FOUNDRY_DATA_API_VERSION}"
        if send is not None:
            raw = send("GET", url, headers)
        else:
            req = urllib.request.Request(url, method="GET", headers=headers)
            if getattr(urllib.request.urlopen, "__module__", "") == "urllib.request":
                opener = urllib.request.build_opener(_NoRedirectHandler())
                with opener.open(req, timeout=30) as resp:
                    raw = resp.read()
            else:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw = resp.read()
        data = json.loads(raw or b"{}")
        return data.get("value", data) if isinstance(data, dict) else data

    return {
        "routines": _get("routines"),
        "toolboxes": _get("toolboxes"),
        "agentVersions": _get("agents"),
    }


def trip_kill_switch_http(
    trip_url: str,
    position: str,
    reason: str,
    *,
    send: Callable[[str, str, dict[str, str], bytes], bytes] | None = None,
) -> None:
    """Trips the kill-switch Logic App HTTP receiver; refuses any reset to `run`."""
    if position == "run" or position not in ("halt-actions", "halt-agents", "halt-all"):
        raise ValueError(f"refusing invalid watchdog trip position {position!r}")
    url = _validate_https_url(trip_url, "KILL_SWITCH_TRIP_URL")
    body = json.dumps({"position": position, "reason": str(reason)[:200]}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if send is not None:
        send("POST", url, headers, body)
        return
    req = urllib.request.Request(url, method="POST", data=body, headers=headers)
    if getattr(urllib.request.urlopen, "__module__", "") == "urllib.request":
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(req, timeout=30) as resp:
            resp.read()
        return
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()
