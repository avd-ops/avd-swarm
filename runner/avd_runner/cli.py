# avd-swarm check runner. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""The check runner's command line, for the workflow template in templates/workflows/runbooks.yml
(core-and-adapters.md section 3.3; spec section 3c).

  select --schedule CRON          the runbook IDs whose trigger.schedule is this cron (one per line)
  flag --subscription S --resource-group RG
                                  reads the kill switch tag through ARM; exit 0 when agents may run,
                                  3 at halt-agents or above, 4 when it can't be read (both refuse; governance
                                  section 2.3), so a broken setup shows as a failed job, not a quiet skip
  title --id ID                   the runbook's issue title; exit 2 for an ID that isn't a runbook here
  run --id ID --out FILE          asks the agent API to run one runbook and writes the finding; a transport
                                  failure or a reply that isn't a finding is written as could-not-run, never clear
  alert-job                       the alert path's Container Apps Job (avd_runner/alert.py), configured by its
                                  environment
  issue --finding FILE [--open-outcome O] --summary FILE
                                  prints the action (open, comment, close or none) and the outcome on one line,
                                  and writes the summary Markdown
  orphans --issues FILE           the numbers of open runbook issues (gh issue list --json number,title) whose
                                  runbook is no longer in this repo, one per line, so the workflow closes them

The runner never calls a model and holds no model credential: the agent API runs the runbook and its
gateway enforces the runbook's budget. It signs in with the read-only runner identity (docs/identities.md)
through the Azure CLI that azure/login set up; no token is ever printed.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "gateway", ROOT / "mcp_server", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
from avd_gateway import flag as flags  # noqa: E402
from avd_swarm_mcp.kql_validator import is_monitoring_triage_enabled  # noqa: E402

from . import foundry_reaper, foundry_watchdog, morning_brief, report  # noqa: E402
from .api import load_all  # noqa: E402
from .execute import STARTED_BY, is_monitoring_runbook  # noqa: E402
from .readiness import STICKY_PROVENANCE_SOURCES, stamp_sticky_provenance  # noqa: E402

WORKFLOW_STARTED_BY = tuple(s for s in STARTED_BY if s != "alert")  # alert runs come from the alert job only

REFUSED = 3
UNREADABLE = 4
UNKNOWN_RUNBOOK = 2
INVALID_ARGS = 2
TAG_DEFAULT = "avd-swarm-switch"
TIMEOUT_SECONDS = 300
RETRY_STATUSES = (502, 503)  # a proxy or a cold start; never 500 or 504, which may mean the runbook already ran
RETRY_SECONDS = 10


def select(root: Path, cron: str) -> list[str]:
    wanted = " ".join(cron.split())
    return [rid for rid, rb in load_all(root).items()
            if " ".join(str(rb.meta["trigger"].get("schedule", "")).split()) == wanted]


def az(*args: str) -> str:
    az_bin = shutil.which("az") or "az"
    try:
        done = subprocess.run([az_bin, *args], capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise RuntimeError("Azure CLI ('az') not found on PATH") from exc
    if done.returncode != 0:
        # The CLI's own error, cut short; it carries the status and code, not the token.
        raise RuntimeError(f"az {args[0]} failed ({done.returncode}): {done.stderr.strip()[:300]}")
    return done.stdout


def arm_get_json(url: str) -> dict:
    return json.loads(az("rest", "--method", "get", "--url", url))


def flag_position(
    subscription: str,
    resource_group: str,
    tag: str,
    refuse_at: list[str],
    cloud: str = "commercial",
) -> tuple[int, str]:
    return flag_position_with(arm_get_json, subscription, resource_group, tag, refuse_at, cloud=cloud)


def flag_position_with(
    get_json,
    subscription: str,
    resource_group: str,
    tag: str,
    refuse_at: list[str],
    cloud: str = "commercial",
) -> tuple[int, str]:
    """(0, position) when agents may run, (REFUSED, why) at a refusing position, (UNREADABLE, why) otherwise.
    get_json signs in as the caller: the Azure CLI here, the managed identity in the alert job."""
    try:
        read = flags.arm_flag_reader(get_json, subscription, resource_group, tag, cloud=cloud)
        position = read()
    except Exception as error:
        return UNREADABLE, f"kill switch flag unreadable, refusing: {type(error).__name__}: {error}"[:300]
    try:
        return 0, flags.check(lambda: position, refuse_at)
    except flags.SpendRefused as refused:
        return REFUSED, str(refused)


def az_token(resource: str) -> str:
    return az("account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv").strip()


def az_scope_token(scope: str) -> str:
    """A token for one delegated scope (AGENT_API_SCOPE), as an operator's manual run asks for it."""
    return az("account", "get-access-token", "--scope", scope, "--query", "accessToken", "-o", "tsv").strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses HTTP redirects on bearer-authenticated requests so tokens are never forwarded across hops (WP8-3)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({msg})", headers, fp)


def post_runbook(url: str, resource: str, runbook: str, started_by: str, token=az_token, sleep=time.sleep) -> dict:
    """One retry after a 502 or 503, so a transient blip doesn't open an issue that the next run closes."""
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("AGENT_API_URL must be an https:// URL")
    token = token(resource)
    request = urllib.request.Request(f"{url.rstrip('/')}/runbook", method="POST",
                                     data=json.dumps({"runbook": runbook, "startedBy": started_by}).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        return _post(request)
    except urllib.error.HTTPError as error:
        if error.code not in RETRY_STATUSES:
            raise
        print(f"Agent API answered {error.code}; retrying once in {RETRY_SECONDS} seconds", flush=True)
    sleep(RETRY_SECONDS)
    return _post(request)


def _post(request: urllib.request.Request) -> dict:
    if getattr(urllib.request.urlopen, "__module__", "") == "urllib.request":
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return json.loads(response.read())
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        return json.loads(response.read())


def checked_finding(finding: object, runbook: str, started_by: str | None = None) -> dict:
    """The agent API's reply, refused unless it is a finding for this runbook with a known outcome and provenance."""
    if not isinstance(finding, dict) or finding.get("runbook") != runbook or finding.get("outcome") not in report.OUTCOMES:
        raise ValueError("the agent API's reply isn't a finding for this runbook")
    if started_by is not None or "threadStartedBy" in finding:
        actual_started = finding.get("threadStartedBy")
        if actual_started not in STARTED_BY or (started_by is not None and actual_started != started_by):
            raise ValueError("the agent API's reply has an invalid or mismatched threadStartedBy")
    for key, empty in (("version", 0), ("facts", []), ("failedReads", []), ("readErrors", {}),
                       ("investigation", {"status": "not-available"})):
        finding.setdefault(key, empty)
    return finding


def error_detail(error: Exception) -> str:
    """The type and, for HTTP, the status and reason: enough to tell setup errors from outages, no names."""
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTPError {error.code} {error.reason}"[:80]
    return type(error).__name__


def unreachable(runbook: str, started_by: str, error: Exception) -> dict:
    return {"runbook": runbook, "version": 0, "outcome": "could-not-run", "facts": [],
            "failedReads": ["agent-api"], "readErrors": {"agent-api": error_detail(error)},
            "investigation": {"status": "not-available"}, "threadStartedBy": started_by}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="avd_runner")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("select")
    s.add_argument("--schedule", required=True)
    s.add_argument("--root", default=str(ROOT))
    f = sub.add_parser("flag")
    f.add_argument("--subscription", required=True)
    f.add_argument("--resource-group", required=True)
    f.add_argument("--tag", default=TAG_DEFAULT)
    f.add_argument("--cloud", default=os.environ.get("CLOUD_ENVIRONMENT", "commercial"))
    f.add_argument("--refuse-at", nargs="+", choices=flags.POSITIONS, default=None)
    t = sub.add_parser("title")
    t.add_argument("--id", required=True)
    r = sub.add_parser("run")
    r.add_argument("--id", required=True)
    r.add_argument("--started-by", default="schedule", choices=WORKFLOW_STARTED_BY)
    r.add_argument("--out", required=True)
    sub.add_parser("alert-job")
    i = sub.add_parser("issue")
    i.add_argument("--finding", required=True)
    i.add_argument("--open-outcome", default=None)
    i.add_argument("--summary", required=True)
    o = sub.add_parser("orphans")
    o.add_argument("--issues", required=True)
    rs = sub.add_parser("reap-sessions")
    rs.add_argument("--snapshot", default=None)
    rs.add_argument("--max-age-seconds", type=int, default=foundry_reaper.MAX_WALL_CLOCK_SECONDS)
    rs.add_argument("--force-delete-all", action="store_true")
    fd = sub.add_parser("foundry-diff")
    fd.add_argument("--live", default=None)
    fd.add_argument("--routines-enabled", action="store_true")
    b = sub.add_parser("brief")
    b.add_argument("--findings", nargs="*", default=[])
    b.add_argument("--out", default=None)
    b.add_argument("--summary", default=None)
    b.add_argument("--date", default=None)
    b.add_argument("--max-daily-briefs", type=int, default=None)
    b.add_argument("--max-brief-tokens-usd", type=float, default=None)
    b.add_argument("--state-file", default=None)
    b.add_argument("--subscription", default=None)
    b.add_argument("--resource-group", default=None)
    b.add_argument("--tag", default=TAG_DEFAULT)
    b.add_argument("--cloud", default=os.environ.get("CLOUD_ENVIRONMENT", "commercial"))
    b.add_argument("--switch-position", default=None)
    args = parser.parse_args(argv)

    if args.command == "reap-sessions":
        if args.max_age_seconds <= 0 or args.max_age_seconds > foundry_reaper.MAX_WALL_CLOCK_SECONDS:
            print(
                f"::error::--max-age-seconds must be in 1..{foundry_reaper.MAX_WALL_CLOCK_SECONDS}",
                file=sys.stderr,
            )
            return INVALID_ARGS
        try:
            if args.snapshot is not None:
                raw = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    sessions = raw
                elif isinstance(raw, dict) and isinstance(raw.get("value", raw.get("sessions")), list):
                    sessions = raw.get("value", raw.get("sessions"))
                else:
                    raise ValueError("snapshot must be a JSON list or object with value/sessions list")
                delete_fn = lambda _agent, _sid: None  # noqa: E731  offline snapshot mode: zero Azure calls
            else:
                endpoint = os.environ.get("FOUNDRY_PROJECT_ENDPOINT", "")
                sessions = foundry_reaper.list_sessions_dataplane(endpoint)
                delete_fn = lambda agent, sid: foundry_reaper.delete_session_arm_or_dataplane(endpoint, agent, sid)  # noqa: E731
            summary = foundry_reaper.reap_sessions(
                sessions,
                delete_session=delete_fn,
                max_age_seconds=args.max_age_seconds,
                force_delete_all=args.force_delete_all,
            )
        except Exception as error:
            print(f"::error::reap-sessions failed ({type(error).__name__})", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return 0 if not summary["errors"] else 1

    if args.command == "foundry-diff":
        trip_url = os.environ.get("KILL_SWITCH_TRIP_URL", "").strip()
        tripped_records: list[dict[str, str]] = []
        trip_error: str | None = None

        def _trip_switch(position: str, reason: str) -> None:
            nonlocal trip_error
            if trip_url:
                try:
                    foundry_watchdog.trip_kill_switch_http(trip_url, position, reason)
                    tripped_records.append({"position": position, "dispatched": "http"})
                except Exception as exc:
                    trip_error = type(exc).__name__
            elif args.live is not None:
                tripped_records.append({"position": position, "dispatched": "offline-recorded"})
            else:
                trip_error = "MissingTripUrl"

        if args.live is not None:
            live_path = Path(args.live)

            def _read_live() -> dict:
                data = json.loads(live_path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("live snapshot must be a JSON object")
                return data
        else:
            endpoint = os.environ.get("FOUNDRY_PROJECT_ENDPOINT", "")

            def _read_live() -> dict:
                return foundry_watchdog.read_live_dataplane(endpoint)

        result = foundry_watchdog.run_watchdog(
            ROOT,
            read_live=_read_live,
            trip_switch=_trip_switch,
            routines_enabled=args.routines_enabled,
        )
        if trip_error is not None:
            result["tripError"] = trip_error
        if tripped_records:
            result["tripDispatched"] = tripped_records
        print(json.dumps(result, indent=2))
        return 0 if (result.get("drifted") is False and trip_error is None) else 1

    if args.command == "select":
        print("\n".join(select(Path(args.root), args.schedule)))
        return 0
    if args.command == "flag":
        import yaml
        config = yaml.safe_load((ROOT / "governance/gateway.yml").read_text(encoding="utf-8"))
        refuse_list = (
            list(flags.refusals({"flag": {"refuseModelCallsAt": list(args.refuse_at)}}))
            if args.refuse_at
            else list(flags.refusals(config))
        )
        code, detail = flag_position(
            args.subscription,
            args.resource_group,
            args.tag,
            refuse_list,
            cloud=args.cloud,
        )
        print({0: f"switch: {detail}", REFUSED: f"skipped: {detail}"}.get(code, f"::error::{detail}"))
        return code
    if args.command == "brief":
        import yaml

        max_daily = (
            args.max_daily_briefs
            if args.max_daily_briefs is not None
            else int(os.environ.get("AVD_BRIEF_MAX_DAILY", str(morning_brief.DEFAULT_MAX_DAILY_BRIEFS)))
        )
        max_usd = (
            args.max_brief_tokens_usd
            if args.max_brief_tokens_usd is not None
            else float(os.environ.get("AVD_BRIEF_MAX_TOKENS_USD", str(morning_brief.DEFAULT_MAX_BRIEF_TOKENS_USD)))
        )
        if max_daily < 1 or max_daily > morning_brief.MAX_DAILY_BRIEFS_HARD_CAP:
            print(f"::error::--max-daily-briefs must be in 1..{morning_brief.MAX_DAILY_BRIEFS_HARD_CAP}", file=sys.stderr)
            return 2
        if not math.isfinite(max_usd) or max_usd < 0.0 or max_usd > morning_brief.MAX_BRIEF_TOKENS_USD_HARD_CAP:
            print(f"::error::--max-brief-tokens-usd must be finite in [0.0, {morning_brief.MAX_BRIEF_TOKENS_USD_HARD_CAP}]", file=sys.stderr)
            return 2
        if bool(args.subscription) != bool(args.resource_group):
            print("::error::--subscription and --resource-group must be provided together", file=sys.stderr)
            return 2

        eff_switch: object = morning_brief._UNSET
        arm_exit_code = 0
        if args.subscription and args.resource_group:
            config = yaml.safe_load((ROOT / "governance/gateway.yml").read_text(encoding="utf-8"))
            arm_exit_code, detail = flag_position(
                args.subscription,
                args.resource_group,
                args.tag,
                list(flags.refusals(config)),
                cloud=args.cloud,
            )
            eff_switch = detail if arm_exit_code == 0 else ("unreadable" if arm_exit_code == UNREADABLE else "halt-agents")
            if arm_exit_code != 0:
                print(f"::error::morning-brief refused (kill-switch={eff_switch})", file=sys.stderr)
                return arm_exit_code
        elif args.switch_position is not None:
            eff_switch = args.switch_position
        elif "AVD_KILL_SWITCH_POSITION" in os.environ:
            eff_switch = os.environ["AVD_KILL_SWITCH_POSITION"]

        loaded_findings = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.findings]
        quota_store = morning_brief.FileBriefQuotaStore(Path(args.state_file)) if args.state_file else None
        brief_payload = morning_brief.generate_and_validate_brief(
            loaded_findings,
            root=ROOT,
            quota_store=quota_store,
            max_daily_briefs=max_daily,
            max_brief_tokens_usd=max_usd,
            switch_position=eff_switch,
            date_utc=args.date,
        )
        if args.out:
            Path(args.out).write_text(json.dumps(brief_payload, indent=2) + "\n", encoding="utf-8")
        if args.summary:
            Path(args.summary).write_text(report.brief_summary(brief_payload) + "\n", encoding="utf-8")
        if args.out:
            print(f"morning-brief: {brief_payload.get('overallOutcome', 'unknown')} ({brief_payload.get('status', 'generated')})")
        else:
            print(json.dumps(brief_payload, indent=2))
        return 0
    if args.command == "alert-job":
        from .alert import main as alert_main
        return alert_main()
    if args.command == "orphans":
        issues = json.loads(Path(args.issues).read_text(encoding="utf-8"))
        print("\n".join(str(n) for n in report.orphan_issues(issues, set(load_all(ROOT)))))
        return 0
    if args.command in ("title", "run") and args.id not in load_all(ROOT):
        print(f"::error::{args.id!r} isn't a runbook in this repo", file=sys.stderr)
        return UNKNOWN_RUNBOOK
    if args.command == "title":
        print(report.issue_title(args.id))
        return 0
    if args.command == "run":
        runbooks_map = load_all(ROOT)
        selected_rb = runbooks_map[args.id]
        if is_monitoring_runbook(selected_rb) and not is_monitoring_triage_enabled():
            finding = {
                "runbook": args.id,
                "version": selected_rb.meta["version"],
                "outcome": "could-not-run",
                "triageOutcome": "could-not-run",
                "status": "monitoring-triage-disabled",
                "reason": "monitoring-triage-disabled",
                "readinessTier": "unavailable",
                "baselineStatus": "not-applicable",
                "c25Status": "not-applicable",
                "truncated": False,
                "fullRcaBlocked": True,
                "investigateRequested": False,
                "llmTokensUsed": 0,
                "facts": [],
                "failedReads": [],
                "readErrors": {},
                "investigation": {"status": "not-needed", "reason": "monitoring-triage-disabled"},
                "threadStartedBy": args.started_by,
            }
            if args.started_by in STICKY_PROVENANCE_SOURCES:
                finding = stamp_sticky_provenance(finding, args.started_by)
            Path(args.out).write_text(json.dumps(finding, indent=2), encoding="utf-8")
            print(f"{finding['runbook']}: {finding['outcome']} (monitoring-triage-disabled)")
            return 0
        url, resource = os.environ.get("AGENT_API_URL", ""), os.environ.get("AGENT_API_RESOURCE", "")
        try:
            if not url or not resource:
                raise RuntimeError("AGENT_API_URL and AGENT_API_RESOURCE must be set")
            print(f"Asking the agent API to run {args.id} (up to {TIMEOUT_SECONDS} seconds)", flush=True)
            scope = os.environ.get("AGENT_API_SCOPE", "")  # set for an operator's run: their token for that scope
            token = (lambda _resource: az_scope_token(scope)) if scope else az_token
            finding = checked_finding(
                post_runbook(url, resource, args.id, args.started_by, token=token),
                args.id,
                args.started_by,
            )
        except Exception as error:
            finding = unreachable(args.id, args.started_by, error)
        if args.started_by in STICKY_PROVENANCE_SOURCES:
            finding = stamp_sticky_provenance(finding, args.started_by)
        Path(args.out).write_text(json.dumps(finding, indent=2), encoding="utf-8")
        print(f"{finding['runbook']}: {finding['outcome']}")
        return 0
    finding = json.loads(Path(args.finding).read_text(encoding="utf-8"))
    summary_text = report.summary(finding)
    Path(args.summary).write_text(summary_text, encoding="utf-8")
    print(report.issue_action(args.open_outcome or None, finding["outcome"]), finding["outcome"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
