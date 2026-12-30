# avd-swarm runner: runbooks as code. Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Parse a runbook, check its shape, and evaluate its expected facts (core-and-adapters.md section 3.2).

A runbook is runbooks/<agent>/<name>.md: Markdown a person reads under a YAML front matter code reads. The
steps are fixed; the model only interprets what they return. The runner checks the `expect` facts in code
before a model sees anything, so a clear run costs no tokens at all.

Pure functions: the repo checks (allowlists, the KQL catalog, the fact register) are in
scripts/check_runbooks.py, and the runner (WP2) calls evaluate() with the reads' results.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .baselines import (
    DEFAULT_ANOMALY_THRESHOLD,
    DEFAULT_BIN_MINUTES,
    DEFAULT_FDR_ALPHA,
    DEFAULT_MIN_SAMPLES,
    MIN_BASELINE_DAYS,
)

TOP_KEYS = {
    "id",
    "version",
    "title",
    "trigger",
    "agent",
    "reads",
    "expect",
    "evidence",
    "cites",
    "budget",
    "proposes",
    "runMode",
    "baseline",
    "c25",
    "readiness",
    "layers",
    "timeoutMinutes",
}
REQUIRED = ("id", "version", "title", "trigger", "agent", "reads", "expect", "budget")
TRIGGER_KINDS = ("schedule", "alert", "manual")
RUN_MODES = ("read-only", "propose")
TRIAGE_OUTCOMES = ("clear", "degraded", "fail", "unknown", "could-not-run")
MONITORING_ONLY_KEYS = ("baseline", "c25", "readiness", "layers", "timeoutMinutes")
MAX_TIMEOUT_MINUTES = 5
OPS = {"eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "lt": lambda a, b: a < b,
       "le": lambda a, b: a <= b, "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b}
ON_FAIL = ("investigate", "report")
ID = re.compile(r"^[a-z][a-z0-9]*\.[a-z0-9][a-z0-9-]*$")
NAME = re.compile(r"^[a-z][A-Za-z0-9_-]*$")
MEASURE = re.compile(r"^(rows|(sum|max|min):[A-Za-z][A-Za-z0-9_]*)$")
CRON_FIELD = re.compile(r"^[0-9*,/-]+$")
# What a tool read's args may name: the agent API fills these from its deployment, never from a request.
SCOPE_KEYS = ("subscription", "resourceGroup", "hostPoolId", "workspaceId")
PLACEHOLDER = re.compile(r"^\$\{([A-Za-z]+)\}$")
ARG_NAME = re.compile(r"^[a-z][a-z0-9-]*$")
CITE = re.compile(r"^([\w.-]+/[\w.-]+@[0-9a-f]{40}:[\w./-]+(#[\w-]+)?|https://learn\.microsoft\.com/\S+)$")


class RunbookError(ValueError):
    pass


@dataclass
class Runbook:
    path: str
    meta: dict
    body: str

    @property
    def id(self) -> str:
        return self.meta["id"]

    @property
    def trigger_kind(self) -> str:
        return next(k for k in TRIGGER_KINDS if k in self.meta["trigger"])


def split(text: str) -> tuple[str, str]:
    """(front matter, body). The file must start with a line '---' and close it with another."""
    if not text.startswith("---\n"):
        raise RunbookError("a runbook starts with a '---' front matter line")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise RunbookError("the front matter has no closing '---' line")
    return text[4:end], text[end + 5:]


def parse(path: str, text: str) -> Runbook:
    import yaml
    head, body = split(text)
    meta = yaml.safe_load(head)
    if not isinstance(meta, dict):
        raise RunbookError("the front matter must be a mapping")
    return Runbook(path, meta, body)


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def shape_errors(rb: Runbook) -> list[str]:
    """Everything wrong with a runbook's own shape, without reading anything else in the repo."""
    m, errors = rb.meta, []
    errors += [f"unknown key {k!r}" for k in sorted(set(m) - TOP_KEYS)]
    errors += [f"missing {k!r}" for k in REQUIRED if k not in m]
    if errors:
        return errors

    if not isinstance(m["agent"], str) or not NAME.match(m["agent"]):
        errors.append("agent must be an agent's name, like hosts")
    if not isinstance(m["id"], str) or not ID.match(m["id"]):
        errors.append("id must be <agent>.<name> in lowercase, like hosts.agent-unhealthy")
    elif m["id"].split(".")[0] != m["agent"]:
        errors.append(f"id {m['id']} must start with its agent, {m['agent']}")
    if not isinstance(m["version"], int) or isinstance(m["version"], bool) or m["version"] < 1:
        errors.append("version must be a whole number from 1")
    if not isinstance(m["title"], str) or not m["title"].strip():
        errors.append("title must be text")

    trigger = m["trigger"] if isinstance(m["trigger"], dict) else {}
    kinds = [k for k in TRIGGER_KINDS if k in trigger]
    extra = sorted(set(trigger) - set(TRIGGER_KINDS) - {"runMode"})
    if len(kinds) != 1:
        errors.append("trigger needs exactly one of schedule, alert or manual")
    if extra:
        errors.append(f"trigger has unknown keys {extra}")
    if "schedule" in trigger:
        fields = str(trigger["schedule"]).split()
        if len(fields) != 5 or not all(CRON_FIELD.match(f) for f in fields):
            errors.append("trigger.schedule must be a five-field cron expression (UTC, as GitHub Actions reads it)")
    if "alert" in trigger and (not isinstance(trigger["alert"], str) or not trigger["alert"].strip()):
        errors.append("trigger.alert must name the alert rule pattern it answers")
    if "manual" in trigger and trigger["manual"] is not True:
        errors.append("trigger.manual must be true")
    mode = trigger.get("runMode")
    if not isinstance(mode, str) or mode not in RUN_MODES:
        errors.append(f"trigger.runMode must be one of {RUN_MODES}")
    if "proposes" in m and mode != "propose":
        errors.append("proposes needs runMode: propose")
    if mode == "propose" and (not isinstance(m.get("proposes"), str) or not m.get("proposes")):
        errors.append("runMode: propose names exactly one catalog action in proposes")

    reads = m["reads"] if isinstance(m["reads"], list) else []
    if not reads:
        errors.append("reads must list at least one read")
    seen = set()
    for i, read in enumerate(reads):
        where = f"reads[{i}]"
        if not isinstance(read, dict):
            errors.append(f"{where} must be a mapping")
            continue
        if set(read) - {"id", "tool", "kql", "args"}:
            errors.append(f"{where} has unknown keys {sorted(set(read) - {'id', 'tool', 'kql', 'args'})}")
        if "args" in read:
            args = read["args"]
            if "tool" not in read:
                errors.append(f"{where}: args go with a tool read only (a KQL query takes none)")
            elif not isinstance(args, dict) or not args:
                errors.append(f"{where}.args must be a mapping of argument names to values")
            else:
                for name, value in args.items():
                    if not isinstance(name, str) or not ARG_NAME.match(name):
                        errors.append(f"{where}.args: {name!r} isn't an argument name (lowercase, hyphens)")
                    elif not _text(value):
                        errors.append(f"{where}.args.{name} must be text")
                    elif "${" in value and (not PLACEHOLDER.match(value) or PLACEHOLDER.match(value).group(1) not in SCOPE_KEYS):
                        errors.append(f"{where}.args.{name}: a placeholder is the whole value, one of "
                                      + ", ".join("${" + k + "}" for k in SCOPE_KEYS))
        if ("tool" in read) == ("kql" in read):
            errors.append(f"{where} needs exactly one of tool or kql")
        elif not _text(read.get("tool", read.get("kql"))):
            errors.append(f"{where}: tool or kql must be a name")
        rid = read.get("id")
        if not isinstance(rid, str) or not NAME.match(rid):
            errors.append(f"{where} needs an id")
        elif rid in seen:
            errors.append(f"{where} id {rid} is used twice")
        seen.add(rid)

    expect = m["expect"] if isinstance(m["expect"], list) else []
    if not expect:
        errors.append("expect must list at least one fact the runner checks in code")
    for i, fact in enumerate(expect):
        where = f"expect[{i}]"
        if not isinstance(fact, dict):
            errors.append(f"{where} must be a mapping")
            continue
        if set(fact) - {"fact", "from", "measure", "op", "value", "onFail"}:
            errors.append(f"{where} has unknown keys")
        if not isinstance(fact.get("fact"), str) or not NAME.match(fact.get("fact", "")):
            errors.append(f"{where} needs a fact name")
        if not isinstance(fact.get("from"), str) or fact["from"] not in seen:
            errors.append(f"{where}.from must name one of this runbook's reads")
        if not isinstance(fact.get("measure"), str) or not MEASURE.match(fact["measure"]):
            errors.append(f"{where}.measure must be rows, or sum:, max: or min: and a column")
        if not isinstance(fact.get("op"), str) or fact["op"] not in OPS:
            errors.append(f"{where}.op must be one of {sorted(OPS)}")
        if not _number(fact.get("value")):
            errors.append(f"{where}.value must be a number")
        if not isinstance(fact.get("onFail"), str) or fact["onFail"] not in ON_FAIL:
            errors.append(f"{where}.onFail must be one of {ON_FAIL}")

    evidence = m.get("evidence", [])
    if not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence):
        errors.append("evidence must be a list of C15 fact register IDs")
    cites = m.get("cites", [])
    if not isinstance(cites, list) or not all(isinstance(c, str) and CITE.match(c) for c in cites):
        errors.append("cites must be <owner>/<repo>@<40-hex commit>:<path>[#anchor] or a Microsoft Learn link")

    budget = m["budget"] if isinstance(m["budget"], dict) else {}
    if set(budget) != {"tokensUsd"} or not _number(budget.get("tokensUsd")) or budget["tokensUsd"] <= 0:
        errors.append("budget must be {tokensUsd: <positive number>}")

    if "runMode" in m:
        top_mode = m.get("runMode")
        if not isinstance(top_mode, str) or top_mode not in RUN_MODES:
            errors.append(f"runMode must be one of {RUN_MODES}")
        elif isinstance(mode, str) and top_mode != mode:
            errors.append(f"top-level runMode {top_mode!r} must match trigger.runMode {mode!r}")

    if any(k in m for k in MONITORING_ONLY_KEYS) and mode != "read-only":
        errors.append("monitoring runbooks must declare trigger.runMode: read-only")

    if "timeoutMinutes" in m:
        t_min = m.get("timeoutMinutes")
        if not _number(t_min) or t_min <= 0 or t_min > MAX_TIMEOUT_MINUTES:
            errors.append(f"timeoutMinutes must be a positive number <= {MAX_TIMEOUT_MINUTES}")

    if "baseline" in m:
        base = m.get("baseline")
        if not isinstance(base, dict):
            errors.append("baseline must be a mapping")
        else:
            min_days = base.get("minDays", MIN_BASELINE_DAYS)
            if isinstance(min_days, bool) or not isinstance(min_days, int) or min_days < MIN_BASELINE_DAYS:
                errors.append(f"baseline.minDays must be an integer >= {MIN_BASELINE_DAYS}")
            bin_min = base.get("binMinutes", DEFAULT_BIN_MINUTES)
            if isinstance(bin_min, bool) or not isinstance(bin_min, int) or bin_min <= 0:
                errors.append("baseline.binMinutes must be a positive integer")
            thresh = base.get("anomalyThreshold", DEFAULT_ANOMALY_THRESHOLD)
            if not _number(thresh) or thresh <= 0:
                errors.append("baseline.anomalyThreshold must be a positive number")
            min_s = base.get("minSamples", DEFAULT_MIN_SAMPLES)
            if isinstance(min_s, bool) or not isinstance(min_s, int) or min_s < DEFAULT_MIN_SAMPLES:
                errors.append(f"baseline.minSamples must be an integer >= {DEFAULT_MIN_SAMPLES}")
            alpha = base.get("fdrAlpha", DEFAULT_FDR_ALPHA)
            if not _number(alpha) or alpha <= 0 or alpha > 1:
                errors.append("baseline.fdrAlpha must be in (0, 1]")

    if "c25" in m:
        c25 = m.get("c25")
        if not isinstance(c25, dict):
            errors.append("c25 must be a mapping")
        else:
            if c25.get("neverSoloInvestigate") is False:
                errors.append("c25.neverSoloInvestigate cannot be false (C25 alone never triggers investigate)")
            req_mat = c25.get("requiredMaturity")
            if req_mat is not None and (
                not isinstance(req_mat, list)
                or not all(isinstance(x, str) and x in ("pilot", "measured", "replicated") for x in req_mat)
            ):
                errors.append("c25.requiredMaturity must list values from ('pilot', 'measured', 'replicated')")

    if "readiness" in m:
        rd = m.get("readiness")
        if not isinstance(rd, dict):
            errors.append("readiness must be a mapping")
        else:
            dm = rd.get("degradedMode")
            if dm is not None and dm != "wvd-only":
                errors.append("readiness.degradedMode must be 'wvd-only'")

    if "layers" in m:
        layers = m.get("layers")
        if not isinstance(layers, list) or not (1 <= len(layers) <= 3):
            errors.append("layers must be a list of 1..3 layer definitions")

    if not re.search(r"^# \S", rb.body, re.MULTILINE):
        errors.append("the body needs a '# ' title a person reads")
    return errors


def measure(rows: list[dict], how: str) -> float:
    """rows, or sum:, max: or min: of a column; a missing or non-numeric value is an error, never a zero.
    Boolean cell values map deterministically (True -> 1.0, False -> 0.0) for KQL flag aggregations."""
    if how == "rows":
        return len(rows)
    kind, column = how.split(":", 1)
    values = []
    for row in rows:
        value = row.get(column)
        if isinstance(value, bool):
            values.append(1.0 if value else 0.0)
            continue
        if not _number(value):
            raise RunbookError(f"column {column} is missing or not a number")
        values.append(value)
    if kind == "sum":
        return sum(values)
    if not values:
        raise RunbookError(f"{kind} of no rows")
    return max(values) if kind == "max" else min(values)


def resolve_args(read: dict, scope: dict[str, str]) -> dict[str, str]:
    """A tool read's args with each ${placeholder} filled from the deployment's scope. A missing value raises:
    the read fails (could-not-run), it never runs unscoped."""
    out = {}
    for name, value in (read.get("args") or {}).items():
        match = PLACEHOLDER.match(value)
        if match:
            filled = scope.get(match.group(1))
            if not filled:
                raise RunbookError(f"the deployment sets no {match.group(1)} for {read['id']}")
            out[name] = filled
        else:
            out[name] = value
    return out


def _detect_monitoring_signals(results: dict[str, list[dict] | None], metadata: dict | None) -> dict:
    meta = metadata if isinstance(metadata, dict) else {}
    truncated = bool(meta.get("truncated") is True or meta.get("timedOut") is True)
    over_quota = bool(meta.get("overQuota") is True)
    ama_missing = bool(meta.get("amaMissing") is True)
    empty_perf = bool(meta.get("emptyPerf") is True)

    reads_meta = meta.get("reads") if isinstance(meta.get("reads"), dict) else {}
    for rinfo in reads_meta.values():
        if isinstance(rinfo, dict):
            if rinfo.get("truncated") is True or rinfo.get("timed_out") is True or rinfo.get("timedOut") is True:
                truncated = True
            if rinfo.get("overQuota") is True:
                over_quota = True

    if "ama" in results and isinstance(results["ama"], list):
        if len(results["ama"]) == 0:
            ama_missing = True
        for row in results["ama"]:
            if not isinstance(row, dict):
                continue
            silent_hosts = row.get("SilentHosts")
            if (
                row.get("SilentAma") is True
                or (_number(silent_hosts) and silent_hosts > 0)
                or str(row.get("AmaStatus") or "").strip().lower() == "silentama"
            ):
                ama_missing = True

    for perf_key in ("inputdelay", "perf", "hostperf"):
        if perf_key in results and isinstance(results[perf_key], list) and len(results[perf_key]) == 0:
            empty_perf = True

    for rows in results.values():
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            if row.get("truncated") is True or row.get("_truncated") is True or row.get("timed_out") is True or row.get("timedOut") is True:
                truncated = True
            if row.get("_overQuota") is True:
                over_quota = True
            for oq_key in ("OverQuotaEvents", "OverQuotaCount"):
                oq_val = row.get(oq_key)
                if oq_val is True or (_number(oq_val) and oq_val > 0):
                    over_quota = True
            if str(row.get("OperationName") or "").strip().lower() == "overquota":
                cnt = row.get("Count", row.get("OverQuota", 1))
                if cnt is True or (_number(cnt) and cnt > 0):
                    over_quota = True
            if str(row.get("Operation") or "").strip().lower() == "overquota":
                cnt = row.get("OverQuotaEvents", row.get("TotalOperationEvents", 1))
                if cnt is True or (_number(cnt) and cnt > 0):
                    over_quota = True

    readiness_tier = str(meta.get("readinessTier") or "").strip().lower()
    if readiness_tier not in ("full", "wvd-only", "unavailable"):
        readiness_tier = "wvd-only" if (ama_missing or empty_perf) else "full"

    baseline_status = str(meta.get("baselineStatus") or "not-applicable").strip().lower()
    c25_status = str(meta.get("c25Status") or "not-applicable").strip().lower()
    return {
        "truncated": truncated,
        "overQuota": over_quota,
        "amaMissing": ama_missing,
        "emptyPerf": empty_perf,
        "readinessTier": readiness_tier,
        "baselineStatus": baseline_status,
        "c25Status": c25_status,
    }


def evaluate(rb: Runbook, results: dict[str, list[dict] | None], *, metadata: dict | None = None) -> dict:
    """Checks every expected fact against the reads' results (None for a read that failed).

    Outcome: `clear` when every fact holds, `finding` when one doesn't, `could-not-run` when a fact couldn't
    be measured, its read included (missing data never passes). A failed read no fact depends on (one only
    the agent uses when it investigates) is listed in failedReads but doesn't decide the outcome.
    `investigate` lists the facts whose onFail asks the agent to look; only those reach a model.

    3-layer monitoring telemetry also tracks `triageOutcome` (`clear`, `degraded`, `fail`, `unknown`,
    `could-not-run`), `readinessTier`, `baselineStatus`, `c25Status`, `truncated`, and `fullRcaBlocked`.
    """
    facts, failed_reads = [], [r["id"] for r in rb.meta["reads"] if results.get(r["id"]) is None]
    for fact in rb.meta["expect"]:
        entry = {"fact": fact["fact"], "op": fact["op"], "expected": fact["value"]}
        rows = results.get(fact["from"])
        if rows is None:
            entry.update(status="unknown", reason=f"read {fact['from']} failed")
        else:
            try:
                value = measure(rows, fact["measure"])
                holds = OPS[fact["op"]](value, fact["value"])
                entry.update(value=value, status="holds" if holds else "fails", onFail=fact["onFail"])
            except RunbookError as error:
                entry.update(status="unknown", reason=str(error))
        facts.append(entry)

    signals = _detect_monitoring_signals(results, metadata)
    raw_investigate = [f["fact"] for f in facts if f["status"] == "fails" and f.get("onFail") == "investigate"]
    any_unknown = any(f["status"] == "unknown" for f in facts)
    any_fails = any(f["status"] == "fails" for f in facts)
    truncated = signals["truncated"]
    over_quota = signals["overQuota"]
    readiness_tier = signals["readinessTier"]
    baseline_status = signals["baselineStatus"]
    c25_status = signals["c25Status"]

    full_rca_blocked = bool(truncated or over_quota or readiness_tier == "unavailable" or baseline_status == "insufficient")
    investigate = [] if full_rca_blocked else list(raw_investigate)

    if any_unknown or readiness_tier == "unavailable":
        outcome = "could-not-run"
        triage_outcome = "could-not-run"
        investigate = []
    elif truncated or over_quota:
        # Truncated or OverQuota telemetry NEVER scores clear and NEVER allows full RCA.
        outcome = "finding" if any_fails else "could-not-run"
        triage_outcome = "degraded" if any_fails else "unknown"
        investigate = []
    elif baseline_status == "insufficient" and not any_fails:
        # Cold-start (< 28d) baseline never triggers fail and never scores clear.
        outcome = "could-not-run"
        triage_outcome = "unknown"
        investigate = []
    elif readiness_tier == "wvd-only" or signals["amaMissing"] or signals["emptyPerf"]:
        # Degraded WVD-only coverage or missing AMA/Perf NEVER scores clear.
        outcome = "finding"
        triage_outcome = "fail" if investigate else "degraded"
    elif any_fails:
        outcome = "finding"
        triage_outcome = "fail" if investigate else "degraded"
    else:
        outcome = "clear"
        triage_outcome = "clear"

    return {
        "runbook": rb.id,
        "version": rb.meta["version"],
        "outcome": outcome,
        "triageOutcome": triage_outcome,
        "readinessTier": readiness_tier,
        "baselineStatus": baseline_status,
        "c25Status": c25_status,
        "truncated": truncated,
        "fullRcaBlocked": full_rca_blocked,
        "investigateRequested": bool(investigate),
        "facts": facts,
        "failedReads": failed_reads,
        "investigate": investigate,
    }
