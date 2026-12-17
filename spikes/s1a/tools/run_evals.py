# avd-swarm S1a spike: ask the hosted agent the eval questions. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Q2, Q4 and Q6 evidence: one request per question, with the answer, its usage and time.

Writes one JSON line per question to --out, then a token summary. Per-model token counts come
from Get-SpikeToken.ps1 (README block 7); this gives the per-question total.

    python run_evals.py --project-endpoint <url> --out ~/clouddrive/avdswarm-spike/evals.jsonl

The fallback without Foundry (agent_api/main.py in a Container App) instead:

    python run_evals.py --agent-url <url> --app-id <MCP app ID> --identity <agent identity app ID> \
        --model claude-sonnet-5-5 --out ~/clouddrive/avdswarm-spike/evals-claude-sonnet-5-5.jsonl
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx

QUESTIONS = Path(__file__).resolve().parent.parent / "evals" / "questions.json"
STOP_INPUT_TOKENS = 2_000_000  # docs/spikes/s1a.md section 3 stop rule
# List prices per 1M tokens (input, output); cache reads bill at 0.1x–0.25x input, 5-minute cache writes at 1.25x.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
    "gpt-4.1-nano": (0.10, 0.40),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4o-mini": (0.15, 0.60),
}


def _model_entries(usage: dict):
    return ((m, u) for m, u in usage.items() if not m.startswith("_") and isinstance(u, dict))


def _dump_model(value):
    if value is None:
        return None
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return dump()
    if isinstance(value, dict):
        return value
    return str(value)


_LOG_BEARER_RE = re.compile(r"(?i)bearer\s+\S+")
_LOG_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}")
_SESSION_ID_RE = re.compile(r"Session '([A-Za-z0-9_-]+)'")


def _sanitize_log_line(line: str) -> str:
    """Strips bearer credentials and dotted tokens from captured container logs."""
    return _LOG_TOKEN_RE.sub("***", _LOG_BEARER_RE.sub("Bearer ***", line))


def _session_field(session, key: str):
    return session.get(key) if isinstance(session, dict) else getattr(session, key, None)


def fetch_session_logs(
    project,
    agent_name: str,
    *,
    session_id: str | None = None,
    max_lines: int = 120,
    max_seconds: float = 8.0,
) -> list[str]:
    """Fetches a bounded tail of hosted-agent console log lines for failure diagnostics."""
    agents = getattr(project, "agents", None)
    if agents is None:
        return []

    resolved_session_id = session_id
    agent_version = "1"
    list_sessions = getattr(agents, "list_sessions", None)
    if callable(list_sessions):
        try:
            sessions = list(list_sessions(agent_name, limit=5, order="desc"))
        except Exception as exc:
            print(f"  WARN: could not list hosted agent sessions: {exc}")
            sessions = []
        chosen = None
        if session_id:
            for item in sessions:
                if _session_field(item, "agent_session_id") == session_id:
                    chosen = item
                    break
        if chosen is None and sessions and not session_id:
            chosen = sessions[0]
        if chosen is not None:
            resolved_session_id = _session_field(chosen, "agent_session_id") or resolved_session_id
            indicator = _session_field(chosen, "version_indicator")
            if isinstance(indicator, dict):
                agent_version = str(indicator.get("agent_version") or "1")
            elif indicator is not None:
                agent_version = str(getattr(indicator, "agent_version", None) or "1")

    if not resolved_session_id:
        return []

    get_stream = getattr(agents, "get_session_log_stream", None)
    if not callable(get_stream):
        return []

    lines: list[str] = []
    stream = None
    deadline = time.monotonic() + max_seconds
    try:
        try:
            stream = get_stream(agent_name, agent_version, resolved_session_id, read_timeout=5)
        except TypeError:
            stream = get_stream(agent_name, agent_version, resolved_session_id)
        buf = ""
        stop = False
        for chunk in stream:
            if isinstance(chunk, (bytes, bytearray)):
                buf += chunk.decode("utf-8", errors="replace")
            else:
                buf += str(chunk)
            while "\n" in buf:
                raw_line, buf = buf.split("\n", 1)
                raw_line = raw_line.rstrip("\r")
                if raw_line.startswith("data:"):
                    payload = raw_line[5:].strip()
                elif raw_line and not raw_line.startswith(("event:", "id:", "retry:", ":")):
                    payload = raw_line.strip()
                else:
                    continue
                if not payload:
                    continue
                if "No logs since last" in payload:
                    stop = True
                    break
                lines.append(_sanitize_log_line(payload))
                if len(lines) >= max_lines:
                    stop = True
                    break
            if stop or time.monotonic() >= deadline:
                break
        if not stop and len(lines) < max_lines and buf.strip():
            tail = buf.strip()
            payload = tail[5:].strip() if tail.startswith("data:") else tail
            if payload and not tail.startswith(("event:", "id:", "retry:", ":")) and "No logs since last" not in payload:
                lines.append(_sanitize_log_line(payload))
    except Exception as exc:
        print(f"  WARN: could not fetch hosted agent session logs: {exc}")
    finally:
        closer = getattr(stream, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                pass
    return lines


def _record_session_logs(
    project,
    agent_name: str,
    out: Path,
    record: dict,
    *,
    session_id: str | None = None,
) -> None:
    lines = fetch_session_logs(project, agent_name, session_id=session_id)
    if not lines:
        return
    record["sessionLogsTail"] = lines[-30:]
    logs_path = out.with_name(f"{out.stem}-session-logs.txt")
    with logs_path.open("a", encoding="utf-8") as handle:
        handle.write(f"=== {record.get('id', 'turn')} ({agent_name}) ===\n")
        for line in lines:
            handle.write(line + "\n")
    print(f"  SESSION LOGS ({len(lines)} line(s), tail saved to {logs_path}):")
    for line in lines[-40:]:
        print(f"    {line}")


def cost_of(usage: dict) -> float:
    total = 0.0
    for model, u in _model_entries(usage):
        price_in, price_out = PRICES.get(model, (0.0, 0.0))
        total += (u["input"] + 0.1 * u["cacheRead"] + 1.25 * u["cacheWrite"]) * price_in / 1e6 + u["output"] * price_out / 1e6
    return round(total, 5)


def agent_api_answer(args, token: str, question: dict) -> dict:
    """One question to the fallback's agent service: start a job, then poll it (at most 10 minutes)."""
    headers = {"Authorization": f"Bearer {token}"}
    with httpx.Client(base_url=args.agent_url.rstrip("/"), headers=headers, timeout=60) as http:
        started = http.post("/ask", json={"question": question["text"], "model": args.model, "identity": args.identity})
        if started.status_code != 202:
            return {"error": {"step": "ask", "status": started.status_code, "body": started.text}}
        job_id = started.json()["id"]
        for _ in range(120):
            time.sleep(5)
            job = http.get(f"/ask/{job_id}")
            if job.status_code != 200:
                return {"error": {"step": "poll", "status": job.status_code, "body": job.text}}
            body = job.json()
            if body["status"] != "running":
                return body
    return {"error": {"step": "poll", "message": "no answer in 10 minutes"}}


def cli_token(scope: str) -> str:
    az = shutil.which("az") or "az"
    result = subprocess.run([az, "account", "get-access-token", "--scope", scope, "--query", "accessToken", "-o", "tsv"],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"az account get-access-token failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout.strip()


def run_agent_api(args, questions: list, out: Path) -> None:
    token = cli_token(f"api://{args.app_id}/Mcp.Tools.ReadWrite")
    total_in = total_out = passed = 0
    total_cost = 0.0
    with out.open("a") as log:
        for question in questions:
            print(f"Asking {question['id']} (hosts on {args.model}): {question['text']}", flush=True)
            body = agent_api_answer(args, token, question)
            if body.get("status") != "done":
                record = {"id": question["id"], "model": args.model, "error": body.get("error", body)}
                log.write(json.dumps(record) + "\n")
                print(json.dumps(record))
                continue
            result = body["result"]
            answer = result["answer"] or ""
            missing = [p for p in question.get("expect", []) if not re.search(p, answer, re.IGNORECASE)]
            usage = result["usage"]
            model_usages = [u for _, u in _model_entries(usage)]
            record = {
                "id": question["id"], "kind": question["kind"], "agent": "agent-api", "model": args.model,
                "seconds": result["seconds"], "handedOff": result["handedOff"],
                "inputTokens": sum(u["input"] + u["cacheRead"] + u["cacheWrite"] for u in model_usages),
                "outputTokens": sum(u["output"] for u in model_usages),
                "costUsd": cost_of(usage), "usage": usage, "evidence": result["evidence"],
                "expectMet": not missing if "expect" in question else None, "expectMissing": missing, "answer": answer,
            }
            log.write(json.dumps(record) + "\n")
            check = "" if record["expectMet"] is None else (" PASS" if record["expectMet"] else f" CHECK (missing {missing})")
            print(f"  {record['seconds']}s, {record['inputTokens']} in / {record['outputTokens']} out, ${record['costUsd']}{check}\n  {answer[:400]}")
            passed += bool(record["expectMet"])
            total_in += record["inputTokens"]
            total_out += record["outputTokens"]
            total_cost += record["costUsd"]
            if total_in > STOP_INPUT_TOKENS:
                print(f"STOP: {total_in} input tokens is past the plan's stop rule; tear down (README block 9).")
                sys.exit(2)
    print(json.dumps({"step": "run-evals", "agent": "agent-api", "model": args.model, "questions": len(questions),
                      "expectMet": passed, "inputTokens": total_in, "outputTokens": total_out, "costUsd": round(total_cost, 4)}))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-endpoint", help="Foundry: the project endpoint")
    parser.add_argument("--agent-url", help="Fallback: the agents Container App URL")
    parser.add_argument("--app-id", help="Fallback: the MCP server app's client ID (the agent service's audience)")
    parser.add_argument("--identity", help="Fallback: the agent identity's app ID")
    parser.add_argument("--model", help="Fallback: the Hosts agent's model")
    parser.add_argument("--agent-name", default="avdswarm-spike")
    parser.add_argument("--out", required=True)
    parser.add_argument("--only", help="Comma-separated question IDs")
    args = parser.parse_args()

    questions = json.loads(QUESTIONS.read_text())
    if args.only:
        wanted = set(args.only.split(","))
        questions = [q for q in questions if q["id"] in wanted]

    out = Path(args.out).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    if args.agent_url:
        if not (args.app_id and args.identity and args.model):
            sys.exit("--agent-url needs --app-id, --identity and --model")
        run_agent_api(args, questions, out)
        return
    if not args.project_endpoint:
        sys.exit("Give --project-endpoint (Foundry) or --agent-url (fallback)")

    from azure.ai.projects import AIProjectClient  # Foundry only, so the fallback doesn't need it
    from azure.identity import AzureCliCredential
    from openai import APIStatusError

    project = AIProjectClient(endpoint=args.project_endpoint, credential=AzureCliCredential(), allow_preview=True)
    client = project.get_openai_client(agent_name=args.agent_name)

    total_in = total_out = passed = failed_responses = 0
    with out.open("a") as log:
        for question in questions:
            print(f"Asking {question['id']}: {question['text']}", flush=True)
            started = time.monotonic()
            try:
                response = client.responses.create(input=question["text"])
            except APIStatusError as error:
                record = {"id": question["id"], "error": {"status": error.status_code, "body": error.response.text,
                          "requestId": error.response.headers.get("x-request-id")}}
                match = _SESSION_ID_RE.search(error.response.text or "")
                _record_session_logs(
                    project,
                    args.agent_name,
                    out,
                    record,
                    session_id=match.group(1) if match else None,
                )
                log.write(json.dumps(record) + "\n")
                log.flush()
                print(json.dumps(record))
                if error.status_code == 424:
                    sys.exit(f"Hosted agent session not ready (HTTP 424) on {question['id']}; check container logs.")
                failed_responses += 1
                continue
            usage = response.usage
            answer = response.output_text or ""
            resp_error = _dump_model(getattr(response, "error", None))
            incomplete = _dump_model(getattr(response, "incomplete_details", None))
            # A rough first check, not a grade: every expected pattern appears in the answer. Read the answers too.
            missing = [p for p in question.get("expect", []) if not re.search(p, answer, re.IGNORECASE)]
            record = {
                "id": question["id"], "kind": question["kind"], "agent": args.agent_name,
                "seconds": round(time.monotonic() - started, 1),
                "inputTokens": getattr(usage, "input_tokens", None), "outputTokens": getattr(usage, "output_tokens", None),
                # Everything the platform reports, including cached input tokens if it passes them through.
                "usage": usage.model_dump() if usage is not None else None,
                "expectMet": not missing if "expect" in question else None, "expectMissing": missing,
                "status": response.status, "answer": answer,
            }
            if resp_error is not None:
                record["error"] = resp_error
            if incomplete is not None:
                record["incompleteDetails"] = incomplete
            if resp_error is not None or response.status == "failed":
                failed_responses += 1
                _record_session_logs(
                    project,
                    args.agent_name,
                    out,
                    record,
                    session_id=getattr(response, "agent_session_id", None),
                )
            log.write(json.dumps(record) + "\n")
            log.flush()
            check = "" if record["expectMet"] is None else (" PASS" if record["expectMet"] else f" CHECK (missing {missing})")
            print(f"  {record['seconds']}s, {record['inputTokens']} in / {record['outputTokens']} out{check}\n  {answer[:400]}")
            if resp_error is not None or response.status == "failed":
                print(f"  ERROR ({response.status}): {json.dumps(resp_error, default=str)}")
            if incomplete is not None:
                print(f"  INCOMPLETE ({response.status}): {json.dumps(incomplete, default=str)}")
            passed += bool(record["expectMet"])
            total_in += record["inputTokens"] or 0
            total_out += record["outputTokens"] or 0
            if total_in > STOP_INPUT_TOKENS:
                print(f"STOP: {total_in} input tokens is past the plan's stop rule; tear down (README block 9).")
                sys.exit(2)

    print(json.dumps({"step": "run-evals", "agent": args.agent_name, "questions": len(questions), "expectMet": passed,
                      "failed": failed_responses, "inputTokens": total_in, "outputTokens": total_out}))
    if failed_responses:
        sys.exit(f"{failed_responses} of {len(questions)} Foundry eval turn(s) failed; inspect {out}.")


if __name__ == "__main__":
    main()
