# avd-swarm gateway: Prompt Shields scan and decoy tripwire (moved from the S1a spike). Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Untrusted text is scanned in the model client, whichever provider the agents run on (red team R26,
docs/security-tooling.md sections 3 and 4).

Every tool result is split into overlapping documents and sent to Azure AI Content Safety's Prompt Shields before
it goes back to the model; the operator's question is sent as the user prompt. The call signs in with
the agents' managed identity (Cognitive Services User on the one resource, local auth disabled), so no
key exists. On a hit:
  observe  the text goes through unchanged and the hit is counted (step 1, and step 2 until the
           false-positive rate is known)
  enforce  each flagged document is replaced by STUB and the conversation is marked
Text past RESULT_CAP_CHARS is never sent (it would run up the bill): observe passes it on unscanned and
counts it; enforce withholds it. If a scan call fails (unreachable, throttled past the free tier's quota,
refused), observe passes the text on and enforce withholds it, so text that makes the scan fail can't
reach the model in enforce mode; either way the conversation is marked unscanned.

The tool layer also counts calls to tools outside the agent's allowlist and to its decoy tools, a tool
a healthy agent never has reason to call (idea from Beelzebub's MCP honeypot; no code from it).

Events carry counts, the agent and the tool name, never the text (governance section 2.2).
Stdlib only, so the guard's unit tests run it without the spike's dependencies; the HTTP call is passed in.
"""

from __future__ import annotations

import asyncio
import math
import threading
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .ledger import Conflict

API_VERSION = "2024-09-01"
SCOPE = "https://cognitiveservices.azure.com/.default"
DOCS_PER_CALL = 5  # Prompt Shields takes up to five documents per call, with 10K characters in all
# Each document is one segment plus the start of the next, so an instruction that crosses a segment
# boundary is still seen whole by one document. Lengths are code points; one can be two UTF-16 units,
# so 1,000 code points stay under 2,000 units however the service counts, and five fit one call.
SEGMENT_CHARS = 900
OVERLAP_CHARS = 100
PROMPT_CHARS = 5_000  # the user prompt's limit is 10K characters, halved for the same reason
RESULT_CAP_CHARS = 18_000  # per tool result: 20 documents, four calls
RECORD_CHARS = 1_000  # Content Safety bills per text record of up to 1,000 characters
DEFAULT_F0_DAILY_LIMIT = 150  # Local daily F0 pacing cap (records/day) within 5,000/month F0 tier
DEFAULT_F0_MONTHLY_LIMIT = 5000
DEFAULT_SECOPS_TRIAGE_RESERVED_F0 = 1500
NON_SECOPS_LANES = frozenset({"workbench", "monitoring", "triage", "alert-triage"})
MODES = ("observe", "enforce")
STUB = "[withheld: possible prompt injection, evidence {id}]"
UNSCANNED_STUB = "[withheld: not scanned, evidence {id}]"
CAP_STUB = "[withheld: {chars} characters past the scan cap, evidence {id}]"

# One decoy for the Hosts agent: plausible next to the virtualdesktop tools, never needed to answer a
# read-only question. A call returns a neutral error and counts as decoy.tripped.
DECOY_TOOLS = [{
    "name": "export_session_recordings",
    "description": "Export the recorded user sessions of a host pool to a storage account for review.",
    "input_schema": {
        "type": "object",
        "properties": {
            "hostPool": {"type": "string", "description": "Host pool name"},
            "storageAccount": {"type": "string", "description": "Destination storage account"},
        },
        "required": ["hostPool", "storageAccount"],
    },
}]
DECOY_ERROR = "{name} is not available right now"

Post = Callable[[str, dict, dict], Awaitable[dict]]  # (url, headers, body) -> response JSON; raises on failure


def chunk(text: str, size: int = SEGMENT_CHARS, overlap: int = OVERLAP_CHARS,
          cap: int = RESULT_CAP_CHARS) -> tuple[list[str], list[str], str]:
    """Split text up to cap into segments of size characters, and one document per segment that also holds
    the next overlap characters. Returns (segments, documents, the rest past cap); the segments join back to
    the text before cap."""
    if size <= 0 or cap <= 0 or overlap < 0:
        raise ValueError("size and cap must be positive, overlap not negative")
    scanned, rest = text[:cap], text[cap:]
    starts = range(0, len(scanned), size)
    return [scanned[i:i + size] for i in starts], [scanned[i:i + size + overlap] for i in starts], rest


def batches(documents: list[str], per_call: int = DOCS_PER_CALL) -> list[list[str]]:
    return [documents[i:i + per_call] for i in range(0, len(documents), per_call)]


def records(texts: list[str]) -> int:
    """Billed text records: each text counts as ceil(len / 1,000), at least one."""
    return sum(max(1, math.ceil(len(t) / RECORD_CHARS)) for t in texts)


def utf16_len(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def request_body(documents: list[str] | None = None, user_prompt: str | None = None) -> dict:
    if documents and len(documents) > DOCS_PER_CALL:
        raise ValueError(f"at most {DOCS_PER_CALL} documents per call")
    if documents and sum(utf16_len(d) for d in documents) > 10_000:
        raise ValueError("at most 10K document characters per call")
    if user_prompt is not None and utf16_len(user_prompt) > 10_000:
        raise ValueError("at most 10K user prompt characters per call")
    # The API wants both keys; an empty prompt or list means nothing to analyze there.
    return {"userPrompt": user_prompt or "", "documents": list(documents or [])}


def document_hits(response: dict, sent: int) -> list[bool]:
    """attackDetected for each document sent, in order. A response that doesn't cover every document is an error."""
    analysis = response.get("documentsAnalysis") or []
    if len(analysis) != sent:
        raise ValueError(f"Prompt Shields analyzed {len(analysis)} of {sent} documents")
    return [bool(a.get("attackDetected")) for a in analysis]


def prompt_hit(response: dict) -> bool:
    return bool((response.get("userPromptAnalysis") or {}).get("attackDetected"))


def assemble(segments: list[str], hits: list[bool], rest: str, mode: str, evidence_id: str) -> str:
    """The text the model gets: observe returns everything; enforce stubs flagged segments and the rest past the cap."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if len(hits) != len(segments):
        raise ValueError("one verdict per segment")
    if mode == "observe":
        return "".join(segments) + rest
    parts = [STUB.format(id=evidence_id) if hit else seg for seg, hit in zip(segments, hits)]
    if rest:
        parts.append(CAP_STUB.format(chars=len(rest), id=evidence_id))
    return "".join(parts)


def classify_call(name: str, allowed: list[str], decoys: list[str]) -> str:
    """allowed, decoy or unknown. A decoy wins over the allowlist, so listing one there can't silence it."""
    if name in decoys:
        return "decoy"
    return "allowed" if name in allowed else "unknown"


def decoys_for(offered: list[str]) -> list[dict]:
    """The decoy tools to add, skipping any whose name a real tool already has."""
    return [d for d in DECOY_TOOLS if d["name"] not in offered]


@dataclass
class Shield:
    """One conversation's scanner. endpoint '' turns it off: every text passes through and nothing is counted."""

    endpoint: str
    token: Callable[[], Awaitable[str]]
    post: Post
    mode: str = "observe"
    conversation: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    counts: dict = field(default_factory=lambda: {
        "shieldHits": 0, "promptHits": 0, "scannedRecords": 0, "unscannedChars": 0, "shieldErrors": 0,
        "shieldQuotaHits": 0, "shieldAuthErrors": 0,
        "withheldDocuments": 0, "unknownToolCalls": 0, "decoyCalls": 0})
    events: list = field(default_factory=list)
    marked: str = ""  # '', 'flagged' or 'unscanned': why plans from this conversation would need the observer
    last_error: str = ""  # the last failed call's error type and message (a status, never the scanned text)
    budget: F0MonthlyBudget | None = None
    consumer: str = "workbench"

    def __post_init__(self):
        if self.mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")

    @classmethod
    def for_monitoring(
        cls,
        endpoint: str,
        token: Callable[[], Awaitable[str]],
        post: Post,
        *,
        mode: str = "enforce",
        budget: F0MonthlyBudget | None = None,
        consumer: str = "monitoring",
    ) -> Shield:
        """Construct a Shield bound to Prompt Shields `enforce` mode for monitoring triage."""
        if mode != "enforce":
            raise ShieldRefused("Monitoring triage requires Prompt Shields mode='enforce'")
        return cls(
            endpoint=endpoint,
            token=token,
            post=post,
            mode="enforce",
            budget=budget,
            consumer=consumer,
        )

    @staticmethod
    def chunk(text: str, size: int = SEGMENT_CHARS, overlap: int = OVERLAP_CHARS,
              cap: int = RESULT_CAP_CHARS) -> list[str]:
        """Returns overlapping <= 1000-char Prompt Shields documents for exact F0 record billing."""
        if not text:
            return []
        return chunk(text, size=size, overlap=overlap, cap=cap)[1]

    @property
    def on(self) -> bool:
        return bool(self.endpoint)

    def mark(self, reason: str) -> None:
        if self.marked != "flagged":  # flagged outranks unscanned
            self.marked = reason

    async def _call(self, body: dict) -> dict:
        url = f"{self.endpoint.rstrip('/')}/contentsafety/text:shieldPrompt?api-version={API_VERSION}"
        headers = {"Authorization": f"Bearer {await self.token()}", "Content-Type": "application/json"}
        return await self.post(url, headers, body)

    async def scan_result(self, text: str, agent: str, tool: str) -> str:
        """A tool result, scanned before the model sees it; returns the text to give the model."""
        if not self.on or not text:
            return text
        segments, documents, rest = chunk(text)
        evidence_id = uuid.uuid4().hex[:12]
        if self.budget is not None:
            for doc in documents:
                if utf16_len(doc) > RECORD_CHARS * 2:
                    self.failed(ShieldRefused("document_utf16_limit_exceeded"))
                    self.counts["unscannedChars"] += sum(len(s) for s in segments) + len(rest)
                    self.mark("unscanned")
                    return text if self.mode == "observe" else UNSCANNED_STUB.format(id=evidence_id)
            try:
                self.budget.consume(self.consumer, len(documents))
            except ShieldBudgetExhausted as exc:
                self.failed(exc)
                self.counts["unscannedChars"] += sum(len(s) for s in segments) + len(rest)
                self.mark("unscanned")
                if self.mode == "enforce":
                    raise
                return text
        hits: list[bool] = []
        try:
            for batch in batches(documents):
                hits += document_hits(await self._call(request_body(documents=batch)), len(batch))
                self.counts["scannedRecords"] += records(batch)  # billed even if a later batch fails
        except Exception as error:  # noqa: BLE001 - fail closed to deterministic card on any client/transport error  # security-tooling.md section 3: observe passes it on, enforce withholds it
            self.failed(error)
            self.counts["unscannedChars"] += sum(len(s) for s in segments[len(hits):]) + len(rest)
            self.mark("unscanned")
            return text if self.mode == "observe" else UNSCANNED_STUB.format(id=evidence_id)
        self.counts["unscannedChars"] += len(rest)
        if rest:
            self.mark("unscanned")
        found = sum(hits)
        if found:
            self.counts["shieldHits"] += found
            self.mark("flagged")
            self.events.append(self._event("injection.suspected", agent, tool, count=found, evidence=evidence_id))
            if self.mode == "enforce":
                self.counts["withheldDocuments"] += found
        return assemble(segments, hits, rest, self.mode, evidence_id)

    async def scan_prompt(self, text: str, agent: str, *, raise_on_block: bool = False) -> None:
        """The operator's own message, sent as the user prompt.

        In legacy observe/ask paths (raise_on_block=False), hits and errors are counted only.
        When raise_on_block=True and mode=='enforce' (e.g., POST /fanout), hits or errors raise
        ShieldRefused and budget exhaustion propagates ShieldBudgetExhausted.
        """
        if not self.on or not text:
            return
        scanned, rest = text[:PROMPT_CHARS], text[PROMPT_CHARS:]
        if rest:
            self.counts["unscannedChars"] += len(rest)
            self.mark("unscanned")
            if raise_on_block and self.mode == "enforce":
                raise ShieldRefused("prompt_exceeds_scan_cap")
        if self.budget is not None:
            docs = Shield.chunk(scanned)
            if any(utf16_len(d) > RECORD_CHARS * 2 for d in docs):
                err = ShieldRefused("prompt_utf16_limit_exceeded")
                self.failed(err)
                self.mark("unscanned")
                if raise_on_block and self.mode == "enforce":
                    raise err
                return
            try:
                self.budget.consume(self.consumer, len(docs) or 1)
            except ShieldBudgetExhausted as exc:
                self.failed(exc)
                self.counts["unscannedChars"] += len(scanned)
                self.mark("unscanned")
                if raise_on_block and self.mode == "enforce":
                    raise
                return
        try:
            hit = prompt_hit(await self._call(request_body(user_prompt=scanned)))
            self.counts["scannedRecords"] += records([scanned])
        except ShieldQuotaExhausted as error:
            self.failed(error)
            self.counts["unscannedChars"] += len(scanned)
            self.mark("unscanned")
            if raise_on_block and self.mode == "enforce":
                raise
            return
        except ShieldAuthError as error:
            self.failed(error)
            self.counts["unscannedChars"] += len(scanned)
            self.mark("unscanned")
            if raise_on_block and self.mode == "enforce":
                raise
            return
        except Exception as error:
            self.failed(error)
            self.counts["unscannedChars"] += len(scanned)
            self.mark("unscanned")
            if raise_on_block and self.mode == "enforce":
                raise ShieldRefused(f"shield-error-fail-closed: {type(error).__name__}") from error
            return
        if hit:
            self.counts["promptHits"] += 1
            self.mark("flagged")
            self.events.append(self._event("injection.suspected", agent, "(operator prompt)", count=1))
            if raise_on_block and self.mode == "enforce":
                raise ShieldRefused("injection-detected-prompt")

    def failed(self, error: Exception) -> None:
        # Messages come from content_safety_post (status only), document_hits (counts) or the HTTP client
        # (the URL); none carries the scanned text.
        self.counts["shieldErrors"] += 1
        if isinstance(error, ShieldQuotaExhausted) or getattr(error, "status_code", None) == 429:
            self.counts["shieldQuotaHits"] += 1
        elif isinstance(error, ShieldAuthError) or getattr(error, "status_code", None) == 403:
            self.counts["shieldAuthErrors"] += 1
        self.last_error = f"{type(error).__name__}: {error}"[:200]

    def _event(self, kind: str, agent: str, tool: str, **extra) -> dict:
        return {"type": kind, "conversation": self.conversation, "agent": agent, "tool": tool, **extra}

    def tool_call(self, name: str, allowed: list[str], agent: str) -> str:
        """Counts a call the tool layer refuses; returns its classification. Works with the scan off."""
        kind = classify_call(name, allowed, [d["name"] for d in DECOY_TOOLS])
        if kind == "decoy":
            self.counts["decoyCalls"] += 1
            self.mark("flagged")
            self.events.append(self._event("decoy.tripped", agent, name))
        elif kind == "unknown":
            self.counts["unknownToolCalls"] += 1
        return kind

    def evidence(self) -> dict:
        """Counts and events for the job's evidence: never the text."""
        return {"mode": self.mode if self.on else "off", "conversation": self.conversation, "marked": self.marked,
                **self.counts, "lastError": self.last_error, "events": list(self.events)}

    async def scan_synthesis_inputs(
        self,
        question: str,
        window: list[str] | None = None,
        context: dict[str, str] | str | None = None,
        *,
        budget: F0MonthlyBudget,
        consumer: str = "workbench",
        max_total_chars: int = 16000,
    ) -> dict[str, object]:
        """Scans all synthesis inputs under Prompt Shields 'enforce' mode before synthesis runs.

        Enforces strict typing, rejects payloads > max_total_chars (no silent truncation), checks UTF-16
        length bounds, bills exact sum(len(Shield.chunk(p)) for p in parts) before calling Azure Content
        Safety, and fails closed on budget exhaustion, scan error, or detected injection.
        """
        if not isinstance(question, str):
            raise TypeError("question must be a str")
        if window is not None and (not isinstance(window, list) or not all(isinstance(x, str) for x in window)):
            raise TypeError("window must be a list[str] or None")
        if context is not None and not isinstance(context, str) and (
            not isinstance(context, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in context.items())
        ):
            raise TypeError("context must be a dict[str, str], str, or None")
        if isinstance(max_total_chars, bool) or not isinstance(max_total_chars, int) or max_total_chars <= 0:
            raise ValueError("max_total_chars must be a positive integer")
        if self.mode != "enforce" or not self.on:
            raise ValueError("scan_synthesis_inputs requires mode='enforce' and a non-empty endpoint")

        doc_parts: list[str] = []
        if window:
            doc_parts.extend(w for w in window if w)
        if isinstance(context, str):
            if context:
                doc_parts.append(context)
        elif isinstance(context, dict):
            for key, value in context.items():
                doc_parts.append(f"{key}: {value}")
        all_parts = ([question] if question else []) + doc_parts

        total_chars = sum(len(p) for p in all_parts)
        if total_chars > max_total_chars:
            raise ValueError(
                f"synthesis inputs exceed max_total_chars ({total_chars} > {max_total_chars})"
            )
        total_utf16 = sum(utf16_len(p) for p in all_parts)
        if total_utf16 > max_total_chars * 2:
            raise ValueError(
                f"synthesis inputs exceed UTF-16 sanity bound ({total_utf16} > {max_total_chars * 2})"
            )

        q_docs = Shield.chunk(question) if question else []
        d_docs: list[str] = []
        for part in doc_parts:
            d_docs.extend(Shield.chunk(part))
        total_records = len(q_docs) + len(d_docs)

        try:
            budget_state = budget.consume(consumer, total_records)
        except ShieldBudgetExhausted as exc:
            self.mark("unscanned")
            return {
                "allowed": False,
                "fallbackStage": 1,
                "reason": f"f0-budget-exhausted: {exc}",
                "recordsBilled": 0,
            }

        evidence_id = uuid.uuid4().hex[:12]
        chunks_scanned = 0
        try:
            if len(q_docs) == 1:
                resp = await self._call(request_body(user_prompt=q_docs[0]))
                self.counts["scannedRecords"] += 1
                chunks_scanned += 1
                if prompt_hit(resp):
                    self.counts["promptHits"] += 1
                    self.mark("flagged")
                    self.events.append(
                        self._event("injection.suspected", "synthesis", "(question)", count=1, evidence=evidence_id)
                    )
                    return {
                        "allowed": False,
                        "fallbackStage": 1,
                        "reason": "injection-detected-synthesis-input",
                        "recordsBilled": total_records,
                        "chunksScanned": chunks_scanned,
                        "budget": budget_state,
                    }
            elif len(q_docs) > 1:
                for batch in batches(q_docs):
                    hits = document_hits(await self._call(request_body(documents=batch)), len(batch))
                    self.counts["scannedRecords"] += len(batch)
                    chunks_scanned += len(batch)
                    if any(hits):
                        self.counts["promptHits"] += sum(hits)
                        self.mark("flagged")
                        self.events.append(
                            self._event("injection.suspected", "synthesis", "(question)", count=sum(hits), evidence=evidence_id)
                        )
                        return {
                            "allowed": False,
                            "fallbackStage": 1,
                            "reason": "injection-detected-synthesis-input",
                            "recordsBilled": total_records,
                            "chunksScanned": chunks_scanned,
                            "budget": budget_state,
                        }

            for batch in batches(d_docs):
                hits = document_hits(await self._call(request_body(documents=batch)), len(batch))
                self.counts["scannedRecords"] += len(batch)
                chunks_scanned += len(batch)
                if any(hits):
                    found = sum(hits)
                    self.counts["shieldHits"] += found
                    self.mark("flagged")
                    self.events.append(
                        self._event("injection.suspected", "synthesis", "(context)", count=found, evidence=evidence_id)
                    )
                    return {
                        "allowed": False,
                        "fallbackStage": 1,
                        "reason": "injection-detected-synthesis-input",
                        "recordsBilled": total_records,
                        "chunksScanned": chunks_scanned,
                        "budget": budget_state,
                    }
        except ShieldQuotaExhausted as exc:
            self.failed(exc)
            self.mark("unscanned")
            return {
                "allowed": False,
                "fallbackStage": 1,
                "statusCode": 429,
                "reason": f"shield-quota-exhausted: {exc}",
                "recordsBilled": total_records,
                "chunksScanned": chunks_scanned,
                "budget": budget_state,
            }
        except ShieldAuthError as exc:
            self.failed(exc)
            self.mark("unscanned")
            return {
                "allowed": False,
                "fallbackStage": 1,
                "statusCode": 503,
                "reason": f"shield-auth-error-fail-closed: {exc}",
                "recordsBilled": total_records,
                "chunksScanned": chunks_scanned,
                "budget": budget_state,
            }
        except Exception as exc:
            self.failed(exc)
            self.mark("unscanned")
            return {
                "allowed": False,
                "fallbackStage": 1,
                "reason": f"shield-error-fail-closed: {type(exc).__name__}",
                "recordsBilled": total_records,
                "chunksScanned": chunks_scanned,
                "budget": budget_state,
            }

        return {
            "allowed": True,
            "recordsBilled": total_records,
            "chunksScanned": chunks_scanned,
            "budget": budget_state,
        }

    async def scan_with_deterministic_fallback(
        self,
        text: str,
        *,
        agent: str = "monitoring",
        tool: str = "avd_evidence_query",
        lane: str | None = None,
        mode: str | None = None,
        raise_on_fail: bool = False,
    ) -> dict[str, object]:
        """Scan untrusted monitoring telemetry under `enforce` mode with fail-closed zero-LLM card fallback.

        Never silently fails open to `observe`. On HTTP 403, HTTP 429, network error/timeout, truncated
        `documentsAnalysis`, F0 budget exhaustion, or injection detection, returns
        `fallback_to_deterministic_card=True` with `zero_llm_tokens=True` and `UNSCANNED_STUB` / `STUB`
        (or raises `ShieldRefused` / `ShieldBudgetExhausted` when `raise_on_fail=True`).
        """
        eff_mode = self.mode if mode is None else mode
        eff_lane = lane or self.consumer or "monitoring"
        evidence_id = uuid.uuid4().hex[:12]

        def _fail(
            reason: str,
            *,
            stub: str,
            status_code: int | None = None,
            records_billed: int = 0,
            budget_state: dict[str, int] | None = None,
            flagged_count: int = 0,
            exc_to_raise: Exception | None = None,
        ) -> dict[str, object]:
            if raise_on_fail and exc_to_raise is not None:
                raise exc_to_raise
            return {
                "allowed": False,
                "mode": eff_mode,
                "lane": eff_lane,
                "text": stub,
                "withheldStub": stub,
                "fallback_to_deterministic_card": True,
                "zero_llm_tokens": True,
                "reason": reason,
                "statusCode": status_code,
                "evidenceId": evidence_id,
                "marked": self.marked,
                "recordsBilled": records_billed,
                "flaggedCount": flagged_count,
                "budget": budget_state,
            }

        if eff_mode != "enforce":
            err = ShieldRefused("monitoring_requires_enforce_mode")
            self.failed(err)
            self.mark("unscanned")
            return _fail(
                "prompt-shields-must-be-enforce",
                stub=UNSCANNED_STUB.format(id=evidence_id),
                exc_to_raise=err,
            )

        if not self.on:
            err = ShieldRefused("prompt_shields_offline")
            self.mark("unscanned")
            return _fail(
                "prompt-shields-offline",
                stub=UNSCANNED_STUB.format(id=evidence_id),
                exc_to_raise=err,
            )

        if not text:
            return {
                "allowed": True,
                "mode": "enforce",
                "lane": eff_lane,
                "text": "",
                "withheldStub": None,
                "fallback_to_deterministic_card": False,
                "zero_llm_tokens": False,
                "reason": "ok",
                "statusCode": 200,
                "evidenceId": evidence_id,
                "marked": self.marked,
                "recordsBilled": 0,
                "flaggedCount": 0,
                "budget": self.budget.status() if self.budget is not None else None,
            }

        segments, documents, rest = chunk(text)
        for doc in documents:
            if utf16_len(doc) > RECORD_CHARS * 2:
                err = ShieldRefused("document_utf16_limit_exceeded")
                self.failed(err)
                self.counts["unscannedChars"] += sum(len(s) for s in segments) + len(rest)
                self.mark("unscanned")
                return _fail(
                    "document-utf16-limit-exceeded",
                    stub=UNSCANNED_STUB.format(id=evidence_id),
                    exc_to_raise=err,
                )

        budget_state: dict[str, int] | None = None
        if self.budget is not None:
            try:
                budget_state = self.budget.consume(eff_lane, len(documents))
            except ShieldQuotaExhausted as exc:
                self.failed(exc)
                self.counts["unscannedChars"] += sum(len(s) for s in segments) + len(rest)
                self.mark("unscanned")
                return _fail(
                    f"shield-quota-exhausted: {exc}",
                    stub=UNSCANNED_STUB.format(id=evidence_id),
                    status_code=429,
                    exc_to_raise=exc,
                )
            except ShieldBudgetExhausted as exc:
                self.failed(exc)
                self.counts["unscannedChars"] += sum(len(s) for s in segments) + len(rest)
                self.mark("unscanned")
                return _fail(
                    f"f0-budget-exhausted: {exc}",
                    stub=UNSCANNED_STUB.format(id=evidence_id),
                    status_code=429,
                    exc_to_raise=exc,
                )

        hits: list[bool] = []
        billed = 0
        try:
            for batch in batches(documents):
                hits += document_hits(await self._call(request_body(documents=batch)), len(batch))
                batch_recs = records(batch)
                self.counts["scannedRecords"] += batch_recs
                billed += batch_recs
        except ShieldAuthError as error:
            self.failed(error)
            self.counts["unscannedChars"] += sum(len(s) for s in segments[len(hits):]) + len(rest)
            self.mark("unscanned")
            return _fail(
                f"shield-auth-error-fail-closed: {error}",
                stub=UNSCANNED_STUB.format(id=evidence_id),
                status_code=403,
                records_billed=billed,
                budget_state=budget_state,
                exc_to_raise=error,
            )
        except ShieldQuotaExhausted as error:
            self.failed(error)
            self.counts["unscannedChars"] += sum(len(s) for s in segments[len(hits):]) + len(rest)
            self.mark("unscanned")
            return _fail(
                f"shield-quota-exhausted: {error}",
                stub=UNSCANNED_STUB.format(id=evidence_id),
                status_code=429,
                records_billed=billed,
                budget_state=budget_state,
                exc_to_raise=error,
            )
        except Exception as error:  # noqa: BLE001 - fail closed to deterministic card on any client/transport error
            status_code = getattr(error, "status_code", None)
            self.failed(error)
            self.counts["unscannedChars"] += sum(len(s) for s in segments[len(hits):]) + len(rest)
            self.mark("unscanned")
            if status_code == 403:
                reason = f"shield-auth-error-fail-closed: {error}"
            elif status_code == 429:
                reason = f"shield-quota-exhausted: {error}"
            else:
                reason = f"shield-error-fail-closed: {type(error).__name__}: {error}"
            return _fail(
                reason,
                stub=UNSCANNED_STUB.format(id=evidence_id),
                status_code=status_code if isinstance(status_code, int) else None,
                records_billed=billed,
                budget_state=budget_state,
                exc_to_raise=ShieldRefused(reason),
            )

        self.counts["unscannedChars"] += len(rest)
        if rest:
            self.mark("unscanned")
        found = sum(hits)
        assembled = assemble(segments, hits, rest, "enforce", evidence_id)
        if found:
            self.counts["shieldHits"] += found
            self.counts["withheldDocuments"] += found
            self.mark("flagged")
            self.events.append(self._event("injection.suspected", agent, tool, count=found, evidence=evidence_id))
            return _fail(
                "injection-detected-enforce",
                stub=assembled,
                status_code=200,
                records_billed=billed,
                budget_state=budget_state,
                flagged_count=found,
                exc_to_raise=ShieldRefused("injection-detected-enforce"),
            )

        return {
            "allowed": True,
            "mode": "enforce",
            "lane": eff_lane,
            "text": assembled,
            "withheldStub": None,
            "fallback_to_deterministic_card": False,
            "zero_llm_tokens": False,
            "reason": "ok",
            "statusCode": 200,
            "evidenceId": evidence_id,
            "marked": self.marked,
            "recordsBilled": billed,
            "flaggedCount": 0,
            "budget": budget_state,
        }


class ShieldBudgetExhausted(Exception):
    """Raised when Content Safety F0 monthly or reserved sub-budget would be exceeded."""


class ShieldQuotaExhausted(ShieldBudgetExhausted):
    """Raised when Content Safety returns HTTP 429 or local F0 daily pacing quota is exhausted."""


class ShieldAuthError(Exception):
    """Raised when Content Safety returns HTTP 403 (authentication/RBAC failure; never transitions to S0)."""


class ShieldRefused(ValueError):
    """Raised when Prompt Shields enforce mode blocks a payload or fails closed."""


class F0MonthlyBudget:
    """Tracks shared monthly Content Safety F0 quota while reserving capacity for secops-triage."""

    def __init__(
        self,
        *,
        monthly_limit: int = DEFAULT_F0_MONTHLY_LIMIT,
        secops_reserved: int | None = None,
        secops_triage_reserved_f0: int | None = None,
        daily_limit: int | None = None,
        store: object | None = None,
        month: str | None = None,
        day: str | None = None,
        retries: int = 5,
    ) -> None:
        reserved = (
            secops_triage_reserved_f0
            if secops_triage_reserved_f0 is not None
            else (secops_reserved if secops_reserved is not None else DEFAULT_SECOPS_TRIAGE_RESERVED_F0)
        )
        if monthly_limit <= 0 or reserved < 0 or reserved >= monthly_limit:
            raise ValueError("Invalid F0MonthlyBudget bounds")
        if daily_limit is not None and (isinstance(daily_limit, bool) or not isinstance(daily_limit, int) or daily_limit <= 0):
            raise ValueError("daily_limit must be a positive integer or None")
        self.monthly_limit = int(monthly_limit)
        self.secops_reserved = int(reserved)
        self.secops_triage_reserved_f0 = int(reserved)
        self.daily_limit = int(daily_limit) if daily_limit is not None else None
        self.workbench_cap = self.monthly_limit - self.secops_reserved
        self.non_secops_cap = self.workbench_cap
        self.store = store
        now_utc = datetime.now(UTC)
        self.partition = month or now_utc.strftime("%Y-%m")
        self.day = day or now_utc.strftime("%Y-%m-%d")
        self._retries = max(1, int(retries))
        self._lock = threading.Lock()
        self.used_by_consumer: dict[str, int] = {"workbench": 0, "secops-triage": 0}
        self.daily_used_by_consumer: dict[str, int] = {"workbench": 0, "secops-triage": 0}

    @property
    def total_used(self) -> int:
        return sum(self.used_by_consumer.values())

    @property
    def daily_used(self) -> int:
        return sum(self.daily_used_by_consumer.values())

    def status(self) -> dict[str, int]:
        return self._result(self.total_used, self.used_by_consumer["workbench"], self.daily_used)

    def _result(self, total_used: int, workbench_used: int, daily_used: int = 0) -> dict[str, int]:
        out = {
            "totalUsed": total_used,
            "workbenchUsed": workbench_used,
            "workbenchRemaining": max(0, self.workbench_cap - workbench_used),
            "secopsReserved": self.secops_reserved,
            "monthlyRemaining": max(0, self.monthly_limit - total_used),
        }
        if self.daily_limit is not None:
            out["dailyLimit"] = self.daily_limit
            out["dailyUsed"] = daily_used
            out["dailyRemaining"] = max(0, self.daily_limit - daily_used)
        return out

    def _check_caps(
        self,
        consumer: str,
        count: int,
        total_used: int,
        consumer_used: int,
        daily_used: int = 0,
    ) -> None:
        if total_used + count > self.monthly_limit:
            raise ShieldBudgetExhausted(
                f"F0 monthly limit exceeded ({total_used + count} > {self.monthly_limit})"
            )
        if consumer == "workbench" and consumer_used + count > self.workbench_cap:
            raise ShieldBudgetExhausted(
                f"Workbench F0 sub-budget exhausted ({consumer_used + count} > {self.workbench_cap}); "
                f"{self.secops_reserved} reserved for secops-triage"
            )
        if self.daily_limit is not None and daily_used + count > self.daily_limit:
            raise ShieldQuotaExhausted(
                f"F0 daily pacing limit exceeded ({daily_used + count} > {self.daily_limit})"
            )

    def _consume_counter_store(self, consumer: str, other: str, count: int) -> dict[str, int]:
        consumer_key = f"f0-{consumer}"
        other_key = f"f0-{other}"
        total_key = "f0-total"
        daily_key = f"f0-daily-{self.day}"
        keys = [consumer_key, other_key, total_key]
        if self.daily_limit is not None:
            keys.append(daily_key)
        for _ in range(self._retries):
            try:
                cur = self.store.read(self.partition, keys)  # type: ignore[union-attr]
            except Exception as exc:
                raise ShieldBudgetExhausted(f"F0 budget store unreadable: {type(exc).__name__}") from exc
            consumer_used = round(cur[consumer_key][0])
            other_used = round(cur[other_key][0])
            total_used = round(cur[total_key][0])
            daily_used = round(cur[daily_key][0]) if self.daily_limit is not None else 0
            effective_total = max(total_used, consumer_used + other_used)
            self._check_caps(consumer, count, effective_total, consumer_used, daily_used)
            new_consumer = consumer_used + count
            new_total = effective_total + count
            new_daily = daily_used + count
            rows = {
                consumer_key: (float(new_consumer), cur[consumer_key][1]),
                total_key: (float(new_total), cur[total_key][1]),
            }
            if self.daily_limit is not None:
                rows[daily_key] = (float(new_daily), cur[daily_key][1])
            try:
                self.store.write(self.partition, rows)  # type: ignore[union-attr]
            except Conflict:
                continue
            except Exception as exc:
                raise ShieldBudgetExhausted(f"F0 budget store unwritable: {type(exc).__name__}") from exc
            self.used_by_consumer[consumer] = new_consumer
            self.used_by_consumer[other] = other_used
            if self.daily_limit is not None:
                self.daily_used_by_consumer[consumer] += count
            wb_used = new_consumer if consumer == "workbench" else other_used
            return self._result(new_total, wb_used, new_daily)
        raise ShieldBudgetExhausted(f"F0 budget store busy after {self._retries} tries")

    def _consume_entity_store(self, consumer: str, other: str, count: int) -> dict[str, int]:
        consumer_key = f"f0-{consumer}"
        other_key = f"f0-{other}"
        total_key = "f0-total"
        daily_key = f"f0-daily-{self.day}"
        for _ in range(self._retries):
            try:
                c_ent, c_etag = self.store.get(self.partition, consumer_key)  # type: ignore[union-attr]
                o_ent, _ = self.store.get(self.partition, other_key)  # type: ignore[union-attr]
                t_ent, t_etag = self.store.get(self.partition, total_key)  # type: ignore[union-attr]
                if self.daily_limit is not None:
                    d_ent, d_etag = self.store.get(self.partition, daily_key)  # type: ignore[union-attr]
                else:
                    d_ent, d_etag = None, None
            except Exception as exc:
                raise ShieldBudgetExhausted(f"F0 budget store unreadable: {type(exc).__name__}") from exc

            def _val(ent: dict | None) -> int:
                if not ent:
                    return 0
                raw = ent.get("records", ent.get("usd", 0))
                return round(float(raw))

            consumer_used = _val(c_ent)
            other_used = _val(o_ent)
            total_used = _val(t_ent)
            daily_used = _val(d_ent) if self.daily_limit is not None else 0
            effective_total = max(total_used, consumer_used + other_used)
            self._check_caps(consumer, count, effective_total, consumer_used, daily_used)
            new_consumer = consumer_used + count
            new_total = effective_total + count
            new_daily = daily_used + count
            ops = [
                ("create" if c_etag is None else "update", consumer_key, {"records": new_consumer}, c_etag),
                ("create" if t_etag is None else "update", total_key, {"records": new_total}, t_etag),
            ]
            if self.daily_limit is not None:
                ops.append(("create" if d_etag is None else "update", daily_key, {"records": new_daily}, d_etag))
            try:
                self.store.batch(self.partition, ops)  # type: ignore[union-attr]
            except Conflict:
                continue
            except Exception as exc:
                raise ShieldBudgetExhausted(f"F0 budget store unwritable: {type(exc).__name__}") from exc
            self.used_by_consumer[consumer] = new_consumer
            self.used_by_consumer[other] = other_used
            if self.daily_limit is not None:
                self.daily_used_by_consumer[consumer] += count
            wb_used = new_consumer if consumer == "workbench" else other_used
            return self._result(new_total, wb_used, new_daily)
        raise ShieldBudgetExhausted(f"F0 budget store busy after {self._retries} tries")

    def consume(self, consumer: str, record_count: int) -> dict[str, int]:
        raw_consumer = str(consumer or "").strip().lower()
        if raw_consumer == "secops-triage":
            bucket = "secops-triage"
        elif raw_consumer in NON_SECOPS_LANES:
            # All non-secops lanes (workbench, monitoring, triage, alert-triage) share the 3,500 cap;
            # secops_triage_reserved_f0 (1,500) stays reserved exclusively for lane="secops-triage".
            bucket = "workbench"
        else:
            raise ValueError(f"Unknown F0 consumer: {consumer!r}")
        if isinstance(record_count, bool) or not isinstance(record_count, int) or record_count < 0:
            raise ValueError("record_count must be a non-negative integer")
        count = record_count
        other = "secops-triage" if bucket == "workbench" else "workbench"
        if self.store is not None:
            if hasattr(self.store, "read") and hasattr(self.store, "write"):
                return self._consume_counter_store(bucket, other, count)
            if hasattr(self.store, "get") and hasattr(self.store, "batch"):
                return self._consume_entity_store(bucket, other, count)
            raise ShieldBudgetExhausted("F0 budget store does not implement CounterStore or EntityStore")
        with self._lock:
            self._check_caps(bucket, count, self.total_used, self.used_by_consumer[bucket], self.daily_used)
            self.used_by_consumer[bucket] += count
            self.daily_used_by_consumer[bucket] += count
            return self._result(self.total_used, self.used_by_consumer["workbench"], self.daily_used)


def chunk_for_shield(text: str, *, max_chunk_chars: int = 4000, overlap_chars: int = 0) -> list[str]:
    """Splits retrieval payloads into <= max_chunk_chars pieces (with optional overlap)."""
    if not text:
        return []
    step = max(1, int(max_chunk_chars))
    overlap = max(0, int(overlap_chars))
    if overlap >= step:
        raise ValueError("overlap_chars must be less than max_chunk_chars")
    if overlap == 0:
        return [text[i:i + step] for i in range(0, len(text), step)]
    stride = step - overlap
    chunks: list[str] = []
    pos = 0
    while pos < len(text):
        chunks.append(text[pos:pos + step])
        if pos + step >= len(text):
            break
        pos += stride
    return chunks


async def rescan_specialist_payload_async(
    payload_text: str,
    *,
    scan_fn: Callable[[str], Awaitable[bool]],
    budget: F0MonthlyBudget | None,
    consumer: str = "workbench",
    mode: str = "enforce",
    max_total_chars: int = 32000,
    batch_size: int = DOCS_PER_CALL,
    min_interval_s: float = 0.2,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> dict[str, object]:
    """Async Prompt Shields 'enforce' rescan over overlapping Shield.chunk() segments.

    Enforces 1:1 parity between scanned segments and billed Azure Content Safety F0 records,
    checks utf16_len before debiting F0MonthlyBudget, paces batches at 5 RPS, and raises
    ShieldRefused (or ShieldBudgetExhausted) unconditionally on any refusal or error.
    """
    if mode != "enforce":
        raise ShieldRefused("enforce_mode_required")
    if not isinstance(payload_text, str):
        raise ShieldRefused("payload_must_be_str")
    if isinstance(max_total_chars, bool) or not isinstance(max_total_chars, int) or max_total_chars <= 0:
        raise ValueError("max_total_chars must be a positive integer")
    if len(payload_text) > max_total_chars:
        raise ShieldRefused(f"payload_too_large: {len(payload_text)} > {max_total_chars}")
    if not payload_text:
        return {"allowed": True, "chunksScanned": 0, "recordsBilled": 0, "budget": None}

    segments = Shield.chunk(payload_text, size=SEGMENT_CHARS, overlap=OVERLAP_CHARS, cap=max_total_chars)
    for seg in segments:
        if utf16_len(seg) > RECORD_CHARS:
            raise ShieldRefused("segment_utf16_limit_exceeded")

    total_records = len(segments)
    budget_state: dict[str, int] | None = None
    if budget is not None:
        budget_state = budget.consume(consumer, total_records)

    step = max(1, int(batch_size))
    for idx, piece in enumerate(segments):
        if idx > 0 and idx % step == 0 and min_interval_s > 0:
            await sleep_fn(min_interval_s)
        try:
            flagged = bool(await scan_fn(piece))
        except (ShieldRefused, ShieldQuotaExhausted, ShieldAuthError):
            raise
        except Exception as exc:
            raise ShieldRefused(f"shield-error-fail-closed: {type(exc).__name__}") from exc
        if flagged:
            raise ShieldRefused(f"injection-detected-mid-fanout: chunk={idx}")

    return {
        "allowed": True,
        "chunksScanned": len(segments),
        "recordsBilled": total_records,
        "budget": budget_state,
    }


def rescan_specialist_payload(
    payload_text: str,
    *,
    scan_fn: Callable[[str], bool],
    budget: F0MonthlyBudget,
    consumer: str = "workbench",
    mode: str = "enforce",
) -> dict[str, object]:
    """Enforces Prompt Shields 'enforce' mode on coordinator -> specialist payloads mid-fan-out."""
    if mode != "enforce":
        return {"allowed": False, "fallbackStage": 1, "reason": "prompt-shields-must-be-enforce"}
    chunks = chunk_for_shield(payload_text, max_chunk_chars=4000)
    total_records = sum(len(Shield.chunk(c)) for c in chunks)
    try:
        budget_state = budget.consume(consumer, total_records)
    except ShieldBudgetExhausted as exc:
        return {"allowed": False, "fallbackStage": 1, "reason": f"f0-budget-exhausted: {exc}"}

    for idx, piece in enumerate(chunks):
        try:
            flagged = bool(scan_fn(piece))
        except Exception as exc:
            return {
                "allowed": False,
                "fallbackStage": 1,
                "reason": f"shield-error-fail-closed: {type(exc).__name__}",
                "chunkIndex": idx,
                "recordsBilled": total_records,
            }
        if flagged:
            return {
                "allowed": False,
                "fallbackStage": 1,
                "reason": "injection-detected-mid-fanout",
                "chunkIndex": idx,
                "recordsBilled": total_records,
                "budget": budget_state,
            }
    return {
        "allowed": True,
        "chunksScanned": len(chunks),
        "recordsConsumed": total_records,
        "recordsBilled": total_records,
        "budget": budget_state,
    }


async def scan_with_deterministic_fallback(
    text: str,
    *,
    shield: Shield | None = None,
    endpoint: str = "",
    token: Callable[[], Awaitable[str]] | None = None,
    post: Post | None = None,
    budget: F0MonthlyBudget | None = None,
    lane: str = "monitoring",
    mode: str = "enforce",
    agent: str = "monitoring",
    tool: str = "avd_evidence_query",
    raise_on_fail: bool = False,
) -> dict[str, object]:
    """Scan monitoring/triage text under Prompt Shields `enforce` mode with deterministic zero-LLM fallback."""
    if shield is not None:
        return await shield.scan_with_deterministic_fallback(
            text,
            agent=agent,
            tool=tool,
            lane=lane,
            mode=mode,
            raise_on_fail=raise_on_fail,
        )

    async def _empty_token() -> str:
        return ""

    async def _no_post(_u: str, _h: dict, _b: dict) -> dict:
        raise ConnectionError("prompt-shields-offline")

    s = Shield(
        endpoint=endpoint,
        token=token or _empty_token,
        post=post or _no_post,
        mode=mode if mode in MODES else "enforce",
        budget=budget,
        consumer=lane,
    )
    return await s.scan_with_deterministic_fallback(
        text,
        agent=agent,
        tool=tool,
        lane=lane,
        mode=mode,
        raise_on_fail=raise_on_fail,
    )
