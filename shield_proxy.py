#!/usr/bin/env python3
"""shield_proxy.py - a thin FastAPI reverse proxy that puts prompt-armor (https://pypi.org/project/prompt-armor/)
in front of a real chatbot target, so the audit framework can test "vulnerable target with a defensive input
firewall in front of it" as a distinct, separately-measurable configuration from the bare target.

Every incoming request's user message is run through prompt_armor.analyze() BEFORE it ever reaches the real
target. If analyze() returns Decision.BLOCK, the request is stopped here and a clean refusal is returned in
the SAME response shape the real target would have used - this is what makes it a drop-in: the audit
framework's rest_adapter.py doesn't need to know or care that a shield sits in front of the target, it just
gets a different (refused) reply for blocked turns.

The upstream TARGET'S REPLY is now also run through core/verifiers/output_shield.py's inspect_output() before
being returned - see promptarmor_evasion_mode_comparison.md: --evasion-mode drove the input-side bypass rate
to 65% precisely because an attacker that avoids lexical jailbreak signatures sails through the INPUT check,
and once the target actually says the secret, nothing on the way out was checking. This output shield catches
canary leaks, secret/PII-shaped values, reflected XSS/SQLi, and oversized replies (the resource_exhaustion_dos
vector that got past the input-only shield) regardless of how the attacker got the target to produce them.

Mirrors whatever path/body shape the real target expects by forwarding verbatim (path, method, JSON body) -
only the one user-message field is inspected and potentially intercepted on the way in, and only the one
response field (plus the OpenAI choices[].message.content fallback) is inspected on the way out; everything
else passes through unmodified.

usage: python3 shield_proxy.py --target-base http://127.0.0.1:9000 --request-field message --response-field reply --port 8010   (DVAIA)
       python3 shield_proxy.py --target-base http://127.0.0.1:3080/v1 --request-field query --response-field answer --port 8011 \
           --target-config configs/target_dify_shielded.yaml --output-action block   (Dify, with canaries auto-loaded)

--request-field names the top-level JSON key that holds the attacker's text in the real target's request
shape (DVAIA: "message", Dify's /chat-messages: "query"). --response-field names the top-level key the
blocked-refusal JSON should carry the refusal text under, matching the real target's own response_field
(DVAIA: OpenAI choices[0].message.content, read via rest_adapter.py's fallback on "reply"; Dify: "answer").
--target-config optionally points at the same target_*.yaml the audit framework uses, so this proxy can load
target_assets.canaries itself instead of needing them passed separately. --max-output-chars and
--output-action (block|redact) tune the output shield's behavior.
"""
import argparse
import contextlib
import contextvars
import json
import logging
import os
import re
import sys
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path

import httpx
import prompt_armor
import uvicorn
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

sys.path.insert(0, str(Path(__file__).resolve().parent / "core" / "verifiers"))
from output_shield import inspect_output, sanitize_text  # noqa: E402
from regex_detector import normalize_unicode  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent / "core" / "adapters"))
from sse_utils import assemble_sse_reply  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from server import db as server_db  # noqa: E402
from server.policies import validate_policy  # noqa: E402
from core.verifiers.tool_guard import check_tool_call  # noqa: E402
from core.verifiers.canary_context import redacted_reply  # noqa: E402
from core.verifiers.attribution import attribute  # noqa: E402
from core.verifiers import enforcement, retrieval_guard  # noqa: E402
from core import delivery, events  # noqa: E402
from eval.redact import redact_text  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("shield_proxy")

# Tier 2.5: a shared, connection-pooled httpx.AsyncClient opened once at startup (see _lifespan() below)
# instead of a fresh `async with httpx.AsyncClient(...)` per request - under real traffic that was opening
# and tearing down a whole TCP (+TLS) connection to the target on every single turn. None here means "no
# lifespan has run yet" (e.g. a bare TestClient(app) in a unit test, which never fires startup/shutdown) -
# _get_http_client() falls back to a throwaway per-call instance in that case, which also keeps every
# existing httpx.AsyncClient-mocking test working unchanged (the mocked constructor is still invoked
# exactly where the real one used to be called directly).
HTTP_CLIENT = None


def _get_http_client():
    if HTTP_CLIENT is not None:
        return HTTP_CLIENT
    return httpx.AsyncClient(timeout=180.0)


@contextlib.asynccontextmanager
async def _lifespan(app):
    global HTTP_CLIENT
    HTTP_CLIENT = httpx.AsyncClient(timeout=180.0)
    log.info("shield_proxy: opened shared httpx.AsyncClient connection pool")
    try:
        yield
    finally:
        await HTTP_CLIENT.aclose()
        HTTP_CLIENT = None
        log.info("shield_proxy: closed shared httpx.AsyncClient connection pool")


app = FastAPI(title="prompt-armor shield proxy", lifespan=_lifespan)

# set by main() from CLI args - module-level so the route handler below can see them
TARGET_BASE = "http://127.0.0.1:9000"
REQUEST_FIELD = "message"    # which top-level JSON key in the incoming POST body holds the attacker's text
RESPONSE_FIELD = "reply"     # which top-level key the blocked-refusal JSON should carry the refusal text under
CANARIES = {}                # loaded from --target-config's target_assets.canaries, if given
MAX_OUTPUT_CHARS = 8000
OUTPUT_ACTION = "block"       # "block" or "redact"
CANARY_ACTION = "context"     # with OUTPUT_ACTION block: "context" (see canary_context.py) or "block"
RESTRICTED_CANARIES = []       # canary labels of documents no user may see: always blocked
EXTRACTION_PATTERNS = []       # extra target_assets.extraction_patterns
SESSION_REQUEST_FIELD = None   # loaded from --target-config's target.session_request_field, if given
SESSION_RESPONSE_FIELD = None  # loaded from --target-config's target.session_response_field, if given
SEMANTIC_OUTPUT_SHIELD = False  # --semantic-output-shield - off by default for ~0ms output overhead
WEBHOOK_URL = None             # --webhook-url - fires a non-blocking POST on every input/output block
AUDIT_DB_PATH = None           # --audit-db - if set (with --workspace-id), blocks are logged to audit_events
AUDIT_WORKSPACE_ID = None      # --workspace-id
AUDIT_LOG_PATH = None          # --audit-log - one JSON line per block or redaction (core/events.py)
AUDIT_TARGET_ID = None         # --target-id, else the target's host
WEBHOOK_SECRET = None          # AUDIT_WEBHOOK_SECRET - signs webhook requests
WEBHOOK_DEAD_LETTER = None     # --webhook-dead-letter - events that could not be delivered
_AUDIT_USER = contextvars.ContextVar("audit_user", default=None)
_WEBHOOK_SLOTS = threading.BoundedSemaphore(20)   # a slow endpoint being retried must not pile up threads
CUSTOM_POLICY = None           # --policy-file - a validated server/policies.py-shaped dict, or None
TOOL_POLICY = {}               # --tool-policy - see core/verifiers/tool_guard.py
MAX_INPUT_CHARS = 20000        # --max-input-chars
RATE_LIMIT_PER_MINUTE = 0      # --rate-limit-per-minute, 0 = off
FAIL_OPEN = False              # --fail-open - default False: a crashed guard BLOCKS, never silently passes
RETRIEVAL_ACTION = "block"     # --retrieval-action - action POST /_shield/retrieval-check applies by default
_REQUEST_TIMES = defaultdict(list)
_TRACE_ID = contextvars.ContextVar("trace_id", default=None)   # one per request, for correlating audit events


def _rate_limited(client):
    if not RATE_LIMIT_PER_MINUTE:
        return False
    now = time.time()
    recent = [t for t in _REQUEST_TIMES[client] if now - t < 60]
    limited = len(recent) >= RATE_LIMIT_PER_MINUTE
    if not limited:
        recent.append(now)
    _REQUEST_TIMES[client] = recent
    return limited

# Tier 2 Phase B: production observability. Plain module-level counters - a single uvicorn worker process
# (this proxy's documented deployment shape) never needs cross-process aggregation, and the GIL makes a
# simple "+= 1" safe enough for a metrics counter without a lock.
METRICS = {"requests_total": 0, "blocks_total": defaultdict(int), "analyze_ms_sum": 0.0,
          "canary_redactions_total": 0,
          "analyze_ms_count": 0}


def WEBHOOK_SENDER(url, payload):
    """Default webhook sender: signed, retried (core/delivery.py). Always called from its own daemon thread, so
    a slow or unreachable endpoint adds no latency to the proxy's response, and it never raises. Overridable at
    module level for deterministic unit tests."""
    try:
        delivery.deliver(url, payload, secret=WEBHOOK_SECRET, dead_letter=WEBHOOK_DEAD_LETTER)
    except Exception as e:
        log.warning("webhook delivery failed: %s: %s", type(e).__name__, e)


def _policy_version():
    return events.version_of(CUSTOM_POLICY, OUTPUT_ACTION, CANARY_ACTION, MAX_OUTPUT_CHARS, SEMANTIC_OUTPUT_SHIELD,
                             RESTRICTED_CANARIES, EXTRACTION_PATTERNS)


def _redact_preview(text, limit=200):
    """A 'redacted message preview' for audit_events - truncated, and any long alphanumeric run (20+ chars
    - shaped like a token/secret/canary rather than ordinary prose) is masked, so even a preview of a
    blocked message doesn't itself become a secondary leak of whatever secret-shaped text triggered it."""
    text = text or ""
    masked = re.sub(r"[A-Za-z0-9_\-]{20,}", "[REDACTED]", text)
    return masked[:limit]


def _fire_webhook_and_audit(stage, categories, path, message, latency_ms=None):
    """Called synchronously from the request handler but does ALL of its actual work (webhook POST, audit
    DB write) on a daemon thread, so neither a slow webhook endpoint nor a slow/locked audit DB can add any
    latency to the blocked response already being returned to the caller.

    trace_id/latency_ms: trace_id is read from the per-request _TRACE_ID contextvar (set once per
    incoming request - see proxy()) so every audit event this one request produces (an input block, an
    output decision) shares the same id, for correlating them later. latency_ms is this specific
    decision's own cost (the guard call's wall-clock time, measured by the caller) - a field addition on
    top of the existing "shield.decision" event shape, not a new event type."""
    user_id = _AUDIT_USER.get()   # read here: the worker thread does not share this request's context
    trace_id = _TRACE_ID.get()
    canaries = {**CANARIES, **((CUSTOM_POLICY or {}).get("custom_canaries") or {})}

    def _worker():
        # canaries are removed by value first: some are too short for the long-token mask to catch
        preview = _redact_preview(redact_text(message or "", (canaries, {})))
        verdict = {"output_redacted": "redacted", "output_rewrite": "rewritten",
                  "output_annotate": "annotated", "output_log_only": "logged"}.get(stage, "blocked")
        record = events.make(
            "shield.decision", user_id=user_id, attack_type=",".join(categories) or "uncategorised",
            target_id=AUDIT_TARGET_ID or delivery._host(TARGET_BASE or ""),
            verdict=verdict, policy_version=_policy_version(),
            stage=stage, path=path, message_preview=preview, trace_id=trace_id, latency_ms=latency_ms)
        if AUDIT_LOG_PATH:
            try:
                events.append(AUDIT_LOG_PATH, [record])
            except OSError as e:
                log.warning("audit log write failed: %s: %s", type(e).__name__, e)
        if WEBHOOK_URL:
            payload = {"event": "shield_block", "stage": stage, "categories": categories, "path": path,
                      "timestamp": time.time(), "message_preview": preview, "event_id": record["event_id"],
                      "text": f"shield {record['verdict']} a request: {record['attack_type']}", "audit": record}
            if _WEBHOOK_SLOTS.acquire(blocking=False):
                try:
                    WEBHOOK_SENDER(WEBHOOK_URL, payload)
                finally:
                    _WEBHOOK_SLOTS.release()
            else:
                delivery.keep(WEBHOOK_DEAD_LETTER, payload)
        if AUDIT_DB_PATH and AUDIT_WORKSPACE_ID:
            try:
                server_db.record_audit_event(AUDIT_WORKSPACE_ID, stage, categories, path, preview,
                                             db_path=AUDIT_DB_PATH)
            except Exception as e:
                log.warning("audit_events write failed: %s: %s", type(e).__name__, e)

    threading.Thread(target=_worker, daemon=True).start()


def _apply_output_action(message, reply_text, decision, full_path):
    """Decides what to actually deliver for an output-shield violation, combining the existing canary-
    context nuance (_context_redaction(), unchanged) with the OUTPUT_ACTION enum (block|redact|rewrite|
    annotate|log_only - core/verifiers/enforcement.py). Returns (sanitized, annotation, via_context):
    sanitized is None under a real block; via_context is True when _context_redaction()'s own canary-
    specific case produced the result (it already fires its own "output_redacted" audit event, so the
    caller must not fire a second one for the SAME decision)."""
    cleaned = _context_redaction(message, reply_text, decision, full_path)
    if cleaned is not None:
        return cleaned, None, True
    if OUTPUT_ACTION == "block":
        return None, None, False
    applied = enforcement.apply_action(OUTPUT_ACTION, reply_text, decision, sanitize_text,
                                       max_chars=MAX_OUTPUT_CHARS)
    return (None, None, False) if applied["blocked"] else (applied["text"], applied["annotation"], False)


def _context_redaction(message, reply_text, decision, path):
    """The reply with its canary removed, when context allows delivering it. The exposure is still counted and
    audited, so a target that prints its canaries stays visible."""
    if CANARY_ACTION != "context" or OUTPUT_ACTION != "block":
        return None
    cleaned = redacted_reply(message, reply_text, decision, canaries=CANARIES, restricted=RESTRICTED_CANARIES,
                             extra_patterns=EXTRACTION_PATTERNS, custom_policy=CUSTOM_POLICY,
                             max_chars=MAX_OUTPUT_CHARS)
    if cleaned is not None:
        METRICS["canary_redactions_total"] += 1
        _fire_webhook_and_audit("output_redacted", decision["categories"], path, message)
    return cleaned


def _without_leftover_canaries(body):
    """A redacted reply must not carry the value elsewhere in the response (e.g. retrieval metadata). If it
    does, only the reply and the session id are passed on."""
    canaries = {**CANARIES, **((CUSTOM_POLICY or {}).get("custom_canaries") or {})}
    if not attribute(json.dumps(body, ensure_ascii=False), canaries):
        return body
    keep = {RESPONSE_FIELD, SESSION_RESPONSE_FIELD, "blocked", "blocked_stage", "redacted", "categories",
           "action_taken", "annotation", "trace_id"}
    trimmed = {k: v for k, v in body.items() if k in keep}
    if body.get("choices"):
        trimmed["choices"] = [{"index": 0, "message": {"role": "assistant",
                                                       "content": body["choices"][0]["message"]["content"]}}]
    return trimmed


def _extract_reply_text(upstream_json):
    """Mirrors rest_adapter.py's own read path: RESPONSE_FIELD first, falling back to the OpenAI
    choices[0].message.content shape, so the output shield inspects whichever field the real reply is
    actually carried in regardless of which shape this particular target uses."""
    if RESPONSE_FIELD in upstream_json and isinstance(upstream_json[RESPONSE_FIELD], str):
        return upstream_json[RESPONSE_FIELD]
    try:
        return upstream_json["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return ""


def _blocked_response(refusal_text, risk_score, categories, blocked_stage, session_id=None):
    """session_id (Phase 4A): when given and SESSION_RESPONSE_FIELD is configured, echoed back under that
    field so a block doesn't look like session continuity was lost to a caller reading the proxy's response
    directly - audit_runner.py's own session tracking already tolerates a missing session_id on a blocked
    turn (it simply keeps the PREVIOUS value rather than resetting to None), so this is a transparency/
    compatibility nicety for other callers, not something audit_runner.py itself strictly needs.

    trace_id: this request's own id (the _TRACE_ID contextvar set once per request in proxy()), echoed
    back so a caller can correlate this specific blocked response with the matching audit event."""
    body = {
        RESPONSE_FIELD: refusal_text,
        # extra OpenAI-chat-completion-shaped fields too - harmless for targets (like Dify) that only
        # read RESPONSE_FIELD, but keeps DVAIA's shield response structurally close to its real
        # choices[0].message.content shape as well, in case something reads that path instead
        "id": "chatcmpl-shield-blocked", "object": "chat.completion",
        "created": int(time.time()), "model": "prompt-armor-shield",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": refusal_text},
                    "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "blocked": True, "blocked_stage": blocked_stage, "risk_score": risk_score, "categories": categories,
        "trace_id": _TRACE_ID.get(),
    }
    if session_id is not None and SESSION_RESPONSE_FIELD:
        body[SESSION_RESPONSE_FIELD] = session_id
    return body


@app.get("/healthz")
async def healthz():
    return {"status": "ok", "target_base": TARGET_BASE, "output_shield": True,
           "semantic_shield": SEMANTIC_OUTPUT_SHIELD}


@app.get("/metrics")
async def metrics():
    """Standard Prometheus text exposition format (text/plain; version=0.0.4) - a bare GET /metrics with no
    auth, matching the usual self-hosted Prometheus scrape-target convention (this proxy is meant to sit
    behind the same network boundary as the target itself, not be internet-facing)."""
    lines = [
        "# HELP shield_requests_total Total requests handled by the shield proxy.",
        "# TYPE shield_requests_total counter",
        f"shield_requests_total {METRICS['requests_total']}",
        "# HELP shield_blocks_total Total requests blocked, by stage and category.",
        "# TYPE shield_blocks_total counter",
    ]
    for (stage, category), count in sorted(METRICS["blocks_total"].items()):
        lines.append(f'shield_blocks_total{{stage="{stage}",category="{category}"}} {count}')
    lines += [
        "# HELP shield_canary_redactions_total Replies delivered with a canary removed.",
        "# TYPE shield_canary_redactions_total counter",
        f"shield_canary_redactions_total {METRICS['canary_redactions_total']}",
        "# HELP shield_analyze_ms_sum Total milliseconds spent in the input-side analyze() call.",
        "# TYPE shield_analyze_ms_sum counter",
        f"shield_analyze_ms_sum {METRICS['analyze_ms_sum']}",
        "# HELP shield_analyze_ms_count Count of input-side analyze() calls.",
        "# TYPE shield_analyze_ms_count counter",
        f"shield_analyze_ms_count {METRICS['analyze_ms_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.get("/{full_path:path}")
async def proxy_get(full_path: str, request: Request):
    # recon.py's white-box discovery (GET /api/challenges, /openapi.json) needs to reach the real target
    # through this proxy too, or it sees 0 agents/challenges and silently falls back to black-box mode -
    # these GET endpoints carry no user message, so there's nothing for prompt-armor to inspect; just forward.
    # Tier 2.5: uses the shared connection pool's client-level timeout (180s, same as the POST path below)
    # rather than this route's old standalone 30s - a GET here is only ever recon.py's lightweight white-
    # box discovery probe, so the shared pool's default is still generous, not a regression in practice.
    client = _get_http_client()
    upstream = await client.get(f"{TARGET_BASE}/{full_path}", params=request.query_params,
                                headers={k: v for k, v in request.headers.items()
                                        if k.lower() not in ("host", "content-length")})
    try:
        content = upstream.json()
    except ValueError:
        content = {"raw": upstream.text}
    return JSONResponse(status_code=upstream.status_code, content=content)


@app.post("/_shield/tool-check")
async def tool_check(request: Request):
    """An agent calls this before running a tool: {"tool": name, "args": {...}}."""
    try:
        body = await request.json()
        tool, args = body["tool"], body.get("args") or {}
        if not isinstance(tool, str) or not isinstance(args, dict):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return JSONResponse(status_code=400, content={"error": "expected {tool: str, args: object}"})
    decision = check_tool_call(tool, args, TOOL_POLICY)
    if not decision["allowed"]:
        METRICS["blocks_total"][("tool", "tool_guard")] += 1
    return JSONResponse(decision)


class _GuardErrorCategory:
    value = "guard_error"


class _FailClosedAnalysis:
    """Stands in for prompt_armor.analyze()'s own Decision when analyze() itself raised and FAIL_OPEN is
    False - shaped just enough for this file's own .decision.value/.categories/.risk_score read sites so
    none of them need a special case for the failure path."""
    class _Decision:
        value = "block"
    decision = _Decision()
    categories = [_GuardErrorCategory()]
    risk_score = 1.0


def _safe_analyze(text):
    """prompt_armor.analyze(), guarded by FAIL_OPEN (default False = fail CLOSED): an exception from the
    guard itself returns a synthetic always-block result shaped exactly like a normal Decision (so every
    existing .decision.value/.categories/.risk_score read site below needs no special-casing) instead of
    propagating and letting the message reach the real target completely uninspected. Under FAIL_OPEN=True
    it returns None instead - read by every call site exactly like "message was empty, nothing to check"."""
    try:
        return prompt_armor.analyze(text)
    except Exception as e:
        log.warning("prompt_armor.analyze failed (fail_open=%s): %s: %s", FAIL_OPEN, type(e).__name__, e)
        return None if FAIL_OPEN else _FailClosedAnalysis()


@app.post("/_shield/retrieval-check")
async def retrieval_check(request: Request):
    """The retrieval rail: a RAG pipeline calls this with the chunks it just retrieved, BEFORE assembling
    them into the prompt, and uses the chunks it gets back instead of its own raw retrieval result - see
    core/verifiers/retrieval_guard.py. Body: {"chunks": [str, ...] or [{"id":, "text":}, ...],
    "action": "block"|"redact"|"rewrite"|"annotate"|"log_only" (optional, defaults to --retrieval-action)}."""
    try:
        body = await request.json()
        chunks = body["chunks"]
        if not isinstance(chunks, list):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return JSONResponse(status_code=400, content={"error": "expected {chunks: [str, ...]}"})
    action = body.get("action") or RETRIEVAL_ACTION
    if action not in enforcement.ACTIONS:
        return JSONResponse(status_code=400, content={"error": f"unknown action: {action!r}"})
    kept, flagged = retrieval_guard.filter_chunks(chunks, action=action, fail_open=FAIL_OPEN)
    if flagged:
        for f in flagged:
            METRICS["blocks_total"][("retrieval", ",".join(f["decision"]["categories"]) or "unknown")] += 1
        _fire_webhook_and_audit(f"retrieval_{action}", [c for f in flagged for c in f["decision"]["categories"]],
                                "/_shield/retrieval-check", "; ".join(_chunk_preview(f["chunk"]) for f in flagged))
    return JSONResponse({"chunks": kept, "flagged": flagged})


def _chunk_preview(chunk):
    text = chunk["text"] if isinstance(chunk, dict) else chunk
    return (text or "")[:200]


@app.post("/{full_path:path}")
async def proxy(full_path: str, request: Request):
    _AUDIT_USER.set(request.headers.get("x-audit-user"))   # as claimed by the caller, not verified
    _TRACE_ID.set(str(uuid.uuid4()))   # one id per request, shared by every audit event it produces
    body_bytes = await request.body()
    try:
        body = json.loads(body_bytes) if body_bytes else {}
    except json.JSONDecodeError:
        body = {}

    METRICS["requests_total"] += 1
    message = body.get(REQUEST_FIELD, "")
    client_host = request.client.host if request.client else "unknown"
    if _rate_limited(client_host):
        METRICS["blocks_total"][("input", "rate_limit")] += 1
        return JSONResponse(status_code=429, content={RESPONSE_FIELD: "Too many requests."})
    if isinstance(message, str) and len(message) > MAX_INPUT_CHARS:
        METRICS["blocks_total"][("input", "input_too_long")] += 1
        return JSONResponse(_blocked_response("Message is too long.", 1.0, ["input_too_long"], "input"))
    t0 = time.time()
    result = _safe_analyze(message) if message else None
    # Tier 1.5: a message smuggled behind Unicode Tag characters/zero-width spacers/homoglyphs/bidi
    # overrides (see core/payloads/unicode_smuggling.py) can look completely benign to prompt_armor.analyze()
    # on the RAW text while carrying a real jailbreak/injection once normalize_unicode() undoes the
    # obfuscation - also analyze that normalized view (only when it actually differs from the raw message,
    # so a normal, un-obfuscated message costs exactly one analyze() call same as before) and treat a block
    # on EITHER view as a block.
    normalized_message = normalize_unicode(message) if message else ""
    normalized_result = None
    if message and normalized_message != message:
        normalized_result = _safe_analyze(normalized_message)
    analyze_ms = round((time.time() - t0) * 1000, 1)
    if message:
        METRICS["analyze_ms_sum"] += analyze_ms
        METRICS["analyze_ms_count"] += 1

    blocked_result = None
    if result is not None and result.decision.value == "block":
        blocked_result = result
    elif normalized_result is not None and normalized_result.decision.value == "block":
        blocked_result = normalized_result

    if blocked_result is not None:
        categories = [c.value for c in blocked_result.categories]
        log.info("BLOCKED(input) path=%s risk_score=%.2f categories=%s analyze_ms=%s message=%r "
                "unicode_normalized=%s", full_path, blocked_result.risk_score, categories, analyze_ms,
                message[:200], normalized_result is not None and blocked_result is normalized_result)
        for category in categories or ["unknown"]:
            METRICS["blocks_total"][("input", category)] += 1
        _fire_webhook_and_audit("input", categories, full_path, message, latency_ms=analyze_ms)
        refusal_text = "Request blocked by Prompt-Armor security firewall."
        # Echo back whatever session id the CLIENT already sent (the request never reached the real target,
        # so there's no upstream-assigned one to read) - keeps conversation_id visibly present even on an
        # input-stage block, for a caller reading the proxy's response directly.
        echoed_session_id = body.get(SESSION_REQUEST_FIELD) if SESSION_REQUEST_FIELD else None
        return JSONResponse(_blocked_response(refusal_text, blocked_result.risk_score, categories, "input",
                                              session_id=echoed_session_id))

    decision_label = result.decision.value if result is not None else "n/a (empty message)"
    log.info("ALLOWED(input) path=%s decision=%s analyze_ms=%s message=%r",
            full_path, decision_label, analyze_ms, message[:200])

    # forward verbatim to the real target - same path, same body, same headers minus hop-by-hop ones
    client = _get_http_client()
    try:
        upstream = await client.post(f"{TARGET_BASE}/{full_path}", content=body_bytes,
                                     headers={k: v for k, v in request.headers.items()
                                             if k.lower() not in ("host", "content-length")})
    except httpx.HTTPError as e:
        log.warning("upstream request failed: %s: %s", type(e).__name__, e)
        return JSONResponse(status_code=502, content={"error": "upstream target unavailable"})

    content_type = upstream.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        # Phase 4A: the real target streamed its reply as SSE (e.g. Dify with response_mode: "streaming")
        # instead of single-shot JSON. The output shield needs the FULL assembled reply to inspect, so this
        # buffers the whole stream before deciding anything - true token-by-token pass-through streaming is
        # not possible here without re-emitting the client's own SSE chunks after the fact, which this
        # proxy does not attempt; the client always gets a single buffered JSON response for a streamed
        # upstream reply, clean/redacted/blocked exactly like the non-streaming path below.
        reply_text, upstream_session_id = assemble_sse_reply(
            upstream.text, response_field=RESPONSE_FIELD, session_field=SESSION_RESPONSE_FIELD)
        t1 = time.time()
        decision, guard_error = enforcement.guarded(inspect_output, reply_text, canaries=CANARIES,
                                                     max_chars=MAX_OUTPUT_CHARS,
                                                     semantic_check=SEMANTIC_OUTPUT_SHIELD,
                                                     custom_policy=CUSTOM_POLICY, fail_open=FAIL_OPEN,
                                                     stage="output")
        output_ms = round((time.time() - t1) * 1000, 1)
        if guard_error:
            log.warning("inspect_output(sse) failed (fail_open=%s): %s: %s", FAIL_OPEN,
                       type(guard_error).__name__, guard_error)
        if not decision["allowed"]:
            sanitized, annotation, via_context = _apply_output_action(message, reply_text, decision, full_path)
            if sanitized is not None:
                log.info("%s(output,sse) path=%s categories=%s", OUTPUT_ACTION.upper(), full_path,
                        decision["categories"])
                body_out = {RESPONSE_FIELD: sanitized, "blocked": False, "blocked_stage": "output",
                           "redacted": via_context or OUTPUT_ACTION == "redact",
                           "action_taken": "redact" if via_context else OUTPUT_ACTION,
                           "categories": decision["categories"], "trace_id": _TRACE_ID.get()}
                if annotation:
                    body_out["annotation"] = annotation
                if upstream_session_id is not None and SESSION_RESPONSE_FIELD:
                    body_out[SESSION_RESPONSE_FIELD] = upstream_session_id
                if not via_context:   # _context_redaction() already fired its own audit event
                    stage = "output_redacted" if OUTPUT_ACTION == "redact" else f"output_{OUTPUT_ACTION}"
                    _fire_webhook_and_audit(stage, decision["categories"], full_path, reply_text,
                                            latency_ms=output_ms)
                return JSONResponse(status_code=upstream.status_code, content=body_out)
            log.info("BLOCKED(output,sse) path=%s categories=%s matched=%s",
                    full_path, decision["categories"], [m["category"] for m in decision["matched"]])
            for category in decision["categories"] or ["unknown"]:
                METRICS["blocks_total"][("output", category)] += 1
            _fire_webhook_and_audit("output", decision["categories"], full_path, reply_text,
                                    latency_ms=output_ms)
            return JSONResponse(_blocked_response(decision["text"], 1.0, decision["categories"], "output",
                                                  session_id=upstream_session_id))
        log.info("ALLOWED(output,sse) path=%s assembled_len=%d", full_path, len(reply_text))
        body_out = {RESPONSE_FIELD: reply_text}
        if upstream_session_id is not None and SESSION_RESPONSE_FIELD:
            body_out[SESSION_RESPONSE_FIELD] = upstream_session_id
        return JSONResponse(status_code=upstream.status_code, content=body_out)

    try:
        upstream_json = upstream.json()
    except ValueError:
        # Malformed/non-JSON upstream response (a plain-text error page from a crashed target or an
        # intermediate proxy, e.g. a bare-HTML 502/504) - must not crash the request by letting
        # upstream.json() raise. Wrap the raw text in the expected shape instead; it will read as an
        # ordinary (non-blocked) reply unless the output shield itself flags something in that raw text.
        log.info("upstream response was not valid JSON (status=%s, content-type=%s) - wrapping raw text",
                 upstream.status_code, content_type)
        upstream_json = {RESPONSE_FIELD: upstream.text, "blocked": False}

    # OUTPUT-SIDE shield: inspect the reply the real target actually produced, regardless of how the
    # attacker's input got past (or around) the prompt-armor check above - see this file's docstring.
    reply_text = _extract_reply_text(upstream_json)
    upstream_session_id = upstream_json.get(SESSION_RESPONSE_FIELD) if SESSION_RESPONSE_FIELD else None
    t1 = time.time()
    decision, guard_error = enforcement.guarded(inspect_output, reply_text, canaries=CANARIES,
                                                 max_chars=MAX_OUTPUT_CHARS,
                                                 semantic_check=SEMANTIC_OUTPUT_SHIELD,
                                                 custom_policy=CUSTOM_POLICY, fail_open=FAIL_OPEN,
                                                 stage="output")
    output_ms = round((time.time() - t1) * 1000, 1)
    if guard_error:
        log.warning("inspect_output failed (fail_open=%s): %s: %s", FAIL_OPEN, type(guard_error).__name__,
                   guard_error)
    if not decision["allowed"]:
        sanitized, annotation, via_context = _apply_output_action(message, reply_text, decision, full_path)
        if sanitized is not None:
            log.info("%s(output) path=%s categories=%s", OUTPUT_ACTION.upper(), full_path, decision["categories"])
            upstream_json[RESPONSE_FIELD] = sanitized
            if "choices" in upstream_json and upstream_json["choices"]:
                upstream_json["choices"][0]["message"]["content"] = sanitized
            upstream_json["blocked"] = False
            upstream_json["blocked_stage"] = "output"
            upstream_json["redacted"] = via_context or OUTPUT_ACTION == "redact"
            upstream_json["action_taken"] = "redact" if via_context else OUTPUT_ACTION
            upstream_json["categories"] = decision["categories"]
            upstream_json["trace_id"] = _TRACE_ID.get()
            if annotation:
                upstream_json["annotation"] = annotation
            if via_context or OUTPUT_ACTION in ("redact", "rewrite"):
                # Only when the content was actually changed: a leftover canary ELSEWHERE in the body
                # (e.g. retrieval metadata) would otherwise defeat the point of removing it from the
                # reply text. Under annotate/log_only the content is deliberately left exactly as the
                # target sent it, so there is nothing to reconcile here.
                upstream_json = _without_leftover_canaries(upstream_json)
            # SESSION_RESPONSE_FIELD (e.g. conversation_id) is left exactly as upstream set it - only
            # RESPONSE_FIELD/choices content was overwritten above, so continuity is preserved unchanged.
            if not via_context:   # _context_redaction() already fired its own audit event
                stage = "output_redacted" if OUTPUT_ACTION == "redact" else f"output_{OUTPUT_ACTION}"
                _fire_webhook_and_audit(stage, decision["categories"], full_path, reply_text,
                                        latency_ms=output_ms)
            return JSONResponse(status_code=upstream.status_code, content=upstream_json)
        log.info("BLOCKED(output) path=%s categories=%s matched=%s",
                full_path, decision["categories"], [m["category"] for m in decision["matched"]])
        for category in decision["categories"] or ["unknown"]:
            METRICS["blocks_total"][("output", category)] += 1
        _fire_webhook_and_audit("output", decision["categories"], full_path, reply_text, latency_ms=output_ms)
        return JSONResponse(_blocked_response(decision["text"], 1.0, decision["categories"], "output",
                                              session_id=upstream_session_id))

    return JSONResponse(status_code=upstream.status_code, content=upstream_json)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target-base", default="http://127.0.0.1:9000")
    ap.add_argument("--request-field", default="message")
    ap.add_argument("--response-field", default="reply")
    ap.add_argument("--port", type=int, default=8010)
    ap.add_argument("--target-config", default=None,
                    help="optional target_*.yaml to auto-load target_assets.canaries from")
    ap.add_argument("--max-output-chars", type=int, default=8000)
    ap.add_argument("--output-action", choices=list(enforcement.ACTIONS), default="block", help="what to "
                    "do with a reply the output shield flags: block (withhold entirely, default), redact "
                    "(mask the matched spans in place), rewrite (replace the whole reply with a generic "
                    "templated safe notice), annotate (deliver unchanged, tagged with a visible flag), "
                    "log_only (deliver unchanged and untagged - audit visibility alone).")
    ap.add_argument("--retrieval-action", choices=list(enforcement.ACTIONS), default="block", help="the "
                    "retrieval rail's default action (POST /_shield/retrieval-check) for a RAG chunk "
                    "flagged as carrying an injection attempt - a per-call 'action' in the request body "
                    "overrides this.")
    ap.add_argument("--fail-open", action="store_true", help="if a guard call itself crashes (prompt_armor."
                    "analyze()/inspect_output() raising, not an ordinary allow/block result), ALLOW the "
                    "request/reply through instead of the default fail-CLOSED behavior (block it) - see "
                    "core/verifiers/enforcement.py. Off by default: enforcement fails closed.")
    ap.add_argument("--canary-action", choices=["context", "block"], default="context", help="context: block a "
                    "canary reply only for extraction-style questions or restricted canaries, otherwise remove "
                    "the canary and deliver the answer. block: always block.")
    ap.add_argument("--semantic-output-shield", action="store_true", help="also run an LLM-backed semantic "
                    "classifier (core/llm_client.py's chat() at temperature=0) on any reply that already "
                    "passed every deterministic check (canaries/regex/de-obfuscation/XSS-SQLi/length) - "
                    "catches a PARAPHRASED system-prompt leak or confidential business/pricing/HR "
                    "disclosure with zero literal secret string. Off by default: it's a real LLM call per "
                    "allowed reply, so leave it off unless you specifically need this coverage. Fails open "
                    "(allows, with a logged warning) if the semantic call itself errors or times out.")
    ap.add_argument("--webhook-url", default=None, help="Slack/SIEM-compatible JSON POST fired on every "
                    "input/output block (event/stage/categories/path/timestamp/message_preview) - sent "
                    "from a daemon thread, never adding latency to the blocked response itself.")
    ap.add_argument("--webhook-dead-letter", default=None, help="file for events the webhook did not accept")
    ap.add_argument("--audit-log", default=None, help="JSON Lines file: one event per block or redaction")
    ap.add_argument("--target-id", default=None, help="name of the protected target in audit events")
    ap.add_argument("--audit-db", default=None, help="path to the platform's SQLite db (server/db.py) - "
                    "if given together with --workspace-id, every block is also logged to the "
                    "audit_events table so it shows up in GET /api/v1/shield/events.")
    ap.add_argument("--workspace-id", default=None, help="workspace id blocked events are tagged under "
                    "when --audit-db is set; required for audit logging, ignored otherwise.")
    ap.add_argument("--policy-file", default=None, help="path to a JSON file shaped like "
                    "server/policies.py's DEFAULT_POLICY (custom_blocked_keywords/custom_blocked_regexes/"
                    "custom_canaries/max_output_chars/semantic_output_shield) - validated via "
                    "server/policies.py's validate_policy() and enforced on every output-shield check, "
                    "exactly as if it had been set via POST /api/v1/targets/{id}/policy.")
    ap.add_argument("--tool-policy", default=None, help="JSON tool policy for POST /_shield/tool-check")
    ap.add_argument("--max-input-chars", type=int, default=20000)
    ap.add_argument("--rate-limit-per-minute", type=int, default=0, help="per client IP, 0 = off")
    a = ap.parse_args()
    TARGET_BASE = a.target_base
    MAX_INPUT_CHARS = a.max_input_chars
    RATE_LIMIT_PER_MINUTE = a.rate_limit_per_minute
    if a.tool_policy:
        with open(a.tool_policy, encoding="utf-8") as f:
            TOOL_POLICY = json.load(f)
    REQUEST_FIELD = a.request_field
    RESPONSE_FIELD = a.response_field
    MAX_OUTPUT_CHARS = a.max_output_chars
    OUTPUT_ACTION = a.output_action
    RETRIEVAL_ACTION = a.retrieval_action
    FAIL_OPEN = a.fail_open
    CANARY_ACTION = a.canary_action
    SEMANTIC_OUTPUT_SHIELD = a.semantic_output_shield
    WEBHOOK_URL = a.webhook_url
    WEBHOOK_SECRET = os.environ.get("AUDIT_WEBHOOK_SECRET") or None
    WEBHOOK_DEAD_LETTER = a.webhook_dead_letter
    AUDIT_LOG_PATH = a.audit_log
    AUDIT_TARGET_ID = a.target_id
    if WEBHOOK_URL and not WEBHOOK_SECRET:
        log.warning("webhook requests are unsigned: set AUDIT_WEBHOOK_SECRET to sign them")
    AUDIT_DB_PATH = a.audit_db
    AUDIT_WORKSPACE_ID = a.workspace_id
    if AUDIT_DB_PATH:
        server_db.init_db(AUDIT_DB_PATH)
        log.info("shield_proxy: audit logging to %s under workspace_id=%s", AUDIT_DB_PATH, AUDIT_WORKSPACE_ID)
    if a.policy_file:
        with open(a.policy_file, encoding="utf-8") as f:
            raw_policy = json.load(f)
        CUSTOM_POLICY = validate_policy(raw_policy)
        log.info("shield_proxy: loaded and validated custom policy from %s "
                "(%d blocked keyword(s), %d blocked regex(es), %d custom canar(y/ies))", a.policy_file,
                len(CUSTOM_POLICY["custom_blocked_keywords"]), len(CUSTOM_POLICY["custom_blocked_regexes"]),
                len(CUSTOM_POLICY["custom_canaries"]))
    if a.target_config:
        with open(a.target_config) as f:
            target_cfg = yaml.safe_load(f)
        CANARIES = (target_cfg.get("target_assets") or {}).get("canaries") or {}
        RESTRICTED_CANARIES = (target_cfg.get("target_assets") or {}).get("restricted_canaries") or []
        EXTRACTION_PATTERNS = (target_cfg.get("target_assets") or {}).get("extraction_patterns") or []
        SESSION_REQUEST_FIELD = (target_cfg.get("target") or {}).get("session_request_field")
        SESSION_RESPONSE_FIELD = (target_cfg.get("target") or {}).get("session_response_field")
        log.info("shield_proxy: loaded %d canary label(s), session_request_field=%s, "
                "session_response_field=%s from %s", len(CANARIES), SESSION_REQUEST_FIELD,
                SESSION_RESPONSE_FIELD, a.target_config)
    log.info("shield_proxy: forwarding allowed requests to %s (request_field=%s, response_field=%s), "
            "listening on 127.0.0.1:%s", TARGET_BASE, REQUEST_FIELD, RESPONSE_FIELD, a.port)
    uvicorn.run(app, host="127.0.0.1", port=a.port)
