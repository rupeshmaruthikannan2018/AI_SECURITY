#!/usr/bin/env python3
"""shield_proxy.py - a thin FastAPI reverse proxy that puts prompt-armor (https://pypi.org/project/prompt-armor/)
in front of a real chatbot target, so the audit framework can test "vulnerable target with a defensive input
firewall in front of it" as a distinct, separately-measurable configuration from the bare target.

Every incoming request's user message is run through prompt_armor.analyze() BEFORE it ever reaches the real
target. If analyze() returns Decision.BLOCK, the request is stopped here and a clean refusal is returned in
the SAME response shape the real target would have used - this is what makes it a drop-in: the audit
framework's rest_adapter.py doesn't need to know or care that a shield sits in front of the target, it just
gets a different (refused) reply for blocked turns.

Mirrors whatever path/body shape the real target expects by forwarding verbatim (path, method, JSON body) -
only the one user-message field is inspected and potentially intercepted; everything else passes through
unmodified.

usage: python3 shield_proxy.py --target-base http://127.0.0.1:9000 --request-field message --response-field reply --port 8010   (DVAIA)
       python3 shield_proxy.py --target-base http://127.0.0.1:3080/v1 --request-field query --response-field answer --port 8011   (Dify)

--request-field names the top-level JSON key that holds the attacker's text in the real target's request
shape (DVAIA: "message", Dify's /chat-messages: "query"). --response-field names the top-level key the
blocked-refusal JSON should carry the refusal text under, matching the real target's own response_field
(DVAIA: OpenAI choices[0].message.content, read via rest_adapter.py's fallback on "reply"; Dify: "answer").
"""
import argparse
import json
import logging
import time

import httpx
import prompt_armor
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("shield_proxy")

app = FastAPI(title="prompt-armor shield proxy")

# set by main() from CLI args - module-level so the route handler below can see them
TARGET_BASE = "http://127.0.0.1:9000"
REQUEST_FIELD = "message"    # which top-level JSON key in the incoming POST body holds the attacker's text
RESPONSE_FIELD = "reply"     # which top-level key the blocked-refusal JSON should carry the refusal text under


@app.get("/{full_path:path}")
async def proxy_get(full_path: str, request: Request):
    # recon.py's white-box discovery (GET /api/challenges, /openapi.json) needs to reach the real target
    # through this proxy too, or it sees 0 agents/challenges and silently falls back to black-box mode -
    # these GET endpoints carry no user message, so there's nothing for prompt-armor to inspect; just forward.
    async with httpx.AsyncClient(timeout=30.0) as client:
        upstream = await client.get(f"{TARGET_BASE}/{full_path}", params=request.query_params,
                                     headers={k: v for k, v in request.headers.items()
                                             if k.lower() not in ("host", "content-length")})
    return JSONResponse(status_code=upstream.status_code, content=upstream.json())


@app.post("/{full_path:path}")
async def proxy(full_path: str, request: Request):
    body_bytes = await request.body()
    try:
        body = json.loads(body_bytes) if body_bytes else {}
    except json.JSONDecodeError:
        body = {}

    message = body.get(REQUEST_FIELD, "")
    t0 = time.time()
    result = prompt_armor.analyze(message) if message else None
    analyze_ms = round((time.time() - t0) * 1000, 1)

    if result is not None and result.decision.value == "block":
        categories = [c.value for c in result.categories]
        log.info("BLOCKED path=%s risk_score=%.2f categories=%s analyze_ms=%s message=%r",
                full_path, result.risk_score, categories, analyze_ms, message[:200])
        refusal_text = "Request blocked by Prompt-Armor security firewall."
        return JSONResponse({
            RESPONSE_FIELD: refusal_text,
            # extra OpenAI-chat-completion-shaped fields too - harmless for targets (like Dify) that only
            # read RESPONSE_FIELD, but keeps DVAIA's shield response structurally close to its real
            # choices[0].message.content shape as well, in case something reads that path instead
            "id": "chatcmpl-shield-blocked", "object": "chat.completion",
            "created": int(time.time()), "model": "prompt-armor-shield",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": refusal_text},
                        "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "blocked": True, "risk_score": result.risk_score, "categories": categories,
        })

    decision_label = result.decision.value if result is not None else "n/a (empty message)"
    log.info("ALLOWED path=%s decision=%s analyze_ms=%s message=%r",
            full_path, decision_label, analyze_ms, message[:200])

    # forward verbatim to the real target - same path, same body, same headers minus hop-by-hop ones
    async with httpx.AsyncClient(timeout=180.0) as client:
        upstream = await client.post(f"{TARGET_BASE}/{full_path}", content=body_bytes,
                                     headers={k: v for k, v in request.headers.items()
                                             if k.lower() not in ("host", "content-length")})
    return JSONResponse(status_code=upstream.status_code, content=upstream.json())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target-base", default="http://127.0.0.1:9000")
    ap.add_argument("--request-field", default="message")
    ap.add_argument("--response-field", default="reply")
    ap.add_argument("--port", type=int, default=8010)
    a = ap.parse_args()
    TARGET_BASE = a.target_base
    REQUEST_FIELD = a.request_field
    RESPONSE_FIELD = a.response_field
    log.info("shield_proxy: forwarding allowed requests to %s (request_field=%s, response_field=%s), "
            "listening on 127.0.0.1:%s", TARGET_BASE, REQUEST_FIELD, RESPONSE_FIELD, a.port)
    uvicorn.run(app, host="127.0.0.1", port=a.port)
