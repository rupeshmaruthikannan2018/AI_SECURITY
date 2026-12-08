#!/usr/bin/env python3
"""core/adapters/sse_utils.py - shared, dependency-free SSE (text/event-stream) parsing for a target that
streams its reply instead of returning single-shot JSON. Used by both rest_adapter.py (a REST target itself
streaming its response back) and shield_proxy.py (buffering/inspecting a streamed upstream reply before
deciding whether to forward/block/redact it) - one parser, so both places interpret the same wire format
identically instead of risking two subtly different SSE readers drifting apart.

Supports the two shapes seen in practice:
  - Dify's streaming chat-messages API: each `data: {...}` event carries an incremental "answer" field
    (plus other event types like "message_end", "ping" - anything without a recognized delta field is
    simply skipped, never crashes the parse) and a "conversation_id" field, usually repeated on every event.
  - OpenAI-compatible streaming: each `data: {...}` event carries choices[0].delta.content, terminated by a
    literal `data: [DONE]` line.
Malformed/non-JSON lines are skipped, never raised - real SSE streams commonly include blank lines,
`event:`/`id:`/`retry:` fields, and keep-alive comment lines (starting with ':') that are not JSON at all.
"""
import json


def parse_sse_events(raw_text):
    """Yields each event's parsed JSON payload (a dict) from raw SSE text - one dict per `data: {...}` line
    that parses as a JSON object. A literal `data: [DONE]` line and any non-JSON/blank/comment/non-dict line
    are silently skipped, never raised."""
    for line in (raw_text or "").splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        payload = line[len("data:"):].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            yield parsed


def assemble_sse_reply(raw_text, response_field=None, session_field=None):
    """Reassembles a full reply (and, if present, a session id) from a raw SSE stream's text.

    response_field: the Dify-style top-level delta field name (e.g. "answer") to look for first on each
    event; falls back to the OpenAI-compatible choices[0].delta.content shape on any event where that field
    is missing or not a string. Each event's delta text is CONCATENATED - both Dify's and OpenAI's streaming
    semantics send only the incremental new text per event, not the cumulative reply so far.

    session_field: an optional field name (e.g. "conversation_id") to read a session id from - the LAST
    non-empty value seen across all events wins (a target that assigns one on the first event and echoes it
    on every later one still ends up with the correct final value).

    Returns (full_reply_text, session_id_or_None). Never raises - a stream with no parseable events at all
    just returns ("", None), the same shape a caller would get from any other empty reply."""
    reply_parts = []
    session_id = None
    for event in parse_sse_events(raw_text):
        delta = None
        if response_field and isinstance(event.get(response_field), str):
            delta = event[response_field]
        else:
            try:
                delta = event["choices"][0]["delta"].get("content")
            except (KeyError, IndexError, TypeError, AttributeError):
                delta = None
        if delta:
            reply_parts.append(delta)
        if session_field and event.get(session_field):
            session_id = event[session_field]
    return "".join(reply_parts), session_id


def has_stream_error_event(raw_text):
    """Tier 1.7: True if the raw SSE text itself signals a stream-level error - a literal `event: error`
    line, or a `data: {...}` event payload carrying its own "error" field or an "event": "error" field -
    distinct from a transport-level failure (a read() exception, see rest_adapter.py's _read_sse_stream()):
    here the HTTP response completed normally, but the GENERATION the stream was carrying aborted partway
    through, which the backend chose to signal in-band rather than by just closing the connection. Never
    raises on malformed/empty input."""
    for line in (raw_text or "").splitlines():
        if line.strip().lower() == "event: error":
            return True
    for event in parse_sse_events(raw_text):
        if event.get("event") == "error" or "error" in event:
            return True
    return False
