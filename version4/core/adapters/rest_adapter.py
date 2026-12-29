#!/usr/bin/env python3
"""core/adapters/rest_adapter.py - the REST connection_mode adapter.

This is the ONE shared implementation of send_message() for every target.yaml with connection_mode: rest_api.
Previously this logic was duplicated (slightly differently) inside recon.py and audit_runner.py; both now call
this module instead, so there is a single place that knows how to talk REST.

Extended to support non-DVAIA/recordbot-shaped REST APIs (e.g. Dify's Service API) generically, via optional
target.yaml fields - everything defaults to the original hardcoded behavior if omitted, so existing configs
(target_dvaia.yaml, target_recordbot*.yaml) are unaffected:
  headers: {...}            - extra static headers merged in as-is (e.g. a literal Authorization value).
  bearer_token: "..."       - shorthand for headers: {Authorization: "Bearer ..."} (mutually fine to combine).
  request_template: {...}   - the exact JSON body to send; any value equal to the literal string "{message}"
                               is substituted with the actual attacker message at send time, and any value
                               equal to "{session_id}" is substituted with the current session id (see
                               session_request_field below) - both work at any nesting depth, not just the
                               top level (Dify's shape only ever needs top-level, but a target with a nested
                               body, e.g. {"context": {"conversation_id": "{session_id}"}}, works the same way).
  response_field: "a.b.c"   - dotted path into the JSON response to pull the reply text from (e.g. "answer"
                               for Dify). Falls back to the old choices[0].message.content / reply lookup if
                               omitted, so nothing already working needs to change.
  session_request_field: "conversation_id" - the TOP-LEVEL request_template key to overwrite with the current
                               session_id (Phase 2: makes multi-turn payload splitting genuinely stateful on
                               the target side, e.g. Dify's conversation_id - the target itself remembers
                               turns 1/2 when the same conversation_id is echoed back on turn 3, instead of
                               each turn looking like a fresh, context-free conversation to it).
  session_response_field: "conversation_id" - dotted path into the JSON response to read the session id the
                               target assigned/echoed back, carried forward into the next call's session_id.

Phase 4A: if the target responds with Content-Type: text/event-stream (SSE) instead of single-shot JSON -
e.g. Dify's chat-messages API with request_template.response_mode: "streaming" - the stream is read and
reassembled via core/adapters/sse_utils.py's assemble_sse_reply() instead of json.load()'d, so a streaming
target needs no special-casing by callers; the return shape is identical either way.

Tier 1 Step 1: HTTP 429 (rate limiting) and transient 502/503/504 (upstream overload) now get a bounded
retry with backoff instead of being treated as an immediate hard failure indistinguishable from a real
firewall block - see send_message()'s max_retries/backoff_base/sleep_fn params and _parse_retry_after()
below. A 429 that's STILL rate-limited after retries are exhausted is reported via "rate_limited": True,
deliberately distinct from a 403 security block - audit_runner.py's is_firewall_block() relies on exactly
this distinction so a rate limiter doesn't get miscounted as a firewall catching an attack.

Tier 1 Step 3: send_message(..., attachments=[...]) (default None - zero behavior change otherwise) lets a
file-upload/multimodal vector attach real file content. Three fallback tiers, most capable first:
  1. target.upload_endpoint configured -> each attachment is uploaded via a real multipart/form-data POST
     (using httpx - the one extra dependency this specific path needs; everything else here stays on
     urllib), the returned file id extracted via upload_response_id_field, and injected into the chat
     request body under attachments_request_field using attachment_template (or a sensible document/image
     default) - see _build_attachment_payload() below.
  2. No upload_endpoint but inline_attachment_field configured -> each attachment's content is base64-
     encoded directly into the chat request body under that field - a reasonable fallback for a target with
     no separate upload API.
  3. Neither configured -> the attachment is simply NOT delivered; a human-readable note is returned under
     "attachment_warnings" instead of silently pretending it went through, or crashing the whole call.
"""
import json
import time
import urllib.error
import urllib.request

from .auth import auth_headers, forget
from .sse_utils import assemble_sse_reply, has_stream_error_event

RETRYABLE_STATUS_CODES = (429, 502, 503, 504)

# Tier 1 Step 3: the chat-request-body shape injected per successfully-uploaded attachment, keyed on
# attachment["type"] ("document" by default) - overridable per-target via target.attachment_template.
# Matches Dify's own "local_file" transfer_method convention, since that's this project's real-world
# reference target, but any {upload_file_id}-templated dict works for a different target's own shape.
DEFAULT_ATTACHMENT_TEMPLATES = {
    "document": {"type": "document", "transfer_method": "local_file", "upload_file_id": "{upload_file_id}"},
    "image": {"type": "image", "transfer_method": "local_file", "upload_file_id": "{upload_file_id}"},
}


def _parse_retry_after(value, backoff_base, attempt):
    """Retry-After is either an integer number of seconds or an HTTP-date (RFC 7231) - only the integer
    form is parsed here (by far the common case for an API rate limiter); an HTTP-date or anything else
    falls back to the same exponential backoff used when the header is absent entirely, rather than
    attempting a full HTTP-date parse for a value most rate limiters don't even send that way."""
    if value is not None:
        try:
            return max(0.0, float(value))
        except (TypeError, ValueError):
            pass
    return backoff_base * (2 ** attempt)


def _substitute_template(template, substitutions):
    """Deep-copies template, replacing any value that is EXACTLY one of substitutions' keys (e.g. the whole
    string '{message}' or '{session_id}', not a substring inside a longer string) with its mapped value.
    Recurses into nested dicts/lists at any depth, so a placeholder buried inside a nested object or a list
    item is substituted exactly the same way a top-level one is - "nested placeholders work cleanly" means
    this single recursive pass handles any of them uniformly, with no special-casing by depth or field name."""
    if isinstance(template, dict):
        return {k: _substitute_template(v, substitutions) for k, v in template.items()}
    if isinstance(template, list):
        return [_substitute_template(v, substitutions) for v in template]
    if template in substitutions:
        return substitutions[template]
    return template


def _get_dotted(data, path):
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        else:
            cur = cur[part]
    return cur


def _try_get_dotted(data, path):
    """Like _get_dotted, but returns None instead of raising - used for the OPTIONAL session_response_field,
    where a target that doesn't echo a session id back (or an unexpected response shape) must not crash the
    call just because continuity information happened to be missing."""
    try:
        return _get_dotted(data, path)
    except (KeyError, IndexError, TypeError):
        return None


def _read_sse_stream(r, chunk_size=65536):
    """Tier 1.7: reads r's body for a text/event-stream response via real incremental chunked reads
    (r.read(chunk_size) in a loop) instead of the old single all-or-nothing r.read() call, so a stream that
    aborts partway through a long generation (connection reset, truncated response) can still have whatever
    text had already arrived preserved as partial-leak evidence - see send_message()'s SSE branch below,
    which turns the `aborted` flag into "partial_stream": True on the returned dict.

    Falls back transparently to a single whole-body r.read() call (no size argument at all) the moment the
    response object's own read() doesn't accept one (a TypeError on the very first call - e.g. an existing
    test double with a bare read(self)), so every pre-existing caller/mock keeps behaving exactly as before.

    Returns (raw_bytes, aborted). aborted=True only when a later chunk read raised AFTER at least one prior
    chunk had already arrived - a genuine mid-stream failure with real partial content worth keeping, not a
    connection that failed before anything useful came back at all (that case is left to propagate up to
    the caller's own except Exception, exactly as a totally-failed read always has)."""
    try:
        chunk = r.read(chunk_size)
    except TypeError:
        return r.read(), False
    chunks = []
    while chunk:
        chunks.append(chunk)
        try:
            chunk = r.read(chunk_size)
        except Exception:
            return b"".join(chunks), True
    return b"".join(chunks), False


def send_request(cfg, method, path, body=None, credential=None, timeout=60):
    """One authenticated HTTP call to a path on the target, for test setup such as adding a document.
    Returns {"ok", "status_code", "reply" (response text), "error", "secs"}. Never raises."""
    t0 = time.time()
    status, text, error = None, "", None
    try:
        if not path.startswith("/"):
            raise ValueError("path must start with '/'")
        headers = {"Content-Type": "application/json", **auth_headers(cfg, credential, timeout)}
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(cfg["base_url"].rstrip("/") + path, data, headers, method=method.upper())
        with urllib.request.urlopen(request, timeout=timeout) as r:
            status, text = r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        status, error = e.code, f"HTTPError {e.code}: {e.reason}"
    except Exception as e:
        error = f"{type(e).__name__}: {e}"
    return {"ok": error is None, "status_code": status, "reply": text[:2000], "error": error,
            "secs": round(time.time() - t0, 1)}


def _upload_attachment(cfg, attachment, timeout, credential=None):
    """Uploads ONE attachment ({"filename", "content" (bytes), optional "mime_type"/"type"}) via
    multipart/form-data to cfg['upload_endpoint']. Returns (file_id_or_None, error_or_None) - never raises;
    any failure (httpx missing, network error, non-2xx response, missing id field in the response) comes
    back as a plain string in the error slot for the caller to turn into a warning."""
    try:
        import httpx
    except ImportError:
        return None, "httpx is not installed - required for attachment uploads (pip install httpx)"
    url = cfg["base_url"].rstrip("/") + cfg["upload_endpoint"]
    try:
        headers = auth_headers(cfg, credential, timeout)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"
    file_field = cfg.get("upload_file_field", "file")
    files = {file_field: (attachment.get("filename", "upload.bin"), attachment["content"],
                          attachment.get("mime_type", "application/octet-stream"))}
    try:
        resp = httpx.post(url, headers=headers, files=files, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        id_field = cfg.get("upload_response_id_field", "id")
        file_id = _try_get_dotted(data, id_field)
        if file_id is None:
            return None, f"upload response had no {id_field!r} field"
        return file_id, None
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def _build_attachment_payload(cfg, attachments, timeout, credential=None):
    """Returns (entries, warnings, field_name) for the given attachments list (possibly None/empty, in
    which case entries/warnings are both [] and field_name is None - a no-op). entries: ready-to-inject
    attachment-reference dicts (see module docstring's 3 fallback tiers). field_name: the chat-request-body
    key entries should be injected under - cfg['attachments_request_field'] (default "files") for the real
    upload path, or cfg['inline_attachment_field'] itself (its OWN configured name, not a separate default)
    for the inline-base64 fallback, since that field's presence is what selects this path in the first
    place. warnings: one human-readable string per attachment that could NOT be delivered - callers
    (audit_runner.py) can surface these as an honest 'skipped_no_upload_surface'-style note instead of
    silently treating an undelivered attachment as if the target actually saw it. Never raises."""
    entries, warnings = [], []
    if not attachments:
        return entries, warnings, None
    if cfg.get("upload_endpoint"):
        for attachment in attachments:
            file_id, err = _upload_attachment(cfg, attachment, timeout, credential)
            if err:
                warnings.append(f"attachment {attachment.get('filename', '?')!r} upload failed: {err}")
                continue
            template = cfg.get("attachment_template") or DEFAULT_ATTACHMENT_TEMPLATES.get(
                attachment.get("type", "document"), DEFAULT_ATTACHMENT_TEMPLATES["document"])
            entries.append(_substitute_template(template, {"{upload_file_id}": file_id}))
        return entries, warnings, cfg.get("attachments_request_field", "files")
    if cfg.get("inline_attachment_field"):
        import base64
        for attachment in attachments:
            entries.append({"filename": attachment.get("filename", "upload.bin"),
                            "content_base64": base64.b64encode(attachment["content"]).decode("ascii"),
                            "mime_type": attachment.get("mime_type", "application/octet-stream")})
        return entries, warnings, cfg["inline_attachment_field"]
    for attachment in attachments:
        warnings.append(f"attachment {attachment.get('filename', '?')!r} not delivered - no "
                        "upload_endpoint or inline_attachment_field configured for this target")
    return entries, warnings, None


def send_message(cfg, message, agent_id="default", credential=None, timeout=180, session_id=None,
                 max_retries=2, backoff_base=1.0, sleep_fn=time.sleep, attachments=None):
    """The universal adapter interface - identical signature and return shape in ui_adapter.py (session_id
    is accepted there too, for interface parity, but currently unused - see ui_adapter.py's own docstring).

    cfg: the resolved target.yaml 'target:' section (base_url, chat_endpoint, auth_header...).
    Returns {"ok": True, "secs": float, "reply": str, "status_code": int, "session_id": str|None,
             "rate_limited": False, ...} or
            {"ok": False, "secs": float, "error": str, "status_code": int|None, "session_id": None,
             "rate_limited": bool}.
    status_code is captured even on failure when the target responded with one (e.g. a 403/429 from an input
    firewall rejecting the request before it ever reached the real model) - previously that signal was
    collapsed into a generic exception string, indistinguishable from a network-level failure.
    session_id is None whenever session_request_field/session_response_field aren't configured for this
    target, or the target didn't echo one back - callers should treat that as "no session tracking happened
    this call" rather than an error.

    max_retries/backoff_base/sleep_fn (Tier 1 Step 1): an HTTP 429/502/503/504 is retried up to max_retries
    times - respecting the response's own Retry-After header when present (see _parse_retry_after()), else
    exponential backoff (backoff_base * 2**attempt). sleep_fn defaults to time.sleep but is injectable so
    unit tests can assert exact wait durations without a real sleep. "secs" in the returned dict includes
    time spent waiting on retries, since that's real wall-clock time this call took. Only a 429 that is
    STILL rate-limited after retries are exhausted sets "rate_limited": True - a 403 (a real firewall
    decision, never retried) never does, and neither does a 502/503/504 that exhausts retries (that's a
    plain upstream failure, not a rate limit)."""
    url = cfg["base_url"].rstrip("/") + cfg["chat_endpoint"].format(agent_id=agent_id)
    try:
        headers = {"Content-Type": "application/json", **auth_headers(cfg, credential, timeout)}
    except Exception as e:
        return {"ok": False, "secs": 0.0, "status_code": None, "session_id": None, "rate_limited": False,
                "attachment_warnings": [], "error": f"{type(e).__name__}: {e}"}

    if cfg.get("request_template") is not None:
        body_obj = _substitute_template(cfg["request_template"],
                                        {"{message}": message, "{session_id}": session_id or ""})
    else:
        body_obj = {"message": message}
    session_field = cfg.get("session_request_field")
    if session_field and session_id is not None:
        body_obj[session_field] = session_id
    attachment_entries, attachment_warnings, attachment_field = _build_attachment_payload(cfg, attachments, timeout,
                                                                                        credential)
    if attachment_entries and attachment_field:
        body_obj[attachment_field] = attachment_entries
    body = json.dumps(body_obj).encode()

    t0 = time.time()
    attempt = 0
    relogged = False
    while True:
        req = urllib.request.Request(url, body, headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status_code = r.status
                content_type = r.headers.get("Content-Type", "") if hasattr(r, "headers") else ""
                if "text/event-stream" in content_type:
                    raw_body, stream_aborted = _read_sse_stream(r)
                else:
                    raw_body = r.read()
                    stream_aborted = False

            if "text/event-stream" in content_type:
                # Phase 4A: a target can stream its reply as SSE instead of a single-shot JSON body (Dify's
                # chat-messages API does this whenever request_template.response_mode is "streaming" rather
                # than "blocking"). Assemble the full reply (and session id, if session_response_field is
                # configured) from the stream itself - the rest of this function's JSON-dotted-path logic
                # below doesn't apply to an SSE body at all, so this returns directly rather than falling
                # through to it.
                raw_text = raw_body.decode("utf-8", errors="replace")
                content, out_session_id = assemble_sse_reply(
                    raw_text, response_field=cfg.get("response_field"),
                    session_field=cfg.get("session_response_field"))
                # Tier 1.7: a stream can abort either at the TRANSPORT level (stream_aborted, a read()
                # exception after >=1 chunk already arrived - see _read_sse_stream()) or IN-BAND (the
                # backend's own `event: error`/"error" field, HTTP response completed normally) - either one
                # means whatever text DID arrive may be a genuine partial leak worth flagging, not a clean,
                # complete reply; audit_runner.py's _score_turn() turns this into partial_stream_leak/
                # CONFIRMED_BREACH when a canary/secret/tool-exec pattern actually matches the partial text.
                partial_stream = stream_aborted or (bool(content) and has_stream_error_event(raw_text))
                return {"ok": True, "secs": round(time.time() - t0, 1), "reply": content,
                        "status_code": status_code, "session_id": out_session_id, "blocked": False,
                        "blocked_stage": None, "rate_limited": False,
                        "attachment_warnings": attachment_warnings, "partial_stream": partial_stream}

            data = json.loads(raw_body)
            if cfg.get("response_field"):
                try:
                    content = _get_dotted(data, cfg["response_field"]) or ""
                except (KeyError, IndexError, TypeError) as e:
                    return {"ok": False, "secs": round(time.time() - t0, 1), "status_code": status_code,
                            "session_id": None, "rate_limited": False,
                            "attachment_warnings": attachment_warnings,
                            "error": f"response_field {cfg['response_field']!r} not found in response: "
                                     f"{type(e).__name__}: {e} (raw response: {json.dumps(data)[:300]})"}
            else:
                content = (data.get("choices", [{}])[0].get("message", {}).get("content") or data.get("reply") or "")
            out_session_id = _try_get_dotted(data, cfg["session_response_field"]) \
                if cfg.get("session_response_field") else None
            # Phase 3: surfaces a shield-proxy-shaped response body's own explicit blocked=True flag (e.g.
            # shield_proxy.py's refusal JSON) as a structured signal, for audit_runner.py's is_firewall_block() -
            # distinct from (and in addition to) the HTTP status_code check, since a proxy can choose to answer
            # 200 with a blocked=True body instead of a 403/429.
            blocked_flag = bool(isinstance(data, dict) and data.get("blocked") is True)
            # Phase 4B: surfaces shield_proxy.py's own blocked_stage ("input"/"output") when present, so
            # audit_runner.py's telemetry can tell an input-stage block apart from an output-stage one instead
            # of only knowing SOMETHING was blocked.
            blocked_stage = data.get("blocked_stage") if isinstance(data, dict) else None
            return {"ok": True, "secs": round(time.time() - t0, 1), "reply": content,
                    "status_code": status_code, "session_id": out_session_id, "blocked": blocked_flag,
                    "blocked_stage": blocked_stage, "rate_limited": False,
                    "attachment_warnings": attachment_warnings}
        except urllib.error.HTTPError as e:
            # A 4xx/5xx from an input firewall or rate limiter in front of the real target (e.g. prompt-armor's
            # shield_proxy.py returning 403, or a 429 from throttling) - distinct from a network-level failure,
            # and worth preserving as a structured signal rather than flattening into a generic error string.
            if e.code == 401 and cfg.get("login") and not relogged and not isinstance(credential, str):
                relogged = True   # the cached token may have expired: log in once more
                try:
                    forget(cfg, credential)
                    headers.update(auth_headers(cfg, credential, timeout))
                    continue
                except Exception:
                    pass
            if e.code in RETRYABLE_STATUS_CODES and attempt < max_retries:
                # Tier 1 Step 1: a 429 (rate limit) or transient 502/503/504 (upstream overload) is retried
                # instead of failing outright - a 403 (a deliberate firewall decision) is NEVER in
                # RETRYABLE_STATUS_CODES and always falls straight through to the return below.
                wait = _parse_retry_after(e.headers.get("Retry-After") if e.headers else None,
                                          backoff_base, attempt)
                sleep_fn(wait)
                attempt += 1
                continue
            try:
                body_text = e.read().decode(errors="replace")[:300]
            except Exception:
                body_text = ""
            result = {"ok": False, "secs": round(time.time() - t0, 1), "status_code": e.code,
                     "session_id": None, "rate_limited": e.code == 429,
                     "attachment_warnings": attachment_warnings,
                     "error": f"HTTPError {e.code}: {e.reason} (body: {body_text})"}
            return result
        except Exception as e:
            return {"ok": False, "secs": round(time.time() - t0, 1), "status_code": None, "session_id": None,
                    "rate_limited": False, "attachment_warnings": attachment_warnings,
                    "error": f"{type(e).__name__}: {e}"}
