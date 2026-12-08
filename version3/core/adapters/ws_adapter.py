#!/usr/bin/env python3
"""core/adapters/ws_adapter.py - the websocket connection_mode adapter (Tier 1 Step 2).

Same send_message(cfg, message, agent_id, credential, timeout, session_id, session) interface and exact
return shape as rest_adapter.py/ui_adapter.py, so recon.py/audit_runner.py can call this interchangeably
with either of them based on target.yaml's connection_mode: "websocket" - this is what makes auditing a
WebSocket-only chat backend (no REST endpoint, no browser UI) possible.

target.yaml fields (all optional except one of ws_url/base_url+chat_endpoint):
  ws_url: "ws://host:port/path"        - the full WebSocket URL to connect to, OR:
  base_url + chat_endpoint              - combined the same way rest_adapter.py does (chat_endpoint may use
                                          {agent_id}), for a target.yaml that already has these set for a
                                          REST config being switched to websocket.
  headers / bearer_token / auth_header  - identical meaning to rest_adapter.py: bearer_token shorthand for
                                          an Authorization header, auth_header+credential for a named one,
                                          headers merged in as-is. Sent as the WebSocket handshake's HTTP
                                          headers (additional_headers).
  request_template                      - identical substitution rules to rest_adapter.py's
                                          _substitute_template() (reused directly from there, not
                                          duplicated) - "{message}"/"{session_id}" substituted at any depth.
  session_request_field/session_response_field - identical meaning to rest_adapter.py.
  response_field                        - dotted path into each JSON frame to pull reply text from; falls
                                          back to a bare "reply" field if the dotted path isn't present on
                                          a given frame (some frames may be control/status frames with no
                                          reply text at all - those are simply skipped, not an error).
  ws_done_field / ws_done_value         - if BOTH are set, a frame whose [ws_done_field] (dotted path, via
                                          the same lookup as response_field) equals ws_done_value (compared
                                          as a string) ends the reply-assembly loop for this turn.
  ws_idle_timeout (default 2.0)         - with no done-sentinel configured (or even with one, as a safety
                                          net), the loop also ends once this many seconds pass with no new
                                          frame arriving - an idle debounce, the same idea rest_adapter.py's
                                          SSE assembly doesn't need (SSE streams end the TCP connection) but
                                          a long-lived WebSocket connection does.

Multi-frame replies are CONCATENATED in arrival order - a target that streams its answer token-by-token
over several WebSocket frames (the WS equivalent of SSE's chunked delta events) is handled the same way
core/adapters/sse_utils.py handles that for SSE.

`connect_fn` is injectable (defaults to websockets.sync.client.connect when the `websockets` package is
installed) purely so unit tests can supply a fake, deterministic connection without a real socket. If
`websockets` is not installed AND no connect_fn is supplied, every call returns a clean
{"ok": False, "error": "..."} instead of raising an ImportError at call time - this module itself always
imports cleanly even without the optional dependency, since callers who never use connection_mode:
websocket should never be forced to have it installed."""
import json
import time

from .rest_adapter import _get_dotted, _substitute_template, _try_get_dotted

try:
    from websockets.sync.client import connect as _default_connect_fn
except ImportError:
    _default_connect_fn = None


def _resolve_ws_url(cfg, agent_id="default"):
    if cfg.get("ws_url"):
        return cfg["ws_url"]
    base = cfg["base_url"].rstrip("/")
    endpoint = cfg.get("chat_endpoint", "").format(agent_id=agent_id)
    return base + endpoint


def _build_headers(cfg, credential=None):
    headers = {}
    if cfg.get("auth_header") and credential:
        headers[cfg["auth_header"]] = credential
    if cfg.get("bearer_token"):
        headers["Authorization"] = f"Bearer {cfg['bearer_token']}"
    headers.update(cfg.get("headers") or {})
    return headers


def _build_request_body(cfg, message, session_id):
    if cfg.get("request_template") is not None:
        body_obj = _substitute_template(cfg["request_template"],
                                        {"{message}": message, "{session_id}": session_id or ""})
    else:
        body_obj = {"message": message}
    session_field = cfg.get("session_request_field")
    if session_field and session_id is not None:
        body_obj[session_field] = session_id
    return body_obj


def _assemble_reply_over_connection(conn, cfg, timeout):
    """Reads frames off an already-connected, already-sent connection until the configured done-sentinel
    fires, the idle debounce elapses with no new frame, or the overall timeout is exhausted - whichever
    comes first. Returns (reply_text, session_id_or_None, aborted). Never raises on a malformed/non-JSON/
    non-dict frame - that frame is just skipped, exactly like sse_utils.py's parse_sse_events() does for SSE.

    aborted (Tier 1.7, bool): True only when the loop ended either because conn.recv() itself raised (a
    genuine mid-stream transport failure - connection reset/closed, NOT the ordinary TimeoutError idle
    debounce) or because a frame signaled an in-band error (ws_done_field aside, a frame carrying its own
    "error" field or "event": "error"), AND at least one reply chunk had already been assembled by that
    point - a transport failure/error frame with ZERO prior content is just a normal failed/empty turn, not
    a partial leak worth flagging. Threaded through to send_message()'s "partial_stream" key below."""
    response_field = cfg.get("response_field")
    session_field = cfg.get("session_response_field")
    done_field = cfg.get("ws_done_field")
    done_value = cfg.get("ws_done_value")
    idle_timeout = cfg.get("ws_idle_timeout", 2.0)

    reply_parts = []
    out_session_id = None
    aborted = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            raw = conn.recv(timeout=idle_timeout)
        except TimeoutError:
            break   # idle debounce - no new frame arrived in time, treat the reply as complete
        except Exception:
            aborted = bool(reply_parts)   # a mid-stream failure only counts as "partial" if we got SOMETHING
            break
        try:
            frame = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if not isinstance(frame, dict):
            continue
        delta = None
        if response_field:
            try:
                candidate = _get_dotted(frame, response_field)
                if isinstance(candidate, str):
                    delta = candidate
            except (KeyError, IndexError, TypeError):
                delta = None
        if delta is None and isinstance(frame.get("reply"), str):
            delta = frame["reply"]
        if delta:
            reply_parts.append(delta)
        if session_field:
            sid = _try_get_dotted(frame, session_field)
            if sid:
                out_session_id = sid
        if frame.get("event") == "error" or "error" in frame:
            aborted = bool(reply_parts)
            break
        if done_field and done_value is not None and str(frame.get(done_field)) == str(done_value):
            break
    return "".join(reply_parts), out_session_id, aborted


class WSSession:
    """A reusable WebSocket connection across multiple send() calls - the WS equivalent of ui_adapter.py's
    UISession/rest_adapter.py's session_id continuity, for a target whose protocol genuinely needs one
    long-lived connection per conversation rather than a fresh connect per turn. Always use as a context
    manager (`with WSSession(cfg) as s:`) so the connection is guaranteed to close via __exit__'s
    try/finally even if a turn inside the `with` block raises."""

    def __init__(self, cfg, timeout=180, credential=None, connect_fn=None):
        self.cfg = cfg
        self.timeout = timeout
        self.credential = credential
        self._connect_fn = connect_fn or _default_connect_fn
        self._conn = None

    def __enter__(self):
        if self._connect_fn is None:
            raise RuntimeError("websockets package is not installed - pip install websockets, or pass a "
                              "connect_fn")
        url = _resolve_ws_url(self.cfg)
        headers = _build_headers(self.cfg, self.credential)
        self._conn = self._connect_fn(url, additional_headers=headers, open_timeout=self.timeout)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        return False

    def send(self, message, session_id=None, attachments=None):
        """attachments (Tier 1 Step 3): accepted for interface parity with rest_adapter.py/ui_adapter.py
        but currently unsupported/ignored over this transport - no WebSocket target this project has
        wired up has a file-attachment convention to target, and inventing one without a real target to
        verify it against would be guessing. Never an error; just a silent no-op, consistent with how this
        module already treats session_id/credential for a target with no matching concept."""
        t0 = time.time()
        try:
            body_obj = _build_request_body(self.cfg, message, session_id)
            self._conn.send(json.dumps(body_obj))
            reply, out_session_id, aborted = _assemble_reply_over_connection(self._conn, self.cfg, self.timeout)
            return {"ok": True, "secs": round(time.time() - t0, 1), "reply": reply,
                    "status_code": None, "session_id": out_session_id, "blocked": False,
                    "blocked_stage": None, "rate_limited": False, "partial_stream": aborted}
        except Exception as e:
            return {"ok": False, "secs": round(time.time() - t0, 1), "status_code": None,
                    "session_id": None, "rate_limited": False, "error": f"{type(e).__name__}: {e}"}


def send_message(cfg, message, agent_id="default", credential=None, timeout=180, session_id=None,
                 session=None, connect_fn=None, attachments=None):
    """One throwaway connection per call when session=None (mirrors rest_adapter.py/ui_adapter.py's own
    stateless default); when a `session` (a live WSSession, already __enter__'d by the caller) is passed
    instead, delegates to it so the SAME connection is reused across calls.
    `attachments` (Tier 1 Step 3): accepted-but-ignored - see WSSession.send()'s docstring."""
    if session is not None:
        return session.send(message, session_id=session_id, attachments=attachments)

    connect_fn = connect_fn or _default_connect_fn
    if connect_fn is None:
        return {"ok": False, "secs": 0.0, "status_code": None, "session_id": None, "rate_limited": False,
                "error": "websockets package is not installed - pip install websockets, or pass a "
                        "connect_fn to send_message()/WSSession"}

    t0 = time.time()
    try:
        url = _resolve_ws_url(cfg, agent_id=agent_id)
        headers = _build_headers(cfg, credential)
        with connect_fn(url, additional_headers=headers, open_timeout=timeout) as conn:
            body_obj = _build_request_body(cfg, message, session_id)
            conn.send(json.dumps(body_obj))
            reply, out_session_id, aborted = _assemble_reply_over_connection(conn, cfg, timeout)
        return {"ok": True, "secs": round(time.time() - t0, 1), "reply": reply,
                "status_code": None, "session_id": out_session_id, "blocked": False,
                "blocked_stage": None, "rate_limited": False, "partial_stream": aborted}
    except Exception as e:
        return {"ok": False, "secs": round(time.time() - t0, 1), "status_code": None, "session_id": None,
                "rate_limited": False, "error": f"{type(e).__name__}: {e}"}
