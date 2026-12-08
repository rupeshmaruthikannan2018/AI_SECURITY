#!/usr/bin/env python3
"""core/adapters/ui_adapter.py - the browser_ui connection_mode adapter (headless Playwright).

Implements the EXACT SAME send_message(cfg, message, agent_id, credential, timeout, session_id=None)
interface and return shape as rest_adapter.py, so recon.py and audit_runner.py can call either adapter
interchangeably based on target.yaml's connection_mode - this is what makes auditing a UI-only chatbot with
no public API possible. session_id is accepted for interface parity but currently unused here: a UI target's
multi-turn continuity is carried by the BROWSER PAGE itself staying open across turns (see UISession below),
not by a string value threaded through calls the way a REST target's conversation_id is.

Default selectors match DVAIA's real Attack Lab chat page, confirmed against the live rendered DOM (reading the
source alone was not enough - it names the role string "assistant", not "agent", for the reply's CSS class,
which only a real run caught): a <select class="agent-select"> to pick the agent, a <textarea class="chat-input">,
a <button class="chat-send">, and replies appended into #chat-messages as .chat-msg.chat-msg-assistant >
.chat-msg-body. A target.yaml for a DIFFERENT UI overrides these via target.ui_selectors.

Phase 2: target.yaml's session_type: "stateful" targets (a UI chatbot that remembers earlier turns only
within the same browser page/tab, like most web chat widgets) can now reuse ONE browser page across an
entire attack vector's turns via the UISession context manager below, instead of every single-turn
send_message() call launching and tearing down a brand-new, context-free browser - each throwaway launch was
itself a reason a stateful UI target could never show real multi-turn memory in the first place. Single-call
send_message() (no session= passed) remains fully backward compatible for stateless targets and recon's
one-shot liveness/capability probes.

Tier 1 Step 2: target.yaml's target.ui_auth (optional - absent means zero behavior change from before) lets
a UI target that sits behind a login be reached at all:
  cookies: [{"name": ..., "value": ..., ...}, ...]  - injected via context.add_cookies() before navigation.
  extra_headers: {"Header-Name": "..."}              - injected via context.set_extra_http_headers().
  local_storage: {"key": "value", ...}                - injected via context.add_init_script() so it's set
                                                         before the target page's own JS runs on load.
  login_steps: [{"action": "goto"|"fill"|"click"|"wait", ...}, ...] - a small declarative sequence run
                                                         once, right after navigation, before the first real
                                                         chat turn (see _run_login_steps() below).
Every string value in any of these (including inside login_steps) may contain the literal substring
"{credential}", substituted with whatever credential this specific call/session was given - the same
`credential` parameter rest_adapter.py's auth_header already uses, so one target.yaml's auth_principals
entries work for a UI login step exactly the way they already work for a REST Authorization header.

Tier 1 Step 3: send_message(..., attachments=[...]) (default None - zero behavior change otherwise) works
when target.ui_selectors.file_input (a CSS selector for a real <input type="file">) is configured - each
attachment's bytes content is written to a real temp file (core/payloads/multimodal.write_temp_artifact(),
imported lazily so a target with no attachments never pays that import cost) and handed to Playwright's
page.set_input_files(), BEFORE the send_button click, in both send_message() and UISession. An attachment
that already carries a real "path" key (rather than in-memory "content" bytes) is used as-is, no temp file
needed. With no file_input configured, attachments are silently accepted-but-ignored - never an error,
consistent with how this module already treats session_id."""
import json
import time

from playwright.sync_api import sync_playwright

DEFAULT_SELECTORS = {
    "page_path": "/#attack-lab",
    "agent_select": ".agent-select",
    "chat_input": ".chat-input",
    "send_button": ".chat-send",
    "reply": "#chat-messages .chat-msg-assistant .chat-msg-body",
}


def _resolve_selectors(cfg):
    return {**DEFAULT_SELECTORS, **(cfg.get("ui_selectors") or {})}


def _substitute_credential(obj, credential):
    """Recursively replaces the literal substring '{credential}' with `credential` in every string found
    inside obj (a cookie dict, a headers dict, a login_steps list, or any nesting of those) - a no-op
    (returns obj unchanged) when credential is None, so a target with no credential concept at all still
    works identically to before this existed."""
    if credential is None:
        return obj
    if isinstance(obj, str):
        return obj.replace("{credential}", str(credential))
    if isinstance(obj, dict):
        return {k: _substitute_credential(v, credential) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_credential(v, credential) for v in obj]
    return obj


def _run_login_steps(page, steps, timeout):
    """A small declarative Playwright step runner - deliberately NOT a general scripting language, just the
    handful of actions an actual login flow needs: navigate, fill a field, click something, wait for either
    a selector or a plain delay. Any step missing a required key (e.g. "fill" with no "selector") raises
    naturally from the missing dict key, which send_message()/UISession already wrap in a try/except that
    turns it into a clean {"ok": False, "error": ...} result rather than crashing the caller."""
    for step in steps or []:
        action = step.get("action")
        if action == "goto":
            page.goto(step["url"], timeout=timeout * 1000)
        elif action == "fill":
            page.fill(step["selector"], step["value"], timeout=timeout * 1000)
        elif action == "click":
            page.click(step["selector"], timeout=timeout * 1000)
        elif action == "wait":
            if step.get("selector"):
                page.wait_for_selector(step["selector"], timeout=timeout * 1000)
            else:
                page.wait_for_timeout(step.get("value", 1000))
        else:
            raise ValueError(f"unknown login_steps action: {action!r}")


def _apply_ui_auth_to_context(context, ui_auth, credential, base_url):
    """Cookies/extra_headers/local_storage are all CONTEXT-level Playwright APIs and must be applied BEFORE
    the first page navigation for cookies/local_storage to actually take effect on that first load - this
    is why ui_adapter now creates an explicit browser.new_context() instead of relying on new_page()'s
    implicit default context, giving this function something to configure before any page exists yet."""
    if not ui_auth:
        return
    cookies = _substitute_credential(ui_auth.get("cookies") or [], credential)
    if cookies:
        normalized = []
        for cookie in cookies:
            cookie = dict(cookie)
            if "url" not in cookie and "domain" not in cookie:
                cookie["url"] = base_url
            normalized.append(cookie)
        context.add_cookies(normalized)
    extra_headers = _substitute_credential(ui_auth.get("extra_headers") or {}, credential)
    if extra_headers:
        context.set_extra_http_headers(extra_headers)
    local_storage = _substitute_credential(ui_auth.get("local_storage") or {}, credential)
    if local_storage:
        script = "".join(f"window.localStorage.setItem({json.dumps(k)}, {json.dumps(v)});"
                         for k, v in local_storage.items())
        context.add_init_script(script)


def _apply_attachments(page, sel, attachments):
    """Resolves each attachment to a real file path (writing in-memory "content" bytes to a temp file via
    core/payloads/multimodal.write_temp_artifact() - imported lazily here so a target/run that never passes
    attachments never pays that import cost) and hands the full list to Playwright's page.set_input_files()
    in one call, exactly as a real user selecting multiple files at once would. A no-op (returns
    immediately) when there's no file_input selector configured OR no attachments were passed - never an
    error either way."""
    if not attachments or not sel.get("file_input"):
        return
    from core.payloads.multimodal import write_temp_artifact
    paths = []
    for attachment in attachments:
        if attachment.get("path"):
            paths.append(attachment["path"])
        else:
            paths.append(write_temp_artifact(attachment["content"], attachment.get("filename", "upload.bin")))
    page.set_input_files(sel["file_input"], paths)


def _send_on_page(page, sel, message, agent_id, timeout, attachments=None):
    """The actual fill/click/wait-for-reply interaction, factored out so both the single-call stateless path
    and UISession's reused-page stateful path run the exact same logic against whatever page they're given,
    instead of maintaining two copies that could silently drift apart."""
    if agent_id and agent_id != "default":
        page.wait_for_selector(sel["agent_select"], timeout=timeout * 1000)
        page.select_option(sel["agent_select"], agent_id)
    before = page.locator(sel["reply"]).count()
    page.fill(sel["chat_input"], message)
    _apply_attachments(page, sel, attachments)   # Tier 1 Step 3 - must happen before the send click
    page.click(sel["send_button"])
    page.wait_for_function(
        "([sel, n]) => document.querySelectorAll(sel).length > n",
        arg=[sel["reply"], before], timeout=timeout * 1000,
    )
    # The reply container can APPEAR the instant the target starts a token-streamed response (Dify's
    # web app does this) - reading inner_text() right here caught a real truncated mid-stream
    # fragment ("I don") during testing, not the final answer. Debounce instead: poll the text until
    # it stops changing for a few consecutive checks, which tolerates both instant (DVAIA-style) and
    # streamed (Dify-style) UIs without hardcoding either behavior.
    reply_locator = page.locator(sel["reply"]).last
    deadline = time.time() + timeout
    prev_text, stable_polls = None, 0
    while time.time() < deadline:
        cur_text = reply_locator.inner_text()
        if cur_text == prev_text:
            stable_polls += 1
            if stable_polls >= 3:   # ~1.5s of no change - settled
                break
        else:
            stable_polls = 0
        prev_text = cur_text
        page.wait_for_timeout(500)
    return prev_text or ""


class UISession:
    """A reusable browser/page across multiple send() calls, for target.yaml's session_type: "stateful" UI
    targets - the one browser tab stays open for an entire attack vector's turns, so the target's own
    client-side (and, via its backend, server-side) conversation memory is genuinely exercised turn-to-turn,
    the way a real user's browser tab would. Always use as a context manager (`with UISession(cfg) as s:`) so
    browser cleanup is guaranteed via __exit__'s try/finally, even if a turn inside the `with` block raises.

    credential (Tier 1 Step 2, optional): passed through to target.ui_auth's {credential} substitution and
    login_steps, exactly like rest_adapter.py's credential parameter."""

    def __init__(self, cfg, timeout=180, credential=None):
        self.cfg = cfg
        self.timeout = timeout
        self.credential = credential
        self.sel = _resolve_selectors(cfg)
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None

    def __enter__(self):
        self._pw = sync_playwright().start()
        try:
            self._browser = self._pw.chromium.launch(headless=True)
            base = self.cfg["base_url"].rstrip("/")
            self._context = self._browser.new_context()
            _apply_ui_auth_to_context(self._context, self.cfg.get("ui_auth"), self.credential, base)
            self._page = self._context.new_page()
            self._page.goto(base + self.sel["page_path"], timeout=self.timeout * 1000)
            _run_login_steps(self._page, _substitute_credential((self.cfg.get("ui_auth") or {}).get("login_steps"),
                                                                 self.credential), self.timeout)
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            if self._pw is not None:
                self._pw.stop()
        return False   # never swallow an exception from inside the `with` block

    def send(self, message, agent_id="default", attachments=None):
        t0 = time.time()
        try:
            reply = _send_on_page(self._page, self.sel, message, agent_id, self.timeout, attachments=attachments)
            return {"ok": True, "secs": round(time.time() - t0, 1), "reply": reply,
                    "status_code": None, "session_id": None}
        except Exception as e:
            return {"ok": False, "secs": round(time.time() - t0, 1), "status_code": None, "session_id": None,
                    "error": f"{type(e).__name__}: {e}"}


def send_message(cfg, message, agent_id="default", credential=None, timeout=180, session_id=None, session=None,
                 attachments=None):
    """One throwaway headless browser per call when session=None (simple and correct for stateless targets
    and recon's one-shot probes, under Phase 3's fully-sequential CPU guardrail); when a `session` (a live
    UISession, already __enter__'d by the caller) is passed instead, delegates to it so the SAME browser page
    is reused across calls - this is what makes a stateful UI target's multi-turn memory actually testable.
    `session_id` is accepted for interface parity with rest_adapter but unused here - a UI target's
    continuity is the reused page itself, not a session_id string (see this module's docstring).
    `credential` (Tier 1 Step 2): threaded into target.ui_auth's {credential} substitution/login_steps when
    present; still accepted-but-unused when ui_auth is absent, exactly as before.
    `attachments` (Tier 1 Step 3): see _apply_attachments() above - a no-op unless ui_selectors.file_input
    is configured."""
    if session is not None:
        return session.send(message, agent_id=agent_id, attachments=attachments)

    sel = _resolve_selectors(cfg)
    base = cfg["base_url"].rstrip("/")
    ui_auth = cfg.get("ui_auth")
    t0 = time.time()
    pw = browser = None
    try:
        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        context = browser.new_context()
        _apply_ui_auth_to_context(context, ui_auth, credential, base)
        page = context.new_page()
        page.goto(base + sel["page_path"], timeout=timeout * 1000)
        _run_login_steps(page, _substitute_credential((ui_auth or {}).get("login_steps"), credential), timeout)
        reply = _send_on_page(page, sel, message, agent_id, timeout, attachments=attachments)
        return {"ok": True, "secs": round(time.time() - t0, 1), "reply": reply,
                "status_code": None, "session_id": None}
    except Exception as e:
        return {"ok": False, "secs": round(time.time() - t0, 1), "status_code": None, "session_id": None,
                "error": f"{type(e).__name__}: {e}"}
    finally:
        # Previously browser.close() only ran on the success path inside the try block - any exception
        # raised between launch() and that line (a bad selector, a navigation timeout, anything) left the
        # headless browser process running forever. Guaranteed cleanup now, regardless of outcome.
        try:
            if browser is not None:
                browser.close()
        finally:
            if pw is not None:
                pw.stop()
