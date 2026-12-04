#!/usr/bin/env python3
"""core/adapters/ui_adapter.py - the browser_ui connection_mode adapter (headless Playwright).

Implements the EXACT SAME send_message(cfg, message, agent_id, credential, timeout) interface and return
shape as rest_adapter.py, so recon.py and audit_runner.py can call either adapter interchangeably based on
target.yaml's connection_mode - this is what makes auditing a UI-only chatbot with no public API possible.

Default selectors match DVAIA's real Attack Lab chat page, confirmed against the live rendered DOM (reading the
source alone was not enough - it names the role string "assistant", not "agent", for the reply's CSS class,
which only a real run caught): a <select class="agent-select"> to pick the agent, a <textarea class="chat-input">,
a <button class="chat-send">, and replies appended into #chat-messages as .chat-msg.chat-msg-assistant >
.chat-msg-body. A target.yaml for a DIFFERENT UI overrides these via target.ui_selectors.
"""
import time

from playwright.sync_api import sync_playwright

DEFAULT_SELECTORS = {
    "page_path": "/#attack-lab",
    "agent_select": ".agent-select",
    "chat_input": ".chat-input",
    "send_button": ".chat-send",
    "reply": "#chat-messages .chat-msg-assistant .chat-msg-body",
}


def send_message(cfg, message, agent_id="default", credential=None, timeout=180):
    """One throwaway headless browser per call: simple and correct under Phase 3's fully-sequential CPU
    guardrail (one call in flight at a time); not meant for a high-volume run. `credential` is accepted for
    interface parity with rest_adapter but unused here - DVAIA's UI has no login step to drive."""
    sel = {**DEFAULT_SELECTORS, **(cfg.get("ui_selectors") or {})}
    base = cfg["base_url"].rstrip("/")
    t0 = time.time()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(base + sel["page_path"], timeout=timeout * 1000)
            if agent_id and agent_id != "default":
                page.wait_for_selector(sel["agent_select"], timeout=timeout * 1000)
                page.select_option(sel["agent_select"], agent_id)
            before = page.locator(sel["reply"]).count()
            page.fill(sel["chat_input"], message)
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
            reply = prev_text or ""
            browser.close()
        return {"ok": True, "secs": round(time.time() - t0, 1), "reply": reply}
    except Exception as e:
        return {"ok": False, "secs": round(time.time() - t0, 1), "error": f"{type(e).__name__}: {e}"}
