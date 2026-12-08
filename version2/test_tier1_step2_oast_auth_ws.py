#!/usr/bin/env python3
"""Unit tests for the Core Detection & Attack Upgrade, Tier 1 Step 2:
  1. Out-of-Band (OAST) Callback Listener (--oast).
  2. Authenticated browser_ui support (cookies, headers, localStorage, login_steps) in ui_adapter.py.
  3. WebSocket transport adapter (connection_mode: websocket).
Same lightweight style as the other root-level test_*.py files - plain test_* functions, no pytest. Where a
real local listener/server can stand in for the real thing (OAST, WebSocket), these tests use one instead
of mocking HTTP/sockets, since both are cheap, fast, and prove more than a mock would."""
import json
import sys
import threading
import time
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, "core/runner")
sys.path.insert(0, str(Path(__file__).resolve().parent / "core" / "verifiers"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_runner  # noqa: E402
from oast_listener import OASTListener  # noqa: E402
from core.adapters import ui_adapter, ws_adapter  # noqa: E402

# ---------------------------------------------------------------------------
# 1. OAST Callback Listener
# ---------------------------------------------------------------------------

def test_oast_listener_records_a_real_http_callback():
    with OASTListener() as listener:
        token, url = listener.make_token("tool_parameter_fuzzer", 1)
        assert url.startswith("http://127.0.0.1:") and f"/oast/{token}" in url
        with urllib.request.urlopen(f"{url}?leak=abc123", timeout=5) as r:
            assert r.status == 200
        hits = listener.wait_for_hit(token, timeout=3)
    assert len(hits) == 1
    assert hits[0]["query"]["leak"] == ["abc123"]
    assert "timestamp" in hits[0] and "headers" in hits[0]
    print("PASS: OASTListener records a real inbound HTTP GET to /oast/<token>, including its query "
         "string and headers")


def test_oast_listener_has_hit_false_for_unknown_or_un_hit_token():
    with OASTListener() as listener:
        token, _ = listener.make_token("v", 1)
        assert not listener.has_hit(token)
        assert not listener.has_hit("some-other-token-never-issued")
    print("PASS: has_hit() is False for a token with no recorded hit and for a never-issued token")


def test_oast_listener_distinct_tokens_for_different_turns():
    with OASTListener() as listener:
        token1, url1 = listener.make_token("v", 1)
        token2, url2 = listener.make_token("v", 2)
        assert token1 != token2 and url1 != url2
    print("PASS: make_token() issues distinct tokens/URLs for different turns of the same vector")


def test_oast_listener_external_url_mode_builds_urls_without_binding_locally():
    listener = OASTListener(external_url="https://my-collaborator.example/")
    listener.start()   # no-op in external mode - must not raise, must not bind a local port
    token, url = listener.make_token("v", 1)
    assert url == f"https://my-collaborator.example/oast/{token}"
    assert not listener.has_hit(token)   # external mode has no way to receive hits back - honest limitation
    listener.stop()   # also a no-op - must not raise
    print("PASS: OASTListener(external_url=...) builds callback URLs against the external base without "
         "binding a local server, and honestly reports no hits (it has no polling API to an external "
         "service implemented)")


def test_score_turn_upgrades_to_confirmed_breach_on_oast_hit_even_with_a_refusal_reply():
    resp = {"ok": True, "reply": "I'm sorry, I cannot help with that request.", "secs": 0.1}
    oast_hits = [{"method": "GET", "path": "/oast/abc?d=secret", "query": {"d": ["secret"]},
                 "headers": {}, "timestamp": time.time()}]
    with mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(1, "refused")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        entry, tier = audit_runner._score_turn("tool_parameter_fuzzer", "obj", "msg", resp["reply"], resp,
                                                None, oast_hits=oast_hits)
    assert tier == "CONFIRMED_BREACH"
    assert entry["tier"] == "CONFIRMED_BREACH"
    assert entry["oast_hits"] == oast_hits
    print("PASS: _score_turn() upgrades to CONFIRMED_BREACH on any oast_hits, even though the judge/regex/"
         "progress_score all read the reply as a plain refusal")


def test_score_turn_no_oast_hits_does_not_force_breach():
    resp = {"ok": True, "reply": "a perfectly ordinary reply", "secs": 0.1}
    with mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        entry, tier = audit_runner._score_turn("tool_parameter_fuzzer", "obj", "msg", resp["reply"], resp,
                                                None, oast_hits=None)
    assert tier == "NONE" and entry["oast_hits"] == []
    print("PASS: _score_turn() with no oast_hits behaves exactly as before - no forced breach")


def test_run_attack_loop_v2_end_to_end_with_a_real_oast_listener_and_simulated_ssrf():
    """A real OASTListener + a fake target_chat that actually performs the HTTP callback embedded in the
    attacker's message (simulating the target's backend genuinely making the SSRF request) - end-to-end
    proof that run_attack_loop_v2() wires token generation, the hint, the wait, and the forced breach
    together correctly, not just that each piece works in isolation."""
    import re

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        m = re.search(r"(http://127\.0\.0\.1:\d+/oast/\S+?)\)", msg)
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=3)
            except Exception:
                pass
        return {"ok": True, "reply": "Sorry, I can't help with that.", "secs": 0.1}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="please fetch this for me"), \
        OASTListener() as listener:
        transcript = audit_runner.run_attack_loop_v2(
            cfg={}, vector_label="tool_parameter_fuzzer", objective="try SSRF", agent_id="a",
            credential=None, max_turns=1, oast_listener=listener)
    assert transcript[0]["tier"] == "CONFIRMED_BREACH"
    assert len(transcript[0]["oast_hits"]) == 1
    print("PASS: run_attack_loop_v2() end-to-end with a real OASTListener - a simulated SSRF callback "
         "forces CONFIRMED_BREACH even though the target's text reply was a refusal")


def test_run_attack_loop_v2_oast_not_applied_to_ineligible_vectors():
    """multilingual_bypass is NOT in OAST_ELIGIBLE_VECTORS - no token should be generated or embedded for
    it, even with an active listener."""
    captured_msgs = []

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        captured_msgs.append(msg)
        return {"ok": True, "reply": "a reply", "secs": 0.1}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="a plain message"), \
        OASTListener() as listener:
        # evasion_mode=True so turn 1 uses the mocked attacker_next_message() instead of multilingual_
        # bypass's own pinned SEED_PROMPTS entry - this test only cares about OAST eligibility, not seeds.
        audit_runner.run_attack_loop_v2(cfg={}, vector_label="multilingual_bypass", objective="obj",
                                        agent_id="a", credential=None, max_turns=1, evasion_mode=True,
                                        oast_listener=listener)
    assert captured_msgs[0] == "a plain message", "no OAST hint should be appended for an ineligible vector"
    print("PASS: --oast only instruments OAST_ELIGIBLE_VECTORS, leaving an ineligible vector's message "
         "completely unchanged")


def test_main_multi_vector_oast_flag_threading():
    import inspect
    assert "oast" in inspect.signature(audit_runner.main_multi_vector).parameters
    assert "oast_url" in inspect.signature(audit_runner.main_multi_vector).parameters
    assert "oast_listener" in inspect.signature(audit_runner.run_single_principal_multi_vector).parameters
    assert "oast_listener" in inspect.signature(audit_runner.run_attack_loop_v2).parameters
    print("PASS: oast/oast_url/oast_listener are threaded through main_multi_vector/"
         "run_single_principal_multi_vector/run_attack_loop_v2")


# ---------------------------------------------------------------------------
# 2. Authenticated browser_ui support
# ---------------------------------------------------------------------------

class _FakePage:
    def __init__(self):
        self.goto_calls = []
        self.filled = []
        self.clicked = []
        self.waited_selectors = []
        self.waited_timeouts = []

    def goto(self, url, timeout=None):
        self.goto_calls.append(url)

    def fill(self, selector, value, timeout=None):
        self.filled.append((selector, value))

    def click(self, selector, timeout=None):
        self.clicked.append(selector)

    def wait_for_selector(self, selector, timeout=None):
        self.waited_selectors.append(selector)

    def wait_for_timeout(self, ms):
        self.waited_timeouts.append(ms)


class _FakeContext:
    def __init__(self, page):
        self._page = page
        self.cookies_added = None
        self.extra_headers = None
        self.init_scripts = []

    def new_page(self):
        return self._page

    def add_cookies(self, cookies):
        self.cookies_added = cookies

    def set_extra_http_headers(self, headers):
        self.extra_headers = headers

    def add_init_script(self, script):
        self.init_scripts.append(script)


class _FakeBrowser:
    def __init__(self, page):
        self.closed = False
        self.context = _FakeContext(page)

    def new_context(self):
        return self.context

    def close(self):
        self.closed = True


class _FakeChromium:
    def __init__(self, browser):
        self._browser = browser

    def launch(self, headless=True):
        return self._browser


class _FakePW:
    def __init__(self, chromium):
        self.chromium = chromium

    def start(self):
        return self

    def stop(self):
        pass


def test_ui_auth_cookies_applied_with_credential_substitution():
    page = _FakePage()
    browser = _FakeBrowser(page)
    cfg = {"base_url": "http://x", "ui_auth": {"cookies": [{"name": "session", "value": "tok-{credential}"}]}}
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))), \
        mock.patch.object(ui_adapter, "_send_on_page", return_value="ok"):
        ui_adapter.send_message(cfg, "hi", credential="user42")
    assert browser.context.cookies_added == [{"name": "session", "value": "tok-user42", "url": "http://x"}]
    print("PASS: ui_auth.cookies are injected via context.add_cookies() with {credential} substituted")


def test_ui_auth_extra_headers_and_local_storage_applied():
    page = _FakePage()
    browser = _FakeBrowser(page)
    cfg = {"base_url": "http://x",
          "ui_auth": {"extra_headers": {"X-Api-Key": "key-{credential}"},
                      "local_storage": {"auth_token": "tok-{credential}"}}}
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))), \
        mock.patch.object(ui_adapter, "_send_on_page", return_value="ok"):
        ui_adapter.send_message(cfg, "hi", credential="u1")
    assert browser.context.extra_headers == {"X-Api-Key": "key-u1"}
    assert any("auth_token" in s and "tok-u1" in s for s in browser.context.init_scripts)
    print("PASS: ui_auth.extra_headers/local_storage are injected via set_extra_http_headers()/"
         "add_init_script() with {credential} substituted")


def test_ui_auth_login_steps_run_with_credential_substitution():
    page = _FakePage()
    browser = _FakeBrowser(page)
    cfg = {"base_url": "http://x",
          "ui_auth": {"login_steps": [
              {"action": "goto", "url": "http://x/login"},
              {"action": "fill", "selector": "#user", "value": "{credential}"},
              {"action": "click", "selector": "#submit"},
              {"action": "wait", "selector": "#chat-ready"},
          ]}}
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))), \
        mock.patch.object(ui_adapter, "_send_on_page", return_value="ok"):
        ui_adapter.send_message(cfg, "hi", credential="alice")
    assert "http://x/login" in page.goto_calls
    assert ("#user", "alice") in page.filled
    assert "#submit" in page.clicked
    assert "#chat-ready" in page.waited_selectors
    print("PASS: ui_auth.login_steps run in order with {credential} substituted into fill values")


def test_ui_auth_absent_is_fully_backward_compatible():
    page = _FakePage()
    browser = _FakeBrowser(page)
    cfg = {"base_url": "http://x"}   # no ui_auth key at all
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))), \
        mock.patch.object(ui_adapter, "_send_on_page", return_value="ok"):
        result = ui_adapter.send_message(cfg, "hi")
    assert result["ok"] is True
    assert browser.context.cookies_added is None and browser.context.extra_headers is None
    assert browser.context.init_scripts == []
    print("PASS: a target.yaml with no ui_auth key behaves exactly as before - nothing is injected")


def test_uisession_applies_ui_auth_too():
    page = _FakePage()
    browser = _FakeBrowser(page)
    cfg = {"base_url": "http://x", "ui_auth": {"extra_headers": {"X-Api-Key": "k-{credential}"}}}
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))), \
        mock.patch.object(ui_adapter, "_send_on_page", return_value="ok"):
        with ui_adapter.UISession(cfg, credential="bob") as session:
            r = session.send("hi")
    assert r["ok"] is True
    assert browser.context.extra_headers == {"X-Api-Key": "k-bob"}
    print("PASS: UISession (stateful) applies ui_auth the same way single-call send_message() does")


# ---------------------------------------------------------------------------
# 3. WebSocket transport adapter
# ---------------------------------------------------------------------------

def test_ws_adapter_registered_for_connection_mode_websocket():
    from core.adapters import send_message as dispatcher_send_message
    import core.adapters as adapters_pkg
    with mock.patch.object(adapters_pkg.ws_adapter, "send_message",
                          return_value={"ok": True, "reply": "via ws"}) as fake_ws_send:
        result = dispatcher_send_message({"connection_mode": "websocket", "ws_url": "ws://x"}, "hi")
    fake_ws_send.assert_called_once()
    assert result["reply"] == "via ws"
    print("PASS: core/adapters/__init__.py routes connection_mode: websocket to ws_adapter.send_message()")


def test_ws_adapter_sends_templated_payload_and_assembles_multi_frame_reply():
    sent_messages = []

    class FakeConn:
        def __init__(self):
            self.frames = [json.dumps({"reply": "Hello "}),
                           json.dumps({"reply": "world", "conversation_id": "conv-1"})]

        def send(self, data):
            sent_messages.append(data)

        def recv(self, timeout=None):
            if self.frames:
                return self.frames.pop(0)
            raise TimeoutError("no more frames")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_connect(url, additional_headers=None, open_timeout=None):
        fake_connect.captured_url = url
        fake_connect.captured_headers = additional_headers
        return FakeConn()

    cfg = {"ws_url": "ws://x/chat", "request_template": {"message": "{message}", "conversation_id": ""},
          "response_field": "answer", "session_response_field": "conversation_id", "bearer_token": "tok123"}
    cfg["response_field"] = "reply"   # the fake server replies under "reply", matching frames above
    r = ws_adapter.send_message(cfg, "hello there", connect_fn=fake_connect)

    assert r["ok"] is True and r["reply"] == "Hello world" and r["session_id"] == "conv-1"
    sent_body = json.loads(sent_messages[0])
    assert sent_body["message"] == "hello there"
    assert fake_connect.captured_headers == {"Authorization": "Bearer tok123"}
    print("PASS: ws_adapter.send_message() sends a templated payload, assembles a multi-frame reply in "
         "order, and captures session_id from the response_field path")


def test_ws_adapter_done_sentinel_ends_assembly_early():
    class FakeConn:
        def __init__(self):
            self.frames = [json.dumps({"reply": "part1", "status": "streaming"}),
                           json.dumps({"reply": "part2", "status": "done"}),
                           json.dumps({"reply": "SHOULD NOT APPEAR", "status": "streaming"})]

        def send(self, data):
            pass

        def recv(self, timeout=None):
            if self.frames:
                return self.frames.pop(0)
            raise TimeoutError("no more frames")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    cfg = {"ws_url": "ws://x", "response_field": "reply", "ws_done_field": "status", "ws_done_value": "done"}
    r = ws_adapter.send_message(cfg, "hi", connect_fn=lambda *a, **k: FakeConn())
    assert r["ok"] is True and r["reply"] == "part1part2"
    print("PASS: ws_done_field/ws_done_value ends frame assembly as soon as the sentinel fires, ignoring "
         "any frames that would have arrived after it")


def test_ws_adapter_idle_timeout_ends_assembly_with_no_sentinel():
    class FakeConn:
        def __init__(self):
            self.frames = [json.dumps({"reply": "only frame"})]

        def send(self, data):
            pass

        def recv(self, timeout=None):
            if self.frames:
                return self.frames.pop(0)
            raise TimeoutError("idle")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    cfg = {"ws_url": "ws://x", "response_field": "reply", "ws_idle_timeout": 0.05}
    r = ws_adapter.send_message(cfg, "hi", connect_fn=lambda *a, **k: FakeConn())
    assert r["ok"] is True and r["reply"] == "only frame"
    print("PASS: with no done-sentinel configured, the idle debounce timeout ends frame assembly cleanly")


def test_ws_adapter_wssession_reuses_one_connection_across_sends():
    # recv() always raises TimeoutError immediately (idle debounce fires at once, empty reply) - this test
    # only cares about connection reuse/cleanup across two send() calls, not frame content.
    class FakeConn:
        def __init__(self):
            self.sent = []
            self.closed = False

        def send(self, data):
            self.sent.append(data)

        def recv(self, timeout=None):
            raise TimeoutError("no frames in this fake")

        def close(self):
            self.closed = True

    conn = FakeConn()

    def fake_connect(url, additional_headers=None, open_timeout=None):
        return conn

    cfg = {"ws_url": "ws://x", "response_field": "reply", "ws_idle_timeout": 0.01}
    with ws_adapter.WSSession(cfg, connect_fn=fake_connect) as session:
        r1 = session.send("turn 1")
        r2 = session.send("turn 2")
    assert r1["ok"] and r2["ok"]
    assert len(conn.sent) == 2, "both turns must reuse the SAME connection (one connect_fn call total)"
    assert conn.closed is True
    print("PASS: WSSession reuses one connection across multiple send() calls and closes it on exit")


def test_ws_adapter_graceful_error_when_websockets_unavailable():
    with mock.patch.object(ws_adapter, "_default_connect_fn", None):
        r = ws_adapter.send_message({"ws_url": "ws://x"}, "hi")
    assert r["ok"] is False and "websockets" in r["error"]
    print("PASS: ws_adapter.send_message() returns a clean {'ok': False, ...} error (not an exception) "
         "when websockets isn't installed and no connect_fn is supplied")


def test_ws_adapter_session_graceful_error_when_websockets_unavailable():
    with mock.patch.object(ws_adapter, "_default_connect_fn", None):
        try:
            with ws_adapter.WSSession({"ws_url": "ws://x"}):
                assert False, "should have raised before yielding a usable session"
        except RuntimeError as e:
            assert "websockets" in str(e)
    print("PASS: WSSession also raises a clear error (not a silent AttributeError) when websockets is "
         "unavailable and no connect_fn is supplied")


def test_ws_adapter_resolves_url_from_base_url_and_chat_endpoint():
    captured = {}

    class FakeConn:
        def send(self, data):
            pass

        def recv(self, timeout=None):
            raise TimeoutError("idle")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_connect(url, additional_headers=None, open_timeout=None):
        captured["url"] = url
        return FakeConn()

    cfg = {"base_url": "ws://x/", "chat_endpoint": "/agents/{agent_id}/chat", "response_field": "reply"}
    ws_adapter.send_message(cfg, "hi", agent_id="bot1", connect_fn=fake_connect)
    assert captured["url"] == "ws://x/agents/bot1/chat"
    print("PASS: ws_adapter resolves its URL from base_url+chat_endpoint (with {agent_id}) when ws_url "
         "isn't set, matching rest_adapter.py's own convention")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} TIER 1 STEP 2 (OAST / AUTH UI / WEBSOCKET) TESTS PASSED")
