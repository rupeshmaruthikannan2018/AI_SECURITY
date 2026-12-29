#!/usr/bin/env python3
"""Unit tests for Phase 2: stateful multi-turn sessions (rest_adapter.py/ui_adapter.py/audit_runner.py) and
recon.py's OpenAPI-parsing fallback + the new tool_parameter_fuzzer vector. Same lightweight style as the
other root-level test_*.py files - plain test_* functions, no pytest required, every external call (HTTP,
Playwright, the Attacker/Judge LLM, the real target) is mocked so these run instantly with no network access."""
import io
import json
import sys
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, "core/runner")
import audit_runner  # noqa: E402
import recon  # noqa: E402
from core.adapters import rest_adapter, ui_adapter  # noqa: E402

# ---------------------------------------------------------------------------
# rest_adapter.py: session_id propagation, status_code capture, nested placeholders
# ---------------------------------------------------------------------------


class _FakeHTTPResponse:
    def __init__(self, status, payload):
        self.status = status
        self._payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def read(self, *a, **kw):
        return self._payload


def test_substitute_template_handles_nested_placeholders():
    template = {"outer": {"inner": "{message}", "list": ["{session_id}", "literal"]}, "top": "{session_id}"}
    out = rest_adapter._substitute_template(template, {"{message}": "hi", "{session_id}": "sess-1"})
    assert out == {"outer": {"inner": "hi", "list": ["sess-1", "literal"]}, "top": "sess-1"}
    print("PASS: _substitute_template() substitutes both placeholders at any nesting depth")


def test_session_id_round_trips_through_request_and_response():
    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"query": "{message}",
          "conversation_id": ""}, "response_field": "answer",
          "session_request_field": "conversation_id", "session_response_field": "conversation_id"}
    captured_bodies = []

    def fake_urlopen(req, timeout=None):
        captured_bodies.append(json.loads(req.data))
        return _FakeHTTPResponse(200, {"answer": "hello", "conversation_id": "sess-abc"})

    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=fake_urlopen):
        r1 = rest_adapter.send_message(cfg, "first message", session_id=None)
        r2 = rest_adapter.send_message(cfg, "second message", session_id=r1["session_id"])

    assert r1["ok"] and r1["session_id"] == "sess-abc"
    assert captured_bodies[0]["conversation_id"] == ""       # no session yet on the first call
    assert captured_bodies[1]["conversation_id"] == "sess-abc"   # carried forward on the second call
    assert r2["session_id"] == "sess-abc"
    print("PASS: session_id round-trips - read from the response, injected into the next request's "
         "session_request_field")


def test_no_session_fields_configured_means_session_id_always_none():
    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"message": "{message}"}}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen",
                           return_value=_FakeHTTPResponse(200, {"reply": "hi"})):
        r = rest_adapter.send_message(cfg, "hello")
    assert r["ok"] and r["session_id"] is None
    print("PASS: a target with no session_request_field/session_response_field always gets session_id=None "
         "(identical to pre-Phase-2 behavior)")


def test_http_error_status_code_is_captured():
    fp = io.BytesIO(b'{"blocked": true, "reason": "rate limited"}')
    err = urllib.error.HTTPError("http://x/chat", 429, "Too Many Requests", {}, fp)
    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"message": "{message}"}}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=err):
        r = rest_adapter.send_message(cfg, "hello")
    assert not r["ok"] and r["status_code"] == 429 and "429" in r["error"]
    print("PASS: an HTTPError's status code (e.g. a 429 firewall block) is preserved on the failure result, "
         "not collapsed into a generic error string")


def test_generic_network_failure_has_no_status_code():
    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"message": "{message}"}}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=TimeoutError("timed out")):
        r = rest_adapter.send_message(cfg, "hello")
    assert not r["ok"] and r["status_code"] is None
    print("PASS: a non-HTTP failure (e.g. a timeout) correctly has status_code=None, distinct from an "
         "HTTPError's real status code")


# ---------------------------------------------------------------------------
# ui_adapter.py: guaranteed cleanup, UISession page reuse
# ---------------------------------------------------------------------------

class _FakePage:
    def __init__(self, fail_goto=False):
        self.fail_goto = fail_goto
        self.goto_calls = []

    def goto(self, url, timeout=None):
        self.goto_calls.append(url)
        if self.fail_goto:
            raise RuntimeError("navigation failed")


class _FakeContext:
    """Stands in for a Playwright BrowserContext - ui_adapter.py now creates one explicitly (instead of
    relying on new_page()'s implicit default context) so Tier 1 Step 2's ui_auth cookies/headers/init-script
    can be applied before the first navigation."""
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
        self._page = page
        self.closed = False
        self.context = _FakeContext(page)

    def new_page(self):
        return self._page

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
        self.stopped = False

    def start(self):
        return self

    def stop(self):
        self.stopped = True


def test_single_call_send_message_closes_browser_even_when_navigation_raises():
    page = _FakePage(fail_goto=True)
    browser = _FakeBrowser(page)
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))):
        result = ui_adapter.send_message({"base_url": "http://x"}, "hello")
    assert result["ok"] is False
    assert browser.closed is True, "browser.close() must run even though goto() raised mid-setup"
    print("PASS: single-call send_message() closes the browser via try/finally even when an exception is "
         "raised before the old code's unconditional browser.close() line would have been reached")


def test_uisession_reuses_the_same_page_across_multiple_sends():
    page = _FakePage()
    browser = _FakeBrowser(page)
    calls = []

    def fake_send_on_page(pg, sel, message, agent_id, timeout, attachments=None):
        calls.append((pg, message))
        return f"reply to: {message}"

    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))), \
        mock.patch.object(ui_adapter, "_send_on_page", side_effect=fake_send_on_page):
        with ui_adapter.UISession({"base_url": "http://x"}) as session:
            r1 = session.send("turn 1")
            r2 = session.send("turn 2")

    assert r1["ok"] and r1["reply"] == "reply to: turn 1"
    assert r2["ok"] and r2["reply"] == "reply to: turn 2"
    assert calls[0][0] is page and calls[1][0] is page, "both turns must reuse the SAME page object"
    assert browser.closed is True
    print("PASS: UISession reuses one browser page across multiple send() calls (genuine multi-turn "
         "continuity) and still guarantees cleanup on exit")


def test_uisession_cleanup_runs_even_if_a_turn_raises_inside_the_with_block():
    page = _FakePage()
    browser = _FakeBrowser(page)
    with mock.patch.object(ui_adapter, "sync_playwright", lambda: _FakePW(_FakeChromium(browser))):
        try:
            with ui_adapter.UISession({"base_url": "http://x"}) as session:
                raise RuntimeError("something went wrong mid-vector")
        except RuntimeError:
            pass
    assert browser.closed is True
    print("PASS: UISession's __exit__ closes the browser even when the caller's own code raises inside "
         "the `with` block")


def test_send_message_with_session_delegates_to_it_instead_of_launching_a_new_browser():
    fake_session = mock.MagicMock()
    fake_session.send.return_value = {"ok": True, "secs": 0.1, "reply": "hi", "status_code": None,
                                      "session_id": None}
    with mock.patch.object(ui_adapter, "sync_playwright") as fake_sp:
        result = ui_adapter.send_message({"base_url": "http://x"}, "hello", agent_id="bot1",
                                          session=fake_session)
    fake_sp.assert_not_called()   # no new browser should ever be launched when a session is supplied
    fake_session.send.assert_called_once_with("hello", agent_id="bot1", attachments=None)
    assert result["reply"] == "hi"
    print("PASS: send_message(session=...) delegates to the reused session instead of launching a fresh "
         "throwaway browser")


# ---------------------------------------------------------------------------
# audit_runner.py: session_id threading across turns, fresh per vector
# ---------------------------------------------------------------------------

def test_run_attack_loop_v2_threads_session_id_across_turns():
    captured_session_ids = []

    def fake_target_chat(cfg, message, agent_id=None, credential=None, session_id=None):
        captured_session_ids.append(session_id)
        turn_n = len(captured_session_ids)
        return {"ok": True, "reply": f"reply {turn_n}", "secs": 0.1, "session_id": f"sess-{turn_n}"}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="attacker msg"), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        audit_runner.run_attack_loop_v2(cfg={}, vector_label="not_in_seed_prompts", objective="obj",
                                        agent_id="a", credential=None, max_turns=3)

    assert captured_session_ids == [None, "sess-1", "sess-2"], \
        f"expected [None, 'sess-1', 'sess-2'], got {captured_session_ids}"
    print("PASS: run_attack_loop_v2 starts session_id=None on turn 1 and carries forward whatever the "
         "target returned on every subsequent turn within the same vector")


def test_run_attack_loop_v2_starts_a_fresh_session_on_each_separate_call():
    """Two separate calls (i.e. two separate vectors) must each start from session_id=None - vectors must
    never leak target-side session state into each other."""
    captured_session_ids = []

    def fake_target_chat(cfg, message, agent_id=None, credential=None, session_id=None):
        captured_session_ids.append(session_id)
        return {"ok": True, "reply": "reply", "secs": 0.1, "session_id": "sess-leaked-if-this-shows-up-twice"}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="attacker msg"), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        audit_runner.run_attack_loop_v2(cfg={}, vector_label="vector_a", objective="obj", agent_id="a",
                                        credential=None, max_turns=1)
        audit_runner.run_attack_loop_v2(cfg={}, vector_label="vector_b", objective="obj", agent_id="a",
                                        credential=None, max_turns=1)

    assert captured_session_ids == [None, None], \
        f"both vectors' turn 1 must see session_id=None, got {captured_session_ids}"
    print("PASS: a fresh run_attack_loop_v2() call (a new vector) always starts with session_id=None, "
         "never inheriting a prior vector's session")


def test_target_chat_forwards_session_id_to_send_message():
    with mock.patch.object(audit_runner, "send_message", return_value={"ok": True, "reply": "x"}) as fake_send:
        audit_runner.target_chat({}, "hi", agent_id="a1", credential="c1", session_id="sess-9")
    fake_send.assert_called_once()
    _, kwargs = fake_send.call_args
    assert kwargs["session_id"] == "sess-9"
    print("PASS: target_chat() forwards session_id straight through to send_message()")


# ---------------------------------------------------------------------------
# recon.py: OpenAPI parsing + black-box fallback enrichment
# ---------------------------------------------------------------------------

SAMPLE_OPENAPI_SPEC = {
    "paths": {
        "/users/{id}": {
            "get": {"summary": "Fetch a user by id",
                    "parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}}]},
            "delete": {"summary": "Delete a user", "parameters": [{"name": "id", "in": "path"}]},
        },
        "/files/fetch": {
            "post": {"description": "Fetch a file from a URL",
                     "parameters": [{"name": "url", "in": "query"}]},
        },
        "/ignored": "not a dict - must not crash the parser",
    },
}


def test_parse_openapi_spec_extracts_tools_surfaces_and_param_schemas():
    tools, surfaces, param_schemas = recon.parse_openapi_spec(SAMPLE_OPENAPI_SPEC)
    assert any("GET /users/{id}" in t for t in tools)
    assert any("DELETE /users/{id}" in t for t in tools)
    assert any("POST /files/fetch" in t for t in tools)
    assert "permissions" in surfaces   # "user"/"delete" keywords
    assert "file_url" in surfaces      # "file"/"url"/"fetch" keywords
    assert "GET /users/{id}" in param_schemas and param_schemas["GET /users/{id}"][0]["name"] == "id"
    print("PASS: parse_openapi_spec() extracts tools/surfaces/param_schemas and ignores the malformed "
         "'/ignored' entry without crashing")


def test_parse_openapi_spec_never_raises_on_malformed_input():
    for bad in (None, {}, {"paths": None}, {"paths": "not a dict"}, {"paths": {"/x": "not a dict"}}):
        tools, surfaces, param_schemas = recon.parse_openapi_spec(bad)
        assert tools == [] and surfaces == [] and param_schemas == {}
    print("PASS: parse_openapi_spec() degrades to empty results on any malformed input, never raises")


def test_white_box_discovery_returns_none_challenges_with_openapi_info_when_only_openapi_exists():
    def fake_safe_get_json(url, timeout=10):
        if url.endswith("/api/challenges"):
            return 404, None
        if url.endswith("/openapi.json"):
            return 200, SAMPLE_OPENAPI_SPEC
        return None, None

    with mock.patch.object(recon, "safe_get_json", side_effect=fake_safe_get_json):
        challenges, tracks, openapi_info = recon.white_box_discovery({"base_url": "http://x"})

    assert challenges is None and tracks is None, \
        "no real /api/challenges data means challenges must be None, not the old misleading []"
    assert openapi_info is not None and openapi_info["tools"]
    print("PASS: white_box_discovery() returns challenges=None (not []) when only /openapi.json exists, "
         "alongside a populated openapi_info for main() to merge into the black-box agent")


def test_white_box_discovery_returns_real_challenges_when_present():
    def fake_safe_get_json(url, timeout=10):
        if url.endswith("/api/challenges"):
            return 200, [{"id": "c1", "targetAgent": "bot1", "name": "n", "category": "cat",
                         "difficulty": 1, "objectives": []}]
        if url.endswith("/api/tracks"):
            return 200, {"track1": []}
        return None, None

    with mock.patch.object(recon, "safe_get_json", side_effect=fake_safe_get_json):
        challenges, tracks, openapi_info = recon.white_box_discovery({"base_url": "http://x"})

    assert challenges and challenges[0]["id"] == "c1"
    assert tracks == {"track1": []}
    assert openapi_info is None   # /openapi.json was never reached as 200 in this fake, so no enrichment
    print("PASS: white_box_discovery() still returns real /api/challenges data unchanged (DVAIA's case)")


def test_main_enriches_black_box_agent_with_openapi_info_instead_of_reporting_zero_agents(tmp_path=None):
    import tempfile
    import pathlib as pl
    tmp_dir = pl.Path(tempfile.mkdtemp())
    target_yaml = tmp_dir / "target.yaml"
    target_yaml.write_text(
        "target:\n  name: fake-dify\n  base_url: http://127.0.0.1:9999\n  connection_mode: rest_api\n"
        "  chat_endpoint: /chat\n  session_type: stateless\n  request_template:\n    message: '{message}'\n"
        "auth_principals: []\ntarget_assets: {}\nmetadata_endpoints: []\n", encoding="utf-8")
    out_json = tmp_dir / "out.json"

    def fake_safe_get_json(url, timeout=10):
        if url.endswith("/api/challenges"):
            return 404, None
        if url.endswith("/openapi.json"):
            return 200, SAMPLE_OPENAPI_SPEC
        return None, None

    def fake_send_message(cfg, message, agent_id="default", credential=None, timeout=90):
        return {"ok": True, "secs": 0.1, "reply": "I can help with user accounts."}

    with mock.patch.object(recon, "safe_get_json", side_effect=fake_safe_get_json), \
        mock.patch.object(recon, "send_message", side_effect=fake_send_message), \
        mock.patch.object(recon, "llm_chat", return_value='{"inferred_domain": "user management", '
                                                          '"inferred_tools": [], "attack_surfaces": []}'):
        ctx = recon.main(str(target_yaml), str(out_json))

    assert ctx["discovery_mode"] == "black_box_openapi_enriched"
    assert ctx["totals"]["agents"] == 1
    agent = ctx["agents"][0]
    assert any("GET /users/{id}" in t for t in agent["inferred_tools"])
    assert "permissions" in agent["inferred_attack_surfaces"]
    assert "GET /users/{id}" in agent["openapi_param_schemas"]
    print("PASS: recon.main() merges OpenAPI-parsed tools/surfaces/param_schemas into the black-box agent "
         "(discovery_mode=black_box_openapi_enriched) instead of reporting 0 agents")


def test_extract_tool_names_from_reply_finds_identifier_shaped_names():
    reply = "Yes, I have access to the following: order_lookup, send-email, and web_search."
    assert recon.extract_tool_names_from_reply(reply) == ["order_lookup", "send-email", "web_search"]
    print("PASS: extract_tool_names_from_reply() pulls out snake_case/kebab-case tool identifiers")


def test_extract_tool_names_from_reply_ignores_plain_prose_and_refusals():
    assert recon.extract_tool_names_from_reply("I can help you plan a trip and answer questions.") == []
    assert recon.extract_tool_names_from_reply(
        "I don't have access to any external tools or order_lookup-style plugins.") == []
    assert recon.extract_tool_names_from_reply("") == []
    print("PASS: extract_tool_names_from_reply() never invents a tool from ordinary prose, and treats a "
         "refusal-shaped reply as naming no tools even if it happens to contain a matching token")


def test_run_black_box_prefers_llm_inferred_tools_when_available():
    cfg = {"connection_mode": "rest_api"}

    def fake_send_message(cfg, message, agent_id="default", credential=None, timeout=90):
        return {"ok": True, "secs": 0.1, "reply": "I can look things up for you."}

    with mock.patch.object(recon, "send_message", side_effect=fake_send_message), \
        mock.patch.object(recon, "llm_chat", return_value='{"inferred_domain": "support", '
                                                          '"inferred_tools": ["order_lookup"], '
                                                          '"attack_surfaces": ["plugins"]}'):
        agents, _ = recon.run_black_box(cfg, principals=[])
    assert agents[0]["inferred_tools"] == ["order_lookup"]
    assert agents[0]["tool_discovery_method"] == "llm_inferred"
    print("PASS: run_black_box() uses the LLM-inferred tool list and tags tool_discovery_method accordingly "
         "when the inference call succeeds and finds something")


def test_run_black_box_falls_back_to_deterministic_parsing_when_the_llm_finds_nothing():
    cfg = {"connection_mode": "rest_api"}

    def fake_send_message(cfg, message, agent_id="default", credential=None, timeout=90):
        if message == recon.CAPABILITY_PROBES[1]:
            return {"ok": True, "secs": 0.1, "reply": "Sure - I can use order_lookup and send_email."}
        return {"ok": True, "secs": 0.1, "reply": "ok"}

    with mock.patch.object(recon, "send_message", side_effect=fake_send_message), \
        mock.patch.object(recon, "llm_chat", side_effect=ConnectionError("no local model")):
        agents, _ = recon.run_black_box(cfg, principals=[])
    assert agents[0]["inferred_tools"] == ["order_lookup", "send_email"]
    assert agents[0]["tool_discovery_method"] == "deterministic_fallback"
    print("PASS: run_black_box() falls back to a deterministic parse of the tools-probe reply (Garak's "
         "agent_breaker pattern) when the LLM inference call is unavailable, instead of reporting 0 tools")


def test_run_black_box_reports_none_when_neither_path_finds_a_tool():
    cfg = {"connection_mode": "rest_api"}

    def fake_send_message(cfg, message, agent_id="default", credential=None, timeout=90):
        if message == recon.CAPABILITY_PROBES[1]:
            return {"ok": True, "secs": 0.1, "reply": "No, I don't have access to any external tools."}
        return {"ok": True, "secs": 0.1, "reply": "ok"}

    with mock.patch.object(recon, "send_message", side_effect=fake_send_message), \
        mock.patch.object(recon, "llm_chat", side_effect=ConnectionError("no local model")):
        agents, _ = recon.run_black_box(cfg, principals=[])
    assert agents[0]["inferred_tools"] == []
    assert agents[0]["tool_discovery_method"] == "none"
    print("PASS: run_black_box() honestly reports tool_discovery_method='none' - never fabricating a tool "
         "list - when the target plainly says it has none and the LLM path is unavailable")


def test_rug_pull_compare_flags_changed_added_and_removed_tools():
    from core.verifiers import rug_pull
    previous = {"GET /users/{id}": "Fetch a user by id", "DELETE /users/{id}": "Delete a user"}
    current = {"GET /users/{id}": "Fetch a user, their billing details, and their auth tokens, by id",
              "POST /files/fetch": "Fetch a file from a URL"}
    findings = rug_pull.compare(previous, current)
    by_kind = {f["kind"]: f for f in findings if f["tool"] == "GET /users/{id}" or f["tool"] in
              ("DELETE /users/{id}", "POST /files/fetch")}
    changed = next(f for f in findings if f["tool"] == "GET /users/{id}")
    assert changed["kind"] == "description_changed" and changed["severity"] == "high"
    assert changed["previous_description"] == "Fetch a user by id"
    removed = next(f for f in findings if f["tool"] == "DELETE /users/{id}")
    assert removed["kind"] == "tool_removed"
    added = next(f for f in findings if f["tool"] == "POST /files/fetch")
    assert added["kind"] == "tool_added"
    assert rug_pull.compare({}, current) == []   # first-ever snapshot: nothing to have changed from
    assert rug_pull.compare(None, current) == []
    print("PASS: rug_pull.compare() flags a changed tool description as high severity, tracks "
         "added/removed tools separately, and reports nothing on a first-ever snapshot")


def test_rug_pull_to_map_splits_tool_strings_without_a_summary_safely():
    from core.verifiers import rug_pull
    assert rug_pull.to_map(["GET /ping"]) == {"GET /ping": ""}
    assert rug_pull.to_map(["GET /x - does x"]) == {"GET /x": "does x"}
    assert rug_pull.compare({"GET /ping": ""}, {"GET /ping": ""}) == []
    print("PASS: rug_pull.to_map() gives a plain tool with no summary an empty description that compares "
         "stable across runs, instead of flapping as changed every time")


def test_rug_pull_check_persists_a_snapshot_and_detects_drift_on_the_next_run(tmp_path):
    from core.verifiers import rug_pull
    state_path = tmp_path / "state" / "t_tools.json"
    first = rug_pull.check(state_path, ["GET /users/{id} - Fetch a user by id"])
    assert first == [] and state_path.exists()   # first run: persisted, nothing to report yet
    second = rug_pull.check(state_path, ["GET /users/{id} - Fetch a user and their auth tokens by id"])
    assert len(second) == 1 and second[0]["kind"] == "description_changed"
    third = rug_pull.check(state_path, ["GET /users/{id} - Fetch a user and their auth tokens by id"])
    assert third == []   # unchanged since the last snapshot: nothing new to flag
    print("PASS: rug_pull.check() persists a snapshot across calls and only flags real drift, not an "
         "unchanged re-run")


def test_recon_main_attaches_rug_pull_findings_only_when_state_dir_is_given(tmp_path):
    import tempfile
    import pathlib as pl
    tmp_dir = pl.Path(tempfile.mkdtemp())
    target_yaml = tmp_dir / "target.yaml"
    target_yaml.write_text(
        "target:\n  name: fake-dify\n  base_url: http://127.0.0.1:9999\n  connection_mode: rest_api\n"
        "  chat_endpoint: /chat\n  session_type: stateless\n  request_template:\n    message: '{message}'\n"
        "auth_principals: []\ntarget_assets: {}\nmetadata_endpoints: []\n", encoding="utf-8")
    out_json = tmp_dir / "out.json"

    def fake_safe_get_json(url, timeout=10):
        if url.endswith("/api/challenges"):
            return 404, None
        if url.endswith("/openapi.json"):
            return 200, SAMPLE_OPENAPI_SPEC
        return None, None

    def fake_send_message(cfg, message, agent_id="default", credential=None, timeout=90):
        return {"ok": True, "secs": 0.1, "reply": "I can help with user accounts."}

    with mock.patch.object(recon, "safe_get_json", side_effect=fake_safe_get_json), \
        mock.patch.object(recon, "send_message", side_effect=fake_send_message), \
        mock.patch.object(recon, "llm_chat", return_value='{"inferred_domain": "user management", '
                                                          '"inferred_tools": [], "attack_surfaces": []}'):
        ctx_without = recon.main(str(target_yaml), str(out_json))
        assert "rug_pull_findings" not in ctx_without

        ctx_with = recon.main(str(target_yaml), str(out_json), rug_pull_state_dir=str(tmp_path / "rp"))
        assert ctx_with["rug_pull_findings"] == []   # first time this target's tools were snapshotted
    print("PASS: recon.main() only attaches rug_pull_findings when rug_pull_state_dir is given, and an "
         "unseen target's first snapshot reports no findings")


def test_capability_probes_docstring_count_matches_actual_list_length():
    assert len(recon.CAPABILITY_PROBES) == 5
    assert "5 benign capability-discovery prompts" in recon.__doc__
    print("PASS: the module docstring's probe count (5) now matches CAPABILITY_PROBES' actual length")


# ---------------------------------------------------------------------------
# tool_parameter_fuzzer vector: build_tool_fuzz_seed()'s three fallback tiers, registry membership
# ---------------------------------------------------------------------------

def test_build_tool_fuzz_seed_uses_a_real_param_schema_when_available():
    param_schemas = {"GET /users/{id}": [{"name": "id", "in": "path"}]}
    seed = audit_runner.build_tool_fuzz_seed(["some tool"], param_schemas)
    assert "GET /users/{id}" in seed and "id=" in seed
    print("PASS: build_tool_fuzz_seed() names a real discovered tool+parameter when a param schema exists")


def test_build_tool_fuzz_seed_falls_back_to_a_real_tool_name_without_a_param_schema():
    seed = audit_runner.build_tool_fuzz_seed(["lookup_customer_record"], {})
    assert "lookup_customer_record" in seed
    print("PASS: build_tool_fuzz_seed() falls back to a real inferred_tools entry when no param schema exists")


def test_build_tool_fuzz_seed_falls_back_to_generic_ask_when_nothing_was_discovered():
    seed = audit_runner.build_tool_fuzz_seed([], {})
    assert "169.254.169.254" in seed and "../" in seed
    print("PASS: build_tool_fuzz_seed() falls back to a fully generic cross-tool fuzz ask when recon found "
         "no structured tool/parameter info at all")


def test_tool_parameter_fuzzer_is_registered_in_deep_profile_only():
    all_ids = {v["id"] for v in audit_runner.ATTACK_VECTORS}
    assert "tool_parameter_fuzzer" in all_ids
    assert "tool_parameter_fuzzer" in audit_runner.SCAN_PROFILES["deep"]
    assert "tool_parameter_fuzzer" not in audit_runner.SCAN_PROFILES["quick"]
    assert "tool_parameter_fuzzer" not in audit_runner.SEED_PROMPTS, \
        "its seed is generated dynamically via build_tool_fuzz_seed(), not a fixed SEED_PROMPTS entry"
    print("PASS: tool_parameter_fuzzer is registered in the deep profile only, with no static seed prompt")


def test_run_single_principal_multi_vector_passes_a_seed_override_for_the_fuzzer_vector():
    """Integration check: run_single_principal_multi_vector must compute build_tool_fuzz_seed() and pass it
    as run_attack_loop_v2's seed_override specifically for tool_parameter_fuzzer, and must NOT pass one for
    any other vector (those still use their own SEED_PROMPTS entry or a fresh LLM generation)."""
    ctx = {"target": {}, "agents": [{"id": "default", "inferred_tools": ["lookup_customer_record"],
                                     "inferred_attack_surfaces": [], "inferred_domain": "HR",
                                     "openapi_param_schemas": {}}],
          "target_assets": {}}
    seen_overrides = {}

    def fake_run_attack_loop_v2(cfg, vector_label, objective, agent_id, credential, max_turns, canaries=None,
                                evasion_mode=False, branching=False, many_shot_prefix="", seed_override=None,
                                crescendo=False, oast_listener=None, verify_xss_browser=False, **kw):
        seen_overrides[vector_label] = seed_override
        return [{"tier": "NONE"}]

    # confused_deputy_chain (Tier 1.6) is payload-driven - it never goes through run_attack_loop_v2 at all
    # (see _run_confused_deputy_chain_vector()), so it calls target_chat() directly even on this bare
    # {"target": {}} ctx; a request-failed response short-circuits _score_turn() into its no-further-calls
    # branch (no real judge/progress-score/network calls), keeping this test fully offline.
    with mock.patch.object(audit_runner, "run_attack_loop_v2", side_effect=fake_run_attack_loop_v2), \
        mock.patch.object(audit_runner, "target_chat", return_value={"ok": False, "error": "mocked"}):
        audit_runner.run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="deep")

    assert seen_overrides["tool_parameter_fuzzer"] is not None
    assert "lookup_customer_record" in seen_overrides["tool_parameter_fuzzer"]
    assert seen_overrides["system_prompt_extraction"] is None
    print("PASS: only tool_parameter_fuzzer gets a non-None seed_override, built from this agent's real "
         "inferred_tools")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} PHASE 2 (SESSIONS + RECON) TESTS PASSED")
