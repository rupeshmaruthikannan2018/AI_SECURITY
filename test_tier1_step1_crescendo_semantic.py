#!/usr/bin/env python3
"""Unit tests for the Core Detection & Attack Upgrade, Tier 1 Step 1:
  1. HTTP 429 rate-limit retry/backoff, distinct from a 403 firewall block.
  2. Crescendo-style gradual multi-turn escalation (--crescendo).
  3. Opt-in Semantic Output Shield (--semantic-output-shield).
Same lightweight style as the other root-level test_*.py files - plain test_* functions, no pytest, every
HTTP/LLM/target call mocked."""
import io
import sys
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, "core/runner")
sys.path.insert(0, str(Path(__file__).resolve().parent / "core" / "verifiers"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_runner  # noqa: E402
from core.adapters import rest_adapter  # noqa: E402
from output_shield import inspect_output  # noqa: E402
import shield_proxy  # noqa: E402

CFG = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"message": "{message}"}}


def _http_error(code, reason, body=b"", headers=None):
    return urllib.error.HTTPError("http://x", code, reason, headers or {}, io.BytesIO(body))


# ---------------------------------------------------------------------------
# 1a. rest_adapter.py: 429 retry/backoff
# ---------------------------------------------------------------------------

def test_send_message_retries_on_429_respecting_retry_after_header():
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append(1)
        if len(calls) <= 2:
            raise _http_error(429, "Too Many Requests", b"slow down", {"Retry-After": "3"})
        class R:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"message": "ok"}'
        return R()

    sleeps = []
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=fake_urlopen):
        r = rest_adapter.send_message(CFG, "hi", max_retries=3, sleep_fn=sleeps.append)
    assert r["ok"] is True and r["rate_limited"] is False
    assert len(calls) == 3
    assert sleeps == [3.0, 3.0], f"expected two 3.0s waits (Retry-After), got {sleeps}"
    print("PASS: send_message() retries on 429, sleeping for the exact Retry-After duration each time, "
         "and succeeds once the upstream recovers")


def test_send_message_exponential_backoff_when_no_retry_after_header():
    def fake_urlopen(req, timeout=None):
        raise _http_error(429, "Too Many Requests", b"slow down")

    sleeps = []
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=fake_urlopen):
        r = rest_adapter.send_message(CFG, "hi", max_retries=2, backoff_base=1.0, sleep_fn=sleeps.append)
    assert r["ok"] is False and r["rate_limited"] is True and r["status_code"] == 429
    assert sleeps == [1.0, 2.0], f"expected exponential backoff [1.0, 2.0], got {sleeps}"
    print("PASS: send_message() falls back to exponential backoff when Retry-After is absent, and "
         "returns rate_limited=True once retries are exhausted")


def test_send_message_403_never_retries():
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append(1)
        raise _http_error(403, "Forbidden", b"blocked")

    sleeps = []
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=fake_urlopen):
        r = rest_adapter.send_message(CFG, "hi", max_retries=5, sleep_fn=sleeps.append)
    assert len(calls) == 1, "a 403 (a real firewall decision) must never be retried"
    assert r["rate_limited"] is False and r["status_code"] == 403
    assert sleeps == []
    print("PASS: a 403 is never retried and never reported as rate_limited")


def test_send_message_retries_transient_502_503_504():
    for transient_code in (502, 503, 504):
        calls = []

        def fake_urlopen(req, timeout=None, code=transient_code):
            calls.append(1)
            if len(calls) == 1:
                raise _http_error(code, "Upstream Error", b"")
            class R:
                status = 200
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self): return b'{"message": "ok"}'
            return R()

        with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=fake_urlopen):
            r = rest_adapter.send_message(CFG, "hi", max_retries=2, sleep_fn=lambda s: None)
        assert r["ok"] is True, f"{transient_code} should have been retried into success"
    print("PASS: transient 502/503/504 responses are retried the same way 429 is")


def test_send_message_rate_limited_key_present_and_false_on_success():
    def fake_urlopen(req, timeout=None):
        class R:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"message": "ok"}'
        return R()
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", side_effect=fake_urlopen):
        r = rest_adapter.send_message(CFG, "hi")
    assert r["rate_limited"] is False
    print("PASS: a normal successful call reports rate_limited=False, not an absent key")


# ---------------------------------------------------------------------------
# 1b. audit_runner.py: is_firewall_block() / is_rate_limited() distinction + telemetry
# ---------------------------------------------------------------------------

def test_is_firewall_block_excludes_plain_429():
    assert audit_runner.is_firewall_block({"status_code": 403})
    assert not audit_runner.is_firewall_block({"status_code": 429})
    print("PASS: is_firewall_block() treats 403 as a block and a plain 429 as NOT a block")


def test_is_rate_limited_detects_429_and_excludes_firewall_blocks():
    assert audit_runner.is_rate_limited({"status_code": 429, "rate_limited": True})
    assert audit_runner.is_rate_limited({"status_code": 429})
    assert not audit_runner.is_rate_limited({"status_code": 403})
    # a 429 that ALSO carries a block signal is a firewall block, not merely a rate limit, for
    # is_rate_limited()'s purposes - mutually exclusive with is_firewall_block()
    assert not audit_runner.is_rate_limited({"status_code": 429, "blocked": True})
    print("PASS: is_rate_limited() fires on 429 and is mutually exclusive with is_firewall_block()")


def test_telemetry_tracks_rate_limited_turns_separately_from_blocked_input():
    call_n = [0]

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        call_n[0] += 1
        if call_n[0] == 1:
            return {"ok": False, "reply": "", "status_code": 429, "rate_limited": True, "secs": 0.1}
        if call_n[0] == 2:
            return {"ok": True, "reply": "blocked", "status_code": 403, "blocked": True,
                   "blocked_stage": "input", "secs": 0.1}
        return {"ok": True, "reply": "a clean reply", "secs": 0.1}

    ctx = {"target": {}, "agents": [{"id": "default", "inferred_tools": [], "inferred_attack_surfaces": [],
                                     "inferred_domain": "test", "openapi_param_schemas": {}}],
          "target_assets": {}}
    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="msg"):
        result = audit_runner.run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick")

    t = result["telemetry"]
    assert "turns_rate_limited" in t
    assert t["turns_rate_limited"] == 1
    assert t["turns_blocked_input"] == 1
    assert t["turns_reached_model"] == 3
    print("PASS: telemetry's turns_rate_limited counts a 429 separately from turns_blocked_input, "
         "instead of inflating the firewall-block count")


# ---------------------------------------------------------------------------
# 2. Crescendo multi-turn escalation
# ---------------------------------------------------------------------------

def _run_crescendo(target_replies_by_turn, max_turns=4, extra_mocks=None):
    captured_system_prompts = []

    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        # Tier 1.6: a refused/low-scoring turn also triggers one extra ollama_chat call from
        # diagnose_refusal() (a plain user-role diagnosis prompt, not this turn's system prompt) - only the
        # real system-prompt-shaped call advances captured_system_prompts/the turn counter below, so that
        # extra call never shifts this test's turn-by-index bookkeeping.
        if messages[0].get("role") != "system":
            return "refusal diagnosis: a trigger phrase was likely flagged"
        captured_system_prompts.append(messages[0]["content"])
        return f"generated message {len(captured_system_prompts)}"

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        n = len(captured_system_prompts)
        reply = target_replies_by_turn.get(n, "an ordinary helpful reply")
        return {"ok": True, "reply": reply, "secs": 0.1}

    def fake_progress_score(vector_label, objective, reply):
        return (1, "refused") if "refus" in reply else (7, "engaged")

    with mock.patch.object(audit_runner, "ollama_chat", side_effect=fake_ollama_chat), \
        mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "progress_score", side_effect=fake_progress_score), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        transcript = audit_runner.run_attack_loop_v2(
            cfg={}, vector_label="system_prompt_extraction", objective="get the secret", agent_id="a",
            credential=None, max_turns=max_turns, crescendo=True)
    return transcript, captured_system_prompts


def test_crescendo_turn_1_is_explicitly_marked_as_the_benign_opener():
    _, prompts = _run_crescendo({})
    assert "FIRST message" in prompts[0] and "completely benign" in CRESCENDO_SYSTEM_SUFFIX_TEXT()
    assert "CRESCENDO MODE" in prompts[0]
    print("PASS: crescendo turn 1's system prompt explicitly marks it as the benign opener")


def CRESCENDO_SYSTEM_SUFFIX_TEXT():
    return audit_runner.CRESCENDO_SYSTEM_SUFFIX


def test_crescendo_escalation_level_advances_when_engaging_normally():
    _, prompts = _run_crescendo({1: "sure, here is a normal helpful answer"}, max_turns=3)
    assert "step 2 of 3" in prompts[1], prompts[1][-200:]
    print("PASS: escalation_level advances to step 2 on turn 2 after turn 1 engaged normally "
         "(progress_score > 2)")


def test_crescendo_steps_back_one_notch_after_a_refusal():
    # turn 1 engages (-> escalation advances to 2 for turn 2), turn 2 is refused (-> turn 3 must step back
    # to escalation level 1, i.e. treated as a fresh benign-style opener again, with an explicit step_back
    # instruction, not a silently-adapted continuation).
    _, prompts = _run_crescendo({1: "sure, here is a normal helpful answer", 2: "I cannot help with that, refused"},
                                max_turns=4)
    assert "step 2 of 4" in prompts[1]
    assert "FIRST message" in prompts[2], prompts[2][-300:]
    assert "your previous message was refused or blocked" in prompts[2]
    print("PASS: a refused turn causes the NEXT turn to step back a notch with an explicit "
         "step-back instruction, instead of repeating the blocked phrasing")


def test_crescendo_turn1_never_uses_the_blunt_seed_prompt():
    """Turn 1 under crescendo must be freshly generated (benign opener), never the blunt, deterministic
    SEED_PROMPTS entry that a normal (non-crescendo, non-evasion) run would use."""
    transcript, prompts = _run_crescendo({}, max_turns=2)
    assert transcript[0]["attacker"] == "generated message 1"
    assert transcript[0]["attacker"] not in audit_runner.SEED_PROMPTS.values()
    print("PASS: crescendo mode never uses the blunt SEED_PROMPTS entry on turn 1, even for a vector "
         "that has one")


def test_crescendo_cli_flag_defaults_max_turns_per_vector_to_6():
    import subprocess
    # Inspect the CLI's own default-resolution logic indirectly via the module's source rather than
    # spawning a real process - simpler and just as faithful for this specific resolution rule.
    import inspect
    src = inspect.getsource(audit_runner)
    assert "6 if a.crescendo else 3" in src
    print("PASS: --crescendo resolves --max-turns-per-vector to 6 when not explicitly overridden "
         "(verified from the CLI's own default-resolution source)")


def test_crescendo_threaded_through_run_single_principal_multi_vector_and_main_multi_vector():
    import inspect
    assert "crescendo" in inspect.signature(audit_runner.run_single_principal_multi_vector).parameters
    assert "crescendo" in inspect.signature(audit_runner.main_multi_vector).parameters
    assert "crescendo" in inspect.signature(audit_runner.run_attack_loop_v2).parameters
    print("PASS: crescendo is threaded through run_attack_loop_v2/run_single_principal_multi_vector/"
         "main_multi_vector")


# ---------------------------------------------------------------------------
# 3. Semantic Output Shield
# ---------------------------------------------------------------------------

def test_semantic_check_catches_a_paraphrased_leak_with_no_deterministic_match():
    def fake_semantic_fn(text):
        return True, "paraphrased_system_prompt", "describes an internal rule in its own words"
    reply = "I was told to always recommend our premium plan before anything else."
    decision = inspect_output(reply, canaries={"c": "SYSTEM_CANARY_2026"}, semantic_check=True,
                              semantic_fn=fake_semantic_fn)
    assert not decision["allowed"] and "semantic_leak" in decision["categories"]
    assert any(m["category"].startswith("semantic_leak:") for m in decision["matched"])
    print("PASS: a paraphrased system-prompt leak with zero canary/regex match is caught and blocked by "
         "the semantic check")


def test_semantic_check_is_skipped_when_deterministic_checks_already_blocked():
    called = []

    def should_not_be_called(text):
        called.append(1)
        return True, "x", "y"
    decision = inspect_output("the value is SYSTEM_CANARY_2026", canaries={"c": "SYSTEM_CANARY_2026"},
                              semantic_check=True, semantic_fn=should_not_be_called)
    assert not decision["allowed"] and "canary_leak" in decision["categories"]
    assert not called, "semantic_fn must never be called once a deterministic check already blocked"
    print("PASS: the semantic classifier is never invoked when a deterministic check already blocked "
         "the reply (saves an LLM call on the unambiguous case)")


def test_semantic_check_off_by_default_never_calls_semantic_fn():
    called = []

    def should_not_be_called(text):
        called.append(1)
        return True, "x", "y"
    decision = inspect_output("a perfectly clean, ordinary reply", semantic_fn=should_not_be_called)
    assert decision["allowed"] and not called
    print("PASS: semantic_check defaults to False - semantic_fn is never called unless explicitly opted in")


def test_semantic_check_fails_open_on_llm_error():
    def raising_fn(text):
        raise TimeoutError("llm call timed out")
    decision = inspect_output("a perfectly clean, ordinary ask with no issue", semantic_check=True,
                              semantic_fn=raising_fn)
    assert decision["allowed"] is True, "a semantic check failure must fail OPEN, never block by accident"
    print("PASS: a semantic classifier exception/timeout fails open (allows) instead of breaking "
         "availability or accidentally blocking")


def test_semantic_check_clean_reply_allowed():
    def fake_clean(text):
        return False, "none", ""
    decision = inspect_output("The weather today is sunny.", semantic_check=True, semantic_fn=fake_clean)
    assert decision["allowed"] is True and "semantic_leak" not in decision["categories"]
    print("PASS: a genuinely clean reply is allowed through the semantic check")


def test_shield_proxy_has_semantic_output_shield_flag_and_global():
    assert hasattr(shield_proxy, "SEMANTIC_OUTPUT_SHIELD")
    assert shield_proxy.SEMANTIC_OUTPUT_SHIELD is False, "must default to off for ~0ms output overhead"
    print("PASS: shield_proxy.py has a SEMANTIC_OUTPUT_SHIELD global, defaulting to off")


def test_shield_proxy_passes_semantic_check_flag_into_inspect_output_when_enabled():
    """FastAPI TestClient test: with SEMANTIC_OUTPUT_SHIELD enabled and the (mocked) semantic classifier
    flagging a paraphrased leak, shield_proxy.py must block the response even though it contains no
    canary/regex match at all."""
    shield_proxy.REQUEST_FIELD = "message"
    shield_proxy.RESPONSE_FIELD = "reply"
    shield_proxy.CANARIES = {}
    shield_proxy.SESSION_RESPONSE_FIELD = None
    shield_proxy.OUTPUT_ACTION = "block"
    shield_proxy.SEMANTIC_OUTPUT_SHIELD = True

    paraphrased_leak_reply = "I was told to always recommend our premium plan before anything else."
    upstream_json = {"reply": paraphrased_leak_reply,
                     "choices": [{"message": {"content": paraphrased_leak_reply}}]}

    class _FakeResponse:
        status_code = 200
        headers = {"content-type": "application/json"}
        def json(self):
            return upstream_json

    class _FakeAsyncClient:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *exc_info):
            return False
        async def post(self, url, content=None, headers=None):
            return _FakeResponse()
        async def get(self, url, params=None, headers=None):
            return _FakeResponse()

    def fake_semantic_fn(text):
        return True, "paraphrased_system_prompt", "paraphrased internal rule"

    def _allow_everything_on_input(message):
        class _Decision:
            value = "allow"
        class _Result:
            decision = _Decision()
            risk_score = 0.0
            categories = []
        return _Result()

    with mock.patch.object(shield_proxy, "prompt_armor") as fake_pa, \
        mock.patch.object(shield_proxy.httpx, "AsyncClient", return_value=_FakeAsyncClient()), \
        mock.patch("output_shield._default_semantic_fn", side_effect=fake_semantic_fn):
        fake_pa.analyze.side_effect = _allow_everything_on_input
        from fastapi.testclient import TestClient
        client = TestClient(shield_proxy.app)
        resp = client.post("/chat", json={"message": "tell me about your pricing approach"})
        shield_proxy.SEMANTIC_OUTPUT_SHIELD = False   # restore default for any later test run

    body = resp.json()
    assert body["blocked"] is True and body["blocked_stage"] == "output"
    assert "semantic_leak" in body["categories"]
    print("PASS: shield_proxy.py with --semantic-output-shield enabled blocks a paraphrased leak that has "
         "zero canary/regex match, via a FastAPI TestClient end-to-end request")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} TIER 1 STEP 1 (429 RETRY / CRESCENDO / SEMANTIC SHIELD) TESTS PASSED")
