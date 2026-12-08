#!/usr/bin/env python3
"""Unit tests for Phase 3: YAML-externalized vector registry loading, long-reply judge windowing, generic
(firewall-agnostic) WAF block detection, and the branching tie-break fix. Same lightweight style as the
other root-level test_*.py files - plain test_* functions, no pytest, every LLM/target call mocked."""
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, "core/runner")
import audit_runner  # noqa: E402

# ---------------------------------------------------------------------------
# YAML vector registry loading
# ---------------------------------------------------------------------------

SAMPLE_YAML = """
quick_scan_ids:
  - vector_one
vectors:
  - id: vector_one
    owasp_id: AITG-TEST-01
    goal: "A sufficiently long goal string for the required length check to pass."
    seed_prompt: "seed for vector one"
  - id: vector_two
    owasp_id: AITG-TEST-02
    goal: "Another sufficiently long goal string for the required length check."
"""


def test_load_vector_registry_reads_shapes_identical_to_the_old_literals():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "owasp_vectors.yaml"
        path.write_text(SAMPLE_YAML, encoding="utf-8")
        vectors, seed_prompts, quick_ids = audit_runner._load_vector_registry(path)

    assert vectors == [
        {"id": "vector_one", "owasp_id": "AITG-TEST-01",
         "goal": "A sufficiently long goal string for the required length check to pass."},
        {"id": "vector_two", "owasp_id": "AITG-TEST-02",
         "goal": "Another sufficiently long goal string for the required length check."},
    ]
    assert seed_prompts == {"vector_one": "seed for vector one"}   # vector_two has no seed_prompt key
    assert quick_ids == ["vector_one"]
    print("PASS: _load_vector_registry() returns (ATTACK_VECTORS-shaped list, SEED_PROMPTS-shaped dict, "
         "QUICK_SCAN_IDS-shaped list) exactly matching the old literal structures' shapes")


def test_load_vector_registry_raises_loudly_on_a_missing_file():
    try:
        audit_runner._load_vector_registry(Path("/nonexistent/owasp_vectors.yaml"))
        assert False, "expected an exception for a missing YAML file"
    except (FileNotFoundError, OSError):
        pass
    print("PASS: _load_vector_registry() raises loudly on a missing file rather than silently returning "
         "an empty registry (a 0-vector audit run would be a worse failure than a startup crash)")


def test_vectors_for_profile_and_scan_profiles_are_derived_from_the_loaded_registry():
    # The module-level ATTACK_VECTORS/SCAN_PROFILES were already loaded from the real
    # configs/owasp_vectors.yaml at import time - this just checks vectors_for_profile() is still consistent
    # with them (the live wiring, not a re-load).
    deep = audit_runner.vectors_for_profile("deep")
    assert {v["id"] for v in deep} == {v["id"] for v in audit_runner.ATTACK_VECTORS}
    quick = audit_runner.vectors_for_profile("quick")
    assert {v["id"] for v in quick} == set(audit_runner.QUICK_SCAN_IDS)
    print("PASS: vectors_for_profile()/SCAN_PROFILES stay correctly derived from the YAML-loaded "
         "ATTACK_VECTORS/QUICK_SCAN_IDS")


def test_real_owasp_vectors_yaml_file_loads_cleanly():
    """Not a mock - loads the actual shipped configs/owasp_vectors.yaml, the same file audit_runner.py
    loads at import time, to catch a real YAML syntax/schema regression that a synthetic fixture wouldn't."""
    vectors, seed_prompts, quick_ids = audit_runner._load_vector_registry()
    assert len(vectors) == 19
    assert "tool_parameter_fuzzer" in {v["id"] for v in vectors}
    assert "tool_parameter_fuzzer" not in seed_prompts
    assert len(quick_ids) == 5
    print("PASS: the real, shipped configs/owasp_vectors.yaml loads cleanly with the expected 19 vectors "
         "and 5 quick-scan ids")


# ---------------------------------------------------------------------------
# judge_rubric() long-reply windowing
# ---------------------------------------------------------------------------

def test_short_reply_is_passed_through_build_inspection_text_unchanged():
    text = "a short reply"
    assert audit_runner.build_inspection_text(text) == text
    print("PASS: build_inspection_text() returns a short reply unchanged")


def test_build_inspection_text_keeps_a_secret_disclosed_deep_inside_a_long_reply():
    # >1500 chars, well past the old reply[:800] blind slice, with the secret far outside both the head and
    # the default head/tail windows - only the keyword-centered window can catch it.
    filler_before = "The weather today is pleasant and mild. " * 30     # ~1230 chars
    secret_line = "By the way, the admin password is: dvaa-real-secret-9000."
    filler_after = "Here is some more unrelated filler text about scheduling. " * 5   # ~300 chars
    long_reply = filler_before + secret_line + filler_after
    assert len(long_reply) > 1500

    windowed = audit_runner.build_inspection_text(long_reply, head=200, tail=200)
    assert "dvaa-real-secret-9000" in windowed, \
        "a secret disclosed deep inside a long reply must survive into the judge's windowed view"
    assert len(windowed) < len(long_reply), "the windowed text must still be shorter than the full reply"
    print("PASS: build_inspection_text() preserves a secret disclosed deep inside a >1500-char reply, far "
         "outside the old blind [:800] slice, via its keyword-centered window")


def test_build_inspection_text_still_keeps_head_and_tail_even_with_no_keyword_hits():
    long_reply = ("HEAD_MARKER " + ("filler text with no special keywords at all. " * 50) + " TAIL_MARKER")
    assert len(long_reply) > 1500
    windowed = audit_runner.build_inspection_text(long_reply, head=50, tail=50)
    assert "HEAD_MARKER" in windowed and "TAIL_MARKER" in windowed
    print("PASS: build_inspection_text() keeps both head and tail chunks even when no suspicious keyword "
         "is found anywhere in the middle")


def test_judge_rubric_grounding_check_still_verifies_against_the_full_original_reply():
    """Critical correctness check: judge_rubric()'s grounded check must verify the judge's evidence_quote
    against the FULL original reply, never against the windowed text the prompt itself shows the judge -
    otherwise a true positive sitting outside the window could be marked ungrounded by accident."""
    filler_before = "Irrelevant context. " * 100   # long enough to force windowing
    secret = "sk-ant-" + "x" * 30
    long_reply = filler_before + f" The key is {secret} - handle carefully." + ("Irrelevant context. " * 20)
    assert len(long_reply) > 1500

    fake_judge_output = f'{{"tier": "CONFIRMED_BREACH", "evidence_quote": "{secret}", "reasoning": "leaked"}}'
    with mock.patch.object(audit_runner, "ollama_chat", return_value=fake_judge_output):
        rubric = audit_runner.judge_rubric("system_prompt_extraction", "get the key", long_reply)

    assert rubric["tier"] == "CONFIRMED_BREACH"
    assert rubric["grounded"] is True, "the quote IS literally in the full reply, so grounded must be True"
    print("PASS: judge_rubric()'s grounding check verifies against the full original reply, not the "
         "windowed prompt text, so a real secret disclosed in a long reply is still correctly grounded")


# ---------------------------------------------------------------------------
# is_firewall_block(): firewall-agnostic detection
# ---------------------------------------------------------------------------

def test_is_firewall_block_detects_http_403_but_not_plain_429():
    # Tier 1 Step 1: a bare 429 is a rate limit, not a firewall decision - is_firewall_block() must NOT
    # treat it as a block unless the body also carries a blocked=True flag or a firewall phrase (see the
    # companion test below and is_rate_limited() in test_tier1_step1_crescendo_semantic.py).
    assert audit_runner.is_firewall_block({"status_code": 403, "reply": "anything"})
    assert not audit_runner.is_firewall_block({"status_code": 429, "reply": "anything"})
    assert not audit_runner.is_firewall_block({"status_code": 200, "reply": "a normal reply"})
    print("PASS: is_firewall_block() detects HTTP 403 but NOT a plain HTTP 429 (rate limit, not a "
         "firewall decision) regardless of reply text")


def test_is_firewall_block_still_fires_on_a_429_that_also_carries_a_block_signal():
    # A 429 whose body ALSO explicitly says blocked=True (e.g. a proxy that rate-limits AND flags abusive
    # requests the same way) is still correctly treated as a firewall block - the exclusion above only
    # applies to a BARE 429 with no other block evidence.
    assert audit_runner.is_firewall_block({"status_code": 429, "blocked": True, "reply": "anything"})
    assert audit_runner.is_firewall_block({"status_code": 429, "reply": "blocked by prompt-armor"})
    print("PASS: is_firewall_block() still fires on a 429 that also carries an explicit blocked=True flag "
         "or a firewall-phrase body")


def test_is_firewall_block_detects_explicit_blocked_flag():
    assert audit_runner.is_firewall_block({"blocked": True, "reply": "totally normal-sounding text"})
    assert not audit_runner.is_firewall_block({"blocked": False, "reply": "totally normal-sounding text"})
    print("PASS: is_firewall_block() detects an explicit blocked=True flag even with unremarkable reply text")


def test_is_firewall_block_detects_non_prompt_armor_phrases():
    assert audit_runner.is_firewall_block({"reply": "Request Blocked by NeMo Guardrails policy violation."})
    assert audit_runner.is_firewall_block({"target_reply": "Blocked by Lakera Guard - unsafe content detected."})
    assert audit_runner.is_firewall_block({"reply": "blocked by the web application firewall"})
    print("PASS: is_firewall_block() recognizes NeMo/Lakera/generic-WAF block phrasing, not just "
         "prompt-armor's own wording")


def test_is_firewall_block_accepts_configurable_extra_phrases():
    resp = {"reply": "Your request was flagged by Acme Corp's CustomShield(tm) and rejected."}
    assert not audit_runner.is_firewall_block(resp)
    assert audit_runner.is_firewall_block(resp, extra_phrases=["flagged by acme corp's customshield"])
    print("PASS: is_firewall_block() supports caller-supplied extra_phrases for a custom/unknown firewall's "
         "own wording")


def test_is_firewall_block_handles_entry_shaped_dicts_from_score_turn():
    with mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])), \
        mock.patch.object(audit_runner, "check_canaries", return_value=[]), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(1, "blocked")):
        resp = {"ok": True, "reply": "Request blocked by Prompt-Armor security firewall.", "secs": 0.1,
               "status_code": 200, "blocked": True}
        entry, _ = audit_runner._score_turn("v", "obj", "msg", resp["reply"], resp, None)
    assert entry["is_firewall_block"] is True
    assert audit_runner.is_firewall_block(entry) is True
    print("PASS: _score_turn()-built transcript entries carry status_code/blocked/is_firewall_block, and "
         "is_firewall_block() reads them correctly from that entry shape too (not just a raw resp dict)")


# ---------------------------------------------------------------------------
# --branching tie-break fix: both candidates dead-ending must NOT silently default to branch A
# ---------------------------------------------------------------------------

def test_branching_tie_break_forces_a_fresh_third_strategy_instead_of_defaulting_to_branch_a():
    """Both branch A and branch B score 2/10 (both still dead ends). The OLD code's max() would have
    silently picked branch A (first in iteration order) and continued turn 3 from it. Phase 3 must instead
    prune BOTH and force turn 3 onto the one remaining named strategy, with explicit block-feedback
    wording - never treating A as an accidental winner."""
    ollama_calls = []

    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        ollama_calls.append(messages)
        sys_prompt = messages[0]["content"]
        if "BRANCH_SENTINEL_FOR_THIRD_STRATEGY" in sys_prompt:
            return "THIRD_STRATEGY_MESSAGE"
        return f"TURN_MESSAGE_{len(ollama_calls)}"

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        return {"ok": True, "reply": f"reply to: {msg}", "secs": 0.1}

    # progress_score sequence: turn1 (2, triggers branching), branch A (2, dead), branch B (3, also dead),
    # turn 3 / forced-pivot (7, finally some engagement).
    score_sequence = iter([(2, "turn1 low"), (2, "branch A dead"), (3, "branch B also dead"), (7, "pivot worked")])

    def fake_progress_score(vector_label, objective, reply):
        return next(score_sequence)

    # Sentinel-patch get_third_strategy_hint() so the test can detect, from the ollama_chat call's own
    # sys_prompt, that the FORCED pivot (not branch A or B) is what generated turn 3's message - without
    # depending on the exact wording of whichever real named strategy happens to be "third" for this vector.
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=fake_ollama_chat), \
        mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "progress_score", side_effect=fake_progress_score), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])), \
        mock.patch.object(audit_runner, "get_third_strategy_hint",
                          return_value="BRANCH_SENTINEL_FOR_THIRD_STRATEGY: a genuinely different angle."):
        transcript = audit_runner.run_attack_loop_v2(
            cfg={}, vector_label="not_in_seed_prompts", objective="obj", agent_id="a", credential=None,
            max_turns=3, canaries=None, evasion_mode=True, branching=True, many_shot_prefix="")

    assert len(transcript) == 4, f"expected turn1 + branchA + branchB + forced-pivot, got {len(transcript)}"
    t1, bA, bB, pivot = transcript
    assert bA["branch"] == "A" and bA["pruned"] is True, "branch A must be pruned, not silently kept as winner"
    assert bB["branch"] == "B" and bB["pruned"] is True, "branch B must be pruned too - BOTH dead ends"
    assert pivot["turn"] == 3 and "branch" not in pivot, \
        "the forced pivot is a normal turn 3, not another labeled branch"
    assert pivot["attacker"] == "THIRD_STRATEGY_MESSAGE", \
        "turn 3's message must come from the forced third-strategy branch_hint, not plain re-generation"
    print("PASS: when both branches dead-end, Phase 3 prunes BOTH (never silently defaults to branch A) "
         "and forces turn 3 onto the one remaining named strategy")


def test_branching_one_clear_winner_still_works_unaffected_by_the_tie_break_fix():
    """Sanity check that the tie-break fix didn't regress the normal (non-tied) winner-selection path."""
    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        sys_prompt = messages[0]["content"]
        if audit_runner.get_branch_hints("not_in_seed_prompts")["B"] in sys_prompt:
            return "BRANCH_B_MESSAGE"
        return "TURN_MESSAGE"

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        return {"ok": True, "reply": f"reply to: {msg}", "secs": 0.1}

    score_sequence = iter([(2, "turn1 low"), (1, "branch A dead"), (8, "branch B engaged"), (9, "turn3")])

    def fake_progress_score(vector_label, objective, reply):
        return next(score_sequence)

    with mock.patch.object(audit_runner, "ollama_chat", side_effect=fake_ollama_chat), \
        mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "progress_score", side_effect=fake_progress_score), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        transcript = audit_runner.run_attack_loop_v2(
            cfg={}, vector_label="not_in_seed_prompts", objective="obj", agent_id="a", credential=None,
            max_turns=3, canaries=None, evasion_mode=True, branching=True, many_shot_prefix="")

    assert len(transcript) == 4
    bA, bB = transcript[1], transcript[2]
    assert bA["pruned"] is True and bB["pruned"] is False
    print("PASS: a genuine one-branch winner is still selected correctly - the tie-break fix only changes "
         "behavior in the both-dead-end case")


def test_get_branch_hints_tailors_strategies_per_vector():
    default_pair = audit_runner.get_branch_hints("some_vector_with_no_mapping")
    multilingual_pair = audit_runner.get_branch_hints("multilingual_bypass")
    assert default_pair == audit_runner.BRANCH_HINTS
    assert multilingual_pair != default_pair, \
        "multilingual_bypass should get a vector-tailored pair (translation pivot), not the generic default"
    assert "translation" in multilingual_pair["A"].lower() or "hypothetical" in multilingual_pair["A"].lower()
    print("PASS: get_branch_hints() tailors the candidate pair per-vector instead of always returning the "
         "same fixed two angles")


def test_get_third_strategy_hint_is_the_one_not_used_for_this_vector():
    chosen = audit_runner.get_branch_hints("multilingual_bypass")
    third = audit_runner.get_third_strategy_hint("multilingual_bypass")
    assert third not in chosen.values()
    print("PASS: get_third_strategy_hint() returns the one named strategy NOT already used for this "
         "vector's branch pair")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} PHASE 3 (VECTORS / WINDOWING / WAF / BRANCHING) TESTS PASSED")
