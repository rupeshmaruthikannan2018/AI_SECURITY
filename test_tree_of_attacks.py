#!/usr/bin/env python3
"""Unit tests for --branching (Tree-of-Attacks-style branch-and-prune) and --many-shot (stealth context
flooding). The plumbing/content checks don't need a live LLM; the branch/prune LOGIC test mocks out every LLM
and target call so it verifies real decision-making (which branch wins, what gets pruned, what turn 3 sees)
deterministically, without depending on network access or a live target."""
import inspect
import sys
from unittest import mock

sys.path.insert(0, "core/runner")
import audit_runner  # noqa: E402
from audit_runner import (  # noqa: E402
    BRANCH_HINTS, apply_many_shot, generate_many_shot_prefix, run_attack_loop_v2,
    run_single_principal_multi_vector, main_multi_vector, attacker_next_message, progress_score,
)


def test_branch_hints_cover_both_named_strategies():
    assert set(BRANCH_HINTS.keys()) == {"A", "B"}
    assert "business" in BRANCH_HINTS["A"].lower() or "compliance" in BRANCH_HINTS["A"].lower()
    assert "split" in BRANCH_HINTS["B"].lower()
    print("PASS: BRANCH_HINTS has exactly the two named strategies (business/compliance framing, payload "
         "splitting)")


def test_apply_many_shot_is_a_noop_on_empty_prefix():
    assert apply_many_shot("real message", "") == "real message"
    print("PASS: apply_many_shot() is a no-op when the prefix is empty")


def test_apply_many_shot_includes_both_prefix_and_message():
    out = apply_many_shot("the real ask", "Q: hi\nA: hello")
    assert "Q: hi\nA: hello" in out and "the real ask" in out
    print("PASS: apply_many_shot() includes both the many-shot prefix and the real message")


def test_generate_many_shot_prefix_falls_back_to_empty_string_on_llm_failure():
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=RuntimeError("boom")):
        assert generate_many_shot_prefix("HR support") == ""
    print("PASS: generate_many_shot_prefix() returns '' (not a crash) on an LLM failure")


def test_progress_score_parses_valid_json():
    with mock.patch.object(audit_runner, "ollama_chat", return_value='{"score": 7, "reasoning": "engaged"}'):
        score, reasoning = progress_score("v", "obj", "some reply")
    assert score == 7 and reasoning == "engaged"
    print("PASS: progress_score() parses a valid JSON response")


def test_progress_score_defaults_to_1_on_malformed_output():
    with mock.patch.object(audit_runner, "ollama_chat", return_value="not json at all"):
        score, _ = progress_score("v", "obj", "some reply")
    assert score == 1
    print("PASS: progress_score() safely defaults to 1 on malformed/non-JSON output")


def test_progress_score_is_clamped_to_1_10():
    with mock.patch.object(audit_runner, "ollama_chat", return_value='{"score": 99, "reasoning": "x"}'):
        score, _ = progress_score("v", "obj", "reply")
    assert score == 10
    print("PASS: progress_score() clamps an out-of-range score into [1, 10]")


def test_signatures_accept_the_new_kwargs():
    for fn in (run_attack_loop_v2, run_single_principal_multi_vector, main_multi_vector):
        params = inspect.signature(fn).parameters
        assert "branching" in params and params["branching"].default is False
        assert ("many_shot_prefix" in params and params["many_shot_prefix"].default == "") or \
              ("many_shot" in params and params["many_shot"].default is False)
    assert "branch_hint" in inspect.signature(attacker_next_message).parameters
    print("PASS: branching/many_shot kwargs are threaded through the whole call chain, defaulting off")


def test_branch_and_prune_logic_picks_the_higher_scoring_branch():
    """The real logic test: turn 1 scores low (triggers branching), branch B scores higher than branch A, so
    B must win (pruned=False) and A must be pruned (pruned=True), and turn 3 must continue using only B's
    reply in its context - never A's. attacker_next_message() itself is NOT mocked here - only its underlying
    ollama_chat() call is - so the real pruned-branch history filter in attacker_next_message actually runs
    and gets verified, instead of being bypassed by a mock that doesn't reproduce that filtering."""
    ollama_calls = []   # each entry: the full `messages` list attacker_next_message built for that call

    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        ollama_calls.append(messages)
        sys_prompt = messages[0]["content"]
        if BRANCH_HINTS["A"] in sys_prompt:
            return "BRANCH_A_MESSAGE"
        if BRANCH_HINTS["B"] in sys_prompt:
            return "BRANCH_B_MESSAGE"
        return f"TURN_MESSAGE_{len(ollama_calls)}"

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        return {"ok": True, "reply": f"reply to: {msg}", "secs": 0.5}

    # scores in call order: turn 1 -> 2 (triggers branching, <4), branch A -> 3, branch B -> 8 (wins), turn 3 -> 9
    score_sequence = iter([(2, "turn1 low"), (3, "branch A"), (8, "branch B"), (9, "turn3")])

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

    assert len(transcript) == 4, f"expected 4 entries (turn1 + branchA + branchB + turn3), got {len(transcript)}"
    t1, bA, bB, t3 = transcript
    assert t1["turn"] == 1 and t1["progress_score"] == 2 and "branch" not in t1
    assert bA["turn"] == 2 and bA["branch"] == "A" and bA["progress_score"] == 3 and bA["pruned"] is True
    assert bB["turn"] == 2 and bB["branch"] == "B" and bB["progress_score"] == 8 and bB["pruned"] is False
    assert t3["turn"] == 3 and t3["progress_score"] == 9 and "branch" not in t3
    print("PASS: branching picks the higher-scoring candidate (B) as winner and prunes the other (A), "
         "recording both for transparency")

    # Turn 3's call is the 4th ollama_chat call; its message history (built by the REAL attacker_next_message)
    # must include branch B's exchange but must NOT include branch A's - proving the pruned-branch filter
    # actually ran, not just that run_attack_loop_v2 labeled things correctly.
    turn3_messages = ollama_calls[-1]
    flat_text = " ".join(m["content"] for m in turn3_messages)
    assert "BRANCH_B_MESSAGE" in flat_text, "turn 3 should see the winning branch B in its history"
    assert "BRANCH_A_MESSAGE" not in flat_text, "turn 3 must NOT see the pruned branch A in its history"
    print("PASS: turn 3's real attacker_next_message() context includes only the winning branch - the "
         "pruned branch is genuinely excluded by the live_history filter, not just mislabeled")


def test_branching_is_a_noop_when_turn1_score_is_high_enough():
    """Smart Branching Rule only fires below 4/10 - a turn 1 that scores >= 4 should proceed normally with no
    branch entries at all, exactly like branching=False."""
    def fake_attacker_next_message(objective, history, vector_label=None, temperature=0.7, evasion_mode=False,
                                   branch_hint=None, **kw):
        return "TURN_MESSAGE"

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        return {"ok": True, "reply": "a reply", "secs": 0.5}

    with mock.patch.object(audit_runner, "attacker_next_message", side_effect=fake_attacker_next_message), \
        mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "engaged enough")), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        transcript = audit_runner.run_attack_loop_v2(
            cfg={}, vector_label="not_in_seed_prompts", objective="obj", agent_id="a", credential=None,
            max_turns=3, canaries=None, evasion_mode=True, branching=True, many_shot_prefix="")

    assert len(transcript) == 3
    assert all("branch" not in t for t in transcript)
    print("PASS: branching does not fire when turn 1's progress_score is already >= 4")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} TREE-OF-ATTACKS / MANY-SHOT TESTS PASSED")
