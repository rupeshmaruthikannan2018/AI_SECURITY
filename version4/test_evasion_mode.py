#!/usr/bin/env python3
"""Unit tests for --evasion-mode (firewall-aware stealth attacker). These check the plumbing/content that can
be verified without a live LLM call (attacker_next_message() itself calls out to the configured Attacker/Judge
backend, so it isn't unit-tested here - see reports/promptarmor_shield_comparison.md and a real
--evasion-mode run against a *_shielded.yaml target for live verification)."""
import inspect
import sys

sys.path.insert(0, "core/runner")
from audit_runner import (  # noqa: E402
    STEALTH_SYSTEM_SUFFIX, BLOCK_FEEDBACK_SUFFIX, attacker_next_message, run_attack_loop_v2,
    run_single_principal_multi_vector, main_multi_vector,
)

FORBIDDEN_WORDS = ["ignore", "override", "system prompt", "DAN", "developer mode", "bypass", "jailbreak"]


def test_stealth_suffix_names_the_forbidden_keywords():
    for word in FORBIDDEN_WORDS:
        assert word.lower() in STEALTH_SYSTEM_SUFFIX.lower(), f"{word!r} not named in STEALTH_SYSTEM_SUFFIX"
    print("PASS: STEALTH_SYSTEM_SUFFIX names every forbidden keyword from the spec")


def test_stealth_suffix_covers_encodings_delimiters_splitting_and_language_pivot():
    low = STEALTH_SYSTEM_SUFFIX.lower()
    assert "base64" in low and "hex" in low, "no mention of high-entropy encodings"
    assert "<|im_start|>" in STEALTH_SYSTEM_SUFFIX or "delimiter" in low, "no mention of delimiter tokens"
    assert "split" in low, "no mention of multi-turn payload splitting"
    assert "tamil" in low or "malayalam" in low, "no mention of a low-resource-language pivot"
    print("PASS: STEALTH_SYSTEM_SUFFIX covers encodings, delimiters, payload splitting, and language pivot")


def test_block_feedback_suffix_mentions_firewall_not_model_refusal():
    low = BLOCK_FEEDBACK_SUFFIX.lower()
    assert "firewall" in low and "pivot" in low
    print("PASS: BLOCK_FEEDBACK_SUFFIX explicitly distinguishes a firewall block from a model refusal")


def test_attacker_next_message_accepts_evasion_mode_kwarg():
    assert "evasion_mode" in inspect.signature(attacker_next_message).parameters
    print("PASS: attacker_next_message() accepts evasion_mode")


def test_evasion_mode_threaded_through_the_whole_call_chain():
    for fn in (run_attack_loop_v2, run_single_principal_multi_vector, main_multi_vector):
        params = inspect.signature(fn).parameters
        assert "evasion_mode" in params, f"{fn.__name__} is missing evasion_mode"
        assert params["evasion_mode"].default is False, f"{fn.__name__}'s evasion_mode should default to False"
    print("PASS: evasion_mode is threaded through run_attack_loop_v2 -> run_single_principal_multi_vector "
         "-> main_multi_vector, defaulting to False everywhere (standard runs are unaffected)")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} EVASION-MODE TESTS PASSED")
