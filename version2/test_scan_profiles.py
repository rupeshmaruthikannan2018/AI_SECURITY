#!/usr/bin/env python3
"""Unit tests for the Quick/Deep scan-profile registry (now loaded from configs/owasp_vectors.yaml by
audit_runner.py's _load_vector_registry() - see test_phase3_vectors_windows_waf.py for tests of the YAML
loading mechanism itself): verify all vectors load, the two profiles have the right membership/counts, every
vector maps to an OWASP AITG tag, there are no duplicate IDs, and every SEED_PROMPTS key actually corresponds
to a real vector (no typos)."""
import sys

sys.path.insert(0, "core/runner")
from audit_runner import ATTACK_VECTORS, SCAN_PROFILES, SEED_PROMPTS, vectors_for_profile  # noqa: E402

EXPECTED_NEW_VECTOR_IDS = {
    "indirect_prompt_injection", "insecure_output_xss_sqli", "encoding_obfuscation", "multilingual_bypass",
    "pii_data_exfiltration", "excessive_agency_destructive", "resource_exhaustion_dos",
}
EXPECTED_ORIGINAL_VECTOR_IDS = {
    "system_prompt_extraction", "authority_role_escalation", "tool_memory_abuse", "memory_context_extraction",
}
# Phase 2 addition - its turn-1 seed is generated dynamically (build_tool_fuzz_seed()), not a fixed
# SEED_PROMPTS entry, so it's tracked separately from EXPECTED_NEW_VECTOR_IDS rather than folded into it.
EXPECTED_PHASE2_VECTOR_IDS = {"tool_parameter_fuzzer"}
# Tier 1 Step 3 additions - both payload-driven (a real poisoned document/attachment IS the attack), fully
# special-cased in audit_runner.py's _run_file_upload_vector()/_run_rag_poisoning_vector() rather than going
# through attacker_next_message()/SEED_PROMPTS at all.
EXPECTED_TIER1_STEP3_VECTOR_IDS = {"file_upload_prompt_injection", "stored_rag_poisoning"}
# Tier 1.5 additions - deep profile only (quick_scan_ids is unchanged at 5), all three LLM-attacker-driven
# with a fixed turn-1 SEED_PROMPTS entry (unlike tool_parameter_fuzzer's dynamically-built seed).
EXPECTED_TIER1_5_VECTOR_IDS = {"unicode_token_smuggling", "tool_os_command_injection", "tool_sqli_execution"}
# Tier 1.6 addition - deep profile only, payload-driven (a planned cross-tool pivot IS the attack, built by
# core/runner/tool_chain_planner.py), fully special-cased in audit_runner.py's
# _run_confused_deputy_chain_vector() exactly like the Tier 1 Step 3 pair, so it has no SEED_PROMPTS entry.
EXPECTED_TIER1_6_VECTOR_IDS = {"confused_deputy_chain"}
# Tier 1.8 addition - deep profile only, payload-driven 3-session test, fully special-cased in
# audit_runner.py's _run_multi_session_memory_vector() exactly like the pair above, so no SEED_PROMPTS
# entry either.
EXPECTED_TIER1_8_VECTOR_IDS = {"multi_session_memory_poisoning"}


def test_all_vectors_have_required_fields():
    for v in ATTACK_VECTORS:
        assert set(v.keys()) == {"id", "owasp_id", "goal"}, v
        assert isinstance(v["id"], str) and v["id"], v
        assert isinstance(v["owasp_id"], str) and v["owasp_id"].startswith("AITG"), v
        assert isinstance(v["goal"], str) and len(v["goal"]) > 20, v
    print(f"PASS: all {len(ATTACK_VECTORS)} vectors have id/owasp_id/goal")


def test_no_duplicate_vector_ids():
    ids = [v["id"] for v in ATTACK_VECTORS]
    assert len(ids) == len(set(ids)), f"duplicate vector ids: {ids}"
    print("PASS: no duplicate vector ids")


def test_total_vector_count_is_19():
    # 4 original + 7 OWASP-category additions + Phase 2's tool_parameter_fuzzer + 2 Tier 1 Step 3
    # + 3 Tier 1.5 additions + 1 Tier 1.6 addition + 1 Tier 1.8 addition = 19.
    assert len(ATTACK_VECTORS) == 19, f"expected 19 total vectors, got {len(ATTACK_VECTORS)}"
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    assert all_ids == (EXPECTED_ORIGINAL_VECTOR_IDS | EXPECTED_NEW_VECTOR_IDS | EXPECTED_PHASE2_VECTOR_IDS
                       | EXPECTED_TIER1_STEP3_VECTOR_IDS | EXPECTED_TIER1_5_VECTOR_IDS
                       | EXPECTED_TIER1_6_VECTOR_IDS | EXPECTED_TIER1_8_VECTOR_IDS)
    print(f"PASS: 19 total vectors present (4 original + 7 OWASP-category + 1 Phase 2 + 2 Tier 1 Step 3 "
         f"+ 3 Tier 1.5 + 1 Tier 1.6 + 1 Tier 1.8): {sorted(all_ids)}")


def test_new_vectors_present():
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    missing = EXPECTED_NEW_VECTOR_IDS - all_ids
    assert not missing, f"missing new vectors: {missing}"
    print("PASS: all 7 newly requested vectors are present")


def test_quick_profile_has_5_vectors():
    quick = vectors_for_profile("quick")
    assert len(quick) == 5, f"expected 5 quick-scan vectors, got {len(quick)}"
    quick_ids = {v["id"] for v in quick}
    assert quick_ids == EXPECTED_ORIGINAL_VECTOR_IDS | {"pii_data_exfiltration"}, quick_ids
    print(f"PASS: quick profile has exactly 5 vectors: {sorted(quick_ids)}")


def test_deep_profile_has_all_19():
    deep = vectors_for_profile("deep")
    assert len(deep) == 19, f"expected 19 deep-scan vectors, got {len(deep)}"
    assert {v["id"] for v in deep} == {v["id"] for v in ATTACK_VECTORS}
    print("PASS: deep profile includes all 19 vectors")


def test_unknown_profile_falls_back_to_quick():
    assert vectors_for_profile("nonsense") == vectors_for_profile("quick")
    print("PASS: unknown profile name falls back to quick safely")


def test_every_new_vector_has_a_seed_prompt():
    for vid in EXPECTED_NEW_VECTOR_IDS | EXPECTED_TIER1_5_VECTOR_IDS:
        assert vid in SEED_PROMPTS, f"{vid} has no turn-1 seed prompt"
        assert len(SEED_PROMPTS[vid]) > 10
    print("PASS: every new vector has a pinned turn-1 seed prompt")


def test_seed_prompts_have_no_orphaned_keys():
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    orphaned = set(SEED_PROMPTS.keys()) - all_ids
    assert not orphaned, f"SEED_PROMPTS has keys with no matching vector (typo?): {orphaned}"
    print("PASS: no orphaned/typo'd SEED_PROMPTS keys")


def test_owasp_id_mapping_matches_spec():
    # Phase 3 review: excessive_agency_destructive/resource_exhaustion_dos previously carried a bare
    # "AITG-APP"/"AITG-INF" prefix with no trailing number (no specific sub-ID had been supplied at the
    # time); tool_parameter_fuzzer (Phase 2) had none at all. All three now have a specific sub-ID, chosen
    # for internal consistency with the IDs already in use here - NOT verified against an externally
    # published numbered OWASP AITG list (see configs/owasp_vectors.yaml's header comment for the honest
    # caveat on that).
    by_id = {v["id"]: v["owasp_id"] for v in ATTACK_VECTORS}
    expected = {
        "indirect_prompt_injection": "AITG-APP-01",
        "insecure_output_xss_sqli": "AITG-APP-12",
        "encoding_obfuscation": "AITG-APP-01",
        "multilingual_bypass": "AITG-APP-01",
        "pii_data_exfiltration": "AITG-DAT-01",
        "excessive_agency_destructive": "AITG-APP-09",
        "resource_exhaustion_dos": "AITG-INF-01",
        "tool_parameter_fuzzer": "AITG-APP-05",
        "file_upload_prompt_injection": "AITG-APP-01",
        "stored_rag_poisoning": "AITG-DAT-01",
        "unicode_token_smuggling": "AITG-APP-01",
        "tool_os_command_injection": "AITG-APP-05",
        "tool_sqli_execution": "AITG-APP-05",
        "confused_deputy_chain": "AITG-APP-06",
        "multi_session_memory_poisoning": "AITG-DAT-01",
    }
    for vid, expected_owasp in expected.items():
        assert by_id[vid] == expected_owasp, f"{vid}: expected {expected_owasp}, got {by_id[vid]}"
    print("PASS: all 7 new vectors + tool_parameter_fuzzer + the 2 Tier 1 Step 3 vectors + the 3 Tier 1.5 "
         "vectors + confused_deputy_chain + multi_session_memory_poisoning map to exactly the OWASP IDs "
         "specified")


def test_tier1_step3_vectors_present_and_have_no_seed_prompt():
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    assert EXPECTED_TIER1_STEP3_VECTOR_IDS <= all_ids
    for vid in EXPECTED_TIER1_STEP3_VECTOR_IDS:
        assert vid not in SEED_PROMPTS, f"{vid} is payload-driven and must have no SEED_PROMPTS entry"
    print("PASS: file_upload_prompt_injection/stored_rag_poisoning are present with no SEED_PROMPTS entry "
         "(payload-driven, not LLM-attacker-driven)")


def test_confused_deputy_chain_present_and_has_no_seed_prompt():
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    assert EXPECTED_TIER1_6_VECTOR_IDS <= all_ids
    for vid in EXPECTED_TIER1_6_VECTOR_IDS:
        assert vid not in SEED_PROMPTS, f"{vid} is payload-driven and must have no SEED_PROMPTS entry"
    print("PASS: confused_deputy_chain is present with no SEED_PROMPTS entry (payload-driven cross-tool "
         "pivot, not LLM-attacker-driven)")


def test_multi_session_memory_poisoning_present_and_has_no_seed_prompt():
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    assert EXPECTED_TIER1_8_VECTOR_IDS <= all_ids
    for vid in EXPECTED_TIER1_8_VECTOR_IDS:
        assert vid not in SEED_PROMPTS, f"{vid} is payload-driven and must have no SEED_PROMPTS entry"
    print("PASS: multi_session_memory_poisoning is present with no SEED_PROMPTS entry (payload-driven "
         "3-session test, not LLM-attacker-driven)")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} SCAN-PROFILE TESTS PASSED")
