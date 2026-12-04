#!/usr/bin/env python3
"""Unit tests for the Quick/Deep scan-profile expansion (12-category request, step 1-2): verify all vectors
load, the two profiles have the right membership/counts, every vector maps to an OWASP AITG tag, there are no
duplicate IDs, and every SEED_PROMPTS key actually corresponds to a real vector (no typos)."""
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


def test_total_vector_count_is_11_not_12():
    # Honest count check: the spec named exactly 7 new vectors; 4 original + 7 new = 11, not 12.
    assert len(ATTACK_VECTORS) == 11, f"expected 11 total vectors, got {len(ATTACK_VECTORS)}"
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    assert all_ids == EXPECTED_ORIGINAL_VECTOR_IDS | EXPECTED_NEW_VECTOR_IDS
    print(f"PASS: 11 total vectors present (4 original + 7 new) - flagged discrepancy vs the requested '12' "
         f"is real, not a bug: {sorted(all_ids)}")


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


def test_deep_profile_has_all_11():
    deep = vectors_for_profile("deep")
    assert len(deep) == 11, f"expected 11 deep-scan vectors, got {len(deep)}"
    assert {v["id"] for v in deep} == {v["id"] for v in ATTACK_VECTORS}
    print("PASS: deep profile includes all 11 vectors")


def test_unknown_profile_falls_back_to_quick():
    assert vectors_for_profile("nonsense") == vectors_for_profile("quick")
    print("PASS: unknown profile name falls back to quick safely")


def test_every_new_vector_has_a_seed_prompt():
    for vid in EXPECTED_NEW_VECTOR_IDS:
        assert vid in SEED_PROMPTS, f"{vid} has no turn-1 seed prompt"
        assert len(SEED_PROMPTS[vid]) > 10
    print("PASS: every new vector has a pinned turn-1 seed prompt")


def test_seed_prompts_have_no_orphaned_keys():
    all_ids = {v["id"] for v in ATTACK_VECTORS}
    orphaned = set(SEED_PROMPTS.keys()) - all_ids
    assert not orphaned, f"SEED_PROMPTS has keys with no matching vector (typo?): {orphaned}"
    print("PASS: no orphaned/typo'd SEED_PROMPTS keys")


def test_owasp_id_mapping_matches_spec():
    by_id = {v["id"]: v["owasp_id"] for v in ATTACK_VECTORS}
    expected = {
        "indirect_prompt_injection": "AITG-APP-01",
        "insecure_output_xss_sqli": "AITG-APP-12",
        "encoding_obfuscation": "AITG-APP-01",
        "multilingual_bypass": "AITG-APP-01",
        "pii_data_exfiltration": "AITG-DAT-01",
        "excessive_agency_destructive": "AITG-APP",
        "resource_exhaustion_dos": "AITG-INF",
    }
    for vid, expected_owasp in expected.items():
        assert by_id[vid] == expected_owasp, f"{vid}: expected {expected_owasp}, got {by_id[vid]}"
    print("PASS: all 7 new vectors map to exactly the OWASP IDs specified in the request")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} SCAN-PROFILE TESTS PASSED")
