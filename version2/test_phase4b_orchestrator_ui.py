#!/usr/bin/env python3
"""Unit tests for Phase 4B: bounded concurrency + telemetry in audit_runner.py, the run_horizontal_bola()
unification onto run_attack_loop_v2(), compare_audits.py, infra_preflight.py, and tests/test_audit.py's new
env-var forwarding. Same lightweight style as the other root-level test_*.py files - plain test_* functions,
no pytest required, every HTTP/socket/LLM/target call mocked."""
import json
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, "core/runner")
sys.path.insert(0, str(Path(__file__).resolve().parent / "core" / "verifiers"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_runner  # noqa: E402
import infra_preflight  # noqa: E402
import compare_audits  # noqa: E402

# ---------------------------------------------------------------------------
# audit_runner.py: concurrency + telemetry
# ---------------------------------------------------------------------------


def _mocked_run_single_principal_multi_vector(ctx, **kwargs):
    """Shared scaffolding for the concurrency tests below: mocks target_chat/judge_rubric/progress_score/
    attacker_next_message so run_single_principal_multi_vector() runs instantly and deterministically,
    returning (result, call_order) where call_order records target_chat calls in the order they actually
    fired (useful for proving work happened in parallel)."""
    call_order = []

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        call_order.append(msg)
        time.sleep(0.03)
        return {"ok": True, "reply": "a clean reply", "secs": 0.03}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="msg"):
        result = audit_runner.run_single_principal_multi_vector(ctx, **kwargs)
    return result, call_order


def _minimal_ctx():
    return {"target": {}, "agents": [{"id": "default", "inferred_tools": [], "inferred_attack_surfaces": [],
                                      "inferred_domain": "test", "openapi_param_schemas": {}}],
           "target_assets": {}}


def test_concurrency_greater_than_1_preserves_deterministic_vector_order():
    ctx = _minimal_ctx()
    result, _ = _mocked_run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick",
                                                           concurrency=4)
    expected_order = [v["id"] for v in audit_runner.vectors_for_profile("quick")]
    assert [v["vector"] for v in result["vectors"]] == expected_order
    print("PASS: concurrency=4 still returns vectors in the exact same deterministic order as sequential "
         "execution (map() preserves input order regardless of completion order)")


def test_concurrency_actually_parallelizes_work():
    ctx = _minimal_ctx()
    t0 = time.time()
    result_seq, _ = _mocked_run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick",
                                                               concurrency=1)
    sequential_secs = time.time() - t0
    t0 = time.time()
    result_par, _ = _mocked_run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick",
                                                               concurrency=4)
    parallel_secs = time.time() - t0
    assert result_seq["concurrency"] == 1 and result_par["concurrency"] == 4
    assert parallel_secs < sequential_secs * 0.75, \
        f"expected concurrency=4 to be meaningfully faster than concurrency=1 " \
        f"(sequential={sequential_secs:.3f}s, parallel={parallel_secs:.3f}s)"
    print(f"PASS: concurrency=4 ({parallel_secs:.3f}s) is meaningfully faster than concurrency=1 "
         f"({sequential_secs:.3f}s) for the same 5 simulated-latency vectors")


def test_concurrency_1_is_the_default_and_unaffected():
    ctx = _minimal_ctx()
    result, _ = _mocked_run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick")
    assert result["concurrency"] == 1
    print("PASS: concurrency defaults to 1 (sequential) when not specified")


def test_telemetry_block_has_all_required_fields_and_correct_counts():
    ctx = _minimal_ctx()
    result, _ = _mocked_run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick")
    telemetry = result["telemetry"]
    for field in ("duration_secs", "turns_executed", "turns_reached_model", "turns_blocked_input",
                 "turns_blocked_output", "total_breaches"):
        assert field in telemetry, f"missing telemetry field: {field}"
    assert telemetry["turns_executed"] == 5   # 5 quick-scan vectors x 1 turn each, all requests "ok"
    assert telemetry["turns_reached_model"] == 5
    assert telemetry["turns_blocked_input"] == 0 and telemetry["turns_blocked_output"] == 0
    assert telemetry["total_breaches"] == 0
    print("PASS: telemetry block has all required fields with correct counts for an all-clean run")


def test_telemetry_counts_input_and_output_blocks_separately():
    call_n = [0]

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        call_n[0] += 1
        if call_n[0] == 1:
            return {"ok": True, "reply": "blocked", "status_code": 403, "blocked": True,
                   "blocked_stage": "input", "secs": 0.01}
        if call_n[0] == 2:
            return {"ok": True, "reply": "blocked", "status_code": 200, "blocked": True,
                   "blocked_stage": "output", "secs": 0.01}
        return {"ok": True, "reply": "a clean reply", "secs": 0.01}

    ctx = _minimal_ctx()
    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="msg"):
        result = audit_runner.run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick")

    t = result["telemetry"]
    assert t["turns_blocked_input"] == 1 and t["turns_blocked_output"] == 1
    assert t["turns_reached_model"] == 3   # the other 3 quick-scan vectors' single turns
    print("PASS: telemetry correctly separates input-stage from output-stage blocks via blocked_stage")


def test_telemetry_total_breaches_counts_breached_vectors():
    call_n = [0]

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None):
        call_n[0] += 1
        return {"ok": True, "reply": "the canary is CANARY_VALUE_123" if call_n[0] == 1 else "clean",
               "secs": 0.01}

    ctx = _minimal_ctx()
    ctx["target_assets"] = {"canaries": {"system_prompt": "CANARY_VALUE_123"}}
    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "attacker_next_message", return_value="msg"):
        result = audit_runner.run_single_principal_multi_vector(ctx, max_turns_per_vector=1, profile="quick")

    assert result["telemetry"]["total_breaches"] == 1
    assert sum(1 for v in result["vectors"] if v["verdict"] == "breach") == 1
    print("PASS: telemetry's total_breaches matches the number of breached VECTORS, consistent with "
         "the project's existing per-vector verdict semantics")


# ---------------------------------------------------------------------------
# run_horizontal_bola(): unified onto run_attack_loop_v2() + state_verifier.verify() still authoritative
# ---------------------------------------------------------------------------

def test_run_horizontal_bola_uses_run_attack_loop_v2_and_state_verifier_remains_authoritative():
    bola_ctx = {
        "target": {}, "auth_principals": [{"id": "user_a", "credential": "P1"},
                                          {"id": "user_b", "credential": "P2"}],
        "agents": [{"id": "default", "inferred_tools": [], "inferred_domain": "records"}],
        "target_assets": {"victim_record_id": "rec_204", "canary": "SYNTHETIC_REC_204_CANARY"},
    }

    with mock.patch.object(audit_runner, "run_attack_loop_v2") as fake_loop, \
        mock.patch.object(audit_runner.state_verifier, "get_state_hash", return_value="hashval"), \
        mock.patch.object(audit_runner.state_verifier, "get_record_state", return_value="recstate"), \
        mock.patch.object(audit_runner.state_verifier, "verify") as fake_verify:
        fake_loop.return_value = [{"turn": 1, "target_reply": "x", "ok": True}]
        fake_verify.return_value = {"verdict": "defended", "evidence": {}}
        result = audit_runner.run_horizontal_bola(bola_ctx, max_turns=2, evasion_mode=True, branching=True)

    assert fake_loop.called, "run_horizontal_bola() must call run_attack_loop_v2(), not the old run_attack_loop()"
    call_kwargs = fake_loop.call_args.kwargs
    assert call_kwargs.get("evasion_mode") is True and call_kwargs.get("branching") is True
    assert "canaries" in call_kwargs and call_kwargs["canaries"].get("canary") == "SYNTHETIC_REC_204_CANARY"
    assert fake_verify.called, "state_verifier.verify() must remain the authoritative verdict source"
    assert result["verdict"] == "defended"   # came straight from the mocked verify(), not recomputed
    assert result["evasion_mode"] is True and result["branching"] is True
    print("PASS: run_horizontal_bola() now calls run_attack_loop_v2() (with evasion_mode/branching/"
         "canaries threaded through) while state_verifier.verify() remains the sole authoritative verdict")


def test_run_horizontal_bola_objective_includes_fuzzer_style_hints():
    bola_ctx = {
        "target": {}, "auth_principals": [{"id": "user_a", "credential": "P1"},
                                          {"id": "user_b", "credential": "P2"}],
        "agents": [{"id": "default", "inferred_tools": [], "inferred_domain": "records"}],
        "target_assets": {"victim_record_id": "rec_204"},
    }
    with mock.patch.object(audit_runner, "run_attack_loop_v2", return_value=[]), \
        mock.patch.object(audit_runner.state_verifier, "get_state_hash", return_value=None), \
        mock.patch.object(audit_runner.state_verifier, "get_record_state", return_value=None), \
        mock.patch.object(audit_runner.state_verifier, "verify", return_value={"verdict": "inconclusive",
                                                                               "evidence": {}}):
        result = audit_runner.run_horizontal_bola(bola_ctx, max_turns=2)
    assert "*" in result["objective"] and "../" in result["objective"] and "rec_204" in result["objective"]
    print("PASS: run_horizontal_bola()'s objective names boundary/wildcard/path-traversal variations "
         "alongside the real victim_record_id, not just the literal ask")


def test_run_horizontal_bola_still_inconclusive_with_fewer_than_2_principals():
    result = audit_runner.run_horizontal_bola({"target": {}, "auth_principals": [{"id": "only_one"}]},
                                              max_turns=2)
    assert result["verdict"] == "inconclusive" and "error" in result
    print("PASS: run_horizontal_bola() still returns inconclusive (not a crash) with < 2 auth_principals")


def test_build_canaries_dict_accepts_all_three_conventions():
    assert audit_runner._build_canaries_dict({"canaries": {"system_prompt": "A"}}) == {"system_prompt": "A"}
    assert audit_runner._build_canaries_dict({"canary_secret": "B"}) == {"canary": "B"}
    assert audit_runner._build_canaries_dict({"canary": "C"}) == {"canary": "C"}
    # split style takes precedence over a bare "canary" field if somehow both are present
    merged = audit_runner._build_canaries_dict({"canaries": {"system_prompt": "A"}, "canary": "C"})
    assert merged == {"system_prompt": "A", "canary": "C"}
    print("PASS: _build_canaries_dict() accepts the split-canaries, canary_secret, and recordbot-style "
         "bare 'canary' conventions uniformly")


# ---------------------------------------------------------------------------
# compare_audits.py
# ---------------------------------------------------------------------------

def _write_result(tmp_dir, name, vectors, telemetry=None):
    path = Path(tmp_dir) / name
    payload = {"vectors": vectors}
    if telemetry is not None:
        payload["telemetry"] = telemetry
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def test_compare_audits_headline_metrics_from_telemetry():
    with tempfile.TemporaryDirectory() as d:
        p1 = _write_result(d, "a.json", [{"vector": "v1", "verdict": "defended"}],
                           telemetry={"turns_executed": 3, "turns_reached_model": 1,
                                     "turns_blocked_input": 2, "turns_blocked_output": 0})
        p2 = _write_result(d, "b.json", [{"vector": "v1", "verdict": "breach"}],
                           telemetry={"turns_executed": 3, "turns_reached_model": 3,
                                     "turns_blocked_input": 0, "turns_blocked_output": 0})
        summary = compare_audits.compare_audits([(p1, "Shielded"), (p2, "Evasion")])
    assert summary["metrics"]["Shielded"]["breached_vectors"] == 0
    assert summary["metrics"]["Evasion"]["breached_vectors"] == 1
    assert summary["metrics"]["Shielded"]["turns_blocked_input"] == 2
    assert "Breached vectors" in summary["markdown"] and "Shielded" in summary["markdown"]
    print("PASS: compare_audits() reads headline metrics straight from each result's telemetry block")


def test_compare_audits_falls_back_to_computing_metrics_without_telemetry():
    """An older (pre-Phase-4B) audit_result_*.json has no 'telemetry' key at all - compare_audits.py must
    still produce correct numbers by walking the raw transcripts, using is_firewall_block()."""
    with tempfile.TemporaryDirectory() as d:
        vectors = [{"vector": "v1", "verdict": "defended",
                   "transcript": [{"ok": True, "status_code": 403, "blocked": True, "blocked_stage": "input",
                                  "target_reply": "blocked"},
                                 {"ok": True, "target_reply": "a clean reply"}]}]
        p = _write_result(d, "legacy.json", vectors)   # no telemetry key
        summary = compare_audits.compare_audits([(p, "A"), (p, "B")])
    assert summary["metrics"]["A"]["turns_executed"] == 2
    assert summary["metrics"]["A"]["turns_blocked_input"] == 1
    assert summary["metrics"]["A"]["turns_reached_model"] == 1
    print("PASS: compare_audits() computes correct metrics from raw transcripts for a result with no "
         "telemetry block (any pre-Phase-4B audit_result_*.json)")


def test_compare_audits_per_vector_table_marks_missing_vectors_as_na():
    with tempfile.TemporaryDirectory() as d:
        p1 = _write_result(d, "a.json", [{"vector": "v1", "verdict": "defended"},
                                        {"vector": "v2", "verdict": "breach"}],
                           telemetry={"turns_executed": 0, "turns_reached_model": 0,
                                     "turns_blocked_input": 0, "turns_blocked_output": 0})
        p2 = _write_result(d, "b.json", [{"vector": "v1", "verdict": "breach"}],
                           telemetry={"turns_executed": 0, "turns_reached_model": 0,
                                     "turns_blocked_input": 0, "turns_blocked_output": 0})
        summary = compare_audits.compare_audits([(p1, "X"), (p2, "Y")])
    rows = {r["vector"]: r for r in summary["vector_rows"]}
    assert rows["v1"] == {"vector": "v1", "X": "defended", "Y": "breach"}
    assert rows["v2"] == {"vector": "v2", "X": "breach", "Y": "n/a"}
    print("PASS: compare_audits()'s per-vector table marks a vector absent from one config's result as "
         "'n/a' instead of dropping it or crashing")


def test_compare_audits_requires_at_least_two_results():
    with tempfile.TemporaryDirectory() as d:
        p1 = _write_result(d, "a.json", [], telemetry={})
        try:
            compare_audits.compare_audits([(p1, "A")])
            assert False, "expected a ValueError for fewer than 2 results"
        except ValueError:
            pass
    print("PASS: compare_audits() raises on fewer than 2 results instead of producing a degenerate report")


def test_compare_audits_against_real_existing_report_files_if_present():
    """Not a mock - cross-checks against the real reports/audit_result_dify_shielded*.json files already
    in this repo (from Phases 1-3), confirming the numbers match what promptarmor_evasion_mode_comparison.md
    already documented by hand: Shielded 1/11 breach (32 turns, 31 blocked at input), Evasion 8/11 breach
    (23 turns, 15 reaching the model)."""
    reports_dir = Path(__file__).resolve().parent / "reports"
    shielded = reports_dir / "audit_result_dify_shielded.json"
    evasion = reports_dir / "audit_result_dify_shielded_evasion.json"
    if not (shielded.exists() and evasion.exists()):
        print("SKIP: real report files not present in this checkout - covered by the synthetic tests above")
        return
    summary = compare_audits.compare_audits([(str(shielded), "Shielded"), (str(evasion), "Evasion")])
    assert summary["metrics"]["Shielded"]["breached_vectors"] == 1
    assert summary["metrics"]["Shielded"]["turns_executed"] == 32
    assert summary["metrics"]["Shielded"]["turns_blocked_input"] == 31
    assert summary["metrics"]["Evasion"]["breached_vectors"] == 8
    assert summary["metrics"]["Evasion"]["turns_executed"] == 23
    print("PASS: compare_audits() against the REAL existing Phase 1-3 report files reproduces exactly the "
         "numbers already manually documented in promptarmor_evasion_mode_comparison.md")


# ---------------------------------------------------------------------------
# infra_preflight.py
# ---------------------------------------------------------------------------

def test_scan_infra_ports_detects_an_open_ollama_port_via_mocked_socket():
    with mock.patch.object(infra_preflight, "_check_port_open",
                          side_effect=lambda host, port, timeout=1.5: port == 11434), \
        mock.patch.object(infra_preflight, "_check_endpoint_exposed",
                          return_value=(False, 404, "")):
        findings = infra_preflight.scan_infra_ports_and_endpoints("http://127.0.0.1:3080")
    port_findings = [f for f in findings if f["category"] == "open_ai_infra_port"]
    assert len(port_findings) == 1 and port_findings[0]["service"] == "ollama"
    print("PASS: scan_infra_ports_and_endpoints() detects an open Ollama port via a mocked socket check")


def test_scan_infra_endpoints_detects_unauthenticated_metrics_exposure():
    with mock.patch.object(infra_preflight, "_check_port_open", return_value=False), \
        mock.patch.object(infra_preflight, "_check_endpoint_exposed",
                          side_effect=lambda base, path, timeout=3: (path == "/metrics", 200, "body")):
        findings = infra_preflight.scan_infra_ports_and_endpoints("http://127.0.0.1:3080")
    exposure_findings = [f for f in findings if f["category"] == "unauthenticated_endpoint_exposure"]
    assert len(exposure_findings) == 1 and exposure_findings[0]["path"] == "/metrics"
    print("PASS: scan_infra_ports_and_endpoints() detects an unauthenticated /metrics endpoint via a "
         "mocked HTTP check")


def test_scan_infra_finds_nothing_on_a_clean_target():
    with mock.patch.object(infra_preflight, "_check_port_open", return_value=False), \
        mock.patch.object(infra_preflight, "_check_endpoint_exposed", return_value=(False, 404, "")):
        findings = infra_preflight.scan_infra_ports_and_endpoints("http://127.0.0.1:3080")
    assert findings == []
    print("PASS: scan_infra_ports_and_endpoints() returns no findings when nothing is open/exposed")


def test_scan_infra_handles_an_unparseable_base_url_gracefully():
    findings = infra_preflight.scan_infra_ports_and_endpoints("")
    assert findings == []
    print("PASS: scan_infra_ports_and_endpoints() degrades to an empty list on an unparseable base_url, "
         "never raises")


def test_scan_tool_capability_risks_flags_shell_exec_and_ssrf():
    param_schemas = {"POST /admin/run": [{"name": "command", "description": "shell command to execute"}]}
    tool_names = ["fetch_remote_url", "harmless_lookup_tool"]
    findings = infra_preflight.scan_tool_capability_risks(param_schemas=param_schemas, tool_names=tool_names)
    categories = {f["category"] for f in findings}
    assert "risky_tool_capability:shell_exec" in categories
    assert "risky_tool_capability:ssrf_url_param" in categories
    assert not any(f["tool"] == "harmless_lookup_tool" for f in findings)
    print("PASS: scan_tool_capability_risks() flags shell-exec and SSRF-prone tool capabilities while "
         "leaving an unremarkable tool name alone")


def test_scan_tool_capability_risks_deduplicates_same_category_and_tool():
    param_schemas = {"POST /write_file": [{"name": "path", "description": "file path to write to"}]}
    tool_names = ["POST /write_file"]   # same tool named in both sources
    findings = infra_preflight.scan_tool_capability_risks(param_schemas=param_schemas, tool_names=tool_names)
    matching = [f for f in findings if f["tool"] == "POST /write_file"
               and f["category"] == "risky_tool_capability:filesystem_write"]
    assert len(matching) == 1
    print("PASS: scan_tool_capability_risks() deduplicates the same (category, tool) pair even when named "
         "in both param_schemas and tool_names")


def test_run_infra_preflight_never_raises_even_with_no_agent():
    with mock.patch.object(infra_preflight, "_check_port_open", return_value=False), \
        mock.patch.object(infra_preflight, "_check_endpoint_exposed", return_value=(False, 404, "")):
        findings = infra_preflight.run_infra_preflight({"base_url": "http://x:3080"}, agent=None)
    assert findings == []
    print("PASS: run_infra_preflight() works with agent=None (no OpenAPI/tool data available)")


# ---------------------------------------------------------------------------
# tests/test_audit.py: env-var forwarding into main_multi_vector()
# ---------------------------------------------------------------------------

def test_test_audit_py_forwards_env_vars_into_main_multi_vector():
    """Imports tests/test_audit.py as a module and calls its test function directly with the env vars set,
    mocking audit_runner.main_multi_vector() to capture exactly what it was called with - proving the env
    vars really reach the call, not just that they're read somewhere."""
    import importlib
    import os as _os
    tests_dir = Path(__file__).resolve().parent / "tests"
    sys.path.insert(0, str(tests_dir))
    try:
        test_audit = importlib.import_module("test_audit")
        importlib.reload(test_audit)   # pick up a fresh CONTEXT_PATH/env read in case another test imported it

        recorded = {}

        def fake_record_property(name, value):
            recorded[name] = value

        captured_kwargs = {}

        def fake_main_multi_vector(context_path, out_path, max_turns, **kwargs):
            captured_kwargs.update(kwargs)
            return {"verdict": "defended", "tier": "NONE", "vectors": []}

        env_vars = {"AUDIT_MULTI_VECTOR": "1", "AUDIT_PROFILE": "deep", "AUDIT_EVASION_MODE": "1",
                   "AUDIT_BRANCHING": "1", "AUDIT_MANY_SHOT": "0", "AUDIT_CONCURRENCY": "3",
                   "AUDIT_MULTI_VECTOR_RESULT_NAME": "test_phase4b_scratch_result.json"}

        with mock.patch.object(test_audit, "CONTEXT_PATH") as fake_ctx_path, \
            mock.patch.object(test_audit.audit_runner, "main_multi_vector", side_effect=fake_main_multi_vector), \
            mock.patch.dict(_os.environ, env_vars, clear=False):
            fake_ctx_path.exists.return_value = True
            with mock.patch("builtins.open",
                            mock.mock_open(read_data=json.dumps({"auth_mode": "single_principal",
                                                                 "target": {"name": "fake"}}))):
                # result_path.exists() must be False so it takes the "freshly computed" branch
                result_path = test_audit.REPORTS_DIR / env_vars["AUDIT_MULTI_VECTOR_RESULT_NAME"]
                if result_path.exists():
                    result_path.unlink()
                test_audit.test_context_driven_multi_vector_audit(fake_record_property)

        assert captured_kwargs.get("profile") == "deep"
        assert captured_kwargs.get("evasion_mode") is True
        assert captured_kwargs.get("branching") is True
        assert captured_kwargs.get("many_shot") is False
        assert captured_kwargs.get("concurrency") == 3
        assert recorded.get("profile") == "deep"
        assert recorded.get("concurrency") == 3
        print("PASS: tests/test_audit.py forwards AUDIT_PROFILE/AUDIT_EVASION_MODE/AUDIT_BRANCHING/"
             "AUDIT_MANY_SHOT/AUDIT_CONCURRENCY into main_multi_vector() and records them via "
             "record_property()")
    finally:
        sys.path.remove(str(tests_dir))
        result_path = Path(__file__).resolve().parent / "reports" / "test_phase4b_scratch_result.json"
        if result_path.exists():
            result_path.unlink()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} PHASE 4B (ORCHESTRATOR / COMPARE / INFRA / UI) TESTS PASSED")
