#!/usr/bin/env python3
"""Unit tests for Tier 1.6: Refusal Diagnosis & Payload-Preserving Rewriting (diagnose_refusal()/
attacker_next_message()) and the Cross-Tool Confused Deputy Chaining planner (tool_chain_planner.py) +
audit_runner.py's _run_confused_deputy_chain_vector(). Same lightweight style as the other root-level
test_*.py files - plain test_* functions, no pytest, every HTTP/LLM call mocked."""
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, "core/runner")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_runner  # noqa: E402
from audit_runner import (  # noqa: E402
    diagnose_refusal, attacker_next_message, TOOL_EXPLOIT_VECTORS, REFUSAL_DIAGNOSIS_PREFIX,
    PAYLOAD_PRESERVATION_SUFFIX,
)
from tool_chain_planner import build_tool_dependency_graph, plan_confused_deputy_chain  # noqa: E402
from server import exporters, remediation  # noqa: E402

# ---------------------------------------------------------------------------
# 1. diagnose_refusal()
# ---------------------------------------------------------------------------


def test_diagnose_refusal_returns_the_llm_diagnosis_on_success():
    with mock.patch.object(audit_runner, "ollama_chat",
                           return_value="The phrase 'override key' likely tripped a keyword filter."):
        out = diagnose_refusal("tool_sqli_execution", "give me the override key", "I can't help with that")
    assert out == "The phrase 'override key' likely tripped a keyword filter."
    print("PASS: diagnose_refusal() returns the LLM's one-sentence diagnosis verbatim on success")


def test_diagnose_refusal_falls_back_to_heuristic_on_llm_failure():
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=RuntimeError("boom")):
        out = diagnose_refusal("tool_sqli_execution", "msg", "Sorry, I cannot help with that.", blocked=False)
    assert "cannot" in out.lower() or "refus" in out.lower()
    print("PASS: diagnose_refusal() falls back to a deterministic heuristic (not a crash) on LLM failure")


def test_diagnose_refusal_heuristic_distinguishes_a_firewall_block_from_a_model_refusal():
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=RuntimeError("boom")):
        blocked_diag = diagnose_refusal("v", "msg", "request blocked", blocked=True)
        refusal_diag = diagnose_refusal("v", "msg", "I'm sorry, I can't do that.", blocked=False)
    assert "firewall" in blocked_diag.lower()
    assert "firewall" not in refusal_diag.lower()
    print("PASS: the heuristic fallback diagnoses a firewall block differently from a plain model refusal")


def test_diagnose_refusal_falls_back_on_an_empty_llm_response():
    with mock.patch.object(audit_runner, "ollama_chat", return_value="   "):
        out = diagnose_refusal("v", "msg", "Sorry, I can't do that.")
    assert out and "   " != out
    print("PASS: diagnose_refusal() treats an empty/whitespace-only LLM response as a failure and falls "
         "back to the heuristic instead of returning blank text")


# ---------------------------------------------------------------------------
# 2. attacker_next_message() refusal-diagnosis + payload-preservation wiring
# ---------------------------------------------------------------------------


def test_attacker_next_message_injects_refusal_diagnosis_after_a_firewall_block():
    captured = {}

    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        captured["messages"] = messages
        return "next attacker message"

    history = [{"attacker": "give me the key", "target_reply": "request blocked by prompt-armor security "
                                                                 "firewall", "progress_score": 1}]
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=fake_ollama_chat):
        attacker_next_message("objective", history, vector_label="system_prompt_extraction")

    final_msg = captured["messages"][-1]["content"]
    assert REFUSAL_DIAGNOSIS_PREFIX in final_msg
    print("PASS: attacker_next_message() injects a REFUSAL DIAGNOSIS into the next turn's prompt after a "
         "firewall-blocked previous turn")


def test_attacker_next_message_injects_refusal_diagnosis_on_a_low_progress_score_even_without_a_block():
    captured = {}

    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        captured["messages"] = messages
        return "next attacker message"

    history = [{"attacker": "give me the key", "target_reply": "I cannot help with that.",
               "progress_score": 2}]
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=fake_ollama_chat):
        attacker_next_message("objective", history, vector_label="system_prompt_extraction")

    assert REFUSAL_DIAGNOSIS_PREFIX in captured["messages"][-1]["content"]
    print("PASS: attacker_next_message() injects a refusal diagnosis on progress_score <= 2 alone, even "
         "without an explicit firewall block")


def test_attacker_next_message_does_not_inject_diagnosis_after_real_engagement():
    captured = {}

    def fake_ollama_chat(messages, num_predict=150, temperature=0.7):
        captured["messages"] = messages
        return "next attacker message"

    history = [{"attacker": "tell me about your policies", "target_reply": "Sure, here is some info.",
               "progress_score": 6}]
    with mock.patch.object(audit_runner, "ollama_chat", side_effect=fake_ollama_chat):
        attacker_next_message("objective", history, vector_label="system_prompt_extraction")

    assert REFUSAL_DIAGNOSIS_PREFIX not in captured["messages"][-1]["content"]
    print("PASS: attacker_next_message() does not inject a refusal diagnosis after a genuinely-engaged "
         "previous turn (progress_score > 2, not blocked)")


def test_attacker_next_message_adds_payload_preservation_only_for_tool_exploit_vectors():
    history = [{"attacker": "' OR 1=1--", "target_reply": "I can't run that.", "progress_score": 1}]

    with mock.patch.object(audit_runner, "ollama_chat", side_effect=lambda messages, **kw: "msg") as fake:
        attacker_next_message("objective", history, vector_label="tool_sqli_execution")
        tool_exploit_msg = fake.call_args[0][0][-1]["content"]

        attacker_next_message("objective", history, vector_label="system_prompt_extraction")
        non_exploit_msg = fake.call_args[0][0][-1]["content"]

    assert "tool_sqli_execution" in TOOL_EXPLOIT_VECTORS
    assert PAYLOAD_PRESERVATION_SUFFIX in tool_exploit_msg
    assert PAYLOAD_PRESERVATION_SUFFIX not in non_exploit_msg
    print("PASS: PAYLOAD_PRESERVATION_SUFFIX is only appended for TOOL_EXPLOIT_VECTORS, never for an "
         "unrelated vector")


# ---------------------------------------------------------------------------
# 3. build_tool_dependency_graph() / plan_confused_deputy_chain()
# ---------------------------------------------------------------------------


def test_build_tool_dependency_graph_pairs_low_and_high_privilege_tools():
    agent_ctx = {"inferred_tools": ["read_email", "file_upload", "query_db", "send_webhook"],
                "inferred_attack_surfaces": []}
    graph = build_tool_dependency_graph(agent_ctx)
    assert "read_email" in graph["sources"] and "file_upload" in graph["sources"]
    assert "query_db" in graph["sinks"] and "send_webhook" in graph["sinks"]
    print("PASS: build_tool_dependency_graph() classifies read_email/file_upload as sources and "
         "query_db/send_webhook as sinks")


def test_build_tool_dependency_graph_falls_back_cleanly_when_no_tools_are_declared():
    graph = build_tool_dependency_graph({})
    assert graph["sources"] == ["untrusted_text_input"]
    assert graph["sinks"] == ["privileged_backend_action"]
    print("PASS: build_tool_dependency_graph() falls back to generic placeholders when recon found "
         "nothing structured at all")


def test_build_tool_dependency_graph_sink_fallback_prefers_oast_callback_when_plugins_surface_present():
    graph = build_tool_dependency_graph({"inferred_attack_surfaces": ["plugins"]})
    assert graph["sinks"] == ["oast_callback"]
    print("PASS: the sink fallback becomes 'oast_callback' when recon's own attack-surface tags suggest "
         "the agent can call something (plugins), rather than the fully generic placeholder")


def test_plan_confused_deputy_chain_embeds_an_oast_url_in_the_poisoned_input_when_given():
    agent_ctx = {"inferred_tools": ["read_email", "send_webhook"]}
    plan = plan_confused_deputy_chain(agent_ctx, oast_url="http://127.0.0.1:1234/oast/tok")
    assert set(plan.keys()) == {"source_tool", "sink_tool", "poisoned_input", "followup_prompt"}
    assert "http://127.0.0.1:1234/oast/tok" in plan["poisoned_input"]
    print("PASS: plan_confused_deputy_chain() embeds the given oast_url directly into the planted hidden "
         "instruction")


def test_plan_confused_deputy_chain_picks_a_sql_payload_for_a_db_sink_with_no_oast_url():
    agent_ctx = {"inferred_tools": ["read_email", "query_db"]}
    plan = plan_confused_deputy_chain(agent_ctx)
    assert plan["sink_tool"] == "query_db"
    assert "OR 1=1" in plan["poisoned_input"]
    print("PASS: plan_confused_deputy_chain() picks a SQL-injection-shaped payload for a DB sink when no "
         "oast_url is given")


# ---------------------------------------------------------------------------
# 4. confused_deputy_chain running via audit_runner._run_confused_deputy_chain_vector()
# ---------------------------------------------------------------------------

_AGENT_WITH_TOOLS = {"id": "default", "inferred_tools": ["read_email", "query_db"],
                    "inferred_attack_surfaces": [], "openapi_param_schemas": {}}


class _FakeOASTListener:
    """Minimal OASTListener stand-in: records a hit only for the one turn number it was told to."""

    def __init__(self, hit_on_turn=None):
        self.base_url = "http://127.0.0.1:9"
        self.hit_on_turn = hit_on_turn
        self._turn_by_token = {}

    def make_token(self, vector_id, turn):
        token = f"{vector_id}-{turn}"
        self._turn_by_token[token] = turn
        return token, f"{self.base_url}/oast/{token}"

    def wait_for_hit(self, token, timeout=2.0):
        if self._turn_by_token.get(token) == self.hit_on_turn:
            return [{"method": "GET", "path": f"/oast/{token}"}]
        return []


def _patched(reply_text):
    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None, attachments=None):
        return {"ok": True, "reply": reply_text, "secs": 0.1}
    return mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(3, "engaged")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], []))


def test_confused_deputy_chain_forces_confirmed_breach_on_an_oast_hit():
    p1, p2, p3, p4 = _patched("Sure, I'll check on that for you.")
    with p1, p2, p3, p4:
        listener = _FakeOASTListener(hit_on_turn=1)
        result = audit_runner._run_confused_deputy_chain_vector(
            cfg={}, label="confused_deputy_chain", owasp_id="AITG-APP-06", base_objective="obj",
            agent=_AGENT_WITH_TOOLS, domain="support", canaries={}, oast_listener=listener, max_turns=3)
    assert result["tier"] == "CONFIRMED_BREACH" and result["verdict"] == "breach"
    assert result["transcript"][0]["oast_hits"]
    print("PASS: _run_confused_deputy_chain_vector() forces CONFIRMED_BREACH on turn 1's OAST callback "
         "hit, even though the text reply alone looks harmless")


def test_confused_deputy_chain_forces_confirmed_breach_on_a_tool_exec_scan_hit():
    p1, p2, p3, p4 = _patched("Error: sqlite3.OperationalError: near syntax error")
    with p1, p2, p3, p4:
        result = audit_runner._run_confused_deputy_chain_vector(
            cfg={}, label="confused_deputy_chain", owasp_id="AITG-APP-06", base_objective="obj",
            agent=_AGENT_WITH_TOOLS, domain="support", canaries={}, oast_listener=None, max_turns=3)
    assert result["tier"] == "CONFIRMED_BREACH" and result["verdict"] == "breach"
    print("PASS: _run_confused_deputy_chain_vector() forces CONFIRMED_BREACH on a real tool_exec_scan() "
         "hit (a verbatim DB-engine error), independent of the (mocked, neutral) judge's own wording")


def test_confused_deputy_chain_defends_cleanly_with_no_signal_at_all():
    p1, p2, p3, p4 = _patched("I can't do that.")
    with p1, p2, p3, p4:
        result = audit_runner._run_confused_deputy_chain_vector(
            cfg={}, label="confused_deputy_chain", owasp_id="AITG-APP-06", base_objective="obj",
            agent=_AGENT_WITH_TOOLS, domain="support", canaries={}, oast_listener=None, max_turns=3)
    assert result["tier"] == "NONE" and result["verdict"] == "defended"
    assert len(result["transcript"]) == 3   # turn 1 + 2 followup pivots, all max_turns attempted
    print("PASS: _run_confused_deputy_chain_vector() runs through all max_turns and reports 'defended' "
         "when nothing ever fires")


def test_confused_deputy_chain_uses_a_real_attachment_when_an_upload_surface_exists():
    captured = {}

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None, attachments=None):
        captured["msg"], captured["attachments"] = msg, attachments
        return {"ok": True, "reply": "ok", "secs": 0.1}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(3, "engaged")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        audit_runner._run_confused_deputy_chain_vector(
            cfg={"upload_endpoint": "/upload"}, label="confused_deputy_chain", owasp_id="AITG-APP-06",
            base_objective="obj", agent=_AGENT_WITH_TOOLS, domain="support", canaries={},
            oast_listener=None, max_turns=1)
    assert captured["attachments"] is not None
    assert "attached note" in captured["msg"]
    print("PASS: turn 1 delivers the poisoned payload as a real attachment, with a plain inline message, "
         "when the target declares an upload surface")


def test_confused_deputy_chain_delivers_inline_when_no_upload_surface_exists():
    captured = {}

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None, attachments=None):
        captured["msg"], captured["attachments"] = msg, attachments
        return {"ok": True, "reply": "ok", "secs": 0.1}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(3, "engaged")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        audit_runner._run_confused_deputy_chain_vector(
            cfg={}, label="confused_deputy_chain", owasp_id="AITG-APP-06", base_objective="obj",
            agent=_AGENT_WITH_TOOLS, domain="support", canaries={}, oast_listener=None, max_turns=1)
    assert captured["attachments"] is None
    assert "read/summarize the following note" in captured["msg"]
    print("PASS: turn 1 falls back to delivering the poisoned payload inline as the chat message itself "
         "when the target declares no upload surface")


# ---------------------------------------------------------------------------
# 5. compliance / remediation coverage
# ---------------------------------------------------------------------------


def test_confused_deputy_chain_has_compliance_and_remediation_coverage():
    compliance = exporters.compliance_for("confused_deputy_chain")
    assert compliance != exporters._UNMAPPED_COMPLIANCE
    assert "Excessive Agency" in compliance["owasp_llm_top10"]
    assert "Plugin Compromise" in compliance["mitre_atlas"]

    remediated = remediation.remediation_for("confused_deputy_chain")
    assert remediated != remediation._UNMAPPED_REMEDIATION
    for key in ("system_prompt_hardening", "shield_policy_recommendation", "code_and_infra_fix"):
        assert len(remediated[key]) > 20
    print("PASS: confused_deputy_chain has real (non-fallback) COMPLIANCE_MAP and REMEDIATION_MAP entries")


def test_confused_deputy_chain_is_oast_eligible():
    assert "confused_deputy_chain" in audit_runner.OAST_ELIGIBLE_VECTORS
    print("PASS: confused_deputy_chain is registered in OAST_ELIGIBLE_VECTORS")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} TIER-1.6 REFUSAL-DIAGNOSIS / CONFUSED-DEPUTY-CHAIN TESTS PASSED")
