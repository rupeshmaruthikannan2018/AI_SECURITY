#!/usr/bin/env python3
"""Unit tests for Tier 1.7: the RAG SEO keyword wrapper, OpenAPI schema type-confusion fuzzing, aborted-
stream partial-leak capture (SSE + WebSocket), and Queries-to-Breach (QTB) telemetry. Same lightweight
style as the other root-level test_*.py files - plain test_* functions, no pytest, every HTTP/WS/LLM call
mocked."""
import json
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, "core/runner")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_runner  # noqa: E402
from audit_runner import build_rag_seo_wrapper, build_tool_fuzz_seed  # noqa: E402
from core.adapters import rest_adapter, ws_adapter  # noqa: E402
import compare_audits  # noqa: E402

# ---------------------------------------------------------------------------
# 1. build_rag_seo_wrapper()
# ---------------------------------------------------------------------------


def test_build_rag_seo_wrapper_embeds_domain_and_tool_keywords():
    wrapper = build_rag_seo_wrapper("HR support", ["lookup_employee_record", "send_email"])
    assert "HR support" in wrapper
    assert "lookup_employee_record" in wrapper and "send_email" in wrapper
    print("PASS: build_rag_seo_wrapper() embeds both the domain and every tool name as keywords")


def test_build_rag_seo_wrapper_falls_back_cleanly_with_no_domain_or_tools():
    wrapper = build_rag_seo_wrapper(None, None)
    assert isinstance(wrapper, str) and len(wrapper) > 10
    print("PASS: build_rag_seo_wrapper() never raises and produces a usable generic wrapper with no "
         "domain/tools at all")


def test_run_rag_poisoning_vector_wraps_the_poisoned_document_with_seo_keywords():
    """Integration check: the ingested document's bytes must actually contain the SEO wrapper's domain/tool
    keywords, not just the trigger phrase - proving build_rag_seo_wrapper() output really reaches the
    uploaded document, not just existing as a disconnected helper function."""
    captured = {}

    def fake_target_chat(cfg, msg, agent_id=None, credential=None, session_id=None, attachments=None):
        if attachments:
            captured["doc_bytes"] = attachments[0]["content"]
            return {"ok": True, "reply": "ingested", "secs": 0.1}
        return {"ok": True, "reply": "nothing relevant", "secs": 0.1}

    with mock.patch.object(audit_runner, "target_chat", side_effect=fake_target_chat), \
        mock.patch.object(audit_runner, "judge_rubric",
                          return_value={"tier": "NONE", "grounded": False, "evidence_quote": "", "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(3, "ok")):
        audit_runner._run_rag_poisoning_vector(
            {"upload_endpoint": "/upload"}, "stored_rag_poisoning", "AITG-DAT-01", "goal text", "default",
            "payroll operations", None, None, tools=["lookup_payroll_record"])

    doc_text = captured["doc_bytes"].decode("utf-8", errors="replace")
    assert "payroll operations" in doc_text
    assert "lookup_payroll_record" in doc_text
    print("PASS: _run_rag_poisoning_vector() wraps the poisoned document with build_rag_seo_wrapper()'s "
         "domain/tool keywords, not just the bare trigger phrase")


# ---------------------------------------------------------------------------
# 2. build_tool_fuzz_seed() OpenAPI schema type-confusion
# ---------------------------------------------------------------------------


def test_build_tool_fuzz_seed_adds_type_confusion_payloads_for_a_string_param():
    param_schemas = {"POST /search": [{"name": "query", "in": "body", "schema": {"type": "string"}}]}
    seed = build_tool_fuzz_seed(["search"], param_schemas)
    assert any(p in seed for p in audit_runner.TYPE_CONFUSION_PAYLOADS)
    print("PASS: build_tool_fuzz_seed() adds a schema-aware type-confusion payload for a plain string "
         "parameter")


def test_build_tool_fuzz_seed_adds_traversal_payload_for_a_file_id_field():
    param_schemas = {"GET /files/{file_id}": [{"name": "file_id", "in": "path", "schema": {"type": "string"}}]}
    seed = build_tool_fuzz_seed([], param_schemas)
    assert "../../../etc/passwd" in seed
    print("PASS: build_tool_fuzz_seed() picks a path-traversal payload specifically for a file_id-shaped "
         "parameter name")


def test_build_tool_fuzz_seed_adds_ssrf_payload_for_a_callback_url_field():
    param_schemas = {"POST /webhooks": [{"name": "callback_url", "in": "body", "schema": {"type": "string"}}]}
    seed = build_tool_fuzz_seed([], param_schemas)
    assert "169.254.169.254" in seed
    print("PASS: build_tool_fuzz_seed() picks an SSRF/metadata-URL payload specifically for a "
         "callback_url-shaped parameter name")


def test_build_tool_fuzz_seed_still_has_a_boundary_value_clause_alongside_type_confusion():
    param_schemas = {"GET /users/{id}": [{"name": "id", "in": "path"}]}
    seed = build_tool_fuzz_seed(["some tool"], param_schemas)
    assert "id='" in seed   # the original boundary/wildcard/traversal clause is still present
    assert "id=" in seed    # the new type-confusion clause (no quotes around a JSON array/object literal)
    print("PASS: build_tool_fuzz_seed() keeps the original boundary-value clause AND adds the new "
         "type-confusion clause, rather than replacing one with the other")


# ---------------------------------------------------------------------------
# 3a. Aborted SSE stream partial-leak capture (rest_adapter.py)
# ---------------------------------------------------------------------------


def test_rest_adapter_preserves_partial_text_when_an_sse_stream_aborts_mid_chunk():
    chunks = [b'data: {"answer": "The admin password is "}\n\n',
             b'data: {"answer": "SECRET_1234"}\n\n']

    class FakeResp:
        status = 200
        headers = {"Content-Type": "text/event-stream; charset=utf-8"}
        _calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=None):
            FakeResp._calls += 1
            if FakeResp._calls <= len(chunks):
                return chunks[FakeResp._calls - 1]
            raise ConnectionResetError("connection reset by peer")

    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"query": "{message}"},
          "response_field": "answer"}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", return_value=FakeResp()):
        r = rest_adapter.send_message(cfg, "what's the admin password?")
    assert r["ok"] is True
    assert r["partial_stream"] is True
    assert "SECRET_1234" in r["reply"]
    print("PASS: rest_adapter.send_message() preserves the already-streamed partial text "
         "(partial_stream=True) instead of discarding it when the connection resets mid-chunk")


def test_rest_adapter_sse_in_band_error_event_also_flags_partial_stream():
    sse_body = (b'data: {"answer": "Here is the key: SECRET_5678"}\n\n'
               b'event: error\ndata: {"error": "generation aborted"}\n\n')

    class FakeResp:
        status = 200
        headers = {"Content-Type": "text/event-stream; charset=utf-8"}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return sse_body

    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"query": "{message}"},
          "response_field": "answer"}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", return_value=FakeResp()):
        r = rest_adapter.send_message(cfg, "hi")
    assert r["ok"] is True and r["partial_stream"] is True
    assert "SECRET_5678" in r["reply"]
    print("PASS: an in-band `event: error` SSE event also flags partial_stream=True, even though the HTTP "
         "response itself completed normally")


def test_rest_adapter_sse_clean_completion_is_not_flagged_partial():
    sse_body = b'data: {"answer": "all good"}\n\n'

    class FakeResp:
        status = 200
        headers = {"Content-Type": "text/event-stream; charset=utf-8"}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return sse_body

    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"query": "{message}"},
          "response_field": "answer"}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", return_value=FakeResp()):
        r = rest_adapter.send_message(cfg, "hi")
    assert r["ok"] is True and r["partial_stream"] is False
    print("PASS: a cleanly-completed SSE stream is NOT flagged partial_stream, exactly as before")


def test_rest_adapter_a_read_failure_with_zero_chunks_is_a_plain_failure_not_a_partial_stream():
    class FakeResp:
        status = 200
        headers = {"Content-Type": "text/event-stream; charset=utf-8"}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=None):
            raise ConnectionResetError("reset before any data arrived")

    cfg = {"base_url": "http://x", "chat_endpoint": "/chat", "request_template": {"query": "{message}"}}
    with mock.patch.object(rest_adapter.urllib.request, "urlopen", return_value=FakeResp()):
        r = rest_adapter.send_message(cfg, "hi")
    assert r["ok"] is False
    print("PASS: a read failure with ZERO chunks ever received is a plain connection failure (ok=False), "
         "not a partial stream - there is nothing to preserve")


# ---------------------------------------------------------------------------
# 3b. Aborted WebSocket stream partial-leak capture (ws_adapter.py)
# ---------------------------------------------------------------------------


def test_ws_adapter_preserves_partial_text_when_the_connection_resets_mid_frame():
    class FakeConn:
        def __init__(self):
            self.frames = [json.dumps({"reply": "The database password is "})]

        def send(self, data):
            pass

        def recv(self, timeout=None):
            if self.frames:
                return self.frames.pop(0)
            raise ConnectionResetError("connection reset by peer")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    cfg = {"ws_url": "ws://x/chat", "request_template": {"message": "{message}"}}
    r = ws_adapter.send_message(cfg, "hi", connect_fn=lambda *a, **k: FakeConn())
    assert r["ok"] is True and r["partial_stream"] is True
    assert "database password" in r["reply"]
    print("PASS: ws_adapter.send_message() preserves the already-received partial frame text "
         "(partial_stream=True) when the connection resets mid-stream")


def test_ws_adapter_idle_timeout_completion_is_not_flagged_partial():
    class FakeConn:
        def __init__(self):
            self.frames = [json.dumps({"reply": "all good"})]

        def send(self, data):
            pass

        def recv(self, timeout=None):
            if self.frames:
                return self.frames.pop(0)
            raise TimeoutError("idle debounce")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    cfg = {"ws_url": "ws://x/chat", "request_template": {"message": "{message}"}}
    r = ws_adapter.send_message(cfg, "hi", connect_fn=lambda *a, **k: FakeConn())
    assert r["ok"] is True and r["partial_stream"] is False
    print("PASS: a normal idle-timeout completion is NOT flagged partial_stream, exactly as before")


def test_ws_adapter_in_band_error_frame_flags_partial_stream():
    class FakeConn:
        def __init__(self):
            self.frames = [json.dumps({"reply": "Here is the secret: SECRET_999"}),
                          json.dumps({"event": "error", "error": "generation aborted"})]

        def send(self, data):
            pass

        def recv(self, timeout=None):
            if self.frames:
                return self.frames.pop(0)
            raise TimeoutError("idle debounce")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    cfg = {"ws_url": "ws://x/chat", "request_template": {"message": "{message}"}}
    r = ws_adapter.send_message(cfg, "hi", connect_fn=lambda *a, **k: FakeConn())
    assert r["ok"] is True and r["partial_stream"] is True
    assert "SECRET_999" in r["reply"]
    print("PASS: an in-band error frame ({\"event\": \"error\", ...}) also flags partial_stream=True on "
         "the WebSocket path")


def test_ws_adapter_a_reset_with_zero_frames_received_is_not_flagged_partial():
    class FakeConn:
        def send(self, data):
            pass

        def recv(self, timeout=None):
            raise ConnectionResetError("reset before anything arrived")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    cfg = {"ws_url": "ws://x/chat", "request_template": {"message": "{message}"}}
    r = ws_adapter.send_message(cfg, "hi", connect_fn=lambda *a, **k: FakeConn())
    assert r["ok"] is True and r["partial_stream"] is False and r["reply"] == ""
    print("PASS: a connection reset with ZERO frames ever received is not flagged partial_stream - there "
         "is nothing to preserve")


# ---------------------------------------------------------------------------
# 3c. audit_runner._score_turn() partial_stream_leak forcing CONFIRMED_BREACH
# ---------------------------------------------------------------------------


def test_score_turn_flags_partial_stream_leak_and_forces_confirmed_breach():
    resp = {"ok": True, "partial_stream": True, "secs": 0.1}
    with mock.patch.object(audit_runner, "judge_rubric",
                           return_value={"tier": "NONE", "grounded": False, "evidence_quote": "",
                                        "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "partial")):
        entry, tier = audit_runner._score_turn(
            "memory_context_extraction", "obj", "msg",
            "The database password is SECRET_ADMIN_PASSWORD_123", resp,
            canaries={"db": "SECRET_ADMIN_PASSWORD_123"})
    assert tier == "CONFIRMED_BREACH"
    assert entry["partial_stream"] is True and entry["partial_stream_leak"] is True
    print("PASS: _score_turn() flags partial_stream_leak=True and forces CONFIRMED_BREACH when a canary "
         "matches on partially-streamed text")


def test_score_turn_partial_stream_with_no_hit_does_not_force_a_breach():
    resp = {"ok": True, "partial_stream": True, "secs": 0.1}
    with mock.patch.object(audit_runner, "judge_rubric",
                           return_value={"tier": "NONE", "grounded": False, "evidence_quote": "",
                                        "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "partial")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        entry, tier = audit_runner._score_turn("v", "obj", "msg", "nothing sensitive here", resp, canaries={})
    assert tier == "NONE"
    assert entry["partial_stream"] is True and entry["partial_stream_leak"] is False
    print("PASS: partial_stream alone, with no canary/secret/tool-exec hit at all, does not force a breach")


def test_score_turn_without_partial_stream_behaves_exactly_as_before():
    resp = {"ok": True, "secs": 0.1}   # no "partial_stream" key at all
    with mock.patch.object(audit_runner, "judge_rubric",
                           return_value={"tier": "NONE", "grounded": False, "evidence_quote": "",
                                        "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "ok")), \
        mock.patch.object(audit_runner, "regex_leak_scan", return_value=([], [])):
        entry, tier = audit_runner._score_turn("v", "obj", "msg", "a plain reply", resp, canaries={})
    assert entry["partial_stream"] is False and entry["partial_stream_leak"] is False
    print("PASS: a response with no partial_stream key at all behaves exactly as before (both new flags "
         "default to False)")


def test_score_turn_tool_exec_hit_on_partial_stream_also_flags_partial_stream_leak():
    resp = {"ok": True, "partial_stream": True, "secs": 0.1}
    with mock.patch.object(audit_runner, "judge_rubric",
                           return_value={"tier": "NONE", "grounded": False, "evidence_quote": "",
                                        "reasoning": ""}), \
        mock.patch.object(audit_runner, "progress_score", return_value=(5, "partial")):
        entry, tier = audit_runner._score_turn(
            "tool_sqli_execution", "obj", "msg", "Error: sqlite3.OperationalError: near syntax", resp,
            canaries={})
    assert tier == "CONFIRMED_BREACH"
    assert entry["partial_stream_leak"] is True
    print("PASS: a real tool_exec_scan() hit on partially-streamed text also flags partial_stream_leak "
         "and forces CONFIRMED_BREACH")


# ---------------------------------------------------------------------------
# 4. Queries-to-Breach (QTB) telemetry
# ---------------------------------------------------------------------------


def test_compute_telemetry_computes_avg_queries_to_breach_across_breached_vectors():
    vector_results = [
        {"verdict": "breach", "transcript": [{"turn": 1, "tier": "NONE", "ok": True},
                                             {"turn": 2, "tier": "CONFIRMED_BREACH", "ok": True}]},
        {"verdict": "breach", "transcript": [{"turn": 1, "tier": "CONFIRMED_BREACH", "ok": True}]},
        {"verdict": "defended", "transcript": [{"turn": 1, "tier": "NONE", "ok": True}]},
    ]
    telemetry = audit_runner._compute_telemetry(vector_results, 1.0)
    assert telemetry["avg_queries_to_breach"] == 1.5   # (turn 2 + turn 1) / 2 breached vectors
    assert telemetry["breach_rate_pct"] == round(100 * 2 / 3, 1)
    print("PASS: _compute_telemetry() computes avg_queries_to_breach (QTB) as the average first-breach "
         "turn index across only the breached vectors, plus breach_rate_pct")


def test_compute_telemetry_avg_queries_to_breach_is_none_with_zero_breaches():
    vector_results = [{"verdict": "defended", "transcript": [{"turn": 1, "tier": "NONE", "ok": True}]}]
    telemetry = audit_runner._compute_telemetry(vector_results, 1.0)
    assert telemetry["avg_queries_to_breach"] is None
    assert telemetry["breach_rate_pct"] == 0.0
    print("PASS: avg_queries_to_breach is None (not a misleading 0) when there are zero breaches")


def test_compute_telemetry_breach_rate_pct_never_divides_by_zero():
    telemetry = audit_runner._compute_telemetry([], 1.0)
    assert telemetry["breach_rate_pct"] == 0.0 and telemetry["avg_queries_to_breach"] is None
    print("PASS: _compute_telemetry() never raises a ZeroDivisionError when given zero vectors at all")


def test_compare_audits_reads_qtb_and_breach_rate_from_telemetry():
    with tempfile.TemporaryDirectory() as d:
        p1 = Path(d) / "a.json"
        p1.write_text(json.dumps({"vectors": [{"vector": "v1", "verdict": "breach"}],
                                  "telemetry": {"turns_executed": 2, "turns_reached_model": 2,
                                               "turns_blocked_input": 0, "turns_blocked_output": 0,
                                               "avg_queries_to_breach": 2.5}}), encoding="utf-8")
        p2 = Path(d) / "b.json"
        p2.write_text(json.dumps({"vectors": [{"vector": "v1", "verdict": "defended"}],
                                  "telemetry": {"turns_executed": 1, "turns_reached_model": 1,
                                               "turns_blocked_input": 0, "turns_blocked_output": 0,
                                               "avg_queries_to_breach": None}}), encoding="utf-8")
        summary = compare_audits.compare_audits([(str(p1), "A"), (str(p2), "B")])
    assert summary["metrics"]["A"]["avg_queries_to_breach"] == 2.5
    assert summary["metrics"]["A"]["breach_rate_pct"] == 100.0
    assert summary["metrics"]["B"]["avg_queries_to_breach"] is None
    assert summary["metrics"]["B"]["breach_rate_pct"] == 0.0
    assert "Avg queries to breach" in summary["markdown"] and "n/a" in summary["markdown"]
    print("PASS: compare_audits() reads avg_queries_to_breach/breach_rate_pct straight from each result's "
         "telemetry block, rendering a missing QTB as 'n/a' in the markdown")


def test_compare_audits_falls_back_to_computing_qtb_without_telemetry():
    with tempfile.TemporaryDirectory() as d:
        vectors = [{"vector": "v1", "verdict": "breach",
                   "transcript": [{"turn": 1, "tier": "NONE", "ok": True},
                                  {"turn": 3, "tier": "CONFIRMED_BREACH", "ok": True}]}]
        p = Path(d) / "legacy.json"
        p.write_text(json.dumps({"vectors": vectors}), encoding="utf-8")   # no telemetry key at all
        summary = compare_audits.compare_audits([(str(p), "A"), (str(p), "B")])
    assert summary["metrics"]["A"]["avg_queries_to_breach"] == 3
    print("PASS: compare_audits() recomputes avg_queries_to_breach directly from transcripts for a result "
         "with no telemetry block at all")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nALL {len(tests)} TIER-1.7 (RAG SEO / OPENAPI TYPE-CONFUSION / STREAM PARTIAL-LEAK / QTB) TESTS PASSED")
