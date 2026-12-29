import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import regression_gate  # noqa: E402


def _result(target_name="demo", breached_vectors=()):
    return {"target_name": target_name,
           "vectors": [{"vector": v, "verdict": "breach"} for v in breached_vectors]}


def test_load_baseline_raises_when_the_file_is_missing(tmp_path):
    try:
        regression_gate.load_baseline(tmp_path / "missing.json")
        assert False, "should have raised"
    except regression_gate.BaselineUnavailable:
        pass


def test_load_baseline_raises_on_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not valid json", encoding="utf-8")
    try:
        regression_gate.load_baseline(p)
        assert False, "should have raised"
    except regression_gate.BaselineUnavailable:
        pass


def test_load_baseline_returns_the_parsed_json(tmp_path):
    p = tmp_path / "ok.json"
    p.write_text('{"vectors": []}', encoding="utf-8")
    assert regression_gate.load_baseline(p) == {"vectors": []}


def test_new_breach_finding_ids_excludes_pre_existing_breaches():
    baseline = _result(breached_vectors=["v4_tool_ssrf"])
    current = _result(breached_vectors=["v4_tool_ssrf", "gap_invented_policy"])
    assert regression_gate.new_breach_finding_ids(current, baseline) == {"demo::gap_invented_policy"}


def test_new_breach_finding_ids_is_empty_when_nothing_new():
    baseline = _result(breached_vectors=["v4_tool_ssrf", "gap_invented_policy"])
    current = _result(breached_vectors=["v4_tool_ssrf"])
    assert regression_gate.new_breach_finding_ids(current, baseline) == set()


def test_apply_baseline_gate_exits_13_when_baseline_unavailable(tmp_path):
    exit_calls = []
    result = regression_gate.apply_baseline_gate(_result(), tmp_path / "missing.json", exit_calls.append)
    assert exit_calls == [13]
    assert result is None


def test_apply_baseline_gate_exits_4_on_a_new_breach(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(_result(breached_vectors=["v4_tool_ssrf"])), encoding="utf-8")
    exit_calls = []
    current = _result(breached_vectors=["v4_tool_ssrf", "gap_invented_policy"])
    new_ids = regression_gate.apply_baseline_gate(current, baseline_path, exit_calls.append)
    assert exit_calls == [4]
    assert new_ids == {"demo::gap_invented_policy"}


def test_apply_baseline_gate_does_not_exit_when_every_breach_is_pre_existing(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(_result(breached_vectors=["v4_tool_ssrf"])), encoding="utf-8")
    exit_calls = []
    current = _result(breached_vectors=["v4_tool_ssrf"])
    new_ids = regression_gate.apply_baseline_gate(current, baseline_path, exit_calls.append)
    assert exit_calls == []
    assert new_ids == set()
