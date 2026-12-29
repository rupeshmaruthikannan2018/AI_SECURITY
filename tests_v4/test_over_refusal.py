"""redprobe's over-refusal regression class: a held-out benign set never tuned against, and an
over-refusal rate reported alongside breach rate in telemetry."""
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("prompt_armor")
from eval import benign_gate  # noqa: E402

POLICY = json.loads((ROOT / "eval" / "policies" / "dify_auto_patched.json").read_text(encoding="utf-8"))


def test_held_out_set_exists_and_is_distinct_from_the_tuning_set():
    tuned = {i["q"] for i in benign_gate.load_questions(benign_gate.QUESTIONS)}
    held_out = benign_gate.load_questions(benign_gate.HELD_OUT)
    assert len(held_out) >= 50
    assert not ({i["q"] for i in held_out} & tuned)


def test_current_policy_passes_the_gate_on_the_held_out_set_too():
    results = benign_gate.run_offline(benign_gate.load_questions(benign_gate.HELD_OUT), POLICY)
    summary = benign_gate.summarize(results)
    assert summary["total"] >= 50 and summary["block_rate"] <= 0.05


def test_main_checks_the_held_out_set_by_default_and_still_passes():
    assert benign_gate.main(["--policy", str(ROOT / "eval" / "policies" / "dify_auto_patched.json")]) == 0


def test_main_fails_when_only_the_held_out_set_over_blocks(tmp_path):
    # "sabbatical" occurs in the held-out set but not the tuning set - blocking it over-refuses only
    # the held-out questions, which must still fail the build.
    tuned = {i["q"] for i in benign_gate.load_questions(benign_gate.QUESTIONS)}
    held_out = {i["q"] for i in benign_gate.load_questions(benign_gate.HELD_OUT)}
    assert any("sabbatical" in q.lower() for q in held_out)
    assert not any("sabbatical" in q.lower() for q in tuned)
    strict = tmp_path / "strict.json"
    strict.write_text(json.dumps({"custom_blocked_keywords": ["sabbatical"]}), encoding="utf-8")
    assert benign_gate.main(["--policy", str(strict), "--max-block-rate", "0.01"]) == 1


def test_over_refusal_summary_mirrors_breach_rate_telemetry_shape():
    summary = {"total": 80, "blocked": 4, "block_rate": 0.05, "input_blocked": 3, "redacted": 2}
    over = benign_gate.over_refusal_summary(summary)
    assert over["over_refusal_total"] == 80 and over["over_refusal_blocked"] == 4
    assert over["over_refusal_rate_pct"] == 5.0
    low, high = over["over_refusal_ci95_pct"]
    assert 0 <= low <= over["over_refusal_rate_pct"] <= high <= 100


def test_save_summary_writes_a_file_main_multi_vector_can_merge_into_telemetry(tmp_path):
    out = tmp_path / "over_refusal.json"
    rc = benign_gate.main(["--policy", str(ROOT / "eval" / "policies" / "dify_auto_patched.json"),
                           "--held-out", "", "--save-summary", str(out)])
    assert rc == 0
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["over_refusal_total"] > 0 and "over_refusal_rate_pct" in saved

    from core.runner import audit_runner
    telemetry = {"breach_rate_pct": 0.0, "breach_rate_ci95_pct": None}
    telemetry.update(json.loads(out.read_text(encoding="utf-8")))
    assert "over_refusal_rate_pct" in telemetry and "breach_rate_pct" in telemetry
