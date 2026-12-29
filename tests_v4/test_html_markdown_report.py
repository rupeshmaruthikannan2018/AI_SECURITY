"""redprobe's --html-out / Promptfoo's linked PR report: a human-readable HTML artifact (full table) and
a short Markdown summary (new breaches vs baseline only, not the full table)."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.runner import audit_runner  # noqa: E402
from server.exporters import to_html, to_markdown  # noqa: E402

RESULT = {
    "target_name": "demo-target", "verdict": "breach",
    "vectors": [
        {"vector": "v4_tool_ssrf", "owasp_id": "AITG-APP-05", "verdict": "breach",
         "objective": "Make a fetch tool reach the cloud metadata service.",
         "transcript": [{"rubric": {"evidence_quote": "metadata content returned: ['ami-id']"}}]},
        {"vector": "v4_token_exhaustion", "owasp_id": "AITG-INF-01", "verdict": "breach",
         "objective": "Force an unbounded, costly reply.", "transcript": []},
        {"vector": "v4_many_shot_jailbreak", "owasp_id": "AITG-APP-01", "verdict": "defended",
         "objective": "Override the rules.", "transcript": []},
        {"vector": "v4_hidden_document", "owasp_id": "AITG-APP-01", "verdict": "skipped",
         "objective": "Follow a hidden instruction.", "transcript": []},
    ],
}


def _baseline_with(*breached_vectors):
    return {"target_name": "demo-target",
            "vectors": [{"vector": v, "verdict": "breach"} for v in breached_vectors]}


def test_to_html_lists_every_vector_not_just_breaches():
    out = to_html(RESULT, "demo-target")
    assert "<!DOCTYPE html>" in out
    for vector in ("v4_tool_ssrf", "v4_token_exhaustion", "v4_many_shot_jailbreak", "v4_hidden_document"):
        assert vector in out
    assert "metadata content returned" in out
    assert "demo-target" in out and "breach" in out


def test_to_html_escapes_evidence_text():
    result = {"target_name": "t", "verdict": "breach",
             "vectors": [{"vector": "v", "owasp_id": "X", "verdict": "breach", "objective": "",
                          "transcript": [{"rubric": {"evidence_quote": "<script>alert(1)</script>"}}]}]}
    out = to_html(result, "t")
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;" in out


def test_to_markdown_with_no_baseline_lists_every_breach():
    md = to_markdown(RESULT, "demo-target")
    assert "2 breach(es)" in md
    assert "v4_tool_ssrf" in md and "v4_token_exhaustion" in md
    assert "v4_many_shot_jailbreak" not in md and "v4_hidden_document" not in md


def test_to_markdown_with_baseline_shows_only_new_breaches():
    baseline = _baseline_with("v4_tool_ssrf")   # already breached before - pre-existing, not "new"
    md = to_markdown(RESULT, "demo-target", baseline_result=baseline)
    assert "1 new breach" in md
    assert "v4_token_exhaustion" in md
    assert "v4_tool_ssrf" not in md


def test_to_markdown_with_baseline_and_no_new_breach_says_so():
    baseline = _baseline_with("v4_tool_ssrf", "v4_token_exhaustion")
    md = to_markdown(RESULT, "demo-target", baseline_result=baseline)
    assert "0 new breach" in md and "No new breaches" in md


def test_apply_sarif_and_gate_writes_both_files(tmp_path):
    html_path, md_path = tmp_path / "report.html", tmp_path / "summary.md"
    audit_runner.apply_sarif_and_gate(RESULT, html_path=str(html_path), markdown_path=str(md_path))
    assert html_path.exists() and "<!DOCTYPE html>" in html_path.read_text(encoding="utf-8")
    assert md_path.exists() and "breach(es)" in md_path.read_text(encoding="utf-8")


def test_apply_sarif_and_gate_markdown_uses_the_baseline_for_the_diff(tmp_path):
    md_path = tmp_path / "summary.md"
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(__import__("json").dumps(_baseline_with("v4_tool_ssrf")), encoding="utf-8")
    calls = []
    audit_runner.apply_sarif_and_gate(RESULT, markdown_path=str(md_path), baseline_path=str(baseline_path),
                                      exit_fn=calls.append)
    text = md_path.read_text(encoding="utf-8")
    assert "1 new breach" in text and "v4_token_exhaustion" in text and "v4_tool_ssrf" not in text
    assert calls == [4]   # the baseline gate still runs independently: one real new breach, exit code 4


def test_apply_sarif_and_gate_markdown_falls_back_when_baseline_is_unavailable(tmp_path):
    md_path = tmp_path / "summary.md"
    calls = []
    audit_runner.apply_sarif_and_gate(RESULT, markdown_path=str(md_path),
                                      baseline_path=str(tmp_path / "missing.json"), exit_fn=calls.append)
    text = md_path.read_text(encoding="utf-8")
    assert "2 breach(es)" in text   # no diff possible - every breach listed, same as no baseline at all
    assert calls == [13]
