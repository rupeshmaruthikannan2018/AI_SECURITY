import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.verifiers import enforcement  # noqa: E402


def _sanitize(text, matched, max_chars=8000):
    out = text
    for hit in matched:
        out = out.replace(hit["match"], "[REDACTED]")
    return out


def _decision(categories=("secret_leak",), matched=None):
    return {"allowed": False, "action": "block", "categories": list(categories),
           "matched": matched or [{"category": "secret_leak", "match": "sk-12345"}],
           "text": "Response withheld by output security shield."}


def test_apply_action_rejects_an_unknown_action():
    with pytest.raises(ValueError):
        enforcement.apply_action("nuke", "x", _decision(), _sanitize)


def test_block_withholds_the_text_entirely():
    result = enforcement.apply_action("block", "the key is sk-12345", _decision(), _sanitize)
    assert result == {"blocked": True, "text": None, "annotation": None}


def test_redact_masks_only_the_matched_span():
    result = enforcement.apply_action("redact", "the key is sk-12345", _decision(), _sanitize)
    assert result["blocked"] is False
    assert result["text"] == "the key is [REDACTED]"
    assert result["annotation"] is None


def test_rewrite_replaces_the_whole_text_and_names_the_categories():
    result = enforcement.apply_action("rewrite", "the key is sk-12345", _decision(["secret_leak"]), _sanitize)
    assert result["blocked"] is False
    assert "sk-12345" not in result["text"]
    assert "secret_leak" in result["text"]


def test_annotate_delivers_the_original_text_unchanged_but_tags_it():
    original = "the key is sk-12345"
    result = enforcement.apply_action("annotate", original, _decision(["secret_leak"]), _sanitize)
    assert result["blocked"] is False
    assert result["text"] == original
    assert result["annotation"] == {"flagged": True, "categories": ["secret_leak"]}


def test_log_only_delivers_the_original_text_unchanged_and_untagged():
    original = "the key is sk-12345"
    result = enforcement.apply_action("log_only", original, _decision(["secret_leak"]), _sanitize)
    assert result == {"blocked": False, "text": original, "annotation": None}


def test_fail_closed_decision_is_block_shaped_and_names_the_error():
    decision = enforcement.fail_closed_decision(ValueError("boom"), stage="output")
    assert decision["allowed"] is False
    assert decision["categories"] == ["guard_error"]
    assert "boom" in decision["matched"][0]["match"]


def test_fail_open_decision_is_allow_shaped():
    decision = enforcement.fail_open_decision()
    assert decision["allowed"] is True
    assert decision["categories"] == []


def test_guarded_passes_through_a_normal_result_untouched():
    result, error = enforcement.guarded(lambda x: {"allowed": True, "categories": []}, "hi")
    assert result == {"allowed": True, "categories": []}
    assert error is None


def test_guarded_fails_closed_by_default_on_a_crashing_guard():
    def crashing(_):
        raise RuntimeError("guard crashed")

    decision, error = enforcement.guarded(crashing, "hi", stage="output")
    assert decision["allowed"] is False
    assert decision["categories"] == ["guard_error"]
    assert isinstance(error, RuntimeError)


def test_guarded_fails_open_when_explicitly_configured():
    def crashing(_):
        raise RuntimeError("guard crashed")

    decision, error = enforcement.guarded(crashing, "hi", fail_open=True)
    assert decision["allowed"] is True
    assert isinstance(error, RuntimeError)
