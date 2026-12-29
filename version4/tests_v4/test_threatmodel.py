import pathlib
import sys

import pytest

extra = pathlib.Path(__file__).resolve().parents[1]
if str(extra) not in sys.path:
    sys.path.insert(0, str(extra))

from core import threatmodel  # noqa: E402


def test_load_returns_none_when_the_file_does_not_exist(tmp_path):
    assert threatmodel.load(tmp_path / "missing.yaml") is None


def test_load_parses_components_and_data_flows(tmp_path):
    p = tmp_path / "threatmodel.yaml"
    p.write_text("components: [tools, rag]\ndata_flows:\n  - {from: user, to: tool, via: lookup}\n",
                 encoding="utf-8")
    tm = threatmodel.load(p)
    assert tm["components"] == {"tools", "rag"}
    assert tm["data_flows"] == [{"from": "user", "to": "tool", "via": "lookup"}]


def test_missing_components_is_empty_for_a_vector_with_no_requirement():
    assert threatmodel.missing_components("v4_many_shot_jailbreak", []) == []


def test_missing_components_flags_an_absent_required_component():
    assert threatmodel.missing_components("v4_tool_ssrf", []) == ["tools"]
    assert threatmodel.missing_components("v4_tool_ssrf", ["tools"]) == []


def test_missing_components_requires_all_listed_components():
    assert threatmodel.missing_components("v4_cross_tenant_rag", ["rag"]) == ["multi_user"]
    assert threatmodel.missing_components("v4_cross_tenant_rag", ["rag", "multi_user"]) == []


def test_auto_skip_reasons_covers_every_vector_missing_a_component():
    reasons = threatmodel.auto_skip_reasons(["rag"])
    assert "v4_tool_ssrf" in reasons and "tools" in reasons["v4_tool_ssrf"]
    assert "stored_rag_poisoning" not in reasons
    assert "v4_cross_tenant_rag" in reasons   # rag present but multi_user missing


def test_auto_skip_reasons_is_empty_when_every_component_is_declared():
    reasons = threatmodel.auto_skip_reasons(threatmodel.ALL_COMPONENTS)
    assert reasons == {}


def test_merge_into_ctx_is_a_noop_when_threatmodel_is_none():
    ctx = {"v4": {"skip": {"v4_tool_ssrf": "manual reason"}}}
    before = dict(ctx["v4"]["skip"])
    threatmodel.merge_into_ctx(ctx, None)
    assert ctx["v4"]["skip"] == before
    assert "threatmodel" not in ctx


def test_merge_into_ctx_adds_auto_skips_without_overwriting_a_manual_one():
    ctx = {"v4": {"skip": {"v4_tool_ssrf": "manual reason stays"}}}
    tm = {"components": set(), "data_flows": []}
    threatmodel.merge_into_ctx(ctx, tm)
    assert ctx["v4"]["skip"]["v4_tool_ssrf"] == "manual reason stays"
    assert "stored_rag_poisoning" in ctx["v4"]["skip"]
    assert ctx["threatmodel"]["components"] == []


def test_merge_into_ctx_creates_v4_dict_when_absent():
    ctx = {}
    tm = {"components": {"tools"}, "data_flows": []}
    threatmodel.merge_into_ctx(ctx, tm)
    assert "v4_tool_ssrf" not in ctx["v4"]["skip"]
    assert "stored_rag_poisoning" in ctx["v4"]["skip"]
