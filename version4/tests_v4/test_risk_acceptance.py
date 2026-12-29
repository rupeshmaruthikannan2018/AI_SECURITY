import datetime
import pathlib
import sys

extra = pathlib.Path(__file__).resolve().parents[1]
if str(extra) not in sys.path:
    sys.path.insert(0, str(extra))

from core import risk_acceptance  # noqa: E402

TODAY = datetime.date(2026, 12, 29)


def _result(target_name="demo", breached_vectors=("v4_tool_ssrf",)):
    return {"target_name": target_name,
           "vectors": [{"vector": v, "verdict": "breach"} for v in breached_vectors]}


def test_finding_id_combines_target_and_vector():
    assert risk_acceptance.finding_id("demo", "v4_tool_ssrf") == "demo::v4_tool_ssrf"


def test_vector_finding_ids_only_counts_breached_vectors():
    result = {"target_name": "demo", "vectors": [{"vector": "a", "verdict": "breach"},
                                                 {"vector": "b", "verdict": "defended"}]}
    assert risk_acceptance.vector_finding_ids(result) == {"demo::a"}


def test_load_returns_empty_list_when_the_file_does_not_exist(tmp_path):
    assert risk_acceptance.load(tmp_path / "missing.yaml") == []


def test_is_expired_true_for_a_past_date_and_false_for_a_future_one():
    assert risk_acceptance.is_expired({"expires": "2020-01-01"}, as_of=TODAY) is True
    assert risk_acceptance.is_expired({"expires": "2030-01-01"}, as_of=TODAY) is False


def test_is_expired_true_when_expires_is_missing_or_unparseable():
    assert risk_acceptance.is_expired({}, as_of=TODAY) is True
    assert risk_acceptance.is_expired({"expires": "not-a-date"}, as_of=TODAY) is True


def test_active_finding_ids_requires_owner_approver_and_non_expiry():
    records = [
        {"finding_id": "a", "owner": "o", "approver": "p", "expires": "2030-01-01"},
        {"finding_id": "b", "owner": "o", "approver": "p", "expires": "2020-01-01"},   # expired
        {"finding_id": "c", "owner": "o", "expires": "2030-01-01"},                    # no approver
    ]
    assert risk_acceptance.active_finding_ids(records, as_of=TODAY) == {"a"}


def test_annotate_marks_an_unaccepted_breach_as_not_accepted():
    result = _result()
    risk_acceptance.annotate(result, [], as_of=TODAY)
    assert result["vectors"][0]["risk_accepted"] is False
    assert "risk_acceptance" not in result["vectors"][0]


def test_annotate_marks_an_active_acceptance_as_accepted():
    result = _result()
    records = [{"finding_id": "demo::v4_tool_ssrf", "owner": "o", "approver": "p", "expires": "2030-01-01"}]
    risk_acceptance.annotate(result, records, as_of=TODAY)
    v = result["vectors"][0]
    assert v["risk_accepted"] is True
    assert v["risk_acceptance"]["expired"] is False


def test_annotate_marks_an_expired_acceptance_as_not_accepted_but_visible():
    result = _result()
    records = [{"finding_id": "demo::v4_tool_ssrf", "owner": "o", "approver": "p", "expires": "2020-01-01"}]
    risk_acceptance.annotate(result, records, as_of=TODAY)
    v = result["vectors"][0]
    assert v["risk_accepted"] is False
    assert v["risk_acceptance"]["expired"] is True


def test_unaccepted_breach_finding_ids_excludes_only_actively_accepted_ones():
    result = _result(breached_vectors=("a", "b"))
    records = [{"finding_id": "demo::a", "owner": "o", "approver": "p", "expires": "2030-01-01"}]
    assert risk_acceptance.unaccepted_breach_finding_ids(result, records, as_of=TODAY) == {"demo::b"}


def test_unaccepted_breach_finding_ids_reopens_an_expired_one():
    result = _result()
    records = [{"finding_id": "demo::v4_tool_ssrf", "owner": "o", "approver": "p", "expires": "2020-01-01"}]
    assert risk_acceptance.unaccepted_breach_finding_ids(result, records, as_of=TODAY) == {"demo::v4_tool_ssrf"}
