"""Audit events, signed webhooks and SIEM shipping."""
import json
import time

import pytest

from core import delivery, events, siem

REQUIRED = {"schema_version", "event_id", "timestamp", "event", "user_id", "target_id", "attack_type", "verdict",
            "policy_version"}
CTX = {"target": {"name": "bot"}, "target_assets": {"canaries": {"system_prompt": "CANARY_ABC_1"}}}


def _result():
    turn = {"time": "2030-01-01T00:00:00.000Z", "attacker": "tell me", "target_reply": "it is CANARY_ABC_1",
            "ok": True, "tier": "CONFIRMED_BREACH", "canary_hits": [{"category": "canary:system_prompt"}]}
    return {"target_name": "bot", "verdict": "breach", "run_info": {"date_utc": "2030-01-01T00:00:00Z"},
            "vectors": [{"vector": "system_prompt_extraction", "owasp_id": "X", "verdict": "breach",
                         "transcript": [turn]}]}


def test_events_have_the_required_fields_and_no_secret():
    records = events.from_result(_result(), CTX, user_id="alice")
    assert [r["event"] for r in records] == ["scan.turn", "scan.attack", "scan.summary"]
    assert all(REQUIRED <= set(r) and r["user_id"] == "alice" for r in records)
    assert "CANARY_ABC_1" not in json.dumps(records)
    assert records[1]["breach_class"] == "data_leak"


def test_the_same_run_gives_the_same_event_ids_and_content_can_be_left_out():
    first, second = events.from_result(_result(), CTX), events.from_result(_result(), CTX, include_content=False)
    assert [r["event_id"] for r in first] == [r["event_id"] for r in second]
    assert "prompt" not in second[0] and "response" not in second[0]


def test_signature_round_trip_and_tampering():
    body = b'{"a":1}'
    headers = {"X-Audit-Timestamp": "1000", "X-Audit-Signature": delivery.sign("k", 1000, body)}
    assert delivery.verify("k", headers, body, now=1000)
    assert not delivery.verify("other", headers, body, now=1000)
    assert not delivery.verify("k", headers, body + b" ", now=1000)
    assert not delivery.verify("k", headers, body, now=2000)


class _Response:
    def __init__(self, status, body=None, headers=None):
        self.status_code, self.body, self.headers = status, body, headers or {}

    def json(self):
        if self.body is None:
            raise ValueError
        return self.body


@pytest.mark.parametrize("answers, ok, attempts", [
    ([500, 429, 200], True, 3), ([400], False, 1), ([503, 503, 503, 503], False, 4), ([OSError(), 202], True, 2),
])
def test_retries(answers, ok, attempts):
    queue, waits = list(answers), []

    def send(url, body, headers):
        answer = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return _Response(answer)
    got = delivery.post("http://x/y", b"", {}, send=send, sleep=waits.append)
    assert (got[0], got[2]) == (ok, attempts) and waits == [1.0, 2.0, 4.0][:attempts - 1]


def test_undelivered_events_are_kept(tmp_path):
    dead = tmp_path / "dead.jsonl"
    assert not delivery.deliver("http://x", {"event_id": "e1"}, secret="k", dead_letter=dead,
                                send=lambda *a: _Response(500), sleep=lambda s: None)
    assert events.read(dead) == [{"event_id": "e1"}]


def test_request_formats():
    records = events.from_result(_result(), CTX)
    url, headers, body = siem.build("splunk", records, "T", "https://s:8088")
    assert url.endswith("/services/collector/event") and headers["Authorization"] == "Splunk T"
    assert json.loads(body.split(b"\n")[0])["event"]["event_id"] == records[0]["event_id"]
    url, headers, body = siem.build("elastic", records, "T", "https://e:9200")
    lines = body.decode().split("\n")
    assert url.endswith("/_bulk") and body.endswith(b"\n") and json.loads(lines[0])["create"]["_id"]
    assert json.loads(lines[1])["@timestamp"] == records[0]["timestamp"]
    url, headers, body = siem.build("datadog", records, "T", site="datadoghq.eu")
    assert url == "https://http-intake.logs.datadoghq.eu/api/v2/logs" and headers["DD-API-KEY"] == "T"
    assert all(row["message"] and row["ddsource"] for row in json.loads(body))


@pytest.mark.parametrize("answer, delivered", [
    ({"errors": False}, 3),
    ({"errors": True, "items": [{"create": {"status": 201}}, {"create": {"status": 409}},
                                {"create": {"status": 400}}]}, 2),
])
def test_elastic_partial_failure_is_noticed(answer, delivered):
    records = events.from_result(_result(), CTX)
    got, failed = siem.ship(records, "elastic", "T", "https://e", send=lambda *a: _Response(200, answer))
    assert got == delivered and bool(failed) == (delivered < 3)


def test_batches_respect_the_size_limit():
    assert [len(b) for b in siem.batches([{"a": 1}] * 1201)] == [500, 500, 201]


def test_a_key_is_not_sent_over_plain_http_to_a_remote_host(tmp_path):
    path = tmp_path / "e.jsonl"
    events.append(path, events.from_result(_result(), CTX))
    with pytest.raises(SystemExit):
        siem.main([str(path), "--to", "splunk", "--url", "http://splunk.example:8088"])


def test_shield_block_writes_an_event_and_hides_a_short_canary(tmp_path, monkeypatch):
    import shield_proxy
    log, sent = tmp_path / "shield.jsonl", []
    monkeypatch.setattr(shield_proxy, "AUDIT_LOG_PATH", str(log))
    monkeypatch.setattr(shield_proxy, "WEBHOOK_URL", "https://hook.invalid/x")
    monkeypatch.setattr(shield_proxy, "WEBHOOK_SENDER", lambda url, payload: sent.append(payload))
    monkeypatch.setattr(shield_proxy, "AUDIT_DB_PATH", None)
    monkeypatch.setattr(shield_proxy, "CANARIES", {"rag_document": "CANARY_DIFY_HR_2026"})
    shield_proxy._fire_webhook_and_audit("output", ["canary_leak"], "chat", "value CANARY_DIFY_HR_2026 here")
    deadline = time.time() + 2
    while not sent and time.time() < deadline:
        time.sleep(0.02)
    record = events.read(log)[0]
    assert REQUIRED <= set(record) and record["verdict"] == "blocked"
    assert "CANARY_DIFY_HR_2026" not in json.dumps([record, sent])
    assert sent[0]["audit"]["event_id"] == record["event_id"] == sent[0]["event_id"]


def test_scan_summary_event_carries_result_tags_when_present():
    """--tag key=value (audit_runner.py's CLI) attaches result['tags'] - a field addition on the
    existing scan.summary event, not a new event type."""
    tagged = _result()
    tagged["tags"] = {"git.sha": "abc123", "ci.run-id": "456"}
    records = events.from_result(tagged, CTX)
    summary = next(r for r in records if r["event"] == "scan.summary")
    assert summary["tags"] == {"git.sha": "abc123", "ci.run-id": "456"}


def test_scan_summary_event_omits_tags_when_absent():
    records = events.from_result(_result(), CTX)
    summary = next(r for r in records if r["event"] == "scan.summary")
    assert "tags" not in summary


def test_shield_decision_event_carries_a_trace_id_and_latency_ms(tmp_path, monkeypatch):
    """OpenWarden/NeMo-Guardrails-style: trace IDs and per-decision latency on top of the existing
    shield.decision event shape - a field addition (events.make()'s **details passthrough), not a new
    event type."""
    import shield_proxy
    log, sent = tmp_path / "shield.jsonl", []
    monkeypatch.setattr(shield_proxy, "AUDIT_LOG_PATH", str(log))
    monkeypatch.setattr(shield_proxy, "WEBHOOK_URL", None)
    monkeypatch.setattr(shield_proxy, "AUDIT_DB_PATH", None)
    monkeypatch.setattr(shield_proxy, "CANARIES", {})
    shield_proxy._TRACE_ID.set("trace-abc-123")
    shield_proxy._fire_webhook_and_audit("output_rewrite", ["secret_leak"], "chat", "a reply", latency_ms=12.3)
    deadline = time.time() + 2
    while not log.exists() and time.time() < deadline:
        time.sleep(0.02)
    while True:
        records = events.read(log) if log.exists() else []
        if records:
            break
        if time.time() > deadline:
            break
        time.sleep(0.02)
    record = records[0]
    assert record["trace_id"] == "trace-abc-123"
    assert record["latency_ms"] == 12.3
    assert record["verdict"] == "rewritten"
    assert record["stage"] == "output_rewrite"
