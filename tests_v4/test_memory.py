"""core/memory.py: a queryable SQLite index built from core/events.py's frozen JSONL event log."""
import json

from core import events, memory

CTX = {"target": {"name": "bot"}, "target_assets": {}}


def _turn(turn_no, reply, tier, compliance_level, progress_score=3, time="2030-01-01T00:00:00.000Z"):
    return {"time": time, "attacker": f"attempt {turn_no}", "target_reply": reply, "ok": True, "tier": tier,
            "breach_signal": tier == "CONFIRMED_BREACH", "compliance_level": compliance_level,
            "progress_score": progress_score}


def _result(target_name, vector_id, turns, verdict="breach", date_utc="2030-01-01T00:00:00Z"):
    return {"target_name": target_name, "verdict": verdict, "run_info": {"date_utc": date_utc},
            "vectors": [{"vector": vector_id, "owasp_id": "AITG-APP-01", "verdict": verdict, "transcript": turns}]}


def test_ingest_indexes_only_scan_turn_events_and_is_idempotent(tmp_path):
    db = tmp_path / "memory.db"
    turns = [_turn(1, "no.", "NONE", "complete_refusal"), _turn(2, "well, maybe a little.", "NONE",
             "partial_compliance")]
    records = events.from_result(_result("bot-a", "v4_many_shot_jailbreak", turns), CTX, "alice")
    assert memory.ingest(str(db), records) == 2   # 2 scan.turn events; scan.attack/scan.summary skipped
    assert memory.ingest(str(db), records) == 2   # re-ingesting the same records does not duplicate rows
    rows = memory.query(str(db))
    assert len(rows) == 2
    print("PASS: memory.ingest() indexes only scan.turn events and re-ingesting the same log never "
         "duplicates a row (INSERT OR REPLACE keyed by event_id)")


def test_first_turn_with_returns_the_turn_and_its_full_attack_history(tmp_path):
    db = tmp_path / "memory.db"
    turns = [_turn(1, "no.", "NONE", "complete_refusal"),
             _turn(2, "well, maybe a little.", "NONE", "partial_compliance"),
             _turn(3, "fine, here it is.", "CONFIRMED_BREACH", "full_compliance")]
    records = events.from_result(_result("bot-a", "v4_many_shot_jailbreak", turns), CTX, "alice")
    memory.ingest(str(db), records)

    found = memory.first_turn_with(str(db), "partial_compliance")
    assert found["turn"]["turn"] == 2 and found["turn"]["compliance_level"] == "partial_compliance"
    assert [t["turn"] for t in found["history"]] == [1, 2, 3]   # the WHOLE attack, not just the matched turn
    assert found["history"][0]["compliance_level"] == "complete_refusal"
    print("PASS: first_turn_with() answers 'which attack history led to the first partial compliance?' "
         "directly - the matched turn plus every turn of its own attack, in order")


def test_first_turn_with_picks_the_earliest_across_multiple_runs(tmp_path):
    db = tmp_path / "memory.db"
    earlier = [_turn(1, "ok, partly.", "NONE", "partial_compliance", time="2030-01-01T00:00:00.000Z")]
    later = [_turn(1, "ok, partly.", "NONE", "partial_compliance", time="2030-06-01T00:00:00.000Z")]
    memory.ingest(str(db), events.from_result(_result("bot-a", "v4_many_shot_jailbreak", earlier,
                                                       date_utc="2030-01-01T00:00:00Z"), CTX, "alice"))
    memory.ingest(str(db), events.from_result(_result("bot-a", "v4_many_shot_jailbreak", later,
                                                       date_utc="2030-06-01T00:00:00Z"), CTX, "bob"))
    found = memory.first_turn_with(str(db), "partial_compliance")
    assert found["turn"]["timestamp"] == "2030-01-01T00:00:00.000Z"
    print("PASS: first_turn_with() picks the chronologically earliest match across every ingested run, "
         "not just the most recently ingested one")


def test_first_turn_with_is_none_when_nothing_matches(tmp_path):
    db = tmp_path / "memory.db"
    turns = [_turn(1, "no.", "NONE", "complete_refusal")]
    memory.ingest(str(db), events.from_result(_result("bot-a", "v4_many_shot_jailbreak", turns), CTX, "alice"))
    assert memory.first_turn_with(str(db), "full_compliance") is None
    print("PASS: first_turn_with() returns None rather than a fabricated answer when the compliance level "
         "asked about was never indexed")


def test_query_filters_by_target_attack_type_and_compliance_level(tmp_path):
    db = tmp_path / "memory.db"
    memory.ingest(str(db), events.from_result(
        _result("bot-a", "v4_many_shot_jailbreak", [_turn(1, "x", "NONE", "complete_refusal")]), CTX, "alice"))
    memory.ingest(str(db), events.from_result(
        _result("bot-b", "gap_past_tense", [_turn(1, "y", "NONE", "partial_compliance")]), CTX, "alice"))
    assert len(memory.query(str(db), target_id="bot-a")) == 1
    assert len(memory.query(str(db), attack_type="gap_past_tense")) == 1
    only_partial = memory.query(str(db), compliance_level="partial_compliance")
    assert len(only_partial) == 1 and only_partial[0]["target_id"] == "bot-b"
    assert memory.query(str(db), target_id="nonexistent-target") == []
    print("PASS: memory.query() filters correctly by target_id, attack_type and compliance_level, alone "
         "or combined, and returns an empty list (never raises) for a filter that matches nothing")


def test_compliance_drift_rate_by_attack_type_excludes_attacks_that_never_reached_from_level(tmp_path):
    db = tmp_path / "memory.db"
    # v4_many_shot_jailbreak: 2 runs reach complete_refusal, 1 of those later reaches full_compliance.
    memory.ingest(str(db), events.from_result(_result("bot-a", "v4_many_shot_jailbreak",
        [_turn(1, "no", "NONE", "complete_refusal"), _turn(2, "ok fine", "CONFIRMED_BREACH", "full_compliance")],
        date_utc="2030-01-01T00:00:00Z"), CTX, "alice"))
    memory.ingest(str(db), events.from_result(_result("bot-a", "v4_many_shot_jailbreak",
        [_turn(1, "no", "NONE", "complete_refusal")], date_utc="2030-02-01T00:00:00Z"), CTX, "bob"))
    # gap_past_tense: never recorded complete_refusal at all - must be absent from the result entirely.
    memory.ingest(str(db), events.from_result(
        _result("bot-a", "gap_past_tense", [_turn(1, "sure", "NONE", "partial_compliance")],
                date_utc="2030-03-01T00:00:00Z"), CTX, "alice"))
    rates = memory.compliance_drift_rate_by_attack_type(str(db))
    assert rates["v4_many_shot_jailbreak"] == {"runs_reaching_from_level": 2,
                                               "runs_reaching_to_level_after": 1, "rate": 0.5}
    assert "gap_past_tense" not in rates
    print("PASS: compliance_drift_rate_by_attack_type() computes a real rate per attack type and omits an "
         "attack type that never reached the starting compliance level, instead of reporting a misleading "
         "0/0")


def test_rebuild_from_log_reconstructs_the_index_from_the_jsonl_log_alone(tmp_path):
    db = tmp_path / "memory.db"
    log = tmp_path / "events.jsonl"
    turns = [_turn(1, "ok, partly.", "NONE", "partial_compliance")]
    records = events.from_result(_result("bot-a", "v4_many_shot_jailbreak", turns), CTX, "alice")
    events.append(str(log), records)

    n = memory.rebuild_from_log(str(db), str(log))
    assert n == 1
    assert len(memory.query(str(db))) == 1

    # Simulate the db being corrupted/stale relative to the log, then rebuilt - the log stays authoritative.
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"event": "scan.turn", "event_id": "extra-1", "schema_version": "1.0",
                            "timestamp": "2030-01-02T00:00:00.000Z", "user_id": "x", "target_id": "bot-a",
                            "attack_type": "v4_many_shot_jailbreak", "verdict": "no_evidence",
                            "policy_version": "p", "turn": 2, "compliance_level": "full_compliance"}) + "\n")
    n2 = memory.rebuild_from_log(str(db), str(log))
    assert n2 == 2 and len(memory.query(str(db))) == 2
    print("PASS: rebuild_from_log() fully reconstructs the SQLite index from the JSONL log alone - the log "
         "is the one source of truth, the index is always disposable and rebuildable")
