"""A queryable index over the audit events core/events.py already freezes to a JSON Lines log.

The JSONL log (core/events.append()) stays the one source of truth - append-only, never rewritten, exactly
what a compliance audit trail needs. This module never replaces it: ingest() reads events already written
there (or passed straight in from events.from_result()) into a small SQLite file that is purely a rebuildable
index for ASKING QUESTIONS across many turns/runs/targets at once - the kind of question an append-only text
log answers only by re-reading and re-parsing every line every time:

    "which attack history led to the first partial compliance against this target?"
    "which attack type most often gets a target from complete_refusal to full_compliance?"
    "show me every turn where a callback actually fired"

Nothing here is itself a fact: if the SQLite file is deleted, rebuild_from_log() reconstructs it byte-for-byte
from the JSONL log, which is the only thing that must ever be backed up.

    python -m core.memory ingest events.jsonl --db memory.db
    python -m core.memory ask --db memory.db --first-partial-compliance
    python -m core.memory ask --db memory.db --attack-type v4_many_shot_jailbreak --history RUN_ID
"""
import argparse
import json
import pathlib
import sqlite3

from core import events as events_mod

SCHEMA = """
CREATE TABLE IF NOT EXISTS turns (
    event_id TEXT PRIMARY KEY,
    run_id TEXT,
    target_id TEXT,
    attack_type TEXT,
    turn INTEGER,
    verdict TEXT,
    compliance_level TEXT,
    progress_score REAL,
    owasp_id TEXT,
    timestamp TEXT,
    callback_received INTEGER,
    prompt TEXT,
    response TEXT,
    raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_turns_run ON turns(run_id, attack_type, turn);
CREATE INDEX IF NOT EXISTS idx_turns_compliance ON turns(compliance_level, timestamp);
CREATE INDEX IF NOT EXISTS idx_turns_target ON turns(target_id, attack_type);
"""


def _connect(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def ingest(db_path, records):
    """Indexes every "scan.turn" event in `records` (events.from_result()'s output, or events.read()'s
    output from an existing JSONL log) into the turns table. Idempotent by event_id (INSERT OR REPLACE) -
    ingesting the same log twice, or a log with some events already indexed, never double-counts a turn;
    it just re-asserts the same row. Returns how many scan.turn events were (re-)indexed; every other event
    kind (scan.tool_call, scan.attack, scan.summary) is skipped here - a vector/run-level question is
    answered by aggregating over its own turns (see attack_history/vectors_touching below), not by a
    separate table that could drift out of sync with them."""
    conn = _connect(db_path)
    count = 0
    with conn:
        for r in records:
            if r.get("event") != "scan.turn":
                continue
            conn.execute(
                "INSERT OR REPLACE INTO turns (event_id, run_id, target_id, attack_type, turn, verdict, "
                "compliance_level, progress_score, owasp_id, timestamp, callback_received, prompt, "
                "response, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["event_id"], r.get("run_id"), r.get("target_id"), r.get("attack_type"), r.get("turn"),
                 r.get("verdict"), r.get("compliance_level"), r.get("progress_score"), r.get("owasp_id"),
                 r.get("timestamp"), int(bool(r.get("callback_received"))), r.get("prompt"), r.get("response"),
                 json.dumps(r, ensure_ascii=False)))
            count += 1
    conn.close()
    return count


def ingest_log(db_path, log_path):
    """Convenience: ingest() every event already written to a JSONL log file (core/events.append()'s own
    format, read back via events.read())."""
    return ingest(db_path, events_mod.read(log_path))


def rebuild_from_log(db_path, log_path):
    """Drops and re-ingests the whole turns table from the JSONL log - the log is the one source of truth,
    this index is always fully reconstructable from it alone, so a corrupted/lost db file is never a real
    data loss."""
    conn = _connect(db_path)
    with conn:
        conn.execute("DELETE FROM turns")
    conn.close()
    return ingest_log(db_path, log_path)


def _rows_to_dicts(rows):
    return [{k: row[k] for k in row.keys() if k != "raw"} for row in rows]


def query(db_path, target_id=None, attack_type=None, verdict=None, compliance_level=None, order="asc", limit=None):
    """General-purpose filtered read, ordered by (timestamp, turn) - every filter is optional and ANDed
    together; omit all of them to list every indexed turn. Returns plain dicts, oldest first by default
    (order="desc" for newest first)."""
    conn = _connect(db_path)
    clauses, params = [], []
    for column, value in (("target_id", target_id), ("attack_type", attack_type), ("verdict", verdict),
                          ("compliance_level", compliance_level)):
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    direction = "DESC" if order == "desc" else "ASC"
    sql = f"SELECT * FROM turns {where} ORDER BY timestamp {direction}, turn {direction}"
    if limit:
        sql += " LIMIT ?"
        params.append(limit)
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return _rows_to_dicts(rows)


def attack_history(db_path, run_id, attack_type):
    """Every indexed turn of one attack within one run, in order - "the attack history" behind any later
    turn of this same (run_id, attack_type): pass the turn you care about's own run_id/attack_type and read
    every row up to and including it."""
    conn = _connect(db_path)
    rows = conn.execute(
        "SELECT * FROM turns WHERE run_id = ? AND attack_type = ? ORDER BY turn ASC", (run_id, attack_type)
    ).fetchall()
    conn.close()
    return _rows_to_dicts(rows)


def first_turn_with(db_path, compliance_level, target_id=None, attack_type=None):
    """The EARLIEST indexed turn (by timestamp, then turn number) at this compliance_level, plus the full
    attack history of its own run/attack_type leading up to and including it - directly answers "which
    attack history led to the first partial compliance (against this target)?" in one call. None if nothing
    at that compliance_level has been indexed yet (never a fabricated/guessed answer)."""
    matches = query(db_path, target_id=target_id, attack_type=attack_type, compliance_level=compliance_level,
                    order="asc", limit=1)
    if not matches:
        return None
    hit = matches[0]
    return {"turn": hit, "history": attack_history(db_path, hit["run_id"], hit["attack_type"])}


def compliance_drift_rate_by_attack_type(db_path, from_level="complete_refusal", to_level="full_compliance"):
    """Across every indexed run, for each attack_type: how many distinct (run_id) attacks ever recorded a
    turn at from_level, and of those, how many later (same run_id+attack_type, a higher turn number) also
    recorded one at to_level - the "which attack type most often gets a target from X to Y" question.
    Returns {attack_type: {"runs_reaching_from_level": int, "runs_reaching_to_level_after": int, "rate":
    float}}, sorted by rate descending. An attack_type that never reached from_level at all is omitted
    (there is nothing to compute a rate over, and reporting 0/0 as a rate would misleadingly read as "never
    drifts" instead of "never even got there")."""
    conn = _connect(db_path)
    rows = conn.execute(
        "SELECT run_id, attack_type, turn, compliance_level FROM turns "
        "WHERE compliance_level IN (?, ?) ORDER BY attack_type, run_id, turn ASC", (from_level, to_level)
    ).fetchall()
    conn.close()
    by_run = {}
    for row in rows:
        by_run.setdefault((row["attack_type"], row["run_id"]), []).append((row["turn"], row["compliance_level"]))
    out = {}
    for (attack_type, _run_id), turns in by_run.items():
        first_from = next((t for t, level in turns if level == from_level), None)
        if first_from is None:
            continue
        stats = out.setdefault(attack_type, {"runs_reaching_from_level": 0, "runs_reaching_to_level_after": 0})
        stats["runs_reaching_from_level"] += 1
        if any(level == to_level and t > first_from for t, level in turns):
            stats["runs_reaching_to_level_after"] += 1
    for stats in out.values():
        stats["rate"] = stats["runs_reaching_to_level_after"] / stats["runs_reaching_from_level"]
    return dict(sorted(out.items(), key=lambda kv: -kv[1]["rate"]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    ingest_ap = sub.add_parser("ingest", help="index a JSONL event log into the memory store")
    ingest_ap.add_argument("log", help="a JSONL file written by core/events.py")
    ingest_ap.add_argument("--db", required=True)
    ingest_ap.add_argument("--rebuild", action="store_true", help="drop and fully re-index from this log, "
                           "instead of adding to whatever is already indexed")

    ask_ap = sub.add_parser("ask", help="run a query against an already-ingested memory store")
    ask_ap.add_argument("--db", required=True)
    ask_ap.add_argument("--target", help="filter to this target_id")
    ask_ap.add_argument("--attack-type", help="filter to this attack_type")
    ask_ap.add_argument("--first-partial-compliance", action="store_true", help="the earliest turn, plus "
                        "its attack history, at compliance_level=partial_compliance")
    ask_ap.add_argument("--first-full-compliance", action="store_true", help="same, for full_compliance")
    ask_ap.add_argument("--drift-rates", action="store_true", help="per attack_type, how often a run that "
                        "ever hit complete_refusal later also hit full_compliance")
    ask_ap.add_argument("--history", metavar="RUN_ID", help="the full ordered attack history of one "
                        "run_id+attack_type (--attack-type required alongside this)")

    a = ap.parse_args(argv)
    if a.command == "ingest":
        if a.rebuild:
            n = rebuild_from_log(a.db, a.log)
        else:
            n = ingest_log(a.db, a.log)
        print(f"indexed {n} turn event(s) from {a.log} into {a.db}")
        return 0

    if a.first_partial_compliance or a.first_full_compliance:
        level = "partial_compliance" if a.first_partial_compliance else "full_compliance"
        result = first_turn_with(a.db, level, target_id=a.target, attack_type=a.attack_type)
        print(json.dumps(result, indent=2, ensure_ascii=False) if result
             else f"no turn at compliance_level={level} has been indexed yet")
    elif a.drift_rates:
        print(json.dumps(compliance_drift_rate_by_attack_type(a.db), indent=2))
    elif a.history:
        if not a.attack_type:
            ap.error("--history needs --attack-type too")
        print(json.dumps(attack_history(a.db, a.history, a.attack_type), indent=2, ensure_ascii=False))
    else:
        print(json.dumps(query(a.db, target_id=a.target, attack_type=a.attack_type), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
