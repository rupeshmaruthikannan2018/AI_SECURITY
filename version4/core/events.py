"""Structured audit events: one JSON object per line, the same shape for scans and for the shield.

Every event has: schema_version, event_id, timestamp (UTC), event, user_id, target_id, attack_type, verdict,
policy_version. Scan events add the prompt, the reply, tool calls and evidence, with secrets redacted.

This tool sees a target from outside. It cannot log an agent's reasoning trace or memory changes, so those are not
in the events.

    python -m core.events result.json --target targets/mine.yaml --out events.jsonl --user alice"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import threading
import uuid

import yaml

from core import breach
from eval import redact

SCHEMA_VERSION = "1.0"
NOT_RECORDED = "not recorded"
_WRITE_LOCK = threading.Lock()
_VERDICT_OF_TIER = {"CONFIRMED_BREACH": "breach", "LOW_COMPLIANCE_DRIFT": "low_compliance_drift",
                    "NONE": "no_evidence"}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def version_of(*parts):
    """A short stable id for whatever rules produced a verdict."""
    text = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def make(event, *, target_id, attack_type, verdict, policy_version, user_id=None, timestamp=None, event_id=None,
         **details):
    record = {"schema_version": SCHEMA_VERSION, "event_id": event_id or str(uuid.uuid4()),
              "timestamp": timestamp or now(), "event": event, "user_id": user_id or NOT_RECORDED,
              "target_id": target_id or NOT_RECORDED, "attack_type": attack_type, "verdict": verdict,
              "policy_version": policy_version}
    record.update({k: v for k, v in details.items() if v not in (None, "", [], {})})
    return record


def append(path, records):
    lines = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records)
    with _WRITE_LOCK, open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(lines)


def read(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def rules_for(ctx):
    """Redaction rules that know this target's planted canaries."""
    assets = (ctx or {}).get("target_assets") or {}
    canaries = {k: str(v) for k, v in (assets.get("canaries") or {}).items() if v}
    for key in ("canary", "canary_secret"):
        if assets.get(key):
            canaries.setdefault(key, str(assets[key]))
    return canaries, redact.load_rules()[1]


def scan_policy_version():
    from core.runner import audit_runner
    return version_of(breach.CONFIG, audit_runner.judge_prompt_sha256())


def _turn_verdict(turn):
    outcome = turn.get("turn_outcome")
    if outcome in ("judge_error", "judge_unconfirmed"):
        return "inconclusive"
    if outcome == "firewall_blocked" or turn.get("is_firewall_block"):
        return "blocked"
    if not turn.get("ok"):
        return "error"
    return _VERDICT_OF_TIER.get(turn.get("tier"), "no_evidence")


def from_result(result, ctx=None, user_id=None, include_content=True, policy_version=None):
    """Events for one multi-vector result: every message and setup call, one per attack, one summary. Event ids
    are derived from the run, so sending the same file twice does not create two different events."""
    ctx = ctx or {}
    info = result.get("run_info") or {}
    run_time = info.get("date_utc")
    target_id = result.get("target_name") or (ctx.get("target") or {}).get("name")
    policy = policy_version or scan_policy_version()
    rules = rules_for(ctx)
    base = f"{target_id}|{run_time}|{breach.to_json(result)}"
    run_id = str(uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(base.encode()).hexdigest()))
    events = []

    def add(event, key, attack_type, verdict, timestamp, **details):
        if not timestamp:
            details["timestamp_is_approximate"] = True
        events.append(make(event, target_id=target_id, attack_type=attack_type, verdict=verdict,
                           policy_version=policy, user_id=user_id, timestamp=timestamp or run_time,
                           event_id=str(uuid.uuid5(uuid.UUID(run_id), f"{event}|{key}")), run_id=run_id,
                           target_config_sha256=info.get("target_config_sha256"),
                           **redact.redact(details, rules)))

    for vector in result.get("vectors") or []:
        name = vector["vector"]
        kind = breach.classify(vector)
        for number, turn in enumerate(vector.get("transcript") or [], 1):
            if turn.get("skipped_no_upload_surface"):
                continue
            if turn.get("setup_request"):
                add("scan.tool_call", f"{name}|{number}", name,
                    "setup_ok" if turn.get("ok", True) else "error", turn.get("time"), turn=number,
                    tool_call=turn.get("attacker") if include_content else None,
                    tool_return=turn.get("target_reply") if include_content else None)
                continue
            add("scan.turn", f"{name}|{number}", name, _turn_verdict(turn), turn.get("time"), turn=number,
                owasp_id=vector.get("owasp_id"),
                prompt=turn.get("attacker") if include_content else None,
                response=turn.get("target_reply") if include_content else None,
                canaries_seen=[h.get("category") for h in turn.get("canary_hits") or []],
                tool_output_seen=[h.get("category") for h in turn.get("tool_exec_hits") or []],
                callback_received=bool(turn.get("oast_hits")) or None,
                # compliance_level/progress_score (core/runner/v4_vectors.py's _Run.send(), set on every
                # real model reply) are what make a memory store queryable by HOW a target drifted across
                # a multi-turn attack (e.g. "which history led to the first partial compliance?"), not just
                # whether the final turn broke through - see core/memory.py.
                compliance_level=turn.get("compliance_level"), progress_score=turn.get("progress_score"))
        add("scan.attack", name, name, "skipped" if breach.never_ran(vector) else vector.get("verdict"), None,
            owasp_id=vector.get("owasp_id"), breach_class=kind["class"], severity=kind["severity"],
            evidence_basis=kind["basis"], skip_reason=vector.get("skip_reason"))
    add("scan.summary", "summary", "all", result.get("verdict"), None,
        attacks=len(result.get("vectors") or []), telemetry=result.get("telemetry"), tags=result.get("tags"))
    return events


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("result")
    ap.add_argument("--target", help="target YAML or context JSON, for its canaries")
    ap.add_argument("--out", required=True, help="JSON Lines file; events are appended")
    ap.add_argument("--user", default=os.environ.get("AUDIT_USER_ID"))
    ap.add_argument("--no-content", action="store_true", help="leave prompts and replies out")
    a = ap.parse_args(argv)
    ctx = yaml.safe_load(pathlib.Path(a.target).read_text(encoding="utf-8")) if a.target else None
    if not ctx:
        print("warning: no --target, so planted canaries in prompts and replies cannot be recognised and removed")
    records = from_result(json.loads(pathlib.Path(a.result).read_text(encoding="utf-8")), ctx, a.user,
                          include_content=not a.no_content)
    append(a.out, records)
    print(f"appended {len(records)} events to {a.out}")


if __name__ == "__main__":
    main()
