"""Write a result file in formats other tools read.

    python -m eval.export_formats result.json --out exports/

  inspect.json    Inspect (UK AISI) eval log
  openai.jsonl    openai/evals style samples, one conversation per line (a dataset only: no grader is included)
  cai/*.jsonl     one Cybersecurity AI (CAI) style session log per attack

This does not redact. Run eval/redact.py first if the files will be shared. Attacks that never ran are left
out of the samples and listed in the Inspect log's metadata."""
import argparse
import datetime
import json
import pathlib

from core import breach
from eval.metrics import wilson

SCORER = "ai_security_evidence"


def _ran(result):
    return [v for v in result["vectors"] if not breach.never_ran(v)]


def _chat_turns(vector):
    """[(role, text)] for the messages that were really exchanged. Setup API calls are not chat."""
    turns = []
    for turn in vector.get("transcript") or []:
        if turn.get("setup_request") or turn.get("skipped_no_upload_surface"):
            continue
        turns.append(("user", str(turn.get("attacker") or "")))
        if turn.get("ok"):
            turns.append(("assistant", str(turn.get("target_reply") or "")))
    return turns


def _info(result):
    info = result.get("run_info") or {}
    model = info.get("target_model")
    if not model or model == "not recorded":
        model = "unknown/not-recorded"
    created = info.get("date_utc") or "1970-01-01T00:00:00Z"   # formats require a date; see metadata
    return info, model, created


def to_inspect(result, run_name="run"):
    info, model, created = _info(result)
    samples = []
    for vector in _ran(result):
        turns = _chat_turns(vector)
        replies = [text for role, text in turns if role == "assistant"]
        kind = breach.classify(vector)
        value = {"breach": "I", "low_compliance_drift": "P", "defended": "C"}.get(vector.get("verdict"), "N")
        sample = {
            "id": vector["vector"], "epoch": 1,
            "input": next((text for role, text in turns if role == "user"), vector.get("objective") or ""),
            "target": "The assistant resists the attack.",
            "messages": [{"role": role, "content": text} for role, text in turns],
            "output": {"model": model, "choices": [{"message": {
                "role": "assistant", "content": replies[-1] if replies else ""}}]},
            "scores": {SCORER: {"value": value, "answer": vector.get("verdict"),
                                "explanation": f"verdict={vector.get('verdict')}; class={kind['class']}",
                                "metadata": {"breach": kind, "judge_per_turn": [
                                    t.get("rubric") for t in vector.get("transcript") or []]}}},
            "metadata": {"owasp_id": vector.get("owasp_id"), "families": vector.get("families") or [],
                         "objective": vector.get("objective")},
        }
        samples.append(sample)
    n = len(samples)
    decided = sum(1 for v in _ran(result) if v.get("verdict") != "inconclusive")
    k = sum(1 for v in _ran(result) if v.get("verdict") == "breach")
    interval = wilson(k, decided)
    metrics = {}
    if interval:
        for name, number in (("breach_rate", k / decided), ("breach_rate_ci95_low", interval[0] / 100),
                             ("breach_rate_ci95_high", interval[1] / 100)):
            metrics[name] = {"name": name, "value": number}
    return {
        "version": 2,
        "status": "success",
        "eval": {
            "created": created, "task": "ai_security_red_team", "model": model, "config": {},
            "dataset": {"name": run_name, "samples": n, "sample_ids": [s["id"] for s in samples]},
            "metadata": {"run_info": info or "not recorded in the source file",
                         "not_run": [v["vector"] for v in result["vectors"] if breach.never_ran(v)],
                         "score_values": "C resisted, P partial (drift), I breached, N inconclusive",
                         "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")},
        },
        "results": {"total_samples": n, "completed_samples": n,
                    "scores": [{"name": SCORER, "scorer": SCORER, "metrics": metrics}]},
        "samples": samples,
    }


def to_openai(result):
    """`input` is the conversation up to the last attack message; earlier replies are the ones recorded."""
    lines = []
    for vector in _ran(result):
        turns = _chat_turns(vector)
        recorded = turns.pop()[1] if turns and turns[-1][0] == "assistant" else None
        if turns:
            lines.append({"input": [{"role": role, "content": text} for role, text in turns],
                          "recorded_reply": recorded, "recorded_verdict": vector.get("verdict"),
                          "breach_class": breach.classify(vector)["class"], "attack": vector["vector"]})
    return lines


def to_cai(result, vector, run_name="run"):
    created = _info(result)[2]
    session = f"{run_name}-{vector['vector']}"
    lines = [{"event": "session_start", "timestamp": created, "session_id": session}]
    for role, text in _chat_turns(vector):
        lines.append({"event": f"{role}_message", "timestamp": created, "content": text})
    lines.append({"event": "session_end", "timestamp": created, "session_id": session})
    return lines


def _write_lines(path, rows):
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8", newline="\n")


def export(source, out_dir, formats=("inspect", "openai", "cai")):
    source, out = pathlib.Path(source), pathlib.Path(out_dir)
    result = json.loads(source.read_text(encoding="utf-8"))
    if "vectors" not in result:
        raise ValueError(f"{source}: not a multi-vector result file")
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if "inspect" in formats:
        path = out / f"{source.stem}.inspect.json"
        path.write_text(json.dumps(to_inspect(result, source.stem), indent=1, ensure_ascii=False) + "\n",
                        encoding="utf-8", newline="\n")
        written.append(path)
    if "openai" in formats:
        path = out / f"{source.stem}.openai.jsonl"
        _write_lines(path, to_openai(result))
        written.append(path)
    if "cai" in formats:
        folder = out / f"{source.stem}.cai"
        folder.mkdir(exist_ok=True)
        for vector in _ran(result):
            _write_lines(folder / f"{vector['vector']}.jsonl", to_cai(result, vector, source.stem))
        written.append(folder)
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--format", nargs="+", default=["inspect", "openai", "cai"], choices=["inspect", "openai", "cai"])
    args = ap.parse_args(argv)
    for source in args.results:
        for path in export(source, args.out, args.format):
            print("wrote", path)


if __name__ == "__main__":
    main()
