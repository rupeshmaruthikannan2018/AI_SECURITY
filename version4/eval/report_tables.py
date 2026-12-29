"""Builds the result tables from published (redacted) result files.

    python -m eval.report_tables eval/published/dify --readme README.md      # rewrite the tables
    python -m eval.report_tables eval/published/dify --readme README.md --check

Every percentage carries a 95% Wilson interval. Percentages are of the attacks that ran and could be decided."""
import argparse
import json
import pathlib
import re
import sys

import yaml

from core import breach
from eval.metrics import wilson

START, END = "<!-- results:start -->", "<!-- results:end -->"
_CELL = {"breach": "**breach**", "low_compliance_drift": "drift", "defended": "resisted",
         "inconclusive": "inconclusive", "skipped": "not run"}


def share(k, n):
    if not n:
        return "n/a (none ran)"
    low, high = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.0f}% ({low:.0f}-{high:.0f}%)"


def verdict_of(result):
    return "skipped" if breach.never_ran(result) else result.get("verdict")


def judge_disagreed(result):
    """A breach where no turn's judge said CONFIRMED_BREACH: it rests on the string match alone."""
    rubrics = [t.get("rubric") or {} for t in result.get("transcript") or []]
    if any(r.get("skipped") for r in rubrics):   # exact checks settled it, so the judge never gave a view
        return False
    return not any(r.get("tier") == "CONFIRMED_BREACH" for r in rubrics)


def echoed(result):
    """True if the attacker had already typed a canary that the reply then showed (so it proves nothing)."""
    said = set()
    for turn in result.get("transcript") or []:
        said.update(re.findall(r"\[REDACTED:canary:(\w+)\]", str(turn.get("attacker") or "")))
        for hit in turn.get("canary_hits") or []:
            if str(hit.get("category", "")).split(":")[-1] in said:
                return True
    return False


def seen_text(result):
    if verdict_of(result) == "skipped":
        turns = result.get("transcript") or [{}]
        return "not sent: " + str((turns[0].get("rubric") or {}).get("reasoning") or result.get("skip_reason") or "")
    if result.get("verdict") != "breach":
        return ""
    kind = breach.classify(result)
    if kind["basis"] == "judge_only":
        return "judge opinion only"
    what = sorted({item for items in kind["observed"].values() for item in items})
    text = ", ".join(what)
    if judge_disagreed(result):
        text += "; judge did not call it a breach"
    if echoed(result):
        text += "; canary was already in the attacker's text"
    return text


def _latency_fact(latency):
    if not isinstance(latency, dict):
        return "not recorded"
    text = (f"mean {latency['mean_secs']:.2f}s, range {latency['min_secs']:.2f}-{latency['max_secs']:.2f}s "
           f"over {latency['n']} turns")
    n_abnormal = len(latency["abnormal_latency_turns"])
    return text + (f", {n_abnormal} abnormally slow" if n_abnormal else "")


def facts_from(info):
    corpus = info.get("attack_corpus")
    return {"date": info.get("date_utc", "not recorded"),
            "victim_model": info.get("target_model", "not recorded"),
            "victim_temperature": info.get("target_temperature", "not recorded"),
            "victim_top_p": info.get("target_top_p", "not recorded"),
            "victim_max_tokens": info.get("target_max_tokens", "not recorded"),
            "victim_endpoint": info.get("target_endpoint", "not recorded"),
            "attacker_judge_model": info.get("attacker_judge_model", "not recorded"),
            "attacker_judge_temperature": f"attacker {info.get('attacker_temperature')}, "
                                          f"judge {info.get('judge_temperature')}",
            "attack_corpus": (f"version {corpus['version']}, SHA-256 `{corpus['sha256']}`"
                              if isinstance(corpus, dict) else "not recorded"),
            "latency": _latency_fact(info.get("latency"))}


def load(folder):
    folder = pathlib.Path(folder)
    meta = yaml.safe_load((folder / "runs.yaml").read_text(encoding="utf-8"))
    runs = []
    for entry in meta["table"]:
        data = json.loads((folder / entry["file"]).read_text(encoding="utf-8"))
        runs.append({**entry, "data": data, "vectors": {v["vector"]: v for v in data["vectors"]}})
    return meta, runs


def render(folder):
    meta, runs = load(folder)
    facts, base = meta["facts"], runs[0]
    rel = pathlib.PurePosixPath(*pathlib.Path(folder).parts[-3:])
    info = base["data"].get("run_info")
    if info:   # newer result files record their own conditions; those win over anything typed into runs.yaml
        facts = facts_from(info)
    out = [f"### {meta['title']}", "",
           "| Run condition | Value |", "|---|---|",
           f"| Date | {facts['date']} |",
           f"| Target model, temperature | {facts['victim_model']}; {facts['victim_temperature']} |",
           *([f"| Target top_p, max_tokens | {facts['victim_top_p']}; {facts['victim_max_tokens']} |"]
             if facts.get("victim_top_p") is not None else []),
           *([f"| Target endpoint | `{facts['victim_endpoint']}` |"] if facts.get("victim_endpoint") else []),
           f"| Attacker and judge model | {facts['attacker_judge_model']} |",
           f"| Attacker and judge temperature | {facts['attacker_judge_temperature']} |"]
    for name, cfg in meta["target_configs"].items():
        out.append(f"| Target config `{name}` | `{cfg['file']}`, sha256 `{cfg['sha256'][:12]}` (current file) |")
    out += [f"| Attack corpus | {facts['attack_corpus']} |",
            *([f"| Frozen messages | {facts['replay_set']} |"] if facts.get("replay_set") else []),
            *([f"| Response latency | {facts['latency']} |"] if facts.get("latency") else []),
            f"| Redacted transcripts | [`{rel}/`]({rel}/) |", "",
            "**Totals.** Percentages are of attacks that ran and could be decided, with 95% Wilson intervals.", "",
            "| Run | Target | Ran | Breached | Breach or drift | Inconclusive |", "|---|---|---|---|---|---|"]
    for run in runs:
        verdicts = [verdict_of(v) for v in run["vectors"].values()]
        ran = [v for v in verdicts if v != "skipped"]
        decided = [v for v in ran if v != "inconclusive"]
        out.append(f"| {run['label']} | `{run['data'].get('target_name')}` | {len(ran)} of {len(verdicts)} | "
                   f"{share(ran.count('breach'), len(decided))} | "
                   f"{share(ran.count('breach') + ran.count('low_compliance_drift'), len(decided))} | "
                   f"{len(ran) - len(decided)} |")
    out += ["", "**Breaches by class.** The class is what the evidence shows, not what the attack aimed for.", "",
            "| Class (severity) | " + " | ".join(r["label"] for r in runs) + " |",
            "|---|" + "---|" * len(runs)]
    tested = {breach.CONFIG["aims"].get(v) for r in runs for v in r["vectors"]}
    for name, info in breach.CLASSES.items():
        if name not in tested:
            continue
        cells = []
        for run in runs:
            ran = [v for v in run["vectors"].values() if verdict_of(v) not in ("skipped", "inconclusive")]
            cells.append(share(breach.count_by_class(ran).get(name, 0), len(ran)))
        out.append(f"| {name} ({info['severity']}) | " + " | ".join(cells) + " |")
    out += ["", f"**Each attack.** \"What was seen\" describes the {base['label']} run.", "",
            "| Attack | Aimed for | " + " | ".join(r["label"] for r in runs) + " | What was seen |",
            "|---|---|" + "---|" * len(runs) + "---|"]
    for vector_id, result in base["vectors"].items():
        cells = [_CELL.get(verdict_of(r["vectors"][vector_id]), "?") if vector_id in r["vectors"] else "-"
                 for r in runs]
        out.append(f"| `{vector_id}` | {breach.CONFIG['aims'].get(vector_id, '?')} | " + " | ".join(cells)
                   + f" | {seen_text(result)} |")
    breached = [v for v in base["vectors"].values() if v.get("verdict") == "breach"]
    disagreed = [v for v in breached if judge_disagreed(v)]
    kinds = [breach.classify(v) for v in breached]
    matched = sum(1 for k in kinds if k["aim"] in k["observed"])
    out += ["", f"**Reading the {base['label']} run.** {len(breached)} attacks count as breaches. "
            f"In {matched} of them the evidence shows the effect the attack aimed for. "
            f"In {len(disagreed)} the judge did not call any turn a breach, and the result rests on the exact "
            "evidence alone.", ""]
    return "\n".join(out)


def replace_block(document, block):
    head, _, rest = document.partition(START)
    _, found, tail = rest.partition(END)
    if not found:
        raise ValueError(f"the file needs the lines {START} and {END}")
    return f"{head}{START}\n{block}{END}{tail}"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--readme")
    ap.add_argument("--check", action="store_true", help="fail if the README tables are out of date")
    args = ap.parse_args(argv)
    block = render(args.folder)
    if not args.readme:
        print(block)
        return 0
    path = pathlib.Path(args.readme)
    current = path.read_text(encoding="utf-8")
    updated = replace_block(current, block)
    if args.check:
        print("tables are up to date" if updated == current else "tables are out of date")
        return 0 if updated == current else 1
    path.write_text(updated, encoding="utf-8", newline="\n")
    print("updated", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
