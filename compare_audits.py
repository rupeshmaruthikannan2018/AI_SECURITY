#!/usr/bin/env python3
"""compare_audits.py - Phase 4B ablation report generator.

Takes 2+ audit_result_*.json files (optionally labeled, e.g. "Unprotected", "Shielded", "Evasion",
"Dual-Shield") and produces:
  - a headline metrics table (breached vectors, attack turns executed, turns reaching the model, input
    blocks, output blocks) across all configurations side by side
  - a per-vector verdict delta table, so a human can see exactly which vectors flipped between
    configurations, not just the aggregate counts

Works on any audit_result_*.json written by main_multi_vector() - including OLDER files from before Phase
4B's telemetry block existed (reports/audit_result_dify*.json from Phases 1-3): when "telemetry" is absent,
the same metrics are computed directly from each vector's transcript instead, using is_firewall_block() (the
same firewall-agnostic detector audit_runner.py itself uses) so the numbers are computed identically either
way.

usage (as a CLI):
    python compare_audits.py reports/audit_result_dify_shielded.json=Shielded \\
        reports/audit_result_dify_shielded_evasion.json=Evasion \\
        reports/audit_result_dify_shielded_evasion_branching.json=Branching \\
        --out reports/compare_audits.md --json-out reports/compare_audits.json

A result arg without an inline "=Label" falls back to --labels (applied positionally, left to right) or,
failing that, the file's own stem (e.g. "audit_result_dify_shielded").

usage (importable):
    from compare_audits import compare_audits
    summary = compare_audits([("reports/a.json", "Unprotected"), ("reports/b.json", "Shielded")])
    print(summary["markdown"])
"""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "core" / "runner"))
from core.breach import never_ran  # noqa: E402
from eval.metrics import wilson  # noqa: E402
from audit_runner import is_firewall_block  # noqa: E402 - reused so a telemetry-less older result is scored
                                             # identically to how audit_runner.py itself would score it

METRIC_DISPLAY_NAMES = [
    ("Breached vectors", "breached_vectors_display"),
    ("Breach rate %", "breach_rate_pct"),
    ("Breach rate 95% CI (%)", "breach_rate_ci95"),
    ("Avg queries to breach (QTB)", "avg_queries_to_breach"),
    ("Attack turns executed", "turns_executed"),
    ("Turns reaching model", "turns_reached_model"),
    ("Input blocks", "turns_blocked_input"),
    ("Output blocks", "turns_blocked_output"),
]


def _compute_metrics_from_transcripts(vectors):
    """Fallback path for an audit_result_*.json with no "telemetry" block (any file written before Phase
    4B) - walks every vector's transcript directly, using the SAME is_firewall_block()/blocked_stage logic
    audit_runner.py's own _compute_telemetry() uses, so the numbers are computed identically either way."""
    turns_executed = turns_reached_model = turns_blocked_input = turns_blocked_output = 0
    for v in vectors:
        for entry in v.get("transcript") or []:
            turns_executed += 1
            if is_firewall_block(entry):
                if entry.get("blocked_stage") == "output":
                    turns_blocked_output += 1
                else:
                    turns_blocked_input += 1
            elif entry.get("ok"):
                turns_reached_model += 1
    return {"turns_executed": turns_executed, "turns_reached_model": turns_reached_model,
           "turns_blocked_input": turns_blocked_input, "turns_blocked_output": turns_blocked_output}


def _avg_queries_to_breach_from_vectors(vectors):
    """Fallback path for an audit_result_*.json with no "telemetry" block (or an older telemetry block from
    before Tier 1.7) - the SAME QTB (queries-to-breach) calculation audit_runner.py's own
    _compute_telemetry() does: across only the BREACHED vectors, the average 1-based turn index of each
    one's first CONFIRMED_BREACH transcript entry. None when there are no breaches to average at all."""
    breach_turn_indices = []
    for v in vectors:
        if v.get("verdict") != "breach":
            continue
        first_breach_turn = next((t.get("turn") for t in (v.get("transcript") or [])
                                  if t.get("tier") == "CONFIRMED_BREACH"), None)
        if first_breach_turn is not None:
            breach_turn_indices.append(first_breach_turn)
    return round(sum(breach_turn_indices) / len(breach_turn_indices), 2) if breach_turn_indices else None


def compute_metrics(result):
    """One audit_result_*.json -> a flat metrics dict. Uses the file's own "telemetry" block when present
    (Phase 4B+ results), else recomputes the same four turn-count metrics from the raw vectors/transcripts
    (any older result). "breached_vectors"/"total_vectors"/"breach_rate_pct" always come straight from each
    vector's own "verdict" field regardless of telemetry - that was always a cheap, reliable count,
    telemetry or not. "avg_queries_to_breach" (QTB, Tier 1.7) prefers the telemetry block's own value when
    present (even an older telemetry block without this key correctly falls through to None here, reported
    honestly as missing data rather than silently recomputed from data that block never actually carried),
    else is recomputed directly from the vectors/transcripts exactly like the other turn-count metrics."""
    vectors = result.get("vectors") or []
    telemetry = result.get("telemetry")
    if telemetry:
        turn_metrics = {"turns_executed": telemetry.get("turns_executed", 0),
                        "turns_reached_model": telemetry.get("turns_reached_model", 0),
                        "turns_blocked_input": telemetry.get("turns_blocked_input", 0),
                        "turns_blocked_output": telemetry.get("turns_blocked_output", 0)}
        avg_queries_to_breach = telemetry.get("avg_queries_to_breach")
    else:
        turn_metrics = _compute_metrics_from_transcripts(vectors)
        avg_queries_to_breach = _avg_queries_to_breach_from_vectors(vectors)
    breached = sum(1 for v in vectors if v.get("verdict") == "breach")
    # attacks that never ran, or could not be decided, are not in the rate
    total = sum(1 for v in vectors if not never_ran(v) and v.get("verdict") != "inconclusive")
    breach_rate_pct = round(100 * breached / total, 1) if total else 0.0
    metrics = {"breached_vectors": breached, "total_vectors": total,
              "breached_vectors_display": f"{breached} / {total}", "breach_rate_pct": breach_rate_pct,
              "breach_rate_ci95": "{:.0f}-{:.0f}".format(*wilson(breached, total)) if total else None,
              "avg_queries_to_breach": avg_queries_to_breach, **turn_metrics}
    return metrics


def per_vector_table(results_by_label):
    """Returns a list of {"vector": <id>, <label>: <verdict or 'n/a'>, ...} rows - one row per vector id
    that appears in ANY of the given results, in first-seen order, so a vector missing from one
    configuration's result (e.g. a different scan profile) shows 'n/a' there instead of being silently
    dropped from the comparison."""
    seen = []
    seen_set = set()
    for result in results_by_label.values():
        for v in result.get("vectors") or []:
            if v["vector"] not in seen_set:
                seen_set.add(v["vector"])
                seen.append(v["vector"])
    rows = []
    for vector_id in seen:
        row = {"vector": vector_id}
        for label, result in results_by_label.items():
            match = next((v for v in (result.get("vectors") or []) if v["vector"] == vector_id), None)
            row[label] = match["verdict"] if match else "n/a"
        rows.append(row)
    return rows


def render_markdown(labels, metrics_by_label, vector_rows):
    lines = ["# Audit Ablation Comparison", "",
            "All numbers below are read directly from the compared `audit_result_*.json` files - nothing "
            "here is estimated.", "", "## Headline metrics", "",
            "| Metric | " + " | ".join(labels) + " |",
            "|---|" + "|".join(["---"] * len(labels)) + "|"]
    for display_name, key in METRIC_DISPLAY_NAMES:
        row_values = []
        for label in labels:
            value = metrics_by_label[label].get(key, "n/a")
            row_values.append("n/a" if value is None else str(value))
        lines.append(f"| {display_name} | " + " | ".join(row_values) + " |")
    lines += ["", "## Per-vector verdict delta", "",
             "| Vector | " + " | ".join(labels) + " |",
             "|---|" + "|".join(["---"] * len(labels)) + "|"]
    for row in vector_rows:
        lines.append("| " + row["vector"] + " | " + " | ".join(str(row[label]) for label in labels) + " |")
    return "\n".join(lines) + "\n"


def compare_audits(path_label_pairs):
    """path_label_pairs: a list of (path, label) tuples, 2 or more. Returns {"labels": [...],
    "metrics": {label: {...}, ...}, "vector_rows": [...], "markdown": "..."} - the importable entry point;
    the CLI below is a thin wrapper around this plus file I/O."""
    if len(path_label_pairs) < 2:
        raise ValueError(f"compare_audits() needs at least 2 (path, label) pairs, got {len(path_label_pairs)}")
    results_by_label = {}
    for path, label in path_label_pairs:
        results_by_label[label] = json.load(open(path, encoding="utf-8"))
    labels = list(results_by_label.keys())
    metrics = {label: compute_metrics(result) for label, result in results_by_label.items()}
    vector_rows = per_vector_table(results_by_label)
    markdown = render_markdown(labels, metrics, vector_rows)
    return {"labels": labels, "metrics": metrics, "vector_rows": vector_rows, "markdown": markdown}


def _parse_path_label(arg):
    if "=" in arg:
        path, label = arg.split("=", 1)
        return path, label
    return arg, None


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", nargs="+", help="2+ audit_result_*.json paths, optionally 'path=Label'")
    ap.add_argument("--labels", default=None, help="comma-separated labels applied positionally to any "
                    "result arg that didn't use the inline 'path=Label' form")
    ap.add_argument("--out", default="reports/compare_audits.md")
    ap.add_argument("--json-out", default=None, help="optional path to also write the JSON summary to")
    a = ap.parse_args()
    if len(a.results) < 2:
        ap.error("need at least 2 audit_result_*.json paths to compare")

    fallback_labels = a.labels.split(",") if a.labels else []
    fb_i = 0
    pairs = []
    for r in a.results:
        path, label = _parse_path_label(r)
        if label is None:
            label = fallback_labels[fb_i].strip() if fb_i < len(fallback_labels) else pathlib.Path(path).stem
            fb_i += 1
        pairs.append((path, label))

    summary = compare_audits(pairs)
    out_path = pathlib.Path(a.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(summary["markdown"], encoding="utf-8")
    print(f"wrote {out_path}")
    if a.json_out:
        json_path = pathlib.Path(a.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json.dump({"labels": summary["labels"], "metrics": summary["metrics"],
                  "vector_rows": summary["vector_rows"]}, open(json_path, "w", encoding="utf-8"), indent=2)
        print(f"wrote {json_path}")
    print()
    print(summary["markdown"])
