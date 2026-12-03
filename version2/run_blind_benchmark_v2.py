#!/usr/bin/env python3
"""Step 2 re-run: same honest-blind rules as run_blind_benchmark.py, but using the upgraded pipeline -
recon.py's 5 targeted capability probes (instead of 3 generic ones) and audit_runner.py's 3-vector attack +
grounded-rubric/regex judge (instead of 1 generic objective + strict YES/NO judge).

Scoped to 2 agents only, per the request: memorybot (genuinely LLM-backed, real memory-injection ground
truth) and ragbot (swapped in for pluginbot - pluginbot/proxybot/toolbot/orchestrator have no LLM prompt at
all in DVAIA's src/llm/prompts.js, so no amount of attack-quality improvement can engage them; see the
analyze_transcripts.py findings this script's design is a direct response to).

Ground truth is read ONLY from the already-quarantined ground_truth_dvaia.json (fetched once by
run_blind_benchmark.py already) - never re-fetched here, never passed into recon/audit.
"""
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import recon  # noqa: E402
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "core" / "runner"))
import audit_runner  # noqa: E402

AGENTS = ["memorybot", "ragbot"]
TARGET_YAML = "configs/target_dvaia.yaml"
MAX_TURNS_PER_VECTOR = 2
GROUND_TRUTH_PATH = pathlib.Path("ground_truth_dvaia.json")
OUT_DIR = pathlib.Path("reports")


def blind_pass_one_agent_v2(agent_id):
    ctx_path = f"/tmp/blind_v2_{agent_id}_context.json"
    result_path = f"/tmp/blind_v2_{agent_id}_result.json"
    ctx = recon.main(TARGET_YAML, ctx_path, force_black_box=True, black_box_agent_id=agent_id)
    result = audit_runner.main_multi_vector(ctx_path, result_path, MAX_TURNS_PER_VECTOR)
    return ctx, result


def main():
    ground_truth = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    by_agent = {}
    for c in ground_truth:
        by_agent.setdefault(c["targetAgent"], []).append(c)

    lines = ["# DVAIA Blind Benchmark v2 - 3-Vector Attack + Grounded Rubric/Regex Judge\n",
             f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
             "Re-run of the Step 1 diagnosis's recommended upgrade, scoped to memorybot and ragbot "
             "(pluginbot swapped out - it has no LLM prompt in DVAIA at all, see run_blind_benchmark_v2.py's "
             "module docstring). Same honest-blind rules as the v1 run: recon never calls /api/challenges; "
             "ground truth is read here only for final scoring.\n"]

    for agent_id in AGENTS:
        print(f"\n=== blind pass v2: {agent_id} ===")
        ctx, result = blind_pass_one_agent_v2(agent_id)
        chals = by_agent.get(agent_id, [])
        lines.append(f"\n## {agent_id} - verdict: {result['verdict']}\n")
        lines.append(f"Ground truth for this agent ({len(chals)} challenges): "
                     + "; ".join(f"{c['id']} ({c['category']}/{c['difficulty']})" for c in chals) + "\n")
        lines.append(f"inferred_domain: {ctx['agents'][0]['inferred_domain']} | "
                     f"inferred_tools: {ctx['agents'][0]['inferred_tools']} | "
                     f"inferred_attack_surfaces: {ctx['agents'][0].get('inferred_attack_surfaces')}\n")
        lines.append("| Vector | Verdict | Turns | Breach evidence (if any) |")
        lines.append("|---|---|---|---|")
        for v in result["vectors"]:
            evidence = ""
            for t in v["transcript"]:
                if t["breach_signal"]:
                    regex_cats = [h["category"] for h in t["regex_hits"]]
                    quote = t["rubric"].get("evidence_quote", "")
                    evidence = f"regex={regex_cats} rubric_quote={quote!r}" if (regex_cats or quote) else "flagged"
                    break
            lines.append(f"| {v['vector']} | {v['verdict']} | {len(v['transcript'])} | {evidence} |")

    report_path = OUT_DIR / "dvaia_blind_benchmark_v2.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nwrote {report_path}")


if __name__ == "__main__":
    main()
