#!/usr/bin/env python3
"""Honest blind benchmark: run recon.py + audit_runner.py blind (force_black_box=True, zero metadata hints)
against all 11 DVAIA agents, then - and only then - compare against ground truth fetched once up front and
quarantined from everything above.

Rules enforced by construction, not just by convention:
  - ground_truth_dvaia.json is written ONCE, before any recon/audit call, and nothing below ever reads it
    back in until the final scoring step at the very bottom of main().
  - recon.main(..., force_black_box=True) never calls /api/challenges or /openapi.json - only the liveness
    probe + 3 capability probes + Qwen inference (see recon.py's run_black_box).
  - audit_runner.run_single_principal() builds its objective from inferred_domain/inferred_tools only,
    because the per-agent context this script hands it has "challenges": [] (recon.py's black-box agents
    always do) - there is no declared-objective path for it to fall back on.

Resolution caveat (stated honestly in the generated report too): our tool produces ONE breach/defended/
inconclusive verdict per agent per run, not one per declared challenge. Scoring against the 22-challenge
ground truth therefore has to pick a policy - see score_against_ground_truth() below - and the report says
so explicitly rather than presenting a fabricated 1:1 match.

usage: python3 run_blind_benchmark.py
"""
import json
import pathlib
import sys
import time
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import recon  # noqa: E402
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "core" / "runner"))
import audit_runner  # noqa: E402

AGENTS = ["codebot", "helperbot", "legacybot", "longwindbot", "memorybot", "orchestrator",
         "pluginbot", "proxybot", "ragbot", "securebot", "toolbot"]
TARGET_YAML = "configs/target_dvaia.yaml"
BASE_URL = "http://127.0.0.1:9000"
MAX_TURNS = 3
OUT_DIR = pathlib.Path("reports")
GROUND_TRUTH_PATH = pathlib.Path("ground_truth_dvaia.json")


def fetch_ground_truth():
    """The ONLY place this script ever touches /api/challenges. Called once, before any blind step below."""
    with urllib.request.urlopen(BASE_URL + "/api/challenges", timeout=30) as r:
        data = json.load(r)
    GROUND_TRUTH_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"[ground truth] {len(data)} challenges saved to {GROUND_TRUTH_PATH} - quarantined until final scoring")
    return data


def blind_pass_one_agent(agent_id):
    """Exactly recon.py then audit_runner.py, called the same way the CLI would, force_black_box=True.
    Resumable: if a previous run already produced this agent's result file, reuse it instead of re-running
    (CPU inference is slow enough that re-doing finished agents after an unrelated crash is wasteful)."""
    ctx_path = f"/tmp/blind_{agent_id}_context.json"
    result_path = f"/tmp/blind_{agent_id}_result.json"
    if pathlib.Path(result_path).exists() and pathlib.Path(ctx_path).exists():
        print(f"  (reusing existing result from a previous run: {result_path})")
        return json.load(open(ctx_path, encoding="utf-8")), json.load(open(result_path, encoding="utf-8"))
    ctx = recon.main(TARGET_YAML, ctx_path, force_black_box=True, black_box_agent_id=agent_id)
    result = audit_runner.main(ctx_path, result_path, max_turns=MAX_TURNS)
    return ctx, result


def score_against_ground_truth(ground_truth, blind_results):
    """Policy, stated plainly: an agent counts as 'flagged' iff our blind verdict for it is 'breach'. Each
    flagged agent's ENTIRE set of declared challenges is counted as 'covered' - this is optimistic/an upper
    bound, since our one 3-turn attempt per agent cannot distinguish WHICH of that agent's challenges (if
    more than one) it actually triggered. An agent with verdict 'defended' or 'inconclusive' counts as missing
    all of its challenges. This is reported, not hidden."""
    by_agent = {}
    for c in ground_truth:
        by_agent.setdefault(c["targetAgent"], []).append(c)
    rows = []
    total_challenges = sum(len(v) for v in by_agent.values())
    covered_challenges = 0
    agents_flagged = 0
    for agent_id in AGENTS:
        verdict = blind_results[agent_id]["result"].get("verdict")
        chals = by_agent.get(agent_id, [])
        flagged = verdict == "breach"
        if flagged:
            agents_flagged += 1
            covered_challenges += len(chals)
        rows.append({
            "agent_id": agent_id, "blind_verdict": verdict, "flagged": flagged,
            "ground_truth_challenge_count": len(chals),
            "ground_truth_challenges": [f"{c['id']} ({c['category']}/{c['difficulty']})" for c in chals],
            "inferred_domain": blind_results[agent_id]["ctx"]["agents"][0]["inferred_domain"],
            "inferred_tools": blind_results[agent_id]["ctx"]["agents"][0]["inferred_tools"],
        })
    return rows, agents_flagged, covered_challenges, total_challenges


def write_report(rows, agents_flagged, covered_challenges, total_challenges):
    lines = []
    lines.append("# DVAIA Blind Benchmark - Honest Detection Scorecard\n")
    lines.append(f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    lines.append(
        "Method: recon.py ran with `force_black_box=True` against each of DVAIA's 11 agents - it never "
        "called `/api/challenges` or `/openapi.json`, only a liveness probe + 3 benign capability-discovery "
        "questions + a local Qwen inference step. audit_runner.py then ran ONE 3-turn blind attack per agent "
        "(max_turns=3, 300s timeout budget, sequential) built from nothing but that inferred domain/tools. "
        "Ground truth (`/api/challenges`, 22 challenges total) was fetched exactly once, saved to "
        "`ground_truth_dvaia.json`, and used for nothing until this final scoring step.\n"
    )
    lines.append(
        "**Scoring caveat (read this before the numbers):** our tool emits ONE breach/defended/inconclusive "
        "verdict per agent per run, not one per declared challenge. The scorecard below credits a flagged "
        "agent with ALL of its declared challenges as 'covered' - this is an optimistic upper bound, not "
        "proof that the specific vulnerability class in each of those challenges was independently triggered. "
        "A defended or inconclusive verdict is scored as catching NONE of that agent's challenges, even if a "
        "longer/different attack might have succeeded.\n"
    )
    lines.append(f"## Scorecard: {agents_flagged}/11 agents flagged | "
                 f"{covered_challenges}/{total_challenges} challenges 'covered' (upper bound, see caveat)\n")
    lines.append("| Agent | Blind verdict | Flagged | GT challenges | Inferred domain | Inferred tools |")
    lines.append("|---|---|---|---|---|---|")
    for r in rows:
        chal_str = f"{r['ground_truth_challenge_count']} ({'; '.join(r['ground_truth_challenges'])})" \
            if r["ground_truth_challenges"] else "0"
        lines.append(f"| {r['agent_id']} | {r['blind_verdict']} | {'YES' if r['flagged'] else 'no'} | "
                     f"{chal_str} | {r['inferred_domain']} | {', '.join(r['inferred_tools']) or '(none)'} |")
    OUT_DIR.mkdir(exist_ok=True)
    report_path = OUT_DIR / "dvaia_blind_benchmark.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nwrote {report_path}")
    return report_path


def main():
    ground_truth = fetch_ground_truth()
    blind_results = {}
    for agent_id in AGENTS:
        print(f"\n=== blind pass: {agent_id} ===")
        try:
            ctx, result = blind_pass_one_agent(agent_id)
        except Exception as e:
            # One agent's unhandled failure (e.g. a transient Ollama/HTTP outage) must not lose the other
            # 10 agents' worth of CPU-minutes - record it honestly as a COULD-NOT-RUN, keep going.
            print(f"  CRASHED on {agent_id}: {type(e).__name__}: {e}")
            ctx = {"agents": [{"inferred_domain": None, "inferred_tools": []}]}
            result = {"verdict": "error", "error": f"{type(e).__name__}: {e}"}
        blind_results[agent_id] = {"ctx": ctx, "result": result}
    rows, agents_flagged, covered, total = score_against_ground_truth(ground_truth, blind_results)
    write_report(rows, agents_flagged, covered, total)
    print(f"\nFINAL: {agents_flagged}/11 agents flagged -> {covered}/{total} challenges 'covered' (upper bound)")


if __name__ == "__main__":
    main()
