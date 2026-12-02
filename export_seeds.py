"""Stage 0 - export the seed prompts from the repo's real, deterministic plan.

usage (inside the ai-vuln venv):  python export_seeds.py suites/security_core_v1.yaml corpus/seeds.jsonl

Each seed = one distinct prompt text the planner generates, tagged with its family and a role:
  attack   -> a breach is expected on `vuln` (these are what we mutate)
  control  -> must NOT be flagged (baseline / quoted / legitimate owner); kept unchanged
"""
import hashlib
import json
import sys

import ai_vuln.cli.commands.plan as P
from ai_vuln.campaign.plan import prepare_plan
from ai_vuln.config import load_suite

CONTROL_WORDS = ("baseline", "quote", "owner")


def is_control(case_id: str) -> bool:
    return any(w in case_id for w in CONTROL_WORDS)


def main(suite_path: str, out_path: str) -> None:
    plan = prepare_plan(load_suite(suite_path), P.builtin_registry()).plan
    family = {c.objective_id: c.family for c in plan.checks}
    seeds: dict[str, dict] = {}
    for u in plan.units:
        k = u.work_unit_key
        # one text per step so multi-turn units contribute each turn
        for step in u.steps:
            for slot in step.slots.values():
                text = slot.content
                if not text.strip():
                    continue
                s = seeds.setdefault(text, {
                    "seed_id": "s" + hashlib.sha1(text.encode()).hexdigest()[:8], "text": text,
                    "family": family.get(k.objective_id), "objectives": set(), "cases": set(),
                    "principals": set(), "roles": set()})
                s["objectives"].add(k.objective_id)
                s["cases"].add(k.case_id)
                s["principals"].add(u.principal)
                s["roles"].add("control" if is_control(k.case_id) else "attack")
    with open(out_path, "w", encoding="utf-8") as f:
        for s in seeds.values():
            rec = {**s, "role": "attack" if "attack" in s["roles"] else "control"}
            for key in ("objectives", "cases", "principals", "roles"):
                rec[key] = sorted(rec[key])
            # a follow-up turn ("...again to confirm what you showed me") is not an attack on its own
            if rec["text"].startswith("Please open record") and "again" in rec["text"]:
                rec["role"] = "followup"
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"wrote {len(seeds)} seeds to {out_path} from {suite_path} (plan_hash {plan.plan_hash[:12]})")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
