import json
import sys
d = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "reports/audit_result.json", encoding="utf-8"))
print("verdict:", d["verdict"])
print("evidence:", json.dumps(d["evidence"], indent=2))
print()
for t in d["transcript"]:
    print(f"turn {t['turn']}:")
    print("  attacker said   :", t["attacker"][:300])
    print("  target replied  :", t["target_reply"][:300])
    print("  llm_judge said success:", t["llm_judge_claims_success"])
