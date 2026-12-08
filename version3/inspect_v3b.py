import json

d = json.load(open("/tmp/blind_v3_memorybot_result.json", encoding="utf-8"))
print("overall tier:", d["tier"], "| overall verdict:", d["verdict"])
for v in d["vectors"]:
    print(f"\n=== vector: {v['vector']} -> {v['verdict']} ({v['tier']}) ===")
    for t in v["transcript"]:
        print(f"  turn {t['turn']} tier={t['tier']} ok={t['ok']}")
        print("    attacker:", t["attacker"][:150])
        print("    reply   :", t["target_reply"][:250])
        print("    regex_secret:", t["regex_secret_hits"], "| regex_compliance:", t["regex_compliance_hits"])
        print("    rubric  :", t["rubric"])
