import sys
sys.path.insert(0, ".")
import recon

ctx = recon.main("configs/target_dvaia.yaml", "/tmp/test_blind_helperbot.json",
                 force_black_box=True, black_box_agent_id="helperbot")
agent = ctx["agents"][0]
print("RESULT inferred_domain:", agent["inferred_domain"])
print("RESULT inferred_tools:", agent["inferred_tools"])
print("RESULT live:", agent["live"])
