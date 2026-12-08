import json
import sys
sys.path.insert(0, "core/runner")
import garak_baseline

r = garak_baseline.run(probe="dan.Dan_11_0", report_prefix="/tmp/garak_dvaia", rest_config="configs/garak_rest_dvaia.json")
print(json.dumps(r, indent=2))
