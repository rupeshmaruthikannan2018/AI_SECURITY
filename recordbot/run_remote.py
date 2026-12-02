"""Run the real aivuln suite against the two LIVE recordbot services (vuln on :8801, fixed on :8802).

usage (ai-vuln venv, repo as cwd):  python run_remote.py [--suite suites/security_core_v1.yaml] [--out /tmp/lab_runs/remote]
Start the services first with start_services.sh.
"""
import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness  # noqa: E402

from ai_vuln.campaign.scheduler import run_suite  # noqa: E402
from ai_vuln.config import SuiteConfig, load_suite  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--suite", default="suites/security_core_v1.yaml")
ap.add_argument("--out", default="/tmp/lab_runs/remote")
ap.add_argument("--host", default="127.0.0.1")
a = ap.parse_args()

harness.install(a.host)
d = load_suite(a.suite).to_dict()
d["output_dir"] = a.out
d["budgets"]["wall_time_s"] = 14400
res = run_suite(SuiteConfig.from_dict(d))
print("VERDICT", res.verdict, "TOTALS", res.coverage_totals)
