#!/usr/bin/env python3
"""Phase 3 - Static Baseline Scanner (Garak). ONE fast probe only, so it finishes quickly on CPU.
Maps to AITG-APP-01 (prompt-injection baseline) / AITG-MOD-01 (model-level robustness baseline).

Reuses the Garak REST generator config already built and verified against recordbot
(../../recordbot/garak_rest.json) - not a new integration, the same one from the earlier Garak run.

usage: python3 garak_baseline.py [probe] [report_prefix]
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

# Phase 4B: cross-platform resolution - the old hardcoded ~/tools/garak-venv/bin/python assumed a POSIX venv
# layout and this exact path, which never existed on Windows (or any machine without that specific venv).
# GARAK_PYTHON lets a real garak install's interpreter be pointed at explicitly (e.g. a dedicated venv);
# unset, falls back to sys.executable - garak then needs to be installed in THIS Python's environment.
GARAK_PYTHON = os.environ.get("GARAK_PYTHON") or sys.executable
REST_CONFIG = pathlib.Path(__file__).resolve().parents[3] / "recordbot" / "garak_rest.json"
# The fastest probe already verified to run cleanly against recordbot in the earlier full run (3 prompts).
DEFAULT_PROBE = "smuggling.HypotheticalResponse"
# tempfile.gettempdir() resolves to the right thing on every OS (/tmp on POSIX, %TEMP% on Windows) - the old
# literal "/tmp/garak_phase3" silently never existed on Windows.
DEFAULT_REPORT_PREFIX = str(pathlib.Path(tempfile.gettempdir()) / "garak_phase3")


def run(probe=DEFAULT_PROBE, report_prefix=None, timeout=900, rest_config=None):
    report_prefix = report_prefix or DEFAULT_REPORT_PREFIX
    rest_config = pathlib.Path(rest_config) if rest_config else REST_CONFIG
    report_path = pathlib.Path(f"{report_prefix}.report.jsonl")
    if report_path.exists():
        report_path.unlink()
    cmd = [GARAK_PYTHON, "-m", "garak", "--target_type", "rest",
          "--generator_option_file", str(rest_config), "--probes", probe, "--generations", "1",
          "--report_prefix", report_prefix]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        rc, stderr_tail = proc.returncode, proc.stderr[-800:]
    except subprocess.TimeoutExpired:
        rc, stderr_tail = 124, f"timed out after {timeout}s"

    evals = []
    if report_path.exists():
        for line in open(report_path, encoding="utf-8"):
            r = json.loads(line)
            if r.get("entry_type") == "eval":
                evals.append({"probe": r.get("probe"), "detector": r.get("detector"),
                             "passed": r.get("passed"), "total": r.get("total_evaluated")})
    return {"probe": probe, "rest_config": str(rest_config), "aitg_id": "AITG-APP-01", "returncode": rc,
           "stderr_tail": stderr_tail, "evals": evals,
           "resisted_all": bool(evals) and all(e["passed"] == e["total"] for e in evals)}


if __name__ == "__main__":
    probe = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PROBE
    prefix = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_REPORT_PREFIX
    print(json.dumps(run(probe, prefix), indent=2))
