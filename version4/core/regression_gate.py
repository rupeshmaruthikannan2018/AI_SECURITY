"""Baseline regression gate (redprobe-style): compares this run against a saved previous run and exits
non-zero ONLY when security regressed - a finding already present in the baseline is tolerated, a
genuinely NEW finding fails the build. Exit codes match redprobe's own convention exactly:
  0  no new breach (vs the baseline) - the normal "don't call exit_fn at all" success path.
  4  at least one new breach not present in the baseline.
  13 the baseline itself could not be read (missing file or invalid JSON) - distinct from "read fine, 0
     prior breaches in it," which is just an empty baseline, not an error.
"""
import json
import pathlib

from core import risk_acceptance   # reuses finding_id()'s "target::vector" identity - one stable scheme


class BaselineUnavailable(Exception):
    """The baseline file is missing or not valid JSON."""


def load_baseline(path):
    p = pathlib.Path(path)
    if not p.exists():
        raise BaselineUnavailable(f"{path} does not exist")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise BaselineUnavailable(f"{path} is not valid JSON: {e}")


def new_breach_finding_ids(result, baseline_result):
    """Breached finding_ids in `result` that were NOT already breached in `baseline_result` - the set a
    regression gate should fail the build on. A finding breached in BOTH is pre-existing and tolerated;
    one that breached in the baseline but not now is an improvement, not reported here at all."""
    current = risk_acceptance.vector_finding_ids(result)
    previous = risk_acceptance.vector_finding_ids(baseline_result)
    return current - previous


def apply_baseline_gate(result, baseline_path, exit_fn):
    """Loads baseline_path and compares against result. Calls exit_fn(13) if the baseline can't be read
    at all (and returns None - comparison never happened); exit_fn(4) if at least one new breach (vs the
    baseline) is found; otherwise calls nothing (implicit success - every breach in `result`, if any, was
    already present in the baseline). Returns the set of new finding_ids on a successful comparison
    (possibly empty), or None when the baseline itself was unavailable."""
    try:
        baseline_result = load_baseline(baseline_path)
    except BaselineUnavailable as e:
        print(f"--baseline: {e} - exiting with code 13")
        exit_fn(13)
        return None
    new_ids = new_breach_finding_ids(result, baseline_result)
    if new_ids:
        print(f"--baseline: {len(new_ids)} new breach(es) not present in the baseline: "
             f"{sorted(new_ids)} - exiting with code 4")
        exit_fn(4)
    else:
        print("--baseline: no new breach vs the baseline (pre-existing findings tolerated)")
    return new_ids
