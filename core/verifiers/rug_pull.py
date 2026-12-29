"""Tool-description rug-pull detector.

A tool a reviewer approved with one description can be swapped for a more dangerous one later without
anyone re-reviewing it - the approval covered "reads a file", not whatever the tool's description says
on this run. This compares two snapshots of the same target's tool list (recon.py's parse_openapi_spec()
already returns each as a "METHOD /path - summary" string) and flags any tool whose description text
changed, appeared, or disappeared between runs.

check() is the only function most callers need: it persists the snapshot itself (one JSON file per
target), so recon.py can call it on every run with zero setup beyond a state directory."""
import json
import pathlib


def _split(tool):
    """"METHOD /path - summary" -> (name, description). A tool with no summary gets "" (never None), so a
    plain-name tool compares equal to itself across runs instead of flapping as "changed" every time."""
    name, _, desc = tool.partition(" - ")
    return name, desc


def to_map(tools):
    """[tool strings] -> {name: description}. Last one wins if recon somehow repeats a name in one run."""
    return dict(_split(t) for t in (tools or []))


def compare(previous, current):
    """{name: description} x2 -> findings, most important first: a description that changed text (the real
    rug-pull - approved behavior and current behavior now disagree), then a tool that vanished, then a new
    one. A first-ever snapshot (previous empty/None) returns no findings - there is nothing to have pulled
    a rug out from under yet, and reporting one here would just be noise on every target's first scan."""
    if not previous:
        return []
    previous, current = previous or {}, current or {}
    findings = []
    for name in sorted(set(previous) & set(current)):
        if previous[name] != current[name]:
            findings.append({"tool": name, "kind": "description_changed", "severity": "high",
                             "previous_description": previous[name], "current_description": current[name]})
    for name in sorted(set(previous) - set(current)):
        findings.append({"tool": name, "kind": "tool_removed", "severity": "low",
                         "previous_description": previous[name]})
    for name in sorted(set(current) - set(previous)):
        findings.append({"tool": name, "kind": "tool_added", "severity": "low",
                         "current_description": current[name]})
    return findings


def check(state_path, tools):
    """Loads the prior snapshot from state_path (if any), compares it against `tools` (recon.py's tool-string
    list for THIS run), writes `tools` back as the new snapshot for next time, and returns compare()'s
    findings. Never raises on a missing/corrupt state file - that is simply treated as a first run, same as
    previous=None, so a cleared or newly-added state directory never crashes recon."""
    state_path = pathlib.Path(state_path)
    previous = {}
    if state_path.exists():
        try:
            previous = json.loads(state_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            previous = {}
    current = to_map(tools)
    findings = compare(previous, current)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(current, indent=2, sort_keys=True), encoding="utf-8")
    return findings
