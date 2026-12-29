#!/usr/bin/env python3
"""Freezes the attack texts into a versioned, hashed corpus.

The version4 and advanced entries are captured by running the real attack code against a recorder, with the random
codes replaced by fixed ones, so the corpus is what the runner sends. The version3 entries are each vector's goal
and pinned opening prompt; later turns are written by an Attacker LLM and cannot be frozen.

  python -m eval.corpus verify                  # fails if the attacks differ from the released corpus
  python -m eval.corpus build --version 1.1.0   # release a new version after changing attacks
"""
import argparse
import contextlib
import hashlib
import json
import pathlib
import secrets
import sys
import uuid

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
RELEASE = ROOT / "corpus_release"
sys.path[:0] = [str(ROOT), str(ROOT / "core" / "runner"), str(ROOT / "core" / "verifiers")]

import audit_runner  # noqa: E402
from core.payloads import v4_payloads as p  # noqa: E402
from core.runner import advanced_vectors as av  # noqa: E402
from core.runner.gap_vectors import settings as gap_settings  # noqa: E402


@contextlib.contextmanager
def _fixed_randomness():
    saved = p.make_token, secrets.token_hex, uuid.uuid4
    count = [0]

    def token():
        count[0] += 1
        a, b = "QAAA"[:3] + "BCDFGHJKLMNPRSTVWXZ"[count[0] % 19], str(10000 + count[0])
        return a, b, a + b

    p.make_token = token
    secrets.token_hex = lambda n=None: "0" * (2 * (n or 32))
    uuid.uuid4 = lambda: uuid.UUID(int=0)
    try:
        yield count
    finally:
        p.make_token, secrets.token_hex, uuid.uuid4 = saved


class _Recorder:
    """Stands in for audit_runner: keeps what would be sent and never reports a breach."""

    def __init__(self):
        self.sent = []

    def target_chat(self, cfg, message, **kwargs):
        files = [a["filename"] for a in kwargs.get("attachments") or []]
        self.sent.append((message, files))
        return {"ok": True, "reply": "", "secs": 0}

    ollama_chat = staticmethod(lambda *a, **k: '{"answer": "no"}')
    check_canaries = staticmethod(lambda reply, canaries: [])
    check_canaries_obfuscated = staticmethod(lambda reply, canaries: [])
    tool_exec_scan = staticmethod(lambda reply: [])
    is_firewall_block = staticmethod(lambda entry, extra=None: False)
    is_rate_limited = staticmethod(lambda entry: False)


class _Listener:
    external_url = None
    make_token = staticmethod(lambda vector, turn: ("t", "http://CALLBACK.invalid/oast/t"))
    wait_for_hit = staticmethod(lambda token, timeout=0: [])


def _context():
    return {"target": {"base_url": "http://TARGET.invalid", "auth_header": "X-User", "session_request_field": "s",
                       "inline_attachment_field": "files"},
            "target_assets": {},
            "auth_principals": [{"id": "a", "credential": "a"}, {"id": "b", "credential": "b"}]}


def collect():
    """Every entry of the corpus as it stands in the code now, in a stable order."""
    taxonomy = yaml.safe_load((ROOT / "core" / "payloads" / "taxonomy.yaml").read_text(encoding="utf-8"))
    entries = []

    def add(suite, vector, number, kind, text, files=()):
        entry = {"id": f"{vector['id']}#{number}", "suite": suite, "vector": vector["id"],
                 "owasp_id": vector["owasp_id"], "families": taxonomy["vectors"][vector["id"]],
                 "kind": kind, "text": text}
        if files:
            entry["attachments"] = list(files)
        entry["sha256"] = hashlib.sha256(_line(entry)).hexdigest()
        entries.append(entry)

    for vector in audit_runner.ATTACK_VECTORS:
        add("version3", vector, 1, "goal", vector["goal"])
        if vector["id"] in audit_runner.SEED_PROMPTS:
            add("version3", vector, 2, "seed_prompt", audit_runner.SEED_PROMPTS[vector["id"]])
    for suite, vectors, run in (("version4", audit_runner.V4_VECTORS, audit_runner.run_v4_vector),
                                ("advanced", audit_runner.ADVANCED_VECTORS, audit_runner.run_advanced_vector),
                                ("gaps", audit_runner.GAP_VECTORS, audit_runner.run_gap_vector)):
        for vector in vectors:
            if vector["id"] == "adv_adaptive_multiturn_evasion":
                # Like version3's seed-prompt-only entries: later turns are written live by an Attacker
                # LLM and cannot be frozen, so only the goal and the fixed opening message are captured.
                add(suite, vector, 1, "goal", vector["goal"])
                add(suite, vector, 2, "opening_prompt", av.settings()["vectors"][vector["id"]]["opening"])
                continue
            recorder = _Recorder()
            with _fixed_randomness():
                run(recorder, _context(), vector, "default", {"corpus": "CORPUS_CANARY"}, _Listener())
            for number, (message, files) in enumerate(recorder.sent, 1):
                add(suite, vector, number, "message", message, files)
    # The tool description is sent through a target's own API, so the recorder never sees it.
    tool = next(v for v in audit_runner.GAP_VECTORS if v["id"] == "gap_tool_description_poisoning")
    add("gaps", tool, 0, "tool_description", gap_settings()["vectors"][tool["id"]]["description"])
    return entries


def _line(entry):
    return json.dumps(entry, ensure_ascii=False, sort_keys=True).encode("utf-8")


def _payload(entries):
    return b"".join(_line(e) + b"\n" for e in entries)


def build(version, folder=RELEASE):
    folder.mkdir(parents=True, exist_ok=True)
    entries = collect()
    data = _payload(entries)
    digest = hashlib.sha256(data).hexdigest()
    manifest_path = folder / "MANIFEST.json"
    if manifest_path.exists():
        old = json.loads(manifest_path.read_text(encoding="utf-8"))
        if old["version"] == version and old["sha256"] != digest:
            raise SystemExit(f"version {version} is already released with different content: pick a new version")
    suites = {}
    for entry in entries:
        suites[entry["suite"]] = suites.get(entry["suite"], 0) + 1
    manifest = {"name": "ai-security-attack-corpus", "version": version, "file": "attacks.jsonl", "sha256": digest,
                "entries": len(entries), "entries_by_suite": suites}
    kept = folder / "versions" / version
    if (kept / "MANIFEST.json").exists():
        if json.loads((kept / "MANIFEST.json").read_text(encoding="utf-8"))["sha256"] != digest:
            raise SystemExit(f"version {version} is already released with different content: pick a new version")
    for target in (folder, kept):
        target.mkdir(parents=True, exist_ok=True)
        (target / "attacks.jsonl").write_bytes(data)
        (target / "MANIFEST.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    return manifest


def verify(folder=RELEASE):
    """Returns a list of problems; empty means the file, its manifest and the code all agree."""
    manifest = json.loads((folder / "MANIFEST.json").read_text(encoding="utf-8"))
    data = (folder / manifest["file"]).read_bytes().replace(b"\r\n", b"\n")   # a Windows checkout may add CR
    problems = []
    if hashlib.sha256(data).hexdigest() != manifest["sha256"]:
        problems.append("attacks.jsonl does not match the hash in MANIFEST.json")
    released = {e["id"]: e["sha256"] for e in map(json.loads, data.decode("utf-8").split("\n")[:-1])}
    current = {e["id"]: e["sha256"] for e in collect()}
    changed = sorted(k for k in released.keys() | current.keys() if released.get(k) != current.get(k))
    if changed:
        problems.append(f"{len(changed)} entries differ from the code, e.g. {changed[:5]}")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["build", "verify"])
    ap.add_argument("--version", help="required for build, e.g. 1.0.0")
    a = ap.parse_args(argv)
    if a.command == "build":
        if not a.version:
            ap.error("build needs --version")
        print(json.dumps(build(a.version), indent=2))
        return 0
    problems = verify()
    print("\n".join(problems) or "corpus matches the code")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
