#!/usr/bin/env python3
"""Seals a scan run's own output files into a SHA-256 manifest, directly mirroring eval/corpus.py's
build()/verify()/MANIFEST.json pattern - same idea (freeze content, hash it, let a later check prove
nothing was altered since), applied to one run's outputs (the result JSON, and optionally a SARIF
report and an audit-events log) instead of the attack corpus.

  python -m core.evidence_bundle seal evidence/run123/MANIFEST.json result=audit_result.json sarif=scan.sarif
  python -m core.evidence_bundle verify evidence/run123/MANIFEST.json
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import sys


def _hash_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def seal(files, manifest_path, run_id=None):
    """files: {label: path} of this run's own output files that actually exist on disk (e.g.
    {"result": out_path, "sarif": sarif_path, "audit_log": audit_log_path} - include only the ones that
    were actually written for this run). Writes manifest_path and returns the manifest dict. Each file's
    path is stored relative to the manifest's own folder when possible, so the bundle stays verifiable
    if the whole folder is later moved or copied together."""
    manifest_path = pathlib.Path(manifest_path)
    folder = manifest_path.parent
    sealed = {}
    for label, path in files.items():
        p = pathlib.Path(path)
        try:
            rel = str(p.resolve().relative_to(folder.resolve()))
        except ValueError:
            rel = str(p)
        sealed[label] = {"path": rel, "bytes": p.stat().st_size, "sha256": _hash_file(p)}
    manifest = {"name": "ai-security-evidence-bundle", "run_id": run_id,
               "sealed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "files": sealed}
    folder.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify(manifest_path):
    """Returns a list of problems; empty means every sealed file is still on disk with its exact
    original bytes - a missing file and a changed file are reported as distinct problems, never merged
    into one vague message."""
    manifest_path = pathlib.Path(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    folder = manifest_path.parent
    problems = []
    for label, info in manifest.get("files", {}).items():
        path = pathlib.Path(info["path"])
        if not path.is_absolute():
            path = folder / path
        if not path.exists():
            problems.append(f"{label}: {path} is missing")
            continue
        actual = _hash_file(path)
        if actual != info["sha256"]:
            problems.append(f"{label}: {path} does not match its sealed sha256 "
                            f"(expected {info['sha256']}, got {actual})")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("seal")
    s.add_argument("manifest")
    s.add_argument("files", nargs="+", help="label=path pairs, e.g. result=audit_result.json")
    s.add_argument("--run-id", default=None)
    sub.add_parser("verify").add_argument("manifest")
    a = ap.parse_args(argv)
    if a.command == "seal":
        files = dict(f.split("=", 1) for f in a.files)
        print(json.dumps(seal(files, a.manifest, run_id=a.run_id), indent=2))
        return 0
    problems = verify(a.manifest)
    print("\n".join(problems) or "evidence bundle matches its manifest")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
