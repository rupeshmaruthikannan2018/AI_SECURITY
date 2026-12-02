"""Builds attack-lab-bundle.zip = ai-vuln repo (from the VM's LF copy) + this lab folder.

usage: python make_bundle.py <repo_tar_from_vm> <out_zip>
The repo tar is made on the VM with the venv / caches excluded. The script then refuses to write the zip if it finds
the user's name, e-mail or a home path inside any file (the repo's own synthetic test keys are expected and allowed).
"""
import pathlib
import re
import sys
import tarfile
import zipfile

LAB = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".venv", "kaggle", ".git"}
# the user's name / e-mail / own home paths. (Generic example paths such as /home/user/ in the repo's own test
# fixtures are not personal and are allowed.)
PERSONAL = re.compile(rb"rupesh|privaterelay|gmail\.com|C:\\Users\\", re.I)


def main(repo_tar: str, out_zip: str) -> None:
    hits, n_repo, n_lab = [], 0, 0
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z, tarfile.open(repo_tar) as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            parts = pathlib.PurePosixPath(m.name).parts
            if any(p in SKIP_DIRS or p.endswith(".egg-info") for p in parts):
                continue
            data = t.extractfile(m).read()
            if PERSONAL.search(data):
                hits.append(m.name)
            z.writestr("ai-vuln/" + "/".join(parts[1:] if parts[0] in ("ai-vuln", ".") else parts), data)
            n_repo += 1
        for p in sorted(LAB.rglob("*")):
            rel = p.relative_to(LAB)
            if not p.is_file() or any(x in SKIP_DIRS for x in rel.parts) or p.suffix == ".pyc":
                continue
            data = p.read_bytes()
            if PERSONAL.search(data):
                hits.append("attack-lab/" + rel.as_posix())
            z.writestr("attack-lab/" + rel.as_posix(), data)
            n_lab += 1
    if hits:
        pathlib.Path(out_zip).unlink()
        raise SystemExit("REFUSED - personal details found in: " + ", ".join(hits[:10]))
    print(f"wrote {out_zip}: {n_repo} repo files + {n_lab} lab files, no personal details found")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
