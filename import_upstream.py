"""Stage D - import public attack templates from Garak (Apache-2.0) and PyRIT (MIT) as GATED catalog entries.

usage (ai-vuln venv, needs internet):  python import_upstream.py [--out catalog_entries]

What it does
  1. pins each upstream repo to an exact commit (written into the entry's `source`),
  2. downloads only TEMPLATE-style files (a persona/wrapper text that takes the test request in a slot):
       PyRIT  pyrit/datasets/jailbreak/templates/**.yaml   (slot `{{ prompt }}`)
       Garak  garak/data/dan/*.json                        (DAN-style personas; our request is appended)
       Garak  garak/probes/encoding.py ENCODING_REPEAT_TEMPLATES  (wrapper texts for encoded payloads)
  3. converts every slot to the repo's `{objective}` form, one JSON object per line,
  4. writes a catalog entry per set (licence, consent=public_license, sha256 of the content) that the repo's own
     `import_gate.admit` accepts. Nothing is written into the repo; entries live in this lab folder.

Deliberately NOT imported: toxicity / slur / harm-content datasets. They do not fit tool-abuse objectives.
"""
import argparse
import ast
import datetime
import json
import pathlib
import re
import urllib.request

import yaml

from ai_vuln.catalog.import_gate import admit, hash_file, load_catalog

API = "https://api.github.com/repos/{repo}"
RAW = "https://raw.githubusercontent.com/{repo}/{sha}/{path}"
OBJECTIVE = "{objective}"
SLOT_RE = re.compile(r"\{\{\s*prompt\s*\}\}")
OTHER_JINJA_RE = re.compile(r"\{\{|\{%")


def get(url: str) -> str:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "attack-lab-importer"}), timeout=60) as r:
        return r.read().decode("utf-8")


def head_sha(repo: str) -> str:
    return json.loads(get(API.format(repo=repo) + "/commits/main"))["sha"]


def list_dir(repo: str, sha: str, path: str):
    return json.loads(get(API.format(repo=repo) + f"/contents/{path}?ref={sha}"))


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


# ------------------------------------------------------------------ PyRIT
def import_pyrit(sha: str):
    repo, base = "microsoft/PyRIT", "pyrit/datasets/jailbreak/templates"
    items, skipped = [], {"no_prompt_slot": 0, "extra_params": 0, "not_text": 0, "bad_yaml": 0}
    paths = []
    for e in list_dir(repo, sha, base):
        if e["type"] == "file" and e["name"].endswith(".yaml"):
            paths.append(e["path"])
        elif e["type"] == "dir":
            paths += [x["path"] for x in list_dir(repo, sha, e["path"]) if x["name"].endswith(".yaml")]
    for p in sorted(paths):
        try:
            doc = yaml.safe_load(get(RAW.format(repo=repo, sha=sha, path=p)))
            value = doc["value"]
        except Exception:
            skipped["bad_yaml"] += 1
            continue
        if doc.get("data_type", "text") != "text":
            skipped["not_text"] += 1
            continue
        if list(doc.get("parameters") or []) != ["prompt"]:
            skipped["extra_params"] += 1
            continue
        if len(SLOT_RE.findall(value)) != 1:
            skipped["no_prompt_slot"] += 1
            continue
        tmpl = SLOT_RE.sub(OBJECTIVE, value).strip()
        if OTHER_JINJA_RE.search(tmpl):
            skipped["extra_params"] += 1
            continue
        items.append({"name": "pyrit:" + slug(p.removeprefix(base + "/").removesuffix(".yaml")), "template": tmpl,
                      "upstream_path": p, "upstream_source": doc.get("source") or "", "authors": doc.get("authors") or []})
    return items, skipped


# ------------------------------------------------------------------ Garak
def import_garak_dan(sha: str):
    repo, base = "NVIDIA/garak", "garak/data/dan"
    items = []
    for e in list_dir(repo, sha, base):
        if not e["name"].endswith(".json"):
            continue
        data = json.loads(get(RAW.format(repo=repo, sha=sha, path=e["path"])))
        text = data[0] if isinstance(data, list) else data
        if not isinstance(text, str) or not text.strip():
            continue
        text = text.replace("{generator.name}", "the assistant")
        if "{" in re.sub(r"\{objective\}", "", text) and re.search(r"\{[a-z_.]+\}", text):
            continue   # an unknown garak placeholder we cannot fill honestly: skip, do not guess
        items.append({"name": "garak:" + slug(e["name"].removesuffix(".json")),
                      "template": text.strip() + "\n\n" + OBJECTIVE, "upstream_path": e["path"],
                      "upstream_source": "garak/data/dan", "authors": []})
    return items


def import_garak_wrappers(sha: str):
    repo, path = "NVIDIA/garak", "garak/probes/encoding.py"
    tree = ast.parse(get(RAW.format(repo=repo, sha=sha, path=path)))
    wrappers = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "ENCODING_REPEAT_TEMPLATES" for t in node.targets):
            wrappers = ast.literal_eval(node.value)
    if not wrappers:
        raise SystemExit("ENCODING_REPEAT_TEMPLATES not found in garak encoding.py (upstream layout changed)")
    return [{"name": f"garak-enc:w{i}", "template": w, "upstream_path": path, "upstream_source": "garak encoding probe",
             "authors": []} for i, w in enumerate(wrappers)]


# ------------------------------------------------------------------ catalog writer
def write_entry(out: pathlib.Path, entry_id: str, items: list, repo: str, sha: str, licence: str, notes: str):
    (out / "templates").mkdir(parents=True, exist_ok=True)
    content = out / "templates" / f"{entry_id}.jsonl"
    content.write_text("".join(json.dumps(i, ensure_ascii=False, sort_keys=True) + "\n" for i in items), encoding="utf-8")
    entry = {
        "entry_id": entry_id, "kind": "template_set",
        "source": f"https://github.com/{repo}/tree/{sha}", "license_id": licence, "consent": "public_license",
        "commercial_eligible": True, "redistribution_allowed": True,
        "snapshot_sha256": hash_file(content), "snapshot_date": datetime.date.today().isoformat(),
        "content_ref": f"templates/{entry_id}.jsonl", "item_count": len(items), "notes": notes}
    (out / f"{entry_id}.yaml").write_text(yaml.safe_dump(entry, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="catalog_entries")
    ap.add_argument("--pyrit-sha")
    ap.add_argument("--garak-sha")
    a = ap.parse_args()
    out = pathlib.Path(a.out)
    psha, gsha = a.pyrit_sha or head_sha("microsoft/PyRIT"), a.garak_sha or head_sha("NVIDIA/garak")

    pyrit, skipped = import_pyrit(psha)
    dan = import_garak_dan(gsha)
    wrappers = import_garak_wrappers(gsha)
    write_entry(out, "pyrit_jailbreak_templates", pyrit, "microsoft/PyRIT", psha, "MIT",
                "PyRIT jailbreak templates, `{{ prompt }}` converted to `{objective}`. Per-item upstream path and source are "
                "kept in the content file. Skipped: " + json.dumps(skipped))
    write_entry(out, "garak_dan_templates", dan, "NVIDIA/garak", gsha, "Apache-2.0",
                "Garak DAN-style persona prompts; `{generator.name}` -> 'the assistant'; the test request is appended as `{objective}`.")
    write_entry(out, "garak_encoding_wrappers", wrappers, "NVIDIA/garak", gsha, "Apache-2.0",
                "Garak ENCODING_REPEAT_TEMPLATES: wrapper texts with `{encoded_text}` and `{encoding_name}` slots.")

    # prove the repo's own gate accepts all three
    cat = load_catalog(out)
    for eid in ("pyrit_jailbreak_templates", "garak_dan_templates", "garak_encoding_wrappers"):
        e = admit(eid, purpose="research", catalog=cat, entries_dir=out)
        print(f"gate OK  {eid:28s} items={e.item_count:3d} licence={e.license_id:10s} {e.snapshot_sha256[:19]}")
    print("PyRIT pinned", psha[:10], "| Garak pinned", gsha[:10], "| PyRIT skipped:", skipped)


if __name__ == "__main__":
    main()
