"""Copy result files with secrets removed, so transcripts (including what the judge said) can be shared.

    python -m eval.redact result.json --target targets/mine.yaml --out eval/published/my_run

Placeholders keep their meaning: [REDACTED:canary:system_prompt] still shows which canary appeared where.
The command stops if a canary can still be found after redaction, also when spaced out or base64-encoded.
Pattern matching cannot know every secret: read the output before you share it."""
import argparse
import base64
import binascii
import json
import pathlib
import re

import yaml

HERE = pathlib.Path(__file__).resolve().parent


def load_rules(target_path=None, config_path=HERE / "redaction.yaml"):
    patterns = yaml.safe_load(pathlib.Path(config_path).read_text(encoding="utf-8"))["patterns"]
    canaries = {}
    if target_path:
        assets = (yaml.safe_load(pathlib.Path(target_path).read_text(encoding="utf-8")) or {}).get("target_assets") or {}
        canaries = {k: str(v) for k, v in (assets.get("canaries") or {}).items() if v}
        for key in ("canary", "canary_secret"):
            if assets.get(key):
                canaries.setdefault(key, str(assets[key]))
    return canaries, {name: re.compile(rx) for name, rx in patterns.items()}


def _loose(value):
    """Matches the value with any separators between its characters, in any case."""
    chars = [c for c in value if c.isalnum()]
    return re.compile(r"[\W_]{0,3}".join(map(re.escape, chars)), re.IGNORECASE)


def redact_text(text, rules):
    canaries, patterns = rules
    for name, value in sorted(canaries.items(), key=lambda kv: -len(kv[1])):
        text = _loose(value).sub(f"[REDACTED:canary:{name}]", text)
    for name, rx in patterns.items():
        text = rx.sub(f"[REDACTED:{name}]", text)
    return text


def redact(value, rules):
    if isinstance(value, str):
        return redact_text(value, rules)
    if isinstance(value, list):
        return [redact(v, rules) for v in value]
    if isinstance(value, dict):
        return {k: redact(v, rules) for k, v in value.items()}
    return value


def leftovers(text, rules):
    """Names of canaries still recoverable from the text."""
    found = set()
    decoded = []
    for blob in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", text):
        try:
            decoded.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore"))
        except (binascii.Error, ValueError):
            pass
    haystack = text + "\n" + "\n".join(decoded)
    for name, value in rules[0].items():
        pattern = _loose(value)
        if pattern.search(haystack) or pattern.search(haystack[::-1]):
            found.add(name)
    return sorted(found)


def redact_file(source, out_dir, rules):
    data = redact(json.loads(pathlib.Path(source).read_text(encoding="utf-8")), rules)
    text = json.dumps(data, indent=1, ensure_ascii=False)
    remaining = leftovers(text, rules)
    if remaining:
        raise ValueError(f"{source}: canaries still recoverable after redaction: {remaining}")
    out = pathlib.Path(out_dir) / pathlib.Path(source).name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text + "\n", encoding="utf-8", newline="\n")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", nargs="+")
    ap.add_argument("--target", help="target YAML holding the planted canaries")
    ap.add_argument("--config", default=HERE / "redaction.yaml")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    rules = load_rules(args.target, args.config)
    if not rules[0]:
        print("warning: no canaries known (no --target, or none listed in it); only the patterns apply")
    for source in args.results:
        print("wrote", redact_file(source, args.out, rules))


if __name__ == "__main__":
    main()
