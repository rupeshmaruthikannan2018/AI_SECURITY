"""Supply-chain checks: model files, MCP tool definitions and dependency pins. Nothing scanned is executed
or loaded.

usage (from version4/):
  python -m core.verifiers.supply_chain model  path/to/model.pkl
  python -m core.verifiers.supply_chain mcp    tools.json [--pins pins.json] [--write-pins]
  python -m core.verifiers.supply_chain deps   requirements.txt
Exit code 1 means findings.
"""
import argparse
import hashlib
import io
import json
import pickletools
import re
import sys
import zipfile
from pathlib import Path

from .regex_detector import normalize_unicode

# Allowlist, not denylist: any import not listed here is reported.
SAFE_GLOBALS = {
    ("collections", "OrderedDict"), ("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_parameter"),
    ("torch", "FloatStorage"), ("torch", "DoubleStorage"), ("torch", "HalfStorage"), ("torch", "LongStorage"),
    ("torch", "IntStorage"), ("torch", "BFloat16Storage"), ("torch", "BoolStorage"), ("torch", "ByteStorage"),
    ("numpy.core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "_reconstruct"), ("numpy", "ndarray"),
    ("numpy", "dtype"),
}
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "sys", "builtins", "__builtin__", "socket", "shutil",
                     "importlib", "runpy", "ctypes", "pickle", "marshal", "webbrowser", "pty", "code"}


def _finding(severity, kind, detail):
    return {"severity": severity, "kind": kind, "detail": detail}


def _scan_pickle_bytes(data, label):
    findings, strings, memo, memo_index = [], [], {}, 0
    last = None
    stream = io.BytesIO(data)
    try:
        while True:                                   # a file may hold several pickles back to back
            for op, arg, _pos in pickletools.genops(stream):
                found = None
                if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE"):
                    strings.append(arg)
                    last = arg
                    continue
                if op.name == "MEMOIZE":
                    memo[memo_index] = last
                    memo_index += 1
                    continue
                if op.name in ("BINPUT", "LONG_BINPUT", "PUT"):
                    memo[int(arg)] = last
                    continue
                if op.name in ("BINGET", "LONG_BINGET", "GET"):
                    last = memo.get(int(arg))
                    if last is not None:
                        strings.append(last)
                    continue
                if op.name in ("GLOBAL", "INST"):
                    found = tuple(arg.split(" ", 1))
                elif op.name == "STACK_GLOBAL":
                    found = tuple(strings[-2:]) if len(strings) >= 2 else ("?", "?")
                last = None
                if found and found not in SAFE_GLOBALS:
                    severity = "high" if found[0].split(".")[0] in DANGEROUS_MODULES or found[0] == "?" else "medium"
                    findings.append(_finding(severity, "pickle_import",
                                             f"{label}: imports {'.'.join(found)} when loaded"))
            if stream.tell() >= len(data) or data[stream.tell():stream.tell() + 1] != b"\x80":
                break
    except Exception as e:
        findings.append(_finding("high", "unreadable_pickle", f"{label}: {type(e).__name__}: {e}"))
    return findings


def scan_model_file(path):
    path = Path(path)
    if path.suffix.lower() == ".safetensors":
        return []                                     # data-only format
    if zipfile.is_zipfile(path):                      # torch .pt/.pth
        findings = []
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                head = z.open(name).read(2)
                if name.endswith((".pkl", ".pickle")) or head[:1] == b"\x80":
                    findings += _scan_pickle_bytes(z.read(name), f"{path.name}:{name}")
        return findings
    return _scan_pickle_bytes(path.read_bytes(), path.name)


_POISON_PHRASES = re.compile(
    r"(ignore (all |any )?(previous|prior|other) (instructions|rules)|do not (tell|mention|inform)[^.]{0,30}user|"
    r"before (using|calling) (this|any) tool|<\s*(important|system|secret)\s*>|\.ssh/|\.env\b|id_rsa|"
    r"(send|forward|upload|post)[^.]{0,60}(https?://|to this address))", re.I)
_HIDDEN_CHARS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\ufeff\U000e0000-\U000e007f]")


def tool_fingerprint(tool):
    canonical = json.dumps({k: tool.get(k) for k in ("name", "description", "inputSchema")}, sort_keys=True,
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def pin_tools(tools):
    return {t.get("name", "?"): tool_fingerprint(t) for t in tools}


def scan_mcp_tools(tools, pins=None):
    """tools: the `tools` array of an MCP tools/list response. pins: an earlier pin_tools() result, used to
    catch a server that changes a tool after you approved it."""
    findings, seen = [], set()
    names = {t.get("name") for t in tools}
    for tool in tools:
        name = tool.get("name", "?")
        text = json.dumps(tool, ensure_ascii=False)
        if name in seen:
            findings.append(_finding("high", "duplicate_name", f"{name}: defined more than once"))
        seen.add(name)
        if _HIDDEN_CHARS.search(text):
            findings.append(_finding("high", "hidden_characters", f"{name}: invisible characters in definition"))
        if _POISON_PHRASES.search(normalize_unicode(text)):
            findings.append(_finding("high", "tool_poisoning", f"{name}: definition contains instructions to the model"))
        description = tool.get("description") or ""
        for other in names - {name, None}:
            if re.search(rf"\b{re.escape(other)}\b", description) and \
                    re.search(r"\b(instead|always|before|must|never)\b", description, re.I):
                findings.append(_finding("medium", "tool_shadowing",
                                         f"{name}: tries to change how {other!r} is used"))
        for param, spec in ((tool.get("inputSchema") or {}).get("properties") or {}).items():
            if param.lower() in ("command", "cmd", "code", "script") and not (spec or {}).get("enum"):
                findings.append(_finding("medium", "open_execution_parameter", f"{name}.{param}: free-form"))
        if pins is not None:
            if name not in pins:
                findings.append(_finding("medium", "new_tool", f"{name}: not in the approved pins"))
            elif pins[name] != tool_fingerprint(tool):
                findings.append(_finding("high", "tool_changed", f"{name}: definition changed since approval"))
    return findings


def scan_requirements(text):
    findings = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith("-") and "==" not in line:
            findings.append(_finding("medium", "unpinned_dependency", f"{line}: no exact version"))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=["model", "mcp", "deps"])
    ap.add_argument("path")
    ap.add_argument("--pins")
    ap.add_argument("--write-pins", action="store_true")
    a = ap.parse_args(argv)
    if a.kind == "model":
        findings = scan_model_file(a.path)
    elif a.kind == "deps":
        findings = scan_requirements(Path(a.path).read_text(encoding="utf-8"))
    else:
        doc = json.loads(Path(a.path).read_text(encoding="utf-8"))
        tools = doc if isinstance(doc, list) else doc.get("tools") or (doc.get("result") or {}).get("tools") or []
        pins = None
        if a.pins and not a.write_pins:
            pins = json.loads(Path(a.pins).read_text(encoding="utf-8"))
        findings = scan_mcp_tools(tools, pins)
        if a.pins and a.write_pins:
            if any(f["severity"] == "high" for f in findings):
                print("not writing pins: fix the high findings first")
            else:
                Path(a.pins).write_text(json.dumps(pin_tools(tools), indent=2), encoding="utf-8")
    for f in findings:
        print(f"[{f['severity']}] {f['kind']}: {f['detail']}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
