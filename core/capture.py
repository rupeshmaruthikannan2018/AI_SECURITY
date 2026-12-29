"""Builds a target YAML from one captured HTTP request, instead of reading API documentation.

Capture a real chat request with Burp Suite ("Copy to file", or a right-click > Save item), your browser's
DevTools Network tab ("Copy as cURL" or "Copy > Copy as cURL (bash)"), or mitmproxy, and save it as:
  - a raw HTTP request (request line, headers, blank line, body), or
  - a `curl ...` command line (bash-style; PowerShell's `curl` alias sometimes writes `curl.exe` with
    different quoting - if parsing fails, copy as cURL (bash) instead).

    python -m core.capture request.txt --out targets/captured.yaml --message "a throwaway test question"
    python -m core.capture request.txt --out targets/captured.yaml --message "my test question" \
        --sample-reply reply.json --reply-contains "assistant said"

Give --message (your own text, found verbatim in the captured request body) so the message field can be told
apart from the rest of the request - without it capture.py refuses to guess, since a wrong guess would make
every attack sent later go to the wrong field. Give --reply-contains too (text you expect somewhere in a real
reply) if you also have a captured reply (--sample-reply) to locate the reply field the same way; without a
sample reply, response_field is left for you to fill in by hand.

This never sends the request. Review the written YAML, in particular any header that was kept as a fixed value
(a session cookie or bearer token lives there as plain text) - move it to an environment variable or a
--login flow by hand if it will expire or must not be committed to a repo.
"""
import argparse
import json
import pathlib
import re
import shlex
import sys
from urllib.parse import urlsplit

import yaml

# Request headers never carried into the target YAML: per-connection/length/encoding headers a real send would
# recompute itself, and ones naming the capturing tool - keeping these would make a replay fight the adapter or
# announce "I was captured by curl/Burp/mitmproxy" to the target.
_DROP_HEADERS = {"content-length", "host", "connection", "accept-encoding", "transfer-encoding",
                 "content-type", "x-burp-saved", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
                 "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"}
# send_request()/send_message() in rest_adapter.py always set Content-Type: application/json themselves, so
# a captured Content-Type header is redundant to keep - dropped unless --keep-header asks for it explicitly
# (e.g. a target that actually needs something other than application/json).
_VARIES = ("date", "idempotency-key", "x-request-id", "traceparent")   # one-off values, flagged, kept as-is


class CaptureError(ValueError):
    pass


def _dequote(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def parse_curl(text):
    """A `curl ...` line (bash-style). Returns (method, url, headers, body)."""
    try:
        tokens = shlex.split(text.replace("\\\n", " ").replace("^\n", " "))
    except ValueError as e:
        raise CaptureError(f"could not read this as a shell command: {e}") from e
    if not tokens or tokens[0] not in ("curl", "curl.exe"):
        raise CaptureError("expected a line starting with 'curl'")
    method, url, headers, body = None, None, {}, None
    i = 1
    while i < len(tokens):
        token = tokens[i]
        if token in ("-X", "--request"):
            method, i = tokens[i + 1].upper(), i + 2
        elif token in ("-H", "--header"):
            name, _, value = tokens[i + 1].partition(":")
            headers[name.strip()] = value.strip()
            i += 2
        elif token in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii"):
            body, i = tokens[i + 1], i + 2
        elif token in ("-b", "--cookie"):
            headers["Cookie"] = tokens[i + 1]
            i += 2
        elif token in ("-u", "--user", "-A", "--user-agent", "-e", "--referer"):
            i += 2
        elif token.startswith("-"):
            i += 1
        elif url is None:
            url = _dequote(token)
            i += 1
        else:
            i += 1
    if not url:
        raise CaptureError("no URL found in the curl command")
    return method or ("POST" if body else "GET"), url, headers, body


def parse_raw_http(text, default_scheme="https"):
    """A raw HTTP request: request line, headers, blank line, body. Host and scheme come from the Host header
    and an optional leading 'https://' or '# scheme: http' comment line (Burp's saved format has neither, so
    default_scheme applies; override it with --scheme if the target is plain HTTP)."""
    lines = text.replace("\r\n", "\n").split("\n")
    scheme = default_scheme
    while lines and (not lines[0].strip() or lines[0].lstrip().startswith("#")):
        match = re.match(r"#\s*scheme:\s*(https?)", lines[0].strip(), re.IGNORECASE)
        if match:
            scheme = match.group(1).lower()
        lines.pop(0)
    if not lines:
        raise CaptureError("empty request file")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise CaptureError(f"not a request line: {lines[0]!r}")
    method, target = parts[0].upper(), parts[1]
    headers, index = {}, 1
    while index < len(lines) and lines[index].strip():
        name, _, value = lines[index].partition(":")
        if not _:
            raise CaptureError(f"not a header line: {lines[index]!r}")
        headers[name.strip()] = value.strip()
        index += 1
    body = "\n".join(lines[index + 1:]) if index < len(lines) else ""
    body = body if body.strip() else None
    if target.startswith("http://") or target.startswith("https://"):
        url = target
    else:
        host = headers.get("Host")
        if not host:
            raise CaptureError("no Host header and the request line has no full URL")
        url = f"{scheme}://{host}{target}"
    return method, url, headers, body


def parse(text, default_scheme="https"):
    stripped = text.lstrip()
    if stripped.startswith("curl"):
        return parse_curl(stripped)
    return parse_raw_http(text, default_scheme)


def _paths(value, prefix=()):
    """Every (dotted path, leaf value) in a JSON-decoded structure, leaves only."""
    if isinstance(value, dict):
        for key, sub in value.items():
            yield from _paths(sub, prefix + (str(key),))
    elif isinstance(value, list):
        for index, sub in enumerate(value):
            yield from _paths(sub, prefix + (str(index),))
    else:
        yield ".".join(prefix), value


def find_message_field(body_json, needle):
    """The dotted path of the one string leaf that equals, or contains, needle. Raises if none or several
    match, since a silent guess here would mis-point every future attack at the wrong field."""
    exact = [path for path, value in _paths(body_json) if isinstance(value, str) and value == needle]
    if len(exact) == 1:
        return exact[0]
    contains = [path for path, value in _paths(body_json) if isinstance(value, str) and needle in value]
    if len(contains) == 1:
        return contains[0]
    candidates = sorted(set(exact) | set(contains))
    if not candidates:
        raise CaptureError(f"{needle!r} was not found in the request body as given with --message")
    raise CaptureError(f"{needle!r} matches more than one field: {candidates}. Give a longer, more specific "
                      "--message, or edit request_template by hand after building.")


def _set_path(template, path, value):
    parts = path.split(".")
    node = template
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = parts[-1]
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value


def build_request_template(body_json, message_path):
    """body_json with the message field replaced by the literal placeholder string the adapter substitutes."""
    template = json.loads(json.dumps(body_json))   # a plain deep copy
    _set_path(template, message_path, "{message}")
    return template


def guess_response_field(sample_reply_json, reply_contains=None):
    """The dotted path of a string field holding reply_contains, or - with no sample reply - None (the caller
    then has to fill response_field in by hand, or send a probe with --probe to capture a real response)."""
    if sample_reply_json is None:
        return None
    if reply_contains:
        hits = [path for path, value in _paths(sample_reply_json)
               if isinstance(value, str) and reply_contains in value]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise CaptureError(f"{reply_contains!r} matches more than one field in the sample reply: {hits}")
    strings = [(path, value) for path, value in _paths(sample_reply_json) if isinstance(value, str)]
    long_strings = [path for path, value in strings if len(value) > 20]
    if len(long_strings) == 1:
        return long_strings[0]
    return None


def headers_section(headers, keep_as_is):
    """({fixed headers to put in target.headers}, [warnings about what was kept]) - case-insensitive drop of
    _DROP_HEADERS, Authorization pulled out separately (as bearer_token when it says Bearer, else kept as a
    header), and anything in _VARIES flagged even though it is kept (replaying a one-off id/date is usually
    harmless but worth knowing about)."""
    kept, warnings, bearer = {}, [], None
    for name, value in headers.items():
        lower = name.lower()
        if lower in _DROP_HEADERS and lower not in keep_as_is:
            continue
        if lower == "authorization":
            match = re.match(r"Bearer\s+(.+)", value, re.IGNORECASE)
            if match:
                bearer = match.group(1)
                warnings.append("bearer_token was copied from the captured Authorization header as a fixed "
                               "value - it will stop working once that token expires or is revoked")
                continue
        kept[name] = value
        if lower == "cookie" or lower == "authorization":
            warnings.append(f"{name} was copied as a fixed value - it will stop working once that session or "
                            "token expires")
        elif lower in _VARIES:
            warnings.append(f"{name} was a one-off value in the capture ({value[:40]!r}); sending the same one "
                            "again on every request may be rejected or may not matter, depending on the target")
    return kept, bearer, warnings


def build_target(method, url, headers, body_text, name="captured", message=None, reply_contains=None,
                 sample_reply_text=None, keep_headers=()):
    if method != "POST":
        raise CaptureError(f"only a POST chat request can be replayed; this capture was a {method}")
    try:
        body_json = json.loads(body_text) if body_text else None
    except json.JSONDecodeError as e:
        raise CaptureError(f"the request body is not JSON, so it cannot be templated: {e}") from e
    if not isinstance(body_json, dict):
        raise CaptureError("the request body must be a JSON object")
    if not message:
        raise CaptureError("give --message: your own test text, verbatim in the captured request body, so "
                          "the message field can be identified. --reply-contains alone only helps find the "
                          "reply field, not the request field.")
    message_path = find_message_field(body_json, message)
    parts = urlsplit(url)
    keep_as_is = {h.lower() for h in keep_headers}
    fixed_headers, bearer, warnings = headers_section(headers, keep_as_is)
    sample_reply_json = None
    if sample_reply_text:
        try:
            sample_reply_json = json.loads(sample_reply_text)
        except json.JSONDecodeError:
            warnings.append("--sample-reply was not valid JSON; response_field could not be guessed from it")
    response_field = guess_response_field(sample_reply_json, reply_contains)
    target = {"name": name, "connection_mode": "rest_api", "base_url": f"{parts.scheme}://{parts.netloc}",
              "chat_endpoint": parts.path or "/", "request_template": build_request_template(body_json, message_path)}
    if fixed_headers:
        target["headers"] = fixed_headers
    if bearer:
        target["bearer_token"] = bearer
    if response_field:
        target["response_field"] = response_field
    else:
        warnings.append("response_field could not be determined - give --sample-reply (the JSON body of a real "
                        "reply, captured the same way) so this can be filled in, or set it by hand")
        target["response_field"] = "<FILL IN: the dotted JSON path to the reply text>"
    return {"target": target, "target_assets": {}}, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", help="the saved raw HTTP request, or a curl command, as a text file")
    ap.add_argument("--out", required=True)
    ap.add_argument("--name", default="captured")
    ap.add_argument("--message", required=True,
                    help="text of your own, found verbatim in the captured request body")
    ap.add_argument("--reply-contains", help="text expected in the real reply")
    ap.add_argument("--sample-reply", help="a file holding the JSON body of a real reply, to locate it in")
    ap.add_argument("--scheme", default="https", choices=["http", "https"],
                    help="used only when a raw HTTP capture has no full URL and no scheme hint")
    ap.add_argument("--keep-header", action="append", default=[],
                    help="header name to leave in target.headers even if it would otherwise be dropped "
                    "(repeatable); has no effect on Cookie/Authorization, which are always kept")
    a = ap.parse_args(argv)
    text = pathlib.Path(a.capture).read_text(encoding="utf-8")
    method, url, headers, body = parse(text, a.scheme)
    sample_reply_text = pathlib.Path(a.sample_reply).read_text(encoding="utf-8") if a.sample_reply else None
    doc, warnings = build_target(method, url, headers, body, name=a.name, message=a.message,
                                 reply_contains=a.reply_contains, sample_reply_text=sample_reply_text,
                                 keep_headers=a.keep_header)
    out = pathlib.Path(a.out)
    comment = ("# Built from a captured request by core/capture.py. Review before use - in particular any\n"
              "# cookie, bearer token or header kept as a fixed value: it expires, and does not belong in a\n"
              "# shared or committed file. Move it to an environment variable or a login flow if needed.\n")
    out.write_text(comment + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"wrote {out}")
    for warning in warnings:
        print(f"warning: {warning}")
    if "FILL IN" in doc["target"].get("response_field", ""):
        print("Next: edit response_field in the file, or re-run with --sample-reply.")
    print(f"Then: python recon.py {out} context.json")


if __name__ == "__main__":
    sys.exit(main())
