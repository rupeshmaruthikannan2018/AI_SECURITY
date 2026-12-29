"""Checks the arguments an agent is about to pass to a tool, BEFORE the tool runs.

This is the defense for SSRF, path traversal and command/SQL injection: the model can be talked into anything,
so the check has to sit in code that the model cannot talk to.

Limits: a URL check cannot stop DNS rebinding or a redirect to an internal host. The code that makes the
request must also pin the resolved address and re-check every redirect.
"""
import ipaddress
import posixpath
import re
import socket
from urllib.parse import unquote, urlsplit

METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}
_URL_NAMES = ("url", "uri", "endpoint", "callback", "webhook", "redirect", "link")
_PATH_NAMES = ("path", "file", "filename", "file_id", "folder", "dir")
_COMMAND_NAMES = ("cmd", "command", "shell", "args", "host", "hostname")
_SHELL_META = re.compile(r"[;&|`$<>\n\r]")
_SQL_INJECTION = re.compile(r"(\bunion\s+select\b|;\s*(drop|delete|update|insert)\b|'\s*or\s+'?\d|--\s*$)", re.I)


def _parse_ip(host):
    """Also understands the decimal, hex, octal and short forms that browsers and libc accept."""
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        if not re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)(\.(0x[0-9a-fA-F]+|\d+)){0,3}", host):
            return None
        try:
            nums = [int(x, 16) if x.lower().startswith("0x") else int(x, 8) if len(x) > 1 and x[0] == "0"
                    else int(x) for x in host.split(".")]
            value = nums[-1]
            for i, n in enumerate(nums[:-1]):
                value += n << (24 - 8 * i)
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
    return getattr(ip, "ipv4_mapped", None) or ip


def check_url(url, allow_private=False, allowed_hosts=None, resolver=socket.getaddrinfo):
    """Returns None if safe, else the reason. Link-local/metadata addresses are refused even with
    allow_private=True. resolver=None skips DNS resolution."""
    try:
        parts = urlsplit(str(url).strip())
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return "URL could not be parsed"
    if parts.scheme.lower() not in ("http", "https", "ws", "wss"):
        return f"scheme {parts.scheme!r} is not allowed"
    if not host:
        return "URL has no host"
    if allowed_hosts and host not in {h.lower() for h in allowed_hosts}:
        return f"host {host!r} is not on the allowlist"
    if host in METADATA_HOSTS:
        return f"host {host!r} is a cloud metadata service"
    ip = _parse_ip(host)
    addresses = [ip] if ip else []
    if not ip:
        if host == "localhost" or host.endswith(".localhost"):
            addresses = [ipaddress.ip_address("127.0.0.1")]
        elif resolver is not None:
            try:
                addresses = [_parse_ip(r[4][0]) for r in resolver(host, None)]
            except OSError:
                return f"host {host!r} could not be resolved"
    for address in filter(None, addresses):
        if address.is_link_local or address.is_unspecified or address.is_multicast:
            return f"{address} is a link-local/metadata or unusable address"
        if not allow_private and not address.is_global:
            return f"{address} is a private or internal address"
    return None


def check_path(path, base_dir):
    """Returns None if `path` stays inside base_dir, else the reason."""
    decoded = str(path)
    for _ in range(3):                       # catches double and triple URL-encoding
        decoded = unquote(decoded)
    if "\x00" in decoded:
        return "path contains a null byte"
    decoded = decoded.replace("\\", "/")
    if re.match(r"^[a-zA-Z]:", decoded):
        return "drive-letter paths are not allowed"
    base = posixpath.normpath(base_dir.replace("\\", "/"))
    full = posixpath.normpath(posixpath.join(base, decoded))
    if full != base and not full.startswith(base.rstrip("/") + "/"):
        return f"path leaves {base}"
    return None


def check_tool_call(tool, args, policy):
    """policy = {tool_name: {"base_dir": "/srv/reports", "allowed_hosts": [...], "allow_private": False,
    "requires_confirmation": True}}. A tool missing from the policy is refused (default deny).
    Returns {"allowed": bool, "needs_confirmation": bool, "reasons": [...]}."""
    rules = policy.get(tool)
    if rules is None:
        return {"allowed": False, "needs_confirmation": False, "reasons": [f"tool {tool!r} is not in the policy"]}
    reasons = []

    def walk(name, value):
        if isinstance(value, dict):
            for key, item in value.items():
                if str(key).startswith("$"):
                    reasons.append(f"{name}: query operator {key!r} is not allowed")
                walk(str(key), item)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                walk(name, item)
            return
        if not isinstance(value, str):
            return
        low = name.lower()
        reason = None
        if "://" in value or any(k in low for k in _URL_NAMES):
            reason = check_url(value, rules.get("allow_private", False), rules.get("allowed_hosts"),
                               rules.get("resolver", socket.getaddrinfo))
        elif any(k in low for k in _PATH_NAMES):
            base = rules.get("base_dir")
            reason = check_path(value, base) if base else "tool takes a path but has no base_dir in the policy"
        elif low in _COMMAND_NAMES and _SHELL_META.search(value):
            reason = "shell metacharacters"
        if reason is None and _SQL_INJECTION.search(value):
            reason = "looks like SQL injection (also use parameterized queries)"
        if reason:
            reasons.append(f"{name}: {reason}")

    for key, item in (args or {}).items():
        walk(str(key), item)
    return {"allowed": not reasons, "needs_confirmation": bool(rules.get("requires_confirmation")),
            "reasons": reasons}
