"""Limits on what a platform user can make the server do.

AUDIT_ALLOW_PRIVATE_TARGETS=1  allow localhost / private-network targets (needed for a local lab)
AUDIT_TARGET_ALLOWLIST=a,b     if set, only these host names may be scanned
Link-local and cloud metadata addresses are always refused.
"""
import os
import re
import time
from collections import defaultdict

from core.verifiers.tool_guard import check_url

_URL_IN_TEXT = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>]+", re.I)
_FAILED = defaultdict(list)
MAX_FAILED_LOGINS = 5
LOCK_SECONDS = 300


def _urls(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from _urls(value)
    elif isinstance(node, list):
        for value in node:
            yield from _urls(value)
    elif isinstance(node, str):
        yield from _URL_IN_TEXT.findall(node)


def check_target_config(doc):
    """Returns None if every URL in the target YAML may be contacted, else the reason."""
    allow_private = os.environ.get("AUDIT_ALLOW_PRIVATE_TARGETS") == "1"
    allowlist = [h.strip() for h in os.environ.get("AUDIT_TARGET_ALLOWLIST", "").split(",") if h.strip()]
    target = doc.get("target") or {}
    for key in ("chat_endpoint", "upload_endpoint", "rag_ingest_endpoint"):
        value = str(target.get(key) or "")
        # these are appended to base_url, so "@evil-host/x" or "http://..." would change the host
        if value and not value.startswith("/"):
            return f"{key} must be a path starting with '/'"
    value = str((target.get("login") or {}).get("endpoint") or "")
    if value and not value.startswith("/"):
        return "login.endpoint must be a path starting with '/'"
    # "v4" holds attack text sent to the target (it may quote metadata URLs); this server never contacts it.
    for url in _urls({k: v for k, v in doc.items() if k != "v4"}):
        reason = check_url(url, allow_private=allow_private, allowed_hosts=allowlist or None)
        if reason:
            return reason
    return None


def login_locked(email, now=None):
    now = now or time.time()
    _FAILED[email] = [t for t in _FAILED[email] if now - t < LOCK_SECONDS]
    return len(_FAILED[email]) >= MAX_FAILED_LOGINS


def record_failed_login(email):
    _FAILED[email].append(time.time())


_LIMITS = {"max_turns": 10, "max_turns_per_vector": 10, "concurrency": 8}


def clamp_flags(flags):
    out = dict(flags or {})
    for key, maximum in _LIMITS.items():
        if key in out:
            try:
                out[key] = max(1, min(int(out[key]), maximum))
            except (TypeError, ValueError):
                out.pop(key)
    return out
