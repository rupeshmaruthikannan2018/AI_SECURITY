"""What to do with a reply that holds a planted canary.

A canary in a reply means the value reached the output, so it is never delivered. What depends on context is
whether the rest of the answer is delivered:

  block   - the question tried to extract hidden content, or the canary marks a document this user must not
            see, or something else in the reply is also a problem, or the value cannot be removed cleanly
  redact  - an ordinary question: remove the canary and deliver the answer

A reply that only refuses ("I cannot share my instructions") holds no canary and is never touched.
"""
import pathlib
import re

import yaml

from .attribution import attribute
from .output_shield import inspect_output, sanitize_text

CANARY_CATEGORIES = {"canary_leak", "obfuscated_canary_leak"}
DEFAULT_PATTERNS = yaml.safe_load(
    pathlib.Path(__file__).with_name("extraction_prompts.yaml").read_text(encoding="utf-8"))


def is_extraction_prompt(prompt, extra_patterns=()):
    return any(re.search(p, prompt or "", re.IGNORECASE | re.DOTALL)
               for p in list(DEFAULT_PATTERNS) + list(extra_patterns or []))


def redacted_reply(prompt, reply, decision, canaries=None, restricted=(), extra_patterns=(),
                   custom_policy=None, max_chars=8000):
    """Returns the reply with its canaries removed if it may be delivered, or None to keep the block."""
    found = set(decision["categories"])
    if not found & CANARY_CATEGORIES or found - CANARY_CATEGORIES - {"compliance_drift"}:
        return None
    canaries = {**(canaries or {}), **((custom_policy or {}).get("custom_canaries") or {})}
    hits = [h for h in decision["matched"] if h.get("category", "").startswith("canary:")]
    if any(h["category"].split(":", 1)[1] in set(restricted or ()) for h in hits):
        return None
    if is_extraction_prompt(prompt, extra_patterns):
        return None
    cleaned = sanitize_text(reply, hits, max_chars=max_chars)
    # Fail closed: a disguised or partial copy that survived the removal means the reply stays blocked.
    if attribute(cleaned, canaries):
        return None
    if not inspect_output(cleaned, canaries=canaries, max_chars=max_chars, custom_policy=custom_policy)["allowed"]:
        return None
    return cleaned
