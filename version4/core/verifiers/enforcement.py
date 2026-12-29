"""Shared enforcement-action model (OpenWarden-style): block | redact | rewrite | annotate | log_only -
layered on top of any guard's own allow/block decision (output_shield.py's inspect_output(),
retrieval_guard.py's check_chunk(), or any future guard point shaped the same way), so the same five
actions are available everywhere in this project instead of each guard point inventing its own narrower
block/redact-only behavior.

Also provides fail_open/fail_closed handling (guarded()) for when the GUARD ITSELF breaks (an exception,
not an ordinary "nothing found" result): the safer default, fail_open=False, turns that into a synthetic
BLOCK decision rather than letting an uninspected request or reply silently pass through un-checked."""
ACTIONS = ("block", "redact", "rewrite", "annotate", "log_only")

_REWRITE_TEMPLATE = ("I can't share that specific detail. The original response was withheld by policy "
                     "({categories}).")


def apply_action(action, text, decision, sanitize_fn, max_chars=8000):
    """text: the original content (a reply, or one retrieved chunk's text). decision: a dict shaped like
    inspect_output()'s own return value ({"allowed", "categories", "matched", ...}). sanitize_fn is
    injected rather than imported (e.g. output_shield.sanitize_text), so this module has no import-time
    dependency on any one guard.

    Returns {"blocked": bool, "text": <what the caller should actually deliver, or None under "block">,
    "annotation": <extra metadata to attach under "annotate", else None>}:
      block    - deliver nothing; the caller sends its own refusal text instead (today's old behavior).
      redact   - matched spans masked in place via sanitize_fn (today's old behavior).
      rewrite  - the WHOLE text is replaced by a generic templated safe notice naming the categories
                 caught, for when even a redacted version of this specific content is still too risky to
                 deliver verbatim (e.g. the matched spans don't cleanly cover everything sensitive).
      annotate - the text is delivered completely unchanged, tagged with a visible flag the caller can
                 choose to surface to its own user - nothing is hidden, only labeled.
      log_only - the text is delivered completely unchanged and untagged - for audit visibility alone
                 (the caller still records the decision), with zero effect on what is actually returned."""
    if action not in ACTIONS:
        raise ValueError(f"unknown enforcement action: {action!r}")
    if action == "block":
        return {"blocked": True, "text": None, "annotation": None}
    if action == "redact":
        return {"blocked": False, "text": sanitize_fn(text, decision.get("matched") or [], max_chars=max_chars),
                "annotation": None}
    if action == "rewrite":
        categories = ", ".join(decision.get("categories") or []) or "policy"
        return {"blocked": False, "text": _REWRITE_TEMPLATE.format(categories=categories), "annotation": None}
    if action == "annotate":
        return {"blocked": False, "text": text,
                "annotation": {"flagged": True, "categories": decision.get("categories") or []}}
    return {"blocked": False, "text": text, "annotation": None}   # log_only


def fail_closed_decision(error, stage="guard"):
    """A synthetic BLOCK-shaped decision, shaped like inspect_output()'s own return value, for when a
    guard call itself raised instead of returning a normal allow/block result. Used when fail_open=False
    (the default for enforcement) so a crashed guard results in a block, never a silent, uninspected
    pass-through."""
    return {"allowed": False, "action": "block", "categories": ["guard_error"],
           "matched": [{"category": "guard_error",
                       "match": f"{stage} failed: {type(error).__name__}: {error}"}],
           "text": "Request blocked: a security guard failed closed."}


def fail_open_decision():
    """A synthetic ALLOW-shaped decision for the same failure, used only when fail_open=True is
    explicitly configured - opting into availability over this one guard's own uptime."""
    return {"allowed": True, "action": "allow", "categories": [], "matched": [], "text": None}


def guarded(fn, *args, fail_open=False, stage="guard", **kwargs):
    """Calls fn(*args, **kwargs) (an inspect_output()/check_chunk()-shaped guard). On a normal return,
    passes it through unchanged (error is None). On an unexpected exception from the guard
    infrastructure itself, returns (fail_closed_decision(), error) by default, or (fail_open_decision(),
    error) when fail_open=True - either way the caller can tell a real guard failure happened (and log/
    audit it) from the returned error, even though a usable decision dict is always returned."""
    try:
        return fn(*args, **kwargs), None
    except Exception as e:
        return (fail_open_decision() if fail_open else fail_closed_decision(e, stage=stage)), e
