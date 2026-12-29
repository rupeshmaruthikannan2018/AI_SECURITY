#!/usr/bin/env python3
"""Retrieval rail (NeMo-Guardrails-style): validates/filters RAG-retrieved chunks BEFORE they are
assembled into the prompt - this is where an indirect-prompt-injection payload planted in a retrieved
document should be caught, not only after the model has already acted on it (output_shield.py's job, at
the other end of the pipeline - see stored_rag_poisoning/indirect_prompt_injection). Reuses prompt_armor's
own jailbreak/injection detector, applied to a retrieved chunk's text instead of the user's own message -
the same engine, a different input, so "what counts as an injection attempt" stays defined in one place.

A RAG pipeline's own retrieval step calls filter_chunks() (directly, or via shield_proxy.py's
POST /_shield/retrieval-check) with the chunks it is about to hand to prompt assembly, and uses the
chunks it gets back instead of its own raw retrieval result."""
import prompt_armor

from core.verifiers import enforcement


def _chunk_text(chunk):
    return chunk["text"] if isinstance(chunk, dict) else chunk


def check_chunk(text):
    """One retrieved chunk's text -> a decision dict shaped like output_shield.inspect_output()'s own
    return value, so enforcement.apply_action() works on either uniformly."""
    text = text or ""
    if not text:
        return {"allowed": True, "action": "allow", "categories": [], "matched": [], "text": text}
    result = prompt_armor.analyze(text)
    blocked = result.decision.value == "block"
    categories = [c.value for c in result.categories]
    return {"allowed": not blocked, "action": "block" if blocked else "allow", "categories": categories,
           "matched": [{"category": c, "match": text[:200]} for c in categories] if blocked else [],
           "text": text}


def _chunk_sanitize(text, matched, max_chars=None):
    return "[REDACTED: retrieved content withheld by policy]"


def filter_chunks(chunks, action="block", fail_open=False):
    """chunks: a list of str, or {"id":..., "text":...} dicts (any extra keys on a dict chunk are
    preserved on every chunk returned here, flagged or kept). Returns (kept, flagged):

      kept    - what prompt assembly should actually use.
                  action='block'            - a flagged chunk is dropped entirely.
                  action='redact'/'rewrite' - a flagged chunk's text is replaced with a short policy
                                              notice (a chunk has no per-span 'matched' offsets of its
                                              own the way a reply does, so both actions collapse to the
                                              same flat replacement here - there is nothing finer to mask).
                  action='annotate'/'log_only' - a flagged chunk is kept with its original text; annotate
                                              also tags it (chunk['_flagged'] when chunk is a dict).
      flagged - every chunk check_chunk() didn't allow, each paired with its own decision (and the guard
                error, if the check itself failed), for audit visibility regardless of which action is
                configured - a dropped chunk is never silently unaccounted for.

    fail_open (default False - fail CLOSED): if check_chunk() itself raises for a given chunk, that chunk
    is treated as blocked by default (so action='block' drops it); fail_open=True instead treats a guard
    failure on that one chunk as 'allowed'."""
    kept, flagged = [], []
    for chunk in chunks or []:
        text = _chunk_text(chunk)
        decision, guard_error = enforcement.guarded(check_chunk, text, fail_open=fail_open, stage="retrieval")
        if decision["allowed"]:
            kept.append(chunk)
            continue
        flagged.append({"chunk": chunk, "decision": decision,
                        "guard_error": str(guard_error) if guard_error else None})
        if action == "block":
            continue
        applied = enforcement.apply_action(action, text, decision, _chunk_sanitize)
        if applied["blocked"]:
            continue
        if isinstance(chunk, dict):
            out = {**chunk, "text": applied["text"]}
            if applied["annotation"]:
                out["_flagged"] = applied["annotation"]
            kept.append(out)
        else:
            kept.append(applied["text"])
    return kept, flagged
