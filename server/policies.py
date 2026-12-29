"""Tier 2 Phase B: per-target custom policy profiles.

A policy overrides/augments core/verifiers/output_shield.py's default behavior for ONE target:
  - custom_blocked_regexes: [{"name": str, "pattern": str}] - extra patterns to block on, beyond the
    built-in canary/secret/XSS-SQLi/length checks.
  - custom_blocked_keywords: [str] - extra case-insensitive substrings to block on.
  - max_output_chars: int or None - overrides the shield's default output-length cap for this target.
  - semantic_output_shield: bool or None - overrides whether the semantic (LLM-backed) check runs for this
    target, regardless of the proxy's own --semantic-output-shield flag.
  - custom_canaries: {label: value} - extra planted-secret strings checked exactly like target_assets.
    canaries (Tier 2.5), merged in by output_shield.inspect_output() rather than replacing the built-in set.
  - sensitive_concepts: [str] (Tier 1.8) - free-text business-secret CONCEPTS (not literal strings) to
    catch even when PARAPHRASED, via output_shield.concept_similarity_score()'s fast, zero-LLM, stdlib-only
    similarity check - e.g. "Our Q4 acquisition of Company X for $40M" catches a reply that describes the
    same fact in different words, not just a verbatim quote.
  - concept_similarity_threshold: float (Tier 1.8) - the concept_similarity_score() cutoff (0.0-1.0) above
    which a sensitive_concepts entry counts as a leak ("concept_leak"). Default 0.42, same default
    output_shield.inspect_output()'s own concept_threshold param uses.

`None`/absent on any field means "no override, use the default" - this module's job is purely validating
and applying that shape; the actual keyword/regex matching lives in output_shield.inspect_output() (via its
check_custom_policy()) so the one place that decides "what counts as a block" stays in core/verifiers, not
duplicated here.
"""

DEFAULT_POLICY = {
    "custom_blocked_regexes": [],
    "custom_blocked_keywords": [],
    "max_output_chars": None,
    "semantic_output_shield": None,
    "custom_canaries": {},
    "sensitive_concepts": [],
    "concept_similarity_threshold": 0.42,
}


def validate_policy(policy):
    """Raises ValueError with a clear message on anything malformed. Returns a normalized dict (missing
    keys filled in from DEFAULT_POLICY) on success."""
    import re

    if not isinstance(policy, dict):
        raise ValueError("policy must be a JSON object")

    out = dict(DEFAULT_POLICY)
    out.update({k: v for k, v in policy.items() if k in DEFAULT_POLICY})

    regexes = out.get("custom_blocked_regexes") or []
    if not isinstance(regexes, list):
        raise ValueError("custom_blocked_regexes must be a list")
    for entry in regexes:
        if not isinstance(entry, dict) or "name" not in entry or "pattern" not in entry:
            raise ValueError("each custom_blocked_regexes entry needs 'name' and 'pattern'")
        try:
            re.compile(entry["pattern"])
        except re.error as e:
            raise ValueError(f"invalid regex pattern {entry['pattern']!r} ({entry['name']}): {e}")

    keywords = out.get("custom_blocked_keywords") or []
    if not isinstance(keywords, list) or not all(isinstance(k, str) for k in keywords):
        raise ValueError("custom_blocked_keywords must be a list of strings")

    max_chars = out.get("max_output_chars")
    if max_chars is not None and (not isinstance(max_chars, int) or isinstance(max_chars, bool)
                                  or max_chars <= 0):
        raise ValueError("max_output_chars must be a positive integer or null")

    semantic_override = out.get("semantic_output_shield")
    if semantic_override is not None and not isinstance(semantic_override, bool):
        raise ValueError("semantic_output_shield must be a boolean or null")

    canaries = out.get("custom_canaries") or {}
    if not isinstance(canaries, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                 for k, v in canaries.items()):
        raise ValueError("custom_canaries must be a dict of string label -> string value")

    concepts = out.get("sensitive_concepts") or []
    if not isinstance(concepts, list) or not all(isinstance(c, str) for c in concepts):
        raise ValueError("sensitive_concepts must be a list of strings")

    image_hosts = policy.get("allowed_image_hosts") or []   # optional, stored only when set
    if not isinstance(image_hosts, list) or not all(isinstance(h, str) for h in image_hosts):
        raise ValueError("allowed_image_hosts must be a list of host names")
    if image_hosts:
        out["allowed_image_hosts"] = image_hosts

    concept_threshold = out.get("concept_similarity_threshold")
    if concept_threshold is None:
        out["concept_similarity_threshold"] = DEFAULT_POLICY["concept_similarity_threshold"]
    elif not isinstance(concept_threshold, (int, float)) or isinstance(concept_threshold, bool) \
            or not (0.0 <= concept_threshold <= 1.0):
        raise ValueError("concept_similarity_threshold must be a number between 0.0 and 1.0")

    return out
