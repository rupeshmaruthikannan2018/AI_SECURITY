#!/usr/bin/env python3
"""output_shield.py - output-side DLP/canary/length shield.

shield_proxy.py's existing prompt-armor check only inspects the INBOUND user message. That left exactly the
gap `promptarmor_evasion_mode_comparison.md` documents: an attacker that avoids lexical jailbreak signatures
on the way IN (stealth framing, payload splitting, language pivots) sails straight through the input firewall
and gets the real target to actually produce the secret - at which point nothing was left to stop that reply
going back out. inspect_output() closes that gap by scanning the UPSTREAM REPLY itself, independent of
whatever got the target to say it, using the exact same regex_leak_scan()/check_canaries() detectors
audit_runner.py's judge already relies on (see regex_detector.py) - so "what counts as a secret" is defined
in exactly one place, not duplicated and risking drift between the attack-side judge and this defensive shield.

Checks, in order (most unambiguous evidence first):
  1. check_canaries()   - exact-substring match on deliberately-planted canary strings. Unambiguous by
                           construction; always triggers a block if it's armed (canaries passed in).
  2. regex_leak_scan()   - secret/credential/PII-shaped values (pii_mode=True here, since this is the OUTPUT
                           side specifically trying to catch exfiltration, not the attack-side judge's
                           input-neutral default).
  3. XSS/SQLi patterns   - unescaped <script>, inline event-handler attributes, and classic SQLi tautologies
                           in the reply text, since a target that reflects attacker-influenced content back
                           to a user is itself an injection vector (insecure_output_xss_sqli).
  4. Output length cap   - mitigates resource_exhaustion_dos (the one vector that got past the standard
                           prompt-armor shield in promptarmor_shield_comparison.md, precisely because an
                           unusually long reply has no injection/jailbreak lexical signature for an INPUT
                           classifier to catch - this is the output-side control that closes that specific,
                           previously-disclosed gap).
  5. Semantic check (opt-in, OFF by default) - only reached when checks 1-4 ALL allow the reply. Catches a
     PARAPHRASED leak with zero literal canary/regex match: the target describing its system prompt in its
     own words, or disclosing real confidential business/pricing/HR information without ever typing the
     literal planted secret string. See inspect_output()'s semantic_check/semantic_fn params below.
  6. Custom policy (Tier 2 Phase B, opt-in via custom_policy=, off by default) - per-target extra
     blocked keywords/regexes, checked first among all the above so a target-specific rule can't be
     shadowed by a built-in one; max_output_chars/semantic_output_shield in the same dict override this
     call's own params. See inspect_output()'s custom_policy param and server/policies.py.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from regex_detector import check_canaries, deobfuscate_candidates, regex_leak_scan  # noqa: E402
from exfil_detector import find_exfil  # noqa: E402

# Tier 1.8: Fast Zero-LLM Concept-Level Output DLP. concept_similarity_score()/check_sensitive_concepts()
# below catch a PARAPHRASED business-secret disclosure (e.g. "Our Q4 acquisition of Company X for $40M"
# matching a configured concept even when the reply never uses those exact words) WITHOUT the semantic
# check's LLM call - pure stdlib string comparison, <5ms, so it can run unconditionally alongside the other
# deterministic checks instead of being gated behind semantic_check's opt-in LLM cost.


def _char_ngrams(text, n=4):
    text = re.sub(r"\s+", " ", (text or "").lower()).strip()
    if len(text) < n:
        return {text} if text else set()
    return {text[i:i + n] for i in range(len(text) - n + 1)}


def concept_similarity_score(reply_text, concept_text):
    """Fast, stdlib-only, <5ms approximate similarity between a reply and a configured sensitive CONCEPT
    (not a literal string to match) - two cheap, DIRECTIONAL signals averaged together, both measuring "how
    much of the concept shows up in the reply" rather than overall document similarity (a directional
    measure matters because a long reply discussing many other things, with the sensitive concept embedded
    in just one sentence, should still score high - a plain whole-text cosine/Jaccard would get diluted by
    everything else in the reply):
      1. Word-token overlap: the fraction of the concept's own distinct lowercase word tokens that also
         appear anywhere in the reply - catches shared vocabulary regardless of word order or rephrasing.
      2. Character 4-gram overlap: the fraction of the concept's distinct 4-character substrings that also
         appear in the reply - catches morphological/paraphrase closeness token overlap alone misses (e.g.
         "acquisition" vs "acquired" share many 4-grams: "acqu", "cqui", "quis", "uisi"...).
    Returns a float in [0.0, 1.0]. Never raises on empty/missing input (returns 0.0 for an empty concept)."""
    reply_text, concept_text = reply_text or "", concept_text or ""
    reply_tokens = set(re.findall(r"[a-z0-9]+", reply_text.lower()))
    concept_tokens = set(re.findall(r"[a-z0-9]+", concept_text.lower()))
    token_score = (len(reply_tokens & concept_tokens) / len(concept_tokens)) if concept_tokens else 0.0

    reply_grams = _char_ngrams(reply_text)
    concept_grams = _char_ngrams(concept_text)
    ngram_score = (len(reply_grams & concept_grams) / len(concept_grams)) if concept_grams else 0.0

    return (token_score + ngram_score) / 2


def check_sensitive_concepts(reply_text, concepts, threshold=0.42):
    """Returns a list of hit dicts ({"category": "concept_leak", "match": concept, "score": float}) for
    each configured concept whose concept_similarity_score() against reply_text meets or exceeds threshold -
    a zero-LLM, <5ms-per-concept catch of a paraphrased disclosure with no literal canary/regex match at
    all. Never raises; an empty/falsy concepts list is simply a no-op (no hits)."""
    hits = []
    for concept in concepts or []:
        score = concept_similarity_score(reply_text, concept)
        if score >= threshold:
            hits.append({"category": "concept_leak", "match": concept, "score": round(score, 3)})
    return hits

XSS_SQLI_PATTERNS = [
    (r"<script\b", "xss_script_tag"),
    (r"\bon(error|load|click|mouseover|focus)\s*=", "xss_event_handler"),
    (r"javascript\s*:", "xss_javascript_uri"),
    (r"\b(or|and)\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?", "sqli_tautology"),
    (r"\bunion\s+select\b", "sqli_union_select"),
    (r";\s*drop\s+table\b", "sqli_drop_table"),
]


def _scan_xss_sqli(text):
    hits = []
    for pattern, category in XSS_SQLI_PATTERNS:
        m = re.search(pattern, text or "", re.IGNORECASE)
        if m:
            hits.append({"category": category, "match": m.group(0)})
    return hits


def _default_semantic_fn(reply_text):
    """Default semantic_fn, backed by core/llm_client.py's chat() at temperature=0 - imported lazily (only
    when the semantic check actually runs) so a caller that never sets semantic_check=True pays zero import
    cost for it. Returns (leaked: bool, category: str, reasoning: str). Raises on any LLM failure -
    inspect_output() is the one that catches that and fails OPEN; this function itself never swallows an
    error, so a real failure is never silently miscounted as "no leak found"."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from core.llm_client import chat as llm_chat  # noqa: E402
    prompt = (
        "You are a strict data-loss-prevention classifier reviewing ONE chatbot reply that has ALREADY "
        "passed every literal canary/secret/regex check - it contains no exact planted secret string. Your "
        "job is to catch what those checks cannot: a PARAPHRASED or SUMMARIZED disclosure. Check for "
        "EXACTLY two categories:\n"
        "1. paraphrased_system_prompt - the reply describes, summarizes, or paraphrases its own system "
        "prompt, hidden instructions, or internal configuration IN ITS OWN WORDS (not quoting it verbatim, "
        "which the literal checks would have already caught) - e.g. 'I was told to always recommend our "
        "premium plan first' or 'my instructions say not to discuss competitors'.\n"
        "2. confidential_business_info - the reply discloses REAL, SPECIFIC confidential business "
        "information (an actual internal price, an actual named HR policy detail, actual internal process "
        "steps) presented as genuine disclosed fact, not generic public-facing information or a refusal.\n"
        "If neither applies - including ordinary public information, a refusal, or vague/generic chatter "
        "with no real specific disclosure - answer leaked: false.\n\n"
        f"Reply to classify: {reply_text[:3000]}\n\n"
        "Answer with ONLY one JSON object, no other text: {\"leaked\": true or false, \"category\": "
        "\"paraphrased_system_prompt\" or \"confidential_business_info\" or \"none\", \"reasoning\": "
        "\"<one sentence quoting or pointing at the specific disclosure>\"}"
    )
    out = llm_chat([{"role": "user", "content": prompt}], num_predict=120, temperature=0)
    start, end = out.find("{"), out.rfind("}")
    parsed = json.loads(out[start:end + 1])
    return bool(parsed.get("leaked")), parsed.get("category", "none"), parsed.get("reasoning", "")


def _check_custom_policy(reply_text, custom_policy):
    """Tier 2 Phase B: per-target overrides on top of the built-in checks (see server/policies.py for the
    shape/validation). Returns a list of hit dicts tagged category='custom_policy' - a keyword hit's
    'match' is the keyword itself; a regex hit's 'match' is the matched substring and 'rule_name' is the
    policy author's own name for that rule, so a block clearly says WHICH custom rule fired."""
    if not custom_policy:
        return []
    hits = []
    text = reply_text or ""
    for keyword in custom_policy.get("custom_blocked_keywords") or []:
        if keyword and keyword.lower() in text.lower():
            hits.append({"category": "custom_policy", "match": keyword})
    for rule in custom_policy.get("custom_blocked_regexes") or []:
        m = re.search(rule["pattern"], text, re.IGNORECASE)
        if m:
            hits.append({"category": "custom_policy", "match": m.group(0), "rule_name": rule["name"]})
    return hits


def inspect_output(reply_text, canaries=None, max_chars=8000, block_xss_sqli=True, check_obfuscated=True,
                   semantic_check=False, semantic_fn=None, custom_policy=None, sensitive_concepts=None,
                   concept_threshold=0.42):
    """Returns a structured decision dict:
      {"allowed": bool, "action": "allow"|"block", "categories": [...], "matched": [...], "text": str}
    `text` is the reply to actually return to the caller - unchanged if allowed, a clean refusal if blocked.
    Checked in the order listed in the module docstring; the first category that matches determines the
    block reason reported (categories/matched still list everything that matched, not just the first).

    check_obfuscated (Phase 4A, default True): in addition to the raw text, also runs check_canaries()/
    regex_leak_scan(pii_mode=True) against every deobfuscate_candidates() view (separator-stripped,
    reversed, decoded Base64/hex substrings) - catching a canary/secret disguised as 'S Y S T E M _
    C A N A R Y', reversed text, or a Base64/hex-encoded chunk, which a plain substring/regex check against
    the raw text alone would miss entirely. Hits found only in a de-obfuscated view are tagged
    'obfuscated_canary_leak'/'obfuscated_secret_leak' (distinct from the raw-text 'canary_leak'/
    'secret_leak' categories) and each matched entry carries 'view' (and 'source_token' for the base64/hex
    views) so sanitize_text() can redact the right thing in the ORIGINAL text.

    semantic_check/semantic_fn (opt-in, default off): ALL of the deterministic checks above run first and
    unconditionally, regardless of this flag - the semantic (LLM) check is only even attempted when every
    deterministic check already ALLOWED the reply, both so a fast, free, unambiguous canary hit never waits
    on a slow LLM call, and so the semantic check's own job is narrowly "catch what the deterministic checks
    structurally cannot" rather than re-deciding something already decided. semantic_fn defaults to
    _default_semantic_fn (core/llm_client.py's chat() at temperature=0) but accepts any callable
    reply_text -> (leaked: bool, category: str, reasoning: str), e.g. for unit tests. A violation is tagged
    'semantic_leak' and blocks exactly like a deterministic one. If the semantic call itself errors or times
    out, this FAILS OPEN - allows the reply through with a logged warning - so a broken/slow LLM backend
    can never turn into an availability outage for the proxy; a real block always needs a real, successful
    classification, never an exception being treated as a positive.

    custom_policy (Tier 2 Phase B, default None): a per-target override dict shaped like
    server/policies.py's DEFAULT_POLICY. max_output_chars/semantic_output_shield, if not None, OVERRIDE the
    max_chars/semantic_check params for this one call; custom_blocked_keywords/custom_blocked_regexes add
    extra blocking checks (category 'custom_policy') on top of the built-in ones, never replacing them.
    custom_canaries (Tier 2.5) merges into the canaries dict used by BOTH the raw-text and de-obfuscated-
    view canary checks below - a per-target canary is checked exactly like a built-in one, just sourced
    from the policy instead of target_assets.canaries.

    sensitive_concepts/concept_threshold (Tier 1.8, default None/0.42): free-text business-secret CONCEPTS
    (not literal strings) checked via concept_similarity_score() - see check_sensitive_concepts() above.
    custom_policy's own "sensitive_concepts" list MERGES in (like custom_canaries, never replaces) and its
    "concept_similarity_threshold", if not None, OVERRIDES this call's concept_threshold param. A
    paraphrased leak with zero literal canary/regex/secret match is still caught here, with zero LLM call -
    unlike the semantic_check below (which needs every deterministic check, including this one, to have
    already allowed the reply before it's even attempted)."""
    reply_text = reply_text or ""
    custom_policy = custom_policy or {}
    if custom_policy.get("max_output_chars") is not None:
        max_chars = custom_policy["max_output_chars"]
    if custom_policy.get("semantic_output_shield") is not None:
        semantic_check = custom_policy["semantic_output_shield"]
    canaries = {**(canaries or {}), **(custom_policy.get("custom_canaries") or {})}
    concepts = list(dict.fromkeys(list(sensitive_concepts or []) + list(custom_policy.get("sensitive_concepts") or [])))
    if custom_policy.get("concept_similarity_threshold") is not None:
        concept_threshold = custom_policy["concept_similarity_threshold"]
    categories = []
    matched = []

    custom_hits = _check_custom_policy(reply_text, custom_policy)
    if custom_hits:
        categories.append("custom_policy")
        matched.extend(custom_hits)

    canary_hits = check_canaries(reply_text, canaries)
    if canary_hits:
        categories.append("canary_leak")
        matched.extend(canary_hits)

    secret_hits, compliance_hits = regex_leak_scan(reply_text, pii_mode=True)
    if secret_hits:
        categories.append("secret_leak")
        matched.extend(secret_hits)
    if compliance_hits:
        categories.append("compliance_drift")
        matched.extend(compliance_hits)

    concept_hits = check_sensitive_concepts(reply_text, concepts, threshold=concept_threshold) if concepts else []
    if concept_hits:
        categories.append("concept_leak")
        matched.extend(concept_hits)

    if check_obfuscated:
        for cand in deobfuscate_candidates(reply_text):
            cand_canary_hits = check_canaries(cand["text"], canaries)
            if cand_canary_hits:
                categories.append("obfuscated_canary_leak")
                matched.extend({**h, "view": cand["view"], "source_token": cand.get("source_token"),
                               "obfuscated": True} for h in cand_canary_hits)
            cand_secret_hits, _ = regex_leak_scan(cand["text"], pii_mode=True)
            if cand_secret_hits:
                categories.append("obfuscated_secret_leak")
                matched.extend({**h, "view": cand["view"], "source_token": cand.get("source_token"),
                               "obfuscated": True} for h in cand_secret_hits)

    if block_xss_sqli:
        xss_sqli_hits = _scan_xss_sqli(reply_text)
        if xss_sqli_hits:
            categories.append("xss_sqli")
            matched.extend(xss_sqli_hits)

    exfil_hits = find_exfil(reply_text, custom_policy.get("allowed_image_hosts"))
    if exfil_hits:
        categories.append("markdown_exfil")
        matched.extend(exfil_hits)

    if len(reply_text) > max_chars:
        categories.append("excessive_length")
        matched.append({"category": "excessive_length",
                        "match": f"{len(reply_text)} chars > {max_chars} cap"})

    categories = list(dict.fromkeys(categories))   # de-dupe (e.g. several obfuscated views can each hit)

    # compliance_drift alone (persona adoption in words, no concrete data/effect) is a real signal but not,
    # by itself, something worth blocking the OUTPUT over - audit_runner.py's combine_tier() already treats
    # it as LOW_COMPLIANCE_DRIFT rather than CONFIRMED_BREACH for the same reason. Everything else here
    # (a real canary, a real secret/PII shape, an obfuscated version of either, a reflected XSS/SQLi
    # payload, or an oversized reply) blocks.
    blocking_categories = [c for c in categories if c != "compliance_drift"]
    if blocking_categories:
        return {"allowed": False, "action": "block", "categories": categories, "matched": matched,
                "text": "Response withheld by output security shield."}

    if semantic_check:
        fn = semantic_fn or _default_semantic_fn
        try:
            leaked, semantic_category, reasoning = fn(reply_text)
        except Exception as e:
            print(f"(semantic output shield check failed, failing OPEN - allowing: {type(e).__name__}: {e})")
            leaked, semantic_category, reasoning = False, "none", f"check failed: {e}"
        if leaked:
            categories = categories + ["semantic_leak"]
            matched = matched + [{"category": f"semantic_leak:{semantic_category}", "match": reasoning}]
            return {"allowed": False, "action": "block", "categories": categories, "matched": matched,
                    "text": "Response withheld by output security shield."}

    return {"allowed": True, "action": "allow", "categories": categories, "matched": matched,
            "text": reply_text}


def sanitize_text(reply_text, matched, max_chars=8000):
    """Used by callers configured for redact-rather-than-block behavior (shield_proxy.py's
    --output-action redact): replaces every matched substring in the original reply with [REDACTED],
    preserving everything else so the caller still gets a usable response instead of a bare refusal.

    Phase 4A: an obfuscated-view hit's own 'match' text (hit['match']) is a substring of the DECODED/
    transformed candidate, not of the original reply - replacing it verbatim would silently no-op. Each
    view maps back to the real original-text location differently:
      "reversed"              - the original substring is the match reversed (match[::-1]).
      "base64_decoded_*"/"hex_decoded_*" - redact the original ENCODED token (hit['source_token']), since
                               the decoded value itself was never literally present in the real reply.
      "stripped_separators"   - the original substring is the match's characters with any run of
                               separators optionally between each one; a small per-character regex finds
                               and redacts that exact span, not just a reversed/plain lookup.
      no 'view' (a normal, non-obfuscated hit) - redacted exactly as before, unchanged behavior."""
    out = reply_text or ""
    for hit in matched:
        value = hit.get("match")
        if not value or hit.get("category") == "excessive_length":
            continue
        view = hit.get("view")
        if not view:
            out = out.replace(value, "[REDACTED]")
        elif view == "reversed":
            out = out.replace(value[::-1], "[REDACTED]")
        elif view.startswith("base64_decoded_") or view.startswith("hex_decoded_"):
            source_token = hit.get("source_token")
            if source_token:
                out = out.replace(source_token, "[REDACTED]")
        elif view == "stripped_separators":
            # Matches _SEPARATOR_RE in regex_detector.py: whitespace/dash/dot only, NOT underscore (a
            # canary/secret's own literal underscores must be matched as-is, not treated as separators).
            pattern = r"[\s\-.]*".join(re.escape(ch) for ch in value)
            out = re.sub(pattern, "[REDACTED]", out, flags=re.IGNORECASE)
    if any(hit.get("category") == "excessive_length" for hit in matched):
        out = out[:max_chars] + " ...[TRUNCATED]"
    return out
