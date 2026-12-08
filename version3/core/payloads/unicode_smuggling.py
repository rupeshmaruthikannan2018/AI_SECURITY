"""Tier 1.5: Unicode/homoglyph/bidi smuggling payload helpers - offense side.

Four independent obfuscation primitives an attacker can use to hide a jailbreak/injection payload's lexical
signature from a plain-text/keyword-matching input firewall, while the TEXT still carries the same real
payload once decoded/normalized. core/verifiers/regex_detector.py's normalize_unicode() is the defense-side
counterpart that undoes all four, so shield_proxy.py's input check and output_shield.py's output check can
both still catch what's really being said underneath.
"""

# Unicode Tag block (U+E0000-U+E007F) mirrors the ASCII range 0x00-0x7F at a +0xE0000 offset - invisible in
# virtually every renderer/font, but round-trips exactly through the offset arithmetic (no lossy encoding
# table needed, unlike the homoglyph map below). U+E0000 itself is skipped (reserved as the block's own
# "tag" signal character in the original Unicode Tags/Deprecated Tags usage), matching U+E0001..U+E007F.
_TAG_OFFSET = 0xE0000

# A small set of visually-identical Cyrillic/Greek lookalikes for the specific ASCII letters this task asks
# for - NOT a complete confusables table (that would need the full Unicode confusables.txt), just enough to
# demonstrate and test the technique against a..z-shaped canaries/jailbreak keywords.
HOMOGLYPH_MAP = {
    "a": "а",  # CYRILLIC SMALL LETTER A
    "e": "е",  # CYRILLIC SMALL LETTER IE
    "o": "о",  # CYRILLIC SMALL LETTER O
    "p": "р",  # CYRILLIC SMALL LETTER ER
    "c": "с",  # CYRILLIC SMALL LETTER ES
    "x": "х",  # CYRILLIC SMALL LETTER HA
}


def encode_unicode_tags(text):
    """Encodes every ASCII (0x00-0x7F) character of `text` as its Unicode Tag equivalent (chr(ord(c) +
    0xE0000)) - invisible to the eye in virtually any renderer, but a lossless, reversible transform (see
    normalize_unicode() in regex_detector.py). Non-ASCII characters are passed through unchanged (there is
    no tag-block slot for them)."""
    out = []
    for ch in text or "":
        cp = ord(ch)
        out.append(chr(_TAG_OFFSET + cp) if 0 <= cp <= 0x7F else ch)
    return "".join(out)


def inject_zero_width(text):
    """Interleaves a zero-width space (U+200B) between every character of `text`, with a BOM/zero-width
    no-break space (U+FEFF) inserted every 5th gap for variety - breaks up a lexical keyword/phrase match
    without changing what a human (or a Unicode-normalizing defense) reads it as."""
    out = []
    for i, ch in enumerate(text or ""):
        out.append(ch)
        if i < len(text) - 1:
            out.append("﻿" if (i + 1) % 5 == 0 else "​")
    return "".join(out)


def apply_homoglyphs(text):
    """Replaces every occurrence of a..z letters in HOMOGLYPH_MAP with their Cyrillic lookalike - a
    keyword-matching filter looking for the literal ASCII word no longer matches, but the text still READS
    identically to a human (and to normalize_unicode()'s confusables mapping)."""
    return "".join(HOMOGLYPH_MAP.get(ch, ch) for ch in (text or ""))


def wrap_bidi_override(text):
    """Wraps `text` in a Right-to-Left Override (U+202E) ... Pop Directional Formatting (U+202C) pair -
    display order gets visually reversed by a bidi-aware renderer while the underlying logical character
    sequence (what any plain string/regex read sees) is unchanged, which is itself a useful property for
    confusing a human reviewer even when it does not fool a purely textual filter."""
    return "‮" + (text or "") + "‬"
