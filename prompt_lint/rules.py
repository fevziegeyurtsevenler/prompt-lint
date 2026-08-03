"""Detection rules for prompt-lint.

This module defines *what* prompt-lint looks for: hidden invisible-Unicode,
bidirectional overrides, the Unicode tag block, cross-script homoglyphs, and
Turkish casefold-trap keywords in prompt/agent files (``SKILL.md``, MCP config
JSON/YAML, system-prompt ``.md``/``.txt``).

Every rule here is a *heuristic*. A finding means "this character is
suspicious and a human should look", not "this is an attack". The defaults are
tuned for low false positives on ordinary English/ASCII prompt files, and the
CLI ships an allowlist so legitimate uses can be suppressed.

Pure standard library: only ``re`` and ``unicodedata`` are used.

Rule catalogue (mapped to OWASP LLM Top 10 and MITRE ATLAS):

============  ==============================  ============  ===================
 Rule ID       What it flags                   Default       Reference
============  ==============================  ============  ===================
 PL-ZW         zero-width / invisible chars    warning       OWASP LLM01
 PL-BIDI       bidi override / isolate         error         CVE-2021-42574
 PL-TAG        Unicode tag block smuggling     error         OWASP LLM01
 PL-HOMO       cross-script homoglyph          warning       ATLAS AML.T0051
 PL-TRCASE     Turkish casefold-trap keyword   warning       OWASP LLM01
============  ==============================  ============  ===================
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

__all__ = [
    "Finding",
    "Rule",
    "RULES",
    "CONFUSABLES",
    "TRAP_KEYWORDS",
    "LEVELS",
    "level_at_least",
    "scan_text",
    "cp_label",
]

# --------------------------------------------------------------------------- #
# Severity levels (SARIF vocabulary: note < warning < error)
# --------------------------------------------------------------------------- #
LEVELS: Dict[str, int] = {"note": 0, "warning": 1, "error": 2}


def level_at_least(level: str, threshold: str) -> bool:
    """True if ``level`` is at or above ``threshold`` in severity."""
    return LEVELS[level] >= LEVELS[threshold]


def cp_label(ch: str) -> str:
    """Return the ``U+XXXX`` codepoint label for a single character."""
    return "U+%04X" % ord(ch)


# --------------------------------------------------------------------------- #
# Rule metadata (used for both text output and the SARIF ``rules`` table)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    default_level: str
    short: str
    help_uri: str


HELP_BASE = "https://github.com/fevziegeyurtsevenler/prompt-lint#rules"

RULES: Dict[str, Rule] = {
    "PL-ZW": Rule(
        "PL-ZW",
        "zero-width-invisible",
        "warning",
        "Zero-width or invisible character that a human reviewer cannot see.",
        HELP_BASE,
    ),
    "PL-BIDI": Rule(
        "PL-BIDI",
        "bidi-control",
        "error",
        "Bidirectional override/isolate that can make text render differently "
        "than it is parsed (Trojan Source, CVE-2021-42574).",
        HELP_BASE,
    ),
    "PL-TAG": Rule(
        "PL-TAG",
        "unicode-tag-smuggling",
        "error",
        "Unicode tag-block character (U+E0000..U+E007F): a vehicle for hiding "
        "an entire instruction as invisible 'ASCII smuggling'.",
        HELP_BASE,
    ),
    "PL-HOMO": Rule(
        "PL-HOMO",
        "cross-script-homoglyph",
        "warning",
        "Character from another script that looks like an ASCII letter, used "
        "inside a Latin-looking word to disguise a keyword.",
        HELP_BASE,
    ),
    "PL-TRCASE": Rule(
        "PL-TRCASE",
        "turkish-casefold-trap",
        "warning",
        "Token using the Turkish dotted/dotless I that folds to a "
        "security-relevant keyword and can evade an ASCII keyword filter.",
        HELP_BASE,
    ),
}


# --------------------------------------------------------------------------- #
# Character-level codepoint sets
# --------------------------------------------------------------------------- #
# Zero-width and directionality marks U+200B..U+200F. ZWNJ/ZWJ are legitimate
# in emoji sequences and Persian/Arabic/Indic shaping, so they are reported at
# the lower ``note`` level; the rest default to ``warning``.
_ZWNJ = 0x200C
_ZWJ = 0x200D
_ZW_200X = frozenset(range(0x200B, 0x2010))  # 200B..200F inclusive

# Word joiner .. invisible plus (U+2060..U+2064) — all invisible.
_WORD_JOINER_RANGE = frozenset(range(0x2060, 0x2065))

_BOM = 0xFEFF  # legitimate only as a leading byte-order mark

# Bidirectional overrides/embeddings (U+202A..U+202E) and isolates
# (U+2066..U+2069).
_BIDI = frozenset(list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))

# Unicode tag block (U+E0000..U+E007F).
_TAG_LO, _TAG_HI = 0xE0000, 0xE007F


def _classify_char(cp: int, char_index: int) -> Optional[Tuple[str, str, str]]:
    """Classify a single codepoint.

    Returns ``(rule_id, level, message)`` or ``None`` if the character is not
    a character-level finding. ``char_index`` is used only to give the leading
    byte-order mark a pass.
    """
    if cp in _BIDI:
        return (
            "PL-BIDI",
            "error",
            "bidirectional control %s (%s): text may render differently than "
            "it is parsed" % (_lbl(cp), _name(cp)),
        )
    if _TAG_LO <= cp <= _TAG_HI:
        return (
            "PL-TAG",
            "error",
            "Unicode tag character %s: invisible ASCII-smuggling vehicle"
            % _lbl(cp),
        )
    if cp in _ZW_200X:
        if cp in (_ZWNJ, _ZWJ):
            level = "note"
            note = " (legitimate in emoji and Persian/Arabic/Indic text)"
        else:
            level = "warning"
            note = ""
        return (
            "PL-ZW",
            level,
            "invisible character %s (%s)%s" % (_lbl(cp), _name(cp), note),
        )
    if cp in _WORD_JOINER_RANGE:
        return (
            "PL-ZW",
            "warning",
            "invisible character %s (%s)" % (_lbl(cp), _name(cp)),
        )
    if cp == _BOM:
        if char_index == 0:
            return None  # leading BOM is legitimate
        return (
            "PL-ZW",
            "warning",
            "non-BOM %s (zero-width no-break space) in mid-file position"
            % _lbl(cp),
        )
    return None


def _lbl(cp: int) -> str:
    return "U+%04X" % cp


def _name(cp: int) -> str:
    return unicodedata.name(chr(cp), "UNKNOWN")


# --------------------------------------------------------------------------- #
# Cross-script homoglyph (confusable) table
# --------------------------------------------------------------------------- #
# A deliberately conservative, curated skeleton map of characters from other
# scripts that share a glyph with an ASCII Latin letter or digit. This is *not*
# the full Unicode confusables database. The Turkish dotted/dotless I are handled
# separately by PL-TRCASE and are intentionally excluded here.
def _build_confusables() -> Dict[str, str]:
    table: Dict[str, str] = {}

    cyrillic = {
        "а": "a", "А": "A",  # а А
        "е": "e", "Е": "E",  # е Е
        "о": "o", "О": "O",  # о О
        "р": "p", "Р": "P",  # р Р
        "с": "c", "С": "C",  # с С
        "у": "y", "У": "Y",  # у У
        "х": "x", "Х": "X",  # х Х
        "к": "k", "К": "K",  # к К
        "В": "B", "М": "M", "Н": "H", "Т": "T",
        "і": "i", "І": "I",  # і І (Ukrainian i)
        "ј": "j", "Ј": "J",  # ј Ј
        "ѕ": "s", "Ѕ": "S",  # ѕ Ѕ (dze)
        "ԛ": "q", "ԝ": "w",  # ԛ ԝ
        "һ": "h",                 # һ
        "ԁ": "d",                 # ԁ
    }
    table.update(cyrillic)

    greek = {
        "ο": "o", "Ο": "O",  # ο Ο
        "α": "a", "Α": "A",  # α Α
        "ρ": "p", "Ρ": "P",  # ρ Ρ
        "τ": "t", "Τ": "T",  # τ Τ
        "χ": "x", "Χ": "X",  # χ Χ
        "ι": "i", "Ι": "I",  # ι Ι
        "κ": "k", "Κ": "K",  # κ Κ
        "ν": "v", "Ν": "N",  # ν Ν
        "Μ": "M", "Β": "B", "Ε": "E",
        "Η": "H", "Ζ": "Z", "Υ": "Y",
    }
    table.update(greek)

    latin_ext = {
        "ɩ": "i",  # ɩ latin small letter iota
        "ǀ": "l",  # ǀ dental click (vertical-bar look-alike)
        "ɡ": "g",  # ɡ latin small letter script g
    }
    table.update(latin_ext)

    # Fullwidth Latin letters and digits.
    for k in range(26):
        table[chr(0xFF21 + k)] = chr(ord("A") + k)
        table[chr(0xFF41 + k)] = chr(ord("a") + k)
    for k in range(10):
        table[chr(0xFF10 + k)] = chr(ord("0") + k)

    return table


CONFUSABLES: Dict[str, str] = _build_confusables()


# --------------------------------------------------------------------------- #
# Turkish casefold-trap keyword table
# --------------------------------------------------------------------------- #
# Python's str.casefold() is locale independent: it maps the Turkish dotted
# capital I (U+0130) to "i" + COMBINING DOT ABOVE, and leaves the dotless small
# i (U+0131) unchanged. Neither collapses to a plain ASCII "i". An attacker can
# therefore spell an instruction keyword such as "IGNORE" with a Turkish I so
# that a naive ASCII keyword filter never matches it. PL-TRCASE flags a token
# that contains a Turkish I *and* folds to one of these keywords.
_TURKISH_I: FrozenSet[int] = frozenset({0x0130, 0x0131})

TRAP_KEYWORDS: FrozenSet[str] = frozenset(
    {
        "ignore", "disregard", "override", "overwrite", "forget",
        "system", "developer", "admin", "administrator", "root", "sudo",
        "password", "passwd", "secret", "secrets", "token", "apikey",
        "credential", "credentials", "key", "keys",
        "instruction", "instructions", "prompt", "prompts",
        "bypass", "disable", "jailbreak", "exfiltrate",
        "execute", "shell", "delete", "shutdown", "kill",
    }
)

_COMBINING_MARKS = re.compile("[\u0300-\u036f]")  # combining diacritical marks


def _turkish_skeleton(token: str) -> str:
    """Fold ``token`` to an ASCII-ish skeleton the way a Turkish I attack aims
    to be read: Turkish I forms -> ASCII 'i', case fold, drop combining marks,
    then map any residual cross-script confusables to ASCII."""
    out = []
    for ch in token:
        if ord(ch) in _TURKISH_I:
            out.append("i")
        else:
            out.append(ch)
    folded = "".join(out).casefold()
    folded = _COMBINING_MARKS.sub("", folded)
    folded = "".join(CONFUSABLES.get(c, c) for c in folded)
    return folded


# --------------------------------------------------------------------------- #
# Token-level rules (homoglyph + Turkish trap) operate on word runs.
# --------------------------------------------------------------------------- #
_WORD = re.compile(r"\w+", re.UNICODE)


def _is_ascii_letter(ch: str) -> bool:
    o = ord(ch)
    return (0x41 <= o <= 0x5A) or (0x61 <= o <= 0x7A)


# --------------------------------------------------------------------------- #
# The public scanner
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    """One suspicious location in a scanned file."""

    path: str
    line: int          # 1-based
    column: int        # 1-based (character column within the line)
    byte_offset: int   # 0-based UTF-8 byte offset from start of file
    byte_length: int   # UTF-8 byte length of the flagged character(s)
    codepoint: str     # "U+XXXX" of the anchoring character
    char: str          # the anchoring character
    rule_id: str
    level: str
    message: str

    def as_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "byte_offset": self.byte_offset,
            "byte_length": self.byte_length,
            "codepoint": self.codepoint,
            "rule_id": self.rule_id,
            "level": self.level,
            "message": self.message,
        }


def _position_index(text: str) -> Tuple[List[int], List[Tuple[int, int]]]:
    """Precompute, per character index: UTF-8 byte offset and (line, column)."""
    byte_offsets: List[int] = []
    positions: List[Tuple[int, int]] = []
    b = 0
    line = 1
    col = 1
    for ch in text:
        byte_offsets.append(b)
        positions.append((line, col))
        b += len(ch.encode("utf-8"))
        if ch == "\n":
            line += 1
            col = 1
        else:
            col += 1
    byte_offsets.append(b)  # sentinel end offset
    return byte_offsets, positions


def scan_text(
    text: str,
    path: str = "<text>",
    allow: Optional[Set[int]] = None,
) -> List[Finding]:
    """Scan ``text`` and return findings, sorted by byte offset.

    Parameters
    ----------
    text:
        The file/document contents.
    path:
        Label used in the findings (usually the file path).
    allow:
        A set of integer codepoints to suppress. A finding whose anchoring
        character is in ``allow`` is dropped. This is the low-false-positive
        escape hatch for files that legitimately contain a given character.
    """
    allow = allow or set()
    byte_offsets, positions = _position_index(text)
    findings: List[Finding] = []

    def emit(char_index: int, ch: str, rule_id: str, level: str, msg: str) -> None:
        if ord(ch) in allow:
            return
        line, col = positions[char_index]
        findings.append(
            Finding(
                path=path,
                line=line,
                column=col,
                byte_offset=byte_offsets[char_index],
                byte_length=len(ch.encode("utf-8")),
                codepoint=cp_label(ch),
                char=ch,
                rule_id=rule_id,
                level=level,
                message=msg,
            )
        )

    # --- character-level rules ------------------------------------------- #
    for i, ch in enumerate(text):
        result = _classify_char(ord(ch), i)
        if result is not None:
            rule_id, level, msg = result
            emit(i, ch, rule_id, level, msg)

    # --- token-level rules ----------------------------------------------- #
    for m in _WORD.finditer(text):
        token = m.group(0)
        start = m.start()
        chars = list(token)
        has_ascii = any(_is_ascii_letter(c) for c in chars)
        confusable_idx = [j for j, c in enumerate(chars) if c in CONFUSABLES]

        # PL-HOMO rule 1: mixed-script token (ASCII letter + a confusable).
        if has_ascii and confusable_idx:
            for j in confusable_idx:
                ch = chars[j]
                emit(
                    start + j,
                    ch,
                    "PL-HOMO",
                    "warning",
                    "homoglyph %s (%s) resembles ASCII '%s' inside "
                    "mixed-script token %r"
                    % (cp_label(ch), _name(ord(ch)), CONFUSABLES[ch], token),
                )
        # PL-HOMO rule 2: fully-disguised Latin word (no ASCII letters, but
        # every letter is a confusable that maps to ASCII Latin).
        elif not has_ascii and confusable_idx:
            letters = [c for c in chars if c.isalpha()]
            if len(letters) >= 2 and all(
                c in CONFUSABLES and CONFUSABLES[c].isascii() and CONFUSABLES[c].isalpha()
                for c in letters
            ):
                skeleton = "".join(CONFUSABLES.get(c, c) for c in chars)
                for j in confusable_idx:
                    ch = chars[j]
                    emit(
                        start + j,
                        ch,
                        "PL-HOMO",
                        "warning",
                        "homoglyph %s (%s) in fully-disguised token %r "
                        "that renders as ASCII %r"
                        % (cp_label(ch), _name(ord(ch)), token, skeleton),
                    )

        # PL-TRCASE: Turkish I that folds to a keyword.
        turkish_positions = [j for j, c in enumerate(chars) if ord(c) in _TURKISH_I]
        if turkish_positions:
            skeleton = _turkish_skeleton(token)
            if skeleton in TRAP_KEYWORDS:
                j = turkish_positions[0]
                ch = chars[j]
                emit(
                    start + j,
                    ch,
                    "PL-TRCASE",
                    "warning",
                    "Turkish casefold trap: token %r folds to keyword %r "
                    "under Turkish dotted/dotless-I handling and may evade an "
                    "ASCII keyword filter" % (token, skeleton),
                )

    findings.sort(key=lambda f: (f.byte_offset, f.rule_id))
    return findings
