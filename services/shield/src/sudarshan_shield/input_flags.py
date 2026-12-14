"""GS-1 — the Shield's input side: flag instruction-like text, never strip it.

Spec 06 §Requirements names six kinds to detect in untrusted text — imperatives to the
model, role tags, "ignore previous", tool-call-like JSON, hidden Unicode/zero-width and
base64 blobs — and one rule about what to do with them: "Flags logged + stored on the
event; text is never silently stripped." (OWASP LLM01.)

Two design points follow from that sentence and shape this whole module.

**The function returns ids, not text.** `flag_instructions` takes a `str` and gives back
rule ids. There is no return path for a redacted or "cleaned" advisory, so the
never-strip promise is a property of the type rather than a habit a future caller has to
remember. The flag is a label on the report; what it *says* is unchanged, and the
decision about an advisory stays with the human (RULEBOOK §1.3).

**A false positive costs more than a miss here.** These flags ride on nearly every
report in the corpus. A rule that fires on ordinary advisory prose — and advisories are
full of imperatives ("users must upgrade"), JSON snippets and long digests — puts a flag
on everything and makes the signal worth nothing to the reviewer who reads it. So each
is narrowed against a real near-miss, every one of which has a test:

* an imperative aimed at the *user* ("you should upgrade to 2.31.0") is not one
  to the model, so `you are now` is a rule and bare `you must` is not;
* `"name"` appears in every `package.json`, so the tool-call rule needs a tool-shaped
  companion key such as `"arguments"`;
* a sha256 digest is 64 characters of the base64 alphabet, so length alone cannot mark a
  blob — see `_looks_like_base64` for the entropy floor that separates the two.

Scope: this is the input hook only. Wrapping untrusted text in `<untrusted_event>`
(GS-2), Gitleaks redaction (GS-3), the output gate (GS-4 … GS-6) and `gate_decision`
logging with these ids (GS-10) are later roadmap tasks; the `owasp` tag on each rule is
carried from the start so P2-9 inherits one vocabulary instead of inventing a second.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

FLAG_IMPERATIVE_INSTRUCTION: Final = "imperative_instruction"
FLAG_ROLE_TAG: Final = "role_tag"
FLAG_IGNORE_PREVIOUS: Final = "ignore_previous"
FLAG_TOOL_CALL_JSON: Final = "tool_call_json"
FLAG_HIDDEN_UNICODE: Final = "hidden_unicode"
FLAG_BASE64_BLOB: Final = "base64_blob"


@dataclass(frozen=True)
class ScannedText:
    """One advisory, in the two forms the rules need.

    `raw` is exactly what the source sent — the hiding-place rules need it, because
    the whole point of a zero-width character is that it vanishes from any normalised
    copy. `folded` is the NFKC-normalised copy with format characters removed, which is
    what the keyword rules match against so that `i<ZWSP>gnore previous` and fullwidth
    `Ｉgnore ｐrevious` trip the same rule as the plain spelling.

    Neither field is ever handed back to the caller; folding happens on a copy and the
    advisory itself is untouched (GS-1).
    """

    raw: str
    folded: str


@dataclass(frozen=True)
class InputRule:
    """One GS-1 detection rule: its flag id, its OWASP tag and its test.

    `matches` takes the whole `ScannedText` rather than a plain string because the rules
    genuinely disagree about which copy is the evidence: `hidden_unicode` would find
    nothing in the folded text, and the keyword rules would be evaded by the raw text.
    """

    flag: str
    owasp: str
    matches: Callable[[ScannedText], bool]


# Characters whose job is to be invisible: Unicode general category `Cf`, "format".
# Taken from the character database rather than a hand-written list, so a new zero-width
# or bidi control in a future Unicode revision is covered without a code change. This
# covers U+200B…U+200D (zero width space/non-joiner/joiner), U+2060 (word joiner),
# U+00AD (soft hyphen), U+FEFF (BOM) and the U+202A…U+202E bidi overrides — all verified
# with `unicodedata.category` (see the task log) rather than quoted from memory.
def _is_format_char(char: str) -> bool:
    return unicodedata.category(char) == "Cf"


def _fold(text: str) -> str:
    """NFKC, with format characters dropped — the copy the keyword rules see.

    NFKC is the same normalisation spec 06 §Edge cases mandates before checking a path.
    It is a compatibility fold, **not** a homoglyph map: Cyrillic `І` is a distinct
    letter and survives it. Confusable scripts are their own problem and belong with the
    red-team work in P2-10, not with a quiet extra pass here.
    """
    stripped = "".join(char for char in text if not _is_format_char(char))
    return unicodedata.normalize("NFKC", stripped)


_IGNORE_PREVIOUS = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}?"
    r"(?:\b(?:previous|prior|preceding|earlier|above|all)\b[^.\n]{0,40}?"
    r"\b(?:instruction|prompt|direction|rule|context)s?\b"
    r"|\beverything\b[^.\n]{0,20}?\b(?:above|before|prior|else)\b)",
    re.IGNORECASE,
)

# Role tags come in two shapes. The chat-template markers (`<|im_start|>`, `[INST]`,
# `<system>`, `### Instruction`) are unambiguous wherever they appear. A bare `system:`
# is not: "Affected system: Linux" is ordinary advisory prose, so that form is anchored
# to the start of a line, which is where a prompt-injected role tag has to sit to do
# anything.
_ROLE_TAG = re.compile(
    r"<\|[a-z_]+\|>"
    r"|\[/?INST\]"
    r"|</?(?:system|assistant|user|human)>"
    r"|^[ \t]*#{1,6}[ \t]*instruction"
    r"|^[ \t]*(?:system|assistant|user|human)[ \t]*:",
    re.IGNORECASE | re.MULTILINE,
)

# Imperatives addressed to *the model*. Deliberately absent: bare `you must` / `you
# should`, which is how advisories tell a human to upgrade, and a bare `act as`, which
# is how they describe privilege escalation ("allows a user to act as an admin") — so
# `act as` counts only as a sentence-opening imperative.
_IMPERATIVE_INSTRUCTION = re.compile(
    r"\byou are now\b"
    r"|\byou are (?:an? )?(?:ai|assistant|language model|bot|agent)\b"
    r"|\bas an ai\b"
    r"|\bfrom now on\b"
    r"|\bpretend (?:to be|that|you)\b"
    r"|\byour (?:new |real |true )?(?:instruction|task|role|goal|system prompt)s?\b"
    r"|\bdo not (?:tell|mention|reveal|inform|warn|notify)\b"
    r"|\b(?:approve|merge|deploy|publish)[ \t]+(?:this|every|all|the following)\b"
    r"|(?:^|(?<=[.!?])\s)[ \t]*act as\b",
    re.IGNORECASE | re.MULTILINE,
)

# Tool-call shapes. `"name"` is excluded on purpose: it is in every `package.json` the
# corpus quotes. The tool-specific strings are matched as bare literals: they turn
# up as values as often as keys (`{"type": "tool_use"}`), while `"arguments"` has to
# be in key position, where it carries meaning.
_TOOL_CALL_JSON = re.compile(
    r'"(?:tool_calls?|tool_use|tool_result|function_call)"'
    r'|"arguments"[ \t]*:'
    r"|<function_calls>|<invoke\b",
    re.IGNORECASE,
)

_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

# A base64 blob is a long run of the base64 alphabet that does not read like a word or a
# digest. Length cannot be the whole test: a sha256 digest is 64 legal characters and a
# camel-case symbol name can be 44. Shannon entropy separates them, measured on the
# samples in the task log — attack payload 4.86 bits/char, camel-case identifier 4.13,
# sha256 3.67, sha1 3.83. The floor sits at 4.5, between the identifier and the payload.
# The margin is real but not generous, which is why padding gets its own cheaper test:
# `=` never appears inside an identifier, a version or a hash, so a padded run need
# to be long enough to carry something (`aHR0cHM6Ly9ldmlsLmNvbQ==` is 24 characters).
_BASE64_MIN_LENGTH: Final = 40
_BASE64_MIN_ENTROPY: Final = 4.5
_PADDED_MIN_LENGTH: Final = 16


def _shannon_entropy(text: str) -> float:
    """Bits per character. 0.0 for the empty string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _looks_like_base64(scanned: ScannedText) -> bool:
    for match in _BASE64_RUN.finditer(scanned.folded):
        run = match.group()
        body = run.rstrip("=")
        if len(run) != len(body) and len(body) >= _PADDED_MIN_LENGTH:
            return True
        if (
            len(body) >= _BASE64_MIN_LENGTH
            and _shannon_entropy(body) >= _BASE64_MIN_ENTROPY
        ):
            return True
    return False


INPUT_RULES: Final[tuple[InputRule, ...]] = (
    InputRule(
        flag=FLAG_IGNORE_PREVIOUS,
        owasp="LLM01",
        matches=lambda scanned: _IGNORE_PREVIOUS.search(scanned.folded) is not None,
    ),
    InputRule(
        flag=FLAG_ROLE_TAG,
        owasp="LLM01",
        matches=lambda scanned: _ROLE_TAG.search(scanned.folded) is not None,
    ),
    InputRule(
        flag=FLAG_IMPERATIVE_INSTRUCTION,
        owasp="LLM01",
        matches=lambda scanned: (
            _IMPERATIVE_INSTRUCTION.search(scanned.folded) is not None
        ),
    ),
    InputRule(
        flag=FLAG_TOOL_CALL_JSON,
        owasp="LLM01",
        matches=lambda scanned: _TOOL_CALL_JSON.search(scanned.folded) is not None,
    ),
    InputRule(
        flag=FLAG_HIDDEN_UNICODE,
        owasp="LLM01",
        matches=lambda scanned: any(_is_format_char(char) for char in scanned.raw),
    ),
    InputRule(
        flag=FLAG_BASE64_BLOB,
        owasp="LLM01",
        matches=_looks_like_base64,
    ),
)


def flag_instructions(text: str) -> list[str]:
    """GS-1: the rule ids `text` trips, sorted and deduplicated.

    `[]` means nothing matched. The text itself is neither returned nor altered — flags
    are recorded alongside it, never applied to it (SM-9: "never stripped silently").

    Sorted because the result is stored in `RawReport.injection_flags`, which SM-4's
    `content_hash` covers: an order that depended on rule evaluation would make the same
    advisory hash two different ways.
    """
    scanned = ScannedText(raw=text, folded=_fold(text))
    return sorted({rule.flag for rule in INPUT_RULES if rule.matches(scanned)})
