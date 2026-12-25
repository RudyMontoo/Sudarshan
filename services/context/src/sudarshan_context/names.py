"""CR-1 — words: which the advisory uses, and where they stand in a file.

The files are a stranger's. Each line is looked at a fixed number of times, and no
pattern has two neighbouring repeats that can match the same characters: that is what
keeps a crafted file from stalling the search.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

WORD = re.compile(r"[\w$]+")
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")


def lines_with(lines: Iterable[str], words: set[str]) -> Mapping[str, list[int]]:
    """Where each word stands, in one pass however many words there are."""
    found: dict[str, list[int]] = {}
    for number, line in enumerate(lines, start=1):
        for word in words.intersection(WORD.findall(line)):
            found.setdefault(word, []).append(number)
    return found


_FENCED = re.compile(r"^[ \t]*```.*?(?:^[ \t]*```|\Z)", re.MULTILINE | re.DOTALL)
# The look behind keeps a word of 300,000 letters from being tried from each of them.
_CALLED = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\(")
_MAX_ADVISORY = 200_000


def code_words(advisory: str) -> set[str]:
    """Names of code in an advisory: in backticks, called, or shaped like code."""
    text = re.sub(r"https?://\S+", " ", advisory[:_MAX_ADVISORY])
    text = re.sub(r"\b(?:CVE|GHSA|CWE|PYSEC)-[\w-]+", " ", text)
    text = _FENCED.sub(" ", text)  # what is fenced is an attack, not the API
    text = text.replace("```", "`")
    marked: set[str] = set()
    for quoted in re.findall(r"`([^`\n]{1,200})`", text):
        marked |= set(_IDENTIFIER.findall(quoted))
    prose = re.sub(r"`[^`\n]*`", " ", text)
    marked |= set(_CALLED.findall(prose))
    shaped = set()
    for word in _IDENTIFIER.findall(prose):
        inner = word.strip("_$")
        if (
            "_" in inner
            or re.search(r"[a-z][A-Z]", inner)
            or re.fullmatch(r"[A-Z]+\d+", inner)
        ):
            shaped.add(word)
    # `set` and `VM` are real functions; in plain prose a short word is an accident.
    return {word for word in marked if len(word) >= 2} | {
        word for word in shaped if len(word) >= 4
    }
