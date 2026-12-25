"""CR-2 — a pack that fits: snippets go first, then advisory text, facts never."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

from sudarshan_context.pack import Snippet, marked, one_line, quoted

ADVISORY_CUT: Final = "\n[ADVISORY TEXT CUT]"
CUT: Final = "[CUT]"
MAX_LINE_CHARS: Final = 400


class FactsTooLarge(Exception):
    """Facts alone are over the limit. A person has to look: CR-2 never drops one."""


class TookTooLong(Exception):
    """Out of time. An error: a pack cut short by a clock would look complete."""


class Deadline:
    def __init__(self, seconds: float, now: Callable[[], float]) -> None:
        self._now, self._end, self._seconds = now, now() + seconds, seconds

    def check(self) -> None:
        if self._now() > self._end:
            raise TookTooLong(f"no context pack after {self._seconds:g} seconds")


@dataclass(frozen=True)
class Budget:
    """CR-2: 2,000 to 4,000 tokens of code, 6,000 for everything."""

    total: int = 6_000
    evidence: int = 4_000
    evidence_floor: int = 2_000
    seconds: float = 30.0
    # Of them, for the parser and the secret scanner. What is left over is named.
    parse_seconds: float = 10.0
    scan_seconds: float = 8.0


@dataclass(frozen=True)
class Window:
    """The lines around line `at`. `word` is what must survive if that line is cut."""

    file: str
    at: int
    around: int
    word: str = ""


_PIECE = re.compile(
    r"(?P<word>[A-Z]+(?![a-z])|[A-Z]?[a-z]+)|(?P<digits>[0-9]+)|(?P<space>[ \t]+)"
    r"|(?P<letters>[^\W\d_]+)|(?P<other>.)",
    re.DOTALL,
)
_NOT_LESS = "\u226e"  # becomes `&lt;` and a stroke
_DRAWN_LIKE_LESS = "\u1438\u16b2"  # letters that the Shield turns into `&lt;`


def estimate_tokens(text: str) -> int:
    """An estimate that is meant to be too high: no tokenizer runs here.

    A tokenizer joins common letters and splits nearly everything else, so punctuation
    counts one by one and digits in pairs. `<` and all that looks like it count as the
    `&lt;` that the Shield makes of them. Text without words can still cost more.
    """
    total = 0
    for piece in _PIECE.finditer(text):
        length = piece.end() - piece.start()
        kind = piece.lastgroup
        if kind == "word":
            total += -(-length // (4 if length <= 20 else 2))
        elif kind == "digits":
            total += -(-length // 2)
        elif kind == "space":
            total += 0 if length == 1 else -(-length // 8)
        elif kind == "letters":
            drawn = sum(piece[0].count(char) for char in _DRAWN_LIKE_LESS)
            total += -(-len(piece[0].encode("utf-8")) // 2) + 2 * drawn
        else:
            plain = piece[0].isascii() and piece[0] != "<"
            total += 1 if plain else 6 if piece[0] == _NOT_LESS else 3
    return total


def cut_line(line: str, word: str = "") -> str:
    """At most 400 characters of a line: the part with `word`, or else the start."""
    line = line.rstrip()
    if len(line) <= MAX_LINE_CHARS:
        return line
    at = _where(line, word)
    start = 0 if at + len(word) <= MAX_LINE_CHARS else at - MAX_LINE_CHARS // 4
    part = line[start : start + MAX_LINE_CHARS]
    before = f"{CUT} " if start else ""
    after = f" {CUT}" if start + MAX_LINE_CHARS < len(line) else ""
    return before + part + after


def _where(line: str, word: str) -> int:
    """A call of `word`, or else the whole word, or else its letters."""
    if not word:
        return 0
    whole = rf"(?<![\w$]){re.escape(word)}(?![\w$])"
    found = re.search(rf"{whole}\s?\(", line) or re.search(whole, line)
    return found.start() if found else max(0, line.find(word))


def fit_advisory(text: str, tokens: int) -> str:
    # No character costs less than an eighth of a token, except single spaces between
    # words. Cutting first keeps a huge text from being counted again and again.
    short = text[: 16 * max(0, tokens) + 16]
    if short == text and estimate_tokens(marked(text)) <= tokens:
        return text
    length = bisect_right(
        range(len(short) + 1),
        tokens,
        key=lambda length: estimate_tokens(marked(short[:length] + ADVISORY_CUT)),
    )
    while length and estimate_tokens(marked(short[:length] + ADVISORY_CUT)) > tokens:
        length -= 1
    return short[:length] + ADVISORY_CUT


def _header_cost(file: str) -> int:
    return estimate_tokens(f"--- {quoted(file)}\n")


def _line_cost(number: int, line: str) -> int:
    return estimate_tokens(f"{number}: {one_line(line)}\n")


def fit_snippets(
    windows: Sequence[Window], read: Callable[[str], list[str]], tokens: int
) -> tuple[list[Snippet], int]:
    """The best windows that fit, best first, and what they cost.

    It stops at the first one that does not fit. Going on to smaller ones would keep a
    low-ranked window and drop a higher one, which CR-2 forbids. That last window is
    first made smaller, down to the one line it is about.
    """
    left = tokens
    taken: dict[str, dict[int, int]] = {}  # file -> line -> rank of its window
    words = {(w.file, w.at): w.word for w in reversed(windows)}

    def shown(file: str, number: int) -> str:
        return cut_line(read(file)[number - 1], words.get((file, number), ""))

    for rank, window in enumerate(windows):
        length = len(read(window.file))
        if not 1 <= window.at <= length:
            continue  # nothing to show: the file is gone, or shorter than the twin saw
        have = taken.setdefault(window.file, {})
        around = window.around
        while True:
            first = max(1, window.at - around)
            last = min(length, window.at + around)
            new = [n for n in range(first, last + 1) if n not in have]
            joins = any(n in have for n in range(first - 1, last + 2))
            cost = sum(_line_cost(n, shown(window.file, n)) for n in new)
            cost += 0 if joins else _header_cost(window.file)
            if cost <= left or around == 0:
                break
            around //= 2
        if cost <= left:
            left -= cost
            have.update(dict.fromkeys(new, rank))
        else:
            break
        if around < window.around:
            break

    ranked: list[tuple[int, Snippet]] = []
    for file, have in taken.items():
        run: list[int] = []
        for number in [*sorted(have), 0]:
            if run and number != run[-1] + 1:
                text = "\n".join(shown(file, n) for n in run)
                best = min(have[n] for n in run)
                ranked.append((best, Snippet(file=file, start_line=run[0], text=text)))
                run = []
            run.append(number)
    ranked.sort(key=lambda pair: (pair[0], pair[1].file, pair[1].start_line))
    return [snippet for _, snippet in ranked], tokens - left
