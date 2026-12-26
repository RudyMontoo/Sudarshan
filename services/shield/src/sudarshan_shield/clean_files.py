"""CR-5 / DT-11 — a whole repo's files without their secrets, in few scans (PROP-027).

`Gitleaks.redact` runs the program once for each text: minutes for thousands of files.
Here many files share one run, which only answers "is there anything in this group?".
Every file of a group with a finding then gets the careful redaction, one by one.

Sharing a run gives up none of the protections in `secret_scan.py`:

* A canary stands before, between and after the files of a group. The group counts as
  clean only when, under every file name, exactly its canaries were reported. So a file
  that Gitleaks skips, or one that swallows the start of the next, is never "clean".
* A group stays inside the first piece Gitleaks reads. A longer file is cut into pieces
  that overlap, so a secret over a few lines is whole in one of them.
* Keys, Kubernetes Secrets and encoded values leave the file out whole.
* The names are scanned too, and a value found in one file is removed from all of them.
* A run that fails raises, and the caller has nothing to store.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from sudarshan_shield.secret_scan import (
    _FILE_NAMES,
    _LEAD,
    TEXTS_IN_A_RUN,
    Gitleaks,
    ScanTooSlow,
    SecretScanFailed,
    TextNotScanned,
    Withheld,
    _is_ignored,
    _new_canary,
    _reason_to_withhold,
    _remove,
    _without_excuses,
)

# A canary and its blank lines come on top; together they stay under `MAX_BYTES`.
_PIECE_BYTES: Final = 45_000

# In characters, of up to 4 bytes. Known limit: a secret that is spread over more than
# this, and is not a key, can be cut in a file longer than one piece.
_OVERLAP: Final = 4_000

# An overlap and one such line fit in a piece. A longer line is minified code or data.
MAX_LINE_BYTES: Final = 20_000

# The shortest value that Gitleaks' generic rule takes. A shorter one can be an everyday
# word, and removing that from a whole repo would ruin its code.
_SHORTEST_SHARED: Final = 10

LeftOut = Withheld | Literal["line-too-long", "not-scanned", "too-slow", "secret-name"]


@dataclass(frozen=True)
class CleanedFiles:
    """The files that may be stored, and why the others may not.

    A file that was left out says nothing about the code: a caller must not read it as
    evidence that something is absent. A name that holds a secret is redacted.
    """

    files: dict[str, str] = field(repr=False)
    left_out: dict[str, LeftOut]


def _size(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _pieces(text: str) -> list[str] | None:
    """`text` in overlapping pieces that end at a line, or None if a line is too long.

    A piece starts with the last `_OVERLAP` characters before the cut, also when that
    is in the middle of a line. An overlap of whole lines can shrink to a blank one.
    """
    pieces: list[str] = []
    lines: list[str] = []
    total = 0
    for line in text.split("\n"):
        size = _size(line) + 1
        if size > MAX_LINE_BYTES + 1:
            return None
        if total + size > _PIECE_BYTES:
            pieces.append("\n".join(lines))
            lines = [pieces[-1][-_OVERLAP:]]
            total = _size(lines[0]) + 1
        lines.append(line)
        total += size
    return [*pieces, "\n".join(lines)]


def _groups(pieces: Mapping[str, list[str]]) -> list[list[tuple[str, str]]]:
    """(file name, piece) pairs, in groups that Gitleaks reads in one go."""
    groups: list[list[tuple[str, str]]] = [[]]
    total = 0
    for name, parts in pieces.items():
        for part in parts:
            size = _size(part) + 50  # the canary and the blank lines around it
            if groups[-1] and total + size > _PIECE_BYTES:
                groups.append([])
                total = 0
            groups[-1].append((name, part))
            total += size
    return [group for group in groups if group]


def _suspects(groups: list[list[tuple[str, str]]], scanner: Gitleaks) -> set[str]:
    """The files of every group that is not proven clean."""
    contents: dict[str, bytes] = {}
    canaries: list[set[str]] = []
    for number, group in enumerate(groups):
        marks = [_new_canary() for _ in range(len(group) + 1)]
        canaries.append(set(marks))
        body = [marks[0]]
        for (_, part), mark in zip(group, marks[1:], strict=True):
            body += [_without_excuses(part), mark]
        content = _LEAD + "\n\n".join(body).encode("utf-8", errors="replace") + b"\n"
        for name in _FILE_NAMES:
            contents[f"{number}/{name}"] = content

    found: dict[str, set[str]] = {file: set() for file in contents}
    for finding in scanner._run_gitleaks(contents):
        if finding.file not in found:
            raise SecretScanFailed("gitleaks reported a file it was not given")
        group = groups[int(finding.file.split("/")[0])]
        # Leaving out what the careful scan ignores for every file of the group: one
        # test password would otherwise send all its neighbours there.
        if not all(_is_ignored(finding, name) for name, _ in group):
            found[finding.file].add(finding.secret)
    return {
        name
        for number, group in enumerate(groups)
        if any(found[f"{number}/{n}"] != canaries[number] for n in _FILE_NAMES)
        for name, _ in group
    }


def _safe_names(
    names: list[str], scanner: Gitleaks, left_out: dict[str, LeftOut]
) -> list[str]:
    """The names without a secret in them. The others go to `left_out`, redacted."""
    if not names:
        return []
    lines = [name.replace("\n", " ") for name in names]
    redacted = scanner._redact_in_pieces("\n".join(lines), "names", _pieces)
    safe = []
    shown = redacted.text.split("\n")
    for name, line, after in zip(names, lines, shown, strict=True):
        if line == after:
            safe.append(name)
        else:
            left_out[after] = "secret-name"
    return safe


class _Timer:
    def __init__(self, seconds: float, now: Callable[[], float]) -> None:
        self._now, self._end = now, now() + seconds

    def in_time(self) -> bool:
        return self._now() <= self._end


def clean_files(
    files: Mapping[str, str],
    scanner: Gitleaks,
    *,
    care_seconds: float = 60.0,
    now: Callable[[], float] = time.monotonic,
) -> CleanedFiles:
    """`files` without secrets. Raises `SecretScanFailed` when the scan itself failed.

    `care_seconds` bounds the careful part, which a repo can make as long as it likes by
    putting something secret-looking in every file. Removing what was found from the
    other files has the same time again.
    """
    left_out: dict[str, LeftOut] = {}
    pieces: dict[str, list[str]] = {}
    for name in _safe_names(list(files), scanner, left_out):
        if reason := _reason_to_withhold(files[name]):
            left_out[name] = reason
        elif (parts := _pieces(files[name])) is None:
            left_out[name] = "line-too-long"
        else:
            pieces[name] = parts

    groups = _groups(pieces)
    suspects: set[str] = set()
    for at in range(0, len(groups), TEXTS_IN_A_RUN):
        suspects |= _suspects(groups[at : at + TEXTS_IN_A_RUN], scanner)

    cleaned = {name: files[name] for name in pieces}
    found: set[str] = set()

    def redact(name: str, timer: _Timer) -> None:
        try:
            redaction = scanner._redact_in_pieces(
                cleaned[name], name, _pieces, in_time=timer.in_time, found=found
            )
        except ScanTooSlow:
            left_out[name] = "too-slow"
        except TextNotScanned:
            left_out[name] = "not-scanned"
        else:
            if redaction.withheld:
                left_out[name] = redaction.withheld
            else:
                cleaned[name] = redaction.text

    timer = _Timer(care_seconds, now)
    for name in pieces:
        if name in suspects:
            redact(name, timer)

    # Beside a telling name a value was recognised as a secret. Elsewhere it may stand
    # alone, where no rule sees it.
    values = {value for value in found if len(value) >= _SHORTEST_SHARED}
    timer = _Timer(care_seconds, now)
    for name in pieces if values else ():
        if name in left_out:
            continue
        if not timer.in_time():
            left_out[name] = "too-slow"
            continue
        text, places = _remove(cleaned[name], values)
        if places:
            cleaned[name] = text
            scanner.counts["context"] += places
            redact(name, timer)

    return CleanedFiles(
        {name: text for name, text in cleaned.items() if name not in left_out}, left_out
    )
