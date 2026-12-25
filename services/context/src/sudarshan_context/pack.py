"""Spec 04 — the `ContextPack`, and the facts from the twin that go into it."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

from pydantic import BaseModel


@dataclass(frozen=True, order=True)
class Installed:
    """One row of the twin's `dependency` table."""

    package: str
    version: str
    manifest_path: str
    direct: bool
    scope: str
    # False: no lock file, so `version` is a guess from a range. It is the default here,
    # because a caller that forgets it must not turn a guess into a fact.
    pinned: bool = False
    vendored: bool = False


@dataclass(frozen=True, order=True)
class Call:
    """One row of the twin's `call_site` table."""

    symbol: str
    file: str
    line: int


class Redacted(Protocol):
    """What a secret scanner gives back. The Shield's `Redaction` has this shape."""

    @property
    def text(self) -> str: ...

    @property
    def withheld(self) -> str | None: ...


@dataclass(frozen=True)
class Scanned:
    """The plainest `Redacted`."""

    text: str
    withheld: str | None = None


class Fact(BaseModel):
    """Exact and never dropped (CR-2). `lines` are the places it lets a model cite."""

    kind: Literal[
        "installed", "not_confirmed", "manifest", "call_site", "ambiguous", "not_read"
    ]
    text: str
    file: str
    lines: list[int]


class Snippet(BaseModel):
    """Consecutive lines of one file. The first one is number `start_line`."""

    file: str
    start_line: int
    text: str


class PastDecision(BaseModel):
    """CR-3's row, without its vector. P2-5 fills these in."""

    event_type: str
    package: str
    outcome: str
    reason: str
    created_at: datetime


class ContextPack(BaseModel):
    """`facts` and `snippets` hold a repo's own text: as untrusted as the advisory."""

    item_id: str
    event_summary: str
    untrusted_event_text: str
    facts: list[Fact]
    snippets: list[Snippet]
    memory: list[PastDecision]
    conventions: str
    token_estimate: int


# Line breaks of every kind, control characters, and marks that change the direction of
# text. In a file name they could write a line of their own, with a number of its own.
_NOT_ON_A_LINE = re.compile(
    r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]"
)


def one_line(text: str) -> str:
    return _NOT_ON_A_LINE.sub(lambda match: f"\\u{ord(match[0]):04x}", text)


_PLAIN = re.compile(r"[\w./@+~$()\[\]-]+", re.ASCII)


def quoted(name: str) -> str:
    """A name from the repo. One with a space, a colon or the like is put in quotes, in
    plain ASCII, so that no file name can go on as a fact of its own."""
    return name if _PLAIN.fullmatch(name) else json.dumps(name)


def marked(advisory: str) -> str:
    """Every line starts with `| `, so none can look like one of ours."""
    lines = advisory.split("\n")
    return "\n".join(f"| {one_line(line.removesuffix(chr(13)))}" for line in lines)


def render(pack: ContextPack, wrap: Callable[[str], str]) -> str:
    """The one place that writes a pack out: the budget counts what is really sent.

    `wrap` is the Shield's `wrap_untrusted`, handed in because this part does not depend
    on the Shield. Its block is the boundary of a section: the text inside cannot close
    it, and our titles stand outside. The marks inside a block are a second line.
    """
    facts = [one_line(line) for fact in pack.facts for line in fact.text.split("\n")]
    code = []
    for snippet in pack.snippets:
        code.append(f"--- {quoted(snippet.file)}")
        for number, line in enumerate(snippet.text.split("\n"), snippet.start_line):
            code.append(f"{number}: {one_line(line)}")
    return "\n".join(
        [
            pack.event_summary,
            "ADVISORY",
            wrap(marked(pack.untrusted_event_text)),
            "FACTS",
            wrap("\n".join(facts)),
            "CODE",
            wrap("\n".join(code)),
        ]
    )
