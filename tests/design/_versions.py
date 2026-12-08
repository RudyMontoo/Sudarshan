"""ADR-003 — is this installed version inside the affected range [introduced, fixed)?

Port of `sim/sim3_versions.py`. 1,000,000 random (installed, introduced, fixed)
triples with realistic version shapes: different lengths (1.2 vs 1.2.0), two-digit
parts (1.10 vs 1.9), pre-releases (2.0.0rc1), post-releases (1.4.post1).

Reference = PEP 440 rules via the `packaging` library.

- Option A: compare version strings as text.
- Option B: split on '.' and compare integer tuples (drops pre/post tags).
- Option C: parse once with `packaging.version.Version`, cache, compare.

Caveat carried over from ADR-003: option C **uses** the reference rules, so 0 wrong
is arithmetic, not evidence. The finding this test defends is the size of A's and
B's error — a homemade parser calls real vulnerabilities safe.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from functools import lru_cache

from packaging.version import Version

from tests.design._common import N, Timer

Triple = tuple[str, str, str]


@dataclass(frozen=True)
class OptionResult:
    wrong: int
    missed_vulnerable: int
    seconds: float


@dataclass(frozen=True)
class VersionResult:
    cases: int
    truly_affected: int
    options: dict[str, OptionResult]


def _random_version(rr: random.Random) -> str:
    parts = [rr.choice([0, 1, 2, 3, 9, 10, 11, 12, 20])]
    parts += [rr.randint(0, 15) for _ in range(rr.choice([1, 1, 2, 2, 2, 3]))]
    text = ".".join(map(str, parts))
    roll = rr.random()
    if roll < 0.08:
        text += rr.choice(["rc1", "rc2", "b1", "a1", "a2"])
    elif roll < 0.12:
        text += ".post1"
    return text


def _triples() -> list[Triple]:
    rr = random.Random(3)
    triples: list[Triple] = []
    for _ in range(N):
        a, b = _random_version(rr), _random_version(rr)
        lo, hi = (a, b) if Version(a) <= Version(b) else (b, a)
        triples.append((_random_version(rr), lo, hi))
    return triples


def reference(installed: str, introduced: str, fixed: str) -> bool:
    """PEP 440 truth: `packaging` decides, and nothing here second-guesses it."""
    return Version(introduced) <= Version(installed) < Version(fixed)


def option_a_string_compare(installed: str, introduced: str, fixed: str) -> bool:
    return introduced <= installed < fixed


def _to_tuple(text: str) -> tuple[int, ...]:
    """The homemade parser: integer parts, pre/post tags thrown away."""
    out: list[int] = []
    for part in text.split("."):
        digits = "".join(ch for ch in part if ch.isdigit()) or "0"
        if part.startswith("post"):
            continue
        out.append(int(digits) if part[0].isdigit() else 0)
        if not part.isdigit():
            head = part.split("rc")[0].split("b")[0].split("a")[0]
            out[-1] = int("".join(ch for ch in head if ch.isdigit()) or 0)
    return tuple(out)


def option_b_int_tuples(installed: str, introduced: str, fixed: str) -> bool:
    return _to_tuple(introduced) <= _to_tuple(installed) < _to_tuple(fixed)


@lru_cache(maxsize=200_000)
def _parsed(text: str) -> Version:
    return Version(text)


def option_c_packaging_cached(installed: str, introduced: str, fixed: str) -> bool:
    return _parsed(introduced) <= _parsed(installed) < _parsed(fixed)


def measure_versions() -> VersionResult:
    triples = _triples()
    truth = [reference(*triple) for triple in triples]

    options: dict[str, OptionResult] = {}
    for name, fn in (
        ("A_string_compare", option_a_string_compare),
        ("B_int_tuples", option_b_int_tuples),
        ("C_packaging_cached", option_c_packaging_cached),
    ):
        with Timer() as t:
            got = [fn(*triple) for triple in triples]
        options[name] = OptionResult(
            wrong=sum(g != w for g, w in zip(got, truth, strict=True)),
            # the dangerous direction: vulnerable, but the option said safe
            missed_vulnerable=sum(
                (not g) and w for g, w in zip(got, truth, strict=True)
            ),
            seconds=t.seconds,
        )
    return VersionResult(cases=N, truly_affected=sum(truth), options=options)
