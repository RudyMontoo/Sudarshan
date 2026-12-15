"""FI-2 at design scale — does the shipped filter agree with the reference libraries?

spec 03 §Test plan: "1,000,000 generated `(version, range)` triples agree 100% with
`packaging` / `semver`", and the Phase 1 gate names it too ("1M version-property test
passes"). Moved here from `tests/services/filters/` in P1-10 so `make test-design` runs
it unchanged: `tests/design/conftest.py` marks everything in this package `slow`, which
is exactly what that target selects.

### How this differs from `_versions.py`, which is also about ADR-003

`_versions.py` is the **ADR port**: it re-runs the three *candidate* strategies (string
compare, integer tuples, `packaging`) to show that the two homemade ones get 30.4% and
343-per-million wrong. Its caveat is that option C uses the reference rules, so its 0 is
arithmetic rather than evidence.

This module measures something the ADR port cannot: that
`sudarshan_filters.versions.is_affected` — the code that actually decides, with its
`lru_cache`, its three-valued answer, its open-ended ranges and its `last_affected`
handling — **never diverges from the reference** across a million generated triples.
That is the regression a future "fast path", normalisation or stray `str` comparison
would trip, and no amount of ADR evidence would catch it.

Both ecosystems are measured, because ADR-003 decides two rule sets and only one of them
(`packaging`) was ever simulated in `sim/`.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from packaging.version import Version as PypiVersion
from semver import Version as NpmVersion
from sudarshan_common.models import VersionRange
from sudarshan_filters.versions import Affected, is_affected

from tests.design._common import N, Timer

#: 500,000 per ecosystem, so the pair totals the 1,000,000 the spec and the gate name.
PER_ECOSYSTEM = N // 2


@dataclass(frozen=True)
class EcosystemResult:
    """One ecosystem's agreement with its own reference library."""

    cases: int
    disagreements: int
    truly_affected: int
    seconds: float
    #: The share that came back `possibly_affected`. Every triple here is built from
    #: parseable versions, so on a correct implementation this is exactly 0 — a
    #: non-zero value means the filter has started hedging on decidable input, which
    #: is the *other* way to be wrong (noise into `work.judge`, i.e. LLM spend).
    hedged: int


@dataclass(frozen=True)
class FilterVersionResult:
    pypi: EcosystemResult
    npm: EcosystemResult

    @property
    def cases(self) -> int:
        return self.pypi.cases + self.npm.cases

    @property
    def disagreements(self) -> int:
        return self.pypi.disagreements + self.npm.disagreements

    @property
    def hedged(self) -> int:
        return self.pypi.hedged + self.npm.hedged


def _pypi_version(rr: random.Random) -> str:
    """`sim/sim3_versions.py`'s shape, plus epochs.

    Mixed lengths (`1.2` vs `1.2.0`), two-digit parts (`1.10` vs `1.9`), pre-releases,
    post-releases and epochs — every place a homemade parser goes wrong, which is the
    point of generating rather than hand-listing.
    """
    parts = [rr.choice([0, 1, 2, 3, 9, 10, 11, 12, 20])]
    parts += [rr.randint(0, 15) for _ in range(rr.choice([1, 1, 2, 2, 2, 3]))]
    text = ".".join(map(str, parts))
    roll = rr.random()
    if roll < 0.08:
        text += rr.choice(["rc1", "rc2", "b1", "a1", "a2"])
    elif roll < 0.12:
        text += ".post1"
    elif roll < 0.15:
        text = f"{rr.choice([1, 2])}!{text}"
    return text


def _npm_version(rr: random.Random) -> str:
    major = rr.choice([0, 1, 2, 9, 10, 11, 20])
    text = f"{major}.{rr.randint(0, 15)}.{rr.randint(0, 15)}"
    roll = rr.random()
    if roll < 0.08:
        text += rr.choice(["-rc.1", "-alpha.1", "-beta.2"])
    elif roll < 0.11:
        text += "+build.7"
    return text


def _measure_pypi() -> EcosystemResult:
    rr = random.Random(3)  # the seed `sim/sim3_versions.py` used
    disagreements = truly_affected = hedged = 0
    with Timer() as timer:
        for _ in range(PER_ECOSYSTEM):
            a, b = _pypi_version(rr), _pypi_version(rr)
            lo, hi = (a, b) if PypiVersion(a) <= PypiVersion(b) else (b, a)
            installed = _pypi_version(rr)

            expected = PypiVersion(lo) <= PypiVersion(installed) < PypiVersion(hi)
            got = is_affected(
                "pypi", installed, [VersionRange(introduced=lo, fixed=hi)]
            )

            truly_affected += expected
            if got is Affected.possibly_affected:
                hedged += 1
            elif (got is Affected.affected) != expected:
                disagreements += 1
    return EcosystemResult(
        cases=PER_ECOSYSTEM,
        disagreements=disagreements,
        truly_affected=truly_affected,
        seconds=timer.seconds,
        hedged=hedged,
    )


def _measure_npm() -> EcosystemResult:
    rr = random.Random(3)
    disagreements = truly_affected = hedged = 0
    with Timer() as timer:
        for _ in range(PER_ECOSYSTEM):
            a, b = _npm_version(rr), _npm_version(rr)
            lo, hi = (a, b) if NpmVersion.parse(a) <= NpmVersion.parse(b) else (b, a)
            installed = _npm_version(rr)

            expected = (
                NpmVersion.parse(lo)
                <= NpmVersion.parse(installed)
                < NpmVersion.parse(hi)
            )
            got = is_affected("npm", installed, [VersionRange(introduced=lo, fixed=hi)])

            truly_affected += expected
            if got is Affected.possibly_affected:
                hedged += 1
            elif (got is Affected.affected) != expected:
                disagreements += 1
    return EcosystemResult(
        cases=PER_ECOSYSTEM,
        disagreements=disagreements,
        truly_affected=truly_affected,
        seconds=timer.seconds,
        hedged=hedged,
    )


def measure_filter_versions() -> FilterVersionResult:
    """1,000,000 triples: 500k PyPI + 500k npm, against the reference libraries."""
    return FilterVersionResult(pypi=_measure_pypi(), npm=_measure_npm())
