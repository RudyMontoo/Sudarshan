"""FI-2 at design scale — the Phase 1 gate's "1M version-property test".

spec 03 §Test plan and the Phase 1 gate both name this measurement. It lives in
`tests/design/` rather than next to the other Filters tests so that `make test-design`
(`pytest tests/design -m slow -v`) runs it with no change to the Makefile: this
package's `conftest.py` applies the `slow` marker to every test in it, which is why
none is written here.

The fast half of the property testing stays in
`tests/services/filters/test_versions_property.py` and runs inside `make check`:
Hypothesis explores the shape space and *shrinks* a failure to the smallest triple that
reproduces it. This module is the volume. Both are needed — Hypothesis at a million
examples would take hours, and a seeded sweep cannot shrink.
"""

from __future__ import annotations

from functools import cache

from tests.design._common import N
from tests.design._filter_versions import PER_ECOSYSTEM, measure_filter_versions

# One 1M measurement per session, shared by every assertion below, matching
# `test_design.py`'s `cached_*` convention.
cached_filter_versions = cache(measure_filter_versions)


def test_fi2_one_million_triples_agree_with_packaging_and_semver() -> None:
    """spec 03 §Test plan: "agree 100% with `packaging` / `semver`"."""
    result = cached_filter_versions()

    assert result.cases == N
    assert result.disagreements == 0, (
        f"{result.disagreements} of {result.cases} triples disagreed with the "
        "reference libraries — a fast path, cache or string comparison has crept into "
        "the decision path (ADR-003)"
    )


def test_fi2_both_ecosystems_are_measured_not_just_pypi() -> None:
    """ADR-003 decides two rule sets; `sim/sim3_versions.py` only ever exercised one.

    Asserting the split explicitly stops a future refactor from quietly measuring
    500,000 PyPI triples twice and reporting a million.
    """
    result = cached_filter_versions()

    assert result.pypi.cases == PER_ECOSYSTEM
    assert result.npm.cases == PER_ECOSYSTEM
    assert result.pypi.disagreements == 0
    assert result.npm.disagreements == 0


def test_fi2_the_generated_triples_actually_exercise_both_answers() -> None:
    """A sweep where nothing is affected would agree perfectly and prove nothing.

    This is the guard against a generator that drifts into producing only empty or
    only universal ranges — the way a 1M-case test silently stops being a test.
    """
    result = cached_filter_versions()

    for ecosystem in (result.pypi, result.npm):
        assert 0 < ecosystem.truly_affected < ecosystem.cases
        share = ecosystem.truly_affected / ecosystem.cases
        assert 0.01 < share < 0.99, f"degenerate generator: {share:.3%} affected"


def test_fi2_the_filter_never_hedges_on_a_decidable_triple() -> None:
    """Every triple in the sweep is built from versions both libraries parse.

    `possibly_affected` is the correct answer for undecidable input (Rudra's condition
    2 in the P1-10 task log) — and the wrong answer here. Hedging on decidable input is
    the opposite failure to a silent drop: it routes a clean bump into `work.judge`,
    which is LLM spend ADR-006 budgeted away.
    """
    result = cached_filter_versions()

    assert result.hedged == 0, (
        f"{result.hedged} decidable triples came back possibly_affected; the filter is "
        "hedging where the ecosystem's own rules give a definite answer"
    )
