"""FI-2 §Test plan — the version rules agree with the reference libraries, always.

spec 03 §Test plan: "Hypothesis property tests: 1,000,000 generated `(version, range)`
triples agree 100% with `packaging` / `semver` (port of `sim/sim3_versions.py`)." It is
also named in the Phase 1 gate: "1M version-property test passes."

Two layers, because they catch different things, and they live in two places:

1. **This module — Hypothesis**, fast, inside `make check`. It explores the shape space
   and *shrinks* a failure to the smallest triple that reproduces it, which is the part
   that tells you *why* something broke.
2. **The 1,000,000-triple sweep**, in `tests/design/test_filter_versions.py`, is the
   volume the spec and the Phase 1 gate name. It sits there so `make test-design`
   (`pytest tests/design -m slow -v`) runs it with no Makefile change, and because
   `tests/design/conftest.py` marks that whole package `slow` it cannot leak into
   `make check`. Hypothesis at a million examples would take hours; a seeded sweep
   cannot shrink. Neither replaces the other.

Caveat carried over from ADR-003 and `tests/design/_versions.py`: the reference *is*
`packaging` / `semver`, so agreement is not independent evidence that the rules are
right. What it proves is that **our wrapper never diverges from them** — that no
fast path, cache, normalisation or `str` comparison has crept in between the advisory
and the answer. That is the regression this guards.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from packaging.version import InvalidVersion
from packaging.version import Version as PypiVersion
from semver import Version as NpmVersion
from sudarshan_common.models import VersionRange
from sudarshan_filters.versions import Affected, is_affected

# --------------------------------------------------------------------- references


def pypi_reference(installed: str, introduced: str, fixed: str) -> bool:
    """PEP 440 truth. Nothing here second-guesses `packaging`."""
    return PypiVersion(introduced) <= PypiVersion(installed) < PypiVersion(fixed)


def npm_reference(installed: str, introduced: str, fixed: str) -> bool:
    """SemVer 2.0.0 truth, via `semver`."""
    return (
        NpmVersion.parse(introduced)
        <= NpmVersion.parse(installed)
        < NpmVersion.parse(fixed)
    )


def check(ecosystem: str, installed: str, introduced: str, fixed: str) -> None:
    """One triple: our answer must equal the reference's, exactly."""
    reference = pypi_reference if ecosystem == "pypi" else npm_reference
    expected = reference(installed, introduced, fixed)
    got = is_affected(
        ecosystem, installed, [VersionRange(introduced=introduced, fixed=fixed)]
    )
    assert got is (Affected.affected if expected else Affected.not_affected), (
        f"{ecosystem}: {installed} in [{introduced}, {fixed}) — "
        f"reference says {expected}, we said {got}"
    )


# ---------------------------------------------------- layer 1: Hypothesis (fast)

pypi_versions = st.builds(
    lambda a, b, c, pre: f"{a}.{b}.{c}{pre}",
    st.integers(0, 30),
    st.integers(0, 30),
    st.integers(0, 30),
    st.sampled_from(["", "rc1", "a1", "b2", ".post1", ".dev1"]),
)

npm_versions = st.builds(
    lambda a, b, c, pre: f"{a}.{b}.{c}{pre}",
    st.integers(0, 30),
    st.integers(0, 30),
    st.integers(0, 30),
    st.sampled_from(["", "-rc.1", "-alpha.1", "+build.1"]),
)


@settings(max_examples=2_000, deadline=None)
@given(installed=pypi_versions, introduced=pypi_versions, fixed=pypi_versions)
def test_fi2_pypi_agrees_with_packaging_on_every_generated_triple(
    installed: str, introduced: str, fixed: str
) -> None:
    check("pypi", installed, introduced, fixed)


@settings(max_examples=2_000, deadline=None)
@given(installed=npm_versions, introduced=npm_versions, fixed=npm_versions)
def test_fi2_npm_agrees_with_semver_on_every_generated_triple(
    installed: str, introduced: str, fixed: str
) -> None:
    check("npm", installed, introduced, fixed)


@settings(max_examples=1_000, deadline=None)
@given(installed=st.text(max_size=12), ecosystem=st.sampled_from(["pypi", "npm"]))
def test_fi2_arbitrary_text_never_reads_as_not_affected(
    installed: str, ecosystem: str
) -> None:
    """Rudra's condition (2), as a property rather than a table.

    Whatever a manifest, a dist-tag or a corrupt lockfile puts in the version field,
    the answer is `affected` or `possibly_affected` — never `not_affected`. The one
    outcome that silently drops a repo is unreachable from unparseable input.
    """
    got = is_affected(
        ecosystem, installed, [VersionRange(introduced="1.0.0", fixed="2.0.0")]
    )
    if got is Affected.not_affected:
        # Only legitimate if the reference itself parsed it cleanly and said so.
        try:
            assert not pypi_reference(installed, "1.0.0", "2.0.0")
        except InvalidVersion:  # pragma: no cover - the property is the assertion
            pytest.fail(f"{installed!r} is unparseable yet came back not_affected")
