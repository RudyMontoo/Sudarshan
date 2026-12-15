"""FI-2, FI-3 — is this installed version inside the advisory's affected ranges?

ADR-003: the ecosystem's own rules decide, never a string comparison. Every semantic
asserted here was checked against the installed libraries in this task (log §3), not
recalled: `packaging` 26.4 for PyPI (PEP 440) and `semver` 3.2.0 for npm (SemVer 2.0.0).

The three-valued answer is the point. `possibly_affected` is this task's reading of
FI-3's "possibly affected" (task log §7 decision 3) and of Rudra's condition (2): a
version we cannot parse, an ecosystem we have no rules for, or a dependency whose
version came from a manifest range must **never** come back `not_affected`. Being wrong
in that direction drops a repo silently, which is the one outcome the rulebook forbids.
"""

from __future__ import annotations

import pytest
from sudarshan_common.models import VersionRange
from sudarshan_filters.versions import (
    Affected,
    BumpKind,
    UnsupportedEcosystem,
    bump_kind,
    is_affected,
)


def rng(introduced: str | None = None, **kw: str | None) -> VersionRange:
    return VersionRange(introduced=introduced, **kw)


# ------------------------------------------------ FI-2 core, per ecosystem


def test_fi2_pypi_version_inside_the_affected_range_is_affected() -> None:
    assert is_affected("pypi", "5.3", [rng("5.0", fixed="6.0.1")]) is Affected.affected


def test_fi2_pypi_version_above_the_fixed_version_is_not_affected() -> None:
    assert (
        is_affected("pypi", "6.1", [rng("5.0", fixed="6.0.1")]) is Affected.not_affected
    )


def test_fi2_npm_version_inside_the_affected_range_is_affected() -> None:
    assert (
        is_affected("npm", "10.1.2", [rng("10.1.1", fixed="10.1.3")])
        is Affected.affected
    )


def test_fi2_npm_version_above_the_fixed_version_is_not_affected() -> None:
    assert (
        is_affected("npm", "10.1.3", [rng("10.1.1", fixed="10.1.3")])
        is Affected.not_affected
    )


def test_fi2_npm_orders_numerically_not_as_text() -> None:
    """`1.10.0` is newer than `1.9.0`; as text it sorts the other way."""
    assert (
        is_affected("npm", "1.10.0", [rng("1.0.0", fixed="1.9.0")])
        is Affected.not_affected
    )


def test_fi2_pypi_orders_numerically_not_as_text() -> None:
    assert (
        is_affected("pypi", "1.10", [rng("1.0", fixed="1.9")]) is Affected.not_affected
    )


def test_fi2_last_affected_closes_the_range_inclusively() -> None:
    """`fixed` is exclusive; `last_affected` is inclusive. The two must not be
    confused, or every advisory that uses `last_affected` is off by one release."""
    ranges = [rng("1.0", last_affected="1.5")]
    assert is_affected("pypi", "1.5", ranges) is Affected.affected
    assert is_affected("pypi", "1.6", ranges) is Affected.not_affected


def test_fi2_an_open_ended_range_has_no_upper_bound() -> None:
    assert is_affected("pypi", "99.0", [rng("1.0")]) is Affected.affected


def test_fi2_a_range_with_no_introduced_starts_at_the_beginning() -> None:
    assert is_affected("pypi", "0.1", [rng(None, fixed="2.0")]) is Affected.affected


def test_fi2_an_unsupported_ecosystem_refuses_rather_than_guessing() -> None:
    """`PackageSubject.ecosystem` allows six values; ADR-003 gives rules for two.

    Returning an answer for `maven` would be a guess wearing a decision's clothes.
    """
    for ecosystem in ("deb", "apk", "maven", "go"):
        with pytest.raises(UnsupportedEcosystem):
            is_affected(ecosystem, "1.0", [rng("1.0", fixed="2.0")])


def test_fi2_no_decision_is_ever_made_by_string_comparison() -> None:
    """ADR-003's finding, as an executable guard.

    Every triple here is one where text order and real version order disagree, so a
    `str` comparison anywhere in the decision path produces the wrong answer. ADR-003
    measured that mistake at 30.4% wrong and 202,486 vulnerable cases called safe.
    """
    disagreements = [
        # (ecosystem, installed, introduced, fixed, affected under the real rules)
        ("pypi", "1.9", "1.0", "1.10", True),  # text: "1.9" > "1.10"
        ("npm", "1.9.0", "1.0.0", "1.10.0", True),
        ("pypi", "2.0", "1.0", "10.0", True),
        ("npm", "2.0.0", "1.0.0", "10.0.0", True),
    ]
    for ecosystem, installed, introduced, fixed, expected in disagreements:
        got = is_affected(ecosystem, installed, [rng(introduced, fixed=fixed)])
        assert (got is Affected.affected) is expected, (
            f"{ecosystem} {installed} in [{introduced},{fixed}) — a string compare "
            f"would say {introduced <= installed < fixed}"
        )


# ------------------------------------------------------------ spec 03 §Edge cases


def test_fi2_edge_installed_equals_introduced_is_affected() -> None:
    """spec 03 §Edge cases: "Installed == `introduced` (affected)"."""
    assert is_affected("pypi", "5.0", [rng("5.0", fixed="6.0")]) is Affected.affected


def test_fi2_edge_installed_equals_fixed_is_not_affected() -> None:
    """spec 03 §Edge cases: "installed == `fixed` (not affected)"."""
    assert (
        is_affected("pypi", "6.0", [rng("5.0", fixed="6.0")]) is Affected.not_affected
    )


def test_fi2_edge_multiple_ranges_are_a_union() -> None:
    """spec 03 §Edge cases: "Multiple ranges `[1.0,1.2.5) ∪ [2.0,2.1.3)`"."""
    ranges = [rng("1.0", fixed="1.2.5"), rng("2.0", fixed="2.1.3")]
    assert is_affected("pypi", "1.1", ranges) is Affected.affected
    assert is_affected("pypi", "2.0.9", ranges) is Affected.affected
    assert is_affected("pypi", "1.5", ranges) is Affected.not_affected  # the gap
    assert is_affected("pypi", "3.0", ranges) is Affected.not_affected


def test_fi2_edge_pypi_prerelease_sorts_below_its_release() -> None:
    """spec 03 §Edge cases: "Pre-release `2.0.0rc1` against `[1.0, 2.0.0)`".

    Checked, not assumed: `Version('2.0.0rc1') < Version('2.0.0')` is True, so the
    release candidate **is** inside the affected range. Reading it the other way
    would call every pre-release user safe.
    """
    assert (
        is_affected("pypi", "2.0.0rc1", [rng("1.0", fixed="2.0.0")])
        is Affected.affected
    )


def test_fi2_edge_pypi_epoch_outranks_a_larger_looking_release() -> None:
    """spec 03 §Edge cases: "PyPI epoch `1!1.0` vs `2.0`".

    Checked: `Version('1!1.0') > Version('2.0')`. An epoch resets the numbering, so
    `1!1.0` is *newer* than `2.0` and therefore outside a range fixed at `2.0`.
    """
    assert (
        is_affected("pypi", "1!1.0", [rng("1.0", fixed="2.0")]) is Affected.not_affected
    )


def test_fi2_edge_npm_build_metadata_is_ignored_in_comparison() -> None:
    """SemVer 2.0.0: build metadata has no precedence. Checked on `semver` 3.2.0."""
    assert (
        is_affected("npm", "10.1.3+build.7", [rng("10.1.1", fixed="10.1.3")])
        is Affected.not_affected
    )


def test_fi2_edge_npm_prerelease_sorts_below_its_release() -> None:
    assert (
        is_affected("npm", "2.0.0-rc.1", [rng("1.0.0", fixed="2.0.0")])
        is Affected.affected
    )


# ------------------------- condition (2): weird input degrades, never to "not affected"


@pytest.mark.parametrize(
    "installed",
    ["", "   ", "latest", "*", "1.x", "^1.2", "~1.2", "not-a-version", "v-next"],
)
def test_fi2_an_unparseable_installed_version_is_possibly_affected(
    installed: str,
) -> None:
    """Rudra's condition (2): never `not_affected` on input we cannot parse.

    npm dist-tags (`latest`), range syntax that leaked out of a manifest (`^1.2`,
    `1.x`, `*`) and empty strings all land here. Each one raised `InvalidVersion` /
    `ValueError` in the API check (log §3), so there is no honest ordering to apply.
    """
    for ecosystem in ("pypi", "npm"):
        assert (
            is_affected(ecosystem, installed, [rng("1.0.0", fixed="2.0.0")])
            is Affected.possibly_affected
        ), f"{ecosystem} {installed!r}"


@pytest.mark.parametrize("bound", ["", "latest", "^2.0", "not-a-version"])
def test_fi2_an_unparseable_range_bound_is_possibly_affected(bound: str) -> None:
    """A malformed advisory must not silently clear a repo either."""
    assert (
        is_affected("pypi", "1.5", [rng("1.0", fixed=bound)])
        is Affected.possibly_affected
    )


def test_fi2_npm_two_part_version_is_not_mistaken_for_unparseable() -> None:
    """`semver.Version.parse('1.2')` raises unless `optional_minor_and_patch=True`
    (checked, log §3). A `package.json` routinely carries `1.2`, and treating that as
    garbage would push a large, perfectly decidable share of npm into `judge`."""
    assert is_affected("npm", "1.2", [rng("1.0.0", fixed="1.3.0")]) is Affected.affected


def test_fi2_an_advisory_with_no_ranges_at_all_is_possibly_affected() -> None:
    """Nothing to compare against is not evidence of safety."""
    assert is_affected("pypi", "1.0", []) is Affected.possibly_affected


def test_fi3_an_unpinned_dependency_is_possibly_affected_not_decided() -> None:
    """FI-3 + task log §7 decision 7.

    `semver` 3.2.0 cannot satisfy an npm range at all (no `satisfies`, no `^`/`~`/`x`
    support — checked in log §3), so "affected if any allowed version is affected"
    cannot be computed as a range intersection. The sound over-approximation is taken
    instead, uniformly for both ecosystems: an unpinned dependency is possibly
    affected. Never dropped; never silently bumped.
    """
    for ecosystem, installed, introduced, fixed in (
        ("npm", "0.5.2", "0.5.0", "0.5.9"),
        ("npm", "9.9.9", "0.5.0", "0.5.9"),  # outside, yet still not cleared
        ("pypi", "5.3", "5.0", "6.0"),
        ("pypi", "9.9", "5.0", "6.0"),
    ):
        assert (
            is_affected(
                ecosystem, installed, [rng(introduced, fixed=fixed)], pinned=False
            )
            is Affected.possibly_affected
        )


def test_fi2_edge_npm_caret_zero_major_resolves_safely_rather_than_numerically() -> (
    None
):
    """spec 03 §Edge cases: "npm `^0.x` caret semantics".

    `^0.5.2` allows `>=0.5.2 <0.6.0` under node-semver's zero-major rule, which
    `semver` 3.2.0 cannot evaluate. Per decision 7 the caret therefore arrives as an
    unpinned dependency and resolves to `possibly_affected` — the safe reading — which
    is what this asserts. It is deliberately *not* a caret computation.
    """
    assert (
        is_affected("npm", "^0.5.2", [rng("0.5.0", fixed="0.6.0")], pinned=False)
        is Affected.possibly_affected
    )


# ----------------------------------------------------------------------- FI-6 bump kind


def test_fi6_bump_kind_classifies_patch_minor_and_major() -> None:
    assert bump_kind("pypi", "1.2.3", "1.2.4") is BumpKind.patch
    assert bump_kind("pypi", "1.2.3", "1.3.0") is BumpKind.minor
    assert bump_kind("pypi", "1.2.3", "2.0.0") is BumpKind.major
    assert bump_kind("npm", "1.2.3", "1.2.4") is BumpKind.patch
    assert bump_kind("npm", "1.2.3", "1.3.0") is BumpKind.minor
    assert bump_kind("npm", "1.2.3", "2.0.0") is BumpKind.major


def test_fi6_a_pypi_epoch_change_is_a_major_bump() -> None:
    """`1!1.0` is a renumbering; nothing smaller than "major" describes it."""
    assert bump_kind("pypi", "2.0", "1!1.0") is BumpKind.major


@pytest.mark.parametrize("installed,fixed", [("", "1.0.0"), ("1.0.0", "latest")])
def test_fi6_an_unparseable_bump_is_unknown_not_a_patch(
    installed: str, fixed: str
) -> None:
    """Condition (2) again: `None` means "cannot tell", which routes to `judge`.

    Guessing `patch` here would send an undecidable case down the no-LLM template
    path, which is exactly the kind of silent wrong answer ADR-006 relies on filters
    not producing.
    """
    assert bump_kind("pypi", installed, fixed) is None
