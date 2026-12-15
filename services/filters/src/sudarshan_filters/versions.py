"""FI-2, FI-3 — the only place in Sudarshan where two versions are compared.

ADR-003: use the ecosystem's own rules. `packaging.version.Version` (PEP 440) for
`pypi`, `semver.Version` (SemVer 2.0.0) for `npm`. A string comparison is wrong 30.4%
of the time and calls 202,486 vulnerable cases safe; an integer-tuple parser throws away
pre- and post-release tags and is wrong 343 times per million.

Concentrating every comparison here is deliberate. The rule "never compare versions as
strings" is impossible to audit if parsing is spread across the service, and trivial to
audit if there is exactly one module that imports `packaging` and `semver`.

### The three-valued answer

`Affected` has a third member that FI-2 does not name: `possibly_affected`. It is this
task's representation of spec 02's and FI-3's "possibly affected" (task log §7,
decisions 3 and 7) and of Rudra's standing rule — *when unsure whether a repo is
affected, route it as "possibly affected", never silently drop it.* Three land there:

- a version string neither library can parse (a dist-tag, leaked range syntax, empty);
- an unparseable bound in the advisory itself;
- an **unpinned** dependency, whose stored version is one member of a manifest range.

The last one is an over-approximation rather than a range intersection, because
`semver` 3.2.0 has no range support at all — no `satisfies`, no `^`/`~`/`x`/`||`
(verified against the installed source, task log §3). Whenever the manifest range really
does intersect the advisory, the conservative answer equals the correct one; when it
does not, the cost is one extra `work.judge` item and never a missed repo.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from functools import lru_cache

from packaging.version import InvalidVersion
from packaging.version import Version as PypiVersion
from semver import Version as NpmVersion
from sudarshan_common.models import VersionRange

PYPI = "pypi"
NPM = "npm"

#: The ecosystems ADR-003 gives rules for. `PackageSubject.ecosystem` allows six;
#: `deb`, `apk`, `maven` and `go` have no rules here and must not get a guessed answer.
SUPPORTED_ECOSYSTEMS = frozenset({PYPI, NPM})


class UnsupportedEcosystem(Exception):
    """Asked to compare versions in an ecosystem ADR-003 has no rules for."""


class Affected(StrEnum):
    """Is the installed version inside the advisory's affected ranges?"""

    affected = "affected"
    not_affected = "not_affected"
    #: Undecidable: unparseable input, or a version that came from a manifest range.
    #: Never a synonym for `not_affected` — see the module docstring.
    possibly_affected = "possibly_affected"


class BumpKind(StrEnum):
    """How big a step it is from the installed version to the fixed one (FI-6)."""

    patch = "patch"
    minor = "minor"
    major = "major"


# --------------------------------------------------------------------- parsing

# Parsing dominates the cost of a match (ADR-003 measured 1.6 s per million for the
# cached path), and one event fans out across many repos that often pin the same
# version, so the cache is doing real work rather than decorating.


@lru_cache(maxsize=8192)
def _parse_pypi(text: str) -> PypiVersion | None:
    try:
        return PypiVersion(text)
    except (InvalidVersion, TypeError):
        return None


@lru_cache(maxsize=8192)
def _parse_npm(text: str) -> NpmVersion | None:
    try:
        # `optional_minor_and_patch` because a real `package.json` carries `1.2`, and
        # `semver.Version.parse` rejects it outright without this (checked, log §3).
        # Treating `1.2` as garbage would push a large, perfectly decidable share of
        # npm into the expensive lane.
        return NpmVersion.parse(text, optional_minor_and_patch=True)
    except (ValueError, TypeError):
        return None


def parse_version(ecosystem: str, text: str) -> PypiVersion | NpmVersion | None:
    """Parse with the ecosystem's own rules, or `None` if it cannot be parsed.

    `None` is the signal for "undecidable", never for "zero" or "oldest".

    Public because `matching.py` has to *order* versions too (which fix is smallest,
    which installed version is newest) and must do it through these rules rather than
    growing a second comparison path. Everything it returns is a library object whose
    `<` is the ecosystem's own.
    """
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise UnsupportedEcosystem(
            f"{ecosystem!r} has no version rules "
            f"(ADR-003 covers {sorted(SUPPORTED_ECOSYSTEMS)}); refusing to guess"
        )
    if ecosystem == PYPI:
        return _parse_pypi(text)
    return _parse_npm(text)


# -------------------------------------------------------------------- FI-2, FI-3


def _within(
    installed: PypiVersion | NpmVersion,
    introduced: PypiVersion | NpmVersion | None,
    fixed: PypiVersion | NpmVersion | None,
    last_affected: PypiVersion | NpmVersion | None,
) -> bool:
    """`[introduced, fixed)` or `[introduced, last_affected]`, with open ends allowed.

    `fixed` is exclusive and `last_affected` inclusive — confusing the two puts every
    advisory that uses `last_affected` off by one release.
    """
    if introduced is not None and installed < introduced:  # type: ignore[operator]
        return False
    if fixed is not None and installed >= fixed:  # type: ignore[operator]
        return False
    # `last_affected` is inclusive, so only a *strictly* greater version escapes it.
    return not (
        last_affected is not None and installed > last_affected  # type: ignore[operator]
    )


def is_affected(
    ecosystem: str,
    installed: str,
    ranges: Sequence[VersionRange],
    *,
    pinned: bool = True,
) -> Affected:
    """FI-2/FI-3: is `installed` inside any of `ranges`?

    Raises `UnsupportedEcosystem` rather than answering for `deb`/`apk`/`maven`/`go`.
    Returns `possibly_affected` for anything undecidable; never `not_affected` on
    input that could not be parsed (Rudra's condition 2).
    """
    # Validates the ecosystem even when the answer is foreclosed below, so an
    # unsupported ecosystem is never masked by an unpinned dependency.
    parsed_installed = parse_version(ecosystem, installed)

    if not ranges:
        # Nothing to compare against is not evidence of safety.
        return Affected.possibly_affected

    if not pinned:
        # FI-3, decision 7: the stored version is one member of a manifest range and
        # no npm range engine exists here, so the sound answer is the safe one.
        return Affected.possibly_affected

    if parsed_installed is None:
        return Affected.possibly_affected

    undecidable = False
    for window in ranges:
        bounds: list[PypiVersion | NpmVersion | None] = []
        for text in (window.introduced, window.fixed, window.last_affected):
            if text is None:
                bounds.append(None)
                continue
            parsed = parse_version(ecosystem, text)
            if parsed is None:
                undecidable = True  # a malformed advisory must not clear a repo
                break
            bounds.append(parsed)
        else:
            if _within(parsed_installed, bounds[0], bounds[1], bounds[2]):
                return Affected.affected

    # A hit anywhere already returned; reaching here means no range matched. That is
    # only `not_affected` if every bound in every range actually parsed.
    return Affected.possibly_affected if undecidable else Affected.not_affected


# ------------------------------------------------------------------------- FI-6


def bump_kind(ecosystem: str, installed: str, fixed: str) -> BumpKind | None:
    """How big a step `installed` → `fixed` is, or `None` if it cannot be told.

    `None` routes to `work.judge` (condition 2). Guessing `patch` would send an
    undecidable case down the template path with no human in the loop, which is the
    one failure mode ADR-006's economics assume filters do not have.
    """
    before, after = parse_version(ecosystem, installed), parse_version(ecosystem, fixed)
    if before is None or after is None:
        return None

    if ecosystem == PYPI:
        assert isinstance(before, PypiVersion) and isinstance(after, PypiVersion)
        if before.epoch != after.epoch:
            # An epoch resets the numbering entirely; nothing smaller than "major"
            # honestly describes it.
            return BumpKind.major
        head, tail = before.release, after.release
        if _component(head, 0) != _component(tail, 0):
            return BumpKind.major
        if _component(head, 1) != _component(tail, 1):
            return BumpKind.minor
        return BumpKind.patch

    assert isinstance(before, NpmVersion) and isinstance(after, NpmVersion)
    if before.major != after.major:
        return BumpKind.major
    if before.minor != after.minor:
        return BumpKind.minor
    return BumpKind.patch


def _component(release: tuple[int, ...], index: int) -> int:
    """PEP 440 releases have no fixed length: `1.2` and `1.2.0` are equal, so a
    missing component is 0 rather than an IndexError."""
    return release[index] if index < len(release) else 0
