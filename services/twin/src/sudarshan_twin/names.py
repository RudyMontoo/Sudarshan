"""DT-4 — one spelling per package, so the inverted index can be asked by key.

`specs/02-digital-twin.md` DT-4: "Name normalisation: PyPI per PEP 503 (`PyYAML` →
`pyyaml`); npm names case-sensitive, scoped names kept."

This is small and load-bearing. `dependency.package` is half of the DT-6 inverted index
(ADR-002), and a lookup there is an equality test on a key: if an advisory says `PyYAML`
and the manifest said `pyyaml`, an un-normalised index answers "no repo depends on it".
That failure is invisible — a miss, not an error — which is why normalisation happens
once, on the way in, and why `test_names.py` pins PEP 503's rule character for
character.

`packaging.utils.canonicalize_name` does the PyPI half, but the twin does not depend on
`packaging` (see the P1-7 task log): DT-4 needs *normalisation*, not version comparison,
and PEP 503 states the rule as a single regex. `packaging` arrives in P1-10, where
versions actually get compared and writing the rules by hand would be the mistake.
"""

from __future__ import annotations

import re

# `PackageSubject.ecosystem`'s frozen six (`libs/sudarshan_common/models.py`). The
# twin's
# v1 scope is PyPI + npm, but a Syft SBOM of a real repo also carries Debian, Alpine,
# Maven and Go components, so all six have an answer here rather than an exception.
ECOSYSTEMS = ("pypi", "npm", "deb", "apk", "maven", "go")

# PEP 503, verbatim: "the name should be lowercased with all runs of the characters `.`,
# `-`, or `_` replaced with a single `-`".
PEP_503_SEPARATOR_RUN = re.compile(r"[-_.]+")


def normalise_pypi(name: str) -> str:
    """PEP 503 canonical form. `PyYAML` → `pyyaml`, `zope.interface` →
    `zope-interface`."""
    return PEP_503_SEPARATOR_RUN.sub("-", name).lower()


def normalise_package(ecosystem: str, name: str) -> str:
    """The key `dependency.package` stores for `name` in `ecosystem` (DT-4).

    Idempotent for every ecosystem (`specs/02-digital-twin.md` §Test plan): applying it
    to its own output returns that output, so a name read back out of the table and
    normalised again does not move to a different key.

    Raises `ValueError` for an ecosystem outside the frozen six, or an empty name —
    both are upstream bugs, and both would otherwise write a row under a key that
    nothing
    will ever ask about.
    """
    if ecosystem not in ECOSYSTEMS:
        raise ValueError(
            f"{ecosystem!r} is not one of Sudarshan's ecosystems {ECOSYSTEMS}; "
            "normalising it would put the row under a key no advisory can match"
        )

    stripped = name.strip()
    if not stripped:
        raise ValueError(f"package name is empty (ecosystem {ecosystem!r})")

    if ecosystem == "pypi":
        return normalise_pypi(stripped)

    # npm (and the four ecosystems the twin does not yet extract) keep their name as
    # published. npm names are case-sensitive — `JSONStream` is a real package and
    # `jsonstream` is a different one — and a `.` inside `lodash.merge` is part of the
    # name, not a separator, so PEP 503 applied here would invent packages.
    # Scoped names keep `@scope/` for the same reason: `@types/node` *is* the name.
    return stripped
