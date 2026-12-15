"""DT-4 — name normalisation. `specs/02-digital-twin.md`.

"PyPI per PEP 503 (`PyYAML` → `pyyaml`); npm names case-sensitive, scoped names kept."

Why this matters more than it looks: `dependency.package` is half of the inverted index
(DT-6, ADR-002). An advisory names a package and the index is asked for it by key, so if
the two sides spell the same package differently the lookup silently returns nothing —
a miss, not an error.
"""

from __future__ import annotations

import pytest
from sudarshan_twin.names import normalise_package

# ----------------------------------------------------------------- DT-4, PyPI (PEP 503)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("PyYAML", "pyyaml"),  # the spec's own example
        ("pyyaml", "pyyaml"),
        ("zope.interface", "zope-interface"),  # '.' is a separator
        ("my_package", "my-package"),  # '_' is a separator
        ("My.Package_Name", "my-package-name"),  # mixed, all collapse
        ("a---b", "a-b"),  # runs collapse to one '-'
        ("a-_.b", "a-b"),  # a run of *different* separators, too
        ("Django", "django"),
    ],
)
def test_dt4_pypi_names_normalise_per_pep503(raw: str, expected: str) -> None:
    assert normalise_package("pypi", raw) == expected


def test_dt4_pep503_is_exactly_the_peps_own_rule() -> None:
    """PEP 503: `re.sub(r"[-_.]+", "-", name).lower()`.

    Written out here so the test fails if the implementation ever drifts into something
    cleverer — a normaliser that is *nearly* PEP 503 is worse than none, because the
    miss
    it causes looks like "no repo uses this package".
    """
    import re

    for raw in ("PyYAML", "zope.interface", "a-_.b", "Flask-SQLAlchemy"):
        assert normalise_package("pypi", raw) == re.sub(r"[-_.]+", "-", raw).lower()


# ------------------------------------------------------------------------- DT-4, npm


@pytest.mark.parametrize(
    "raw",
    [
        "express",
        "JSONStream",  # case-sensitive: npm really has this package
        "@babel/core",  # scoped names kept, slash and all
        "@types/node",
        "left-pad",
        "lodash.merge",  # a '.' in an npm name is part of the name, not a separator
    ],
)
def test_dt4_npm_names_are_kept_verbatim(raw: str) -> None:
    """npm names are case-sensitive and scoped names keep their `@scope/` prefix."""
    assert normalise_package("npm", raw) == raw


def test_dt4_npm_is_not_pep503ed() -> None:
    """The regression this guards: applying PEP 503 to npm breaks two real packages."""
    assert normalise_package("npm", "JSONStream") != "jsonstream"
    assert normalise_package("npm", "lodash.merge") != "lodash-merge"
    assert normalise_package("npm", "@babel/core").startswith("@")


# --------------------------------------------------------------- §Test plan, property


@pytest.mark.parametrize("ecosystem", ["pypi", "npm", "deb", "apk", "maven", "go"])
@pytest.mark.parametrize(
    "raw",
    ["PyYAML", "zope.interface", "@babel/core", "JSONStream", "a-_.b", "already-fine"],
)
def test_dt4_normalisation_is_idempotent(ecosystem: str, raw: str) -> None:
    """`specs/02-digital-twin.md` §Test plan: "normalisation is idempotent".

    The property that matters operationally: rows written by an older snapshot and rows
    written by today's must land on the same key, so normalising a stored name again
    must not move it.
    """
    once = normalise_package(ecosystem, raw)
    assert normalise_package(ecosystem, once) == once


def test_dt4_whitespace_is_stripped_before_anything_else() -> None:
    """A trailing space in a manifest is a typo, not a different package."""
    assert normalise_package("pypi", "  PyYAML \n") == "pyyaml"
    assert normalise_package("npm", " express ") == "express"


def test_dt4_an_unknown_ecosystem_is_refused_rather_than_guessed() -> None:
    """The frozen six are `PackageSubject.ecosystem`; anything else is a bug upstream.

    Refusing is the conservative choice: a silently passed-through name would land in
    the
    index under a key nothing will ever ask for.
    """
    with pytest.raises(ValueError, match="rubygems"):
        normalise_package("rubygems", "rails")


def test_dt4_an_empty_name_is_refused() -> None:
    """An empty key in the inverted index matches everything asked about nothing."""
    with pytest.raises(ValueError, match="empty"):
        normalise_package("pypi", "   ")
