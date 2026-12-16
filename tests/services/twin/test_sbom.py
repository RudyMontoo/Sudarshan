"""DT-3, DT-4 and PROP-012's flags — CycloneDX → dependency rows.

**The fixtures are recordings of a real `syft` v1.57.2 run** over
`tests/fixtures/repos/*` (P1-7b; how they were produced is in
`tests/fixtures/sbom/README.md`). They replaced hand-written documents that claimed a
property name — `syft:location:0:realPath` — Syft does not emit, which left
`manifest_path` `<unknown>` and `pinned` false for every dependency of every repo for
two tasks, while this file stayed green (`logs/work/2026-12-16_P1-9d.md` §8b defect 2).

That is the rule this file now follows: **anything about Syft's own output is asserted
against a recording.** Cases a recording cannot express — a name Syft would normalise
before we see it, an SBOM shape no fixture repo produces — are built as literal dicts
*inside the test*, where nobody can mistake them for tool output.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from sudarshan_twin.sbom import (
    DependencyRow,
    SbomParseError,
    is_pinned,
    parse_components,
    parse_sbom,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom"


def load(name: str) -> dict[str, object]:
    data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@pytest.fixture
def python_basic() -> dict[str, object]:
    return load("python-basic.cdx.json")


@pytest.fixture
def npm_locked() -> dict[str, object]:
    return load("npm-locked.cdx.json")


@pytest.fixture
def npm_locked_dev() -> dict[str, object]:
    return load("npm-locked.dev.cdx.json")


@pytest.fixture
def npm_monorepo() -> dict[str, object]:
    """The recording that proves a bare `package.json` yields nothing (P1-7b §3a.2)."""
    return load("npm-monorepo.cdx.json")


def location(path: str) -> list[dict[str, str]]:
    """A `properties` list holding the location property Syft really emits.

    One helper rather than the literal repeated in every synthetic case, because that
    literal being wrong in every synthetic case at once is the bug P1-7b exists to fix.
    """
    return [{"name": "syft:location:0:path", "value": path}]


def by_key(
    rows: list[DependencyRow],
    ecosystem: str,
    package: str,
    manifest: str | None = None,
) -> DependencyRow:
    found = [
        r
        for r in rows
        if r.ecosystem == ecosystem
        and r.package == package
        and (manifest is None or r.manifest_path == manifest)
    ]
    assert found, f"no row for {ecosystem}:{package} ({manifest})"
    return found[0]


# ------------------------------------------------------------------ DT-4 on the way in


def test_dt4_pypi_component_names_are_normalised_into_the_row(
    python_basic: dict[str, object],
) -> None:
    """`PyYAML` in the SBOM becomes `pyyaml` in the row (DT-4, the spec's example).

    Recorded note (P1-7b §3a.3): Syft **already** normalises PyPI names, so the
    recording arrives as `pyyaml` and `zope-interface` and does not by itself exercise
    `normalise_package`. The row still has to come out normalised whichever end does it,
    which is what this asserts; `tests/services/twin/test_names.py` is what covers the
    function.
    """
    rows = parse_components(python_basic)
    packages = {r.package for r in rows}
    assert "pyyaml" in packages
    assert "PyYAML" not in packages
    assert "zope-interface" in packages  # '.' collapses per PEP 503


def test_dt4_an_unnormalised_pypi_name_in_a_component_is_normalised() -> None:
    """The case the recording cannot show: a component whose name is *not* already
    PEP 503 form. Synthetic by necessity, so it is built here rather than in a file
    pretending to be Syft output."""
    sbom = {
        "components": [
            {
                "bom-ref": "r",
                "type": "library",
                "name": "PyYAML",
                "version": "5.3.1",
                "purl": "pkg:pypi/PyYAML@5.3.1",
                "properties": location("/requirements.txt"),
            }
        ]
    }

    assert parse_components(sbom)[0].package == "pyyaml"


def test_dt4_npm_scoped_purls_are_url_decoded_not_mangled(
    npm_locked: dict[str, object],
) -> None:
    """purl encodes the `@` of a scope as `%40`; the row must hold `@babel/core`.

    This is the one that silently poisons the index if it is missed: the row would be
    keyed `%40babel/core` and no advisory would ever match it. The recording really does
    carry `pkg:npm/%40babel/core@7.23.0` (P1-7b §3a.4), so this is now tested against
    the encoding Syft emits rather than the one the format documents.
    """
    rows = parse_components(npm_locked)
    packages = {r.package for r in rows}
    assert "@babel/core" in packages
    assert not any("%40" in p for p in packages)


def test_dt4_npm_case_is_preserved() -> None:
    """npm names are case-sensitive (DT-4), unlike PyPI's.

    Synthetic: `JSONStream` can only reach a recording through an installed lockfile
    entry, and `npm-locked`'s lockfile is already carrying the cases that matter.
    """
    sbom = {
        "components": [
            {
                "bom-ref": "r",
                "type": "library",
                "name": "JSONStream",
                "version": "1.3.5",
                "purl": "pkg:npm/JSONStream@1.3.5",
                "properties": location("/package-lock.json"),
            }
        ]
    }

    assert parse_components(sbom)[0].package == "JSONStream"


# -------------------------------------------------------------- DT-3, direct vs
# transitive


def test_dt3_transitive_dependencies_are_stored_with_direct_false(
    npm_locked: dict[str, object],
) -> None:
    """`semver@7.5.4` is in `npm-locked`'s own `dependsOn`, so it is transitive (DT-3).

    Syft emits **no root edge** (P1-7b §3a.4 confirms it against the recording: nothing
    lists the project itself in a `dependsOn`), so `direct` is derived from the other
    end — a component nothing else depends on is top-level.
    """
    rows = parse_components(npm_locked)
    assert by_key(rows, "npm", "semver", "package-lock.json").direct is False
    assert by_key(rows, "npm", "@babel/core").direct is False
    assert by_key(rows, "npm", "left-pad").direct is True


def test_dt3_a_component_in_no_edge_at_all_is_direct(
    python_basic: dict[str, object],
) -> None:
    """`pyyaml` appears in no `dependencies[]` entry — absence of an edge is not
    evidence
    of being transitive, and calling it transitive would hide it from a direct-only
    query.
    """
    rows = parse_components(python_basic)
    assert by_key(rows, "pypi", "pyyaml").direct is True


def test_dt3_an_empty_depends_on_list_does_not_make_anything_transitive() -> None:
    """A component with its own `dependsOn: []` entry says it has no *children*, not
    that it has no parents — the parent edge lives on the other component.

    Synthetic: Syft omitted empty `dependsOn` entries altogether in both recordings, so
    the shape has to be constructed to be tested at all.
    """
    sbom = {
        "components": [
            {
                "bom-ref": "parent",
                "type": "library",
                "name": "requests",
                "version": "2.25.0",
                "purl": "pkg:pypi/requests@2.25.0",
                "properties": location("/requirements.txt"),
            },
            {
                "bom-ref": "child",
                "type": "library",
                "name": "urllib3",
                "version": "1.26.0",
                "purl": "pkg:pypi/urllib3@1.26.0",
                "properties": location("/requirements.txt"),
            },
        ],
        "dependencies": [
            {"ref": "parent", "dependsOn": ["child"]},
            {"ref": "child", "dependsOn": []},
        ],
    }

    rows = parse_components(sbom)

    assert by_key(rows, "pypi", "urllib3").direct is False
    assert by_key(rows, "pypi", "requests").direct is True


# ----------------------------------------------------------------------- DT-3, scope


def test_dt3_a_default_syft_run_is_all_runtime(npm_locked: dict[str, object]) -> None:
    """Syft drops dev dependencies by default, so everything present is runtime."""
    rows = parse_components(npm_locked)
    assert {r.scope for r in rows} == {"runtime"}
    assert "eslint" not in {r.package for r in rows}


def test_dt3_dev_scope_comes_from_the_difference_between_the_two_runs(
    npm_locked: dict[str, object], npm_locked_dev: dict[str, object]
) -> None:
    """DT-3's "dev vs runtime when lockfiles say so".

    Syft consumes the lockfile's `dev` flag as a filter and never emits it, so the fact
    is recovered as a set difference: present with `IncludeDevDependencies`, absent
    without it ⇒ dev-only. **Both sides of that difference are now recordings** (P1-7b
    §3a.4), which is also what verified that `--config <file>` is how the
    `javascript.include-dev-dependencies` key reaches the binary — `syft.py`'s one
    previously unverified detail.
    """
    rows = parse_sbom(runtime=npm_locked, full=npm_locked_dev)
    assert by_key(rows, "npm", "eslint").scope == "dev"
    assert by_key(rows, "npm", "semver", "package-lock.json").scope == "runtime"


def test_dt3_the_runtime_set_is_what_lands_when_there_is_no_second_run(
    npm_locked: dict[str, object],
) -> None:
    """A caller with one SBOM still gets rows; scope just cannot say `dev`."""
    rows = parse_sbom(runtime=npm_locked, full=None)
    assert rows
    assert {r.scope for r in rows} == {"runtime"}


def test_dt3_a_package_only_in_the_default_run_is_impossible_but_not_fatal(
    npm_locked: dict[str, object], npm_locked_dev: dict[str, object]
) -> None:
    """The full run is a superset by construction. If Syft ever violates that, the row
    must still be kept — dropping a dependency we have evidence for is the worse
    error."""
    original = npm_locked_dev["components"]
    assert isinstance(original, list)
    shrunk = dict(npm_locked_dev)
    shrunk["components"] = [
        component
        for component in original
        if "semver@6.3.0" not in str(component.get("purl"))
    ]
    rows = parse_sbom(runtime=npm_locked, full=shrunk)
    assert (
        by_key(rows, "npm", "semver", "vendor/left-pad/package-lock.json").scope
        == "runtime"
    )


# ----------------------------------------------------- PROP-012 · pinned and vendored


def test_missing_lockfile_flags_pinned_false(python_basic: dict[str, object]) -> None:
    """`specs/02-digital-twin.md` §Edge cases: "Lockfile missing → versions from
    manifest
    ranges flagged `pinned=false` (filters treat as 'possibly affected')" (PROP-012)."""
    rows = parse_components(python_basic)
    assert by_key(rows, "pypi", "pyyaml").pinned is False
    assert by_key(rows, "pypi", "requests").pinned is False


def test_p1_7b_a_recorded_lockfile_repo_flags_pinned_true(
    npm_locked: dict[str, object],
) -> None:
    """PROP-012's `pinned`, proven **end to end from real Syft output** — the flag that
    was dead in production until P1-7b.

    `tests/fixtures/repos/npm-locked` carries a real `package-lock.json`, and the
    recording puts every component at `/package-lock.json`. Before the fix the location
    property never matched, so this row came back `manifest_path='<unknown>'` and
    `pinned=False` — which FI-1 reads as "possibly affected" for *every dependency of
    every repo*.
    """
    rows = parse_components(npm_locked)

    assert by_key(rows, "npm", "semver", "package-lock.json").pinned is True
    assert all(row.pinned for row in rows)


def test_monorepo_vendored_paths_marked_vendored(
    npm_locked: dict[str, object],
) -> None:
    """§Edge cases: vendored code under `vendor/`, `third_party/` marked
    `vendored=true` — from the recording's `/vendor/left-pad/package-lock.json`."""
    rows = parse_components(npm_locked)
    assert by_key(rows, "npm", "left-pad").vendored is True
    assert by_key(rows, "npm", "semver", "vendor/left-pad/package-lock.json").vendored


def test_non_vendored_paths_are_not_marked(python_basic: dict[str, object]) -> None:
    assert by_key(parse_components(python_basic), "pypi", "pyyaml").vendored is False


@pytest.mark.parametrize(
    "lockfile",
    [
        "uv.lock",
        "poetry.lock",
        "pdm.lock",
        "Pipfile.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
    ],
)
def test_p1_7b_every_standard_lockfile_name_counts_as_pinned(lockfile: str) -> None:
    """PROP-012: the version in a lockfile is the one the project installs.

    The eight names Rudra listed, one case each, including `Pipfile.lock`, whose
    capital P only matches because `is_pinned` lower-cases the basename. A name missing
    from `LOCKFILE_NAMES` is indistinguishable in production from the bug P1-7b fixed:
    the row simply comes back `pinned=False` and FI-1 over-approximates for ever.
    """
    assert is_pinned(lockfile) is True
    assert is_pinned(f"services/a/{lockfile}") is True


@pytest.mark.parametrize(
    "manifest", ["requirements.txt", "pyproject.toml", "package.json", "go.mod"]
)
def test_p1_7b_a_manifest_without_a_lockfile_is_not_pinned(manifest: str) -> None:
    """The other direction, and the one Rudra pinned explicitly: `pinned` is decided by
    the **file the version was read from**, never by how exact the version looks. A
    `requirements.txt` holding `PyYAML==5.3.1` is still `pinned=False`, because the
    transitive closure behind it is unresolved."""
    assert is_pinned(manifest) is False


def test_p1_7b_pinned_is_true_only_for_the_lockfile_row() -> None:
    """One package in a lockfile *and* in a manifest → two rows, and only the lockfile
    row is pinned (Rudra's card 2).

    This falls out of the frozen primary key — `manifest_path` is part of it, so the two
    readings are different rows and neither flag can overwrite the other. It is asserted
    rather than assumed because the whole of P1-9d defect 2 was `manifest_path`
    collapsing to one value and taking the distinction with it.
    """
    sbom = {
        "components": [
            {
                "bom-ref": "locked",
                "type": "library",
                "name": "semver",
                "version": "7.5.4",
                "purl": "pkg:npm/semver@7.5.4",
                "properties": location("/package-lock.json"),
            },
            {
                "bom-ref": "declared",
                "type": "library",
                "name": "semver",
                "version": "7.5.4",
                "purl": "pkg:npm/semver@7.5.4",
                "properties": location("/package.json"),
            },
        ]
    }

    rows = parse_components(sbom)

    assert {(row.manifest_path, row.pinned) for row in rows} == {
        ("package-lock.json", True),
        ("package.json", False),
    }


# ------------------------------------------------- P1-7b · the path itself is untrusted


@pytest.mark.parametrize(
    "path",
    [
        "/../../etc/passwd",
        "/services/../../../root/.ssh/config",
        "../outside.txt",
        "",
        "/",
    ],
)
def test_p1_7b_a_path_that_escapes_the_repo_is_unknown_not_a_row_key(path: str) -> None:
    """Repo content is untrusted (RULEBOOK §1.2), and `manifest_path` is not inert: it
    becomes part of a primary key and is matched against CODEOWNERS globs (DT-7).

    A `..` segment that survived this function would describe a file outside the
    checkout, so it is refused in favour of the explicit unknown — the dependency is
    still recorded, its location is not invented.
    """
    sbom = {
        "components": [
            {
                "bom-ref": "r",
                "type": "library",
                "name": "x",
                "version": "1.0",
                "purl": "pkg:pypi/x@1.0",
                "properties": location(path),
            }
        ]
    }

    row = parse_components(sbom)[0]

    assert row.manifest_path == "<unknown>"
    assert row.pinned is False
    assert row.vendored is False


def test_p1_7b_a_refused_path_is_logged_not_swallowed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A dependency whose location was dropped must leave a trace: `<unknown>` is also
    what a *renamed property* looks like, and that silence is what let P1-9d's defect
    survive a whole task."""
    sbom = {
        "components": [
            {
                "bom-ref": "r",
                "type": "library",
                "name": "x",
                "version": "1.0",
                "purl": "pkg:pypi/x@1.0",
                "properties": location("/../etc/passwd"),
            }
        ]
    }

    with caplog.at_level(logging.WARNING, logger="sudarshan_twin.sbom"):
        parse_components(sbom)

    assert any("../etc/passwd" in record.getMessage() for record in caplog.records)


@pytest.mark.parametrize(
    ("path", "vendored"),
    [
        ("/vendor/six/setup.py", True),
        ("/third_party/left-pad/package.json", True),
        ("/services/a/vendor/x/package.json", True),  # nested, not only at the root
        ("/vendored_helpers/x.py", False),  # a *prefix* is not a path segment
        ("/my_vendor/x.py", False),
        ("/src/third_party_notice.txt", False),
    ],
)
def test_vendored_matches_path_segments_not_substrings(
    path: str, vendored: bool
) -> None:
    """`vendor` as a substring is not `vendor/` as a directory. The false positive here
    would quietly drop a real dependency out of every match."""
    sbom = {
        "components": [
            {
                "bom-ref": "r1",
                "name": "x",
                "version": "1.0",
                "purl": "pkg:pypi/x@1.0",
                "properties": location(path),
            }
        ]
    }
    assert parse_components(sbom)[0].vendored is vendored


# --------------------------------------------------------- the manifest path and rows


def test_same_package_in_two_manifests_gives_two_rows(
    npm_locked: dict[str, object],
) -> None:
    """§Edge cases: "Same package in two manifests with different versions → two rows".

    Recorded, not asserted from the format: the fixture repo really does hold `semver`
    at two versions in two lockfiles. Before P1-7b both rows collapsed into **one**
    `<unknown>` row, because a key that includes `manifest_path` cannot separate two
    manifests when every manifest path is the same unknown string.
    """
    rows = [r for r in parse_components(npm_locked) if r.package == "semver"]
    assert len(rows) == 2
    assert {r.version for r in rows} == {"7.5.4", "6.3.0"}
    assert {r.manifest_path for r in rows} == {
        "package-lock.json",
        "vendor/left-pad/package-lock.json",
    }


def test_p1_7b_the_manifest_path_comes_from_the_property_syft_emits(
    python_basic: dict[str, object], npm_locked: dict[str, object]
) -> None:
    """**The regression test for P1-9d §8b defect 2.**

    Syft v1.57.2 emits `syft:location:0:path`; `sbom.py` looked for `:realPath`, which
    the hand-written fixtures obligingly spelled, so this assertion passed for two tasks
    while every real snapshot wrote `<unknown>`. Asserted here against recordings, in
    `make check` — `test_integration.py` made the same claim but skips without syft on
    the host, which is why nothing caught it.

    The path is absolute inside the scanned directory; the row stores it repo-relative
    so
    it can be shown to a human and matched against CODEOWNERS globs (DT-7).
    """
    assert by_key(parse_components(python_basic), "pypi", "pyyaml").manifest_path == (
        "requirements.txt"
    )
    assert by_key(parse_components(npm_locked), "npm", "left-pad").manifest_path == (
        "vendor/left-pad/package-lock.json"
    )


@pytest.mark.parametrize(
    "fixture_name",
    ["python-basic.cdx.json", "npm-locked.cdx.json", "npm-locked.dev.cdx.json"],
)
def test_p1_7b_no_recorded_sbom_leaves_a_manifest_path_unknown(
    fixture_name: str,
) -> None:
    """Every component in a recording carries a location, so no row may be `<unknown>`.

    This is the assertion `test_integration.py:74` already made against a live binary.
    Run here over recordings, it is in `make check`, which is the difference between a
    test that catches this class of bug and one that skips.
    """
    rows = parse_components(load(fixture_name))

    assert rows, f"{fixture_name} recorded no components"
    unknown = [row.package for row in rows if row.manifest_path == "<unknown>"]
    assert not unknown, f"{fixture_name}: no location read for {unknown}"


def test_p1_7b_a_bare_package_json_records_no_components(
    npm_monorepo: dict[str, object],
) -> None:
    """Why `npm-locked` exists at all (P1-7b §3a.2).

    `tests/fixtures/repos/npm-monorepo` holds three `package.json` files and no
    lockfile,
    and a Syft v1.57.2 **directory** scan has no `javascript-package-cataloger` — only
    `javascript-lock-cataloger`. So it records as an empty document, and the npm edge
    cases had to move to a fixture repo with a real lockfile. Pinned here so nobody
    re-adds a hand-written npm SBOM on the assumption that manifests alone are enough.
    """
    assert parse_components(npm_monorepo) == []


def test_the_purl_is_kept_verbatim(python_basic: dict[str, object]) -> None:
    """spec 02 §Tables gives `dependency` a `purl` column: the SBOM's own id, unaltered,
    so a row can always be traced back to the component it came from."""
    assert by_key(parse_components(python_basic), "pypi", "pyyaml").purl == (
        "pkg:pypi/pyyaml@5.3.1"
    )


# ------------------------------------------------------------------------ refusals


def test_a_component_with_no_purl_is_refused_not_guessed() -> None:
    """Without a purl there is no ecosystem, and guessing one writes a row under a key
    no advisory will match."""
    sbom = {"components": [{"bom-ref": "r", "name": "x", "version": "1"}]}
    with pytest.raises(SbomParseError, match="purl"):
        parse_components(sbom)


def test_a_purl_in_an_ecosystem_sudarshan_does_not_model_is_skipped() -> None:
    """A RubyGems component in a polyglot repo is not a malformed SBOM; it is simply not
    something Sudarshan can match an advisory against yet. Skipped and counted, which is
    the same choice P1-2 made for out-of-scope OSV ecosystems."""
    sbom = {
        "components": [
            {
                "bom-ref": "r1",
                "name": "rails",
                "version": "7.0",
                "purl": "pkg:gem/rails@7.0",
                "properties": location("/Gemfile.lock"),
            },
            {
                "bom-ref": "r2",
                "name": "x",
                "version": "1.0",
                "purl": "pkg:pypi/x@1.0",
                "properties": location("/requirements.txt"),
            },
        ]
    }
    rows = parse_components(sbom)
    assert [r.package for r in rows] == ["x"]


def test_a_component_with_no_version_is_refused() -> None:
    """`dependency.version` is NOT NULL, and an unversioned dependency cannot be
    compared
    against an advisory's range (ADR-003), so it is not a row."""
    sbom = {
        "components": [
            {
                "bom-ref": "r",
                "name": "x",
                "purl": "pkg:pypi/x",
                "properties": location("/requirements.txt"),
            }
        ]
    }
    with pytest.raises(SbomParseError, match="version"):
        parse_components(sbom)


def test_a_component_with_no_location_still_becomes_a_row() -> None:
    """`manifest_path` is part of the primary key, so it needs *a* value. An SBOM entry
    with no location is real (a binary cataloger finds these), and losing the dependency
    is worse than recording an explicit unknown."""
    sbom = {
        "components": [
            {"bom-ref": "r", "name": "x", "version": "1.0", "purl": "pkg:pypi/x@1.0"}
        ]
    }
    assert parse_components(sbom)[0].manifest_path == "<unknown>"


def test_an_sbom_with_no_components_key_is_an_empty_result_not_a_crash() -> None:
    """A repo with no dependencies at all is a valid repo."""
    assert parse_components({"bomFormat": "CycloneDX"}) == []


def test_two_components_identical_on_the_primary_key_collapse_to_one() -> None:
    """The frozen PK is (repo_id, ecosystem, package, manifest_path) — no version. Two
    versions of one package in ONE manifest therefore cannot both be stored.

    The spec's edge case covers two *manifests* (handled above); this is the npm nested
    case that the frozen key does not model. Rather than let the insert raise half way
    through a snapshot, the parser collapses deterministically — lowest version string
    by
    sort, so the same SBOM always yields the same row — and reports the collision so it
    is counted rather than silent. See the task log §8 Q6.
    """
    sbom = {
        "components": [
            {
                "bom-ref": "r1",
                "name": "semver",
                "version": "7.5.4",
                "purl": "pkg:npm/semver@7.5.4",
                "properties": location("/package-lock.json"),
            },
            {
                "bom-ref": "r2",
                "name": "semver",
                "version": "6.3.0",
                "purl": "pkg:npm/semver@6.3.0",
                "properties": location("/package-lock.json"),
            },
        ]
    }
    rows = parse_components(sbom)
    assert len(rows) == 1
    assert rows[0].version == "6.3.0"


# ---------------------------------------------- P1-9d · `type: "file"` is not a package
# Found by the first real end-to-end snapshot (pallets/itsdangerous, Syft v1.57.2): of
# 90 components, 5 had no purl and all 5 were `"type": "file"` — `uv.lock` and four
# GitHub Actions workflow YAMLs, i.e. the files Syft *read*, not packages it found.
# The refusal above is about a package whose ecosystem is unknowable; a file component
# never was a dependency, so skipping it drops nothing.


def test_p1_9d_a_file_component_without_a_purl_is_skipped_not_refused() -> None:
    sbom = {
        "components": [
            {"bom-ref": "f", "type": "file", "name": "/uv.lock"},
            {
                "bom-ref": "r",
                "type": "library",
                "name": "click",
                "version": "8.1.7",
                "purl": "pkg:pypi/click@8.1.7",
            },
        ]
    }

    rows = parse_components(sbom)

    assert [row.package for row in rows] == ["click"]


def test_p1_9d_a_library_without_a_purl_is_still_refused() -> None:
    """The guardrail stays exactly where it was: a *package* with no ecosystem is a
    malformed SBOM, and writing it under a guessed key would hide a real dependency."""
    sbom = {"components": [{"bom-ref": "r", "type": "library", "name": "x"}]}

    with pytest.raises(SbomParseError, match="purl"):
        parse_components(sbom)


def test_p1_9d_the_real_itsdangerous_sbom_shape_parses() -> None:
    """The five purl-less file components beside one real library, as recorded from the
    failing snapshot."""
    sbom = {
        "components": [
            {"bom-ref": f"f{index}", "type": "file", "name": name}
            for index, name in enumerate(
                [
                    "/.github/workflows/lock.yaml",
                    "/.github/workflows/pre-commit.yaml",
                    "/.github/workflows/publish.yaml",
                    "/.github/workflows/tests.yaml",
                    "/uv.lock",
                ]
            )
        ]
        + [
            {
                "bom-ref": "lib",
                "type": "library",
                "name": "markupsafe",
                "version": "3.0.2",
                "purl": "pkg:pypi/markupsafe@3.0.2",
            }
        ]
    }

    assert [row.package for row in parse_components(sbom)] == ["markupsafe"]
