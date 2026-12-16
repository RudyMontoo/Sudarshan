"""DT-3, DT-4 and PROP-012's flags — CycloneDX → dependency rows.

The fixtures are hand-written from the published format (see
`tests/fixtures/sbom/README.md`); every assertion here is deliberately about
*behaviour*, so that when a real recorded SBOM replaces them the same tests still apply.
The three places the docs say the obvious reading is wrong are called out in the task
log
§3a and each has a test below.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sudarshan_twin.sbom import (
    DependencyRow,
    SbomParseError,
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
def npm_monorepo() -> dict[str, object]:
    return load("npm-monorepo.cdx.json")


@pytest.fixture
def npm_monorepo_dev() -> dict[str, object]:
    return load("npm-monorepo.dev.cdx.json")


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
    """`PyYAML` in the SBOM becomes `pyyaml` in the row (DT-4, the spec's example)."""
    rows = parse_components(python_basic)
    packages = {r.package for r in rows}
    assert "pyyaml" in packages
    assert "PyYAML" not in packages
    assert "zope-interface" in packages  # '.' collapses per PEP 503


def test_dt4_npm_scoped_purls_are_url_decoded_not_mangled(
    npm_monorepo: dict[str, object],
) -> None:
    """purl encodes the `@` of a scope as `%40`; the row must hold `@babel/core`.

    This is the one that silently poisons the index if it is missed: the row would be
    keyed `%40babel/core` and no advisory would ever match it.
    """
    rows = parse_components(npm_monorepo)
    packages = {r.package for r in rows}
    assert "@babel/core" in packages
    assert not any("%40" in p for p in packages)


def test_dt4_npm_case_is_preserved(npm_monorepo: dict[str, object]) -> None:
    rows = parse_components(npm_monorepo)
    assert "JSONStream" in {r.package for r in rows}


# -------------------------------------------------------------- DT-3, direct vs
# transitive


def test_dt3_transitive_dependencies_are_stored_with_direct_false(
    python_basic: dict[str, object],
) -> None:
    """`urllib3` is in `requests`' `dependsOn`, so it is transitive (DT-3).

    Syft emits **no root edge** (task log §3a.2), so `direct` is derived from the other
    end: a component nothing else depends on is top-level.
    """
    rows = parse_components(python_basic)
    assert by_key(rows, "pypi", "urllib3").direct is False
    assert by_key(rows, "pypi", "requests").direct is True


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


def test_dt3_an_empty_depends_on_list_does_not_make_anything_transitive(
    python_basic: dict[str, object],
) -> None:
    """`urllib3` has its own entry with `dependsOn: []`. That says it has no children,
    not that it has no parents — the parent edge is on `requests`."""
    rows = parse_components(python_basic)
    assert by_key(rows, "pypi", "urllib3").direct is False


# ----------------------------------------------------------------------- DT-3, scope


def test_dt3_a_default_syft_run_is_all_runtime(npm_monorepo: dict[str, object]) -> None:
    """Syft drops dev dependencies by default, so everything present is runtime."""
    rows = parse_components(npm_monorepo)
    assert {r.scope for r in rows} == {"runtime"}


def test_dt3_dev_scope_comes_from_the_difference_between_the_two_runs(
    npm_monorepo: dict[str, object], npm_monorepo_dev: dict[str, object]
) -> None:
    """DT-3's "dev vs runtime when lockfiles say so".

    Syft consumes the lockfile's `dev` flag as a filter and never emits it (task log
    §3a.1), so the fact is recovered as a set difference: present with
    `IncludeDevDependencies`, absent without it ⇒ dev-only.
    """
    rows = parse_sbom(runtime=npm_monorepo, full=npm_monorepo_dev)
    assert by_key(rows, "npm", "eslint").scope == "dev"
    assert by_key(rows, "npm", "espree").scope == "dev"  # the dev-only subtree, too
    assert (
        by_key(rows, "npm", "semver", "services/a/package-lock.json").scope == "runtime"
    )


def test_dt3_the_runtime_set_is_what_lands_when_there_is_no_second_run(
    npm_monorepo: dict[str, object],
) -> None:
    """A caller with one SBOM still gets rows; scope just cannot say `dev`."""
    rows = parse_sbom(runtime=npm_monorepo, full=None)
    assert rows
    assert {r.scope for r in rows} == {"runtime"}


def test_dt3_a_package_only_in_the_default_run_is_impossible_but_not_fatal(
    npm_monorepo: dict[str, object], npm_monorepo_dev: dict[str, object]
) -> None:
    """The full run is a superset by construction. If Syft ever violates that, the row
    must still be kept — dropping a dependency we have evidence for is the worse
    error."""
    original = npm_monorepo_dev["components"]
    assert isinstance(original, list)
    shrunk = dict(npm_monorepo_dev)
    shrunk["components"] = [
        component
        for component in original
        if "semver@6.3.0" not in str(component.get("purl"))
    ]
    rows = parse_sbom(runtime=npm_monorepo, full=shrunk)
    assert (
        by_key(rows, "npm", "semver", "services/b/package-lock.json").scope == "runtime"
    )


# ----------------------------------------------------- PROP-012 · pinned and vendored


def test_missing_lockfile_flags_pinned_false(python_basic: dict[str, object]) -> None:
    """`specs/02-digital-twin.md` §Edge cases: "Lockfile missing → versions from
    manifest
    ranges flagged `pinned=false` (filters treat as 'possibly affected')" (PROP-012)."""
    rows = parse_components(python_basic)
    assert by_key(rows, "pypi", "pyyaml").pinned is False
    assert by_key(rows, "pypi", "requests").pinned is False


def test_a_lockfile_flags_pinned_true(npm_monorepo: dict[str, object]) -> None:
    rows = parse_components(npm_monorepo)
    assert by_key(rows, "npm", "semver", "services/a/package-lock.json").pinned is True


def test_monorepo_vendored_paths_marked_vendored(
    python_basic: dict[str, object], npm_monorepo: dict[str, object]
) -> None:
    """§Edge cases: vendored code under `vendor/`, `third_party/` marked
    `vendored=true`."""
    assert by_key(parse_components(python_basic), "pypi", "six").vendored is True
    assert by_key(parse_components(npm_monorepo), "npm", "left-pad").vendored is True


def test_non_vendored_paths_are_not_marked(python_basic: dict[str, object]) -> None:
    assert by_key(parse_components(python_basic), "pypi", "pyyaml").vendored is False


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
                "properties": [{"name": "syft:location:0:realPath", "value": path}],
            }
        ]
    }
    assert parse_components(sbom)[0].vendored is vendored


# --------------------------------------------------------- the manifest path and rows


def test_same_package_in_two_manifests_gives_two_rows(
    npm_monorepo: dict[str, object],
) -> None:
    """§Edge cases: "Same package in two manifests with different versions → two
    rows"."""
    rows = [r for r in parse_components(npm_monorepo) if r.package == "semver"]
    assert len(rows) == 2
    assert {r.version for r in rows} == {"7.5.4", "6.3.0"}
    assert {r.manifest_path for r in rows} == {
        "services/a/package-lock.json",
        "services/b/package-lock.json",
    }


def test_the_manifest_path_comes_from_real_path_and_is_repo_relative(
    python_basic: dict[str, object],
) -> None:
    """Syft's property is `syft:location:0:realPath`, not `:path` (task log §3a), and it
    is absolute inside the scanned directory — the row stores it repo-relative so it can
    be shown to a human and matched against CODEOWNERS in P1-9."""
    assert by_key(parse_components(python_basic), "pypi", "pyyaml").manifest_path == (
        "requirements.txt"
    )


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
                "properties": [
                    {"name": "syft:location:0:realPath", "value": "/Gemfile.lock"}
                ],
            },
            {
                "bom-ref": "r2",
                "name": "x",
                "version": "1.0",
                "purl": "pkg:pypi/x@1.0",
                "properties": [
                    {"name": "syft:location:0:realPath", "value": "/requirements.txt"}
                ],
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
                "properties": [
                    {"name": "syft:location:0:realPath", "value": "/requirements.txt"}
                ],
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
                "properties": [
                    {"name": "syft:location:0:realPath", "value": "/package-lock.json"}
                ],
            },
            {
                "bom-ref": "r2",
                "name": "semver",
                "version": "6.3.0",
                "purl": "pkg:npm/semver@6.3.0",
                "properties": [
                    {"name": "syft:location:0:realPath", "value": "/package-lock.json"}
                ],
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
