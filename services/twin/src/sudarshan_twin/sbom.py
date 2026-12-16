"""CycloneDX → `dependency` rows (DT-3, DT-4, and PROP-012's two flags).

Every field read here was checked against the published format, not remembered — the
sources and the exact findings are in `logs/work/2026-12-14_P1-7.md` §3. Three of them
contradict the obvious reading of DT-3, and each is the reason for a function below:

1. **Syft does not set CycloneDX's `scope`**, and its `NpmPackageLockEntry` has no `dev`
   field: the lockfile's `dev` flag is *consumed as a filter*
   (`if !a.cfg.IncludeDevDependencies && pkgMeta.Dev { continue }`) and never emitted.
   So
   `parse_sbom` takes **two** SBOMs — the default run and an `IncludeDevDependencies`
   run — and the set difference is the dev label.
2. **The dependency graph has no root edge** ("we only capture package-to-package
   relationships for now"), so `direct` cannot be "what the root dependsOn". It is read
   from the other end: a component in nobody's `dependsOn` list is top-level.
3. **The location property is `syft:location:0:path`** (P1-7b, corrected). P1-7 read
   `:realPath` off `location.go` and wrote it down as fact; v1.57.2 emits `:path` and
   nothing else, so the suffix never matched, every row was written with
   `manifest_path='<unknown>'`, and `pinned` was false for every dependency of every
   repo — found by the first real snapshot (`logs/work/2026-12-16_P1-9d.md` §8b defect
   2) and now recorded in `tests/fixtures/sbom/*.cdx.json`, which are **real `syft`
   output** rather than documents written from the format. `:realPath` is kept as a
   fallback, not as a belief: it costs one tuple entry and covers a rename in either
   direction.

`manifest_path` is also not inert: it becomes part of `dependency`'s primary key and is
matched against CODEOWNERS globs (DT-7), and it arrives from a repo Sudarshan does not
trust, so `manifest_path_of` refuses anything that is not a clean repo-relative path.

CycloneDX's own `scope` enum is `required|optional|excluded`, which is not DT-3's
`runtime|dev` — another reason the scope has to come from the two-run difference rather
than from a field that looks like it should hold it.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from sudarshan_twin.names import normalise_package

logger = logging.getLogger(__name__)

# CycloneDX component type for a file Syft read rather than a package it found.
FILE_COMPONENT = "file"

# `pkg:<type>/...` → `PackageSubject.ecosystem`'s frozen six. purl's type for Go is
# `golang` and for Debian `deb`; anything not in this map (RubyGems, NuGet, Conan, …) is
# a real component in a polyglot repo that Sudarshan cannot yet match an advisory
# against, so it is skipped rather than dead-lettered — the same call P1-2 made for
# out-of-scope OSV ecosystems.
PURL_TYPE_TO_ECOSYSTEM = {
    "pypi": "pypi",
    "npm": "npm",
    "deb": "deb",
    "apk": "apk",
    "maven": "maven",
    "golang": "go",
}

# In precedence order. `:path` is what Syft v1.57.2 actually emits — verified by
# recording the pinned image over every fixture repo (P1-7b §3a), not read off the
# source a second time. `:realPath` never matched anything and is kept only so a rename
# in either direction still finds a location.
LOCATION_PATH_PROPERTY_SUFFIXES = (":path", ":realPath")
LOCATION_PROPERTY_PREFIX = "syft:location:"

# §Edge cases: "vendored code (`vendor/`, `third_party/` marked `vendored=true`)".
# Matched
# as **path segments**: `vendored_helpers/` and `my_vendor/` are not vendor directories,
# and a substring test there would drop a real dependency out of every future match.
VENDOR_DIRECTORIES = frozenset({"vendor", "third_party", "thirdparty", "vendored"})

# A version read from one of these is the resolved version the project actually
# installs,
# so the row is `pinned=true`. Anything else (a `requirements.txt` range, a bare
# `package.json`, a `pyproject.toml`) leaves `pinned=false`, which FI-1 reads as
# "possibly affected" rather than "affected" (PROP-012).
LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pipfile.lock",
        "uv.lock",
        "pdm.lock",
        "conda-lock.yml",
        "gemfile.lock",
        "cargo.lock",
        "go.sum",
        "composer.lock",
    }
)

UNKNOWN_MANIFEST = "<unknown>"


class SbomParseError(Exception):
    """The SBOM is not shaped like the format says it is."""


@dataclass(frozen=True)
class DependencyRow:
    """One row of `dependency` (spec 02 §Tables + PROP-012), before a repo_id is
    attached.

    Frozen because a row is a fact about one snapshot: nothing downstream should be able
    to edit what the SBOM said.
    """

    ecosystem: str
    package: str
    version: str
    manifest_path: str
    direct: bool
    scope: str
    purl: str
    pinned: bool
    vendored: bool

    @property
    def key(self) -> tuple[str, str, str]:
        """The part of `dependency`'s primary key this row decides (the repo is the
        rest)."""
        return (self.ecosystem, self.package, self.manifest_path)


def _components(sbom: object) -> list[dict[str, Any]]:
    if not isinstance(sbom, dict):
        raise SbomParseError(f"an SBOM is a JSON object, got {type(sbom).__name__}")
    raw = sbom.get("components", [])
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise SbomParseError("`components` must be an array")
    out: list[dict[str, Any]] = []
    for component in raw:
        if not isinstance(component, dict):
            raise SbomParseError("each entry of `components` must be an object")
        out.append(component)
    return out


def _location_property(
    component: dict[str, Any], suffixes: Sequence[str]
) -> str | None:
    """The first `syft:location:N:<suffix>` value, trying `suffixes` in order.

    Order is by suffix and not by position in the list: a document carrying both forms
    must resolve to the one Syft is known to emit, whichever it happens to print first.
    """
    properties = component.get("properties")
    if not isinstance(properties, list):
        return None
    for suffix in suffixes:
        for entry in properties:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if (
                isinstance(name, str)
                and name.startswith(LOCATION_PROPERTY_PREFIX)
                and name.endswith(suffix)
            ):
                value = entry.get("value")
                if isinstance(value, str) and value:
                    return value
    return None


def manifest_path_of(component: dict[str, Any]) -> str:
    """Repo-relative path of the file the component was found in.

    Syft scans a directory and reports absolute paths inside it (`/requirements.txt`),
    so the leading slash is stripped: the row is meant to be shown to a human and, in
    P1-9, matched against CODEOWNERS globs, and both want the repo-relative form.

    Anything that is not a clean repo-relative path — empty, or carrying a `..` segment
    that would name a file outside the checkout — is refused in favour of
    `UNKNOWN_MANIFEST` and logged. The dependency is still recorded; only its claimed
    location is dropped, because this path goes into a primary key and into DT-7's glob
    matching and the repo it came from is untrusted.
    """
    raw = _location_property(component, LOCATION_PATH_PROPERTY_SUFFIXES)
    if raw is None:
        # Not an error: a binary or installed-package cataloger legitimately reports
        # components with no file location. `manifest_path` is part of the primary key
        # and so needs *a* value, and an explicit unknown beats losing the dependency.
        return UNKNOWN_MANIFEST

    path = raw.lstrip("/")
    if not path or ".." in path.split("/"):
        logger.warning(
            "ignoring location %r for component %r: not a repo-relative path",
            raw,
            component.get("name", "<unnamed>"),
        )
        return UNKNOWN_MANIFEST
    return path


def is_vendored(manifest_path: str) -> bool:
    """True when any **path segment** is a vendor directory (§Edge cases)."""
    return any(segment in VENDOR_DIRECTORIES for segment in manifest_path.split("/"))


def is_pinned(manifest_path: str) -> bool:
    """True when the version came from a lockfile rather than a manifest range
    (PROP-012)."""
    return manifest_path.rsplit("/", 1)[-1].lower() in LOCKFILE_NAMES


def parse_purl(purl: str) -> tuple[str, str, str] | None:
    """`pkg:npm/%40babel/core@7.23.0` → `("npm", "@babel/core", "7.23.0")`.

    Returns `None` for a purl type Sudarshan does not model, so the caller can skip it.
    Raises `SbomParseError` when the purl itself is malformed.

    The `%40` matters: purl percent-encodes the `@` of an npm scope, and a row keyed
    `%40babel/core` is a row no advisory can ever match — a silent miss, which is the
    failure mode DT-4 exists to prevent.
    """
    if not purl.startswith("pkg:"):
        raise SbomParseError(f"not a purl: {purl!r}")
    body = purl[len("pkg:") :]

    # Qualifiers and subpath are not part of the identity here.
    body = body.split("#", 1)[0].split("?", 1)[0]

    if "/" not in body:
        raise SbomParseError(f"purl has no package name: {purl!r}")
    purl_type, remainder = body.split("/", 1)

    ecosystem = PURL_TYPE_TO_ECOSYSTEM.get(purl_type.lower())
    if ecosystem is None:
        return None

    name, _, version = remainder.rpartition("@")
    if not name:
        # `rpartition` puts everything in the tail when there is no '@' at all.
        raise SbomParseError(f"purl has no version: {purl!r}")

    return ecosystem, unquote(name), unquote(version)


def _depended_on_refs(sbom: dict[str, Any]) -> set[str]:
    """Every `bom-ref` that appears inside some component's `dependsOn` list.

    That set is exactly the transitive dependencies: Syft's graph carries only
    package-to-package edges, so a component outside it is one nothing else pulled in.
    """
    refs: set[str] = set()
    raw = sbom.get("dependencies")
    if not isinstance(raw, list):
        return refs
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        depends_on = entry.get("dependsOn")
        if not isinstance(depends_on, list):
            continue
        for ref in depends_on:
            if isinstance(ref, str):
                refs.add(ref)
    return refs


def parse_components(sbom: object, *, scope: str = "runtime") -> list[DependencyRow]:
    """Rows for one SBOM. `scope` labels every row it produces.

    Rows are returned in a stable order and collapsed on `dependency`'s primary key —
    see `_collapse`.
    """
    if not isinstance(sbom, dict):
        raise SbomParseError(f"an SBOM is a JSON object, got {type(sbom).__name__}")

    transitive = _depended_on_refs(sbom)
    rows: list[DependencyRow] = []

    for component in _components(sbom):
        purl = component.get("purl")
        if not isinstance(purl, str) or not purl:
            name = component.get("name", "<unnamed>")
            if component.get("type") == FILE_COMPONENT:
                # Not a package: CycloneDX `type: "file"` is a file Syft *read*. The
                # first real snapshot (P1-9d, pallets/itsdangerous with Syft v1.57.2)
                # returned five of them — `uv.lock` and four workflow YAMLs — beside 85
                # purl-carrying libraries. Skipping them drops no dependency; the
                # refusal below is for a *package* whose ecosystem is unknowable, which
                # is a different thing and still fails loudly.
                logger.debug("skipping file component %r (not a package)", name)
                continue
            raise SbomParseError(
                f"component {name!r} has no purl; without one there is no ecosystem, "
                "and guessing one writes a row no advisory can match"
            )

        parsed = parse_purl(purl)
        if parsed is None:
            continue  # an ecosystem Sudarshan does not model yet; skipped, not an error
        ecosystem, raw_name, version = parsed

        if not version:
            raise SbomParseError(
                f"component {raw_name!r} has no version in its purl ({purl!r}); "
                "`dependency.version` is NOT NULL and ADR-003 compares it to a range"
            )

        manifest_path = manifest_path_of(component)
        bom_ref = component.get("bom-ref")

        rows.append(
            DependencyRow(
                ecosystem=ecosystem,
                package=normalise_package(ecosystem, raw_name),
                version=version,
                manifest_path=manifest_path,
                direct=not (isinstance(bom_ref, str) and bom_ref in transitive),
                scope=scope,
                purl=purl,
                pinned=is_pinned(manifest_path),
                vendored=is_vendored(manifest_path),
            )
        )

    return _collapse(rows)


def _collapse(rows: list[DependencyRow]) -> list[DependencyRow]:
    """One row per `dependency` primary key, deterministically.

    The frozen key is `(repo_id, ecosystem, package, manifest_path)` — **no version** —
    and spec 02's edge case about two versions is scoped to two *manifests*, which this
    key already separates. What it does not model is two versions of one package in one
    manifest, which npm's nested `node_modules` really does produce.

    Letting that reach the INSERT would abort a whole snapshot on a duplicate key. So it
    collapses here instead, picking the lowest version string by sort: an arbitrary
    rule,
    but a *stable* one, so the same SBOM always produces the same row and a snapshot is
    still idempotent (DT-8). Flagged to Rudra in the P1-7 task log §8 Q6 — the honest
    fix
    is a key that includes the version, and that is a frozen-schema change.
    """
    best: dict[tuple[str, str, str], DependencyRow] = {}
    for row in sorted(rows, key=lambda r: (r.key, r.version)):
        best.setdefault(row.key, row)
    return list(best.values())


def parse_sbom(*, runtime: object, full: object | None = None) -> list[DependencyRow]:
    """DT-3's rows from Syft's two runs.

    `runtime` is a default `syft dir:.` (dev dependencies already filtered out by Syft);
    `full` is the same scan with `IncludeDevDependencies` on. A package present only in
    `full` is dev-only — that difference *is* the label, because Syft emits the flag
    nowhere (§3a.1 of the task log).

    `full=None` is allowed and yields the runtime set alone: callers that only have one
    SBOM still get rows, they just never see `scope="dev"`.
    """
    runtime_rows = parse_components(runtime, scope="runtime")
    if full is None:
        return runtime_rows

    runtime_keys = {row.key for row in runtime_rows}
    dev_rows = [
        row
        for row in parse_components(full, scope="dev")
        if row.key not in runtime_keys
    ]

    # Runtime wins on every shared key. The full run is a superset by construction, so a
    # package missing from it would be a Syft bug — and the runtime row is kept anyway,
    # because dropping a dependency we have evidence for is the worse of the two errors.
    return _collapse(runtime_rows + dev_rows)
