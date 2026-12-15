"""FI-3 — an unpinned dependency is never dropped and never bumped.

Both tests were asked for by name by Rudra this session. They exist as their own file
rather than as two more cases in `test_versions.py` because they are the executable
form of a standing rule, not of a requirement clause: *when unsure whether a repo is
affected, route it as "possibly affected", never silently drop it.*

"Possibly affected" has no enum member to live in — FI-4's `reachability` is
`proven|not_reachable|unknown` and FI-6's routes are `bump|judge|notice`, both frozen.
Task log §7 decision 3 puts it on the item as `pinned=false` plus a forced `judge`.
These two tests are what make that decision falsifiable: if a later change starts
clearing or bumping unpinned dependencies, they fail.
"""

from __future__ import annotations

from uuid import uuid4

from sudarshan_common.models import EventType, PackageSubject, VersionRange
from sudarshan_filters.matching import match_repo
from sudarshan_filters.route import Route
from sudarshan_filters.versions import Affected

from tests.services.filters._fakes import dependency


def subject(**kw: object) -> PackageSubject:
    return PackageSubject(
        kind="package",
        ecosystem="npm",
        name="left-pad",
        ranges=[VersionRange(introduced="1.0.0", fixed="1.3.0")],
        **kw,  # type: ignore[arg-type]
    )


def test_fi3_an_unpinned_dependency_is_never_dropped() -> None:
    """Rudra's mandated test 1.

    `9.9.9` is plainly outside `[1.0.0, 1.3.0)`. If the version were pinned that would
    be a clean `not_affected` and the repo would rightly disappear. Unpinned, the
    stored `9.9.9` is only one member of whatever range the manifest allows, so
    clearing the repo on it would be a guess — and a guess in the one direction the
    rulebook forbids.
    """
    repo_id = uuid4()
    rows = [
        dependency(
            ecosystem="npm",
            package="left-pad",
            version="9.9.9",
            manifest_path="package.json",
            pinned=False,
        )
    ]

    match = match_repo(
        repo_id=repo_id,
        subject=subject(),
        event_type=EventType.vulnerability,
        dependencies=rows,
        call_sites=[],
    )

    assert match is not None, "an unpinned dependency must never be dropped"
    assert match.affected is Affected.possibly_affected
    assert match.pinned is False


def test_fi3_an_unpinned_dependency_is_never_routed_to_bump() -> None:
    """Rudra's mandated test 2.

    `1.2.0` *is* inside the affected range, so every other signal here points at a
    clean patch bump. It must still route to `judge`: we do not know that `1.2.0` is
    what will actually be installed, and a template that rewrites a range it
    mis-read is a broken build in someone else's repo.
    """
    match = match_repo(
        repo_id=uuid4(),
        subject=subject(),
        event_type=EventType.vulnerability,
        dependencies=[
            dependency(
                ecosystem="npm",
                package="left-pad",
                version="1.2.0",
                manifest_path="package.json",
                pinned=False,
            )
        ],
        call_sites=[],
    )

    assert match is not None
    assert match.route is Route.judge


def test_fi3_the_same_dependency_pinned_does_route_to_bump() -> None:
    """The control for the test above: with `pinned=true` and nothing else changed,
    the identical match is bumpable. Without this, both tests above would still pass
    if `route_for` simply always returned `judge`.
    """
    match = match_repo(
        repo_id=uuid4(),
        subject=subject(),
        event_type=EventType.vulnerability,
        dependencies=[
            dependency(
                ecosystem="npm",
                package="left-pad",
                version="1.2.0",
                manifest_path="package.json",
                pinned=True,
            )
        ],
        call_sites=[],
    )

    assert match is not None
    assert match.affected is Affected.affected
    assert match.route is Route.bump


def test_fi3_an_unparseable_pinned_version_is_also_possibly_affected() -> None:
    """Condition (2) covers more than unpinned ranges: a version the ecosystem's own
    parser rejects is equally undecidable, however firmly the lockfile pinned it."""
    match = match_repo(
        repo_id=uuid4(),
        subject=subject(),
        event_type=EventType.vulnerability,
        dependencies=[
            dependency(
                ecosystem="npm",
                package="left-pad",
                version="latest",
                manifest_path="package.json",
                pinned=True,
            )
        ],
        call_sites=[],
    )

    assert match is not None
    assert match.affected is Affected.possibly_affected
    assert match.route is Route.judge


def test_fi3_a_vendored_copy_is_reported_but_never_bumped() -> None:
    """spec 02 §Edge cases marks `vendor/` and `third_party/` copies `vendored=true`.

    A vendored copy is real affected code, so it must not be dropped — but there is
    no manifest line a template could bump, so it cannot be `work.bump` either.
    """
    match = match_repo(
        repo_id=uuid4(),
        subject=subject(),
        event_type=EventType.vulnerability,
        dependencies=[
            dependency(
                ecosystem="npm",
                package="left-pad",
                version="1.2.0",
                manifest_path="vendor/left-pad/package.json",
                pinned=True,
                vendored=True,
            )
        ],
        call_sites=[],
    )

    assert match is not None
    assert match.route is Route.judge
