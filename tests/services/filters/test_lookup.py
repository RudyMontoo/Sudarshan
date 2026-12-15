"""FI-1, FI-7 — which repos does this event touch, and one item per (event, repo).

FI-1: "Lookup by event type: package → `dependency` index; domain → `external_ref`;
vendor → `vendor_use`; region/jurisdiction → `infra_fact` + `repo.residency` (v2/v3)."

Only the package branch is in v1 (task log §7 decision 6): the other three read tables
spec 02 marks v2 (DT-10, Phase 5), and v1's two event types — `vulnerability` and
`malicious_package` — are both `PackageSubject`. A v2/v3 subject arriving now can only
mean a collector shipped ahead of its phase, so it refuses loudly instead of being
dropped or parked on a `work.notice` topic no v1 consumer reads.

The lookup itself is ADR-002: an index read keyed on `(ecosystem, package)`, never a
scan over repos. ADR-002 measured the difference at 0.29 µs vs 1.0 ms per event.
"""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest
from sudarshan_common.models import (
    DomainSubject,
    EventType,
    RegulationSubject,
    SanctionsSubject,
    VendorSubject,
    VersionRange,
)
from sudarshan_filters.lookup import SubjectNotSupportedInV1, affected_repos
from sudarshan_filters.route import Route
from sudarshan_filters.rows import Dependency

from tests.services.filters._fakes import dependency, package_subject


class FakeIndex:
    """The twin's `dependency` index, structurally (`DependencyLookup`).

    Records its lookups so a test can prove the index was used rather than a scan.
    """

    def __init__(self, rows: dict[tuple[str, str], list[UUID]] | None = None) -> None:
        self._rows = rows or {}
        self.lookups: list[tuple[str, str]] = []

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        self.lookups.append((ecosystem, package))
        return list(self._rows.get((ecosystem, package), []))

    def dependencies_for(self, repo_id: UUID) -> list[Dependency]:
        return []


# ---------------------------------------------------------------- FI-1 package branch


def test_fi1_a_package_event_is_looked_up_in_the_dependency_index() -> None:
    repo_id = uuid4()
    index = FakeIndex({("pypi", "pyyaml"): [repo_id]})

    found = affected_repos(package_subject(ecosystem="pypi", name="pyyaml"), index)

    assert found == [repo_id]
    assert index.lookups == [("pypi", "pyyaml")], (
        "ADR-002: exactly one index read, keyed on (ecosystem, package)"
    )


def test_fi1_an_event_touching_no_repo_yields_nothing() -> None:
    """ADR-006's economics depend on this being the common case — most advisories name
    a package nobody here depends on, and they must stop at the index."""
    index = FakeIndex({})
    assert affected_repos(package_subject(name="nobody-uses-this"), index) == []


def test_fi1_the_lookup_is_keyed_on_ecosystem_as_well_as_name() -> None:
    """`pypi/requests` and `npm/requests` are different packages that share a name."""
    pypi_repo, npm_repo = uuid4(), uuid4()
    index = FakeIndex(
        {("pypi", "requests"): [pypi_repo], ("npm", "requests"): [npm_repo]}
    )

    assert affected_repos(package_subject(ecosystem="npm", name="requests"), index) == [
        npm_repo
    ]


# ------------------------------------------------------- FI-1 v2/v3 branches refuse


@pytest.mark.parametrize(
    "subject",
    [
        DomainSubject(kind="domain", domain="cdn.polyfill.io", change="content"),
        VendorSubject(
            kind="vendor",
            vendor="crowdstrike",
            services=["falcon-sensor"],
            status="outage",
        ),
        SanctionsSubject(kind="sanctions", list_name="SDN", entities=["x"], regions=[]),
    ],
)
def test_fi1_a_non_package_subject_refuses_loudly_in_v1(subject: object) -> None:
    """`external_ref`, `vendor_use` and `infra_fact` do not exist until Phase 5.

    Refusing is the honest answer: silently returning `[]` would read as "no repo is
    affected", which for a polyfill.io-style takeover is the most expensive possible
    wrong answer.
    """
    with pytest.raises(SubjectNotSupportedInV1):
        affected_repos(subject, FakeIndex())  # type: ignore[arg-type]


def test_fi1_a_regulation_subject_refuses_loudly_in_v1() -> None:
    from datetime import date

    subject = RegulationSubject(
        kind="regulation",
        jurisdiction="EU",
        instrument="CRA",
        obligations=[],
        effective_from=date(2026, 9, 11),
    )
    with pytest.raises(SubjectNotSupportedInV1):
        affected_repos(subject, FakeIndex())


# ------------------------------------------------------------------ FI-7 grouping


def test_fi7_one_item_per_event_repo_lists_every_affected_manifest() -> None:
    """FI-7: "Group per `(event, repo)`: one item lists all affected manifests."

    spec 02 §Edge cases allows the same package at different versions in two
    manifests ("Same package in two manifests with different versions → two rows"), so
    a monorepo legitimately produces several affected rows for one event. Emitting one
    work item each would open several PRs against one repo for one advisory.
    """
    from sudarshan_filters.matching import match_repo

    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(ranges=[VersionRange(introduced="5.0", fixed="6.0.1")]),
        event_type=EventType.vulnerability,
        dependencies=[
            dependency(manifest_path="requirements.txt", version="5.3"),
            dependency(manifest_path="svc/api/requirements.txt", version="5.4"),
            dependency(manifest_path="svc/web/requirements.txt", version="6.1"),  # safe
        ],
        call_sites=[],
    )

    assert match is not None
    assert match.manifests == ("requirements.txt", "svc/api/requirements.txt")
    assert match.installed == ("5.3", "5.4")
    assert "svc/web/requirements.txt" not in match.manifests


def test_fi7_a_repo_whose_every_manifest_is_safe_produces_no_item() -> None:
    """The index finds the repo because it depends on the package; the version rules
    then clear it. That is a hit that must *not* become a work item."""
    from sudarshan_filters.matching import match_repo

    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(ranges=[VersionRange(introduced="5.0", fixed="6.0.1")]),
        event_type=EventType.vulnerability,
        dependencies=[dependency(version="6.1"), dependency(version="7.0")],
        call_sites=[],
    )

    assert match is None


def test_fi7_a_dev_only_dependency_is_matched_and_marked_dev() -> None:
    """DT-3 records scope; FI-5 ranks runtime above dev. Dev is lower priority, not
    "not a match" — a compromised test runner still runs in CI."""
    from sudarshan_filters.matching import match_repo

    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(),
        event_type=EventType.vulnerability,
        dependencies=[dependency(version="5.3", scope="dev")],
        call_sites=[],
    )

    assert match is not None
    assert match.scope == "dev"
    assert match.route in {Route.bump, Route.judge}
