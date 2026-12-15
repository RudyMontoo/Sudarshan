"""FI-1 — which repos does this event touch?

FI-1: "Lookup by event type: package → `dependency` index; domain → `external_ref`;
vendor → `vendor_use`; region/jurisdiction → `infra_fact` + `repo.residency` (v2/v3)."

Only the package branch exists in v1 (task log §7 decision 6). The other three read
tables spec 02 marks v2 (DT-10, Phase 5), and v1's two event types — `vulnerability`
and `malicious_package` — are both `PackageSubject` shaped. A v2/v3 subject arriving
now can only mean a collector shipped ahead of the frozen phase order, so it raises:
returning `[]` would read downstream as "no repo is affected", which for a
polyfill.io-style takeover is the most expensive wrong answer available.

The lookup is ADR-002: one index read keyed on `(ecosystem, package)`, never a scan
over repos — 0.29 µs/event against 1.0 ms/event, measured on 1.8M dependency edges.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol
from uuid import UUID

from sudarshan_common.models import Subject

from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency


class SubjectNotSupportedInV1(Exception):
    """A v2/v3 `Subject` reached Filters before its phase (RULEBOOK §2, phase order)."""


class DependencyLookup(Protocol):
    """The slice of the Digital Twin that Filters reads.

    A Protocol rather than an import of `sudarshan_twin`: the two are separate
    services that talk through the database and the event log, never by direct call
    (`docs/ARCHITECTURE.md` §Services). Structural typing keeps the boundary while
    still letting mypy --strict check every call against the real shape.
    """

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        """ADR-002's inverted index: `dependency(ecosystem, package)` → repo ids."""
        ...

    def dependencies_for(self, repo_id: UUID) -> list[Dependency]:
        """Every `dependency` row for one repo, for FI-7's manifest grouping."""
        ...


class CallSiteLookup(Protocol):
    """`call_site(repo_id, package, …)`, for FI-4."""

    def call_sites_for(self, repo_id: UUID, package: str) -> list[CallSite]: ...


def affected_repos(subject: Subject, index: DependencyLookup) -> list[UUID]:
    """FI-1: the repos this event could touch, from the index alone.

    "Could" is the operative word — this is the cheap first pass. The version rules
    (FI-2/FI-3) decide which of these repos is actually affected; a repo returned here
    and cleared there is the normal, intended case.
    """
    if subject.kind != "package":
        raise SubjectNotSupportedInV1(
            f"subject kind {subject.kind!r} needs the v2 tables "
            "(external_ref / vendor_use / infra_fact), which arrive in Phase 5 "
            "(DT-10); refusing rather than reporting no affected repos"
        )
    return index.repos_for_package(subject.ecosystem, subject.name)


def narrow_to_package(
    rows: Sequence[Dependency], *, ecosystem: str, package: str
) -> list[Dependency]:
    """The rows of one repo that are about this event's package."""
    return [r for r in rows if r.ecosystem == ecosystem and r.package == package]
