"""FI-7 — one (event, repo) match, with every affected manifest on it.

FI-7: "Group per `(event, repo)`: one item lists all affected manifests." spec 02
§Edge cases allows the same package at different versions in two manifests ("→ two
rows"), so a monorepo legitimately produces several affected `dependency` rows for one
event. Emitting a work item per row would open several draft PRs against one repo for
one advisory — the thing a human reviewer would least forgive.

This module is also the one place that knows about the **P1-9c** name problem, so the
workaround lives once rather than being re-derived by every caller. ROADMAP P1-9c
closed the gap for the two import roots in `import_map.py`'s checked-in table
(`yaml`/`bs4`); an import root outside that table still has no mapping, so the
narrowing below falls back to the plain distribution-name equality it always had.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from sudarshan_common.models import EventType, PackageSubject, Severity

from sudarshan_filters import import_map
from sudarshan_filters.rank import RankedScore, Weights, rank
from sudarshan_filters.reachability import (
    CallSite,
    Reachability,
    ReachabilityResult,
    reachability_of,
)
from sudarshan_filters.route import Route, route_for
from sudarshan_filters.rows import Dependency
from sudarshan_filters.versions import (
    Affected,
    BumpKind,
    bump_kind,
    is_affected,
    parse_version,
)


@dataclass(frozen=True)
class Match:
    """One (event, repo) pair that survived the version rules.

    Carries everything the work-item payload needs, so `items.py` is a projection of
    this rather than a second source of truth.
    """

    repo_id: UUID
    affected: Affected
    manifests: tuple[str, ...]
    installed: tuple[str, ...]
    pinned: bool
    vendored: bool
    direct: bool
    scope: str
    fixed: str | None
    bump: BumpKind | None
    reachability: ReachabilityResult
    route: Route
    score: RankedScore

    @property
    def rank(self) -> float:
        return self.score.value


def _fix_target(subject: PackageSubject, ecosystem: str) -> str | None:
    """The version a bump would move to, or `None` if the advisory names no usable fix.

    With several ranges there are several `fixed` values; the **lowest** is the
    smallest safe step, and a smaller step is a likelier-to-pass patch (FF-1's
    templates bump to exactly this). Ordered by the ecosystem's own rules, never as
    text (ADR-003), and candidates the parser rejects are discarded rather than
    sorted — a malformed bound must never be chosen as a bump target.
    """
    parsed = [
        (version, text)
        for text in (w.fixed for w in subject.ranges if w.fixed)
        if (version := parse_version(ecosystem, text)) is not None
    ]
    if not parsed:
        return None
    return min(parsed, key=lambda pair: pair[0])[1]


def _newest_installed(ecosystem: str, rows: Sequence[Dependency]) -> Dependency:
    """The highest version among the affected rows, by the ecosystem's rules.

    The bump is measured from this one because it is the version every manifest has to
    clear: a target that satisfies the newest affected version satisfies them all.
    Rows whose version does not parse cannot be ordered, so they lose to any row that
    does and only win when nothing parses — in which case `bump_kind` returns `None`
    and the match routes to `judge` anyway.
    """
    parseable = [
        (version, row)
        for row in rows
        if (version := parse_version(ecosystem, row.version)) is not None
    ]
    if not parseable:
        return rows[0]
    return max(parseable, key=lambda pair: pair[0])[1]


def match_repo(
    *,
    repo_id: UUID,
    subject: PackageSubject,
    event_type: EventType,
    dependencies: Sequence[Dependency],
    call_sites: Sequence[CallSite],
    severity: Severity | None = None,
    epss: float | None = None,
    exploited: bool = False,
    trust: float = 0.9,
    weights: Weights | None = None,
) -> Match | None:
    """FI-1 … FI-7 for one repo. `None` means the version rules cleared it.

    `None` is the *only* way a repo leaves the funnel, and it is reachable only from a
    decided `not_affected` — never from unparseable input, an unpinned range or a
    missing extractor, each of which resolves to `possibly_affected` upstream in
    `versions.is_affected`.
    """
    relevant = [
        row
        for row in dependencies
        if row.ecosystem == subject.ecosystem and row.package == subject.name
    ]
    if not relevant:
        return None

    hits: list[Dependency] = []
    verdict = Affected.not_affected
    for row in relevant:
        answer = is_affected(
            subject.ecosystem, row.version, subject.ranges, pinned=row.pinned
        )
        if answer is Affected.affected:
            hits.append(row)
            verdict = Affected.affected
        elif answer is Affected.possibly_affected:
            hits.append(row)
            if verdict is not Affected.affected:
                verdict = Affected.possibly_affected

    if not hits:
        # Every manifest in this repo pins a safe version. The index found the repo
        # because it depends on the package; the version rules legitimately clear it.
        return None

    # FI-7: one item, every affected manifest, in a stable order so a replay produces
    # an identical payload (FI-8 compares them).
    ordered = sorted(hits, key=lambda row: row.manifest_path)

    # P1-9c: `call_site.package` holds the raw import root (`yaml`) while
    # `dependency.package` holds the normalised distribution name (`pyyaml`).
    # `import_map` closes that gap for its small, verified table (PyPI only — DT-4
    # keeps npm names as published, so there is nothing to map there); any import
    # root outside the table still has no mapping, so a mismatch there still yields
    # *no* call sites — which `reachability_of` turns into `unknown`, never
    # `not_reachable` (Rudra's condition 2).
    def _site_matches(site: CallSite) -> bool:
        if site.package == subject.name:
            return True
        if subject.ecosystem != "pypi":
            return False
        return subject.name in import_map.distributions_for_import_root(site.package)

    for_package = [site for site in call_sites if _site_matches(site)]
    reachability = reachability_of(subject.symbols, for_package)

    fixed = _fix_target(subject, subject.ecosystem)
    newest = _newest_installed(subject.ecosystem, ordered)
    bump = bump_kind(subject.ecosystem, newest.version, fixed) if fixed else None

    pinned = all(row.pinned for row in ordered)
    direct = any(row.direct for row in ordered)
    vendored = all(row.vendored for row in ordered)
    # Runtime wins over dev: if the package is a runtime dependency anywhere in the
    # repo, it ships.
    scope = "runtime" if any(row.scope == "runtime" for row in ordered) else "dev"

    route = route_for(
        event_type=event_type,
        fixed=fixed,
        bump=bump,
        # A vendored copy has no manifest line to bump, so it is as undecidable for a
        # template as an unpinned range is (spec 02 §Edge cases).
        pinned=pinned and not vendored,
        direct=direct,
    )

    score = rank(
        exploited=exploited,
        epss=epss,
        severity=severity,
        reachability=reachability.verdict,
        scope=scope,
        trust=trust,
        weights=weights,
    )

    return Match(
        repo_id=repo_id,
        affected=verdict,
        manifests=tuple(row.manifest_path for row in ordered),
        installed=tuple(row.version for row in ordered),
        pinned=pinned,
        vendored=vendored,
        direct=direct,
        scope=scope,
        fixed=fixed,
        bump=bump,
        reachability=reachability,
        route=route,
        score=score,
    )


__all__ = ["Match", "match_repo", "Reachability"]
