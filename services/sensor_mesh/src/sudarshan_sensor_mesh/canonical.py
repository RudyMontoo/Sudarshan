"""SM-6 trust, SM-7 lanes and SM-8 fact-merging — pure functions, no I/O.

Given a cluster's current `CanonicalEvent` (or `None`) and one more `RawReport`, produce
the event the cluster now describes. `worker.py` owns the stores and the broker; this
module owns the rules, so each one can be tested against a value rather than a database.

The merge rules are Rudra's answer to the P1-5 design cards, because SM-5 and SM-6 say
nothing about what wins when two sources disagree:

* `severity`, `cvss`: **most severe wins.** Under-rating routes a real critical advisory
  to the normal lane and misses PRD §7's 15-minute critical p99; over-rating costs a
  human one extra look. The asymmetry decides it.
* `aliases`, `ranges`, `sources`: **accumulate.** SM-8 describes updates as "adding an
  alias, range or fix", so these are sets, not contested scalars, and nothing is ever
  dropped.
* `exploited`: **sticky.** Once any source — or CISA KEV — has said a vulnerability is
  exploited, a quieter source saying nothing does not un-say it.
* `epss`: the **daily snapshot** wins over anything an advisory embedded, because SM-2
  makes EPSS an enrichment keyed by CVE rather than a fact a source reports.
* `withdrawn`: **unanimous, not sticky** (Rudra's PROP-011 amendment 1). The cluster is
  withdrawn only once every row in `sources` carries a withdrawn timestamp — one source
  still standing behind the advisory means the event stays live. The cluster's
  `withdrawn` is then the latest of those timestamps. A later, non-withdrawn report
  from a source that previously withdrew clears that source's row back to `None`,
  which un-withdraws the cluster the same way (amendment 2) — `facts_changed` already
  bumps `version` and republishes on either flip, with no special case needed.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Literal
from uuid import UUID

from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    PackageSubject,
    RawReport,
    Severity,
    SourceRef,
    Subject,
    VersionRange,
)

__all__ = [
    "SEVERITY_RANK",
    "combined_trust",
    "facts_changed",
    "lane_for",
    "merge_events",
    "merge_report",
    "survivor_of",
]

# `Severity` is a `StrEnum`, so "critical" > "high" alphabetically is a lie. An explicit
# rank is the only honest ordering.
SEVERITY_RANK: dict[Severity, int] = {
    Severity.low: 0,
    Severity.medium: 1,
    Severity.high: 2,
    Severity.critical: 3,
}

# Fields that are bookkeeping rather than facts about the world. `facts_changed` ignores
# them: `updated_at` moves on every merge and `version` is the answer, not the question,
# so comparing either would make every report look like news (SM-8).
BOOKKEEPING_FIELDS = frozenset({"event_id", "version", "updated_at"})


def combined_trust(sources: Sequence[SourceRef]) -> float:
    """SM-6: `1 − Π(1 − t_i)` over **independent** sources.

    Independence is by `source` name: SM-6's "two mirrors of the same upstream count
    once" means one upstream contributes one factor however many advisories it files.
    `docs/EVENT_MODEL.md`'s trust table lists OSV and GitHub Advisories as two separate
    0.9 sources, so in v1 each distinct name is one independent voice.

    Empty is 0.0, not 1.0: the empty product is 1, and nothing confirms an event nobody
    reported.
    """
    strongest: dict[str, float] = {}
    for ref in sources:
        strongest[ref.source] = max(strongest.get(ref.source, 0.0), ref.trust)

    product = 1.0
    for trust in strongest.values():
        product *= 1.0 - trust
    # Clamped because `CanonicalEvent.trust` is `ge=0, le=1` and floating-point
    # multiplication of many near-1 factors can land a hair outside.
    return min(1.0, max(0.0, 1.0 - product))


def lane_for(
    *,
    event_type: EventType,
    severity: Severity | None,
    exploited: bool,
    epss: float | None,
    epss_critical: float,
) -> Literal["critical", "normal"]:
    """SM-7 / ADR-004: `critical` if on KEV, or `malicious_package`, or severity
    critical, or EPSS ≥ threshold; else `normal`.

    The threshold is a parameter, not `0.5`, because spec 01 §Config makes it
    `SUDARSHAN_EPSS_CRITICAL`.
    """
    if exploited:
        return "critical"
    if event_type is EventType.malicious_package:
        return "critical"
    if severity is Severity.critical:
        return "critical"
    if epss is not None and epss >= epss_critical:
        return "critical"
    return "normal"


def _most_severe(left: Severity | None, right: Severity | None) -> Severity | None:
    """The more severe of two ratings; a missing rating never erases a present one."""
    if left is None:
        return right
    if right is None:
        return left
    return left if SEVERITY_RANK[left] >= SEVERITY_RANK[right] else right


def _range_key(version_range: VersionRange) -> tuple[str, str, str]:
    """Identity of a range, for deduplicating the merged list.

    The strings are compared for *equality* only, never ordered — ordering version
    strings needs `packaging`/`semver` and belongs to Filters (ADR-003, RULEBOOK).
    """
    return (
        version_range.introduced or "",
        version_range.fixed or "",
        version_range.last_affected or "",
    )


def _merge_subjects(existing: Subject, incoming: Subject) -> Subject:
    """Union the ranges and symbols of two views of one subject.

    Clusters are package-scoped (`dedup.alias_node`), so two subjects in one cluster
    always agree on ecosystem and name; what they disagree about is which ranges and
    symbols they happened to list.
    """
    if not isinstance(existing, PackageSubject) or not isinstance(
        incoming, PackageSubject
    ):
        # v1 only has package subjects; a v2 subject has nothing to merge yet.
        return existing

    merged = list(existing.ranges)
    seen = {_range_key(item) for item in merged}
    for item in incoming.ranges:
        key = _range_key(item)
        if key not in seen:
            seen.add(key)
            merged.append(item)

    symbols = list(existing.symbols)
    for symbol in incoming.symbols:
        if symbol not in symbols:
            symbols.append(symbol)

    return existing.model_copy(update={"ranges": merged, "symbols": symbols})


def _with_source(
    sources: Sequence[SourceRef], report: RawReport, trust: float
) -> list[SourceRef]:
    """`sources` plus this report's source, or that row's `withdrawn` refreshed.

    `withdrawn` is the one fact on a `SourceRef` a later report from the *same* source
    can still change — it is this report's own latest signal, not an accumulation — so
    an existing row is replaced rather than left alone, which is what makes an
    un-withdraw (a later report with `withdrawn=None`) actually clear it.
    """
    merged = list(sources)
    for index, ref in enumerate(merged):
        if ref.source == report.source and ref.source_id == report.source_id:
            merged[index] = ref.model_copy(update={"withdrawn": report.withdrawn})
            return merged
    merged.append(
        SourceRef(
            source=report.source,
            source_id=report.source_id,
            url=report.source_url,
            trust=trust,
            withdrawn=report.withdrawn,
        )
    )
    return merged


def _cluster_withdrawn(sources: Sequence[SourceRef]) -> datetime | None:
    """PROP-011 amendment 1: withdrawn only when every source row is, latest wins."""
    if not sources or any(ref.withdrawn is None for ref in sources):
        return None
    return max(ref.withdrawn for ref in sources if ref.withdrawn is not None)


def merge_report(
    *,
    existing: CanonicalEvent | None,
    report: RawReport,
    event_id: UUID,
    source_trust: float,
    epss: float | None,
    exploited: bool,
    epss_critical: float,
    now: datetime,
) -> CanonicalEvent:
    """The event a cluster describes once `report` is folded into `existing`.

    `version` is left exactly as `existing` had it (1 for a new event). Bumping it is
    SM-8's decision and needs `facts_changed` to answer first, which the caller does —
    a merge that bumped unconditionally would churn `(id, version)` on every replay.

    `exploited` and `epss` are the caller's lookups (CISA KEV by CVE alias, the daily
    EPSS snapshot), not fields of the report.
    """
    first_signal = report.published_at or report.fetched_at

    if existing is None:
        aliases = sorted({alias.strip() for alias in report.aliases if alias.strip()})
        sources = _with_source([], report, source_trust)
        severity = report.severity
        subject = report.subject
        merged_exploited = report.exploited or exploited
        merged_epss = epss if epss is not None else report.epss
        first_seen_at = first_signal
        version = 1
    else:
        aliases = sorted(
            {*existing.aliases, *(a.strip() for a in report.aliases if a.strip())}
        )
        sources = _with_source(existing.sources, report, source_trust)
        severity = _most_severe(existing.severity, report.severity)
        subject = _merge_subjects(existing.subject, report.subject)
        merged_exploited = existing.exploited or report.exploited or exploited
        merged_epss = epss if epss is not None else (existing.epss or report.epss)
        # Never forward: `first_seen_at` starts NFR-1's clock, and a later report must
        # not make an event look younger than the first signal we actually saw.
        first_seen_at = min(existing.first_seen_at, first_signal)
        version = existing.version

    return CanonicalEvent(
        event_id=event_id,
        version=version,
        event_type=report.event_type,
        subject=subject,
        aliases=aliases,
        severity=severity,
        epss=merged_epss,
        exploited=merged_exploited,
        trust=combined_trust(sources),
        sources=sources,
        lane=lane_for(
            event_type=report.event_type,
            severity=severity,
            exploited=merged_exploited,
            epss=merged_epss,
            epss_critical=epss_critical,
        ),
        first_seen_at=first_seen_at,
        updated_at=now,
        withdrawn=_cluster_withdrawn(sources),
    )


def survivor_of(events: Sequence[CanonicalEvent]) -> CanonicalEvent:
    """Which event keeps its id when two clusters turn out to be one (SM-5).

    The **oldest** one: downstream parts key their work on `event_id` — ADR-005 hashes
    it into the delivery key — so the survivor has to be the event they already know
    about. `first_seen_at` decides it, with `event_id` breaking ties, because the
    alternative is whichever root union-by-rank picked, which is not a fact about the
    world.
    """
    if not events:
        raise ValueError("survivor_of needs at least one event")
    return min(events, key=lambda event: (event.first_seen_at, str(event.event_id)))


def merge_events(
    primary: CanonicalEvent,
    other: CanonicalEvent,
    *,
    epss_critical: float,
    now: datetime,
) -> CanonicalEvent:
    """Fold `other`'s facts into `primary`, keeping `primary`'s identity.

    Used when a later report proves two clusters were always one event. The same rules
    as `merge_report` — most severe wins, sets accumulate, `exploited` is sticky — but
    between two events rather than an event and a report. `version` is left alone; the
    caller bumps it once, after it knows whether anything actually moved.
    """
    sources = list(primary.sources)
    for ref in other.sources:
        if not any(
            existing.source == ref.source and existing.source_id == ref.source_id
            for existing in sources
        ):
            sources.append(ref)

    severity = _most_severe(primary.severity, other.severity)
    exploited = primary.exploited or other.exploited
    epss_values = [value for value in (primary.epss, other.epss) if value is not None]
    epss = max(epss_values) if epss_values else None

    return primary.model_copy(
        update={
            "subject": _merge_subjects(primary.subject, other.subject),
            "aliases": sorted({*primary.aliases, *other.aliases}),
            "severity": severity,
            "epss": epss,
            "exploited": exploited,
            "trust": combined_trust(sources),
            "sources": sources,
            "lane": lane_for(
                event_type=primary.event_type,
                severity=severity,
                exploited=exploited,
                epss=epss,
                epss_critical=epss_critical,
            ),
            "first_seen_at": min(primary.first_seen_at, other.first_seen_at),
            "updated_at": now,
            "withdrawn": _cluster_withdrawn(sources),
        }
    )


def facts_changed(before: CanonicalEvent, after: CanonicalEvent) -> bool:
    """Whether anything SM-8 calls a fact differs between two versions of an event.

    Compared over the serialised models rather than field by field, so a field added to
    `CanonicalEvent` later is covered without anyone remembering to extend a list.
    """
    one = before.model_dump(mode="json", exclude=set(BOOKKEEPING_FIELDS))
    two = after.model_dump(mode="json", exclude=set(BOOKKEEPING_FIELDS))
    return one != two
