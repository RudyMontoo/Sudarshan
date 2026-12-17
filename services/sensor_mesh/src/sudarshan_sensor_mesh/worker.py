"""The SM-5 dedup worker: `events.raw` in, one canonical event per real-world event out.

Per report: resolve its cluster (`dedup.resolve`), merge the facts (`canonical`),
publish to the lane ADR-004 assigns, and store it. Refused unions and unplaceable
ID-less reports go to `review.queue` instead.

Two ordering rules, both the same rule `ingest.py` follows — publish first, record
second, so a crash replays rather than skips:

* The lane topic is written **before** the store. A stored-but-unpublished event is
  invisible to every downstream part and nothing ever retries it; a published-but-
  unstored one is replayed and re-published, which consumers absorb because SM-8 makes
  `(id, version)` their idempotency unit.
* That only works if a replay produces the **same** `event_id`, so the id is derived
  from the cluster root (`uuid5`) rather than drawn fresh. A random id would turn every
  crash between publish and store into a genuine duplicate event.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel
from sudarshan_common.eventlog import EventLogProducer, Topic
from sudarshan_common.models import CanonicalEvent, RawReport

from sudarshan_sensor_mesh.canonical import (
    facts_changed,
    lane_for,
    merge_events,
    merge_report,
    survivor_of,
)
from sudarshan_sensor_mesh.collectors import cisa_kev, ghsa, osv
from sudarshan_sensor_mesh.collectors.epss import EpssScore
from sudarshan_sensor_mesh.dedup import alias_kind, resolve
from sudarshan_sensor_mesh.keys import content_hash
from sudarshan_sensor_mesh.stores import (
    CanonicalEventStore,
    CursorStore,
    DedupStore,
    KevStore,
)

__all__ = [
    "CONSUMER_GROUP",
    "DEFAULT_SOURCE_TRUST",
    "RECONCILE_BATCH_SIZE",
    "RECONCILE_CURSOR_NAME",
    "DedupWorker",
    "HandleStats",
    "ReconcileStats",
    "ReviewItem",
    "event_id_for",
    "raw_report_key",
    "reconcile_exploited",
]

# The consumer group the dedup worker reads `events.raw` under.
CONSUMER_GROUP = "sensor-mesh-dedup"

# Per-source trust, read from the collectors rather than retyped, so the number lives in
# exactly one place. SM-6 ends "Store per-source trust in `sources`", but no `sources`
# table is defined in spec 01 §Tables or `docs/ARCHITECTURE.md` §Core data model, and
# `base_trust` is already a collector attribute matching `docs/EVENT_MODEL.md`'s trust
# table (P1-5 task log §8).
DEFAULT_SOURCE_TRUST: dict[str, float] = {
    osv.SOURCE_NAME: osv.BASE_TRUST,
    ghsa.SOURCE_NAME: ghsa.BASE_TRUST,
    cisa_kev.SOURCE_NAME: cisa_kev.BASE_TRUST,
}

# `docs/EVENT_MODEL.md` §Trust scoring, "Single unknown blog/social post". A source
# nobody has rated is not trusted *at* 0.9 by accident.
UNKNOWN_SOURCE_TRUST = 0.2

# The reconcile pass keeps its own position in the existing, already-frozen
# `collector_cursor` table rather than a new one.
RECONCILE_CURSOR_NAME = "kev_reconcile"
RECONCILE_BATCH_SIZE = 500

# Stable per-deployment namespace for `event_id`: see the module docstring.
EVENT_NAMESPACE = uuid5(NAMESPACE_URL, "https://sudarshan.dev/canonical-event")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def event_id_for(root: str) -> UUID:
    """The `event_id` a cluster always gets, so a replay cannot mint a second one."""
    return uuid5(EVENT_NAMESPACE, root)


class EpssLookupLike(Protocol):
    """What the worker needs of P1-4's `EpssLookup`, and nothing more."""

    def score_for(self, cve_id: str) -> EpssScore | None: ...


class ReviewItem(BaseModel):
    """`review.queue` value: `{kind, reason, refs}` (spec 01 §Topics)."""

    kind: str
    reason: str
    refs: list[str]


@dataclass(frozen=True)
class HandleStats:
    """What one report did. Spec 01 §Metrics names the counters these feed.

    `sudarshan_mesh_refused_unions_total` → `refusals`,
    `sudarshan_mesh_canonical_total{type,lane}` → `published` plus the event's own lane.
    Plain numbers here; `/metrics` arrives in P4-4, as for `IngestStats`.
    """

    published: bool = False
    created: bool = False
    unchanged: bool = False
    refusals: int = 0
    ambiguous: bool = False
    absorbed: int = 0  # events folded in because two clusters turned out to be one


@dataclass(frozen=True)
class ReconcileStats:
    """One `reconcile_exploited` pass."""

    skipped: bool
    catalog_version: str | None = None
    scanned: int = 0
    upgraded: int = 0
    batches: int = 0


def raw_report_key(report: RawReport) -> str:
    """SM-4's idempotency unit, for `EventLogConsumer`'s `key_of`.

    Not the Kafka key: `events.raw` is keyed by *subject* (SM-3), so one package's
    reports all share a key, and deduplicating on that would drop every report about a
    package after the first — the trap `EventLogConsumer`'s docstring warns about.
    """
    return f"{report.source}:{report.source_id}:{content_hash(report)}"


def _cve_aliases(aliases: Sequence[str]) -> list[str]:
    """Only the CVE ids: both `kev_entry` and EPSS are keyed by `cve_id`."""
    return [alias for alias in aliases if alias_kind(alias) == "cve"]


class DedupWorker:
    """Turns `RawReport`s into `CanonicalEvent`s (SM-5 … SM-8)."""

    def __init__(
        self,
        *,
        dedup: DedupStore,
        events: CanonicalEventStore,
        kev: KevStore,
        epss: EpssLookupLike,
        producer: EventLogProducer[CanonicalEvent],
        reviews: EventLogProducer[ReviewItem],
        epss_critical: float,
        source_trust: Mapping[str, float] | None = None,
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._dedup = dedup
        self._events = events
        self._kev = kev
        self._epss = epss
        self._producer = producer
        self._reviews = reviews
        self._epss_critical = epss_critical
        self._source_trust = (
            dict(DEFAULT_SOURCE_TRUST) if source_trust is None else dict(source_trust)
        )
        self._now = now

    def trust_for(self, source: str) -> float:
        return self._source_trust.get(source, UNKNOWN_SOURCE_TRUST)

    def consume(self, report: RawReport) -> None:
        """`handle` in the shape `EventLogConsumer` wants for a handler.

        The stats `handle` returns are for metrics (spec 01 §Metrics) and for tests; a
        consumer handler returns nothing, and discarding them here keeps `handle` usable
        from both sides.
        """
        self.handle(report)

    def handle(self, report: RawReport) -> HandleStats:
        """Fold one report into its cluster's canonical event."""
        resolution = resolve(self._dedup, report)

        for refusal in resolution.refusals:
            self._publish_review(
                ReviewItem(
                    kind="refused_union", reason=refusal.reason, refs=refusal.refs
                )
            )

        if resolution.root is None:
            # An ID-less report matching two clusters (spec 01 §Edge cases). It is not
            # guessed into one and it does not become a third event: there is no new
            # real-world event here, only a report nobody can place.
            self._publish_review(
                ReviewItem(
                    kind="ambiguous_fingerprint",
                    reason=(
                        "id-less report matches more than one cluster's fingerprint; "
                        "it was not attached to any of them"
                    ),
                    refs=list(resolution.ambiguous),
                )
            )
            return HandleStats(refusals=len(resolution.refusals), ambiguous=True)

        root = resolution.root
        existing = self._events.by_root(root)

        # Two clusters that each already produced an event can be joined by a later
        # report (`merged_roots`). Union-by-rank decides which root survives, which is
        # not a property of the world, so the *event* that survives is chosen here
        # instead: the oldest one keeps its id, and the rest are folded into it. Without
        # this the losing cluster's event is stranded — never read, never retired, while
        # Delivery still holds open suggestions against it (Rudra, P1-5 review).
        absorbed: list[tuple[str, CanonicalEvent]] = []
        for retired_root in resolution.merged_roots:
            other = self._events.by_root(retired_root)
            if other is not None:
                absorbed.append((retired_root, other))

        base = existing
        if absorbed:
            candidates = [event for _, event in absorbed]
            if existing is not None:
                candidates.append(existing)
            base = survivor_of(candidates)
            for _, other in absorbed:
                if other.event_id != base.event_id:
                    base = merge_events(
                        base,
                        other,
                        epss_critical=self._epss_critical,
                        now=self._now(),
                    )
            self._announce_merge(base, [event for _, event in absorbed])
            self._supersede(base, [event for _, event in absorbed])

        previous = base
        aliases = sorted({*(base.aliases if base else []), *report.aliases})

        merged = merge_report(
            existing=base,
            report=report,
            event_id=base.event_id if base else event_id_for(root),
            source_trust=self.trust_for(report.source),
            epss=self._epss_for(aliases),
            # KEV at creation as well as in the reconcile pass (Rudra's P1-5 amendment,
            # item 3): otherwise a CVE already on the catalog waits in the normal lane
            # until the next reconcile, which is the delay §8a exists to remove.
            exploited=self._kev_lists(aliases),
            epss_critical=self._epss_critical,
            now=self._now(),
        )

        if previous is not None:
            if not facts_changed(previous, merged):
                return HandleStats(unchanged=True, refusals=len(resolution.refusals))
            merged = merged.model_copy(update={"version": previous.version + 1})

        self._publish(merged)
        # Retired rows go before the save: `canonical_event.id` is the primary key, and
        # the survivor is about to be written under a different `root` than it had.
        for retired_root, other in absorbed:
            if other.event_id != merged.event_id:
                self._events.delete(retired_root)
        self._events.save(root, merged)
        return HandleStats(
            published=True,
            created=previous is None,
            refusals=len(resolution.refusals),
            absorbed=len(absorbed),
        )

    def _announce_merge(
        self, survivor: CanonicalEvent, absorbed: Sequence[CanonicalEvent]
    ) -> None:
        """Tell a human which `event_id`s were retired by a cluster merge.

        `_supersede` below is what tells Delivery automatically now that
        `CanonicalEvent.superseded_by` exists (PROP-011, ROADMAP P1-9b); this stays
        alongside it because a merge is a rarer, higher-consequence event than a
        version bump, and the review queue is where Rudra actually looks for those.
        """
        retired = sorted(
            str(event.event_id)
            for event in absorbed
            if event.event_id != survivor.event_id
        )
        if not retired:
            return
        self._publish_review(
            ReviewItem(
                kind="merged_clusters",
                reason=(
                    "two dedup clusters were joined by a later report; "
                    f"{len(retired)} canonical event(s) were superseded by "
                    f"{survivor.event_id}"
                ),
                refs=[str(survivor.event_id), *retired],
            )
        )

    def _supersede(
        self, survivor: CanonicalEvent, absorbed: Sequence[CanonicalEvent]
    ) -> None:
        """PROP-011 amendment 3: tell Delivery which id to stop tracking.

        Each retired event is republished once, to its own lane topic, with
        `superseded_by` set to the survivor's id and its version bumped — the same
        "lane topic is the truth, the store is bookkeeping" rule `_publish`/`save`
        already follow for an ordinary version bump. The row itself is then deleted
        (`handle`'s caller), not kept superseded: nothing ever looks it up by root
        again, so there is nothing to gain from storing the retired state.
        """
        for event in absorbed:
            if event.event_id == survivor.event_id:
                continue
            self._publish(
                event.model_copy(
                    update={
                        "superseded_by": survivor.event_id,
                        "version": event.version + 1,
                        "updated_at": self._now(),
                    }
                )
            )

    def _epss_for(self, aliases: Sequence[str]) -> float | None:
        """The highest daily EPSS score among the event's CVE ids (SM-2).

        Highest rather than first, because an event with several CVE aliases is as
        exploitable as its most exploitable component, and SM-7 routes on this number.
        """
        scores = [
            score.epss
            for alias in _cve_aliases(aliases)
            if (score := self._epss.score_for(alias)) is not None
        ]
        return max(scores) if scores else None

    def _kev_lists(self, aliases: Sequence[str]) -> bool:
        """Whether CISA KEV lists any of these CVE ids.

        Uses P1-4's `KevStore` exactly as it is — `get(cve_id)`, nothing added.
        """
        return any(self._kev.get(alias) is not None for alias in _cve_aliases(aliases))

    def _publish(self, event: CanonicalEvent) -> None:
        topic = (
            Topic.events_canonical_critical
            if event.lane == "critical"
            else Topic.events_canonical_normal
        )
        self._producer.publish(topic, key=str(event.event_id), value=event)
        self._producer.flush()

    def _publish_review(self, item: ReviewItem) -> None:
        # §Topics keys `review.queue` by `id`; the refs are what a human needs to look
        # the case up, and the first of them is the most specific id we have.
        key = item.refs[0] if item.refs else item.kind
        self._reviews.publish(Topic.review_queue, key=key, value=item)
        self._reviews.flush()


def reconcile_exploited(
    *,
    events: CanonicalEventStore,
    kev: KevStore,
    cursors: CursorStore,
    producer: EventLogProducer[CanonicalEvent],
    epss_critical: float,
    now: Callable[[], datetime] = _utcnow,
    batch_size: int = RECONCILE_BATCH_SIZE,
) -> ReconcileStats:
    """P1-4 §8a: upgrade events whose CVE reached CISA KEV *after* they were created.

    Nothing in the pipeline re-examines an existing `CanonicalEvent` when the catalog
    changes — `sync_once` only upserts `kev_entry`, and the worker only runs on an
    incoming report. Without this pass a late KEV addition would upgrade nothing until
    some other report happened to arrive for that CVE.

    It is driven from the **event** side, asking `KevStore.get` per CVE alias, because
    Rudra's constraint is that P1-4's `KevStore` is not changed and its Protocol cannot
    answer "which CVEs were added since T".

    Gated on the `cisa_kev` `catalog_version` cursor (Rudra's P1-5 amendment, item 1):
    the catalog is polled hourly and changes rarely, so scanning every stored event on
    every poll would be pure waste. The version last reconciled is kept under
    `collector_cursor(name='kev_reconcile')`.
    """
    catalog_version = (cursors.load(cisa_kev.SOURCE_NAME) or {}).get(
        cisa_kev.CURSOR_KEY
    )
    if catalog_version is None:
        # No successful KEV poll yet: there is no catalog to reconcile against.
        return ReconcileStats(skipped=True)

    last_reconciled = (cursors.load(RECONCILE_CURSOR_NAME) or {}).get(
        cisa_kev.CURSOR_KEY
    )
    if last_reconciled == catalog_version:
        return ReconcileStats(skipped=True, catalog_version=catalog_version)

    scanned = upgraded = batches = 0
    after: UUID | None = None
    while True:
        # Keyset pagination, not OFFSET: this loop flips `exploited` as it goes, so an
        # offset into a shrinking result set would step straight over events it never
        # looked at (Rudra's P1-5 amendment, item 2).
        page = events.unexploited(limit=batch_size, after_event_id=after)
        if not page:
            break
        batches += 1
        for root, event in page:
            scanned += 1
            after = event.event_id
            if not any(
                kev.get(alias) is not None for alias in _cve_aliases(event.aliases)
            ):
                continue
            upgrade = event.model_copy(
                update={
                    "exploited": True,
                    "lane": lane_for(
                        event_type=event.event_type,
                        severity=event.severity,
                        exploited=True,
                        epss=event.epss,
                        epss_critical=epss_critical,
                    ),
                    "version": event.version + 1,
                    "updated_at": now(),
                }
            )
            producer.publish(
                Topic.events_canonical_critical,
                key=str(upgrade.event_id),
                value=upgrade,
            )
            producer.flush()
            events.save(root, upgrade)
            upgraded += 1
        if len(page) < batch_size:
            break

    cursors.save(RECONCILE_CURSOR_NAME, {cisa_kev.CURSOR_KEY: catalog_version})
    return ReconcileStats(
        skipped=False,
        catalog_version=catalog_version,
        scanned=scanned,
        upgraded=upgraded,
        batches=batches,
    )
