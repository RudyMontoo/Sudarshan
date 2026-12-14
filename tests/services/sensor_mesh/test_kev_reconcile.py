"""P1-4 §8a — a CVE added to KEV *after* its event exists still upgrades the event.

The requirement comes from `logs/work/2026-12-14_P1-4.md` §8a and PROP-008: CISA KEV is
a side lookup, so nothing in the pipeline re-examines an existing `CanonicalEvent` when
the catalog changes. This pass is that trigger.

Rudra's P1-5 amendment shapes it:
1. it runs **only** when the `cisa_kev` `catalog_version` cursor has changed,
2. it walks events in batches,
3. `KevStore` is used unchanged — `get(cve_id)` only, no new method.
"""

from __future__ import annotations

from sudarshan_common.eventlog import EventLogProducer, Topic
from sudarshan_common.models import CanonicalEvent, Severity
from sudarshan_sensor_mesh.collectors.cisa_kev import CURSOR_KEY, SOURCE_NAME
from sudarshan_sensor_mesh.stores import (
    InMemoryCanonicalEventStore,
    InMemoryCursorStore,
    InMemoryDedupStore,
    InMemoryKevStore,
)
from sudarshan_sensor_mesh.worker import (
    RECONCILE_CURSOR_NAME,
    DedupWorker,
    reconcile_exploited,
)

from tests.services.sensor_mesh._fakes import FakeProducer, kev_entry, report

CRITICAL = str(Topic.events_canonical_critical)
NORMAL = str(Topic.events_canonical_normal)


class _CountingKevStore(InMemoryKevStore):
    """`KevStore`, unchanged, plus a tally of how often it was asked.

    Subclassed rather than modified: Rudra's constraint for P1-5 is that the P1-4
    `KevStore` is not touched. Counting lookups is how "no reconcile scan" is proved.
    """

    def __init__(self) -> None:
        super().__init__()
        self.lookups: list[str] = []

    def get(self, cve_id: str):  # type: ignore[no-untyped-def]
        self.lookups.append(cve_id)
        return super().get(cve_id)


def _seed_event(
    *,
    kev: InMemoryKevStore,
    aliases: list[str],
    severity: Severity = Severity.high,
) -> tuple[InMemoryCanonicalEventStore, FakeProducer]:
    """Run one report through the real worker, so the stored event is a real one."""
    producer = FakeProducer()
    events = InMemoryCanonicalEventStore()
    worker = DedupWorker(
        dedup=InMemoryDedupStore(),
        events=events,
        kev=kev,
        epss=_NoEpss(),
        producer=EventLogProducer[CanonicalEvent](producer),
        reviews=EventLogProducer(producer),
        epss_critical=0.5,
    )
    worker.handle(report(aliases=aliases, severity=severity))
    return events, producer


class _NoEpss:
    def score_for(self, cve_id: str) -> None:
        return None


def _events_on(producer: FakeProducer, topic: str) -> list[CanonicalEvent]:
    return [CanonicalEvent.model_validate(value) for value in producer.values_on(topic)]


def test_p1_4_8a_late_kev_addition_upgrades_the_event_to_exploited_and_critical() -> (
    None
):
    """The requirement, exactly as P1-4 recorded it.

    The event is created while the CVE is *not* on the catalog, so it starts in the
    normal lane. CISA then adds it. The reconcile must flip `exploited`, move the event
    to the critical lane, bump `version` (SM-8) and re-publish it there.
    """
    kev = InMemoryKevStore()
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])

    first = _events_on(producer, NORMAL)[0]
    assert first.exploited is False and first.lane == "normal"

    # CISA adds the CVE, and the catalog version moves with it.
    kev.upsert(kev_entry("CVE-2026-1"))
    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.15"})

    stats = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )

    assert stats.skipped is False
    assert stats.upgraded == 1
    upgraded = _events_on(producer, CRITICAL)
    assert len(upgraded) == 1
    assert upgraded[0].event_id == first.event_id
    assert upgraded[0].exploited is True
    assert upgraded[0].lane == "critical"
    assert upgraded[0].version == first.version + 1


def test_p1_4_8a_the_upgrade_is_persisted_not_only_published() -> None:
    """A second reconcile must not re-upgrade the same event, so the flip has to be
    written back to the store."""
    kev = InMemoryKevStore()
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])
    kev.upsert(kev_entry("CVE-2026-1"))

    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.15"})
    reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )

    stored = events.by_root(events.roots()[0])
    assert stored is not None
    assert stored.exploited is True
    assert stored.lane == "critical"


def test_p1_4_8a_an_unchanged_catalog_version_runs_no_reconcile_scan() -> None:
    """Rudra's P1-5 amendment, item 1 and item 4.

    The catalog is polled hourly and changes rarely, so a reconcile on every poll would
    walk every stored event for nothing. Proof is that the `KevStore` is never asked:
    a scan that found nothing and a scan that never happened are otherwise identical.
    """
    kev = _CountingKevStore()
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])
    kev.lookups.clear()

    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.14"})
    cursors.save(RECONCILE_CURSOR_NAME, {CURSOR_KEY: "2026.12.14"})

    stats = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )

    assert stats.skipped is True
    assert stats.scanned == 0
    assert stats.upgraded == 0
    assert kev.lookups == []


def test_p1_4_8a_a_changed_catalog_version_is_recorded_so_it_runs_once() -> None:
    """The pass stores the version it reconciled, under its own `collector_cursor`
    name, so the next call with the same version skips."""
    kev = _CountingKevStore()
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])
    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.15"})

    first = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )
    second = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )

    assert first.skipped is False
    assert second.skipped is True
    assert cursors.load(RECONCILE_CURSOR_NAME) == {CURSOR_KEY: "2026.12.15"}


def test_p1_4_8a_no_kev_poll_yet_means_nothing_to_reconcile() -> None:
    """Before the first successful KEV poll there is no catalog version at all, and a
    reconcile against an unknown catalog would be a scan with no question to ask."""
    kev = _CountingKevStore()
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])
    kev.lookups.clear()

    stats = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=InMemoryCursorStore(),
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )
    assert stats.skipped is True
    assert kev.lookups == []


def test_p1_4_8a_reconcile_leaves_an_event_already_exploited_untouched() -> None:
    """An event the worker already marked exploited at creation needs no upgrade, and
    re-publishing it would churn `(id, version)` for nothing (SM-8)."""
    kev = InMemoryKevStore()
    kev.upsert(kev_entry("CVE-2026-1"))
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])
    published_before = len(producer.values_on(CRITICAL))

    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.15"})
    stats = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )

    assert stats.upgraded == 0
    assert len(producer.values_on(CRITICAL)) == published_before


def test_p1_4_8a_an_event_whose_cve_is_not_listed_is_left_alone() -> None:
    kev = InMemoryKevStore()
    kev.upsert(kev_entry("CVE-2026-999"))
    events, producer = _seed_event(kev=kev, aliases=["CVE-2026-1"])

    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.15"})
    stats = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
    )

    assert stats.scanned == 1
    assert stats.upgraded == 0
    assert producer.values_on(CRITICAL) == []


def test_p1_4_8a_the_scan_walks_events_in_batches() -> None:
    """Rudra's P1-5 amendment, item 2: batches, not one query for every event ever
    stored.

    Fifty events with a batch size of 10 must come back in five pages and every one of
    them must be scanned — an off-by-one in keyset pagination silently skips events,
    which is the failure this asserts against.
    """
    kev = InMemoryKevStore()
    producer = FakeProducer()
    events = InMemoryCanonicalEventStore()
    worker = DedupWorker(
        dedup=InMemoryDedupStore(),
        events=events,
        kev=kev,
        epss=_NoEpss(),
        producer=EventLogProducer[CanonicalEvent](producer),
        reviews=EventLogProducer(producer),
        epss_critical=0.5,
    )
    for index in range(50):
        worker.handle(report(aliases=[f"CVE-2026-{index}"], name=f"package-{index}"))
    assert events.count() == 50

    cursors = InMemoryCursorStore()
    cursors.save(SOURCE_NAME, {CURSOR_KEY: "2026.12.15"})
    stats = reconcile_exploited(
        events=events,
        kev=kev,
        cursors=cursors,
        producer=EventLogProducer[CanonicalEvent](producer),
        epss_critical=0.5,
        batch_size=10,
    )

    assert stats.scanned == 50
    assert stats.batches == 5
