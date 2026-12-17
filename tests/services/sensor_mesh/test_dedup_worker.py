"""The dedup worker end to end: `events.raw` in, lane topics and `review.queue` out.

SM-5 (cluster + refusals), SM-6 (trust), SM-7 (lane), SM-8 (version bump and
re-publish), plus KEV at event creation (Rudra's P1-5 amendment, item 3).

Only the broker and the blob store are fakes. The stores, the union-find, the merge
rules and the worker itself are the real code (RULEBOOK §4.7).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sudarshan_common.eventlog import (
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    Topic,
)
from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    RawReport,
    Severity,
    VersionRange,
)
from sudarshan_sensor_mesh.collectors.epss import EpssScore
from sudarshan_sensor_mesh.keys import subject_key
from sudarshan_sensor_mesh.stores import (
    InMemoryCanonicalEventStore,
    InMemoryDedupStore,
    InMemoryKevStore,
)
from sudarshan_sensor_mesh.worker import CONSUMER_GROUP, DedupWorker, raw_report_key

from tests.services.sensor_mesh._fakes import FakeProducer, kev_entry, report

CRITICAL = str(Topic.events_canonical_critical)
NORMAL = str(Topic.events_canonical_normal)
REVIEW = str(Topic.review_queue)


class FakeEpssLookup:
    """Satisfies the worker's EPSS lookup: `score_for(cve_id) -> EpssScore | None`.

    The real `EpssLookup` (P1-4) is a dict refreshed from FIRST.org's daily bulk file;
    faking it here keeps these tests about dedup rather than about CSV parsing, which
    `test_epss_lookup.py` already covers.
    """

    def __init__(self, scores: dict[str, float] | None = None) -> None:
        self._scores = scores or {}

    def score_for(self, cve_id: str) -> EpssScore | None:
        value = self._scores.get(cve_id)
        if value is None:
            return None
        return EpssScore(cve_id=cve_id, epss=value, percentile=value)


def _worker(
    *,
    kev: InMemoryKevStore | None = None,
    epss: FakeEpssLookup | None = None,
    epss_critical: float = 0.5,
) -> tuple[DedupWorker, FakeProducer, InMemoryCanonicalEventStore]:
    producer = FakeProducer()
    events = InMemoryCanonicalEventStore()
    worker = DedupWorker(
        dedup=InMemoryDedupStore(),
        events=events,
        kev=kev if kev is not None else InMemoryKevStore(),
        epss=epss if epss is not None else FakeEpssLookup(),
        producer=EventLogProducer[CanonicalEvent](producer),
        reviews=EventLogProducer(producer),
        epss_critical=epss_critical,
    )
    return worker, producer, events


def _events_on(producer: FakeProducer, topic: str) -> list[CanonicalEvent]:
    return [CanonicalEvent.model_validate(value) for value in producer.values_on(topic)]


# ------------------------------------------------------------------- SM-5 / SM-7


def test_sm5_one_report_publishes_one_canonical_event() -> None:
    worker, producer, events = _worker()
    worker.handle(report())

    published = _events_on(producer, NORMAL)
    assert len(published) == 1
    assert published[0].version == 1
    assert producer.keys_on(NORMAL) == [str(published[0].event_id)]
    assert events.count() == 1


def test_sm5_three_sources_with_disjoint_aliases_publish_one_event() -> None:
    """Spec 01 §Edge cases, at the worker level: one canonical event, three sources.

    The event is re-published each time because its facts really do change (a new alias,
    a new source, a higher trust), but it keeps one `event_id`.
    """
    worker, producer, events = _worker()
    worker.handle(report(source="osv", aliases=["CVE-2026-1", "OSV-2026-1"]))
    worker.handle(report(source="ghsa", aliases=["GHSA-xxxx", "CVE-2026-1"]))
    worker.handle(report(source="osv", source_id="second", aliases=["OSV-2026-1"]))

    published = _events_on(producer, NORMAL)
    assert events.count() == 1
    assert len({event.event_id for event in published}) == 1
    assert published[-1].aliases == ["CVE-2026-1", "GHSA-xxxx", "OSV-2026-1"]
    assert published[-1].version == len(published)


def test_sm5_two_cves_with_one_fingerprint_publish_two_events_and_one_refusal() -> None:
    """Spec 01 §Edge cases: two different CVE ids, same fingerprint → two events, one
    refused union, and the refusal lands on `review.queue`."""
    worker, producer, events = _worker()
    worker.handle(report(aliases=["CVE-2026-1"]))
    worker.handle(report(source="ghsa", aliases=["CVE-2026-2"]))

    published = _events_on(producer, NORMAL)
    assert len({event.event_id for event in published}) == 2
    assert events.count() == 2

    reviews = producer.values_on(REVIEW)
    assert len(reviews) == 1
    assert reviews[0]["kind"] == "refused_union"
    assert "cve" in reviews[0]["reason"]
    assert sorted(reviews[0]["refs"]) == ["CVE-2026-1", "CVE-2026-2"]


def test_sm5_ambiguous_idless_report_goes_to_review_and_publishes_nothing() -> None:
    """Spec 01 §Edge cases: an ID-less report matching two clusters → `review.queue`.

    It must not be guessed into one of them, and it must not become a third event
    either — there is no new real-world event here, only an unplaceable report.
    """
    worker, producer, events = _worker()
    worker.handle(
        report(
            aliases=["CVE-2026-1"], ranges=[VersionRange(introduced="0", fixed="1.2")]
        )
    )
    worker.handle(
        report(
            source="ghsa",
            aliases=["CVE-2026-2"],
            ranges=[VersionRange(introduced="2.0", fixed="2.1")],
        )
    )
    before = len(producer.values_on(NORMAL))

    worker.handle(
        report(
            source="ghsa",
            aliases=[],
            source_id="blog-1",
            ranges=[
                VersionRange(introduced="0", fixed="1.2"),
                VersionRange(introduced="2.0", fixed="2.1"),
            ],
        )
    )

    assert len(producer.values_on(NORMAL)) == before
    assert events.count() == 2
    reviews = producer.values_on(REVIEW)
    assert [item["kind"] for item in reviews] == ["ambiguous_fingerprint"]


def test_sm5_idless_report_attaches_to_its_cluster_and_raises_trust() -> None:
    """Spec 01 §Edge cases: ID-less report matching one cluster → attached.

    Attached means it joins the existing event, so SM-6's trust rises with the second
    independent source rather than a second event appearing.
    """
    worker, producer, events = _worker()
    worker.handle(report(source="osv", aliases=["CVE-2026-1"]))
    worker.handle(report(source="ghsa", aliases=[], source_id="blog-1"))

    assert events.count() == 1
    published = _events_on(producer, NORMAL)
    assert published[-1].trust > published[0].trust
    assert [ref.source for ref in published[-1].sources] == ["osv", "ghsa"]


def test_sm7_a_critical_event_goes_to_the_critical_topic() -> None:
    """ADR-004: the lanes are separate topics, so the lane is *where it is published*,
    not only a field."""
    worker, producer, _ = _worker()
    worker.handle(report(severity=Severity.critical))

    assert len(producer.values_on(CRITICAL)) == 1
    assert producer.values_on(NORMAL) == []
    assert _events_on(producer, CRITICAL)[0].lane == "critical"


def test_sm7_a_malicious_package_goes_to_the_critical_topic() -> None:
    worker, producer, _ = _worker()
    worker.handle(
        report(
            aliases=["MAL-2026-1"],
            event_type=EventType.malicious_package,
            severity=None,
        )
    )
    assert len(producer.values_on(CRITICAL)) == 1


def test_sm2_an_epss_score_above_the_threshold_routes_to_critical() -> None:
    """SM-2 joined to SM-7: the daily EPSS score decides a lane.

    This is the join P1-4 deliberately left to P1-5 — the lookup existed, nothing
    consulted it.
    """
    worker, producer, _ = _worker(epss=FakeEpssLookup({"CVE-2026-1": 0.9}))
    worker.handle(report(aliases=["CVE-2026-1"], severity=Severity.low))

    published = _events_on(producer, CRITICAL)
    assert len(published) == 1
    assert published[0].epss == 0.9


def test_sm2_epss_is_looked_up_by_cve_alias_only() -> None:
    """EPSS is keyed by CVE, so a GHSA id must not be used as a lookup key."""
    worker, producer, _ = _worker(epss=FakeEpssLookup({"GHSA-xxxx": 0.9}))
    worker.handle(report(aliases=["GHSA-xxxx"], severity=Severity.low))

    assert producer.values_on(CRITICAL) == []
    assert _events_on(producer, NORMAL)[0].epss is None


# ----------------------------------------------- KEV at creation (amendment 3)


def test_p1_4_8a_a_new_event_for_a_listed_cve_is_exploited_at_creation() -> None:
    """Rudra's P1-5 amendment, item 3: check KEV when the event is created.

    Without this, a CVE already on the catalog would sit in the normal lane until the
    next reconcile — which is exactly the delay §8a exists to prevent.
    """
    kev = InMemoryKevStore()
    kev.upsert(kev_entry("CVE-2026-1"))
    worker, producer, _ = _worker(kev=kev)

    worker.handle(report(aliases=["CVE-2026-1"], severity=Severity.low))

    published = _events_on(producer, CRITICAL)
    assert len(published) == 1
    assert published[0].exploited is True
    assert producer.values_on(NORMAL) == []


def test_p1_4_8a_kev_is_consulted_by_cve_alias_only() -> None:
    """`kev_entry` is keyed by `cve_id` (P1-4), so only CVE aliases are looked up."""
    kev = InMemoryKevStore()
    kev.upsert(kev_entry("CVE-2026-1"))
    worker, producer, _ = _worker(kev=kev)

    worker.handle(report(aliases=["GHSA-xxxx"], severity=Severity.low))
    assert _events_on(producer, NORMAL)[0].exploited is False


# ------------------------------------------------------------------- SM-8


def test_sm8_a_later_report_adding_an_alias_bumps_version_and_republishes() -> None:
    """SM-8, stated literally: a later report adding an alias bumps `version` and
    re-publishes; consumers treat `(id, version)` as the idempotency unit."""
    worker, producer, _ = _worker()
    worker.handle(report(source="osv", aliases=["CVE-2026-1"]))
    worker.handle(report(source="ghsa", aliases=["GHSA-xxxx", "CVE-2026-1"]))

    published = _events_on(producer, NORMAL)
    assert [event.version for event in published] == [1, 2]
    assert published[0].event_id == published[1].event_id
    assert "GHSA-xxxx" in published[1].aliases


def test_sm8_a_later_report_adding_a_range_bumps_version() -> None:
    worker, producer, _ = _worker()
    worker.handle(report(ranges=[VersionRange(introduced="0", fixed="1.2")]))
    worker.handle(
        report(
            source="ghsa",
            aliases=["CVE-2026-0001", "GHSA-y"],
            ranges=[VersionRange(introduced="0", fixed="1.2")],
        )
    )
    assert [event.version for event in _events_on(producer, NORMAL)] == [1, 2]


def test_sm8_a_report_adding_no_new_fact_does_not_republish() -> None:
    """SM-4's duplicate drop happens at ingest, but a *replay* still reaches the worker.

    Re-publishing an unchanged event would hand every downstream part a new
    `(id, version)` for no reason, which is the churn SM-8's idempotency unit prevents.
    """
    worker, producer, events = _worker()
    duplicate = report()
    worker.handle(duplicate)
    worker.handle(duplicate)

    assert len(producer.values_on(NORMAL)) == 1
    assert events.count() == 1


def test_sm4_duplicate_delivery_of_one_raw_report_changes_nothing() -> None:
    """Spec 01 §Edge cases: duplicate delivery of the same raw report → no change."""
    worker, producer, events = _worker()
    duplicate = report()
    worker.handle(duplicate)
    before = (producer.values_on(NORMAL), events.count())
    worker.handle(duplicate)

    assert (producer.values_on(NORMAL), events.count()) == before


def test_sm8_a_lane_change_republishes_on_the_other_topic_with_a_new_version() -> None:
    """A severity upgrade moves the event between lanes, and ADR-004 makes those two
    different topics — so the bumped version has to appear on the critical one."""
    worker, producer, _ = _worker()
    worker.handle(report(source="osv", severity=Severity.high))
    worker.handle(
        report(source="ghsa", aliases=["CVE-2026-0001"], severity=Severity.critical)
    )

    assert [event.version for event in _events_on(producer, NORMAL)] == [1]
    critical = _events_on(producer, CRITICAL)
    assert [event.version for event in critical] == [2]
    assert critical[0].lane == "critical"


def test_sm8_the_stored_event_matches_the_last_published_version() -> None:
    """The store is what the reconcile pass and the next report read, so it must not
    lag behind the topic."""
    worker, producer, events = _worker()
    worker.handle(report(source="osv", aliases=["CVE-2026-1"]))
    worker.handle(report(source="ghsa", aliases=["GHSA-xxxx", "CVE-2026-1"]))

    published = _events_on(producer, NORMAL)[-1]
    stored = events.by_root(events.roots()[0])
    assert stored is not None
    assert stored.version == published.version
    assert stored.aliases == published.aliases


# ------------------------------------------------- the worker on `events.raw`


class FakeMessage:
    """Satisfies `MessageLike` (mirrors `tests/test_eventlog.py`'s fake)."""

    def __init__(self, topic: str, key: bytes | None, value: bytes | None) -> None:
        self._topic = topic
        self._key = key
        self._value = value

    def topic(self) -> str | None:
        return self._topic

    def key(self) -> bytes | None:
        return self._key

    def value(self) -> bytes | None:
        return self._value

    def partition(self) -> int | None:
        return 0

    def offset(self) -> int | None:
        return 0

    def error(self) -> object | None:
        return None


class FakeConsumer:
    """Satisfies `ConsumerLike`: hands over a scripted queue of messages."""

    def __init__(self, messages: list[FakeMessage]) -> None:
        self.queue = list(messages)
        self.committed: list[FakeMessage] = []
        self.subscribed: list[str] = []

    def subscribe(self, topics: list[str]) -> None:
        self.subscribed = list(topics)

    def poll(self, timeout: float = -1) -> FakeMessage | None:
        return self.queue.pop(0) if self.queue else None

    def commit_message(self, message: FakeMessage) -> None:
        self.committed.append(message)

    def close(self) -> None:
        return None


def test_sm3_the_worker_reads_events_raw_and_publishes_canonical_events() -> None:
    """SM-3 → SM-5: the worker's input is the `events.raw` topic, not a function call.

    Wired the way production will be, so the `key_of` choice is exercised: SM-4's
    `(source, source_id, content_hash)`, never the subject key `events.raw` is
    partitioned by.
    """
    worker, producer, events = _worker()
    first = report(source="osv", aliases=["CVE-2026-1"])
    second = report(source="ghsa", aliases=["GHSA-xxxx", "CVE-2026-1"])
    consumer = FakeConsumer(
        [
            FakeMessage(
                str(Topic.events_raw),
                subject_key(item.subject).encode(),
                item.model_dump_json().encode(),
            )
            for item in (first, second)
        ]
    )
    log = EventLogConsumer(
        consumer,
        RawReport,
        group=CONSUMER_GROUP,
        store=InMemoryProcessedKeyStore(),
        key_of=raw_report_key,
    )
    log.subscribe([Topic.events_raw])

    stats = log.run(worker.consume)

    assert consumer.subscribed == ["events.raw"]
    assert stats.handled == 2
    assert events.count() == 1
    assert [event.version for event in _events_on(producer, NORMAL)] == [1, 2]


def test_sm3_two_reports_about_one_package_are_not_deduped_by_the_kafka_key() -> None:
    """`events.raw` is keyed by subject (SM-3), so both reports carry the *same* key.

    If the consumer deduped on that key it would drop the second report entirely and the
    event would never reach version 2 — the exact bug `raw_report_key` exists to avoid.
    """
    worker, producer, _ = _worker()
    one = report(source="osv", aliases=["CVE-2026-1"])
    two = report(source="ghsa", aliases=["GHSA-xxxx", "CVE-2026-1"])
    assert subject_key(one.subject) == subject_key(two.subject)

    consumer = FakeConsumer(
        [
            FakeMessage(
                str(Topic.events_raw), b"pypi:requests", item.model_dump_json().encode()
            )
            for item in (one, two)
        ]
    )
    log = EventLogConsumer(
        consumer,
        RawReport,
        group=CONSUMER_GROUP,
        store=InMemoryProcessedKeyStore(),
        key_of=raw_report_key,
    )
    assert log.run(worker.consume).handled == 2
    assert len(producer.values_on(NORMAL)) == 2


def test_sm4_a_replayed_message_is_skipped_by_the_consumer() -> None:
    """At-least-once delivery plus SM-4: the same message twice does nothing twice."""
    worker, producer, _ = _worker()
    item = report()
    message = FakeMessage(
        str(Topic.events_raw), b"pypi:requests", item.model_dump_json().encode()
    )
    consumer = FakeConsumer([message, message])
    log = EventLogConsumer(
        consumer,
        RawReport,
        group=CONSUMER_GROUP,
        store=InMemoryProcessedKeyStore(),
        key_of=raw_report_key,
    )

    stats = log.run(worker.consume)
    assert (stats.handled, stats.skipped) == (1, 1)
    assert len(producer.values_on(NORMAL)) == 1
    assert len(consumer.committed) == 2


# ------------------------------------------- two clusters merging later (SM-5/SM-8)
#
# The case Rudra asked about: two clusters that each already produced an event are
# joined by a later report. Union-by-rank picks whichever root it likes, so without
# special handling one of the two events is simply stranded — never read again, never
# retired, while downstream parts still hold open suggestions against it.

EARLIER = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
LATER = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)

RANGE_ONE = VersionRange(introduced="0", fixed="1.2")
RANGE_TWO = VersionRange(introduced="2.0", fixed="2.1")


def _two_clusters(
    worker: DedupWorker,
) -> None:
    """Two events for one package that share no alias and no fingerprint."""
    worker.handle(
        report(
            source="osv",
            aliases=["CVE-2026-1"],
            ranges=[RANGE_ONE],
            published_at=EARLIER,
        )
    )
    worker.handle(
        report(
            source="ghsa",
            aliases=["GHSA-xxxx"],
            ranges=[RANGE_TWO],
            published_at=LATER,
        )
    )


def _bridging_report() -> RawReport:
    """A report naming both clusters' ids, which is what joins them."""
    return report(
        source="osv",
        source_id="bridge",
        aliases=["CVE-2026-1", "GHSA-xxxx"],
        ranges=[RANGE_ONE],
        published_at=LATER,
    )


def test_sm5_a_later_merge_leaves_exactly_one_event_for_the_joined_cluster() -> None:
    worker, _producer, events = _worker()
    _two_clusters(worker)
    assert events.count() == 2

    worker.handle(_bridging_report())

    # One cluster, one event — the stranded row is gone, not merely unreachable.
    assert events.count() == 1


def test_sm8_a_merged_cluster_keeps_the_older_events_id() -> None:
    """Rudra's requirement: the surviving `event_id` is stable and is the older one.

    Downstream parts key suggestions on `event_id` (ADR-005's delivery key hashes it),
    so the survivor has to be the event they already know about — and "older" is the
    only choice that does not depend on which root union-by-rank picked.
    """
    worker, producer, events = _worker()
    _two_clusters(worker)
    published = _events_on(producer, NORMAL)
    older = published[0].event_id
    younger = published[1].event_id
    assert older != younger

    worker.handle(_bridging_report())

    survivor = events.by_root(events.roots()[0])
    assert survivor is not None
    assert survivor.event_id == older
    assert survivor.version > published[0].version
    # and the survivor really did absorb the other cluster
    assert survivor.aliases == ["CVE-2026-1", "GHSA-xxxx"]
    assert survivor.first_seen_at == EARLIER
    # Three source rows — both clusters' plus the bridging report's — but SM-6 counts
    # `osv` once, so trust is 1 - (1-0.9)(1-0.9), not 1 - (1-0.9)^3.
    assert sorted(ref.source for ref in survivor.sources) == ["ghsa", "osv", "osv"]
    assert survivor.trust == pytest.approx(0.99)


def test_sm8_the_merged_event_is_republished_under_the_surviving_id() -> None:
    worker, producer, _events = _worker()
    _two_clusters(worker)
    older = _events_on(producer, NORMAL)[0].event_id

    worker.handle(_bridging_report())

    last = _events_on(producer, NORMAL)[-1]
    assert last.event_id == older
    assert producer.keys_on(NORMAL)[-1] == str(older)


def test_sm5_a_retired_event_id_is_announced_on_review_queue() -> None:
    """A merge is still announced to a human, alongside `_supersede`'s automatic
    republish (`test_sm5_a_cluster_merge_sets_superseded_by_and_republishes_the_
    retired_event` below), because it is rarer and higher-consequence than an
    ordinary version bump (PROP-009 amendment 2, PROP-011).
    """
    worker, producer, _events = _worker()
    _two_clusters(worker)
    published = _events_on(producer, NORMAL)
    older, younger = published[0].event_id, published[1].event_id

    worker.handle(_bridging_report())

    merges = [
        item for item in producer.values_on(REVIEW) if item["kind"] == "merged_clusters"
    ]
    assert len(merges) == 1
    assert str(younger) in merges[0]["refs"]
    assert str(older) in merges[0]["refs"]


def test_sm5_merging_is_idempotent_when_the_bridging_report_is_replayed() -> None:
    """The replay must not re-merge, re-publish or resurrect the retired event."""
    worker, producer, events = _worker()
    _two_clusters(worker)
    bridge = _bridging_report()
    worker.handle(bridge)
    after_first = (len(producer.values_on(NORMAL)), events.count())

    worker.handle(bridge)

    assert (len(producer.values_on(NORMAL)), events.count()) == after_first


def test_sm5_a_cluster_merge_sets_superseded_by_and_republishes_the_retired_event() -> (
    None
):
    """PROP-011 amendment 3 / PROP-009 amendment 2: the retired event is republished
    once, to its own lane topic, with `superseded_by` pointing at the survivor and its
    version bumped — not just announced on `review.queue`.
    """
    worker, producer, _events = _worker()
    _two_clusters(worker)
    published = _events_on(producer, NORMAL)
    older, younger = published[0].event_id, published[1].event_id
    younger_version = next(e.version for e in published if e.event_id == younger)

    worker.handle(_bridging_report())

    retired = [
        event for event in _events_on(producer, NORMAL) if event.event_id == younger
    ]
    assert retired[-1].superseded_by == older
    assert retired[-1].version == younger_version + 1


# -------------------------------------------------------- withdrawn / un-withdraw
#
# PROP-011, ROADMAP P1-9b: a withdrawal is per-source (`SourceRef.withdrawn`), and the
# cluster's own `CanonicalEvent.withdrawn` is only set once every source in it agrees.

WITHDRAWN_ALIAS = "CVE-2026-9"
EARLIER_WITHDRAWN = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
LATER_WITHDRAWN = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)


def _two_source_cluster(worker: DedupWorker) -> None:
    """One cluster, two independent sources agreeing on the same CVE."""
    worker.handle(report(source="osv", aliases=[WITHDRAWN_ALIAS]))
    worker.handle(report(source="ghsa", aliases=[WITHDRAWN_ALIAS]))


def test_sm8_a_partially_withdrawn_cluster_stays_not_withdrawn() -> None:
    """Amendment 1: one source withdrawing is not enough while another still stands
    behind the advisory."""
    worker, producer, _events = _worker()
    _two_source_cluster(worker)

    worker.handle(
        report(source="osv", aliases=[WITHDRAWN_ALIAS], withdrawn=EARLIER_WITHDRAWN)
    )

    assert _events_on(producer, NORMAL)[-1].withdrawn is None


def test_sm8_a_fully_withdrawn_cluster_is_withdrawn_and_republished() -> None:
    """Amendment 1: once every source agrees, the cluster is withdrawn, the latest of
    their timestamps wins, and the event is republished with a bumped version."""
    worker, producer, _events = _worker()
    _two_source_cluster(worker)
    worker.handle(
        report(source="osv", aliases=[WITHDRAWN_ALIAS], withdrawn=EARLIER_WITHDRAWN)
    )
    before = _events_on(producer, NORMAL)[-1]

    worker.handle(
        report(source="ghsa", aliases=[WITHDRAWN_ALIAS], withdrawn=LATER_WITHDRAWN)
    )

    after = _events_on(producer, NORMAL)[-1]
    assert after.withdrawn == LATER_WITHDRAWN
    assert after.version == before.version + 1


def test_sm8_an_un_withdrawn_source_reverses_and_republishes_the_cluster() -> None:
    """Amendment 2: a later, non-withdrawn report from a source that previously
    withdrew clears the cluster's `withdrawn` back to `None` and republishes."""
    worker, producer, _events = _worker()
    _two_source_cluster(worker)
    worker.handle(
        report(source="osv", aliases=[WITHDRAWN_ALIAS], withdrawn=EARLIER_WITHDRAWN)
    )
    worker.handle(
        report(source="ghsa", aliases=[WITHDRAWN_ALIAS], withdrawn=LATER_WITHDRAWN)
    )
    withdrawn_event = _events_on(producer, NORMAL)[-1]
    assert withdrawn_event.withdrawn is not None

    worker.handle(report(source="osv", aliases=[WITHDRAWN_ALIAS], withdrawn=None))

    after = _events_on(producer, NORMAL)[-1]
    assert after.withdrawn is None
    assert after.version == withdrawn_event.version + 1
