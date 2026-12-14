"""`sync_once`: load cursor → `fetch_catalog` → upsert → save cursor (PROP-008).

Mirrors `IngestRunner.run_once`'s ordering rule, just without a Kafka publish: write the
data first, move the cursor second, so a crash in between replays rather than skips.
"""

from __future__ import annotations

from sudarshan_common.eventlog import EventLogProducer
from sudarshan_sensor_mesh.collectors.base import SourceUnavailable
from sudarshan_sensor_mesh.collectors.cisa_kev import (
    CURSOR_KEY,
    KevCollector,
    KevOutcome,
    sync_once,
)
from sudarshan_sensor_mesh.ingest import DeadLetter, DeadLetterSink
from sudarshan_sensor_mesh.stores import InMemoryCursorStore, InMemoryKevStore

from ._fakes import FakeBlobStore, FakeKevSource, FakeProducer, kev_catalog, kev_record


def _sink() -> DeadLetterSink:
    return DeadLetterSink(
        producer=EventLogProducer[DeadLetter](FakeProducer()), blobs=FakeBlobStore()
    )


def test_sm1_kev_sync_upserts_every_entry_and_advances_the_cursor() -> None:
    records = [kev_record("CVE-2021-44228.json"), kev_record("CVE-2017-0144.json")]
    kev = KevCollector(
        source=FakeKevSource(body=kev_catalog(*records, catalog_version="2026.12.15")),
        deadletter=_sink(),
    )
    store = InMemoryKevStore()
    cursors = InMemoryCursorStore()

    stats = sync_once(kev=kev, store=store, cursors=cursors, deadletter=_sink())

    assert stats.outcome is KevOutcome.ok
    assert stats.upserted == 2
    assert stats.cursor_advanced is True
    assert store.get("CVE-2021-44228") is not None
    assert store.get("CVE-2017-0144") is not None
    assert cursors.load("cisa_kev") == {CURSOR_KEY: "2026.12.15"}


def test_sm1_kev_sync_on_an_unchanged_catalog_upserts_nothing() -> None:
    cursors = InMemoryCursorStore()
    cursors.save("cisa_kev", {CURSOR_KEY: "2026.12.14"})
    kev = KevCollector(
        source=FakeKevSource(
            body=kev_catalog(
                kev_record("CVE-2021-44228.json"), catalog_version="2026.12.14"
            )
        ),
        deadletter=_sink(),
    )
    store = InMemoryKevStore()

    stats = sync_once(kev=kev, store=store, cursors=cursors, deadletter=_sink())

    assert stats.outcome is KevOutcome.ok
    assert stats.upserted == 0
    assert store.get("CVE-2021-44228") is None


def test_sm1_kev_sync_on_source_unavailable_touches_neither_store_nor_cursor() -> None:
    cursors = InMemoryCursorStore()
    cursors.save("cisa_kev", {CURSOR_KEY: "2026.12.14"})
    kev = KevCollector(
        source=FakeKevSource(raises=SourceUnavailable("503")), deadletter=_sink()
    )
    store = InMemoryKevStore()

    stats = sync_once(kev=kev, store=store, cursors=cursors, deadletter=_sink())

    assert stats.outcome is KevOutcome.source_unavailable
    assert stats.cursor_advanced is False
    assert cursors.load("cisa_kev") == {CURSOR_KEY: "2026.12.14"}
    assert store.get("CVE-2021-44228") is None


def test_sm1_kev_sync_on_malformed_catalog_dead_letters_and_holds_the_cursor() -> None:
    producer = FakeProducer()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](producer), blobs=FakeBlobStore()
    )
    cursors = InMemoryCursorStore()
    kev = KevCollector(source=FakeKevSource(body=b"not json"), deadletter=_sink())
    store = InMemoryKevStore()

    stats = sync_once(kev=kev, store=store, cursors=cursors, deadletter=sink)

    assert stats.outcome is KevOutcome.malformed_catalog
    assert stats.cursor_advanced is False
    assert sum(sink.counts.values()) == 1
    assert cursors.load("cisa_kev") is None
