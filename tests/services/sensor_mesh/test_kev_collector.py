"""SM-1's CISA KEV lookup (PROP-008): not a `Collector`.

Confirmed against the live catalog (`WebFetch`, approved by Rudra, P1-4 session): top
level `catalogVersion` / `vulnerabilities[]`; entry `cveID`, `vendorProject`, `product`,
`vulnerabilityName`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`,
`shortDescription`, `cwes[]`. No package or ecosystem field anywhere, which is exactly
why this is a lookup and not a `Collector` — see `cisa_kev.py`'s module docstring.

Every test here is offline: the network is faked (`FakeKevSource`); the JSON body and
all of the parsing are real.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sudarshan_common.eventlog import EventLogProducer
from sudarshan_sensor_mesh.collectors.base import Collector, MalformedPayload
from sudarshan_sensor_mesh.collectors.cisa_kev import CURSOR_KEY, KevCollector
from sudarshan_sensor_mesh.ingest import DeadLetter, DeadLetterSink

from ._fakes import FakeBlobStore, FakeKevSource, FakeProducer, kev_catalog, kev_record


def _collector(
    *, source: FakeKevSource, sink: DeadLetterSink | None = None
) -> KevCollector:
    if sink is None:
        sink = DeadLetterSink(
            producer=EventLogProducer[DeadLetter](FakeProducer()), blobs=FakeBlobStore()
        )
    return KevCollector(source=source, deadletter=sink)


# --- the contract ------------------------------------------------------------


def test_sm1_kev_collector_is_not_a_collector_protocol_member() -> None:
    """PROP-008: KEV publishes nothing to `events.raw`, so it must not structurally
    satisfy `Collector` (which `IngestRunner`/`registry.COLLECTORS` trust blindly)."""
    collector = _collector(source=FakeKevSource(body=kev_catalog()))

    assert not isinstance(collector, Collector)
    assert collector.name == "cisa_kev"
    assert collector.base_trust == 0.9
    assert collector.schedule == timedelta(hours=1)


# --- mapping entries -----------------------------------------------------------


def test_sm1_kev_entries_parse_from_the_catalog() -> None:
    record = kev_record("CVE-2021-44228.json")
    source = FakeKevSource(body=kev_catalog(record))

    entries = list(_collector(source=source).fetch_catalog({}))

    assert len(entries) == 1
    entry = entries[0]
    assert entry.cve_id == "CVE-2021-44228"
    assert entry.vendor_project == "Apache"
    assert entry.product == "Log4j2"
    assert entry.vulnerability_name == record["vulnerabilityName"]
    assert entry.date_added.isoformat() == "2021-12-10"
    assert entry.due_date.isoformat() == "2021-12-24"
    assert entry.known_ransomware_campaign_use == "Known"
    assert entry.short_description == record["shortDescription"]
    assert entry.cwes == ["CWE-20", "CWE-400", "CWE-502"]


def test_sm1_kev_multiple_entries_all_parse() -> None:
    records = [
        kev_record("CVE-2021-44228.json"),
        kev_record("CVE-2017-0144.json"),
        kev_record("CVE-2023-23397.json"),
    ]
    source = FakeKevSource(body=kev_catalog(*records))

    entries = list(_collector(source=source).fetch_catalog({}))

    assert {e.cve_id for e in entries} == {
        "CVE-2021-44228",
        "CVE-2017-0144",
        "CVE-2023-23397",
    }


# --- the cursor (catalogVersion, spec 01 §Interfaces) ------------------------


def test_sm1_kev_skips_a_poll_when_catalog_version_is_unchanged() -> None:
    record = kev_record("CVE-2021-44228.json")
    source = FakeKevSource(body=kev_catalog(record, catalog_version="2026.12.14"))

    entries = list(_collector(source=source).fetch_catalog({CURSOR_KEY: "2026.12.14"}))

    assert entries == []


def test_sm1_kev_returns_entries_when_catalog_version_changed() -> None:
    record = kev_record("CVE-2021-44228.json")
    source = FakeKevSource(body=kev_catalog(record, catalog_version="2026.12.15"))

    entries = list(_collector(source=source).fetch_catalog({CURSOR_KEY: "2026.12.14"}))

    assert [e.cve_id for e in entries] == ["CVE-2021-44228"]


def test_sm1_kev_cursor_after_is_the_fetched_catalog_version() -> None:
    record = kev_record("CVE-2021-44228.json")
    collector = _collector(
        source=FakeKevSource(body=kev_catalog(record, catalog_version="2026.12.15"))
    )

    list(collector.fetch_catalog({CURSOR_KEY: "2026.12.14"}))

    assert collector.advance_cursor({CURSOR_KEY: "2026.12.14"}) == {
        CURSOR_KEY: "2026.12.15"
    }


def test_sm1_kev_cursor_after_holds_previous_when_nothing_was_fetched() -> None:
    """Mirrors `osv.py`/`ghsa.py`'s rule: no batch, no guessed cursor move."""
    collector = _collector(source=FakeKevSource(body=kev_catalog()))
    previous = {CURSOR_KEY: "2026.12.14"}

    assert collector.advance_cursor(previous) == previous


# --- the two failure modes ---------------------------------------------------


def test_sm1_kev_entry_missing_cve_id_is_dead_lettered_and_iteration_continues() -> (
    None
):
    producer = FakeProducer()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](producer), blobs=FakeBlobStore()
    )
    good = kev_record("CVE-2021-44228.json")
    broken = {**kev_record("CVE-2017-0144.json")}
    del broken["cveID"]
    source = FakeKevSource(body=kev_catalog(broken, good))

    entries = list(_collector(source=source, sink=sink).fetch_catalog({}))

    assert [e.cve_id for e in entries] == ["CVE-2021-44228"]
    assert sum(sink.counts.values()) == 1
    assert producer.keys_on("events.deadletter")


def test_sm1_kev_entry_with_unparsable_date_is_dead_lettered() -> None:
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](FakeProducer()), blobs=FakeBlobStore()
    )
    broken = {**kev_record("CVE-2021-44228.json"), "dateAdded": "not-a-date"}
    source = FakeKevSource(body=kev_catalog(broken))

    entries = list(_collector(source=source, sink=sink).fetch_catalog({}))

    assert entries == []
    assert sum(sink.counts.values()) == 1


def test_sm1_kev_whole_catalog_not_a_json_object_raises_malformed_payload() -> None:
    source = FakeKevSource(body=b"[]")

    with pytest.raises(MalformedPayload):
        list(_collector(source=source).fetch_catalog({}))


def test_sm1_kev_catalog_missing_vulnerabilities_raises_malformed_payload() -> None:
    source = FakeKevSource(body=b'{"catalogVersion": "2026.12.14"}')

    with pytest.raises(MalformedPayload):
        list(_collector(source=source).fetch_catalog({}))


def test_sm1_kev_unreadable_json_raises_malformed_payload() -> None:
    source = FakeKevSource(body=b"not json")

    with pytest.raises(MalformedPayload):
        list(_collector(source=source).fetch_catalog({}))


def test_sm1_kev_source_unavailable_propagates() -> None:
    from sudarshan_sensor_mesh.collectors.base import SourceUnavailable

    source = FakeKevSource(raises=SourceUnavailable("503", retry_after=30.0))

    with pytest.raises(SourceUnavailable):
        list(_collector(source=source).fetch_catalog({}))


def test_sm1_kev_hostile_cve_id_cannot_escape_the_raw_prefix() -> None:
    blobs = FakeBlobStore()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](FakeProducer()), blobs=blobs
    )
    hostile = {**kev_record("CVE-2021-44228.json"), "cveID": "../../../etc/passwd"}
    source = FakeKevSource(body=kev_catalog(hostile))

    entries = list(_collector(source=source, sink=sink).fetch_catalog({}))

    assert entries == []
    assert all(key.startswith("raw/cisa_kev/") for key in blobs.objects)
    assert all(".." not in key for key in blobs.objects)
