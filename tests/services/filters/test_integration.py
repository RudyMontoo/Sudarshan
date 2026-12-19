"""P1-11d — the real pipeline against compose's Redpanda and Postgres.

Marked `integration`, so `make check` never runs it (the gate stays offline). Run it
with `make test-integration` after `docker compose up -d`. Skips with a reason when
either is unreachable, the same shape as `tests/services/sensor_mesh/test_integration
.py`.

What this proves that no unit test can: a `RawReport` produced to the real
`events.raw` really does come back out as a real `CanonicalEvent` on
`events.canonical.normal`, and that event really does turn into a `match` row and a
real `work.bump`/`work.judge` message — the whole chain spec 01's and spec 03's
topics describe, driven by `EventLogConsumer`/`EventLogProducer` against the real
broker, not by calling `DedupWorker.consume`/`FilterWorker.handle` directly as every
other test here does.

Every group id carries a `test-` prefix and a per-run UUID, so this never shares an
offset with the live `sensor-mesh-dedup` / `filters-critical` / `filters-normal`
groups a `docker compose up -d` leaves running, and a fresh `earliest` read replays
only messages this test (or an earlier run of it) produced — all keyed by a
per-run-unique package name, so an old run's rows can never match a new one's.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sudarshan_common.db import apply_schema, connect, postgres_dsn
from sudarshan_common.eventlog import (
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    Topic,
    confluent_consumer,
    confluent_producer,
)
from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    PackageSubject,
    RawReport,
    Severity,
    VersionRange,
)
from sudarshan_filters.rank import Weights
from sudarshan_filters.stores import PostgresMatchStore, PostgresTwinLookup
from sudarshan_filters.worker import FilterWorker
from sudarshan_filters.worker_main import WorkProducer, event_key
from sudarshan_sensor_mesh.collectors.epss import EpssLookup
from sudarshan_sensor_mesh.keys import subject_key
from sudarshan_sensor_mesh.stores import (
    PostgresCanonicalEventStore,
    PostgresDedupStore,
    PostgresKevStore,
)
from sudarshan_sensor_mesh.worker import DedupWorker, ReviewItem, raw_report_key

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def conn() -> Iterator[Any]:
    """A connection to compose's Postgres, with the schema applied."""
    try:
        connection = connect()
    except Exception as exc:  # pragma: no cover - depends on the laptop
        pytest.skip(f"Postgres not reachable at {postgres_dsn()}: {exc}")
    try:
        apply_schema(connection)
        yield connection
    finally:
        connection.close()


@pytest.fixture
def broker_producer() -> Iterator[Any]:
    """A real librdkafka producer, skipping if Redpanda is unreachable."""
    try:
        producer = confluent_producer()
        producer.list_topics(timeout=5.0)
    except Exception as exc:  # pragma: no cover - depends on the laptop
        pytest.skip(f"Redpanda not reachable: {exc}")
    try:
        yield producer
    finally:
        producer.flush()


@pytest.fixture
def unique() -> str:
    return uuid.uuid4().hex[:12]


@pytest.fixture
def repo_id(conn: Any, unique: str) -> Iterator[uuid.UUID]:
    new_id = uuid.uuid4()
    conn.execute(
        "INSERT INTO repo (id, url, default_branch) VALUES (%s, %s, 'main')",
        (new_id, f"https://github.com/o/p1-11d-{unique}"),
    )
    conn.execute(
        "INSERT INTO dependency (repo_id, ecosystem, package, version, "
        "manifest_path, direct, scope, pinned, vendored) "
        "VALUES (%s, 'pypi', %s, '1.0.0', 'requirements.txt', true, 'runtime', "
        "true, false)",
        (new_id, f"p1-11d-{unique}"),
    )
    conn.commit()
    try:
        yield new_id
    finally:
        conn.execute("DELETE FROM repo WHERE id = %s", (new_id,))
        conn.commit()


def test_p1_11d_a_raw_report_published_to_redpanda_becomes_a_match_row(
    conn: Any,
    broker_producer: Any,
    unique: str,
    repo_id: uuid.UUID,
) -> None:
    package = f"p1-11d-{unique}"
    report = RawReport(
        report_id=uuid.uuid4(),
        source="osv",
        source_id=f"TEST-{unique}",
        source_url=None,
        fetched_at=datetime.now(UTC),
        published_at=None,
        event_type=EventType.vulnerability,
        aliases=[f"CVE-TEST-{unique}"],
        subject=PackageSubject(
            kind="package",
            ecosystem="pypi",
            name=package,
            ranges=[VersionRange(introduced="0", fixed="1.0.1")],
        ),
        severity=Severity.high,
        cvss=7.5,
        epss=None,
        exploited=False,
        summary="integration test advisory",
        raw_uri=f"s3://sudarshan/raw/osv/2026/12/19/TEST-{unique}.json",
        injection_flags=[],
        withdrawn=None,
    )

    # --- publish the one real message this test drives the whole pipeline from ---
    raw_producer = EventLogProducer[RawReport](broker_producer)
    raw_producer.publish(
        Topic.events_raw, key=subject_key(report.subject), value=report
    )
    raw_producer.flush()

    # --- SM-5: the dedup worker, for real, against the real topic ---
    dedup_group = f"test-dedup-{unique}"
    dedup_consumer = EventLogConsumer(
        confluent_consumer(dedup_group),
        RawReport,
        group=dedup_group,
        store=InMemoryProcessedKeyStore(),
        key_of=raw_report_key,
        timeout=5.0,
    )
    dedup_consumer.subscribe([Topic.events_raw])
    dedup_worker = DedupWorker(
        dedup=PostgresDedupStore(conn),
        events=PostgresCanonicalEventStore(conn),
        kev=PostgresKevStore(conn),
        epss=EpssLookup(),
        producer=EventLogProducer[CanonicalEvent](confluent_producer()),
        reviews=EventLogProducer[ReviewItem](confluent_producer()),
        epss_critical=0.5,
    )
    try:
        dedup_consumer.run(dedup_worker.consume, max_messages=200)
    finally:
        dedup_consumer.close()

    # --- read the canonical event back off its real lane topic ---
    normal_group = f"test-normal-{unique}"
    normal_consumer = EventLogConsumer(
        confluent_consumer(normal_group),
        CanonicalEvent,
        group=normal_group,
        store=InMemoryProcessedKeyStore(),
        key_of=event_key,
        timeout=5.0,
    )
    normal_consumer.subscribe([Topic.events_canonical_normal])
    seen: list[CanonicalEvent] = []
    try:
        normal_consumer.run(seen.append, max_messages=500)
    finally:
        normal_consumer.close()
    ours = [event for event in seen if event.subject == report.subject]
    assert ours, (
        "no canonical event for this test's package arrived on "
        "events.canonical.normal — the dedup worker never published it"
    )
    canonical = ours[-1]

    # --- FI-1 … FI-9: the Filters worker, for real, against the real topic ---
    filters_group = f"test-filters-normal-{unique}"
    filters_consumer = EventLogConsumer(
        confluent_consumer(filters_group),
        CanonicalEvent,
        group=filters_group,
        store=InMemoryProcessedKeyStore(),
        key_of=event_key,
        timeout=5.0,
    )
    filters_consumer.subscribe([Topic.events_canonical_normal])
    matches = PostgresMatchStore(conn)
    filters_worker = FilterWorker(
        twin=PostgresTwinLookup(conn),
        producer=WorkProducer(confluent_producer()),
        matches=matches,
        weights=Weights(),
    )
    try:
        filters_consumer.run(filters_worker.handle, max_messages=500)
    finally:
        filters_consumer.close()

    # --- the assertion the whole test exists for: one match row, this exact key ---
    row = matches.live_for(canonical.event_id)
    assert row is not None, (
        f"no match row for event {canonical.event_id} — the Filters worker never "
        "recorded FI-8's decision"
    )
    assert row.repo_id == repo_id
    assert row.route == "bump", (
        "a patch-sized fix on a pinned, direct, runtime dependency routes to "
        f"work.bump (FI-6); got {row.route!r}"
    )

    # --- and the real message landed on the real work.bump topic ---
    bump_group = f"test-work-bump-{unique}"
    bump_consumer = confluent_consumer(bump_group)
    bump_consumer.subscribe([str(Topic.work_bump)])
    found_key = False
    expected_key = f"{canonical.event_id}:{canonical.version}"
    for _ in range(500):
        message = bump_consumer.poll(2.0)
        if message is None:
            break
        bump_consumer.commit_message(message)
        key = message.key()
        if key is not None and key.decode() == str(canonical.event_id):
            found_key = True
            break
    bump_consumer.close()
    assert found_key, (
        f"no work.bump message keyed {canonical.event_id!r} — expected key shape "
        f"matches {expected_key!r}'s event_id"
    )
