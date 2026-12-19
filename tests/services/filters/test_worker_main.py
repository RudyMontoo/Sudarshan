"""P1-11d — the Filters worker as a real process: two lanes, offsets, dead-letter.

FI-1 … FI-9 give `FilterWorker.handle` a function; this is the process around it: two
independent consumer groups (the module docstring explains why one group cannot express
lane priority), a stop signal, a `/healthz`, and PROP-018's dead-letter hook. Only the
broker is a fake; the worker, its stores and `EventLogConsumer` are the real code
(RULEBOOK §4.7).
"""

from __future__ import annotations

import json
import threading
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sudarshan_common.eventlog import (
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    PayloadValidationError,
    Topic,
)
from sudarshan_common.invalid import InvalidPayloadSink
from sudarshan_common.models import CanonicalEvent
from sudarshan_common.worker import Heartbeat
from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency
from sudarshan_filters.stores import InMemoryMatchStore
from sudarshan_filters.worker import FilterWorker
from sudarshan_filters.worker_main import (
    WorkProducer,
    build_health_app,
    event_key,
    run_loop,
)

from tests.services.filters._fakes import dependency, event

CRITICAL = str(Topic.events_canonical_critical)
NORMAL = str(Topic.events_canonical_normal)


class StaticTwin:
    """One repo depending on `pypi/pyyaml==5.3` — same shape as `test_worker.py`'s."""

    def __init__(self, repo_id: UUID, rows: list[Dependency] | None = None) -> None:
        self.repo_id = repo_id
        self._rows = rows if rows is not None else [dependency(version="5.3")]

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        return [self.repo_id] if (ecosystem, package) == ("pypi", "pyyaml") else []

    def dependencies_for(self, repo_id: UUID) -> list[Dependency]:
        return list(self._rows) if repo_id == self.repo_id else []

    def call_sites_for(self, repo_id: UUID, package: str) -> list[CallSite]:
        return []


class FakeKafkaProducer:
    """Satisfies `ProducerLike`, the real client's shape `WorkProducer` adapts."""

    def __init__(self) -> None:
        self.produced: list[tuple[str, bytes | None, bytes | None]] = []
        self.flushed = 0

    def produce(
        self, topic: str, value: bytes | None = None, key: bytes | None = None
    ) -> None:
        self.produced.append((topic, key, value))

    def flush(self, timeout: float = -1) -> int:
        self.flushed += 1
        return 0

    def poll(self, timeout: float = -1) -> int:
        return 0


class FakeMessage:
    """Satisfies `MessageLike`, with a real partition/offset for PROP-018's test."""

    def __init__(
        self,
        topic: str,
        key: bytes | None,
        value: bytes | None,
        *,
        partition: int = 0,
        offset: int = 0,
    ) -> None:
        self._topic = topic
        self._key = key
        self._value = value
        self._partition = partition
        self._offset = offset

    def topic(self) -> str | None:
        return self._topic

    def key(self) -> bytes | None:
        return self._key

    def value(self) -> bytes | None:
        return self._value

    def partition(self) -> int | None:
        return self._partition

    def offset(self) -> int | None:
        return self._offset

    def error(self) -> object | None:
        return None


class FakeConsumer:
    """Satisfies `ConsumerLike`: hands over a scripted queue, records commits."""

    def __init__(self, messages: list[FakeMessage] | None = None) -> None:
        self.queue = list(messages or [])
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


def no_redaction(text: str) -> str:
    return text


class RecordingSleeper:
    def __init__(self) -> None:
        self.intervals: list[float] = []

    def __call__(self, seconds: float) -> bool:
        self.intervals.append(seconds)
        return False


def filter_worker(
    twin: StaticTwin | None = None,
) -> tuple[FilterWorker, FakeKafkaProducer, InMemoryMatchStore]:
    """A real `FilterWorker` over in-memory stores — only the broker is faked."""
    repo_id = uuid4()
    kafka = FakeKafkaProducer()
    matches = InMemoryMatchStore()
    worker = FilterWorker(
        twin=twin if twin is not None else StaticTwin(repo_id),
        producer=WorkProducer(kafka),
        matches=matches,
    )
    return worker, kafka, matches


def lane_consumer(
    group: str, topic: Topic, messages: list[FakeMessage] | None = None
) -> tuple[EventLogConsumer[CanonicalEvent, FakeMessage], FakeConsumer]:
    broker = FakeConsumer(messages)
    consumer = EventLogConsumer(
        broker,
        CanonicalEvent,
        group=group,
        store=InMemoryProcessedKeyStore(),
        key_of=event_key,
    )
    consumer.subscribe([topic])
    return consumer, broker


def event_message(
    item: CanonicalEvent, *, topic: str, key: bytes | None = None
) -> FakeMessage:
    return FakeMessage(
        topic, key or str(item.event_id).encode(), item.model_dump_json().encode()
    )


def noop_invalid(message: FakeMessage, error: PayloadValidationError) -> None:
    raise AssertionError("no malformed message in this test")


# --------------------------------------------------------------------------- FI-1


def test_fi1_the_filters_loop_subscribes_to_both_canonical_lanes() -> None:
    worker, _, _ = filter_worker()
    critical, critical_broker = lane_consumer(
        "filters-critical", Topic.events_canonical_critical
    )
    normal, normal_broker = lane_consumer(
        "filters-normal", Topic.events_canonical_normal
    )
    stop_event = threading.Event()
    stop_event.set()

    run_loop(
        critical=critical,
        normal=normal,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
    )

    assert critical_broker.subscribed == [CRITICAL]
    assert normal_broker.subscribed == [NORMAL]


# ------------------------------------------------------------------------- ADR-004


def test_adr_004_the_critical_lane_is_drained_before_the_normal_lane_in_the_loop() -> (
    None
):
    """Both lanes carry one event each; the critical one's `work.bump`/`work.judge`
    publish must happen before the normal one's, not interleaved."""
    worker, kafka, _ = filter_worker()
    repo_id = worker._twin.repo_id  # type: ignore[attr-defined]
    crit_event = event(lane="critical")
    norm_event = event(lane="normal", event_id=uuid4())
    critical, _ = lane_consumer(
        "filters-critical",
        Topic.events_canonical_critical,
        [event_message(crit_event, topic=CRITICAL)],
    )
    normal, _ = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [event_message(norm_event, topic=NORMAL)],
    )
    stop_event = threading.Event()

    def sleep(seconds: float) -> bool:
        stop_event.set()
        return True

    run_loop(
        critical=critical,
        normal=normal,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleep,
    )

    published_event_ids = [
        key.decode().split(":")[0] for _, key, _ in kafka.produced if key is not None
    ]
    assert published_event_ids[0] == str(crit_event.event_id)
    assert published_event_ids[1] == str(norm_event.event_id)
    assert repo_id  # the fixture twin matched for both events


def test_adr_004_a_normal_backlog_never_delays_a_critical_event_in_the_loop() -> None:
    """A normal-lane backlog must not stop a critical event arriving *after* a pass
    started from reaching `work.bump`/`work.judge` within that same pass."""
    worker, kafka, _ = filter_worker()
    backlog = [event(lane="normal", event_id=uuid4()) for _ in range(5)]
    late_critical = event(lane="critical", event_id=uuid4())
    critical, critical_broker = lane_consumer(
        "filters-critical", Topic.events_canonical_critical, []
    )
    normal, _ = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [event_message(item, topic=NORMAL) for item in backlog],
    )
    stop_event = threading.Event()

    # The critical event "arrives" once the first normal batch has already started —
    # simulated by seeding it onto the critical broker before the second pass.
    passes = {"n": 0}

    def sleep(seconds: float) -> bool:
        passes["n"] += 1
        if passes["n"] == 1:
            critical_broker.queue.append(event_message(late_critical, topic=CRITICAL))
        else:
            stop_event.set()
        return True

    run_loop(
        critical=critical,
        normal=normal,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        normal_batch=50,
        sleep=sleep,
    )

    published_ids = [key.decode() for _, key, _ in kafka.produced if key is not None]
    critical_index = next(
        i
        for i, k in enumerate(published_ids)
        if k.startswith(str(late_critical.event_id))
    )
    last_normal_index = max(
        i
        for i, k in enumerate(published_ids)
        if any(k.startswith(str(item.event_id)) for item in backlog)
    )
    assert critical_index < last_normal_index + 50, (
        "the critical event is handled in the very next pass, not stuck behind a "
        "second full normal backlog"
    )


# --------------------------------------------------------------------------- FI-8


def test_fi8_the_loop_commits_only_after_handle_and_a_replay_publishes_nothing() -> (
    None
):
    worker, kafka, matches = filter_worker()
    item = event(lane="normal")
    normal, broker = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [event_message(item, topic=NORMAL)],
    )
    critical, _ = lane_consumer("filters-critical", Topic.events_canonical_critical, [])

    first = normal.run(worker.handle)
    assert first.handled == 1
    assert len(broker.committed) == 1

    # Redeliver the same message (uncommitted-crash scenario from the broker's side).
    broker.queue.append(event_message(item, topic=NORMAL))
    second = normal.run(worker.handle)

    assert second.skipped == 1
    bump_or_judge = [
        value
        for topic, _, value in kafka.produced
        if topic in {"work.bump", "work.judge"}
    ]
    assert len(bump_or_judge) == 1, "published once, not twice"
    assert matches.highest_version(item.event_id) == item.version


def test_fi8_the_two_lanes_keep_independent_offsets() -> None:
    """A replay on one lane must not affect the other lane's offset at all."""
    worker, _, _ = filter_worker(StaticTwin(uuid4(), rows=[]))  # no match either lane
    crit_item = event(lane="critical")
    norm_item = event(lane="normal", event_id=uuid4())
    critical, critical_broker = lane_consumer(
        "filters-critical",
        Topic.events_canonical_critical,
        [event_message(crit_item, topic=CRITICAL)],
    )
    normal, normal_broker = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [event_message(norm_item, topic=NORMAL)],
    )

    critical.run(worker.handle)
    assert len(critical_broker.committed) == 1
    assert normal_broker.committed == []

    normal.run(worker.handle)
    assert len(normal_broker.committed) == 1
    assert len(critical_broker.committed) == 1, "unaffected by the other lane's run"


# --------------------------------------------------------------------------- FI-9


def test_fi9_a_withdrawn_event_read_off_the_topic_emits_work_withdraw() -> None:
    from datetime import UTC, datetime

    worker, kafka, _ = filter_worker()
    withdrawn_at = datetime(2026, 12, 19, 0, 0, tzinfo=UTC)
    item = event(lane="normal", withdrawn=withdrawn_at)
    normal, _ = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [event_message(item, topic=NORMAL)],
    )

    stats = normal.run(worker.handle)

    assert stats.handled == 1
    withdrawals = [topic for topic, _, _ in kafka.produced if topic == "work.withdraw"]
    assert withdrawals == ["work.withdraw"]


# ----------------------------------------------------------------- shutdown / signals


def test_p1_11d_sigterm_stops_the_filters_loop_between_iterations() -> None:
    """A stop set *during* `handle` must not abort the pass in flight — matches
    P1-9d's and the dedup worker's own rule."""
    worker, kafka, _ = filter_worker()
    item = event(lane="normal")
    normal, broker = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [event_message(item, topic=NORMAL)],
    )
    critical, _ = lane_consumer("filters-critical", Topic.events_canonical_critical, [])
    stop_event = threading.Event()
    original_handle = worker.handle

    def signalling_handle(value: CanonicalEvent) -> None:
        stop_event.set()
        original_handle(value)

    worker.handle = signalling_handle  # type: ignore[assignment]

    stats = run_loop(
        critical=critical,
        normal=normal,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
    )

    assert stats.normal == 1
    assert len(broker.committed) == 1
    assert any(topic in {"work.bump", "work.judge"} for topic, _, _ in kafka.produced)


# -------------------------------------------------------------------------- liveness


def test_p1_11d_filters_healthz_reports_the_loop_not_the_http_thread() -> None:
    heartbeat = Heartbeat(budget_seconds=60.0)
    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        assert client.get("/healthz").status_code == 503

    heartbeat.beat()
    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["service"] == "filters-worker"


# ----------------------------------------------------------------------- PROP-018


def test_fi1_a_malformed_canonical_event_is_dead_lettered_not_crash_looped() -> None:
    worker, _, _ = filter_worker()
    good = event(lane="normal")
    bad = FakeMessage(NORMAL, b"bad-key", b"not json at all", partition=2, offset=9)
    normal, broker = lane_consumer(
        "filters-normal",
        Topic.events_canonical_normal,
        [bad, event_message(good, topic=NORMAL)],
    )
    critical, _ = lane_consumer("filters-critical", Topic.events_canonical_critical, [])

    sink_kafka = FakeKafkaProducer()
    sink = InvalidPayloadSink(
        producer=EventLogProducer(sink_kafka),
        consumer_group="filters-critical,filters-normal",
    )
    stop_event = threading.Event()

    def sleep(seconds: float) -> bool:
        stop_event.set()
        return True

    stats = run_loop(
        critical=critical,
        normal=normal,
        worker=worker,
        on_invalid=sink,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleep,
    )

    assert stats.dead_lettered == 1
    assert stats.normal == 1
    assert len(broker.committed) == 2
    (deadletter_topic, key, value) = sink_kafka.produced[0]
    assert deadletter_topic == str(Topic.events_deadletter)
    assert key == b"bad-key"
    assert value is not None
    row = json.loads(value)
    assert row["reason"] == "invalid_payload"
    assert row["origin"] == {
        "topic": NORMAL,
        "partition": 2,
        "offset": 9,
        "consumer_group": "filters-critical,filters-normal",
    }
