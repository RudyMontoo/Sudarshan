"""P1-11d — the dedup worker as a real process: loop, offsets, dead-letter, liveness.

SM-3/SM-5 give `DedupWorker.consume` a function; this is the process around it —
`events.raw` in, a stop signal, a `/healthz`, and PROP-018's dead-letter hook. Only the
broker is a fake (satisfying `ConsumerLike`/`ProducerLike`); the dedup worker, its
stores and `EventLogConsumer` are the real code (RULEBOOK §4.7).
"""

from __future__ import annotations

import logging
import threading

import pytest
from fastapi.testclient import TestClient
from sudarshan_common.eventlog import (
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    PayloadValidationError,
    Topic,
)
from sudarshan_common.invalid import InvalidPayloadSink
from sudarshan_common.models import RawReport
from sudarshan_common.worker import Heartbeat
from sudarshan_sensor_mesh.collectors.epss import EpssScore
from sudarshan_sensor_mesh.stores import (
    InMemoryCanonicalEventStore,
    InMemoryDedupStore,
    InMemoryKevStore,
)
from sudarshan_sensor_mesh.worker import CONSUMER_GROUP, DedupWorker, raw_report_key
from sudarshan_sensor_mesh.worker_main import build_health_app, run_loop

from tests._support import fake_secret
from tests.services.sensor_mesh._fakes import FakeProducer, report

NORMAL = str(Topic.events_canonical_normal)
RAW = str(Topic.events_raw)


class FakeEpssLookup:
    def score_for(self, cve_id: str) -> EpssScore | None:
        return None


def no_redaction(text: str) -> str:
    return text


class RecordingSleeper:
    def __init__(self) -> None:
        self.intervals: list[float] = []

    def __call__(self, seconds: float) -> bool:
        self.intervals.append(seconds)
        return False


class FakeMessage:
    """Satisfies `MessageLike` (mirrors `test_dedup_worker.py`'s fake, with a real
    partition/offset so PROP-018's dead-letter origin can be checked)."""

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

    def __init__(self, messages: list[FakeMessage]) -> None:
        self.queue = list(messages)
        self.committed: list[FakeMessage] = []
        self.subscribed: list[str] = []
        self._last: FakeMessage | None = None

    def subscribe(self, topics: list[str]) -> None:
        self.subscribed = list(topics)

    def poll(self, timeout: float = -1) -> FakeMessage | None:
        if not self.queue:
            return None
        self._last = self.queue.pop(0)
        return self._last

    def commit_message(self, message: FakeMessage) -> None:
        self.committed.append(message)

    def close(self) -> None:
        return None

    def redeliver(self) -> None:
        """What a broker does when a handler crashed before the offset was committed."""
        if self._last is not None:
            self.queue.insert(0, self._last)


def dedup_worker() -> tuple[DedupWorker, FakeProducer]:
    """A real `DedupWorker` over in-memory stores — only the broker is faked."""
    producer = FakeProducer()
    worker = DedupWorker(
        dedup=InMemoryDedupStore(),
        events=InMemoryCanonicalEventStore(),
        kev=InMemoryKevStore(),
        epss=FakeEpssLookup(),
        producer=EventLogProducer(producer),
        reviews=EventLogProducer(producer),
        epss_critical=0.5,
    )
    return worker, producer


def build_consumer(
    messages: list[FakeMessage],
) -> tuple[EventLogConsumer[RawReport, FakeMessage], FakeConsumer]:
    broker = FakeConsumer(messages)
    consumer = EventLogConsumer(
        broker,
        RawReport,
        group=CONSUMER_GROUP,
        store=InMemoryProcessedKeyStore(),
        key_of=raw_report_key,
    )
    consumer.subscribe([Topic.events_raw])
    return consumer, broker


def raw_message(item: RawReport, *, key: bytes = b"pypi:requests") -> FakeMessage:
    return FakeMessage(RAW, key, item.model_dump_json().encode())


def noop_invalid(message: FakeMessage, error: PayloadValidationError) -> None:
    raise AssertionError("no malformed message in this test")


# ------------------------------------------------------------------------- SM-3 / SM-5


def test_sm3_the_dedup_worker_loop_subscribes_to_events_raw_under_its_group() -> None:
    """SM-3: the worker's input is the topic, and under the group chosen in `worker.py`,
    not a group invented by the process around it."""
    worker, _ = dedup_worker()
    consumer, broker = build_consumer([])
    stop_event = threading.Event()
    stop_event.set()

    run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
    )

    assert broker.subscribed == [RAW]


def test_sm5_a_pass_that_handled_nothing_waits_instead_of_spinning() -> None:
    """An empty topic must not spin the loop at full CPU between polls."""
    worker, _ = dedup_worker()
    consumer, _ = build_consumer([])
    stop_event = threading.Event()
    sleeper = RecordingSleeper()

    def sleep(seconds: float) -> bool:
        stop_event.set()
        return sleeper(seconds)

    run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleep,
    )

    assert sleeper.intervals == [5.0]


def test_sm3_back_to_back_reports_do_not_wait_between_passes() -> None:
    """Spec 01's throughput requirement at the loop level: a pass that handled
    something loops straight round instead of sleeping (mirrors P1-9d's own rule)."""
    worker, _ = dedup_worker()
    first = report(source="osv", aliases=["CVE-2026-1"])
    second = report(source="ghsa", aliases=["GHSA-xxxx", "CVE-2026-1"])
    consumer, _ = build_consumer([raw_message(first), raw_message(second)])
    stop_event = threading.Event()
    sleeper = RecordingSleeper()

    def sleep(seconds: float) -> bool:
        stop_event.set()
        return sleeper(seconds)

    stats = run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        batch_size=1,
        sleep=sleep,
    )

    assert stats.handled == 2
    assert stats.passes == 3, "two handled passes, then one empty pass that sleeps"
    assert sleeper.intervals == [5.0]


# --------------------------------------------------------------------- SM-4 / offsets


def test_sm4_the_offset_is_committed_only_after_handle_returned() -> None:
    """`process_next` is handle → mark → commit. A handler that raises must leave the
    message uncommitted, so the loop's own error path (not a crash-loop) owns the
    retry."""
    worker, _ = dedup_worker()
    one = report(source="osv", aliases=["CVE-2026-1"])
    consumer, broker = build_consumer([raw_message(one)])

    def raising_consume(value: RawReport) -> None:
        raise RuntimeError("boom")

    worker.consume = raising_consume  # type: ignore[assignment]
    stop_event = threading.Event()

    def sleep(seconds: float) -> bool:
        stop_event.set()
        return True

    stats = run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleep,
    )

    assert broker.committed == []
    assert stats.errors == 1


def test_sm4_a_redelivered_report_after_a_handler_crash_changes_nothing() -> None:
    """At-least-once + SM-4's idempotence: a message redelivered after an
    uncommitted crash must not create a second event or republish."""
    worker, producer = dedup_worker()
    one = report(source="osv", aliases=["CVE-2026-1"])
    consumer, broker = build_consumer([raw_message(one)])

    # First delivery succeeds and commits.
    first_stats = consumer.run(worker.consume)
    assert first_stats.handled == 1
    assert len(broker.committed) == 1

    # The broker redelivers the same message (e.g. the commit never reached it).
    broker.redeliver()
    second_stats = consumer.run(worker.consume)

    assert second_stats.skipped == 1, "the consumer's key store already skips it"
    assert len(producer.values_on(NORMAL)) == 1, "exactly one canonical event, not two"


# ----------------------------------------------------------------- shutdown / signals


def test_p1_11d_sigterm_stops_the_loop_between_iterations_not_inside_handle() -> None:
    """A stop set *during* `handle` must not abort the pass in flight: the offset still
    gets committed, matching P1-9d's "a snapshot in flight still finishes"."""
    worker, producer = dedup_worker()
    one = report(source="osv", aliases=["CVE-2026-1"])
    consumer, broker = build_consumer([raw_message(one)])
    stop_event = threading.Event()
    original_consume = worker.consume

    def signalling_consume(value: RawReport) -> None:
        stop_event.set()  # SIGTERM lands mid-handle
        original_consume(value)

    worker.consume = signalling_consume  # type: ignore[assignment]

    stats = run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
    )

    assert stats.handled == 1
    assert len(broker.committed) == 1
    assert len(producer.values_on(NORMAL)) == 1


def test_p1_11d_a_stop_before_the_first_pass_leaves_nothing_committed() -> None:
    """The other side of the same rule: a signal before the loop ever runs commits no
    offset at all."""
    worker, _ = dedup_worker()
    one = report(source="osv", aliases=["CVE-2026-1"])
    consumer, broker = build_consumer([raw_message(one)])
    stop_event = threading.Event()
    stop_event.set()

    stats = run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=noop_invalid,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
    )

    assert stats.passes == 0
    assert broker.committed == []


# -------------------------------------------------------------------- store failures


def test_p1_11d_a_store_failure_is_logged_redacted_and_retried(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """DT-11's rule, applied to this process: a Postgres error text carrying the DSN
    password must not reach the log, and the pass must retry rather than crash-loop at
    full CPU (same condition P1-9d's loop test pins for the twin worker)."""
    worker, _ = dedup_worker()
    one = report(source="osv", aliases=["CVE-2026-1"])
    two = report(source="osv", source_id="second", aliases=["CVE-2026-2"])
    consumer, broker = build_consumer([raw_message(one), raw_message(two)])
    password = fake_secret("postgres-password")

    def boom(value: RawReport) -> None:
        raise RuntimeError(f'connection to server failed: password="{password}"')

    worker.consume = boom  # type: ignore[assignment]
    stop_event = threading.Event()
    sleeper = RecordingSleeper()

    def sleep(seconds: float) -> bool:
        if not broker.queue:
            stop_event.set()
        return sleeper(seconds)

    def redact(text: str) -> str:
        return text.replace(password, "***")

    with caplog.at_level(logging.ERROR):
        stats = run_loop(
            consumer=consumer,
            worker=worker,
            on_invalid=noop_invalid,
            heartbeat=Heartbeat(budget_seconds=60.0),
            stop_event=stop_event,
            poll_seconds=5.0,
            redact=redact,
            sleep=sleep,
        )

    assert stats.errors == 2
    assert password not in caplog.text
    assert "connection to server failed" in caplog.text


# -------------------------------------------------------------------------- liveness


def test_p1_11d_healthz_is_false_before_the_first_pass_and_true_after_one() -> None:
    heartbeat = Heartbeat(budget_seconds=60.0)
    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        assert client.get("/healthz").status_code == 503

    heartbeat.beat()
    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["service"] == "sensor-mesh-dedup"


def test_p1_11d_readyz_reports_postgres_not_the_loop() -> None:
    heartbeat = Heartbeat(budget_seconds=60.0)
    heartbeat.beat()
    with TestClient(build_health_app(heartbeat, readiness=lambda: False)) as client:
        assert client.get("/readyz").status_code == 503
        assert client.get("/healthz").status_code == 200


# ----------------------------------------------------------------------- PROP-018


def test_sm4_a_malformed_payload_does_not_crash_loop_the_partition() -> None:
    """PROP-018: a message that fails validation is dead-lettered, its offset is
    committed, and the loop advances instead of replaying the same bytes for ever."""
    worker, _ = dedup_worker()
    good = report(source="osv", aliases=["CVE-2026-1"])
    bad = FakeMessage(RAW, b"pypi:bad", b"not json at all", partition=3, offset=7)
    consumer, broker = build_consumer([bad, raw_message(good)])

    sink_producer = FakeProducer()
    sink = InvalidPayloadSink(
        producer=EventLogProducer(sink_producer), consumer_group=CONSUMER_GROUP
    )
    stop_event = threading.Event()

    def sleep(seconds: float) -> bool:
        stop_event.set()
        return True

    stats = run_loop(
        consumer=consumer,
        worker=worker,
        on_invalid=sink,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleep,
    )

    assert stats.dead_lettered == 1
    assert stats.handled == 1
    assert len(broker.committed) == 2, "both messages' offsets advanced"
    assert sink_producer.keys_on(str(Topic.events_deadletter)) == ["pypi:bad"]
    (row,) = sink_producer.values_on(str(Topic.events_deadletter))
    assert row["reason"] == "invalid_payload"
    assert row["origin"] == {
        "topic": RAW,
        "partition": 3,
        "offset": 7,
        "consumer_group": CONSUMER_GROUP,
    }
    assert "not json at all" in row["payload"]
