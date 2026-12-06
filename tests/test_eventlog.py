"""F0-5 — typed event-log producer/consumer with an idempotent consumer helper.

No network: every test drives an in-memory fake satisfying the same Protocols the real
`confluent_kafka` classes do (`.claude/rules/python.md`: no network in unit tests). The
Protocols are pinned to the real client by `_f0_5_real_client_satisfies_the_protocols`
below, which mypy --strict checks even though it never runs.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import BaseModel
from sudarshan_common.eventlog import (
    BROKERS_ENV_VAR,
    DEFAULT_BROKERS,
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    Outcome,
    PayloadValidationError,
    Topic,
    broker_config,
)

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from confluent_kafka import Message, Producer
    from sudarshan_common.eventlog import (
        ConfluentConsumer,
        ConsumerLike,
        MessageLike,
        ProducerLike,
    )

    def _f0_5_real_client_satisfies_the_protocols(
        real_producer: Producer,
        real_message: Message,
        real_consumer: ConfluentConsumer,
    ) -> None:
        """The point of the Protocols: drift from the real client is a type error."""
        _producer: ProducerLike = real_producer
        _message: MessageLike = real_message
        _consumer: ConsumerLike[Message] = real_consumer


class Report(BaseModel):
    """Stand-in for `RawReport`, which F0-8 (P0-5) owns. Only `BaseModel` matters."""

    source: str
    source_id: str
    summary: str = ""


# --------------------------------------------------------------------- the fake broker


class FakeMessage:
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

    def error(self) -> Any | None:
        return None


class FakeProducer:
    """Records what was produced, in order, per topic."""

    def __init__(self) -> None:
        self.produced: list[tuple[str, bytes | None, bytes | None]] = []
        self.flushed = 0

    def produce(
        self,
        topic: str,
        value: bytes | None = None,
        key: bytes | None = None,
    ) -> None:
        self.produced.append((topic, key, value))

    def flush(self, timeout: float = -1) -> int:
        self.flushed += 1
        return 0

    def poll(self, timeout: float = -1) -> int:
        return 0


class FakeConsumer:
    """Hands out queued messages, records commits; `redeliver` replays the last one."""

    def __init__(self, messages: list[FakeMessage] | None = None) -> None:
        self.queue: list[FakeMessage] = list(messages or [])
        self.subscribed: list[str] = []
        self.committed: list[FakeMessage] = []
        self.closed = False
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
        self.closed = True

    def redeliver(self) -> None:
        """What a broker does when a handler crashed before the offset was committed."""
        if self._last is not None:
            self.queue.insert(0, self._last)


def published_report(topic: Topic, key: str, report: Report) -> FakeMessage:
    return FakeMessage(str(topic), key.encode(), report.model_dump_json().encode())


def consumer_for(
    messages: list[FakeMessage],
    store: InMemoryProcessedKeyStore | None = None,
) -> tuple[EventLogConsumer[Report, FakeMessage], FakeConsumer]:
    fake = FakeConsumer(messages)
    return (
        EventLogConsumer(
            fake,
            Report,
            group="test-group",
            store=store if store is not None else InMemoryProcessedKeyStore(),
            key_of=lambda report: f"{report.source}:{report.source_id}",
        ),
        fake,
    )


# -------------------------------------------------------------------------- the topics


def test_f0_5_topic_enum_holds_exactly_the_topics_the_specs_declare() -> None:
    assert {str(topic) for topic in Topic} == {
        "events.raw",
        "events.canonical.critical",
        "events.canonical.normal",
        "events.deadletter",
        "review.queue",
        "work.bump",
        "work.judge",
        "work.notice",
        "work.withdraw",
        "work.patch_candidate",
        "work.patch_approved",
        "work.tested",
        "work.failed",
        "feedback.decision",
    }


def test_f0_5_topic_rejects_a_name_outside_the_frozen_inventory() -> None:
    with pytest.raises(ValueError):
        Topic("events.not_a_real_topic")


def test_f0_5_lanes_are_separate_topics_per_adr_004() -> None:
    """ADR-004 drains critical first, which needs two topics, not one priority field."""
    lanes = {str(Topic.events_canonical_critical), str(Topic.events_canonical_normal)}
    assert lanes == {"events.canonical.critical", "events.canonical.normal"}


# ------------------------------------------------------------------------ the producer


def test_f0_5_publish_serialises_the_model_as_json_and_encodes_the_key() -> None:
    fake = FakeProducer()
    producer: EventLogProducer[Report] = EventLogProducer(fake)
    report = Report(source="osv", source_id="OSV-1", summary="untrusted text")

    producer.publish(Topic.events_raw, key="pypi:requests", value=report)

    assert len(fake.produced) == 1
    topic, key, value = fake.produced[0]
    assert topic == "events.raw"
    assert key == b"pypi:requests"
    assert value is not None
    assert Report.model_validate_json(value) == report


def test_f0_5_publish_round_trips_through_the_consumer_unchanged() -> None:
    report = Report(source="ghsa", source_id="GHSA-xxxx", summary="s")
    consumer, _ = consumer_for([published_report(Topic.events_raw, "pypi:x", report)])
    received: list[Report] = []

    consumer.run(received.append)

    assert received == [report]


def test_f0_5_same_key_keeps_its_order_so_one_subject_stays_in_one_partition() -> None:
    """SM-3 keys `events.raw` by subject so one package's reports stay ordered."""
    fake = FakeProducer()
    producer: EventLogProducer[Report] = EventLogProducer(fake)
    for n in range(3):
        producer.publish(
            Topic.events_raw,
            key="pypi:requests",
            value=Report(source="osv", source_id=f"OSV-{n}"),
        )

    keys = [key for _, key, _ in fake.produced]
    ids = [
        Report.model_validate_json(value).source_id
        for _, _, value in fake.produced
        if value is not None
    ]
    assert keys == [b"pypi:requests"] * 3
    assert ids == ["OSV-0", "OSV-1", "OSV-2"]


def test_f0_5_producer_flushes_on_close_so_nothing_is_left_buffered() -> None:
    fake = FakeProducer()
    producer: EventLogProducer[Report] = EventLogProducer(fake)
    producer.publish(Topic.work_bump, key="k", value=Report(source="s", source_id="1"))
    producer.close()
    assert fake.flushed == 1


# ----------------------------------------------------------------- idempotent consumer


def test_f0_5_handler_runs_once_and_the_offset_is_committed() -> None:
    report = Report(source="osv", source_id="OSV-1")
    consumer, fake = consumer_for([published_report(Topic.events_raw, "k", report)])
    seen: list[Report] = []

    stats = consumer.run(seen.append)

    assert len(seen) == 1
    assert (stats.handled, stats.skipped) == (1, 0)
    assert len(fake.committed) == 1


def test_f0_5_the_same_key_delivered_twice_is_handled_once() -> None:
    """The F0-5 headline: a duplicate delivery must not run the handler again."""
    report = Report(source="osv", source_id="OSV-1")
    consumer, fake = consumer_for(
        [
            published_report(Topic.events_raw, "k", report),
            published_report(Topic.events_raw, "k", report),
        ]
    )
    seen: list[Report] = []

    stats = consumer.run(seen.append)

    assert len(seen) == 1
    assert (stats.handled, stats.skipped) == (1, 1)
    # The duplicate is still committed: skipping it must not stall the partition.
    assert len(fake.committed) == 2


def test_f0_5_distinct_messages_sharing_a_kafka_key_are_both_handled() -> None:
    """`events.raw` is keyed by subject, so many distinct reports share one Kafka key.

    Deduplicating on the Kafka key would silently drop real reports; the idempotency key
    comes from the payload instead (SM-4's `(source, source_id, …)`).
    """
    first = Report(source="osv", source_id="OSV-1")
    second = Report(source="osv", source_id="OSV-2")
    consumer, _ = consumer_for(
        [
            published_report(Topic.events_raw, "pypi:requests", first),
            published_report(Topic.events_raw, "pypi:requests", second),
        ]
    )
    seen: list[Report] = []

    consumer.run(seen.append)

    assert seen == [first, second]


def test_f0_5_a_restarted_consumer_sharing_the_store_still_skips_the_key() -> None:
    """Passing one store to both consumers *models* a durable store deliberately.

    A real restart with `InMemoryProcessedKeyStore` loses every mark, so this skip only
    happens in production once the store is Postgres-backed (P1).
    """
    store = InMemoryProcessedKeyStore()
    report = Report(source="osv", source_id="OSV-1")

    first, _ = consumer_for([published_report(Topic.events_raw, "k", report)], store)
    first.run(lambda _: None)

    second, _ = consumer_for([published_report(Topic.events_raw, "k", report)], store)
    seen: list[Report] = []
    stats = second.run(seen.append)

    assert seen == []
    assert (stats.handled, stats.skipped) == (0, 1)


def test_f0_5_a_crashed_handler_leaves_the_key_unmarked_so_it_is_retried() -> None:
    """Crash mid-handler, broker redelivers: the key is not marked, so it is retried.

    Note what this does *not* claim: the retry re-runs the handler from the top, so any
    side effect the first attempt completed before dying happens twice. The key is
    marked only after the handler returns, which is what makes the retry possible at
    all; once-only effects need the effect and the mark in one transaction (P1).
    """
    report = Report(source="osv", source_id="OSV-1")
    consumer, fake = consumer_for([published_report(Topic.events_raw, "k", report)])
    attempts: list[Report] = []

    def crash_once(value: Report) -> None:
        attempts.append(value)
        if len(attempts) == 1:
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        consumer.run(crash_once)

    assert fake.committed == []  # a failed handler must not commit the offset
    fake.redeliver()
    stats = consumer.run(crash_once)

    assert len(attempts) == 2  # retried once
    assert (stats.handled, stats.skipped) == (1, 0)
    assert len(fake.committed) == 1


def test_f0_5_a_payload_that_fails_validation_raises_and_is_not_marked_processed() -> (
    None
):
    store = InMemoryProcessedKeyStore()
    bad = FakeMessage("events.raw", b"k", b'{"source": "osv"}')  # source_id missing
    consumer, fake = consumer_for([bad], store)

    with pytest.raises(PayloadValidationError):
        consumer.run(lambda _: None)

    assert fake.committed == []
    assert store.size() == 0


def test_f0_5_a_message_with_no_value_raises_rather_than_being_silently_dropped() -> (
    None
):
    tombstone = FakeMessage("events.raw", b"k", None)
    consumer, _ = consumer_for([tombstone])

    with pytest.raises(PayloadValidationError):
        consumer.run(lambda _: None)


def test_f0_5_run_stops_when_the_topic_is_drained() -> None:
    consumer, _ = consumer_for([])
    stats = consumer.run(lambda _: None)
    assert (stats.handled, stats.skipped) == (0, 0)


def test_f0_5_subscribe_passes_the_topic_names_the_broker_expects() -> None:
    consumer, fake = consumer_for([])
    consumer.subscribe([Topic.events_canonical_critical, Topic.events_canonical_normal])
    assert fake.subscribed == ["events.canonical.critical", "events.canonical.normal"]


def test_f0_5_close_closes_the_underlying_consumer() -> None:
    consumer, fake = consumer_for([])
    consumer.close()
    assert fake.closed is True


# ------------------------------------------------------------------------ the key store


def test_f0_5_store_separates_groups_so_two_consumers_do_not_share_progress() -> None:
    store = InMemoryProcessedKeyStore()
    store.mark("group-a", "key-1")
    assert store.seen("group-a", "key-1") is True
    assert store.seen("group-b", "key-1") is False


def test_f0_5_marking_a_key_twice_is_harmless() -> None:
    store = InMemoryProcessedKeyStore()
    store.mark("g", "k")
    store.mark("g", "k")
    assert store.size() == 1


# ----------------------------------------------------------------------------- config


def test_f0_5_broker_config_defaults_to_the_compose_external_listener() -> None:
    config = broker_config(env={})
    assert config["bootstrap.servers"] == DEFAULT_BROKERS
    assert DEFAULT_BROKERS == "localhost:19092"


def test_f0_5_broker_config_reads_the_env_var() -> None:
    config = broker_config(env={BROKERS_ENV_VAR: "redpanda:9092"})
    assert config["bootstrap.servers"] == "redpanda:9092"
    assert BROKERS_ENV_VAR == "SUDARSHAN_BROKERS"


def test_f0_5_broker_config_reads_the_real_environment_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(BROKERS_ENV_VAR, "broker-from-env:9092")
    assert broker_config()["bootstrap.servers"] == "broker-from-env:9092"
    assert os.environ[BROKERS_ENV_VAR] == "broker-from-env:9092"


def test_f0_5_consumer_config_disables_auto_commit_so_commits_follow_the_handler() -> (
    None
):
    config = broker_config(env={}, group="filters")
    assert config["group.id"] == "filters"
    assert config["enable.auto.commit"] is False
    assert config["auto.offset.reset"] == "earliest"


def test_f0_5_outcome_values_are_stable() -> None:
    assert (str(Outcome.handled), str(Outcome.skipped)) == ("handled", "skipped")
