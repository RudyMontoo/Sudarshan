"""F0-5 — typed producer/consumer over the Kafka API, with an idempotent consumer.

Why a wrapper at all: every part talks through the event log and never by direct calls
(`docs/ARCHITECTURE.md`), so the serialisation, the topic names and the
"don't process the same thing twice" rule need exactly one implementation.

Three things are deliberately *not* here:

* **Topic creation.** Only the five `specs/01-sensor-mesh.md` topics have partition
  counts and retention; the `work.*` and `feedback.*` rows define neither. Inventing
  them would guess at a frozen interface, so this module names topics and nothing more.
* **Dead-lettering.** A payload that fails validation raises. Routing it to
  `events.deadletter` is SM-4's policy decision, made by the Sensor Mesh in P1-1.
* **Lane priority.** ADR-004 puts critical and normal in separate topics and drains
  critical first. Which consumer does that, and how, is FI's call (P1-10).

The real `confluent_kafka` classes are reached only through the Protocols below, so unit
tests drive an in-memory fake with no network. `tests/test_eventlog.py` pins the
Protocols to the real client with a `TYPE_CHECKING` assignment mypy --strict verifies.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from confluent_kafka import Consumer, KafkaError, Message, Producer
from pydantic import BaseModel, ValidationError

__all__ = [
    "BROKERS_ENV_VAR",
    "DEFAULT_BROKERS",
    "ConfluentConsumer",
    "ConsumerLike",
    "EventLogConsumer",
    "EventLogError",
    "EventLogProducer",
    "InMemoryProcessedKeyStore",
    "MessageLike",
    "Outcome",
    "PayloadValidationError",
    "ProcessedKeyStore",
    "ProducerLike",
    "RunStats",
    "Topic",
    "broker_config",
    "confluent_consumer",
    "confluent_producer",
]

# `localhost:19092` is the external listener compose advertises (`docker-compose.yml`),
# so a laptop script works unconfigured; in-cluster callers set it to `redpanda:9092`.
BROKERS_ENV_VAR = "SUDARSHAN_BROKERS"
DEFAULT_BROKERS = "localhost:19092"


class Topic(StrEnum):
    """Every topic the specs declare. A typo is then a `ValueError`, not a new topic.

    Redpanda will happily auto-create a mistyped topic and the message vanishes into
    it, a silent data-loss bug; an enum turns that into an error at the call site.
    """

    # specs/01-sensor-mesh.md §Topics
    events_raw = "events.raw"
    events_canonical_critical = "events.canonical.critical"
    events_canonical_normal = "events.canonical.normal"
    events_deadletter = "events.deadletter"
    review_queue = "review.queue"
    # specs/03-filters.md, specs/04-context-reasoner.md, specs/05-fix-forge.md,
    # specs/06-guardrail-shield.md
    work_bump = "work.bump"
    work_judge = "work.judge"
    work_notice = "work.notice"
    work_withdraw = "work.withdraw"
    work_patch_candidate = "work.patch_candidate"
    work_patch_approved = "work.patch_approved"
    work_tested = "work.tested"
    work_failed = "work.failed"
    # specs/09-review-page.md RP-4
    feedback_decision = "feedback.decision"


class EventLogError(Exception):
    """Base class for event-log failures."""


class PayloadValidationError(EventLogError):
    """A message's bytes are not a valid instance of the expected model.

    Raised rather than swallowed: a malformed payload is either a producer bug or a
    tampered message, and both must be visible. SM-4 decides what to do with it.

    Covers four distinct failures, all of which `pydantic.ValidationError` reports and
    none of which may escape as a different exception type (verified in P1-11d, not
    assumed): malformed JSON (`json_invalid`), **non-UTF-8 bytes** (`json_invalid` too —
    pydantic decodes and parses in one step), empty bytes, and well-formed JSON of the
    wrong shape (`missing`). If a future pydantic let non-UTF-8 bytes raise
    `UnicodeDecodeError` instead, it would escape the handler below and restore the
    crash loop PROP-018 removes, so each of the four has its own test.

    `payload` carries the offending bytes so the dead-letter row can hold them inline
    (PROP-018). It is deliberately **not** put in `str(exc)`: the message text reaches
    logs, and untrusted upstream bytes never do.
    """

    def __init__(self, message: str, *, payload: bytes | None = None) -> None:
        super().__init__(message)
        self.payload = payload


# --------------------------------------------------------------------------- Protocols
# Each mirrors the part of `confluent_kafka` this module actually calls, and no more.


class MessageLike(Protocol):
    def topic(self) -> str | None: ...
    def key(self) -> bytes | None: ...
    def value(self) -> bytes | None: ...
    def partition(self) -> int | None: ...
    def offset(self) -> int | None: ...
    def error(self) -> Any | None: ...


class ProducerLike(Protocol):
    def produce(
        self,
        topic: str,
        value: bytes | None = None,
        key: bytes | None = None,
    ) -> None: ...
    def flush(self, timeout: float = -1) -> int: ...
    def poll(self, timeout: float = -1) -> int: ...


# `MessageT` is invariant, which PEP 695 class type parameters are by default: the
# message type appears both as a `poll` return and as a `commit_message` parameter, so
# it can be neither co- nor contravariant.
class ConsumerLike[MessageT: MessageLike](Protocol):
    def subscribe(self, topics: list[str]) -> None: ...
    def poll(self, timeout: float = -1) -> MessageT | None: ...
    def commit_message(self, message: MessageT) -> None: ...
    def close(self) -> None: ...


# The concrete message type `ConfluentConsumer.poll` hands back, under a name a part can
# import from here. A part that builds a real consumer has to *name* that type to
# annotate it (`MessageT` is invariant, so `MessageLike` will not substitute), and
# `confluent-kafka` is a dependency of this library, not of `sudarshan-filters`.
type ConfluentMessage = Message


class ProcessedKeyStore(Protocol):
    """Ledger of idempotency keys a consumer group has already finished.

    Phase 0 ships the in-memory implementation below. A durable one arrives with the
    first real consumer and the first migration (P1-1); nothing else has to change,
    because consumers depend on this Protocol rather than on a table.
    """

    def seen(self, group: str, key: str) -> bool: ...
    def mark(self, group: str, key: str) -> None: ...


@dataclass
class InMemoryProcessedKeyStore:
    """Process-local `ProcessedKeyStore`. Loses every mark when the process exits.

    Good enough for tests and for a single-process run. It is not enough for the
    "crashed between mark and commit" case in `EventLogConsumer.process_next`, which
    needs marks that outlive the process.
    """

    _keys: set[tuple[str, str]] = field(default_factory=set)

    def seen(self, group: str, key: str) -> bool:
        return (group, key) in self._keys

    def mark(self, group: str, key: str) -> None:
        self._keys.add((group, key))

    def size(self) -> int:
        return len(self._keys)


# ------------------------------------------------------------------------------ config


def broker_config(
    env: Mapping[str, str] | None = None,
    *,
    group: str | None = None,
) -> dict[str, Any]:
    """librdkafka config from the environment.

    `enable.auto.commit` is off for consumers: the point of the helper below is that the
    offset is committed *after* the handler finished, so a crash replays the message
    instead of losing it.
    """
    environ = os.environ if env is None else env
    config: dict[str, Any] = {
        "bootstrap.servers": environ.get(BROKERS_ENV_VAR, DEFAULT_BROKERS),
    }
    if group is not None:
        config["group.id"] = group
        config["enable.auto.commit"] = False
        config["auto.offset.reset"] = "earliest"
    return config


# ---------------------------------------------------------------------------- producer


class EventLogProducer[ModelT: BaseModel]:
    """Publishes Pydantic models as JSON, keyed as the topic's spec row requires."""

    def __init__(self, producer: ProducerLike) -> None:
        self._producer = producer

    def publish(self, topic: Topic, *, key: str, value: ModelT) -> None:
        self._producer.produce(
            str(topic),
            value=value.model_dump_json().encode(),
            key=key.encode(),
        )

    def flush(self, timeout: float = -1) -> int:
        return self._producer.flush(timeout)

    def close(self) -> None:
        """Flush, because an unflushed librdkafka queue is silently dropped on exit."""
        self._producer.flush()


# ---------------------------------------------------------------------------- consumer


class Outcome(StrEnum):
    handled = "handled"
    skipped = "skipped"
    dead_lettered = "dead_lettered"


@dataclass
class RunStats:
    handled: int = 0
    skipped: int = 0
    dead_lettered: int = 0

    @property
    def total(self) -> int:
        """Messages consumed, however they ended. `max_messages` counts these."""
        return self.handled + self.skipped + self.dead_lettered


class EventLogConsumer[ModelT: BaseModel, MessageT: MessageLike]:
    """Consumes a topic as a typed model, deduplicating *completed* handling by key.

    The guarantee is at-least-once delivery with dedupe of handling that already
    finished — **not** once-only effects. If a handler completes its side effect and the
    process dies before the key is marked, the replay repeats that side effect. Getting
    a true once-only effect needs the side effect and the mark committed in one Postgres
    transaction, which is a P1 job once there is a durable store and a database to put
    it in.

    `key_of` derives the idempotency key from the decoded payload, not from the Kafka
    key, because the two differ: `events.raw` is keyed by subject (SM-3), so one
    package's reports share a key, while SM-4's idempotency unit is `(source, source_id,
    content_hash)` and SM-8's is `(id, version)`. Deduplicating on the Kafka key would
    silently drop real reports.
    """

    def __init__(
        self,
        consumer: ConsumerLike[MessageT],
        model: type[ModelT],
        *,
        group: str,
        store: ProcessedKeyStore,
        key_of: Callable[[ModelT], str],
        timeout: float = 1.0,
    ) -> None:
        self._consumer = consumer
        self._model = model
        self._group = group
        self._store = store
        self._key_of = key_of
        self._timeout = timeout

    def subscribe(self, topics: Iterable[Topic]) -> None:
        self._consumer.subscribe([str(topic) for topic in topics])

    def _decode(self, message: MessageT) -> ModelT:
        payload = message.value()
        if payload is None:
            raise PayloadValidationError(
                f"{message.topic()} offset {message.offset()} has no value",
                payload=b"",
            )
        try:
            return self._model.model_validate_json(payload)
        except ValidationError as exc:
            raise PayloadValidationError(
                f"{message.topic()} offset {message.offset()} "
                f"is not a valid {self._model.__name__}",
                payload=payload,
            ) from exc

    def process_next(
        self,
        handler: Callable[[ModelT], None],
        *,
        on_invalid: Callable[[MessageT, PayloadValidationError], None] | None = None,
    ) -> Outcome | None:
        """Handle one message. Returns `None` when there is nothing to read.

        Order matters: handle, then mark, then commit.

        * Crash *inside* the handler: key unmarked, offset uncommitted, so the message
          comes back and is retried. Any side effect the handler managed to complete
          before dying is repeated — see the class docstring.
        * Crash *between* mark and commit: the message comes back, and `seen` is already
          true, so the handler does not run again. This only holds once `store` is
          durable; `InMemoryProcessedKeyStore` loses every mark when the process exits,
          so after a restart with that store the message is handled again.

        `on_invalid` is PROP-018's dead-letter hook, and **only** covers
        `PayloadValidationError`. Given one, an unreadable message is handed to it and
        its offset is then committed, so the partition advances instead of replaying the
        same bytes for ever. Without one the error propagates, which is what every
        caller before P1-11d relies on — the default is unchanged on purpose.

        Nothing else is caught here. A store, broker or handler failure must leave the
        offset uncommitted and be retried: committing one away would drop real events,
        which is strictly worse than the crash loop this hook removes.
        """
        message = self._consumer.poll(self._timeout)
        if message is None:
            return None

        try:
            value = self._decode(message)
        except PayloadValidationError as exc:
            if on_invalid is None:
                raise
            on_invalid(message, exc)
            self._consumer.commit_message(message)
            return Outcome.dead_lettered
        key = self._key_of(value)

        if self._store.seen(self._group, key):
            # Commit anyway: refusing to advance a duplicate would stall the partition.
            self._consumer.commit_message(message)
            return Outcome.skipped

        handler(value)
        self._store.mark(self._group, key)
        self._consumer.commit_message(message)
        return Outcome.handled

    def run(
        self,
        handler: Callable[[ModelT], None],
        *,
        max_messages: int | None = None,
        on_invalid: Callable[[MessageT, PayloadValidationError], None] | None = None,
    ) -> RunStats:
        """Drain what is available, or at most `max_messages`."""
        stats = RunStats()
        while max_messages is None or stats.total < max_messages:
            outcome = self.process_next(handler, on_invalid=on_invalid)
            if outcome is None:
                break
            if outcome is Outcome.handled:
                stats.handled += 1
            elif outcome is Outcome.dead_lettered:
                stats.dead_lettered += 1
            else:
                stats.skipped += 1
        return stats

    def close(self) -> None:
        self._consumer.close()


# ------------------------------------------------------------- the real client adapter


def confluent_producer(env: Mapping[str, str] | None = None) -> Producer:
    """A librdkafka producer, configured from the environment.

    Returned as the concrete type rather than `ProducerLike`, so mypy checks at the call
    site that the real class really does satisfy the Protocol.
    """
    return Producer(broker_config(env))


class ConfluentConsumer:
    """Adapts `confluent_kafka.Consumer` to `ConsumerLike[Message]`.

    Two things need adapting. `Consumer.commit` is a six-way overload keyed on
    `asynchronous`, which no single Protocol method can express, so it becomes one
    `commit_message` that commits synchronously — the helper's guarantee depends on the
    commit having actually happened before it moves on. And `poll` can hand back a
    *message carrying an error* rather than a payload, which would otherwise be decoded
    as if it were data.
    """

    def __init__(self, consumer: Consumer) -> None:
        self._consumer = consumer

    def subscribe(self, topics: list[str]) -> None:
        self._consumer.subscribe(topics)

    def poll(self, timeout: float = -1) -> Message | None:
        message = self._consumer.poll(timeout)
        if message is None:
            return None
        error = message.error()
        if error is None:
            return message
        if error.code() == KafkaError._PARTITION_EOF:
            # Not a failure: this partition is simply drained. Reads as "nothing here".
            return None
        raise EventLogError(error.str())

    def commit_message(self, message: Message) -> None:
        self._consumer.commit(message=message, asynchronous=False)

    def close(self) -> None:
        self._consumer.close()


def confluent_consumer(
    group: str, env: Mapping[str, str] | None = None
) -> ConfluentConsumer:
    return ConfluentConsumer(Consumer(broker_config(env, group=group)))
