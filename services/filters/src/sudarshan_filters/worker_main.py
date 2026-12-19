"""P1-11d — the Filters worker as a process: `python -m sudarshan_filters.worker_main`.

`FilterWorker.handle` (P1-10) runs FI-1 … FI-9 for one canonical event. Nothing fed it
from a topic in compose, which is why P1-11 had to drive it in-process and why
`events.canonical.*` has never carried a real message.

**Two consumer groups, one per lane, and that is the whole design.** Spec 03
§Interfaces says `events.canonical.critical` is consumed "always first", and ADR-004
measured FIFO at a 23-minute p99 wait for critical events against 0 for lane-first. One
consumer subscribed to both topics cannot express that — `poll()` returns whatever
arrives — and two consumers in the *same* group is worse than useless: a group's
members have their subscriptions unioned and partitions assigned across the union, so
each member can end up owning normal partitions and the priority silently disappears.
Two independent groups keep two independent offsets, and `run_once` drains critical to
exhaustion before it polls normal once. Group names are not frozen by any spec (topics
and payloads are); they follow `sensor-mesh-dedup`'s precedent of naming the group in
code.

**Offsets commit after `handle`, never before**, so a crash replays rather than skips.
That is safe because FI-8's record is in Postgres, not in memory: `MatchStore.seen` plus
the `highest_version` guard answer a replay without re-publishing
(`test_fi8_replaying_the_same_event_version_publishes_nothing_twice`, and
`test_fi8_replaying_the_same_key_updates_in_place_and_does_not_raise` against real
Postgres). One exception is recorded rather than fixed: `FilterWorker._withdrawn` is a
process-local set, so a restart can re-emit one `work.withdraw` per replayed withdrawn
event — see PROP-018's closing follow-up.

**A poison message is dead-lettered, not retried for ever** (PROP-018): only
`PayloadValidationError`, counted under `sudarshan_filter_deadletter_total{reason}`
(spec 03 §Metrics, PROP-018 amendment 2). Everything else is retried uncommitted.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import FastAPI
from pydantic import BaseModel
from sudarshan_common.db import connect, postgres_dsn, postgres_is_reachable
from sudarshan_common.deadletter import DeadLetter
from sudarshan_common.eventlog import (
    ConfluentMessage,
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    MessageLike,
    PayloadValidationError,
    ProducerLike,
    Topic,
    confluent_consumer,
    confluent_producer,
)
from sudarshan_common.invalid import InvalidPayloadSink
from sudarshan_common.models import CanonicalEvent
from sudarshan_common.service import create_app
from sudarshan_common.worker import Heartbeat, install_signal_handlers, serve_health

from sudarshan_filters.rank import Weights
from sudarshan_filters.stores import PostgresMatchStore, PostgresTwinLookup
from sudarshan_filters.worker import FilterWorker

logger = logging.getLogger(__name__)

SERVICE_NAME = "filters-worker"

#: One group per lane — see the module docstring.
CRITICAL_GROUP = "filters-critical"
NORMAL_GROUP = "filters-normal"

#: Messages per normal-lane batch. Bounded so the critical lane is re-checked often:
#: a million queued normal events must not delay one critical event (ADR-004).
NORMAL_BATCH_SIZE = 50

DEFAULT_POLL_SECONDS = 5.0
DEFAULT_HEARTBEAT_SECONDS = 120.0
POLL_ENV_VAR = "SUDARSHAN_FILTER_POLL_SECONDS"
HEARTBEAT_ENV_VAR = "SUDARSHAN_WORKER_HEARTBEAT_SECONDS"

CONSUMER_TIMEOUT_SECONDS = 1.0


class WorkProducer:
    """Adapts a librdkafka producer to the positional `publish` Filters calls.

    Two mismatches make this necessary rather than decorative, and both were found by
    wiring the real producer up for the first time in P1-11d:

    * `EventLogProducer.publish` takes `key`/`value` keyword-only, while
      `FilterWorker`'s `WorkProducer` Protocol (and its recording test double) call it
      positionally;
    * `FilterWorker` publishes a plain `dict` to `review.queue` for a v2/v3 subject in
      v1 (`worker.py`'s `SubjectNotSupportedInV1` branch), and `EventLogProducer` is
      typed `[ModelT: BaseModel]`, so it cannot carry that at all.

    Serialising both shapes here keeps `worker.py` and every existing test untouched.
    """

    def __init__(self, producer: ProducerLike) -> None:
        self._producer = producer

    def publish(self, topic: Topic, key: str, value: object) -> None:
        if isinstance(value, BaseModel):
            payload = value.model_dump_json().encode()
        else:
            # `default=str` for the UUIDs the review-queue dict carries; `json.dumps`
            # cannot serialise those on its own.
            payload = json.dumps(value, default=str).encode()
        self._producer.produce(str(topic), value=payload, key=key.encode())
        self._producer.flush()

    def close(self) -> None:
        self._producer.flush()


def event_key(event: CanonicalEvent) -> str:
    """SM-8's unit: "consumers treat `(id, version)` as the idempotency unit"."""
    return f"{event.event_id}:{event.version}"


def secret_scrubber(dsn: str) -> Callable[[str], str]:
    """Redact the one secret this process holds: the Postgres password."""
    password = urlsplit(dsn).password

    def redact(text: str) -> str:
        if password:
            text = text.replace(password, "***")
        return text

    return redact


@dataclass(frozen=True)
class LoopStats:
    """What a run of the loop did."""

    passes: int = 0
    critical: int = 0
    normal: int = 0
    skipped: int = 0
    dead_lettered: int = 0
    errors: int = 0


def run_loop[MessageT: MessageLike](
    *,
    critical: EventLogConsumer[CanonicalEvent, MessageT],
    normal: EventLogConsumer[CanonicalEvent, MessageT],
    worker: FilterWorker,
    on_invalid: Callable[[MessageT, PayloadValidationError], None],
    heartbeat: Heartbeat,
    stop_event: threading.Event,
    poll_seconds: float,
    redact: Callable[[str], str],
    normal_batch: int = NORMAL_BATCH_SIZE,
    sleep: Callable[[float], bool] | None = None,
) -> LoopStats:
    """ADR-004: drain critical to exhaustion, then take one bounded batch of normal.

    Then round again — the critical lane is re-checked *before* every normal batch,
    which is what makes "a backlog of normal events never delays a critical one" true of
    the process and not just of `FilterWorker.run_once`.
    """
    wait = stop_event.wait if sleep is None else sleep
    passes = crit = norm = skipped = dead = errors = 0

    while not stop_event.is_set():
        try:
            critical_stats = critical.run(worker.handle, on_invalid=on_invalid)
            normal_stats = normal.run(
                worker.handle, max_messages=normal_batch, on_invalid=on_invalid
            )
        except Exception:
            # Postgres or the broker. A bad payload never reaches here (`on_invalid`),
            # and the traceback is formatted *here* so the DSN can be redacted out of it
            # before it is logged — `logger.exception` would format it afterwards.
            errors += 1
            passes += 1
            logger.error(
                "filter pass failed; retrying in %.1fs\n%s",
                poll_seconds,
                redact(traceback.format_exc()),
            )
            wait(poll_seconds)
            continue

        passes += 1
        crit += critical_stats.handled
        norm += normal_stats.handled
        skipped += critical_stats.skipped + normal_stats.skipped
        dead += critical_stats.dead_lettered + normal_stats.dead_lettered
        heartbeat.beat()

        if critical_stats.total or normal_stats.total:
            logger.info(
                "filter pass: %d critical, %d normal, %d replay(s), %d dead-lettered",
                critical_stats.handled,
                normal_stats.handled,
                critical_stats.skipped + normal_stats.skipped,
                critical_stats.dead_lettered + normal_stats.dead_lettered,
            )
            continue  # more may have arrived while this pass ran

        wait(poll_seconds)

    return LoopStats(
        passes=passes,
        critical=crit,
        normal=norm,
        skipped=skipped,
        dead_lettered=dead,
        errors=errors,
    )


def build_health_app(
    heartbeat: Heartbeat, *, readiness: Callable[[], bool] = postgres_is_reachable
) -> FastAPI:
    """`/healthz` for the loop, `/readyz` for Postgres."""
    return create_app(SERVICE_NAME, readiness=readiness, liveness=heartbeat.is_alive)


def _lane_consumer(
    group: str, topic: Topic
) -> EventLogConsumer[
    CanonicalEvent, ConfluentMessage
]:  # pragma: no cover - needs a broker
    consumer = EventLogConsumer(
        confluent_consumer(group),
        CanonicalEvent,
        group=group,
        store=InMemoryProcessedKeyStore(),
        key_of=event_key,
        timeout=CONSUMER_TIMEOUT_SECONDS,
    )
    consumer.subscribe([topic])
    return consumer


def main() -> int:  # pragma: no cover - the container's command
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    stop_event = threading.Event()
    install_signal_handlers(stop_event, what="the current event")

    budget = float(os.environ.get(HEARTBEAT_ENV_VAR) or DEFAULT_HEARTBEAT_SECONDS)
    heartbeat = Heartbeat(budget_seconds=budget)
    serve_health(build_health_app(heartbeat), name=SERVICE_NAME)

    connection = connect()
    worker = FilterWorker(
        twin=PostgresTwinLookup(connection),
        producer=WorkProducer(confluent_producer()),
        matches=PostgresMatchStore(connection),
        weights=Weights.from_env(os.environ),
    )

    critical = _lane_consumer(CRITICAL_GROUP, Topic.events_canonical_critical)
    normal = _lane_consumer(NORMAL_GROUP, Topic.events_canonical_normal)

    logger.info(
        "filters worker starting: groups=%s,%s liveness budget=%.0fs",
        CRITICAL_GROUP,
        NORMAL_GROUP,
        budget,
    )
    try:
        stats = run_loop(
            critical=critical,
            normal=normal,
            worker=worker,
            on_invalid=InvalidPayloadSink(
                producer=EventLogProducer[DeadLetter](confluent_producer()),
                consumer_group=f"{CRITICAL_GROUP},{NORMAL_GROUP}",
            ),
            heartbeat=heartbeat,
            stop_event=stop_event,
            poll_seconds=float(os.environ.get(POLL_ENV_VAR) or DEFAULT_POLL_SECONDS),
            redact=secret_scrubber(postgres_dsn()),
        )
    finally:
        critical.close()
        normal.close()
        connection.close()

    logger.info(
        "filters worker stopped after %d pass(es): %d critical, %d normal, "
        "%d replay(s), %d dead-lettered, %d store error(s)",
        stats.passes,
        stats.critical,
        stats.normal,
        stats.skipped,
        stats.dead_lettered,
        stats.errors,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - the container's command
    raise SystemExit(main())
