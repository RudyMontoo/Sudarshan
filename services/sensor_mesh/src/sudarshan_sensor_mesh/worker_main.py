"""P1-11d — SM-5's dedup worker as a process.

Run it with `python -m sudarshan_sensor_mesh.worker_main`.

`DedupWorker.handle` (P1-5) turns one `RawReport` into its cluster's `CanonicalEvent`.
Until now nothing fed it from a topic in compose: `events.raw` had a producer (SM-13's
backfill) and no consumer at all — `rpk group list` returned nothing. This module is the
consumer loop around it, mirroring `sudarshan_twin.worker_main` (P1-9d).

**Offsets commit after `handle`, never before.** `EventLogConsumer.process_next` is
handle → mark → commit with `enable.auto.commit=False`, so a crash inside `handle`
replays the message instead of losing it. That is at-least-once, and it is safe only
because `handle` is idempotent: the `event_id` is `uuid5` over the cluster root, so a
replay cannot mint a second event, and `facts_changed` makes a report that adds no new
fact a no-op (`test_sm4_duplicate_delivery_of_one_raw_report_changes_nothing`,
`test_sm5_merging_is_idempotent_when_the_bridging_report_is_replayed`).

**A poison message is dead-lettered, not retried for ever** (PROP-018, approved
2026-12-18). Only `PayloadValidationError` — the message goes to `events.deadletter`
with its payload inline and capped, its offset is committed, and the partition advances.
Every other failure (Postgres, broker, a bug in `handle`) is retried with the offset
uncommitted: committing a real failure away would drop events silently, which is worse
than the crash loop this removes.

**Not this process's job:** migrations (compose's `db-schema` one-shot), topic creation
(compose's `topics-init` one-shot, PROP-019), collector polling (no poller exists yet;
`events.raw` is filled by `sudarshan-mesh backfill`), and `reconcile_exploited` (P1-4
§8a), which belongs to whatever polls CISA KEV rather than to the consumer of
`events.raw`.
"""

from __future__ import annotations

import logging
import threading
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import FastAPI
from sudarshan_common.db import connect, postgres_dsn, postgres_is_reachable
from sudarshan_common.deadletter import DeadLetter
from sudarshan_common.eventlog import (
    EventLogConsumer,
    EventLogProducer,
    InMemoryProcessedKeyStore,
    MessageLike,
    PayloadValidationError,
    Topic,
    confluent_consumer,
    confluent_producer,
)
from sudarshan_common.invalid import InvalidPayloadSink
from sudarshan_common.models import CanonicalEvent, RawReport
from sudarshan_common.service import create_app
from sudarshan_common.worker import Heartbeat, install_signal_handlers, serve_health

from sudarshan_sensor_mesh.collectors.epss import EpssLookup
from sudarshan_sensor_mesh.config import SensorMeshConfig
from sudarshan_sensor_mesh.stores import (
    PostgresCanonicalEventStore,
    PostgresDedupStore,
    PostgresKevStore,
)
from sudarshan_sensor_mesh.worker import (
    CONSUMER_GROUP,
    DedupWorker,
    ReviewItem,
    raw_report_key,
)

logger = logging.getLogger(__name__)

SERVICE_NAME = "sensor-mesh-dedup"

# How many messages one pass takes before the loop checks the stop event again. Bounded
# so SIGTERM is acted on promptly under a backlog: `run(max_messages=None)` on a topic
# with a million queued reports would not return until it had drained all of them.
BATCH_SIZE = 100

# Only used when a pass read nothing. A pass that did work loops straight round, because
# more may have arrived while it ran.
DEFAULT_POLL_SECONDS = 5.0

# How long the broker poll inside one `process_next` blocks. Short, because that call is
# what makes the loop unresponsive to a signal while it waits.
CONSUMER_TIMEOUT_SECONDS = 1.0


def secret_scrubber(dsn: str) -> Callable[[str], str]:
    """Redact the one secret this process holds: the Postgres password.

    Same reason `twin/worker_main.py` has one — psycopg quotes the DSN back in some
    connection errors, and the loop logs a store traceback. No GitHub token here: the
    dedup worker neither clones nor calls the API.
    """
    password = urlsplit(dsn).password

    def redact(text: str) -> str:
        if password:
            text = text.replace(password, "***")
        return text

    return redact


@dataclass(frozen=True)
class LoopStats:
    """What a run of the loop did. Returned for tests and the shutdown log line."""

    passes: int = 0
    handled: int = 0
    skipped: int = 0
    dead_lettered: int = 0
    errors: int = 0


def run_loop[MessageT: MessageLike](
    *,
    consumer: EventLogConsumer[RawReport, MessageT],
    worker: DedupWorker,
    on_invalid: Callable[[MessageT, PayloadValidationError], None],
    heartbeat: Heartbeat,
    stop_event: threading.Event,
    poll_seconds: float,
    redact: Callable[[str], str],
    batch_size: int = BATCH_SIZE,
    sleep: Callable[[float], bool] | None = None,
) -> LoopStats:
    """Consume `events.raw` until `stop_event` is set.

    `sleep` defaults to `stop_event.wait`, which is what makes an idle worker react to
    SIGTERM at once instead of after the poll interval. The stop event is checked
    between iterations only, so an in-flight `handle` finishes and its offset is
    committed rather than being replayed on the next boot.
    """
    wait = stop_event.wait if sleep is None else sleep
    passes = handled = skipped = dead = errors = 0

    while not stop_event.is_set():
        try:
            stats = consumer.run(
                worker.consume, max_messages=batch_size, on_invalid=on_invalid
            )
        except Exception:
            # Not a bad payload — that is `on_invalid`'s job and never reaches here —
            # but a failure of Postgres or the broker. Never swallowed, and never
            # `logger.exception`: that formats the traceback *after* this code runs, so
            # there is no point at which the DSN could be redacted out of it.
            errors += 1
            passes += 1
            logger.error(
                "dedup pass failed; retrying in %.1fs\n%s",
                poll_seconds,
                redact(traceback.format_exc()),
            )
            wait(poll_seconds)
            continue

        passes += 1
        handled += stats.handled
        skipped += stats.skipped
        dead += stats.dead_lettered
        # Only after a pass that did not raise, so an unreachable Postgres shows up as a
        # stale heartbeat rather than needing a database probe inside /healthz.
        heartbeat.beat()

        if stats.total:
            logger.info(
                "dedup pass: %d handled, %d duplicate(s), %d dead-lettered",
                stats.handled,
                stats.skipped,
                stats.dead_lettered,
            )
            continue  # more may have arrived while this pass ran

        wait(poll_seconds)

    return LoopStats(
        passes=passes,
        handled=handled,
        skipped=skipped,
        dead_lettered=dead,
        errors=errors,
    )


def build_health_app(
    heartbeat: Heartbeat, *, readiness: Callable[[], bool] = postgres_is_reachable
) -> FastAPI:
    """`/healthz` for the loop, `/readyz` for Postgres (the API's meaning)."""
    return create_app(SERVICE_NAME, readiness=readiness, liveness=heartbeat.is_alive)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    config = SensorMeshConfig.from_env()
    stop_event = threading.Event()
    install_signal_handlers(stop_event, what="the current report")

    heartbeat = Heartbeat(budget_seconds=config.worker_heartbeat_seconds)
    serve_health(build_health_app(heartbeat), name=SERVICE_NAME)

    connection = connect()
    worker = DedupWorker(
        dedup=PostgresDedupStore(connection),
        events=PostgresCanonicalEventStore(connection),
        kev=PostgresKevStore(connection),
        # SM-2 enrichment with no refresh in this process: the EPSS snapshot is a daily
        # download and nothing here polls it, so every event's `epss` stays `None`
        # rather than being faked. An under-enriched event is honest; a guessed score
        # would route lanes (SM-7). Wiring the refresh belongs with the poller.
        epss=EpssLookup(),
        producer=EventLogProducer[CanonicalEvent](confluent_producer()),
        reviews=EventLogProducer[ReviewItem](confluent_producer()),
        epss_critical=config.epss_critical,
    )

    consumer = EventLogConsumer(
        confluent_consumer(CONSUMER_GROUP),
        RawReport,
        group=CONSUMER_GROUP,
        store=InMemoryProcessedKeyStore(),
        key_of=raw_report_key,
        timeout=CONSUMER_TIMEOUT_SECONDS,
    )
    consumer.subscribe([Topic.events_raw])

    logger.info(
        "dedup worker starting: group=%s poll=%.1fs liveness budget=%.0fs",
        CONSUMER_GROUP,
        config.dedup_poll_seconds,
        config.worker_heartbeat_seconds,
    )
    try:
        stats = run_loop(
            consumer=consumer,
            worker=worker,
            on_invalid=InvalidPayloadSink(
                producer=EventLogProducer[DeadLetter](confluent_producer()),
                consumer_group=CONSUMER_GROUP,
            ),
            heartbeat=heartbeat,
            stop_event=stop_event,
            poll_seconds=config.dedup_poll_seconds,
            redact=secret_scrubber(postgres_dsn()),
        )
    finally:
        consumer.close()
        connection.close()

    logger.info(
        "dedup worker stopped after %d pass(es): %d handled, %d duplicate(s), "
        "%d dead-lettered, %d store error(s)",
        stats.passes,
        stats.handled,
        stats.skipped,
        stats.dead_lettered,
        stats.errors,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - the container's command
    raise SystemExit(main())
