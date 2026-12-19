"""SM-3 and SM-4: publish raw reports, exactly once per content, then move the cursor.

The spec's one load-bearing sentence is in §Interfaces: the cursor is written **after**
the batch is published, "at-least-once; dedup makes it safe". SM-3 and SM-4 are
therefore not two features but one guarantee split across a topic and a table:

* publish first, record the position second, so a crash in between **replays** a batch
  rather than skipping it;
* `raw_seen(source, source_id, content_hash)` makes that replay a no-op.

Getting it the other way round loses reports silently, which is the one failure
mode that never shows up in a metric.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from sudarshan_common.blobstore import BlobStore
from sudarshan_common.deadletter import DeadLetter as _DeadLetter
from sudarshan_common.eventlog import EventLogProducer, Topic
from sudarshan_common.models import RawReport
from sudarshan_shield.input_flags import flag_instructions

from sudarshan_sensor_mesh.backoff import backoff_delay
from sudarshan_sensor_mesh.collectors.base import (
    Collector,
    Cursor,
    MalformedPayload,
    SourceUnavailable,
)
from sudarshan_sensor_mesh.keys import (
    content_hash,
    deadletter_key,
    raw_key,
    subject_key,
)
from sudarshan_sensor_mesh.stores import CursorStore, RawSeenStore


class Outcome(StrEnum):
    """How one `run_once` ended."""

    ok = "ok"
    source_unavailable = "source_unavailable"
    malformed_batch = "malformed_batch"


# `DeadLetter` moved to `sudarshan_common.deadletter` in P1-11d (PROP-018): the Filters
# worker writes this topic too and cannot import the Sensor Mesh. Re-exported under its
# original name so every collector call site and import in this package is unchanged,
# and the collector path still writes exactly `{reason, payload_uri}` — the new
# fields are optional and only a consumer fills them.
DeadLetter = _DeadLetter


def _utcnow() -> datetime:
    return datetime.now(UTC)


class DeadLetterSink:
    """Stores a bad payload and publishes `{reason, payload_uri}`.

    Collectors hold one of these so a single bad item can be dropped **and iteration can
    continue**, which is what spec 01 §Edge cases asks for. A raised exception could not
    do that: a generator that raises is finished.

    The payload goes to the `raw/…` layout from §Interfaces rather than a second
    invented prefix — a dead-lettered payload is still the source's raw payload, it just
    did not parse.
    """

    def __init__(
        self,
        *,
        producer: EventLogProducer[DeadLetter],
        blobs: BlobStore,
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._producer = producer
        self._blobs = blobs
        self._now = now
        self.counts: Counter[str] = Counter()

    def dead_letter(
        self, *, source: str, source_id: str, reason: str, payload: object
    ) -> str:
        """Dead-letter one payload. Returns the uri it was stored at."""
        uri = self._blobs.put_json(
            raw_key(source=source, fetched_at=self._now(), source_id=source_id), payload
        )
        self._producer.publish(
            Topic.events_deadletter,
            key=deadletter_key(source, source_id),
            value=DeadLetter(reason=reason, payload_uri=uri),
        )
        self.counts[reason] += 1
        return uri


@dataclass(frozen=True)
class IngestStats:
    """One run's numbers. Spec 01 §Metrics names each of these.

    `sudarshan_mesh_reports_total{source}` → `reports`,
    `sudarshan_mesh_deadletter_total{reason}` → `dead_letters`,
    `sudarshan_mesh_source_lag_seconds{source}` → `lag_seconds`.
    They are plain numbers here and become Prometheus gauges in **P4-4**, which is where
    `/metrics` arrives; nothing in the repo exports metrics yet.
    """

    source: str
    outcome: Outcome
    reports: int = 0
    published: int = 0
    duplicates: int = 0
    dead_letters: dict[str, int] = field(default_factory=dict)
    cursor_advanced: bool = False
    retry_in_seconds: float | None = None
    lag_seconds: float = 0.0


class IngestRunner:
    """Drives one collector through one batch."""

    def __init__(
        self,
        *,
        producer: EventLogProducer[RawReport],
        cursors: CursorStore,
        raw_seen: RawSeenStore,
        deadletter: DeadLetterSink,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._producer = producer
        self._cursors = cursors
        self._raw_seen = raw_seen
        self.deadletter = deadletter
        self._monotonic = monotonic
        self._failures: Counter[str] = Counter()
        self._last_success: dict[str, float] = {}

    def lag_seconds(self, source: str) -> float:
        """How long since this source last gave us a clean batch (§Metrics).

        0.0 before the first success: nothing has fallen behind yet.
        """
        last = self._last_success.get(source)
        return 0.0 if last is None else self._monotonic() - last

    def run_once(self, collector: Collector) -> IngestStats:
        name = collector.name
        cursor: Cursor = self._cursors.load(name) or {}
        dead_before = Counter(self.deadletter.counts)

        reports = duplicates = 0
        pending: list[tuple[str, str, str]] = []
        in_batch: set[tuple[str, str, str]] = set()
        outcome = Outcome.ok
        retry_after: float | None = None

        try:
            for report in collector.fetch(dict(cursor)):
                reports += 1
                row = (report.source, report.source_id, content_hash(report))
                if row in in_batch or self._raw_seen.seen(*row):
                    duplicates += 1
                    continue
                # SM-9: the free text passes the Shield's input check on its way to the
                # topic. After the duplicate check on purpose — `content_hash` covers
                # `injection_flags`, so flagging first would make SM-4's digest a
                # function of the current rule set, and one new rule would make every
                # unchanged advisory in `raw_seen` look like new content. `model_copy`
                # rather than assignment: the collector's report is never altered, and
                # GS-1 flags text without touching it.
                flagged = report.model_copy(
                    update={"injection_flags": flag_instructions(report.summary)}
                )
                self._producer.publish(
                    Topic.events_raw, key=subject_key(report.subject), value=flagged
                )
                in_batch.add(row)
                pending.append(row)
        except SourceUnavailable as exc:
            outcome = Outcome.source_unavailable
            retry_after = exc.retry_after
        except MalformedPayload as exc:
            outcome = Outcome.malformed_batch
            self.deadletter.dead_letter(
                source=name,
                source_id=exc.source_id,
                reason=exc.reason,
                payload=exc.payload,
            )

        # Flush, then mark, then save the cursor — in that order. Marking before the
        # flush would let a crash leave a report recorded as seen but never published,
        # and that one is unrecoverable: the replay would drop it as a duplicate.
        self._producer.flush()
        for row in pending:
            self._raw_seen.mark(*row)

        cursor_advanced = False
        retry_in_seconds: float | None = None
        if outcome is Outcome.ok:
            self._cursors.save(name, collector.cursor_after(dict(cursor)))
            cursor_advanced = True
            del self._failures[name]
            self._last_success[name] = self._monotonic()
        else:
            # The cursor stays put: whatever we did not get, we fetch again.
            self._failures[name] += 1
            retry_in_seconds = backoff_delay(
                self._failures[name], retry_after=retry_after
            )

        return IngestStats(
            source=name,
            outcome=outcome,
            reports=reports,
            published=len(pending),
            duplicates=duplicates,
            dead_letters=dict(self.deadletter.counts - dead_before),
            cursor_advanced=cursor_advanced,
            retry_in_seconds=retry_in_seconds,
            lag_seconds=self.lag_seconds(name),
        )
