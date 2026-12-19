"""The consumer side of `events.deadletter` (PROP-018), shared by both workers.

`EventLogConsumer.process_next`'s `on_invalid` hook needs a handler with the same shape
in the dedup worker and the Filters worker, and `sudarshan_filters` cannot import
`sudarshan_sensor_mesh` to get one. This is that handler.

It is deliberately small and owns exactly one decision: an unreadable message becomes a
dead-letter row, is counted, and is logged **by length and address, never by content**.
"""

from __future__ import annotations

import logging
from collections import Counter

from sudarshan_common.deadletter import DeadLetter
from sudarshan_common.eventlog import (
    EventLogProducer,
    MessageLike,
    PayloadValidationError,
    Topic,
)

__all__ = ["INVALID_PAYLOAD_REASON", "InvalidPayloadSink", "invalid_payload_key"]

logger = logging.getLogger(__name__)

#: The `reason` consumer-written rows carry, and the label value the
#: `…_deadletter_total{reason}` counters in spec 01 / spec 03 §Metrics get.
INVALID_PAYLOAD_REASON = "invalid_payload"


def invalid_payload_key(message: MessageLike) -> str:
    """Spec 01 §Dead-letter value: the message's own key, else `topic:partition:offset`.

    The fallback is not cosmetic. `source:source_id` — the collector-side key — has to
    be read out of the payload, and the payload is what just failed to parse, so for a
    consumer there is often no such key to use.
    """
    key = message.key()
    if key:
        return key.decode("utf-8", errors="replace")
    return f"{message.topic()}:{message.partition()}:{message.offset()}"


class InvalidPayloadSink:
    """Publishes an unreadable message to `events.deadletter` and counts it."""

    def __init__(
        self,
        *,
        producer: EventLogProducer[DeadLetter],
        consumer_group: str,
    ) -> None:
        self._producer = producer
        self._group = consumer_group
        self.counts: Counter[str] = Counter()

    def __call__(self, message: MessageLike, error: PayloadValidationError) -> None:
        """The `on_invalid` hook. Never raises for a payload reason — see below."""
        payload = error.payload if error.payload is not None else b""
        row = DeadLetter.for_message(
            reason=INVALID_PAYLOAD_REASON,
            payload=payload,
            topic=str(message.topic()),
            partition=message.partition() or 0,
            offset=message.offset() or 0,
            consumer_group=self._group,
        )
        self._producer.publish(
            Topic.events_deadletter, key=invalid_payload_key(message), value=row
        )
        self._producer.flush()
        self.counts[INVALID_PAYLOAD_REASON] += 1
        # Length and address only. The payload is untrusted upstream text and never
        # reaches a log line (spec 01 §Dead-letter value; PROP-017's lesson about what
        # ends up in a journal). `str(error)` carries the topic and offset, not the
        # bytes.
        logger.warning(
            "dead-lettered an unreadable message: %s (%d bytes, truncated=%s)",
            error,
            row.payload_bytes,
            row.truncated,
        )
