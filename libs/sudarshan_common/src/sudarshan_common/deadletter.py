"""`events.deadletter`'s value, shared by both of its writers (PROP-018).

Spec 01 §Dead-letter value gives the topic two writers with different information:

* a **collector** has the payload and can store it, so it writes `{reason, payload_uri}`
  and keys the row `source:source_id` — P1-1's `DeadLetterSink`, unchanged;
* a **consumer** (the SM-5 dedup worker, the Filters worker) holds no object-store
  credentials and has no parseable `source`/`source_id` — that is what failed — so it
  writes the payload **inline and capped**, keyed by the message's own Kafka key or,
  when it has none, `topic:partition:offset`.

The model lives here rather than in `sudarshan_sensor_mesh.ingest` (where P1-1 wrote it)
because `sudarshan_filters` is a separate service and must not import the Sensor Mesh:
the two talk through the event log and the database, never by direct call
(`docs/ARCHITECTURE.md` §Services). `ingest.py` re-exports `DeadLetter` from here, so
every collector call site is untouched.

Every consumer-side field is optional with a `None`/`False` default, which is what makes
the change additive: a row P1-1's collectors write today validates unchanged, and
nothing consumes this topic yet (no consumer group for it exists).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, SerializerFunctionWrapHandler, model_serializer

__all__ = [
    "INLINE_PAYLOAD_CAP_BYTES",
    "DeadLetter",
    "InvalidPayloadOrigin",
    "inline_payload",
]

# 16 KiB of the *original* bytes. The broker's `max.message.bytes` is 1 MiB (measured on
# compose's redpanda, P1-11d task log §5b), and JSON escaping can inflate a byte to six
# characters (`\uXXXX`), so the worst case here is ~96 KiB — a tenth of the limit. That
# margin is the point: a dead-letter row the broker rejects would turn the error path
# into a second crash loop, which is the exact failure this whole mechanism removes.
INLINE_PAYLOAD_CAP_BYTES = 16 * 1024


class InvalidPayloadOrigin(BaseModel):
    """Where the unreadable message is, so a human can go and look at it.

    This is what replaces `payload_uri` for a consumer: the offset *is* the address.
    """

    topic: str
    partition: int
    offset: int
    consumer_group: str


def inline_payload(payload: bytes) -> str:
    """The capped, lossy-decoded form of a payload that failed validation.

    `errors="replace"` rather than `"strict"`: the payload may not be UTF-8 at all (that
    is one of the ways it can be invalid), and a decode error here would raise *inside*
    the error path. Replacement characters are a readable diagnostic; an exception is a
    crash loop.

    Cut on **bytes**, not characters, because the cap exists to bound the message the
    broker has to accept.
    """
    return payload[:INLINE_PAYLOAD_CAP_BYTES].decode("utf-8", errors="replace")


class DeadLetter(BaseModel):
    """`events.deadletter` value (spec 01 §Dead-letter value, PROP-018)."""

    reason: str
    payload_uri: str | None = None
    payload: str | None = None
    payload_bytes: int | None = None
    truncated: bool = False
    origin: InvalidPayloadOrigin | None = None

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """A collector's row stays byte-for-byte `{reason, payload_uri}`.

        "Additive" has to mean additive on the wire too, not just in the class: PROP-018
        changed the *value* of a topic P1-1's collectors already write, and spec 01
        §Dead-letter value says a collector "writes `{reason, payload_uri}` exactly as
        before". Emitting four more keys as `null` on every collector row would break
        that promise and is pinned by
        `test_dead_letter_value_is_reason_and_payload_uri`. The consumer-side keys are
        therefore dropped unless a consumer filled them.
        """
        row: dict[str, Any] = handler(self)
        if self.payload is None and self.origin is None:
            return {"reason": row["reason"], "payload_uri": row["payload_uri"]}
        return row

    @classmethod
    def for_message(
        cls,
        *,
        reason: str,
        payload: bytes,
        topic: str,
        partition: int,
        offset: int,
        consumer_group: str,
    ) -> DeadLetter:
        """The consumer-side row: payload inline, capped, with its address attached."""
        return cls(
            reason=reason,
            payload=inline_payload(payload),
            payload_bytes=len(payload),
            truncated=len(payload) > INLINE_PAYLOAD_CAP_BYTES,
            origin=InvalidPayloadOrigin(
                topic=topic,
                partition=partition,
                offset=offset,
                consumer_group=consumer_group,
            ),
        )
