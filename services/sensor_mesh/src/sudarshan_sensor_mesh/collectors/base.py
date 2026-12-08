"""The collector contract (spec 01 §Interfaces).

The spec writes it as:

    class Collector(Protocol):
        name: str                 # "osv", "ghsa", "cisa_kev", ...
        base_trust: float         # from the table in docs/EVENT_MODEL.md
        schedule: timedelta       # poll interval; webhook sources also expose push()
        def fetch(self, since: Cursor) -> Iterator[RawReport]: ...

Kept verbatim, with **one addition**: `cursor_after()`. The spec requires the cursor to
be persisted and written after the batch is published, but its sketch gives a collector
no way to say what the new cursor *is* — `fetch` only returns reports. Rather than guess
a cursor in the runner (it cannot: the shape is the source's, see `Cursor` below), the
collector is asked. Recorded in `logs/work/2026-12-09_P1-1.md`; if the spec should carry
it too, that is a `/propose-change`, not a silent divergence.

Two exceptions carry the two failure modes spec 01 §Edge cases names, and they are
handled very differently — see `ingest.IngestRunner`:

* `SourceUnavailable` — 5xx or rate limit. Back off, **do not** advance the cursor.
* `MalformedPayload` — the response could not be parsed at all. Dead-letter it with a
  reason, do not advance the cursor.

A *single* bad item inside an otherwise fine response is the third case, and it does not
belong here: raising would end the iteration, and the spec says the collector
*continues*. That one goes through `ingest.DeadLetterSink.dead_letter()` instead, and
iteration carries on.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from typing import Any, Protocol, runtime_checkable

from sudarshan_common.models import RawReport

# Opaque, per-source, stored in `collector_cursor.cursor` (jsonb). It is a plain JSON
# object and not a typed timestamp because the v1 sources do not agree on what "since"
# means: OSV has a modified-since timestamp, GHSA a REST page cursor, CISA KEV a
# catalogVersion. Forcing one shape would make two of the three lie.
type Cursor = dict[str, Any]


class SourceUnavailable(Exception):
    """The source could not be reached or refused service (5xx, 429, timeout).

    `retry_after` carries the source's own answer when it gives one, so a rate limit is
    honoured instead of guessed at.
    """

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class MalformedPayload(Exception):
    """The response was not something this collector can parse at all.

    `payload` is kept so the dead letter can point at the evidence, and `source_id`
    identifies it as well as anything can when the payload itself is unparseable.
    """

    def __init__(self, reason: str, *, source_id: str, payload: object) -> None:
        super().__init__(reason)
        self.reason = reason
        self.source_id = source_id
        self.payload = payload


@runtime_checkable
class Collector(Protocol):
    """One source of reports about the outside world."""

    name: str
    base_trust: float
    schedule: timedelta

    def fetch(self, since: Cursor) -> Iterator[RawReport]:
        """Reports newer than `since`. May raise the two exceptions above."""
        ...

    def cursor_after(self, previous: Cursor) -> Cursor:
        """The cursor to store once this batch is safely published."""
        ...
