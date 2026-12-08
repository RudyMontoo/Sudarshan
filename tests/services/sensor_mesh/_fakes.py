"""Fakes for the P1-1 tests: a broker, a blob store and a collector.

Only *external* systems are faked (RULEBOOK §4.7). The unit under test — the ingest
runner, the keys, the stores' logic — is always the real thing.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid5

from pydantic import BaseModel
from sudarshan_common.models import (
    EventType,
    PackageSubject,
    RawReport,
    Severity,
    VersionRange,
)
from sudarshan_sensor_mesh.collectors.base import Cursor

# `PackageSubject.ecosystem` is a Literal, so the fixture's parameter is too — a typo'd
# ecosystem is then a type error here rather than a pydantic error at run time.
Ecosystem = Literal["pypi", "npm", "deb", "apk", "maven", "go"]

# A fixed namespace so a test's report ids are stable across runs: `report_id` is ours,
# not the source's, and two fetches of the same advisory must be able to produce
# the same id when a test wants them to.
NAMESPACE = UUID("3f2a7c1e-5d4b-4a9e-8c7f-1b2d3e4f5a6b")

FETCHED_AT = datetime(2026, 12, 9, 10, 30, tzinfo=UTC)


class FakeProducer:
    """Satisfies `ProducerLike` from `sudarshan_common.eventlog`."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, bytes | None, bytes | None]] = []
        self.flushed = 0

    def produce(
        self,
        topic: str,
        value: bytes | None = None,
        key: bytes | None = None,
        **kwargs: Any,
    ) -> None:
        self.messages.append((topic, key, value))

    def flush(self, timeout: float = -1) -> int:
        self.flushed += 1
        return 0

    def poll(self, timeout: float = -1) -> int:
        return 0

    def keys_on(self, topic: str) -> list[str]:
        return [k.decode() for t, k, _ in self.messages if t == topic and k is not None]

    def values_on(self, topic: str) -> list[dict[str, Any]]:
        import json

        return [
            json.loads(v.decode())
            for t, _, v in self.messages
            if t == topic and v is not None
        ]


class FakeBlobStore:
    """Satisfies `BlobStore`. Keeps what was written so the uri can be checked."""

    def __init__(self, *, scheme: str = "s3://sudarshan/") -> None:
        self.objects: dict[str, Any] = {}
        self._scheme = scheme

    def put_json(self, key: str, payload: object) -> str:
        self.objects[key] = payload
        return self._scheme + key


class OrderingCursorStore:
    """Cursor store that records how much had been published at each save.

    The spec's rule — cursor written *after* the batch is published — is an ordering
    claim, and ordering is only observable from something that sees both sides. So this
    store snapshots the producer's message count every time it is written.
    """

    def __init__(self, producer: FakeProducer) -> None:
        self._producer = producer
        self.cursors: dict[str, Cursor] = {}
        self.writes: list[tuple[str, Cursor]] = []
        self.published_at_save: list[int] = []
        self.flushed_at_save: list[int] = []

    def load(self, name: str) -> Cursor | None:
        return self.cursors.get(name)

    def save(self, name: str, cursor: Cursor) -> None:
        self.published_at_save.append(len(self._producer.messages))
        self.flushed_at_save.append(self._producer.flushed)
        self.cursors[name] = dict(cursor)
        self.writes.append((name, dict(cursor)))


def package_report(
    *,
    source: str = "osv",
    source_id: str = "GHSA-aaaa-bbbb-cccc",
    name: str = "requests",
    ecosystem: Ecosystem = "pypi",
    summary: str = "A vulnerability.",
    fixed: str | None = "2.31.0",
    fetched_at: datetime = FETCHED_AT,
    raw_uri: str = "s3://sudarshan/raw/osv/2026/12/09/GHSA-aaaa-bbbb-cccc.json",
) -> RawReport:
    """A valid `RawReport` with a `PackageSubject`.

    Built from the real models, not dicts, so mypy --strict checks the fixture against
    `models.py` the same way it checks production code.
    """
    return RawReport(
        report_id=uuid5(NAMESPACE, f"{source}:{source_id}:{name}"),
        source=source,
        source_id=source_id,
        source_url=None,
        fetched_at=fetched_at,
        published_at=None,
        event_type=EventType.vulnerability,
        aliases=["CVE-2026-0001"],
        subject=PackageSubject(
            kind="package",
            ecosystem=ecosystem,
            name=name,
            ranges=[VersionRange(introduced="0", fixed=fixed)],
        ),
        severity=Severity.high,
        cvss=7.5,
        epss=None,
        summary=summary,
        raw_uri=raw_uri,
    )


class FakeCollector:
    """Satisfies `Collector`; scripted, so a test owns what `fetch` does."""

    name = "fake"
    base_trust = 0.8
    schedule = timedelta(minutes=5)

    def __init__(
        self,
        *,
        reports: Sequence[Any] = (),
        raises: Exception | None = None,
        raise_after: int | None = None,
        next_cursor: Cursor | None = None,
        per_item_deadletters: Sequence[tuple[str, str, str]] = (),
    ) -> None:
        self._reports = list(reports)
        self._raises = raises
        self._raise_after = raise_after
        self._next_cursor = next_cursor
        self._per_item_deadletters = list(per_item_deadletters)
        self.seen_cursors: list[Cursor] = []
        self.sink: Any = None

    def fetch(self, since: Cursor) -> Iterator[Any]:
        self.seen_cursors.append(dict(since))
        if self._raises is not None and self._raise_after is None:
            raise self._raises
        for index, report in enumerate(self._reports):
            if self._raise_after is not None and index == self._raise_after:
                assert self._raises is not None
                raise self._raises
            yield report
        # A real collector dead-letters a bad item through the sink and keeps going
        # (spec 01 edge case): that is what these do, after the good reports.
        for source_id, reason, payload in self._per_item_deadletters:
            assert self.sink is not None, "runner must give the collector a sink"
            self.sink.dead_letter(
                source=self.name, source_id=source_id, reason=reason, payload=payload
            )

    def cursor_after(self, previous: Cursor) -> Cursor:
        return self._next_cursor if self._next_cursor is not None else dict(previous)


class Clock:
    """Deterministic stand-in for `time.monotonic` + `time.sleep`."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class Model(BaseModel):
    """Trivial model for the blob-store tests."""

    a: int
