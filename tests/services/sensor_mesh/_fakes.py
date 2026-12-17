"""Fakes for the P1-1 tests: a broker, a blob store and a collector.

Only *external* systems are faked (RULEBOOK §4.7). The unit under test — the ingest
runner, the keys, the stores' logic — is always the real thing.
"""

from __future__ import annotations

import gzip
import io
import json
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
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
from sudarshan_sensor_mesh.github import AdvisoriesPage
from sudarshan_sensor_mesh.stores import KevEntry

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


# ---------------------------------------------------------------------------
# P1-2 (OSV collector, SM-1 / SM-13)
# ---------------------------------------------------------------------------

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "osv"


def osv_record(name: str) -> dict[str, Any]:
    """One recorded OSV record from `tests/fixtures/osv/` (spec 01 §Test plan)."""
    with (FIXTURES / name).open() as handle:
        loaded: dict[str, Any] = json.load(handle)
    return loaded


def osv_zip(entries: Mapping[str, object]) -> bytes:
    """An OSV dump: a zip of `<ID>.json` members, as the GCS export ships it.

    Values that are already `bytes` or `str` go in untouched, so a test can put a
    deliberately broken member in the archive.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for member, payload in entries.items():
            if isinstance(payload, bytes | str):
                archive.writestr(member, payload)
            else:
                archive.writestr(member, json.dumps(payload))
    return buffer.getvalue()


class FakeZipSource:
    """Satisfies `ZipSource`: serves bytes per url, or raises what a test scripts.

    Only the *network* is faked; the zip is a real zip and the records are the real
    recorded fixtures, so the collector's parsing is never stubbed out.
    """

    def __init__(
        self,
        *,
        bodies: Mapping[str, bytes] | None = None,
        default: bytes | None = None,
        raises: Exception | None = None,
    ) -> None:
        self._bodies = dict(bodies or {})
        self._default = default
        self._raises = raises
        self.urls: list[str] = []

    def fetch(self, url: str) -> bytes:
        self.urls.append(url)
        if self._raises is not None:
            raise self._raises
        if url in self._bodies:
            return self._bodies[url]
        if self._default is not None:
            return self._default
        return osv_zip({})


# ---------------------------------------------------------------------------
# P1-3 (GHSA collector, SM-1)
# ---------------------------------------------------------------------------

GHSA_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "ghsa"


def ghsa_record(name: str) -> dict[str, Any]:
    """One recorded GHSA record from `tests/fixtures/ghsa/` (spec 01 §Test plan)."""
    with (GHSA_FIXTURES / name).open() as handle:
        loaded: dict[str, Any] = json.load(handle)
    return loaded


def ghsa_page(
    *records: Mapping[str, Any], next_after: str | None = None
) -> AdvisoriesPage:
    """One `GET /advisories` page: raw JSON bytes, as `AdvisoriesSource.fetch`
    returns."""
    return AdvisoriesPage(
        body=json.dumps(list(records)).encode(), next_after=next_after
    )


class FakeAdvisoriesSource:
    """Satisfies `AdvisoriesSource`: scripted pages per `type`, or raises what a test
    scripts.

    Only the *network* is faked; the JSON bytes and the paging are handled exactly as
    `HttpAdvisoriesSource` would hand them over, so the collector's parsing is never
    stubbed out.
    """

    def __init__(
        self,
        *,
        pages: Mapping[str, Sequence[AdvisoriesPage]] | None = None,
        raises: Exception | None = None,
    ) -> None:
        self._pages = {key: list(value) for key, value in (pages or {}).items()}
        self._raises = raises
        self.calls: list[tuple[dict[str, str], str | None]] = []

    def fetch(self, *, params: Mapping[str, str], after: str | None) -> AdvisoriesPage:
        self.calls.append((dict(params), after))
        if self._raises is not None:
            raise self._raises
        queue = self._pages.get(params.get("type", ""), [])
        if not queue:
            return AdvisoriesPage(body=b"[]", next_after=None)
        return queue.pop(0)


# ---------------------------------------------------------------------------
# P1-4 (CISA KEV lookup, SM-1 / PROP-008)
# ---------------------------------------------------------------------------

KEV_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "kev"


def kev_record(name: str) -> dict[str, Any]:
    """One recorded CISA KEV entry from `tests/fixtures/kev/` — a real, public CVE."""
    with (KEV_FIXTURES / name).open() as handle:
        loaded: dict[str, Any] = json.load(handle)
    return loaded


def kev_catalog(
    *entries: Mapping[str, Any], catalog_version: str = "2026.12.14"
) -> bytes:
    """The envelope `fetch_catalog` parses: `catalogVersion` + `vulnerabilities`."""
    return json.dumps(
        {
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": catalog_version,
            "dateReleased": "2026-12-14T00:00:00.0000Z",
            "count": len(entries),
            "vulnerabilities": list(entries),
        }
    ).encode()


class FakeKevSource:
    """Satisfies `KevSource`: one scripted catalog body, or raises what a test
    scripts."""

    def __init__(self, *, body: bytes = b"", raises: Exception | None = None) -> None:
        self._body = body
        self._raises = raises
        self.calls = 0

    def fetch(self) -> bytes:
        self.calls += 1
        if self._raises is not None:
            raise self._raises
        return self._body


# ---------------------------------------------------------------------------
# P1-4 (EPSS lookup, SM-2)
# ---------------------------------------------------------------------------

EPSS_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "epss"


def epss_csv(name: str = "epss_scores-sample.csv") -> bytes:
    """One recorded EPSS bulk-file body from `tests/fixtures/epss/`, uncompressed."""
    return (EPSS_FIXTURES / name).read_bytes()


def gzipped(content: bytes) -> bytes:
    """What the real `epss_scores-current.csv.gz` response body looks like."""
    return gzip.compress(content)


class FakeEpssSource:
    """Satisfies `EpssSource`: one scripted (already-gzipped) body, or raises."""

    def __init__(self, *, body: bytes = b"", raises: Exception | None = None) -> None:
        self._body = body
        self._raises = raises
        self.calls = 0

    def fetch(self) -> bytes:
        self.calls += 1
        if self._raises is not None:
            raise self._raises
        return self._body


# ---------------------------------------------------------------------------
# P1-5 (dedup worker, SM-5 … SM-8)
# ---------------------------------------------------------------------------


def report(
    *,
    source: str = "osv",
    source_id: str | None = None,
    aliases: Sequence[str] = ("CVE-2026-0001",),
    name: str = "requests",
    ecosystem: Ecosystem = "pypi",
    ranges: Sequence[VersionRange] | None = None,
    event_type: EventType = EventType.vulnerability,
    severity: Severity | None = Severity.high,
    cvss: float | None = 7.5,
    epss: float | None = None,
    exploited: bool = False,
    summary: str = "A vulnerability.",
    injection_flags: Sequence[str] = (),
    published_at: datetime | None = None,
    fetched_at: datetime = FETCHED_AT,
    withdrawn: datetime | None = None,
) -> RawReport:
    """A `RawReport` whose every dedup-relevant field a test can set.

    `package_report` above is P1-1's fixture and deliberately rigid (one alias, one
    range) — the dedup tests need the opposite: aliases, ranges, severity and event type
    are exactly what SM-5 … SM-8 key on, so each has to be settable per test.

    `source_id` defaults to the first alias, which is what OSV and GHSA both do.
    """
    chosen_id = source_id if source_id is not None else (aliases[0] if aliases else "x")
    chosen_ranges = (
        list(ranges)
        if ranges is not None
        else [VersionRange(introduced="0", fixed="2.31.0")]
    )
    return RawReport(
        report_id=uuid5(NAMESPACE, f"{source}:{chosen_id}:{name}:{list(aliases)}"),
        source=source,
        source_id=chosen_id,
        source_url=None,
        fetched_at=fetched_at,
        published_at=published_at,
        event_type=event_type,
        aliases=list(aliases),
        subject=PackageSubject(
            kind="package", ecosystem=ecosystem, name=name, ranges=chosen_ranges
        ),
        severity=severity,
        cvss=cvss,
        epss=epss,
        exploited=exploited,
        summary=summary,
        raw_uri=f"s3://sudarshan/raw/{source}/2026/12/14/{chosen_id}.json",
        injection_flags=list(injection_flags),
        withdrawn=withdrawn,
    )


def kev_entry(cve_id: str = "CVE-2026-0001") -> KevEntry:
    """One `kev_entry` row, as `KevStore.get` returns it (P1-4, unchanged)."""
    return KevEntry(
        cve_id=cve_id,
        vendor_project="Acme",
        product="Widget",
        vulnerability_name=f"{cve_id} in Widget",
        date_added=date(2026, 12, 14),
        due_date=date(2027, 1, 4),
        known_ransomware_campaign_use="Unknown",
        short_description="Exploited in the wild.",
        cwes=["CWE-79"],
    )
