"""SM-2's EPSS enrichment: a pure fetch + lookup, no table, no pipeline wiring.

Spec 01 says EPSS scores are "stored on the canonical event" (`epss`, `epss_percentile`)
and "not a source of events" — but `CanonicalEvent` is produced by the dedup worker
(P1-5), which does not exist in code yet. Scoped for *this* task (Rudra, P1-4 session):
fetch FIRST.org's daily bulk file into a pure in-memory lookup; P1-5 decides how and
where to persist and join it onto `CanonicalEvent`.

Confirmed against FIRST.org's own docs (`WebFetch`, approved by Rudra, P1-4 session):
the stable download URL is `https://epss.empiricalsecurity.com/epss_scores-current.
csv.gz` — "does not change; fetching it always returns today's scores", and may
redirect. The body is a gzip-compressed CSV of exactly three columns (`cve`, `epss`,
`percentile`), preceded by one `#`-prefixed metadata comment line
(`#model_version:…,score_date:…`) in every file from EPSS v2 (2022-02-04) onward.

Because the feed is always "today's full snapshot" rather than an incremental delta,
there is no cursor here at all: `refresh()` simply replaces whatever was fetched
before, which is also why a malformed *row* is skipped and counted rather than
dead-lettered through the shared `DeadLetterSink` — there is no per-source raw-object
prefix to dead-letter it under, and no collector-shaped batch to continue iterating.
"""

from __future__ import annotations

import csv
import gzip
from collections import Counter
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

import httpx

from sudarshan_sensor_mesh.collectors.base import MalformedPayload, SourceUnavailable

SOURCE_NAME = "epss"
BULK_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DEFAULT_TIMEOUT_SECONDS = 60.0
REQUIRED_COLUMNS = ("cve", "epss", "percentile")


@dataclass(frozen=True)
class EpssScore:
    """One `cve,epss,percentile` row."""

    cve_id: str
    epss: float
    percentile: float


@runtime_checkable
class EpssSource(Protocol):
    """Fetches the whole bulk file, raw (still gzip-compressed)."""

    def fetch(self) -> bytes: ...


def _retry_after(response: httpx.Response) -> float | None:
    """The source's own `Retry-After`, honoured over the generic backoff (mirrors
    `sources.py`)."""
    raw = response.headers.get("Retry-After")
    if raw is None:
        return None
    try:
        return float(raw.strip())
    except ValueError:
        return None


class HttpEpssSource:
    """`EpssSource` over `httpx`, against the real FIRST.org bulk file."""

    def __init__(
        self, *, client: httpx.Client, timeout: float = DEFAULT_TIMEOUT_SECONDS
    ) -> None:
        self._client = client
        self._timeout = timeout

    def fetch(self) -> bytes:
        try:
            response = self._client.get(
                BULK_URL, follow_redirects=True, timeout=self._timeout
            )
        except httpx.TimeoutException as exc:
            raise SourceUnavailable(f"{BULK_URL} timed out: {exc}") from exc
        except httpx.TransportError as exc:
            raise SourceUnavailable(f"{BULK_URL} could not be reached: {exc}") from exc

        if response.status_code >= 400:
            raise SourceUnavailable(
                f"{BULK_URL} returned {response.status_code}",
                retry_after=_retry_after(response),
            )
        return response.content


def http_epss_source(
    *, client: httpx.Client | None = None, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> HttpEpssSource:
    """An `HttpEpssSource` with its own client, or around one a caller owns."""
    return HttpEpssSource(
        client=client if client is not None else httpx.Client(), timeout=timeout
    )


def parse_epss_csv(content: bytes) -> tuple[dict[str, EpssScore], Counter[str]]:
    """Gzip-decompress and parse one bulk file into `{cve_id: EpssScore}`.

    Raises `MalformedPayload` only when the body has no usable header row at all — a
    single bad *row* is skipped and counted in the returned `Counter`, not raised,
    because one stray line must not discard every other CVE's score (same spirit as
    `osv.py`/`ghsa.py`'s per-item dead-lettering, without the object-storage machinery
    a full collector has).
    """
    try:
        decompressed = gzip.decompress(content)
    except gzip.BadGzipFile as exc:
        raise MalformedPayload(
            f"EPSS bulk file is not gzip: {exc}",
            source_id=SOURCE_NAME,
            payload=content[:1024],
        ) from exc

    lines = [
        line
        for line in decompressed.decode("utf-8", errors="replace").splitlines()
        if not line.startswith("#")
    ]
    reader = csv.DictReader(lines)
    if reader.fieldnames is None or not set(REQUIRED_COLUMNS) <= set(reader.fieldnames):
        raise MalformedPayload(
            "EPSS bulk file has no usable `cve,epss,percentile` header",
            source_id=SOURCE_NAME,
            payload=decompressed[:1024],
        )

    scores: dict[str, EpssScore] = {}
    skipped: Counter[str] = Counter()
    for row in reader:
        cve_id = row.get("cve")
        if not isinstance(cve_id, str) or not cve_id:
            skipped["row has no cve"] += 1
            continue
        try:
            epss = float(row["epss"])
            percentile = float(row["percentile"])
        except (TypeError, ValueError):
            skipped["row has a non-numeric epss or percentile"] += 1
            continue
        scores[cve_id] = EpssScore(cve_id=cve_id, epss=epss, percentile=percentile)

    return scores, skipped


@dataclass(frozen=True)
class EpssRefreshStats:
    """One `refresh()`'s numbers."""

    scores: int
    skipped: Counter[str]


class EpssLookup:
    """SM-2's enrichment lookup: CVE → `EpssScore`, replaced wholesale on `refresh`."""

    def __init__(self) -> None:
        self._scores: dict[str, EpssScore] = {}

    def refresh(self, source: EpssSource) -> EpssRefreshStats:
        """Fetch and parse today's snapshot, replacing whatever was held before.

        Raises `SourceUnavailable` (from the `EpssSource`) when the file cannot be
        fetched, and `MalformedPayload` when it cannot be parsed at all.
        """
        content = source.fetch()
        scores, skipped = parse_epss_csv(content)
        self._scores = scores
        return EpssRefreshStats(scores=len(scores), skipped=skipped)

    def score_for(self, cve_id: str) -> EpssScore | None:
        return self._scores.get(cve_id)
