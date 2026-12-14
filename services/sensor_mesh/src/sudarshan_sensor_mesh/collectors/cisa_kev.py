"""SM-1's CISA KEV lookup (PROP-008): not a `Collector`.

Spec 01 originally listed CISA KEV as a third v1 collector alongside OSV and GHSA, each
implementing `Collector` and publishing `RawReport`s to `events.raw`. Confirmed against
the live catalog (`WebFetch` of `https://www.cisa.gov/sites/default/files/feeds/
known_exploited_vulnerabilities.json`, approved by Rudra, P1-4 session): an entry
(`cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `dueDate`,
`knownRansomwareCampaignUse`, `shortDescription`, `notes`, `cwes[]`) carries **no
package or ecosystem**, so it cannot fill `RawReport.subject` — a required, frozen
discriminated union with no "CVE only, no known package" member (F0-8).

So this is a **side lookup** instead: it fetches the catalog, dead-letters entries it
cannot parse (same pattern as `osv.py`/`ghsa.py` — spec 01 §Edge cases: "Malformed
payload → dead-letter with reason, collector continues"), and hands the rest to
`sync_once`, which persists them to `kev_entry` (PROP-008). SM-5's dedup worker (P1-5)
will read that table by alias (`cve_id`) to set `CanonicalEvent.exploited` and route to
the critical lane (SM-7) — including upgrading an event that already exists, per
Rudra's instruction recorded in `logs/work/2026-12-14_P1-4.md` §8a.

`KevCollector`'s `fetch_catalog`/`advance_cursor` are named differently from
`Collector`'s `fetch`/`cursor_after` on purpose: `isinstance(_, Collector)` must stay
false (`test_sm1_kev_collector_is_not_a_collector_protocol_member`), so nothing can
register it where `IngestRunner`/`registry.COLLECTORS` expect a real `Collector`.

The cursor (spec 01 §Interfaces: "CISA KEV a catalogVersion") is the single
`catalogVersion` string from the last poll that produced anything: unlike OSV/GHSA's
timestamps, there is no later value to compare against, so an unchanged version simply
means "fetch nothing new", and a changed one means "the whole catalog is new to us" —
cheap, since CISA's list is a few thousand entries, not a multi-megabyte dump.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol, runtime_checkable

import httpx
from pydantic import ValidationError

from sudarshan_sensor_mesh.collectors.base import (
    Cursor,
    MalformedPayload,
    SourceUnavailable,
)
from sudarshan_sensor_mesh.ingest import DeadLetterSink
from sudarshan_sensor_mesh.keys import is_path_safe
from sudarshan_sensor_mesh.stores import CursorStore, KevEntry, KevStore

SOURCE_NAME = "cisa_kev"
# `docs/EVENT_MODEL.md` §Trust scoring, "Official advisory DB".
BASE_TRUST = 0.9
# SM-1: CISA KEV polls every hour.
POLL_INTERVAL = timedelta(hours=1)
CURSOR_KEY = "catalog_version"

CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_TIMEOUT_SECONDS = 30.0


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _safe_source_id(candidate: str) -> str:
    """An object-key-safe stand-in for an upstream id (mirrors `osv.py`/`ghsa.py`)."""
    if is_path_safe(candidate):
        return candidate
    return "unsafe-id-" + hashlib.sha256(candidate.encode()).hexdigest()[:16]


@runtime_checkable
class KevSource(Protocol):
    """Fetches the whole catalog, raw. No `since`: it is a full snapshot every time."""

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


class HttpKevSource:
    """`KevSource` over `httpx`, against the real CISA KEV catalog."""

    def __init__(
        self, *, client: httpx.Client, timeout: float = DEFAULT_TIMEOUT_SECONDS
    ) -> None:
        self._client = client
        self._timeout = timeout

    def fetch(self) -> bytes:
        try:
            response = self._client.get(
                CATALOG_URL, follow_redirects=True, timeout=self._timeout
            )
        except httpx.TimeoutException as exc:
            raise SourceUnavailable(f"{CATALOG_URL} timed out: {exc}") from exc
        except httpx.TransportError as exc:
            raise SourceUnavailable(
                f"{CATALOG_URL} could not be reached: {exc}"
            ) from exc

        if response.status_code >= 400:
            raise SourceUnavailable(
                f"{CATALOG_URL} returned {response.status_code}",
                retry_after=_retry_after(response),
            )
        return response.content


def http_kev_source(
    *, client: httpx.Client | None = None, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> HttpKevSource:
    """An `HttpKevSource` with its own client, or around one a caller owns."""
    return HttpKevSource(
        client=client if client is not None else httpx.Client(), timeout=timeout
    )


class KevCollector:
    """The CISA KEV lookup (PROP-008). Structurally **not** a `Collector`."""

    name = SOURCE_NAME
    base_trust = BASE_TRUST
    schedule = POLL_INTERVAL

    def __init__(
        self,
        *,
        source: KevSource,
        deadletter: DeadLetterSink,
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._source = source
        self._deadletter = deadletter
        self._now = now
        self._fetched_catalog_version: str | None = None

    def fetch_catalog(self, since: Cursor) -> Iterator[KevEntry]:
        """Every entry, if the catalog changed since `since`; nothing, if it didn't.

        Raises `SourceUnavailable` (from the `KevSource`) when the catalog cannot be
        fetched, and `MalformedPayload` when the body cannot be parsed as the expected
        shape at all. A single unreadable *entry* inside an otherwise fine catalog is
        dead-lettered instead, and iteration continues (spec 01 §Edge cases).
        """
        self._fetched_catalog_version = None
        payload = self._source.fetch()
        try:
            body = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise MalformedPayload(
                f"CISA KEV catalog is not readable JSON: {exc}",
                source_id=SOURCE_NAME,
                payload=payload[:1024],
            ) from exc
        if not isinstance(body, dict) or not isinstance(
            body.get("vulnerabilities"), list
        ):
            raise MalformedPayload(
                "CISA KEV catalog has no `vulnerabilities` list",
                source_id=SOURCE_NAME,
                payload=body if isinstance(body, dict) else {"body": str(body)[:1024]},
            )

        catalog_version = body.get("catalogVersion")
        self._fetched_catalog_version = (
            str(catalog_version) if catalog_version is not None else None
        )

        previous_version = since.get(CURSOR_KEY)
        if (
            previous_version is not None
            and self._fetched_catalog_version is not None
            and previous_version == self._fetched_catalog_version
        ):
            return

        for raw_entry in body["vulnerabilities"]:
            entry = self._parsed(raw_entry)
            if entry is not None:
                yield entry

    def advance_cursor(self, previous: Cursor) -> Cursor:
        """The catalogVersion just fetched, or `previous` if nothing was fetched.

        Mirrors `osv.py`/`ghsa.py`'s rule: an empty poll (an unreachable source, or an
        unchanged catalog) must never guess a cursor move.
        """
        if self._fetched_catalog_version is None:
            return dict(previous)
        return {CURSOR_KEY: self._fetched_catalog_version}

    def _parsed(self, raw: object) -> KevEntry | None:
        """One entry, or `None` after dead-lettering it (spec 01 §Edge cases)."""
        if not isinstance(raw, Mapping):
            self._dead_letter("unknown", "entry is not a JSON object", raw)
            return None
        cve_id = raw.get("cveID")
        if not isinstance(cve_id, str) or not cve_id:
            self._dead_letter("unknown", "entry has no cveID", dict(raw))
            return None
        if not is_path_safe(cve_id):
            self._dead_letter(
                cve_id, "entry id cannot be used as an object key", dict(raw)
            )
            return None
        try:
            return KevEntry(
                cve_id=cve_id,
                vendor_project=str(raw.get("vendorProject", "")),
                product=str(raw.get("product", "")),
                vulnerability_name=str(raw.get("vulnerabilityName", "")),
                date_added=raw.get("dateAdded"),  # type: ignore[arg-type]
                due_date=raw.get("dueDate"),  # type: ignore[arg-type]
                known_ransomware_campaign_use=str(
                    raw.get("knownRansomwareCampaignUse", "")
                ),
                short_description=str(raw.get("shortDescription", "")),
                cwes=[c for c in (raw.get("cwes") or []) if isinstance(c, str)],
            )
        except ValidationError as exc:
            self._dead_letter(cve_id, f"entry failed validation: {exc}", dict(raw))
            return None

    def _dead_letter(self, source_id: str, reason: str, payload: object) -> None:
        self._deadletter.dead_letter(
            source=self.name,
            source_id=_safe_source_id(source_id),
            reason=reason,
            payload=payload,
        )


class KevOutcome(StrEnum):
    """How one `sync_once` ended."""

    ok = "ok"
    source_unavailable = "source_unavailable"
    malformed_catalog = "malformed_catalog"


class KevSyncStats:
    """One sync's numbers. `__eq__`-free on purpose: tests read individual fields."""

    def __init__(
        self,
        *,
        outcome: KevOutcome,
        entries: int = 0,
        upserted: int = 0,
        dead_letters: dict[str, int] | None = None,
        cursor_advanced: bool = False,
    ) -> None:
        self.outcome = outcome
        self.entries = entries
        self.upserted = upserted
        self.dead_letters = dead_letters or {}
        self.cursor_advanced = cursor_advanced


def sync_once(
    *,
    kev: KevCollector,
    store: KevStore,
    cursors: CursorStore,
    deadletter: DeadLetterSink,
) -> KevSyncStats:
    """Load the cursor, fetch the catalog, upsert what parsed, move the cursor.

    Mirrors `ingest.IngestRunner.run_once`'s ordering rule without a Kafka publish:
    write the data first, move the cursor second, so a crash in between replays rather
    than silently skips.
    """
    cursor = cursors.load(kev.name) or {}
    dead_before = Counter(deadletter.counts)

    entries = upserted = 0
    outcome = KevOutcome.ok

    try:
        for entry in kev.fetch_catalog(dict(cursor)):
            entries += 1
            store.upsert(entry)
            upserted += 1
    except SourceUnavailable:
        outcome = KevOutcome.source_unavailable
    except MalformedPayload as exc:
        outcome = KevOutcome.malformed_catalog
        deadletter.dead_letter(
            source=kev.name,
            source_id=exc.source_id,
            reason=exc.reason,
            payload=exc.payload,
        )

    cursor_advanced = False
    if outcome is KevOutcome.ok:
        cursors.save(kev.name, kev.advance_cursor(dict(cursor)))
        cursor_advanced = True

    return KevSyncStats(
        outcome=outcome,
        entries=entries,
        upserted=upserted,
        dead_letters=dict(deadletter.counts - dead_before),
        cursor_advanced=cursor_advanced,
    )
