"""SM-1's GHSA collector, over GitHub REST `GET /advisories`.

The cursor is a modified-since watermark, not the `Link`-header page cursor spec 01
originally named (PROP-007, approved 2026-12-14): `GET /advisories` defaults to
`sort=published&direction=desc`, so a stored `rel="next"` cursor would walk further into
the *past* on every poll, and GitHub documents `before`/`after` only as values taken
from a `Link` header, never as something safe to keep and replay in a later, separate
request. `sort=updated&direction=asc` plus the documented `updated=>=<timestamp>` range
syntax is exactly the shape OSV's `modified_since` already uses, and the `Link` cursor
still earns its keep paging through *one* poll's own result set.

`type` is single-valued (checked against the docs, `logs/work/2026-12-14_P1-3.md` §3),
so a poll makes two passes — `reviewed` (the default, real vulnerabilities) and
`malware` — each with its own watermark in the stored `Cursor`, so one type's advisories
can never gate the other's forward progress and neither is silently skipped in favour of
OSV's own `MAL-` records (SM-6 only says two *mirrors of the same upstream* count once
for trust; it does not say to stop fetching one).

GHSA record shape (`WebFetch` against `docs.github.com/en/rest/security-advisories/
global-advisories`, approved by Rudra, recorded in the task log): `ghsa_id`, `cve_id`,
`identifiers[{type, value}]`, `summary`, `description`, `type` (`reviewed` | `malware` |
`unreviewed`), `severity`, `published_at`, `updated_at`, `html_url`, and
`vulnerabilities[]` with `package{ecosystem, name}`, `vulnerable_version_range`,
`first_patched_version`; `cvss_severities.cvss_v3.score`.

Two decisions this task made inside the spec's freedom, recorded in
`logs/work/2026-12-14_P1-3.md` §7 and `logs/DECISIONS_LOG.md`:
`vulnerable_version_range` is free text with no documented comparator grammar, so only
`first_patched_version` (a discrete, documented field) becomes `VersionRange.fixed` —
the range string itself is not parsed; and `epss` is left `None` here too, matching
OSV's P1-2 call that SM-2's enrichment is the one place that sets it.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid5

from sudarshan_common.blobstore import BlobStore
from sudarshan_common.models import (
    EventType,
    PackageSubject,
    RawReport,
    Severity,
    VersionRange,
)

from sudarshan_sensor_mesh.collectors.base import Cursor, MalformedPayload
from sudarshan_sensor_mesh.github import AdvisoriesSource
from sudarshan_sensor_mesh.ingest import DeadLetterSink
from sudarshan_sensor_mesh.keys import is_path_safe, raw_key

Ecosystem = Literal["pypi", "npm", "deb", "apk", "maven", "go"]

SOURCE_NAME = "ghsa"
# `docs/EVENT_MODEL.md` §Trust scoring, "Official advisory DB".
BASE_TRUST = 0.9
# SM-1: OSV and GHSA poll every 5 minutes.
POLL_INTERVAL = timedelta(minutes=5)
PER_PAGE = "100"

ADVISORY_TYPE_REVIEWED = "reviewed"
ADVISORY_TYPE_MALWARE = "malware"
ADVISORY_TYPES: tuple[str, ...] = (ADVISORY_TYPE_REVIEWED, ADVISORY_TYPE_MALWARE)

# One watermark per `type` fetched (PROP-007): mixing them into one key would let
# whichever type GitHub updates less often hold the other's cursor back.
CURSOR_KEYS: Mapping[str, str] = {
    ADVISORY_TYPE_REVIEWED: "reviewed_updated_since",
    ADVISORY_TYPE_MALWARE: "malware_updated_since",
}

ADVISORY_URL_TEMPLATE = "https://github.com/advisories/{id}"

# GitHub's ecosystem enum (confirmed in the same fetch) onto
# `PackageSubject.ecosystem`'s frozen six (F0-8). `pip` is GitHub's spelling of what OSV
# calls `PyPI`; everything else GitHub tracks (`rubygems`, `nuget`, `composer`, `rust`,
# `erlang`, `actions`, `pub`, `other`, `swift`) has no member here and is skipped, not
# dead-lettered — not malformed, simply a package family the twin does not model yet
# (osv.py's D2 precedent).
GHSA_ECOSYSTEMS: Mapping[str, Ecosystem] = {
    "pip": "pypi",
    "npm": "npm",
    "maven": "maven",
    "go": "go",
}

SEVERITY_LABELS: Mapping[str, Severity] = {
    "low": Severity.low,
    "medium": Severity.medium,
    "high": Severity.high,
    "critical": Severity.critical,
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _parse_timestamp(value: object) -> datetime | None:
    """An RFC3339 timestamp from GitHub, or `None` if it is not one."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _safe_source_id(candidate: str) -> str:
    """An object-key-safe stand-in for an upstream id (mirrors `osv.py`)."""
    if is_path_safe(candidate):
        return candidate
    return "unsafe-id-" + hashlib.sha256(candidate.encode()).hexdigest()[:16]


def _aliases(record: Mapping[str, Any], ghsa_id: str) -> list[str]:
    """`ghsa_id` first, then `cve_id`, then any other `identifiers[].value`, deduped."""
    found = [ghsa_id]
    cve_id = record.get("cve_id")
    if isinstance(cve_id, str) and cve_id:
        found.append(cve_id)
    for identifier in record.get("identifiers") or []:
        if isinstance(identifier, dict):
            value = identifier.get("value")
            if isinstance(value, str) and value:
                found.append(value)
    return list(dict.fromkeys(found))


def _severity_and_score(
    record: Mapping[str, Any],
) -> tuple[Severity | None, float | None]:
    severity = SEVERITY_LABELS.get(str(record.get("severity", "")).strip().lower())
    score: float | None = None
    cvss_severities = record.get("cvss_severities")
    if isinstance(cvss_severities, dict):
        cvss_v3 = cvss_severities.get("cvss_v3")
        if isinstance(cvss_v3, dict):
            raw_score = cvss_v3.get("score")
            if isinstance(raw_score, int | float):
                score = float(raw_score)
    return severity, score


def _version_range(vulnerability: Mapping[str, Any]) -> VersionRange:
    """`first_patched_version` only (module docstring): the range text is not parsed."""
    fixed = vulnerability.get("first_patched_version")
    return VersionRange(fixed=fixed if isinstance(fixed, str) else None)


# A fixed namespace, matching `osv.py`'s rationale: `report_id` is ours, and a replay or
# backfill producing identical reports on every pass is easier to reason about than one
# producing fresh uuid4s.
_NAMESPACE = UUID("c3a7f1b2-8e4d-4a6f-9c0d-1e2f3a4b5c6d")


def _report_id(source: str, source_id: str, ecosystem: str, name: str) -> UUID:
    return uuid5(_NAMESPACE, f"{source}:{source_id}:{ecosystem}:{name}")


class GhsaCollector:
    """`Collector` for GHSA (SM-1)."""

    name = SOURCE_NAME
    base_trust = BASE_TRUST
    schedule = POLL_INTERVAL

    def __init__(
        self,
        *,
        source: AdvisoriesSource,
        blobs: BlobStore,
        deadletter: DeadLetterSink,
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._source = source
        self._blobs = blobs
        self._deadletter = deadletter
        self._now = now
        self._newest: dict[str, datetime | None] = dict.fromkeys(ADVISORY_TYPES)
        self.skipped_ecosystems: Counter[str] = Counter()

    # -- the contract -------------------------------------------------------

    def fetch(self, since: Cursor) -> Iterator[RawReport]:
        """Every advisory, across both type passes, updated since `since`.

        Raises `SourceUnavailable` (from the `AdvisoriesSource`) when a page cannot be
        fetched, and `MalformedPayload` when one cannot be parsed as JSON at all. A
        single unreadable *record* inside an otherwise fine page is dead-lettered
        instead, and iteration continues — spec 01 §Edge cases.
        """
        self._newest = dict.fromkeys(ADVISORY_TYPES)
        self.skipped_ecosystems = Counter()

        for advisory_type in ADVISORY_TYPES:
            watermark = _parse_timestamp(since.get(CURSOR_KEYS[advisory_type]))
            params = {
                "sort": "updated",
                "direction": "asc",
                "per_page": PER_PAGE,
                "type": advisory_type,
            }
            if watermark is not None:
                params["updated"] = f">={watermark.isoformat()}"

            for record in self._pages(params=params, advisory_type=advisory_type):
                if not isinstance(record, dict):
                    continue
                yield from self._reports(record, advisory_type=advisory_type)

    def cursor_after(self, previous: Cursor) -> Cursor:
        """The newest `updated_at` seen per type, never older than `previous`."""
        result = dict(previous)
        for advisory_type in ADVISORY_TYPES:
            key = CURSOR_KEYS[advisory_type]
            newest = self._newest[advisory_type]
            if newest is None:
                continue
            earlier = _parse_timestamp(previous.get(key))
            if earlier is not None and earlier >= newest:
                continue
            result[key] = newest.isoformat()
        return result

    # -- internals ----------------------------------------------------------

    def _pages(
        self, *, params: Mapping[str, str], advisory_type: str
    ) -> Iterator[dict[str, Any]]:
        after: str | None = None
        while True:
            page = self._source.fetch(params=params, after=after)
            try:
                body = json.loads(page.body)
            except json.JSONDecodeError as exc:
                raise MalformedPayload(
                    f"GET /advisories (type={advisory_type}) is not readable JSON: "
                    f"{exc}",
                    source_id=advisory_type,
                    payload=page.body[:1024],
                ) from exc
            if not isinstance(body, list):
                raise MalformedPayload(
                    f"GET /advisories (type={advisory_type}) returned a non-list body",
                    source_id=advisory_type,
                    payload=body,
                )
            yield from body
            if page.next_after is None:
                return
            after = page.next_after

    def _parsed(self, record: Mapping[str, Any]) -> str | None:
        """The record's `ghsa_id`, or `None` after dead-lettering it."""
        fallback_id = str(record.get("ghsa_id") or "unknown")
        ghsa_id = record.get("ghsa_id")
        if not isinstance(ghsa_id, str) or not ghsa_id:
            self._dead_letter(fallback_id, "record has no ghsa_id", record)
            return None
        if not is_path_safe(ghsa_id):
            self._dead_letter(
                ghsa_id, "record id cannot be used as an object key", record
            )
            return None
        if _parse_timestamp(record.get("updated_at")) is None:
            self._dead_letter(
                ghsa_id, "record has no usable `updated_at` timestamp", record
            )
            return None
        return ghsa_id

    def _dead_letter(self, source_id: str, reason: str, payload: object) -> None:
        self._deadletter.dead_letter(
            source=self.name,
            source_id=_safe_source_id(source_id),
            reason=reason,
            payload=payload,
        )

    def _reports(
        self, record: Mapping[str, Any], *, advisory_type: str
    ) -> Iterator[RawReport]:
        """One `RawReport` per modelled package in `vulnerabilities[]` (SM-3)."""
        ghsa_id = self._parsed(record)
        if ghsa_id is None:
            return

        updated = _parse_timestamp(record["updated_at"])
        assert updated is not None  # `_parsed` already refused a record without one
        current = self._newest[advisory_type]
        if current is None or updated > current:
            self._newest[advisory_type] = updated

        vulnerabilities = record.get("vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            return

        event_type = (
            EventType.malicious_package
            if advisory_type == ADVISORY_TYPE_MALWARE
            else EventType.vulnerability
        )
        summary = record.get("summary") or record.get("description") or ""
        source_url = record.get("html_url") or ADVISORY_URL_TEMPLATE.format(id=ghsa_id)
        severity, score = _severity_and_score(record)
        fetched_at = self._now()
        raw_uri: str | None = None
        # PROP-011 (ROADMAP P1-9b): GHSA's `withdrawn_at`, now a field on `RawReport`.
        withdrawn = _parse_timestamp(record.get("withdrawn_at"))

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            package = vulnerability.get("package")
            if not isinstance(package, dict):
                continue
            name = package.get("name")
            raw_ecosystem = package.get("ecosystem")
            if not isinstance(name, str) or not isinstance(raw_ecosystem, str):
                continue
            ecosystem = GHSA_ECOSYSTEMS.get(raw_ecosystem)
            if ecosystem is None:
                self.skipped_ecosystems[raw_ecosystem] += 1
                continue

            if raw_uri is None:
                raw_uri = self._blobs.put_json(
                    raw_key(source=self.name, fetched_at=fetched_at, source_id=ghsa_id),
                    record,
                )

            yield RawReport(
                report_id=_report_id(self.name, ghsa_id, ecosystem, name),
                source=self.name,
                source_id=ghsa_id,
                source_url=source_url,  # type: ignore[arg-type]
                fetched_at=fetched_at,
                published_at=_parse_timestamp(record.get("published_at")),
                event_type=event_type,
                aliases=_aliases(record, ghsa_id),
                subject=PackageSubject(
                    kind="package",
                    ecosystem=ecosystem,
                    name=name,
                    ranges=[_version_range(vulnerability)],
                ),
                severity=severity,
                cvss=score,
                epss=None,  # SM-2's EPSS enrichment is P1-4.
                exploited=False,  # CISA KEV is P1-4.
                summary=str(summary),  # UNTRUSTED: stored, never interpreted here.
                raw_uri=raw_uri,
                withdrawn=withdrawn,
            )
