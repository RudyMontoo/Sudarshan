"""SM-1's OSV collector, reading the published dump (PROP-006, approved 2026-12-09).

Spec 01 §Interfaces says OSV's cursor is "a modified-since timestamp", and the dump is
the only OSV access that can answer that question. `POST /v1/querybatch` is keyed by
package or commit, so it needs a package list — the Digital Twin's dependency index,
which does not exist until P1-7 — and a package-keyed poll could only ever see
advisories for packages we already depend on. So the poll reads
`<ECOSYSTEM>/all.zip` and keeps the records whose own `modified` is newer than the
cursor. `querybatch` returns in a later task, as the lookup it is.

OSV record shape (checked against Context7 `/google/osv.dev`, `docs/data.md` and
`docs/api/get-v1-vulns.md`): `id`, `modified`, `published`, optional `withdrawn`,
`aliases`, `summary`, `details`, `severity[{type, score}]`, and `affected[]` with
`package{ecosystem, name, purl}`, `ranges[{type, events[]}]`, `ecosystem_specific` and
`database_specific`.

Three things here are decisions this task made inside the spec's freedom, and each is
recorded in `logs/work/2026-12-09_P1-2.md` §7: one report per affected package (D3-ish,
confirmed by Rudra), an unmodelled ecosystem is skipped rather than dead-lettered (D2),
and GIT ranges are left out of `VersionRange` (D4).
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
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
from sudarshan_sensor_mesh.cvss import base_score, severity_of
from sudarshan_sensor_mesh.ingest import DeadLetterSink
from sudarshan_sensor_mesh.keys import is_path_safe, raw_key
from sudarshan_sensor_mesh.sources import ZipSource

Ecosystem = Literal["pypi", "npm", "deb", "apk", "maven", "go"]

# The HTTP mirror of `gs://osv-vulnerabilities/<ECOSYSTEM>/all.zip` (OSV data.md).
DUMP_URL_TEMPLATE = (
    "https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip"
)

# OSV's ecosystem name → `PackageSubject.ecosystem`. The right-hand side is a frozen
# 6-value Literal (F0-8), so this mapping is also the list of ecosystems Sudarshan can
# say anything about at all. `test_sm1_every_mapped_ecosystem_is_a_package_subject_
# ecosystem` fails if the two ever drift apart.
OSV_ECOSYSTEMS: Mapping[str, Ecosystem] = {
    "PyPI": "pypi",
    "npm": "npm",
    "Debian": "deb",
    "Alpine": "apk",
    "Maven": "maven",
    "Go": "go",
}

DEFAULT_ECOSYSTEMS: tuple[str, ...] = tuple(OSV_ECOSYSTEMS)

CURSOR_KEY = "modified_since"
SOURCE_NAME = "osv"
# `docs/EVENT_MODEL.md` §Trust scoring, "Official advisory DB".
BASE_TRUST = 0.9
# SM-1: OSV and GHSA poll every 5 minutes.
POLL_INTERVAL = timedelta(minutes=5)

ADVISORY_URL_TEMPLATE = "https://osv.dev/vulnerability/{id}"

# `VersionRange` holds versions and the Filters order them (`packaging` / `semver`).
# A GIT range's events are commit hashes, which that comparison cannot order, so they
# stay in the raw payload instead of being smuggled into a version field.
VERSION_RANGE_TYPES = frozenset({"ECOSYSTEM", "SEMVER"})

# OSV's own labels, as GHSA and OSS-Fuzz records carry them, onto `Severity`.
SEVERITY_LABELS: Mapping[str, Severity] = {
    "LOW": Severity.low,
    "MODERATE": Severity.medium,
    "MEDIUM": Severity.medium,
    "HIGH": Severity.high,
    "CRITICAL": Severity.critical,
}

# A fixed namespace so the same record always produces the same `report_id`. The id is
# ours, not the source's, and `content_hash` excludes it (SM-4), so nothing depends on
# it being stable — but a replay or a backfill that produces identical reports is far
# easier to reason about than one that produces fresh uuid4s every pass.
NAMESPACE = UUID("8f14b0c2-6a3d-4f8e-9b17-2c5d6e7a8b90")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _parse_timestamp(value: object) -> datetime | None:
    """An RFC3339 timestamp from OSV, or `None` if it is not one.

    OSV writes `2022-04-13T03:04:37.331327Z`; `fromisoformat` accepts the `Z` from
    Python 3.11 on (verified against the installed interpreter).
    """
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _safe_source_id(candidate: str) -> str:
    """An object-key-safe stand-in for an upstream id.

    An OSV id is untrusted text that this code uses as a path component, and a
    `../`-style id would make `raw_key` raise in the middle of a batch. Hashing
    keeps the dead letter addressable without letting the id choose where it lands.
    """
    if is_path_safe(candidate):
        return candidate
    return "unsafe-id-" + hashlib.sha256(candidate.encode()).hexdigest()[:16]


def _version_ranges(affected: Mapping[str, Any]) -> list[VersionRange]:
    """`affected.ranges` → `VersionRange`s, keeping only version-shaped ranges.

    OSV's `events` are an ordered list: an `introduced` opens a range and a `fixed` or
    `last_affected` closes it, and one range object may hold several such pairs.
    """
    ranges: list[VersionRange] = []
    for entry in affected.get("ranges") or []:
        if not isinstance(entry, dict) or entry.get("type") not in VERSION_RANGE_TYPES:
            continue
        introduced: str | None = None
        open_range = False
        for event in entry.get("events") or []:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                if open_range:
                    ranges.append(VersionRange(introduced=introduced))
                introduced = str(event["introduced"])
                open_range = True
            elif "fixed" in event:
                ranges.append(
                    VersionRange(introduced=introduced, fixed=str(event["fixed"]))
                )
                introduced, open_range = None, False
            elif "last_affected" in event:
                ranges.append(
                    VersionRange(
                        introduced=introduced,
                        last_affected=str(event["last_affected"]),
                    )
                )
                introduced, open_range = None, False
        if open_range:
            # An open-ended range: introduced, never fixed. Real, and common for
            # malicious packages, which are never "fixed".
            ranges.append(VersionRange(introduced=introduced))
    return ranges


def _label(*candidates: object) -> Severity | None:
    for candidate in candidates:
        if isinstance(candidate, str):
            label = SEVERITY_LABELS.get(candidate.strip().upper())
            if label is not None:
                return label
    return None


def _severity_and_score(
    record: Mapping[str, Any], affected: Mapping[str, Any]
) -> tuple[Severity | None, float | None]:
    """The severity label and CVSS score for one affected package.

    A CVSS v3 vector wins over a label when both are present, because the vector is the
    thing the scoring scale is defined on — the fixture advisory is labelled `MODERATE`
    by its source and scores 7.4 (High) on its own vector.
    """
    entries = list(affected.get("severity") or []) + list(record.get("severity") or [])
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if not str(entry.get("type", "")).upper().startswith("CVSS_V3"):
            continue
        score = base_score(str(entry.get("score", "")))
        if score is not None:
            return severity_of(score), score

    ecosystem_specific = affected.get("ecosystem_specific") or {}
    affected_specific = affected.get("database_specific") or {}
    record_specific = record.get("database_specific") or {}
    return (
        _label(
            ecosystem_specific.get("severity")
            if isinstance(ecosystem_specific, dict)
            else None,
            affected_specific.get("severity")
            if isinstance(affected_specific, dict)
            else None,
            record_specific.get("severity")
            if isinstance(record_specific, dict)
            else None,
        ),
        None,
    )


def _aliases(record: Mapping[str, Any], source_id: str) -> list[str]:
    """The record's own id first, then its `aliases`, de-duplicated in order.

    ADR-001's union-find joins clusters on alias ids, and the record's id is the one
    alias every record has.
    """
    found = [source_id]
    for alias in record.get("aliases") or []:
        if isinstance(alias, str):
            found.append(alias)
    return list(dict.fromkeys(found))


class OsvCollector:
    """`Collector` for OSV (SM-1)."""

    name = SOURCE_NAME
    base_trust = BASE_TRUST
    schedule = POLL_INTERVAL

    def __init__(
        self,
        *,
        source: ZipSource,
        blobs: BlobStore,
        deadletter: DeadLetterSink,
        ecosystems: Sequence[str] | None = None,
        now: Callable[[], datetime] = _utcnow,
        url_template: str = DUMP_URL_TEMPLATE,
    ) -> None:
        self._source = source
        self._blobs = blobs
        self._deadletter = deadletter
        self._ecosystems = tuple(ecosystems) if ecosystems else DEFAULT_ECOSYSTEMS
        self._now = now
        self._url_template = url_template
        self._newest_modified: datetime | None = None
        self.skipped_ecosystems: Counter[str] = Counter()

    # -- the contract -------------------------------------------------------

    def fetch(self, since: Cursor) -> Iterator[RawReport]:
        """Every report in the configured dumps newer than `since`.

        Raises `SourceUnavailable` (from the `ZipSource`) when a dump cannot be
        fetched, and `MalformedPayload` when one cannot be opened as a zip at all. A
        single unreadable *record* inside a readable zip is dead-lettered instead, and
        iteration continues — spec 01 §Edge cases.
        """
        self._newest_modified = None
        self.skipped_ecosystems = Counter()
        cutoff = _parse_timestamp(since.get(CURSOR_KEY))

        for ecosystem in self._ecosystems:
            url = self._url_template.format(ecosystem=ecosystem)
            payload = self._source.fetch(url)
            try:
                archive = zipfile.ZipFile(io.BytesIO(payload))
            except zipfile.BadZipFile as exc:
                # The whole response, not one record: hold the cursor and dead-letter
                # the evidence. `source_id` is the ecosystem, which is as specific as
                # anything can be when the archive itself did not open.
                raise MalformedPayload(
                    f"{url} is not a readable zip: {exc}",
                    source_id=ecosystem,
                    payload=payload[:1024],
                ) from exc
            with archive:
                yield from self._records(archive, cutoff=cutoff)

    def cursor_after(self, previous: Cursor) -> Cursor:
        """The newest `modified` this batch saw, never older than `previous`.

        A cursor that moved backwards would re-publish a whole window; one that moved
        forward on an empty batch would skip whatever arrives with an earlier
        timestamp. Both are silent, so both are refused here rather than guessed at.
        """
        newest = self._newest_modified
        if newest is None:
            return dict(previous)
        earlier = _parse_timestamp(previous.get(CURSOR_KEY))
        if earlier is not None and earlier >= newest:
            return dict(previous)
        return {CURSOR_KEY: newest.isoformat()}

    # -- internals ----------------------------------------------------------

    def _records(
        self, archive: zipfile.ZipFile, *, cutoff: datetime | None
    ) -> Iterator[RawReport]:
        for member in archive.namelist():
            if not member.endswith(".json"):
                continue
            body = archive.read(member)
            record = self._parsed(member, body)
            if record is None:
                continue

            source_id = str(record["id"])
            modified = _parse_timestamp(record.get("modified"))
            assert modified is not None  # `_parsed` refuses a record without one
            if cutoff is not None and modified <= cutoff:
                continue
            # Tracked for every record we *considered*, including those whose packages
            # we skip: having read it and decided, re-reading it for ever is the only
            # worse option.
            if self._newest_modified is None or modified > self._newest_modified:
                self._newest_modified = modified

            yield from self._reports(record, source_id=source_id)

    def _parsed(self, member: str, body: bytes) -> dict[str, Any] | None:
        """One record, or `None` after dead-lettering it (spec 01 §Edge cases)."""
        fallback_id = member.removesuffix(".json")
        try:
            loaded = json.loads(body)
        except json.JSONDecodeError as exc:
            self._dead_letter(fallback_id, f"not JSON: {exc}", body)
            return None
        if not isinstance(loaded, dict):
            self._dead_letter(fallback_id, "record is not a JSON object", loaded)
            return None

        record: dict[str, Any] = loaded
        source_id = record.get("id")
        if not isinstance(source_id, str) or not source_id:
            self._dead_letter(fallback_id, "record has no id", record)
            return None
        if not is_path_safe(source_id):
            # The id is used as an object key, so this one cannot be stored under its
            # own name. It is upstream text trying to choose a path.
            self._dead_letter(
                source_id, "record id cannot be used as an object key", record
            )
            return None
        if _parse_timestamp(record.get("modified")) is None:
            # Without `modified` the record cannot be placed against the cursor, so
            # accepting it would mean re-publishing it on every single poll.
            self._dead_letter(
                source_id, "record has no usable `modified` timestamp", record
            )
            return None
        return record

    def _dead_letter(self, source_id: str, reason: str, payload: object) -> None:
        self._deadletter.dead_letter(
            source=self.name,
            source_id=_safe_source_id(source_id),
            reason=reason,
            payload=payload,
        )

    def _reports(
        self, record: Mapping[str, Any], *, source_id: str
    ) -> Iterator[RawReport]:
        """One `RawReport` per affected package we watch.

        `RawReport.subject` is a single subject and SM-3 keys `events.raw` by subject,
        so a per-package report is what keeps one package's reports ordered in one
        partition. All of them share the OSV id as `source_id`; SM-4's `content_hash`
        is what tells them apart.
        """
        affected_entries = record.get("affected") or []
        if not isinstance(affected_entries, list):
            return

        raw_uri: str | None = None
        fetched_at = self._now()
        # PROP-011 (ROADMAP P1-9b): OSV's own `withdrawn` timestamp, now a field on
        # `RawReport`. `None` here also means "not withdrawn any more" for a record
        # OSV has un-withdrawn since the last poll.
        withdrawn = _parse_timestamp(record.get("withdrawn"))
        event_type = (
            EventType.malicious_package
            if source_id.startswith("MAL-")
            else EventType.vulnerability
        )
        summary = record.get("summary") or record.get("details") or ""

        for affected in affected_entries:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package")
            if not isinstance(package, dict):
                # A commit-only entry, which has no package to match a repo against.
                continue
            name = package.get("name")
            raw_ecosystem = package.get("ecosystem")
            if not isinstance(name, str) or not isinstance(raw_ecosystem, str):
                continue
            # OSV writes `Debian:11` and `Alpine:v3.17`: the release suffix is not part
            # of the ecosystem's identity.
            base_ecosystem = raw_ecosystem.split(":", 1)[0]
            ecosystem = OSV_ECOSYSTEMS.get(base_ecosystem)
            if ecosystem is None:
                # Not malformed — simply an ecosystem the twin does not model yet
                # (task log §7 D2). Counted so the number is visible.
                self.skipped_ecosystems[base_ecosystem] += 1
                continue

            severity, score = _severity_and_score(record, affected)
            if raw_uri is None:
                # Stored once per record, not once per package: it is one payload.
                raw_uri = self._blobs.put_json(
                    raw_key(
                        source=self.name, fetched_at=fetched_at, source_id=source_id
                    ),
                    record,
                )

            yield RawReport(
                report_id=uuid5(
                    NAMESPACE, f"{self.name}:{source_id}:{ecosystem}:{name}"
                ),
                source=self.name,
                source_id=source_id,
                source_url=ADVISORY_URL_TEMPLATE.format(id=source_id),  # type: ignore[arg-type]
                fetched_at=fetched_at,
                published_at=_parse_timestamp(record.get("published")),
                event_type=event_type,
                aliases=_aliases(record, source_id),
                subject=PackageSubject(
                    kind="package",
                    ecosystem=ecosystem,
                    name=name,
                    ranges=_version_ranges(affected),
                ),
                severity=severity,
                cvss=score,
                epss=None,  # SM-2's EPSS enrichment is P1-4.
                exploited=False,  # CISA KEV is P1-4.
                summary=str(summary),  # UNTRUSTED: stored, never interpreted here.
                raw_uri=raw_uri,
                withdrawn=withdrawn,
            )
