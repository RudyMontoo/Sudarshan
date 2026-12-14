"""Keys and digests: the SM-3 partition key, the `raw/` object layout, SM-4's hash.

All three are small, and all three are load-bearing:

* `subject_key` decides which partition a report lands in, and therefore whether two
  reports about one package stay ordered (SM-3).
* `raw_key` decides where the payload lives (spec 01 §Interfaces).
* `content_hash` decides whether a report is a duplicate (SM-4).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import assert_never

from sudarshan_common.blobstore import canonical_json
from sudarshan_common.models import (
    DomainSubject,
    PackageSubject,
    RawReport,
    RegulationSubject,
    SanctionsSubject,
    Subject,
    VendorSubject,
)

# Fields that differ between two fetches of an *unchanged* advisory: `report_id` is a
# fresh UUID every time, `fetched_at` is the wall clock, and `raw_uri` embeds
# `fetched_at`'s date. Hashing any of them would make every re-fetch look like new
# content and defeat SM-4.
VOLATILE_FIELDS = frozenset({"report_id", "fetched_at", "raw_uri"})


def subject_key(subject: Subject) -> str:
    """The `events.raw` partition key for a subject (SM-3, spec 01 §Topics).

    §Topics gives `ecosystem:package` for packages "(or `domain:x`, `vendor:x`,
    `reg:x`)". Regulations add the instrument because one jurisdiction has many, and
    `sanctions:` follows the same shape — the spec's list is illustrative, and leaving a
    `Subject` member unhandled would be a silent hole rather than a smaller feature.
    """
    match subject:
        case PackageSubject():
            return f"{subject.ecosystem}:{subject.name}"
        case DomainSubject():
            return f"domain:{subject.domain}"
        case VendorSubject():
            return f"vendor:{subject.vendor}"
        case RegulationSubject():
            return f"reg:{subject.jurisdiction}:{subject.instrument}"
        case SanctionsSubject():
            return f"sanctions:{subject.list_name}"
        case _:  # pragma: no cover - mypy proves this is unreachable
            assert_never(subject)


def is_path_safe(value: str) -> bool:
    """Whether `value` can be one component of an object key.

    Public because a collector needs to *ask* before it hands an upstream id to
    `raw_key`: an id that cannot be a path component has to be dead-lettered under a
    safe substitute, and a collector that found out by catching `ValueError` would be
    one exception away from losing the whole batch (P1-2, SM-1).
    """
    if not value:
        return False
    return not (
        "/" in value or "\\" in value or value.strip() != value or ".." in value
    )


def _check_path_component(value: str, *, field: str) -> None:
    """Upstream text must not be able to rewrite an object path."""
    if not value:
        raise ValueError(f"{field} must not be empty")
    if not is_path_safe(value):
        raise ValueError(
            f"{field} {value!r} cannot be used in an object key: a source id is "
            "untrusted text and must not escape its prefix"
        )


def raw_key(*, source: str, fetched_at: datetime, source_id: str) -> str:
    """`raw/{source}/{yyyy}/{mm}/{dd}/{source_id}.json` (spec 01 §Interfaces).

    The date is always UTC. A date-partitioned prefix has to pick one timezone or the
    same day gets two prefixes depending on where the process ran.
    """
    if fetched_at.tzinfo is None or fetched_at.tzinfo.utcoffset(fetched_at) is None:
        raise ValueError(
            "fetched_at must be timezone-aware so the prefix is unambiguous"
        )
    _check_path_component(source, field="source")
    _check_path_component(source_id, field="source_id")
    day = fetched_at.astimezone(UTC)
    return f"raw/{source}/{day.year:04d}/{day.month:02d}/{day.day:02d}/{source_id}.json"


def content_hash(report: RawReport) -> str:
    """SM-4's `content_hash`: sha256 over the report's stable content.

    Over the *report*, not the upstream bytes, because that is what makes the digest
    stable across two fetches and sensitive to real edits: a reformatted JSON response
    is the same advisory, while a changed fixed-version is not. Canonical JSON
    (sorted keys, no whitespace) so parse order cannot change the digest.
    """
    body = report.model_dump(mode="json", exclude=set(VOLATILE_FIELDS))
    return hashlib.sha256(canonical_json(body)).hexdigest()


def deadletter_key(source: str, source_id: str) -> str:
    """`events.deadletter` is keyed `source:source_id` (spec 01 §Topics)."""
    return f"{source}:{source_id}"
