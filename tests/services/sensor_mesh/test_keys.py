"""SM-3 partition keys, the `raw/` payload layout and SM-4's content hash.

Spec: `specs/01-sensor-mesh.md` §Interfaces (payload layout), §Topics (keys),
§Tables (`raw_seen`), §Edge cases.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from sudarshan_common.models import RawReport
from sudarshan_sensor_mesh.keys import (
    content_hash,
    deadletter_key,
    raw_key,
    subject_key,
)

from ._fakes import package_report

# -------------------------------------------------------- SM-3: the partition key


def test_sm3_subject_key_for_a_package_is_ecosystem_colon_name() -> None:
    """§Topics: `events.raw` is keyed `ecosystem:package`."""
    report = package_report(ecosystem="pypi", name="requests")
    assert subject_key(report.subject) == "pypi:requests"


def test_sm3_two_reports_about_one_package_share_one_key() -> None:
    """SM-3's whole point: one package's reports stay ordered in one partition.

    Different sources, different source ids, different content — same key.
    """
    osv = package_report(source="osv", source_id="PYSEC-2026-1", name="requests")
    ghsa = package_report(
        source="ghsa", source_id="GHSA-zzzz-yyyy-xxxx", name="requests"
    )
    assert subject_key(osv.subject) == subject_key(ghsa.subject)


def test_sm3_two_reports_about_different_packages_do_not_share_a_key() -> None:
    a = package_report(name="requests")
    b = package_report(name="urllib3")
    assert subject_key(a.subject) != subject_key(b.subject)


def test_sm3_same_name_in_two_ecosystems_does_not_share_a_key() -> None:
    """`pypi:foo` and `npm:foo` are different packages, so they are different keys."""
    pypi = package_report(ecosystem="pypi", name="foo")
    npm = package_report(ecosystem="npm", name="foo")
    assert subject_key(pypi.subject) != subject_key(npm.subject)


SUBJECTS: list[tuple[str, dict[str, Any], str]] = [
    (
        "package",
        {
            "kind": "package",
            "ecosystem": "npm",
            "name": "left-pad",
            "ranges": [],
        },
        "npm:left-pad",
    ),
    (
        "domain",
        {"kind": "domain", "domain": "polyfill.io", "change": "registrant"},
        "domain:polyfill.io",
    ),
    (
        "vendor",
        {
            "kind": "vendor",
            "vendor": "aws",
            "services": ["s3"],
            "status": "outage",
        },
        "vendor:aws",
    ),
    (
        "regulation",
        {
            "kind": "regulation",
            "jurisdiction": "eu",
            "instrument": "CRA",
            "obligations": [],
            "effective_from": "2027-01-01",
        },
        "reg:eu:CRA",
    ),
    (
        "sanctions",
        {
            "kind": "sanctions",
            "list_name": "OFAC-SDN",
            "entities": ["ACME"],
            "regions": ["ru"],
        },
        "sanctions:OFAC-SDN",
    ),
]


@pytest.mark.parametrize(
    ("kind", "subject", "expected"), SUBJECTS, ids=[s[0] for s in SUBJECTS]
)
def test_sm3_subject_key_covers_every_subject_kind(
    kind: str, subject: dict[str, Any], expected: str
) -> None:
    """Every `Subject` member has a key — a new kind must not fall through silently.

    `domain:x`, `vendor:x` and `reg:x` are the forms §Topics names; `sanctions:` follows
    the same shape (see the task log, §7).
    """
    from pydantic import TypeAdapter
    from sudarshan_common.models import Subject

    parsed = TypeAdapter(Subject).validate_python(subject)
    assert parsed.kind == kind
    assert subject_key(parsed) == expected


def test_sm3_subject_key_handles_every_member_of_the_union() -> None:
    """If `Subject` gains a member, this test fails until `subject_key` handles it."""
    from typing import get_args

    from sudarshan_common.models import Subject

    members = get_args(get_args(Subject)[0])
    assert len(members) == len(SUBJECTS), (
        "Subject union changed; add the new kind to SUBJECTS and to subject_key()"
    )


# ------------------------------------------------- §Interfaces: the raw payload layout


def test_raw_key_matches_the_spec_path() -> None:
    """`raw/{source}/{yyyy}/{mm}/{dd}/{source_id}.json`."""
    key = raw_key(
        source="osv",
        fetched_at=datetime(2026, 12, 9, 10, 30, tzinfo=UTC),
        source_id="GHSA-aaaa-bbbb-cccc",
    )
    assert key == "raw/osv/2026/12/09/GHSA-aaaa-bbbb-cccc.json"


def test_raw_key_zero_pads_month_and_day() -> None:
    """`{mm}`/`{dd}`, not `{m}`/`{d}`: otherwise the prefix sort is wrong in March."""
    key = raw_key(
        source="osv",
        fetched_at=datetime(2027, 3, 4, tzinfo=UTC),
        source_id="X-1",
    )
    assert key == "raw/osv/2027/03/04/X-1.json"


def test_raw_key_uses_utc_regardless_of_the_timestamps_offset() -> None:
    """A date-partitioned path has to pick one timezone, or a day has two prefixes."""
    from datetime import timedelta, timezone

    late_in_tokyo = datetime(2027, 1, 1, 7, 0, tzinfo=timezone(timedelta(hours=9)))
    assert raw_key(source="osv", fetched_at=late_in_tokyo, source_id="X-1").startswith(
        "raw/osv/2026/12/31/"
    )


def test_raw_key_refuses_a_source_id_that_would_escape_the_prefix() -> None:
    """A source id is upstream text; `../` in it must not rewrite the object path."""
    with pytest.raises(ValueError, match="source_id"):
        raw_key(
            source="osv",
            fetched_at=datetime(2026, 12, 9, tzinfo=UTC),
            source_id="../../etc/passwd",
        )


def test_raw_key_refuses_a_naive_timestamp() -> None:
    with pytest.raises(ValueError, match="aware"):
        raw_key(source="osv", fetched_at=datetime(2026, 12, 9), source_id="X-1")  # noqa: DTZ001


# ------------------------------------------------------------- SM-4: the content hash


def test_sm4_content_hash_ignores_report_id_fetched_at_and_raw_uri() -> None:
    """Two fetches of an unchanged advisory must hash the same.

    `report_id` is a fresh UUID per fetch, `fetched_at` is the wall clock and `raw_uri`
    carries `fetched_at`'s date — hashing any of them would make every re-fetch look new
    and defeat SM-4 entirely.
    """
    first = package_report()
    second = first.model_copy(
        update={
            "report_id": __import__("uuid").uuid4(),
            "fetched_at": datetime(2027, 6, 1, tzinfo=UTC),
            "raw_uri": "s3://sudarshan/raw/osv/2027/06/01/GHSA-aaaa-bbbb-cccc.json",
        }
    )
    assert first.report_id != second.report_id
    assert content_hash(first) == content_hash(second)


def test_sm4_content_hash_changes_when_the_advisory_changes() -> None:
    """An edited advisory *is* new content: SM-8's update path depends on this."""
    before = package_report(fixed="2.31.0")
    after = package_report(fixed="2.32.0")
    assert content_hash(before) != content_hash(after)


def test_sm4_content_hash_changes_when_the_summary_changes() -> None:
    assert content_hash(package_report(summary="a")) != content_hash(
        package_report(summary="b")
    )


def test_sm4_content_hash_is_hex_sha256() -> None:
    digest = content_hash(package_report())
    assert len(digest) == 64
    assert set(digest) <= set("0123456789abcdef")


def test_sm4_content_hash_does_not_depend_on_json_key_order() -> None:
    """The hash is over canonical JSON, because parse order is not a guarantee."""
    report = package_report()
    reordered = RawReport.model_validate(
        dict(reversed(list(report.model_dump(mode="json").items())))
    )
    assert content_hash(report) == content_hash(reordered)


# ----------------------------------------------------- §Topics: the dead-letter key


def test_deadletter_key_is_source_colon_source_id() -> None:
    assert deadletter_key("osv", "PYSEC-2026-1") == "osv:PYSEC-2026-1"
