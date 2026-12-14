"""SM-2's EPSS enrichment: a pure fetch + lookup, no table, no pipeline wiring.

Confirmed against FIRST.org's own docs (`WebFetch`, approved by Rudra, P1-4 session):
`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, gzip-compressed CSV,
three columns `cve,epss,percentile`, one `#`-prefixed metadata comment line. The daily
bulk file is always "today's full snapshot" (the URL never changes), so there is no
cursor here — `refresh()` simply replaces what was there before.
"""

from __future__ import annotations

import gzip

import pytest
from sudarshan_sensor_mesh.collectors.base import MalformedPayload
from sudarshan_sensor_mesh.collectors.epss import EpssLookup

from ._fakes import FakeEpssSource, epss_csv, gzipped


def test_sm2_epss_scores_parse_from_the_bulk_csv() -> None:
    lookup = EpssLookup()

    stats = lookup.refresh(FakeEpssSource(body=gzipped(epss_csv())))

    assert stats.scores == 3
    score = lookup.score_for("CVE-2021-44228")
    assert score is not None
    assert score.cve_id == "CVE-2021-44228"
    assert score.epss == pytest.approx(0.94355)
    assert score.percentile == pytest.approx(0.99993)


def test_sm2_epss_comment_header_line_is_ignored() -> None:
    """The `#model_version:...,score_date:...` line is metadata, not a data row."""
    lookup = EpssLookup()

    lookup.refresh(FakeEpssSource(body=gzipped(epss_csv())))

    assert lookup.score_for("#model_version:v2025.03.14") is None


def test_sm2_epss_unknown_cve_scores_as_none() -> None:
    lookup = EpssLookup()
    lookup.refresh(FakeEpssSource(body=gzipped(epss_csv())))

    assert lookup.score_for("CVE-0000-0000") is None


def test_sm2_epss_malformed_row_is_skipped_and_counted_not_silently_dropped() -> None:
    content = (
        b"#model_version:v2025.03.14,score_date:2026-12-14T00:00:00+0000\n"
        b"cve,epss,percentile\n"
        b"CVE-2021-44228,0.94355,0.99993\n"
        b"not-a-cve-row-at-all\n"
        b"CVE-2017-0144,not-a-number,0.5\n"
    )
    lookup = EpssLookup()

    stats = lookup.refresh(FakeEpssSource(body=gzip.compress(content)))

    assert stats.scores == 1
    assert sum(stats.skipped.values()) == 2
    assert lookup.score_for("CVE-2021-44228") is not None
    assert lookup.score_for("CVE-2017-0144") is None


def test_sm2_epss_whole_body_unreadable_raises() -> None:
    lookup = EpssLookup()

    with pytest.raises(MalformedPayload):
        lookup.refresh(FakeEpssSource(body=gzip.compress(b"not a csv header at all")))


def test_sm2_epss_refresh_replaces_rather_than_merges_the_previous_snapshot() -> None:
    lookup = EpssLookup()
    lookup.refresh(FakeEpssSource(body=gzipped(epss_csv())))
    assert lookup.score_for("CVE-2021-44228") is not None

    smaller = (
        b"#model_version:v2025.03.14,score_date:2026-12-15T00:00:00+0000\n"
        b"cve,epss,percentile\n"
        b"CVE-2023-23397,0.5,0.5\n"
    )
    lookup.refresh(FakeEpssSource(body=gzip.compress(smaller)))

    assert lookup.score_for("CVE-2021-44228") is None
    assert lookup.score_for("CVE-2023-23397") is not None
