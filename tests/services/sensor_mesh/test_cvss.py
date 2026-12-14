"""CVSS v3.x base scores (SM-1's `RawReport.severity` and `cvss`).

OSV records carry CVSS **vector strings**, and `RawReport` wants a number and one of
four labels, so something has to turn `CVSS:3.1/AV:N/…` into `7.4` and `high`.

The weights, the equations and the round-up rule come from the CVSS v3.1 specification
document (first.org), and every expected score below is an official worked example from
first.org's CVSS v3.1 examples document — not a number this repo computed and froze.
That is the whole point of the table: if the implementation is wrong, it disagrees with
FIRST, not with itself.
"""

from __future__ import annotations

import pytest
from sudarshan_common.models import Severity
from sudarshan_sensor_mesh.cvss import base_score, severity_of

# (vector, base score) from https://www.first.org/cvss/v3.1/examples — the CVE each one
# scores is in the comment, so a disagreement can be looked up rather than argued about.
OFFICIAL_VECTORS: list[tuple[str, float]] = [
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),  # CVE-2013-0375
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),  # CVE-2014-3566
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),  # CVE-2012-1516
    ("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2),  # CVE-2009-0783
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),  # CVE-2012-0384
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),  # CVE-2015-1098
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),  # CVE-2014-0160 Heartbleed
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),  # CVE-2014-6271 Shellshock
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),  # CVE-2008-1447
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),  # CVE-2014-2005
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),  # CVE-2010-0467
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N", 5.8),  # CVE-2012-1342
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3),  # CVE-2013-6014
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0),  # CVE-2019-7551
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),  # CVE-2011-1265
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6),  # CVE-2014-2019
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),  # CVE-2015-0970
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),  # CVE-2014-0224
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),  # CVE-2012-5376
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8),  # CVE-2016-0128
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5),  # CVE-2016-2118
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # CVE-2017-5942
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6),  # CVE-2016-5558
    ("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2),  # CVE-2016-5729
    ("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H", 6.0),  # CVE-2015-2890
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 7.6),  # CVE-2018-3652
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),  # CVE-2019-0884 (Edge)
]


@pytest.mark.parametrize(("vector", "expected"), OFFICIAL_VECTORS)
def test_sm1_cvss_v3_base_score_matches_the_official_vectors(
    vector: str, expected: float
) -> None:
    assert base_score(vector) == expected


def test_sm1_cvss_v30_vectors_score_the_same_way() -> None:
    """v3.0 and v3.1 share the base equations, and OSV publishes both prefixes.

    The expected value is the Red Hat `cvss` library's documented output for this
    vector (Context7 `/redhatproductsecurity/cvss`), which is an independent check on
    the scope-changed branch of the Impact equation.
    """
    assert base_score("CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:N") == 6.5


def test_sm1_cvss_zero_impact_scores_zero() -> None:
    """The spec's "If Impact <= 0: 0" branch: nothing affected, so nothing scored."""
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


@pytest.mark.parametrize(
    "vector",
    [
        # CVSS v2 has no version prefix at all.
        "AV:L/AC:L/Au:M/C:N/I:P/A:C",
        # v4 is a different metric set and a lookup-table score, not this equation.
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N",
    ],
)
def test_sm1_cvss_v2_and_v4_vectors_give_no_score(vector: str) -> None:
    """Better no number than a number computed with the wrong equation."""
    assert base_score(vector) is None


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "not a vector",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # A missing
        "CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # AV value not in the spec
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # AV twice
    ],
)
def test_sm1_cvss_unparseable_vector_gives_no_score(vector: str) -> None:
    assert base_score(vector) is None


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, None),
        (0.1, Severity.low),
        (3.9, Severity.low),
        (4.0, Severity.medium),
        (6.9, Severity.medium),
        (7.0, Severity.high),
        (8.9, Severity.high),
        (9.0, Severity.critical),
        (10.0, Severity.critical),
    ],
)
def test_sm1_severity_bands_follow_the_cvss_rating_scale(
    score: float, expected: Severity | None
) -> None:
    """None (=0.0), Low (<=3.9), Medium (<=6.9), High (<=8.9), Critical (>8.9).

    `Severity` has no "none" member, so a 0.0 score carries no label rather than an
    invented one.
    """
    assert severity_of(score) is expected
