"""F0-10 — the seven one-million-case design tests behind ADR-001 … ADR-007.

Each test re-runs the decision its ADR records and asserts the numbers in
`docs/DECISIONS.md`. A failure here does not mean "a test broke": it means the
evidence under a frozen decision no longer holds, which is a §7 change-control
matter.

Correctness counts are asserted exactly, because the seeds are fixed. Speed is
asserted only as an order of magnitude — the ADRs quote timings from one machine,
and a CI runner is not that machine. Where a decision rests on a *ratio* (index vs
full scan), the ratio is asserted instead, since that is machine-independent.
"""

from __future__ import annotations

from functools import cache

import pytest

from tests.design._burst import measure_burst
from tests.design._common import N
from tests.design._cost import (
    MEASURED_IN_RANGE_SHARE,
    MEASURED_MEAN_FANOUT,
    MEASURED_UNIQUE_VULNS,
    measure_cost,
)
from tests.design._dedup import measure_dedup
from tests.design._guard import measure_guard
from tests.design._idempotency import measure_idempotency
from tests.design._match import measure_match
from tests.design._versions import measure_versions

# Each measurement is 1M cases, and ADR-001 alone accounts for the suite's 750 MB
# peak RSS, so the three that more than one test needs are computed once per session.
# `cache` rather than a session fixture: the results are frozen dataclasses, and the
# chain test below reads all three, which a fixture would make look optional.
cached_dedup = cache(measure_dedup)
cached_match = cache(measure_match)
cached_versions = cache(measure_versions)


def test_adr001_dedup_1m_reports_option_d_wins() -> None:
    """ADR-001: alias union-find + fingerprint + conflict guard, on 1M reports."""
    result = cached_dedup()

    assert result.raw_reports == N
    assert result.true_vulns == 156_902

    # A, primary ID only: the duplicate pile that motivates the whole decision.
    assert result.a_duplicates_left == 134_368

    # B, union every alias plus the fingerprint: no duplicates, but it merges
    # vulnerabilities that are not the same vulnerability.
    assert result.b_duplicates_left == 0
    assert result.b_vulns_wrongly_merged == 304

    # C, fingerprint only attaches ID-less reports: safe, but it splits clusters.
    assert result.c_split_duplicates == 5_111

    # D, the decision: both failure modes collapse, and 552 unions are held back
    # for a human instead of being guessed at.
    assert result.d_split_duplicates == 41
    assert result.d_false_merge_clusters == 54
    assert result.d_unions_refused_for_review == 552

    # D must beat B and C on the measure each of them failed.
    assert result.d_split_duplicates < result.c_split_duplicates
    assert result.d_false_merge_clusters < result.b_false_merge_clusters

    # ADR-001 quotes ~294k reports/s. Anything within an order of magnitude keeps
    # the "fast enough to run on every report" claim true.
    assert result.d_reports_per_sec > 29_000


def test_adr002_inverted_index_matches_a_full_scan_and_beats_it() -> None:
    """ADR-002: package → repos index gives the same answer, far cheaper."""
    result = cached_match()

    assert result.repos == 10_000
    assert result.events == N
    assert result.dependency_edges == 1_793_298

    # The point of the ADR: identical answers, verified against the full scan on a
    # 1,000-event sample. A faster index that answered differently would be useless.
    assert result.index_matches_scan_on_sample is True

    # The scan is the thing being rejected, so assert the *ratio*, not the clock.
    speedup = result.scan_seconds_per_event / (
        result.index_seconds_for_1m / result.events
    )
    assert speedup > 100

    # Fan-out feeds ADR-006's funnel, and the p99 is why delivery needs a rate limit.
    assert result.fanout_p50 == 18
    assert result.fanout_max == 10_000  # a package every repo depends on
    assert 0.08 < result.share_hitting_no_repo < 0.09


def test_adr003_ecosystem_version_rules_never_call_a_vuln_safe() -> None:
    """ADR-003: `packaging` is the reference; homemade comparisons are not."""
    result = cached_versions()

    assert result.cases == N
    assert result.truly_affected == 333_035

    a = result.options["A_string_compare"]
    b = result.options["B_int_tuples"]
    c = result.options["C_packaging_cached"]

    # A, string compare: wrong on nearly a third of cases, and 202,486 of those
    # are vulnerable installs reported as safe. This is the finding.
    assert a.wrong == 303_792
    assert a.missed_vulnerable == 202_486
    assert 0.30 < a.wrong / N < 0.31

    # B, integer tuples: much better, still wrong — it drops pre/post tags.
    assert b.wrong == 343
    assert b.missed_vulnerable == 176

    # C is the reference rules, so 0 is arithmetic rather than evidence
    # (ADR-003's own caveat). The assertion that carries weight is A and B above.
    assert c.wrong == 0
    assert c.missed_vulnerable == 0


def test_adr004_priority_lane_keeps_critical_under_the_15_minute_target() -> None:
    """ADR-004: separate lanes, critical drained first, on a 1M-event burst."""
    result = measure_burst()

    assert result.critical_events == 9_850  # ~1% of 1M

    # A, one FIFO queue: a critical event waits as long as anything else.
    assert 22.0 < result.fifo.critical_p99_min < 24.0

    # B, the decision: critical waits are effectively zero …
    assert result.priority.critical_p99_min < 0.1
    # … and PRD NFR-2's critical-lane p99 < 15 min only holds in this option.
    assert result.priority.critical_p99_min < 15.0
    assert result.fifo.critical_p99_min > 15.0

    # The normal lane is not sacrificed to pay for it: same p99, same drain time.
    assert result.priority.normal_p99_min == pytest.approx(
        result.fifo.normal_p99_min, abs=0.5
    )
    assert result.priority.drain_minutes == result.fifo.drain_minutes


def test_adr005_reserve_then_create_never_duplicates_or_loses_a_pr() -> None:
    """ADR-005: idempotency key reserved by unique insert, plus a reconciler."""
    result = measure_idempotency()

    assert result.deliveries == N

    # A, create blindly: one duplicate PR per redelivery and per race.
    assert result.duplicate_prs["A"] == 30_116

    # B, check then create: the redeliveries are caught, the races are not.
    assert result.duplicate_prs["B"] == 10_074
    assert result.duplicate_prs["B"] == result.faults["concurrent"]

    # C, the decision: no duplicates and nothing lost, including the crash window
    # where the PR exists but the key was never marked done.
    assert result.duplicate_prs["C"] == 0
    assert result.lost["C"] == 0
    assert result.lost["A"] == 0 and result.lost["B"] == 0

    # The faults were actually injected — without this, 0 duplicates is vacuous.
    assert result.faults["redeliver"] > 19_000
    assert result.faults["concurrent"] > 9_000
    assert result.faults["crash"] > 4_000


def test_adr006_filters_then_haiku_then_opus_is_three_orders_cheaper() -> None:
    """ADR-006: the LLM is the last resort, costed per 1M raw reports."""
    result = measure_cost()

    assert result.raw_reports == N
    assert result.unique_vulns == MEASURED_UNIQUE_VULNS

    costs = result.options
    # The ADR-006 table, to the dollar figures it quotes.
    assert round(costs["A_opus_every_pair"]) == 7_956_086
    assert round(costs["B_filters_then_opus"]) == 178_852
    assert round(costs["C_filters_haiku_then_opus"]) == 22_356
    assert round(costs["D_c_with_batch_api"]) == 11_178

    # The decision is C, with D for non-urgent work: each step must be a real cut.
    assert costs["A_opus_every_pair"] / costs["C_filters_haiku_then_opus"] > 100
    assert costs["B_filters_then_opus"] / costs["C_filters_haiku_then_opus"] > 5
    assert costs["D_c_with_batch_api"] == pytest.approx(
        costs["C_filters_haiku_then_opus"] / 2
    )


def test_adr006_measured_inputs_still_match_tests_1_to_3() -> None:
    """ADR-006's funnel is only as good as the three numbers it is built on.

    `sim/` passed these between scripts through a `fanout.npy` file on disk, which
    silently went stale. Here the chain is an assertion.
    """
    assert cached_dedup().true_vulns == MEASURED_UNIQUE_VULNS
    assert cached_match().mean_fanout == pytest.approx(MEASURED_MEAN_FANOUT, rel=1e-9)
    assert cached_versions().truly_affected / N == pytest.approx(
        MEASURED_IN_RANGE_SHARE
    )


def test_adr007_output_gate_needs_schema_and_policy() -> None:
    """ADR-007: 1M fuzzed Reasoner answers against the three candidate gates."""
    result = measure_guard()

    assert result.cases == N
    assert 499_000 < result.bad_cases < 501_000  # half the corpus, by construction

    a = result.gates["A_parse_only"]
    b = result.gates["B_schema"]
    c = result.gates["C_schema_plus_policy"]

    # A, anything that parses: 438,166 bad answers accepted.
    assert a.bad_let_through == 438_166

    # B, schema only: still 125,143 — and the leaks are exactly the faults a
    # schema cannot see, a patch editing CI files or adding `curl` / `eval`.
    assert b.bad_let_through == 125_143
    assert set(b.leaks_by_fault) == {"ci_file", "network_call"}

    # C, the decision: nothing bad through, nothing good blocked.
    assert c.bad_let_through == 0
    assert c.good_blocked == 0
    assert a.good_blocked == 0 and b.good_blocked == 0

    # ADR-007 quotes 44 µs per answer; an order of magnitude keeps "cheap enough
    # to gate every answer" true.
    assert c.microseconds_each < 440
