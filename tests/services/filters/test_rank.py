"""FI-5 — the rank score, and the breakdown recorded with it.

FI-5: "Rank score = weights over: on KEV (1.0), EPSS percentile, severity, reachability
(`proven` > `unknown` > `not_reachable`), runtime vs dev scope, trust. Weights in
config; recorded per item."

Two things the spec does not say, settled with Rudra this session (task log §7):
- **decision 1** — the rank reads the raw `epss` probability. `CanonicalEvent` has no
  `epss_percentile` and never has; PROP-010 is approved to drop that word from SM-2.
  SM-7, ADR-004 and `docs/EVENT_MODEL.md` §Lanes already route on the raw probability.
- **decision 4** — `rank = Σ(wᵢ·sᵢ) / Σwᵢ` over six signals normalised to 0..1, weights
  from `SUDARSHAN_FILTER_WEIGHT_*` over code defaults, breakdown recorded per item.
  Normalising is what keeps `match.rank real` comparable across two different events;
  an unnormalised sum would make "0.8" mean different things on different days.
"""

from __future__ import annotations

import pytest
from sudarshan_common.models import Severity
from sudarshan_filters.rank import Weights, rank
from sudarshan_filters.reachability import Reachability


def score(**kw: object) -> float:
    base: dict[str, object] = {
        "exploited": False,
        "epss": None,
        "severity": Severity.medium,
        "reachability": Reachability.unknown,
        "scope": "runtime",
        "trust": 0.9,
    }
    return rank(**{**base, **kw}).value  # type: ignore[arg-type]


# ------------------------------------------------------------- one test per signal


def test_fi5_being_on_kev_raises_the_rank() -> None:
    """ "on KEV (1.0)" — `exploited` is the strongest single signal there is."""
    assert score(exploited=True) > score(exploited=False)


def test_fi5_a_higher_epss_raises_the_rank() -> None:
    assert score(epss=0.9) > score(epss=0.1)


def test_fi5_a_missing_epss_contributes_nothing_rather_than_failing() -> None:
    """`epss: float | None` — most events have none, so `None` must be a neutral 0,
    not a crash and not an invented midpoint."""
    assert score(epss=None) == pytest.approx(score(epss=0.0))


def test_fi5_a_higher_severity_raises_the_rank() -> None:
    ordered = [
        score(severity=Severity.low),
        score(severity=Severity.medium),
        score(severity=Severity.high),
        score(severity=Severity.critical),
    ]
    assert ordered == sorted(ordered)
    assert len(set(ordered)) == 4, "each severity must be distinguishable"


def test_fi5_a_missing_severity_contributes_nothing() -> None:
    assert score(severity=None) < score(severity=Severity.low)


def test_fi5_reachability_orders_proven_above_unknown_above_not_reachable() -> None:
    """FI-5 writes this ordering explicitly: `proven` > `unknown` > `not_reachable`.

    `unknown` sitting in the middle is the deliberate part — it is what stops an
    unanalysable repo (P1-9c, an unsupported language) from being ranked as if we had
    checked it and found nothing.
    """
    proven = score(reachability=Reachability.proven)
    unknown = score(reachability=Reachability.unknown)
    not_reachable = score(reachability=Reachability.not_reachable)
    assert proven > unknown > not_reachable


def test_fi5_runtime_scope_outranks_dev_scope() -> None:
    """ "runtime vs dev scope" — a dev-only dependency is not in the shipped product."""
    assert score(scope="runtime") > score(scope="dev")


def test_fi5_higher_trust_raises_the_rank() -> None:
    assert score(trust=0.95) > score(trust=0.3)


# ------------------------------------------------------------------ the shape of it


def test_fi5_rank_stays_within_zero_and_one() -> None:
    """`match.rank` is a `real` that humans sort on and `sim6_cost` reasons about.

    Checked at both extremes and at the defaults, because a weighted sum that forgets
    to divide by `Σwᵢ` passes every ordering test above and still returns 4.3.
    """
    worst = score(
        exploited=False,
        epss=0.0,
        severity=None,
        reachability=Reachability.not_reachable,
        scope="dev",
        trust=0.0,
    )
    best = score(
        exploited=True,
        epss=1.0,
        severity=Severity.critical,
        reachability=Reachability.proven,
        scope="runtime",
        trust=1.0,
    )
    assert 0.0 <= worst <= 1.0
    assert 0.0 <= best <= 1.0
    assert best == pytest.approx(1.0)
    # The floor is deliberately *above* zero: `not_reachable` scores 0.1 and `dev`
    # scope 0.25, because neither is a reason to ignore a match — FI-4 delivers
    # `not_reachable` as a low-priority issue, and a compromised dev dependency still
    # runs in CI. A rank of exactly 0 would say "this cannot matter", which no
    # combination of real signals justifies.
    assert worst > 0.0


def test_fi5_the_breakdown_is_recorded_per_item() -> None:
    """ "recorded per item" — a rank nobody can explain is a rank nobody can tune.

    The breakdown is what P1-11 reads when it measures the real funnel, and what a
    reviewer reads when they disagree with an ordering.
    """
    scored = rank(
        exploited=True,
        epss=0.42,
        severity=Severity.high,
        reachability=Reachability.proven,
        scope="runtime",
        trust=0.9,
    )
    assert set(scored.breakdown) == {
        "kev",
        "epss",
        "severity",
        "reachability",
        "scope",
        "trust",
    }
    assert scored.breakdown["kev"] == pytest.approx(1.0)
    assert scored.breakdown["epss"] == pytest.approx(0.42)
    assert all(0.0 <= v <= 1.0 for v in scored.breakdown.values())


# --------------------------------------------------------------------- the weights


def test_fi5_weights_come_from_the_environment() -> None:
    """ "Weights in config". Reading them from the environment is what lets P1-11 retune
    the funnel without a code change."""
    weights = Weights.from_env({"SUDARSHAN_FILTER_WEIGHT_EPSS": "7.5"})
    assert weights.epss == pytest.approx(7.5)


def test_fi5_an_absent_env_var_keeps_the_code_default() -> None:
    assert Weights.from_env({}) == Weights()


def test_fi5_a_malformed_weight_refuses_rather_than_silently_defaulting() -> None:
    """A typo'd weight that silently falls back to the default is a ranking change
    nobody can see in a diff or a log."""
    with pytest.raises(ValueError, match="SUDARSHAN_FILTER_WEIGHT_EPSS"):
        Weights.from_env({"SUDARSHAN_FILTER_WEIGHT_EPSS": "very high"})


def test_fi5_a_negative_weight_is_refused() -> None:
    """A negative weight inverts a signal — a "critical" would rank below a "low" — and
    breaks the 0..1 guarantee the rest of the system sorts on."""
    with pytest.raises(ValueError):
        Weights.from_env({"SUDARSHAN_FILTER_WEIGHT_EPSS": "-1"})


def test_fi5_a_zero_weight_switches_a_signal_off_without_breaking_the_scale() -> None:
    weights = Weights(epss=0.0)
    scored = rank(
        exploited=False,
        epss=1.0,
        severity=Severity.low,
        reachability=Reachability.unknown,
        scope="runtime",
        trust=0.5,
        weights=weights,
    )
    assert 0.0 <= scored.value <= 1.0
    assert scored.breakdown["epss"] == pytest.approx(1.0), (
        "the signal is still recorded; only its weight is zero"
    )
