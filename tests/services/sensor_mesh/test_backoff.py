"""`backoff_delay` (spec 01 §Edge cases: 5xx / rate-limit → exponential + jitter).

Driven with a seeded `random.Random`, so the assertions are exact rather than
probabilistic. The one thing worth being careful about: an assertion of the form
`0 <= delay <= ceiling` passes just as happily if the jitter is deleted and the function
returns the ceiling every time. So jitter is tested as *variation*, not as a range.
"""

from __future__ import annotations

import random
import statistics

import pytest
from sudarshan_sensor_mesh.backoff import (
    BASE_DELAY_SECONDS,
    MAX_DELAY_SECONDS,
    backoff_delay,
)


def test_the_ceiling_doubles_with_each_attempt() -> None:
    """Exponential: 1, 2, 4, 8 … seconds of ceiling, from `base`."""
    ceilings = []
    for attempt in range(1, 6):
        draws = [backoff_delay(attempt, rng=random.Random(seed)) for seed in range(400)]
        ceilings.append(max(draws))

    assert ceilings == sorted(ceilings)
    for attempt, observed in enumerate(ceilings, start=1):
        expected = BASE_DELAY_SECONDS * 2 ** (attempt - 1)
        assert observed <= expected
        # 400 uniform draws get within 2% of the ceiling; much lower would mean the
        # exponent is wrong rather than that the sample was unlucky.
        assert observed > expected * 0.9


def test_the_delay_is_jittered_and_not_a_constant() -> None:
    """The assertion that a range check cannot make: two draws must differ."""
    draws = [backoff_delay(4, rng=random.Random(seed)) for seed in range(50)]

    assert len(set(draws)) > 1, "every draw identical — the jitter is not there"
    # Full jitter is uniform over [0, ceiling], so the mean sits near the middle. A
    # function returning the ceiling (or zero) every time fails this.
    assert 0.2 * 8.0 < statistics.fmean(draws) < 0.8 * 8.0


def test_the_delay_is_never_negative() -> None:
    assert all(backoff_delay(1, rng=random.Random(seed)) >= 0.0 for seed in range(100))


def test_the_ceiling_stops_at_the_cap() -> None:
    """Without a cap, attempt 20 would schedule a retry nine days out."""
    draws = [backoff_delay(20, rng=random.Random(seed)) for seed in range(200)]

    assert max(draws) <= MAX_DELAY_SECONDS
    assert max(draws) > MAX_DELAY_SECONDS * 0.9


def test_retry_after_is_a_floor_not_a_competitor() -> None:
    """A rate-limited source said 30s; a jittered 2s would just earn another 429."""
    draws = [
        backoff_delay(1, retry_after=30.0, rng=random.Random(seed))
        for seed in range(100)
    ]

    assert min(draws) >= 30.0


def test_retry_after_wins_even_above_the_cap() -> None:
    """If the source asks for longer than the cap, the source is right."""
    assert backoff_delay(1, retry_after=600.0, rng=random.Random(0)) >= 600.0


def test_a_zero_or_negative_attempt_is_a_programming_error() -> None:
    """Attempts start at 1, so `2 ** (attempt - 1)` cannot be handed a 0."""
    for attempt in (0, -1):
        with pytest.raises(ValueError, match="attempt"):
            backoff_delay(attempt)
