"""Exponential backoff with jitter (spec 01 §Edge cases: "5xx / rate-limit").

Full jitter — `uniform(0, ceiling)` — rather than equal jitter or none. Every collector
polls on the same schedule from the same process, so the thing worth breaking up is the
convoy: without jitter, a source that 503s once has every collector retrying in lockstep
forever after. The spec only says "exponential backoff with jitter", so the choice is
recorded in `logs/DECISIONS_LOG.md`.
"""

from __future__ import annotations

import random

BASE_DELAY_SECONDS = 1.0
MAX_DELAY_SECONDS = 60.0


def backoff_delay(
    attempt: int,
    *,
    base: float = BASE_DELAY_SECONDS,
    cap: float = MAX_DELAY_SECONDS,
    retry_after: float | None = None,
    rng: random.Random | None = None,
) -> float:
    """Seconds to wait before retry number `attempt` (1 for the first failure).

    `retry_after` is a floor, not a competitor: when a source says how long to wait, a
    jittered value shorter than that would just earn another 429.
    """
    if attempt < 1:
        raise ValueError(f"attempt starts at 1, got {attempt}")
    ceiling = min(cap, base * 2 ** (attempt - 1))
    delay = (rng if rng is not None else random).uniform(0.0, ceiling)
    if retry_after is not None:
        return max(delay, retry_after)
    return delay
