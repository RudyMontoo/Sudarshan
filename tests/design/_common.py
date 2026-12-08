"""Shared scale, seeds and timing for the design-scale tests (F0-10).

The numbers in `docs/DECISIONS.md` are only reproducible because every dataset is
drawn from a fixed seed, so these two constants are part of the evidence, not a
convenience. `sim/sim_common.py` used the same values and the same `SEED + offset`
convention per test, and keeping them identical is what lets the ported assertions
quote the ADR tables verbatim.
"""

from __future__ import annotations

import time
from types import TracebackType

import numpy as np

N = 1_000_000
SEED = 42


def rng(offset: int = 0) -> np.random.Generator:
    """The generator test `offset` used in `sim/`: `default_rng(SEED + offset)`.

    NumPy guarantees a stable stream for a seeded `Generator` (NEP 19), which is why
    the recorded counts survive a NumPy upgrade.
    """
    return np.random.default_rng(SEED + offset)


class Timer:
    """Wall-clock timer for one block, as `sim/sim_common.py` had it."""

    seconds: float

    def __enter__(self) -> Timer:
        self._start = time.perf_counter()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.seconds = time.perf_counter() - self._start


def report(name: str, **values: object) -> None:
    """Print one result table. Visible with `pytest -s`, and on failure."""
    print(f"\n== {name} ==")
    for key, value in values.items():
        print(f"  {key}: {value}")
