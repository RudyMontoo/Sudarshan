"""ADR-004 — priority lanes under a burst.

Port of `sim/sim4_burst.py`. 1,000,000 events arrive within 60 minutes (a mass
supply-chain attack or a big news day). 1% are critical (actively exploited, e.g.
on CISA KEV). Workers analyse 200 events per second, so a backlog must build up.

- Option A: one FIFO queue.
- Option B: priority lanes (critical, normal), critical always served first.

Measured: how long a critical event waits before analysis starts (PRD NFR: the
critical lane's p99 must stay under 15 min from ingest).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

import numpy as np

from tests.design._common import N, rng

CAPACITY_PER_SECOND = 200
CRITICAL_SHARE = 0.01
WINDOW_SECONDS = 3600


@dataclass(frozen=True)
class LaneWaits:
    """Wait before analysis starts, in minutes, per lane."""

    critical_p50_min: float
    critical_p99_min: float
    normal_p50_min: float
    normal_p99_min: float
    drain_minutes: float


@dataclass(frozen=True)
class BurstResult:
    critical_events: int
    fifo: LaneWaits
    priority: LaneWaits


def _run(
    arrive: np.typing.NDArray[np.float64],
    critical: np.typing.NDArray[np.bool_],
    *,
    priority: bool,
) -> LaneWaits:
    """One second-by-second pass. With `priority`, the critical queue drains first."""
    queue_critical: deque[tuple[float, bool]] = deque()
    queue_normal: deque[tuple[float, bool]] = deque()
    waits_critical: list[float] = []
    waits_normal: list[float] = []

    i = 0
    now = 0
    while i < N or queue_critical or queue_normal:
        while i < N and arrive[i] < now + 1:
            target = queue_critical if (priority and critical[i]) else queue_normal
            target.append((float(arrive[i]), bool(critical[i])))
            i += 1
        budget = CAPACITY_PER_SECOND
        for queue in (queue_critical, queue_normal):
            while budget and queue:
                arrived_at, is_critical = queue.popleft()
                wait = max(0.0, now - arrived_at)
                (waits_critical if is_critical else waits_normal).append(wait)
                budget -= 1
        now += 1

    wc = np.array(waits_critical)
    wn = np.array(waits_normal)
    return LaneWaits(
        critical_p50_min=float(np.percentile(wc, 50)) / 60,
        critical_p99_min=float(np.percentile(wc, 99)) / 60,
        normal_p50_min=float(np.percentile(wn, 50)) / 60,
        normal_p99_min=float(np.percentile(wn, 99)) / 60,
        drain_minutes=now / 60,
    )


def measure_burst() -> BurstResult:
    r = rng(4)
    arrive = np.sort(r.uniform(0, WINDOW_SECONDS, N))
    critical = r.random(N) < CRITICAL_SHARE
    return BurstResult(
        critical_events=int(critical.sum()),
        fifo=_run(arrive, critical, priority=False),
        priority=_run(arrive, critical, priority=True),
    )
