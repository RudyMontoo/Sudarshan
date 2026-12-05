"""Test 4: a burst. 1,000,000 events arrive within 60 minutes (a mass supply-chain
attack or a big news day). 1% are critical (actively exploited, e.g. on CISA KEV).
Workers can analyse 200 events per second, so a backlog must build up.

Option A: one FIFO queue.
Option B: priority lanes (critical, normal), critical always served first.
Measured: how long a critical event waits before analysis starts.
"""
from collections import deque
import numpy as np
from sim_common import N, rng, report

r = rng(4)
arrive = np.sort(r.uniform(0, 3600, N))
critical = r.random(N) < 0.01
CAP = 200  # events per second

def run(priority):
    qc, qn = deque(), deque()
    waits_c, waits_n = [], []
    i, t = 0, 0
    while i < N or qc or qn:
        while i < N and arrive[i] < t + 1:
            (qc if (priority and critical[i]) else qn).append((arrive[i], critical[i]))
            i += 1
        budget = CAP
        for q in (qc, qn):
            while budget and q:
                a, c = q.popleft()
                (waits_c if c else waits_n).append(max(0.0, t - a))
                budget -= 1
        t += 1
    return np.array(waits_c), np.array(waits_n), t

out = {}
for name, pr in [("A_fifo", False), ("B_priority", True)]:
    wc, wn, end = run(pr)
    out[name] = dict(crit_p50_min=round(np.percentile(wc, 50) / 60, 1), crit_p99_min=round(np.percentile(wc, 99) / 60, 1),
                     normal_p50_min=round(np.percentile(wn, 50) / 60, 1), normal_p99_min=round(np.percentile(wn, 99) / 60, 1),
                     drain_minutes=round(end / 60, 1))
report("Test 4: burst of 1M events in 60 min, capacity 200/s",
       critical_events=int(critical.sum()), **{f"{k}_{m}": v for k, d in out.items() for m, v in d.items()})
