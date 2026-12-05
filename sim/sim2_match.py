"""Test 2: finding which repos an event touches.

Digital Twin: 10,000 repos, ~300 dependencies each (3M edges) drawn from 200,000
packages with Zipf popularity. 1,000,000 events each name one package.

Option A: scan every dependency edge per event (vectorised numpy).
Option B: inverted index package -> repos, built once, updated per commit.
"""
import numpy as np
from sim_common import N, rng, Timer, report

r = rng(2)
n_repos, n_pkgs, deps_per = 10_000, 200_000, 300
pop = 1.0 / np.arange(1, n_pkgs + 1) ** 1.1
pop /= pop.sum()
edges_pkg = r.choice(n_pkgs, size=n_repos * deps_per, p=pop)
edges_repo = np.repeat(np.arange(n_repos), deps_per)
# a repo lists a package once
key = np.unique(edges_repo.astype(np.int64) * n_pkgs + edges_pkg)
edges_repo, edges_pkg = key // n_pkgs, key % n_pkgs
E = len(edges_pkg)

# events: vulns skew to popular packages but less sharply than usage
epop = 1.0 / np.arange(1, n_pkgs + 1) ** 0.8
epop /= epop.sum()
events = r.choice(n_pkgs, size=N, p=epop)

with Timer() as tbuild:
    order = np.argsort(edges_pkg, kind="stable")
    sp, sr = edges_pkg[order], edges_repo[order]
    starts = np.searchsorted(sp, np.arange(n_pkgs), "left")
    ends = np.searchsorted(sp, np.arange(n_pkgs), "right")

with Timer() as tidx:
    fanout = ends[events] - starts[events]  # repos hit per event, all 1M
idx_us = tidx.s / N * 1e6

# per-event lookup cost with real Python dict access (closer to a service)
index = {int(p): sr[starts[p]:ends[p]] for p in np.unique(sp)}
with Timer() as tdict:
    total = 0
    for p in events.tolist():
        hit = index.get(p)
        if hit is not None: total += len(hit)

sample = events[:1000]
with Timer() as tscan:
    scan_hits = [edges_repo[edges_pkg == p] for p in sample]
scan_ms = tscan.s / len(sample) * 1e3
agree = all(np.array_equal(np.sort(scan_hits[i]), np.sort(index.get(int(p), np.array([], dtype=np.int64))))
            for i, p in enumerate(sample))

report("Test 2: event -> repo matching",
       repos=n_repos, dependency_edges=E, events=N,
       index_build_seconds=round(tbuild.s, 2),
       index_lookup_microseconds_per_event=round(tdict.s / N * 1e6, 2),
       index_all_1M_events_seconds=round(tdict.s, 2),
       scan_ms_per_event=round(scan_ms, 2),
       scan_projected_hours_for_1M=round(scan_ms * N / 1000 / 3600, 2),
       index_matches_scan_on_1000_sample=agree,
       events_hitting_no_repo=f"{(fanout == 0).mean():.1%}",
       fanout_p50=int(np.percentile(fanout, 50)), fanout_p99=int(np.percentile(fanout, 99)),
       fanout_max=int(fanout.max()),
       total_event_repo_pairs=int(fanout.sum()))
np.save("fanout.npy", fanout)
