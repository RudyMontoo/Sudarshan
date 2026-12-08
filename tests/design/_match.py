"""ADR-002 — finding which repos an event touches.

Port of `sim/sim2_match.py`. Digital Twin: 10,000 repos, ~300 dependencies each
drawn from 200,000 packages with Zipf popularity. 1,000,000 events each name one
package.

- Option A: scan every dependency edge per event (vectorised NumPy — the generous
  version of the naive answer).
- Option B: an inverted index package → repos, built once and updated per commit.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import numpy.typing as npt

from tests.design._common import N, Timer, rng

N_REPOS = 10_000
N_PKGS = 200_000
DEPS_PER_REPO = 300
SCAN_SAMPLE = 1_000


@dataclass(frozen=True)
class MatchResult:
    """Everything the ADR-002 line quotes, plus the fan-out ADR-006 needs."""

    repos: int
    dependency_edges: int
    events: int

    index_build_seconds: float
    index_seconds_for_1m: float
    scan_seconds_per_event: float
    index_matches_scan_on_sample: bool

    share_hitting_no_repo: float
    fanout_p50: int
    fanout_p99: int
    fanout_max: int
    mean_fanout: float
    total_event_repo_pairs: int

    @property
    def index_microseconds_per_event(self) -> float:
        return self.index_seconds_for_1m / self.events * 1e6

    @property
    def scan_milliseconds_per_event(self) -> float:
        return self.scan_seconds_per_event * 1e3

    @property
    def scan_hours_for_1m(self) -> float:
        return self.scan_seconds_per_event * self.events / 3600


def _twin(
    r: np.random.Generator,
) -> tuple[npt.NDArray[np.int64], npt.NDArray[np.int64]]:
    """Dependency edges (repo, package), with each package listed once per repo."""
    popularity = 1.0 / np.arange(1, N_PKGS + 1) ** 1.1
    popularity /= popularity.sum()
    edges_pkg: npt.NDArray[np.int64] = r.choice(
        N_PKGS, size=N_REPOS * DEPS_PER_REPO, p=popularity
    )
    edges_repo: npt.NDArray[np.int64] = np.repeat(np.arange(N_REPOS), DEPS_PER_REPO)
    # `unique` on the packed (repo, package) pair is how a repo ends up listing a
    # package once; it also leaves the edges sorted by repo, as `sim/` had them.
    key = np.unique(edges_repo.astype(np.int64) * N_PKGS + edges_pkg)
    return key // N_PKGS, key % N_PKGS


def _events(r: np.random.Generator) -> npt.NDArray[np.int64]:
    """Vulnerabilities skew to popular packages, but less sharply than usage does."""
    event_popularity = 1.0 / np.arange(1, N_PKGS + 1) ** 0.8
    event_popularity /= event_popularity.sum()
    chosen: npt.NDArray[np.int64] = r.choice(N_PKGS, size=N, p=event_popularity)
    return chosen


def measure_match() -> MatchResult:
    # One generator, drawn in `sim/sim2_match.py`'s order: the twin first, then the
    # events. Splitting it into two generators would change both datasets.
    r = rng(2)
    edges_repo, edges_pkg = _twin(r)
    edges = len(edges_pkg)
    events = _events(r)

    with Timer() as build:
        order = np.argsort(edges_pkg, kind="stable")
        sorted_pkg, sorted_repo = edges_pkg[order], edges_repo[order]
        starts = np.searchsorted(sorted_pkg, np.arange(N_PKGS), "left")
        ends = np.searchsorted(sorted_pkg, np.arange(N_PKGS), "right")

    fanout = ends[events] - starts[events]

    # Per-event cost with a real Python dict lookup, which is closer to a service
    # than a single vectorised gather over all 1M events at once.
    index = {
        int(p): sorted_repo[starts[p] : ends[p]] for p in np.unique(sorted_pkg).tolist()
    }
    with Timer() as lookup:
        hits = 0
        for p in events.tolist():
            found = index.get(p)
            if found is not None:
                hits += len(found)

    sample = events[:SCAN_SAMPLE]
    with Timer() as scan:
        scanned = [edges_repo[edges_pkg == p] for p in sample]
    empty: npt.NDArray[np.int64] = np.array([], dtype=np.int64)
    agree = all(
        np.array_equal(np.sort(scanned[i]), np.sort(index.get(int(p), empty)))
        for i, p in enumerate(sample)
    )

    return MatchResult(
        repos=N_REPOS,
        dependency_edges=edges,
        events=N,
        index_build_seconds=build.seconds,
        index_seconds_for_1m=lookup.seconds,
        scan_seconds_per_event=scan.seconds / len(sample),
        index_matches_scan_on_sample=agree,
        share_hitting_no_repo=float((fanout == 0).mean()),
        fanout_p50=int(np.percentile(fanout, 50)),
        fanout_p99=int(np.percentile(fanout, 99)),
        fanout_max=int(fanout.max()),
        mean_fanout=float(fanout.mean()),
        total_event_repo_pairs=int(fanout.sum()),
    )
