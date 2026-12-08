"""ADR-001 — de-duplicating the same advisory reported by many sources.

Port of `sim/sim1_dedup.py`. 1,000,000 raw reports describe ~165k real
vulnerabilities. Each source carries a different subset of the vulnerability's IDs
(CVE, GHSA, OSV id), and 5% of reports (news, blogs) carry no ID at all, only
package + affected range.

- Option A: key on the report's primary ID only.
- Option B: union-find over every alias ID, plus a content fingerprint
  (ecosystem, package, introduced, fixed) for ID-less reports.
- Option C: aliases only; the fingerprint merely attaches ID-less reports.
- Option D: B plus a conflict guard — refuse a union that would put two different
  ids of the same kind (two CVEs, two GHSAs) in one cluster, and log it for review.
"""

from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass

from tests.design._common import N, Timer, rng

N_VULNS = 165_000

# A fingerprint node is ("FP", package, introduced, fixed); an alias node is "CVE-7".
Fingerprint = tuple[str, int, int, int]
Node = str | Fingerprint
Report = tuple[list[str], tuple[int, int, int]]


@dataclass(frozen=True)
class DedupResult:
    """Everything the ADR-001 table quotes, measured in one pass over the dataset."""

    raw_reports: int
    true_vulns: int

    a_clusters: int
    a_duplicates_left: int
    a_seconds: float

    b_clusters: int
    b_duplicates_left: int
    b_false_merge_clusters: int
    b_vulns_wrongly_merged: int
    b_split_duplicates: int
    b_seconds: float

    c_clusters: int
    c_split_duplicates: int
    c_false_merge_clusters: int
    c_idless_sent_to_review: int
    c_seconds: float

    d_clusters: int
    d_split_duplicates: int
    d_false_merge_clusters: int
    d_unions_refused_for_review: int
    d_seconds: float

    @property
    def d_reports_per_sec(self) -> int:
        return int(self.raw_reports / self.d_seconds)


class UnionFind:
    """Path-halving union-find over alias and fingerprint nodes."""

    def __init__(self) -> None:
        self.parent: dict[Node, Node] = {}

    def add(self, node: Node) -> None:
        self.parent.setdefault(node, node)

    def find(self, node: Node) -> Node:
        parent = self.parent
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(self, left: Node, right: Node) -> None:
        a, b = self.find(left), self.find(right)
        if a != b:
            self.parent[a] = b


def _dataset() -> tuple[list[Report], list[int], int]:
    """The 1M reports, the true owner vuln of each, and the number of true vulns."""
    r = rng(1)
    has_cve = r.random(N_VULNS) < 0.80
    has_ghsa = r.random(N_VULNS) < 0.70
    has_osv = r.random(N_VULNS) < 0.60
    none = ~(has_cve | has_ghsa | has_osv)
    has_cve[none] = True  # every vuln has at least one id
    pkg = r.integers(0, 60_000, N_VULNS)  # popular packages get many vulns
    introduced = r.integers(0, 50, N_VULNS)
    fixed = introduced + r.integers(1, 30, N_VULNS)

    # heavy-tailed: a big event is reported by many sources
    weights = r.pareto(1.5, N_VULNS) + 1
    weights /= weights.sum()
    owner = r.choice(N_VULNS, size=N, p=weights)
    idless = r.random(N) < 0.05

    def ids_for(v: int, rr: random.Random) -> list[str]:
        ids: list[str] = []
        if has_cve[v] and rr.random() < 0.85:
            ids.append(f"CVE-{v}")
        if has_ghsa[v] and rr.random() < 0.6:
            ids.append(f"GHSA-{v}")
        if has_osv[v] and rr.random() < 0.5:
            ids.append(f"OSV-{v}")
        if not ids:  # a source shows at least one of the vulnerability's ids
            if has_cve[v]:
                ids.append(f"CVE-{v}")
            elif has_ghsa[v]:
                ids.append(f"GHSA-{v}")
            else:
                ids.append(f"OSV-{v}")
        rr.shuffle(ids)
        return ids

    rr = random.Random(7)
    owners = [int(v) for v in owner.tolist()]
    reports: list[Report] = []
    for i in range(N):
        v = owners[i]
        fp = (int(pkg[v]), int(introduced[v]), int(fixed[v]))
        reports.append(([] if idless[i] else ids_for(v, rr), fp))
    return reports, owners, len(set(owners))


def _split_duplicates(roots: list[Node | None], owners: list[int]) -> int:
    """Extra clusters beyond one per true vulnerability: a vuln split in two."""
    clusters_per_vuln: defaultdict[int, set[Node]] = defaultdict(set)
    for i, root in enumerate(roots):
        if root is not None:
            clusters_per_vuln[owners[i]].add(root)
    return sum(len(seen) - 1 for seen in clusters_per_vuln.values())


def _members(roots: list[Node | None], owners: list[int]) -> dict[Node, set[int]]:
    """True vulnerabilities per cluster. More than one means a wrong merge."""
    members: defaultdict[Node, set[int]] = defaultdict(set)
    for i, root in enumerate(roots):
        if root is not None:
            members[root].add(owners[i])
    return members


def _option_a(reports: list[Report]) -> tuple[int, float]:
    with Timer() as t:
        keys: dict[Node, None] = {}
        for ids, fp in reports:
            key: Node = ids[0] if ids else ("FP", *fp)
            keys.setdefault(key, None)
    return len(keys), t.seconds


def _option_b(reports: list[Report]) -> tuple[list[Node | None], float]:
    uf = UnionFind()
    with Timer() as t:
        roots_of: list[Node] = []
        for ids, fp in reports:
            # every report links its ids to its content fingerprint
            nodes: list[Node] = [*ids, ("FP", *fp)]
            for node in nodes:
                uf.add(node)
            for node in nodes[1:]:
                uf.union(nodes[0], node)
            roots_of.append(nodes[0])
        roots: list[Node | None] = [uf.find(node) for node in roots_of]
    return roots, t.seconds


def _option_c(reports: list[Report]) -> tuple[list[Node | None], int, float]:
    """Aliases only. An ID-less report joins a cluster only if its fingerprint
    points at exactly one; otherwise it goes to review (`None` here)."""
    uf = UnionFind()
    with Timer() as t:
        node_of: list[str | None] = [None] * N
        for i, (ids, _fp) in enumerate(reports):
            if not ids:
                continue
            for node in ids:
                uf.add(node)
            for node in ids[1:]:
                uf.union(ids[0], node)
            node_of[i] = ids[0]

        fp_clusters: defaultdict[tuple[int, int, int], set[Node]] = defaultdict(set)
        for i, (_ids, fp) in enumerate(reports):
            anchor = node_of[i]
            if anchor is not None:
                fp_clusters[fp].add(uf.find(anchor))

        roots: list[Node | None] = []
        review = 0
        for i, (_ids, fp) in enumerate(reports):
            anchor = node_of[i]
            if anchor is not None:
                roots.append(uf.find(anchor))
                continue
            candidates = fp_clusters.get(fp, set())
            if len(candidates) == 1:
                roots.append(next(iter(candidates)))
            else:
                review += 1
                roots.append(None)
    return roots, review, t.seconds


def _option_d(reports: list[Report]) -> tuple[list[Node | None], int, float]:
    """B plus the conflict guard: a real vulnerability has one CVE, one GHSA and one
    OSV id, so a union joining two different ids of one kind is refused and logged."""
    uf = UnionFind()
    tags: dict[Node, dict[str, str]] = {}

    def union_guarded(left: Node, right: Node) -> bool:
        a, b = uf.find(left), uf.find(right)
        if a == b:
            return True
        tags_a, tags_b = tags[a], tags[b]
        # A fingerprint node carries no tags, so a shared key is always an id kind.
        for kind in tags_a.keys() & tags_b.keys():
            if tags_a[kind] != tags_b[kind]:
                return False
        uf.parent[a] = b
        for kind, value in tags_a.items():
            tags_b.setdefault(kind, value)
        return True

    conflicts = 0
    with Timer() as t:
        roots_of: list[Node] = []
        for ids, fp in reports:
            nodes: list[Node] = [*ids, ("FP", *fp)]
            for node in nodes:
                if node not in uf.parent:
                    uf.add(node)
                    tags[node] = (
                        {} if isinstance(node, tuple) else {node.split("-")[0]: node}
                    )
            for node in nodes[1:]:
                if not union_guarded(nodes[0], node):
                    conflicts += 1
            roots_of.append(nodes[0])
        roots: list[Node | None] = [uf.find(node) for node in roots_of]
    return roots, conflicts, t.seconds


def measure_dedup() -> DedupResult:
    """Run all four options over one 1M-report dataset (~750 MB peak RSS, ~26 s)."""
    reports, owners, true_vulns = _dataset()

    a_clusters, a_seconds = _option_a(reports)

    b_roots, b_seconds = _option_b(reports)
    b_members = _members(b_roots, owners)
    b_false_merge_clusters = sum(1 for s in b_members.values() if len(s) > 1)
    b_vulns_wrongly_merged = sum(len(s) for s in b_members.values() if len(s) > 1)

    c_roots, c_review, c_seconds = _option_c(reports)
    c_members = _members(c_roots, owners)

    d_roots, d_conflicts, d_seconds = _option_d(reports)
    d_members = _members(d_roots, owners)

    return DedupResult(
        raw_reports=N,
        true_vulns=true_vulns,
        a_clusters=a_clusters,
        a_duplicates_left=a_clusters - true_vulns,
        a_seconds=a_seconds,
        b_clusters=len(b_members),
        # a wrongly merged cluster hides (members - 1) vulns, so it cancels duplicates
        b_duplicates_left=len(b_members)
        - true_vulns
        + b_vulns_wrongly_merged
        - b_false_merge_clusters,
        b_false_merge_clusters=b_false_merge_clusters,
        b_vulns_wrongly_merged=b_vulns_wrongly_merged,
        b_split_duplicates=_split_duplicates(b_roots, owners),
        b_seconds=b_seconds,
        c_clusters=len(c_members),
        c_split_duplicates=_split_duplicates(c_roots, owners),
        c_false_merge_clusters=sum(1 for s in c_members.values() if len(s) > 1),
        c_idless_sent_to_review=c_review,
        c_seconds=c_seconds,
        d_clusters=len(d_members),
        d_split_duplicates=_split_duplicates(d_roots, owners),
        d_false_merge_clusters=sum(1 for s in d_members.values() if len(s) > 1),
        d_unions_refused_for_review=d_conflicts,
        d_seconds=d_seconds,
    )
