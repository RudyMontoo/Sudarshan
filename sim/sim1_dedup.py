"""Test 1: de-duplicating the same advisory reported by many sources.

1,000,000 raw reports describe ~165k real vulnerabilities. Each source carries a
different subset of the vulnerability's IDs (CVE, GHSA, OSV id), and 5% of reports
(news, blogs) carry no ID at all, only package + affected range.

Option A: key on the report's primary ID only.
Option B: union-find over every alias ID, plus a content fingerprint
          (ecosystem, package, introduced, fixed) for ID-less reports.
"""
from collections import defaultdict
from sim_common import N, rng, Timer, report

r = rng(1)
n_vuln = 165_000
# each vuln: which alias ids exist
has_cve = r.random(n_vuln) < 0.80
has_ghsa = r.random(n_vuln) < 0.70
has_osv = r.random(n_vuln) < 0.60
none = ~(has_cve | has_ghsa | has_osv)
has_cve[none] = True  # every vuln has at least one id
pkg = r.integers(0, 60_000, n_vuln)  # popular packages get many vulns
introduced = r.integers(0, 50, n_vuln)
fixed = introduced + r.integers(1, 30, n_vuln)

# assign 1M reports to vulns (heavy-tailed: big events reported by many sources)
weights = r.pareto(1.5, n_vuln) + 1
weights /= weights.sum()
owner = r.choice(n_vuln, size=N, p=weights)
idless = r.random(N) < 0.05

def ids_for(v, rr):
    ids = []
    if has_cve[v] and rr.random() < 0.85: ids.append(f"CVE-{v}")
    if has_ghsa[v] and rr.random() < 0.6: ids.append(f"GHSA-{v}")
    if has_osv[v] and rr.random() < 0.5: ids.append(f"OSV-{v}")
    if not ids:  # source must show at least one of the vuln's ids
        ids.append(f"CVE-{v}" if has_cve[v] else (f"GHSA-{v}" if has_ghsa[v] else f"OSV-{v}"))
    rr.shuffle(ids)
    return ids

import random
rr = random.Random(7)
reports = []
for i in range(N):
    v = int(owner[i])
    fp = (int(pkg[v]), int(introduced[v]), int(fixed[v]))
    reports.append(([] if idless[i] else ids_for(v, rr), fp))

truth_clusters = len(set(owner.tolist()))

# ---------- Option A: primary id only ----------
with Timer() as ta:
    keys = {}
    for ids, fp in reports:
        k = ids[0] if ids else ("FP",) + fp
        keys.setdefault(k, None)
a_clusters = len(keys)

# ---------- Option B: alias union-find + fingerprint ----------
parent = {}
def find(x):
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x
def union(a, b):
    ra, rb = find(a), find(b)
    if ra != rb: parent[ra] = rb

with Timer() as tb:
    node_of = []
    for ids, fp in reports:
        fpk = ("FP",) + fp
        nodes = ids + [fpk]  # every report links its ids to its content fingerprint
        for n in nodes: parent.setdefault(n, n)
        for n in nodes[1:]: union(nodes[0], n)
        node_of.append(nodes[0])
    roots = [find(n) for n in node_of]
b_clusters = len(set(roots))

# false merges in B: a cluster holding reports of more than one true vuln
members = defaultdict(set)
for i, rt in enumerate(roots):
    members[rt].add(int(owner[i]))
false_merge_clusters = sum(1 for s in members.values() if len(s) > 1)
vulns_in_false_merges = sum(len(s) for s in members.values() if len(s) > 1)

# ---------- Option C: alias union-find; fingerprint only attaches ID-less reports ----------
parent.clear()
with Timer() as tc:
    fp_clusters = defaultdict(set)
    node_of = [None]*N
    for i,(ids, fp) in enumerate(reports):
        if not ids: continue
        for n in ids: parent.setdefault(n, n)
        for n in ids[1:]: union(ids[0], n)
        node_of[i] = ids[0]
    for i,(ids, fp) in enumerate(reports):
        if ids: fp_clusters[fp].add(find(node_of[i]))
    rootsC = []
    review = 0
    for i,(ids, fp) in enumerate(reports):
        if ids: rootsC.append(find(node_of[i])); continue
        c = fp_clusters.get(fp, set())
        if len(c) == 1: rootsC.append(next(iter(c)))
        else: review += 1; rootsC.append(("REVIEW", i))
membersC = defaultdict(set)
for i, rt in enumerate(rootsC):
    if rt[0] != "REVIEW": membersC[rt].add(int(owner[i]))
c_false = sum(1 for s in membersC.values() if len(s) > 1)
# split = a true vuln spread over >1 cluster
clusters_per_vuln = defaultdict(set)
for i, rt in enumerate(rootsC):
    if rt[0] != "REVIEW": clusters_per_vuln[int(owner[i])].add(rt)
c_split_extra = sum(len(s)-1 for s in clusters_per_vuln.values())
clusters_per_vuln_b = defaultdict(set)
for i, rt in enumerate(roots): clusters_per_vuln_b[int(owner[i])].add(rt)
b_split_extra = sum(len(s)-1 for s in clusters_per_vuln_b.values())

report("Test 1: dedup",
       C_clusters=len(membersC), C_split_duplicates=c_split_extra, C_false_merge_clusters=c_false,
       C_idless_sent_to_review=review, C_seconds=round(tc.s,2), C_reports_per_sec=int(N/tc.s),
       B_split_duplicates=b_split_extra,
       raw_reports=N, true_vulns=truth_clusters,
       A_clusters=a_clusters, A_duplicates_left=a_clusters - truth_clusters,
       A_dup_rate=f"{(a_clusters-truth_clusters)/truth_clusters:.1%}", A_seconds=round(ta.s, 2),
       B_clusters=b_clusters, B_duplicates_left=b_clusters - truth_clusters + vulns_in_false_merges - false_merge_clusters,
       B_false_merge_clusters=false_merge_clusters, B_vulns_wrongly_merged=vulns_in_false_merges,
       B_seconds=round(tb.s, 2), B_reports_per_sec=int(N / tb.s))

# ---------- Option D: B plus a conflict guard ----------
# A real vulnerability has one CVE, one GHSA, one OSV id. Refuse any union that would
# put two different ids of the same kind in one cluster, and log it for review.
parent.clear()
tags = {}
def kind_of(n):
    return n[0] if isinstance(n, tuple) else n.split("-")[0]
def union_guarded(a, b):
    ra, rb = find(a), find(b)
    if ra == rb: return True
    ta_, tb_ = tags[ra], tags[rb]
    for k in ta_.keys() & tb_.keys():
        if k != "FP" and ta_[k] != tb_[k]:
            return False
    parent[ra] = rb
    for k, v in ta_.items(): tb_.setdefault(k, v)
    return True
conflicts = 0
with Timer() as td:
    node_of = []
    for ids, fp in reports:
        nodes = ids + [("FP",) + fp]
        for n in nodes:
            if n not in parent:
                parent[n] = n
                tags[n] = {} if isinstance(n, tuple) else {kind_of(n): n}
        for n in nodes[1:]:
            if not union_guarded(nodes[0], n): conflicts += 1
        node_of.append(nodes[0])
    rootsD = [find(n) for n in node_of]
mD = defaultdict(set); cpv = defaultdict(set)
for i, rt in enumerate(rootsD):
    mD[rt].add(int(owner[i])); cpv[int(owner[i])].add(rt)
report("Test 1: option D (alias + fingerprint + conflict guard)",
       D_clusters=len(mD), D_false_merge_clusters=sum(1 for s in mD.values() if len(s) > 1),
       D_split_duplicates=sum(len(s)-1 for s in cpv.values()),
       D_unions_refused_for_review=conflicts, D_seconds=round(td.s, 2), D_reports_per_sec=int(N/td.s))
