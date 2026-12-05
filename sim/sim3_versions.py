"""Test 3: is this installed version inside the affected range [introduced, fixed)?

1,000,000 random (installed, introduced, fixed) triples with realistic version
shapes: different lengths (1.2 vs 1.2.0), two-digit parts (1.10 vs 1.9),
pre-releases (2.0.0rc1), post-releases (1.4.post1).

Reference = PEP 440 rules via the `packaging` library.
Option A: compare version strings as text.
Option B: split on '.' and compare integer tuples (drops pre/post tags).
Option C: parse once with `packaging.version.Version`, cache, compare.
"""
import random
from functools import lru_cache
from packaging.version import Version
from sim_common import N, Timer, report

rr = random.Random(3)
def rand_version():
    parts = [rr.choice([0, 1, 2, 3, 9, 10, 11, 12, 20])]
    parts += [rr.randint(0, 15) for _ in range(rr.choice([1, 1, 2, 2, 2, 3]))]
    s = ".".join(map(str, parts))
    x = rr.random()
    if x < 0.08: s += rr.choice(["rc1", "rc2", "b1", "a1", "a2"])
    elif x < 0.12: s += ".post1"
    return s

triples = []
for _ in range(N):
    a, b = rand_version(), rand_version()
    lo, hi = (a, b) if Version(a) <= Version(b) else (b, a)
    triples.append((rand_version(), lo, hi))

def ref(v, lo, hi):
    return Version(lo) <= Version(v) < Version(hi)

def opt_a(v, lo, hi):
    return lo <= v < hi

def to_tuple(s):
    out = []
    for p in s.split("."):
        digits = "".join(ch for ch in p if ch.isdigit()) or "0"
        if p.startswith("post"): continue
        out.append(int(digits) if p[0].isdigit() else 0)
        if not p.isdigit():
            out[-1] = int("".join(ch for ch in p.split("rc")[0].split("b")[0].split("a")[0] if ch.isdigit()) or 0)
    return tuple(out)
def opt_b(v, lo, hi):
    return to_tuple(lo) <= to_tuple(v) < to_tuple(hi)

@lru_cache(maxsize=200_000)
def V(s): return Version(s)
def opt_c(v, lo, hi):
    return V(lo) <= V(v) < V(hi)

with Timer() as tr:
    truth = [ref(*t) for t in triples]
results = {}
for name, fn in [("A_string_compare", opt_a), ("B_int_tuples", opt_b), ("C_packaging_cached", opt_c)]:
    with Timer() as t:
        got = [fn(*x) for x in triples]
    wrong = sum(g != w for g, w in zip(got, truth))
    missed = sum((not g) and w for g, w in zip(got, truth))  # vulnerable but said safe
    results[name] = (wrong, missed, t.s)

report("Test 3: version range check", cases=N, truly_affected=sum(truth),
       **{f"{k}_wrong": f"{w:,} ({w/N:.2%})" for k, (w, m, s) in results.items()},
       **{f"{k}_missed_vulnerable": f"{m:,}" for k, (w, m, s) in results.items()},
       **{f"{k}_seconds": round(s, 2) for k, (w, m, s) in results.items()})
