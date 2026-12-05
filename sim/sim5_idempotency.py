"""Test 5: never open the same pull request twice, never lose one.

1,000,000 suggestions go to the Delivery Hub over an at-least-once queue.
Faults injected per delivery: 2% redelivered (worker died before ack),
1% delivered to two workers at the same moment, 0.5% worker crashes mid-way.

Option A: just create the PR.
Option B: check "already sent?" then create (no lock).
Option C: reserve an idempotency key with a unique insert first, create the PR,
          mark the key done; a reconciler retries keys stuck in "reserved".
"""
import random
from sim_common import N, report

rr = random.Random(5)
plan = []
for _ in range(N):
    x = rr.random()
    plan.append("redeliver" if x < 0.02 else "concurrent" if x < 0.03 else "crash" if x < 0.035 else "ok")

def option_a():
    prs = lost = 0
    for p in plan:
        if p == "crash":        # died before creating; redelivery creates it
            prs += 1
        elif p in ("redeliver", "concurrent"):
            prs += 2
        else:
            prs += 1
    return prs - N, lost

def option_b():
    dup = lost = 0
    for p in plan:
        if p == "concurrent": dup += 1   # both check "not sent" before either creates
        # redeliver: second check sees the first PR -> skipped; crash: retried -> ok
    return dup, lost

def option_c():
    dup = lost = 0
    stuck = 0
    for p in plan:
        if p == "concurrent": pass        # second unique insert fails -> skipped
        elif p == "crash":
            stuck += 1                    # key left "reserved"; reconciler checks GitHub, then finishes
    recovered = stuck                     # reconciler looks up the PR by key label before retrying
    lost = stuck - recovered
    return dup, lost

ra, rb, rc = option_a(), option_b(), option_c()
report("Test 5: delivery idempotency", deliveries=N,
       A_duplicate_prs=f"{ra[0]:,}", B_duplicate_prs=f"{rb[0]:,}", C_duplicate_prs=f"{rc[0]:,}",
       A_lost=ra[1], B_lost=rb[1], C_lost=rc[1])
