"""ADR-005 — never open the same pull request twice, never lose one.

Port of `sim/sim5_idempotency.py`. 1,000,000 suggestions go to the Delivery Hub over
an at-least-once queue. Faults injected per delivery: 2% redelivered (worker died
before ack), 1% delivered to two workers at the same moment, 0.5% worker crashes
mid-way.

- Option A: just create the PR.
- Option B: check "already sent?" then create (no lock).
- Option C: reserve an idempotency key with a unique insert first, create the PR,
  mark the key done; a reconciler retries keys stuck in "reserved".

`sim/sim5_idempotency.py` counted the outcome of each fault class by hand. This port
instead *runs* the three strategies against a fake GitHub and a fake key store and
counts the PRs that come out, so the numbers are produced by the delivery logic
rather than asserted by the test. The ADR-005 caveat still stands: faults are
injected in code, not by real concurrent workers — P3-11 is the real concurrency
test (20 workers × 1,000 items with crash injection).
"""

from __future__ import annotations

import contextlib
import random
from collections import Counter
from dataclasses import dataclass, field

from tests.design._common import N

REDELIVER_RATE = 0.02
CONCURRENT_RATE = 0.01
CRASH_RATE = 0.005

Fault = str  # "ok" | "redeliver" | "concurrent" | "crash"


class WorkerCrashed(Exception):
    """The worker died mid-delivery. The queue will redeliver the message."""


@dataclass
class FakeGitHub:
    """Creates a PR whenever asked. It never de-duplicates: that is the Hub's job."""

    count: int = 0
    # Distinct keys that reached GitHub. A set, because `find_by_key_label` models a
    # label search — an index lookup, not a scan of every PR in the repo.
    keys: set[str] = field(default_factory=set)

    def create_pull_request(self, key: str) -> None:
        self.count += 1
        self.keys.add(key)

    def find_by_key_label(self, key: str) -> bool:
        """DH-3: the PR carries its idempotency key as a label, so the reconciler
        can tell "crashed before creating" from "crashed before marking done"."""
        return key in self.keys


@dataclass
class KeyStore:
    """`reserve` is a unique insert: it fails if the key is already there."""

    state: dict[str, str] = field(default_factory=dict)

    def reserve(self, key: str) -> bool:
        if key in self.state:
            return False
        self.state[key] = "reserved"
        return True

    def mark_done(self, key: str) -> None:
        self.state[key] = "done"

    def reserved_keys(self) -> list[str]:
        return [key for key, value in self.state.items() if value == "reserved"]


@dataclass(frozen=True)
class IdempotencyResult:
    deliveries: int
    faults: Counter[Fault]
    duplicate_prs: dict[str, int]
    lost: dict[str, int]


def _score(github: FakeGitHub) -> tuple[int, int]:
    """(duplicate PRs, lost suggestions). Every delivery owes exactly one PR, so a
    duplicate is a PR above `N` and a loss is a key that never reached GitHub."""
    return github.count - N, N - len(github.keys)


def _plan() -> list[Fault]:
    """One `random()` draw per delivery, exactly as `sim/sim5_idempotency.py` drew
    it, so the fault counts behind the ADR-005 figures are unchanged."""
    rr = random.Random(5)
    plan: list[Fault] = []
    for _ in range(N):
        x = rr.random()
        if x < REDELIVER_RATE:
            plan.append("redeliver")
        elif x < REDELIVER_RATE + CONCURRENT_RATE:
            plan.append("concurrent")
        elif x < REDELIVER_RATE + CONCURRENT_RATE + CRASH_RATE:
            plan.append("crash")
        else:
            plan.append("ok")
    return plan


def _option_a(plan: list[Fault]) -> tuple[int, int]:
    """No idempotency at all."""
    github = FakeGitHub()

    def deliver(key: str, *, crash_before_create: bool) -> None:
        if crash_before_create:
            raise WorkerCrashed(key)
        github.create_pull_request(key)

    for i, fault in enumerate(plan):
        key = f"key-{i}"
        if fault == "crash":
            try:
                deliver(key, crash_before_create=True)
            except WorkerCrashed:
                deliver(key, crash_before_create=False)  # redelivered, runs again
        elif fault in ("redeliver", "concurrent"):
            deliver(key, crash_before_create=False)
            deliver(key, crash_before_create=False)
        else:
            deliver(key, crash_before_create=False)
    return _score(github)


def _option_b(plan: list[Fault]) -> tuple[int, int]:
    """Check "already sent?", then create. Two workers can both pass the check."""
    github = FakeGitHub()
    sent: set[str] = set()

    def deliver(key: str) -> None:
        if key in sent:
            return
        github.create_pull_request(key)
        sent.add(key)

    for i, fault in enumerate(plan):
        key = f"key-{i}"
        if fault == "crash":
            # crashed before creating; the redelivery finds no record and creates
            deliver(key)
        elif fault == "redeliver":
            deliver(key)
            deliver(key)  # the second one sees the first PR and skips
        elif fault == "concurrent":
            # the race: both workers read "not sent" before either writes
            first_seen, second_seen = key in sent, key in sent
            if not first_seen:
                github.create_pull_request(key)
            if not second_seen:
                github.create_pull_request(key)
            sent.add(key)
        else:
            deliver(key)
    return _score(github)


def _option_c(plan: list[Fault]) -> tuple[int, int]:
    """Reserve → create → done, plus a reconciler for keys stuck in "reserved"."""
    github = FakeGitHub()
    store = KeyStore()

    def deliver(key: str, *, crash_after_create: bool | None = None) -> None:
        if not store.reserve(key):
            return  # someone else owns this key: a duplicate can't be created
        if crash_after_create is False:
            raise WorkerCrashed(key)  # died between reserve and create
        github.create_pull_request(key)
        if crash_after_create is True:
            raise WorkerCrashed(key)  # died between create and mark-done
        store.mark_done(key)

    for i, fault in enumerate(plan):
        key = f"key-{i}"
        if fault == "crash":
            # Both crash windows really happen, so the reconciler has to handle
            # "no PR yet" and "PR exists, key not marked" alike. The side is taken
            # from the index, not a new random draw, to keep the plan identical.
            with contextlib.suppress(WorkerCrashed):
                deliver(key, crash_after_create=bool(i % 2))
        elif fault == "redeliver":
            deliver(key)
            deliver(key)  # the reserve fails, so nothing is created
        elif fault == "concurrent":
            deliver(key)  # whichever worker inserts the key first wins
            deliver(key)
        else:
            deliver(key)

    # The reconciler (DH-3): finish every key left reserved.
    for key in store.reserved_keys():
        if not github.find_by_key_label(key):
            github.create_pull_request(key)
        store.mark_done(key)

    return _score(github)


def measure_idempotency() -> IdempotencyResult:
    plan = _plan()
    a_dup, a_lost = _option_a(plan)
    b_dup, b_lost = _option_b(plan)
    c_dup, c_lost = _option_c(plan)
    return IdempotencyResult(
        deliveries=N,
        faults=Counter(plan),
        duplicate_prs={"A": a_dup, "B": b_dup, "C": c_dup},
        lost={"A": a_lost, "B": b_lost, "C": c_lost},
    )
