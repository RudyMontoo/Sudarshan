"""FI-7, FI-8, FI-9 and ADR-004 — the Filters worker end to end, offline.

FI-8: "Idempotent on `(event_id, event_version, repo_id)`; a newer event version
supersedes older items." Rudra's condition (3) this session: the key **includes**
`event_version`, and both a plain replay and the late-KEV re-rank get a test.

Those two are not the same test and neither implies the other:
- a **replay** is the same `(event_id, version, repo_id)` arriving twice — nothing may
  be published a second time;
- a **late-KEV upgrade** is the same `(event_id, repo_id)` at a *higher* version with
  `exploited` newly true — it must be re-ranked, re-routed and re-published.

A key without `event_version` makes the first work and silently swallows the second,
which is precisely the bug that would hide the P1-4 §8a path in production.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sudarshan_common.eventlog import Topic
from sudarshan_common.models import (
    EventType,
    Severity,
    VendorSubject,
    VersionRange,
)
from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency
from sudarshan_filters.stores import InMemoryMatchStore
from sudarshan_filters.worker import FilterWorker

from tests.services.filters._fakes import (
    FakeProducer,
    dependency,
    event,
    package_subject,
)


class StaticTwin:
    """The twin, structurally: one repo that depends on `pypi/pyyaml==5.3`."""

    def __init__(self, repo_id: UUID, rows: list[Dependency] | None = None) -> None:
        self.repo_id = repo_id
        self._rows = rows if rows is not None else [dependency(version="5.3")]

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        return [self.repo_id] if (ecosystem, package) == ("pypi", "pyyaml") else []

    def dependencies_for(self, repo_id: UUID) -> list[Dependency]:
        return list(self._rows) if repo_id == self.repo_id else []

    def call_sites_for(self, repo_id: UUID, package: str) -> list[CallSite]:
        return []


def build(twin: StaticTwin) -> tuple[FilterWorker, FakeProducer, InMemoryMatchStore]:
    producer, matches = FakeProducer(), InMemoryMatchStore()
    return (
        FilterWorker(twin=twin, producer=producer, matches=matches),
        producer,
        matches,
    )


# ------------------------------------------------------------------------- FI-7


def test_fi7_a_matching_event_produces_one_work_item() -> None:
    """A patch-sized fix on a pinned, direct, runtime dependency — the bumpable case.

    The fix is `5.3.1` rather than spec 03's illustrative `6.0.1`, because `5.3 →
    6.0.1` is a **major** bump and FI-6's normative text sends those to `judge`. Note
    that spec 03 §Interfaces' example payload shows `"route":"bump"` together with
    `"bump_kind":"major"`, which contradicts FI-6; the requirement text wins (task log
    §8 UNKNOWN-7).
    """
    repo_id = uuid4()
    worker, producer, _ = build(StaticTwin(repo_id))

    worker.handle(
        event(
            subject=package_subject(
                ranges=[VersionRange(introduced="5.0", fixed="5.3.1")]
            )
        )
    )

    assert len(producer.published) == 1
    topic, _, item = producer.published[0]
    assert topic is Topic.work_bump
    assert item.repo_id == repo_id  # type: ignore[attr-defined]
    assert item.bump_kind == "patch"  # type: ignore[attr-defined]


def test_fi6_the_default_major_fix_routes_to_judge_not_bump() -> None:
    """The companion: spec 03's own `5.3 → 6.0.1` example, routed per FI-6."""
    worker, producer, _ = build(StaticTwin(uuid4()))

    worker.handle(event())

    topic, _, item = producer.published[0]
    assert topic is Topic.work_judge
    assert item.bump_kind == "major"  # type: ignore[attr-defined]


def test_fi7_an_event_matching_no_repo_publishes_nothing() -> None:
    worker, producer, matches = build(StaticTwin(uuid4(), rows=[]))

    worker.handle(event(subject=package_subject(name="nobody-uses-this")))

    assert producer.published == []
    assert matches.all() == []


# --------------------------------------------------------- FI-8 idempotency (cond. 3)


def test_fi8_the_idempotency_key_includes_the_event_version() -> None:
    """Rudra's condition (3), asserted on the key itself rather than only through its
    effects, so the reason a later regression fails is legible."""
    worker, _, _ = build(StaticTwin(uuid4()))
    repo_id = uuid4()
    event_id = uuid4()

    v1 = worker.key_for(event_id=event_id, event_version=1, repo_id=repo_id)
    v2 = worker.key_for(event_id=event_id, event_version=2, repo_id=repo_id)

    assert v1 != v2
    assert str(event_id) in v1 and "1" in v1


def test_fi8_replaying_the_same_event_version_publishes_nothing_twice() -> None:
    """The plain replay Rudra asked for. At-least-once delivery (F0-5) makes this the
    normal case, not the exception: any consumer restart replays the last batch."""
    worker, producer, matches = build(StaticTwin(uuid4()))
    same = event()

    worker.handle(same)
    worker.handle(same)

    assert len(producer.published) == 1, "a replay must not publish a second item"
    assert len(matches.all()) == 1


def test_fi8_a_newer_event_version_supersedes_the_older_item() -> None:
    """FI-8's second clause. The row is replaced, not duplicated: `match`'s primary key
    is `(event_id, event_version, repo_id)`, so both rows can coexist in the table —
    only one of them may be the live item."""
    worker, producer, matches = build(StaticTwin(uuid4()))
    event_id = uuid4()

    worker.handle(event(event_id=event_id, version=1))
    worker.handle(event(event_id=event_id, version=2, severity=Severity.critical))

    assert len(producer.published) == 2
    live = matches.live_for(event_id)
    assert live is not None and live.event_version == 2


def test_fi8_an_older_event_version_arriving_late_is_ignored() -> None:
    """Redpanda guarantees order per partition, not across them. A v1 that arrives
    after v2 must not overwrite the newer answer with a stale one."""
    worker, producer, matches = build(StaticTwin(uuid4()))
    event_id = uuid4()

    worker.handle(event(event_id=event_id, version=2))
    worker.handle(event(event_id=event_id, version=1))

    assert len(producer.published) == 1
    live = matches.live_for(event_id)
    assert live is not None and live.event_version == 2


def test_p1_4_8a_a_late_kev_upgrade_re_ranks_and_re_routes_a_matched_event() -> None:
    """P1-4 §8a, reaching Filters — the case Rudra asked to have covered here.

    The upgrade itself landed in P1-5
    (`test_kev_reconcile.py::test_p1_4_8a_late_kev_addition_upgrades_the_event_to_exploited_and_critical`),
    which re-publishes the event at a bumped `version` with `exploited=true` and
    `lane="critical"`. This asserts what Filters must then do with it: the repo was
    already matched at v1, and the new facts have to produce a *higher* rank and a
    fresh item — not be swallowed as a duplicate of a repo we have seen before.
    """
    worker, producer, matches = build(StaticTwin(uuid4()))
    event_id = uuid4()

    worker.handle(event(event_id=event_id, version=1, exploited=False, lane="normal"))
    worker.handle(
        event(event_id=event_id, version=2, exploited=True, lane="critical", epss=0.9)
    )

    assert len(producer.published) == 2, "the KEV upgrade must reach Delivery"
    first, second = (item for _, _, item in producer.published)
    assert second.rank > first.rank  # type: ignore[attr-defined]
    assert second.lane == "critical"  # type: ignore[attr-defined]

    live = matches.live_for(event_id)
    assert live is not None and live.event_version == 2


# ------------------------------------------------------------------------ ADR-004


def test_adr_004_the_critical_lane_is_drained_before_the_normal_lane() -> None:
    """ADR-004: "consumers drain critical first" — critical p99 wait 0 min vs 23 min
    under FIFO. spec 03 §Interfaces says the critical topic is consumed "always
    first"."""
    worker, producer, _ = build(StaticTwin(uuid4()))

    worker.run_once(
        critical=[event(event_id=uuid4(), lane="critical", exploited=True)],
        normal=[event(event_id=uuid4(), lane="normal")],
    )

    lanes = [item.lane for _, _, item in producer.published]  # type: ignore[attr-defined]
    assert lanes == ["critical", "normal"]


def test_adr_004_a_backlog_of_normal_events_never_delays_a_critical_one() -> None:
    worker, producer, _ = build(StaticTwin(uuid4()))

    worker.run_once(
        critical=[event(event_id=uuid4(), lane="critical")],
        normal=[event(event_id=uuid4(), lane="normal") for _ in range(50)],
    )

    first = producer.published[0][2]
    assert first.lane == "critical"  # type: ignore[attr-defined]


# -------------------------------------------------------------------------- FI-9


def test_fi9_a_withdrawn_event_emits_work_withdraw() -> None:
    """FI-9: "Withdrawn event → emit `work.withdraw` so Delivery closes/updates open
    suggestions." Exercised directly against `handle_withdrawal`; `test_fi9_handle_
    routes_a_withdrawn_event_to_handle_withdrawal` below is what proves `handle` gets
    there on its own now that `CanonicalEvent.withdrawn` exists (PROP-011, ROADMAP
    P1-9b).
    """
    worker, producer, _ = build(StaticTwin(uuid4()))

    worker.handle_withdrawal(event())

    assert producer.topics() == [Topic.work_withdraw]


def test_fi9_handle_routes_a_withdrawn_event_to_handle_withdrawal() -> None:
    """PROP-011 / ROADMAP P1-9b: `handle` gains `if event.withdrawn: return
    self.handle_withdrawal(event)`, closing the seam the two tests above were left
    with. A withdrawn event never reaches the match/route path at all — no match is
    recorded, and only `work.withdraw` is published.
    """
    worker, producer, matches = build(StaticTwin(uuid4()))

    worker.handle(event(withdrawn=datetime(2026, 12, 16, 0, 0, tzinfo=UTC)))

    assert producer.topics() == [Topic.work_withdraw]
    assert matches.all() == []


def test_fi9_a_withdrawal_names_the_event_so_delivery_can_find_its_suggestions() -> (
    None
):
    """DH-8 closes open suggestions by `event_id`; a withdrawal that does not carry
    one is unactionable."""
    worker, producer, _ = build(StaticTwin(uuid4()))
    event_id = uuid4()

    worker.handle_withdrawal(event(event_id=event_id))

    _, _, item = producer.published[0]
    assert item.event_id == event_id  # type: ignore[attr-defined]


def test_fi9_a_withdrawal_is_idempotent() -> None:
    """At-least-once delivery again: Delivery must not be told twice to close the
    same suggestions."""
    worker, producer, _ = build(StaticTwin(uuid4()))
    withdrawn = event()

    worker.handle_withdrawal(withdrawn)
    worker.handle_withdrawal(withdrawn)

    assert len(producer.published) == 1


# ------------------------------------------------------------- spec 03 §Metrics


def test_the_funnel_counters_are_named_as_the_spec_writes_them() -> None:
    """spec 03 §Metrics names five funnel counters; P1-11 reads them to re-run
    `sim/sim6_cost.py`, and P4-4 exports them. A renamed counter breaks both silently.

    They are returned rather than exported here, the `twin/snapshot.py:62` precedent:
    `prometheus_client` is not in the repo until P4-4.
    """
    worker, _, _ = build(StaticTwin(uuid4()))

    worker.handle(event())

    assert set(worker.counts) == {
        "events_in",
        "index_hits",
        "version_affected",
        "reachable",
        "routed",
    }
    assert worker.counts["events_in"] == 1
    assert worker.counts["index_hits"] == 1


def test_an_event_type_filters_cannot_handle_in_v1_is_counted_not_dropped() -> None:
    """Task log §7 decision 6: a v2/v3 subject in v1 means a collector shipped ahead of
    its phase. It must be visible, not swallowed."""
    worker, producer, _ = build(StaticTwin(uuid4()))

    worker.handle(
        event(
            event_type=EventType.vendor_outage,
            subject=VendorSubject(
                kind="vendor",
                vendor="crowdstrike",
                services=["falcon-sensor"],
                status="outage",
            ),
        )
    )

    assert producer.topics() == [Topic.review_queue]
