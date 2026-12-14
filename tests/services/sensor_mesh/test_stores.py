"""The two tables P1-1 owns: `collector_cursor` and `raw_seen` (spec 01 §Tables).

The in-memory stores are tested for behaviour; the psycopg ones are pinned to the
same Protocols by a type-level assertion (mypy --strict checks it, it never runs),
and exercised for real by the integration test in `test_integration.py`.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    PackageSubject,
    Severity,
    SourceRef,
    VersionRange,
)
from sudarshan_sensor_mesh.stores import (
    InMemoryCursorStore,
    InMemoryRawSeenStore,
    PostgresCursorStore,
    PostgresRawSeenStore,
)

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from sudarshan_sensor_mesh.stores import CursorStore, RawSeenStore

    def _p1_1_both_implementations_satisfy_the_protocols(
        memory_cursors: InMemoryCursorStore,
        pg_cursors: PostgresCursorStore,
        memory_seen: InMemoryRawSeenStore,
        pg_seen: PostgresRawSeenStore,
    ) -> None:
        """Drift between fake and real store is then a type error, not a surprise."""
        _a: CursorStore = memory_cursors
        _b: CursorStore = pg_cursors
        _c: RawSeenStore = memory_seen
        _d: RawSeenStore = pg_seen


# ------------------------------------------------------------- collector_cursor


def test_an_unknown_collector_has_no_cursor() -> None:
    assert InMemoryCursorStore().load("osv") is None


def test_a_saved_cursor_round_trips() -> None:
    store = InMemoryCursorStore()
    store.save("osv", {"modified_since": "2026-12-09T00:00:00Z"})
    assert store.load("osv") == {"modified_since": "2026-12-09T00:00:00Z"}


def test_saving_twice_overwrites_rather_than_appends() -> None:
    """`collector_cursor.name` is the PK: one row per collector, not a history."""
    store = InMemoryCursorStore()
    store.save("osv", {"page": 1})
    store.save("osv", {"page": 2})
    assert store.load("osv") == {"page": 2}


def test_cursors_are_per_collector() -> None:
    store = InMemoryCursorStore()
    store.save("osv", {"page": 1})
    store.save("ghsa", {"page": 7})
    assert store.load("osv") == {"page": 1}
    assert store.load("ghsa") == {"page": 7}


def test_a_loaded_cursor_cannot_be_mutated_through_the_store() -> None:
    """A collector that edits what it was handed must not rewrite the stored row."""
    store = InMemoryCursorStore()
    store.save("osv", {"page": 1})
    loaded = store.load("osv")
    assert loaded is not None
    loaded["page"] = 99
    assert store.load("osv") == {"page": 1}


def test_saving_a_non_json_cursor_is_refused() -> None:
    """The column is `jsonb`; refusing here beats a psycopg error at 3 a.m."""
    from datetime import UTC, datetime

    store = InMemoryCursorStore()
    with pytest.raises(TypeError, match="cursor"):
        store.save("osv", {"since": datetime(2026, 12, 9, tzinfo=UTC)})


# -------------------------------------------------------------------- raw_seen


def test_sm4_an_unseen_report_is_not_seen() -> None:
    assert not InMemoryRawSeenStore().seen("osv", "PYSEC-1", "a" * 64)


def test_sm4_a_marked_report_is_seen() -> None:
    store = InMemoryRawSeenStore()
    store.mark("osv", "PYSEC-1", "a" * 64)
    assert store.seen("osv", "PYSEC-1", "a" * 64)


@pytest.mark.parametrize(
    ("source", "source_id", "digest"),
    [
        ("ghsa", "PYSEC-1", "a" * 64),
        ("osv", "PYSEC-2", "a" * 64),
        ("osv", "PYSEC-1", "b" * 64),
    ],
    ids=["other-source", "other-source-id", "other-content"],
)
def test_sm4_all_three_columns_are_part_of_the_key(
    source: str, source_id: str, digest: str
) -> None:
    """`PRIMARY KEY (source, source_id, content_hash)`: change one, it is a new row."""
    store = InMemoryRawSeenStore()
    store.mark("osv", "PYSEC-1", "a" * 64)
    assert not store.seen(source, source_id, digest)


def test_sm4_marking_twice_is_not_an_error() -> None:
    """At-least-once replay marks the same row again; that is a no-op, not a crash."""
    store = InMemoryRawSeenStore()
    store.mark("osv", "PYSEC-1", "a" * 64)
    store.mark("osv", "PYSEC-1", "a" * 64)
    assert store.size() == 1


# --------------------------------------------------------- P1-5: dedup + events


if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from sudarshan_sensor_mesh.stores import (
        CanonicalEventStore,
        DedupStore,
        InMemoryCanonicalEventStore,
        InMemoryDedupStore,
        PostgresCanonicalEventStore,
        PostgresDedupStore,
    )

    def _p1_5_both_implementations_satisfy_the_protocols(
        memory_dedup: InMemoryDedupStore,
        pg_dedup: PostgresDedupStore,
        memory_events: InMemoryCanonicalEventStore,
        pg_events: PostgresCanonicalEventStore,
    ) -> None:
        """Same guarantee as P1-1's: fake and real cannot drift apart silently."""
        _e: DedupStore = memory_dedup
        _f: DedupStore = pg_dedup
        _g: CanonicalEventStore = memory_events
        _h: CanonicalEventStore = pg_events


def test_sm5_an_unknown_dedup_node_cannot_be_found() -> None:
    """`find` on a node nobody added is a bug in the caller, not an empty cluster.

    Returning the node itself would silently create a one-member cluster and make a
    typo'd node id look like a brand-new event.
    """
    from sudarshan_sensor_mesh.stores import InMemoryDedupStore

    with pytest.raises(KeyError, match="CVE-2026-1"):
        InMemoryDedupStore().find("CVE-2026-1")


def test_sm5_adding_a_node_twice_keeps_its_cluster() -> None:
    """SM-4's replay re-adds every node of a report; that must not reset anything."""
    from sudarshan_sensor_mesh.stores import InMemoryDedupStore

    store = InMemoryDedupStore()
    store.add("a", "cve")
    store.add("b", "ghsa")
    store.link(store.find("a"), store.find("b"))
    root = store.find("a")

    store.add("a", "cve")
    assert store.find("a") == root
    assert store.find("b") == root


def test_sm5_linking_is_transitive_through_a_chain() -> None:
    """Path halving must not lose a member: a→b, b→c leaves all three in one cluster."""
    from sudarshan_sensor_mesh.stores import InMemoryDedupStore

    store = InMemoryDedupStore()
    for node in ("a", "b", "c"):
        store.add(node, "cve")
    store.link(store.find("a"), store.find("b"))
    store.link(store.find("b"), store.find("c"))
    assert store.find("a") == store.find("b") == store.find("c")


def test_sm5_kinds_of_ignores_fingerprint_nodes() -> None:
    """The guard compares *ids*. A fingerprint is content, so it carries no tag —
    otherwise two clusters sharing a fingerprint could never merge at all."""
    from sudarshan_sensor_mesh.stores import FINGERPRINT_KIND, InMemoryDedupStore

    store = InMemoryDedupStore()
    store.add("CVE-1", "cve")
    store.add("fp:x", FINGERPRINT_KIND)
    store.link(store.find("CVE-1"), store.find("fp:x"))

    assert store.kinds_of(store.find("CVE-1")) == {"cve": "CVE-1"}


def test_sm5_a_fingerprint_row_survives_a_cluster_merge() -> None:
    """`fingerprint_root` resolves through the union-find, so a merge does not have to
    rewrite every `dedup_fingerprint` row pointing at the losing root."""
    from sudarshan_sensor_mesh.stores import FINGERPRINT_KIND, InMemoryDedupStore

    store = InMemoryDedupStore()
    for node, kind in (
        ("CVE-1", "cve"),
        ("GHSA-1", "ghsa"),
        ("fp:x", FINGERPRINT_KIND),
    ):
        store.add(node, kind)
    store.link(store.find("fp:x"), store.find("CVE-1"))
    store.set_fingerprint("fp:x", store.find("fp:x"))

    merged = store.link(store.find("CVE-1"), store.find("GHSA-1"))
    assert store.fingerprint_root("fp:x") == merged


def test_sm5_an_unknown_fingerprint_has_no_root() -> None:
    from sudarshan_sensor_mesh.stores import InMemoryDedupStore

    assert InMemoryDedupStore().fingerprint_root("fp:nope") is None


def test_sm5_saving_an_event_under_a_new_root_clears_its_old_home() -> None:
    """A merge survivor keeps its `event_id` and moves root (P1-5).

    Two rows with one `event_id` would be two events with one identity — and in Postgres
    `id` is the primary key, so the second write would not even be insertable.
    """
    from sudarshan_sensor_mesh.stores import InMemoryCanonicalEventStore

    store = InMemoryCanonicalEventStore()
    event = _stored_event()
    store.save("root-a", event)
    store.save("root-b", event)

    assert store.roots() == ["root-b"]
    assert store.by_root("root-a") is None
    assert store.count() == 1


def test_sm5_deleting_a_retired_cluster_removes_only_that_row() -> None:
    from sudarshan_sensor_mesh.stores import InMemoryCanonicalEventStore

    store = InMemoryCanonicalEventStore()
    store.save("root-a", _stored_event())
    store.save("root-b", _stored_event(event_id=uuid.UUID(int=99)))

    store.delete("root-a")
    assert store.roots() == ["root-b"]


def test_sm5_deleting_an_unknown_cluster_is_not_an_error() -> None:
    """A replay can delete a row an earlier pass already removed."""
    from sudarshan_sensor_mesh.stores import InMemoryCanonicalEventStore

    InMemoryCanonicalEventStore().delete("never-existed")


def _stored_event(event_id: uuid.UUID | None = None) -> CanonicalEvent:
    return CanonicalEvent(
        event_id=event_id if event_id is not None else uuid.UUID(int=1),
        version=1,
        event_type=EventType.vulnerability,
        subject=PackageSubject(
            kind="package",
            ecosystem="pypi",
            name="requests",
            ranges=[VersionRange(introduced="0", fixed="1.2")],
        ),
        aliases=["CVE-2026-1"],
        severity=Severity.high,
        epss=None,
        exploited=False,
        trust=0.9,
        sources=[SourceRef(source="osv", source_id="x", url=None, trust=0.9)],
        lane="normal",
        first_seen_at=datetime(2026, 12, 10, tzinfo=UTC),
        updated_at=datetime(2026, 12, 10, tzinfo=UTC),
    )
