"""The two tables P1-1 owns: `collector_cursor` and `raw_seen` (spec 01 §Tables).

The in-memory stores are tested for behaviour; the psycopg ones are pinned to the
same Protocols by a type-level assertion (mypy --strict checks it, it never runs),
and exercised for real by the integration test in `test_integration.py`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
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
